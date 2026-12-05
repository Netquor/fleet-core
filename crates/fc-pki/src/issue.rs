//! Issuing a device identity certificate from a CSR.

use crate::ca::{CertificateAuthority, BACKDATE_SECS};
use crate::csr;
use crate::error::IssueError;
use crate::x509util::*;
use crate::algs::ID_KP_CLIENT_AUTH;
use der::asn1::OctetString;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use x509_cert::certificate::{TbsCertificate, Version};
use x509_cert::ext::pkix::{AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectKeyIdentifier};
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Validity;

#[derive(Debug, Clone)]
pub struct IssueParams {
    /// Big-endian positive integer, at most 20 bytes. `None` draws a random 128-bit one.
    pub serial: Option<Vec<u8>>,
    pub not_before: OffsetDateTime,
    pub not_after: OffsetDateTime,
    /// Names the certificate instead of the CSR's subject (for example the device's UDID as the CN).
    pub subject_override: Option<SubjectName>,
    /// Copies the CSR's subjectAltName (DNS names, e-mail addresses, URIs, IP addresses, other names), as the Go
    /// depot does. It is the only extension taken from the request.
    pub copy_subject_alt_names: bool,
}

impl IssueParams {
    /// Valid from ten minutes before `now` (a device with a slow clock still accepts it) for `days` days.
    pub fn valid_for_days(now: OffsetDateTime, days: i64) -> Self {
        Self {
            serial: None,
            not_before: now - time::Duration::seconds(BACKDATE_SECS),
            not_after: now + time::Duration::days(days),
            subject_override: None,
            copy_subject_alt_names: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedCert {
    pub cert_der: Vec<u8>,
    /// Uppercase hex without leading zero bytes.
    pub serial_hex: String,
    pub sha256: [u8; 32],
    /// RFC 4514 text.
    pub subject: String,
    pub not_after: OffsetDateTime,
}

/// Issues a device identity certificate for the key in `csr_der`.
///
/// The CSR's signature is verified first (RSA PKCS#1 v1.5 or ECDSA) and its key must be RSA of 2048 to 8192 bits, or
/// P-256 or P-384. The certificate carries the request's public key and subject (or the override), BasicConstraints
/// CA=false, key usages digitalSignature and keyEncipherment, extended key usage clientAuth, a subject key
/// identifier, and the authority key identifier. Nothing else is copied from the request: CA=true and other
/// extensions in it are ignored.
pub fn issue_from_csr(ca: &CertificateAuthority, csr_der: &[u8], params: &IssueParams) -> Result<IssuedCert, IssueError> {
    let parsed = csr::parse(csr_der)?;
    let enc = |e: String| IssueError::Encode(e);

    let nb = params.not_before.unix_timestamp();
    let na = params.not_after.unix_timestamp();
    if na <= nb {
        return Err(IssueError::Params("the certificate would expire before it starts".into()));
    }
    let serial = match &params.serial {
        Some(s) => {
            if s.is_empty() || s.len() > 20 || s[0] & 0x80 != 0 || s.iter().all(|b| *b == 0) {
                return Err(IssueError::Params("a serial is a positive number of at most 20 bytes".into()));
            }
            s.clone()
        }
        None => random_serial(),
    };
    let subject = match &params.subject_override {
        Some(s) => build_name(s).map_err(IssueError::Params)?,
        None => parsed.subject.clone(),
    };

    // keyEncipherment means encrypting to the key, which an EC key cannot do (RFC 5480 3): an EC identity only signs.
    let usage = if matches!(parsed.info.key_algorithm, csr::KeyAlgorithm::Rsa { .. }) { KeyUsages::DigitalSignature | KeyUsages::KeyEncipherment } else { KeyUsages::DigitalSignature.into() };
    let mut extensions = vec![
        extension(&BasicConstraints { ca: false, path_len_constraint: None }, false).map_err(enc)?,
        extension(&KeyUsage(usage), true).map_err(enc)?,
        extension(&ExtendedKeyUsage(vec![ID_KP_CLIENT_AUTH]), false).map_err(enc)?,
        extension(&SubjectKeyIdentifier(OctetString::new(key_identifier(&parsed.spki)).map_err(|e| enc(e.to_string()))?), false).map_err(enc)?,
        extension(
            &AuthorityKeyIdentifier { key_identifier: Some(OctetString::new(ca.key_id.clone()).map_err(|e| enc(e.to_string()))?), authority_cert_issuer: None, authority_cert_serial_number: None },
            false,
        )
        .map_err(enc)?,
    ];
    if params.copy_subject_alt_names {
        if let Some(mut san) = parsed.san {
            // RFC 5280 4.2.1.6: with an empty subject the extension is the only identity, so it must be critical.
            san.critical = subject.0.is_empty();
            extensions.push(san);
        }
    }

    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&serial).map_err(|e| enc(e.to_string()))?,
        signature: sha256_with_rsa(),
        issuer: ca.cert.tbs_certificate.subject.clone(),
        validity: Validity { not_before: time_from_unix(nb).map_err(enc)?, not_after: time_from_unix(na).map_err(enc)? },
        subject: subject.clone(),
        subject_public_key_info: parsed.spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };
    let cert_der = sign_certificate(tbs, &ca.key).map_err(enc)?;
    let sha256: [u8; 32] = Sha256::digest(&cert_der).into();
    // The serial as written in the certificate (leading zero bytes stripped by the integer encoding).
    let serial_hex = serial_hex(&serial);
    Ok(IssuedCert { cert_der, serial_hex, sha256, subject: subject.to_string(), not_after: datetime(na) })
}
