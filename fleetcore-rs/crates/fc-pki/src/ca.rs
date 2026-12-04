//! The certificate authority: generating one and holding one in memory.

use crate::algs::*;
use crate::error::CaError;
use crate::x509util::*;
use der::asn1::OctetString;
use der::Decode;
use rand_core::OsRng;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
use spki::SubjectPublicKeyInfoOwned;
use std::fmt;
use time::{Date, OffsetDateTime};
use x509_cert::certificate::{Certificate, TbsCertificate, Version};
use x509_cert::ext::pkix::{AuthorityKeyIdentifier, BasicConstraints, KeyUsage, KeyUsages, SubjectKeyIdentifier};
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Validity;
use zeroize::Zeroizing;

/// RSA modulus size of a generated CA key. SCEP encrypts every request to the CA certificate with RSA, so the CA
/// key must be RSA. 4096 bits generates in a few seconds on the build VM (prime search is random, so it varies
/// widely; callers generate on a blocking thread) and a private-key operation takes about 7.4 ms, against about
/// 3.5 ms at 3072 and 1.2 ms at 2048; an enrollment needs one such operation to unwrap the request and one to sign
/// the reply. A CA lives for years and signs every device identity, so it gets the larger key.
pub const CA_KEY_BITS: usize = 4096;

/// The CA certificate is valid from this long before `now`, so a device with a slightly slow clock accepts it.
pub(crate) const BACKDATE_SECS: i64 = 600;

/// A CA certificate and its private key. The key is zeroized when this is dropped and is never printed.
#[derive(Clone)]
pub struct CaIdentity {
    pub cert_der: Vec<u8>,
    /// PKCS#8 `PrivateKeyInfo`, DER.
    pub key_pkcs8_der: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for CaIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaIdentity").field("cert_der_len", &self.cert_der.len()).field("key_pkcs8_der", &"[redacted]").finish()
    }
}

impl CaIdentity {
    /// Parses the identity once so it can be used for many requests. Refuses a key smaller than [`CA_KEY_BITS`].
    pub fn open(&self) -> Result<CertificateAuthority, CaError> {
        CertificateAuthority::from_der(&self.cert_der, &self.key_pkcs8_der)
    }

    /// [`CaIdentity::open`] accepting keys down to `min_bits`: for tests, which cannot wait for a 4096-bit key.
    #[cfg(feature = "test-util")]
    pub fn open_with_min_bits(&self, min_bits: usize) -> Result<CertificateAuthority, CaError> {
        CertificateAuthority::from_der_with_min_bits(&self.cert_der, &self.key_pkcs8_der, min_bits)
    }
}

/// A CA ready to sign and decrypt. Build it once (parsing a key precomputes RSA values) and share it.
pub struct CertificateAuthority {
    pub(crate) cert_der: Vec<u8>,
    pub(crate) cert: Certificate,
    pub(crate) key: RsaPrivateKey,
    pub(crate) key_id: Vec<u8>,
}

impl fmt::Debug for CertificateAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateAuthority").field("subject", &self.cert.tbs_certificate.subject.to_string()).field("key", &"[redacted]").finish()
    }
}

impl CertificateAuthority {
    /// `key_der` is PKCS#8, or PKCS#1 (what the Go depot stored). It must be the key of `cert_der`, and an RSA key
    /// of at least [`CA_KEY_BITS`] bits: a weaker authority is refused however it came to be stored.
    pub fn from_der(cert_der: &[u8], key_der: &[u8]) -> Result<Self, CaError> {
        Self::load(cert_der, key_der, CA_KEY_BITS)
    }

    /// [`CertificateAuthority::from_der`] accepting keys down to `min_bits`: for tests only.
    #[cfg(feature = "test-util")]
    pub fn from_der_with_min_bits(cert_der: &[u8], key_der: &[u8], min_bits: usize) -> Result<Self, CaError> {
        Self::load(cert_der, key_der, min_bits)
    }

    fn load(cert_der: &[u8], key_der: &[u8], min_bits: usize) -> Result<Self, CaError> {
        let cert = parse_cert(cert_der).map_err(CaError::Certificate)?;
        let key = RsaPrivateKey::from_pkcs8_der(key_der)
            .or_else(|_| RsaPrivateKey::from_pkcs1_der(key_der))
            .map_err(|_| CaError::Key("not an RSA private key in PKCS#8 or PKCS#1 DER".into()))?;
        let spki = &cert.tbs_certificate.subject_public_key_info;
        let cert_key = rsa_public_key(spki).ok_or_else(|| CaError::Certificate("the CA certificate does not hold an RSA key".into()))?;
        if RsaPublicKey::from(&key) != cert_key {
            return Err(CaError::KeyMismatch);
        }
        let bits = cert_key.n().bits();
        if bits < min_bits {
            return Err(CaError::WeakKey { bits, required: min_bits });
        }
        let key_id = cert
            .tbs_certificate
            .extensions
            .as_deref()
            .and_then(|e| e.iter().find(|e| e.extn_id == OID_SUBJECT_KEY_ID))
            .and_then(|e| OctetString::from_der(e.extn_value.as_bytes()).ok())
            .map(|o| o.as_bytes().to_vec())
            .unwrap_or_else(|| key_identifier(spki));
        Ok(Self { cert_der: cert_der.to_vec(), cert, key, key_id })
    }

    /// The CA certificate, DER.
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// The CA subject as RFC 4514 text.
    pub fn subject(&self) -> String {
        self.cert.tbs_certificate.subject.to_string()
    }
}

pub(crate) fn add_years(t: OffsetDateTime, years: u32) -> OffsetDateTime {
    let y = t.year().saturating_add(years as i32);
    t.replace_year(y).unwrap_or_else(|_| {
        // 29 February in a year that is not a leap year.
        let d = Date::from_calendar_date(y, t.month(), 28).unwrap_or(t.date());
        t.replace_date(d)
    })
}

/// Generates a CA with a [`CA_KEY_BITS`] (4096-bit) RSA key. The size is fixed: nothing in production code can choose
/// another. It takes a few seconds; call it on a blocking thread.
///
/// The certificate is self-signed (sha256WithRSAEncryption), a CA with path length 0, with key usages
/// digitalSignature, keyEncipherment, keyCertSign and cRLSign: the same certificate is the SCEP recipient (devices
/// encrypt their request to it, so keyEncipherment) and signs the SCEP replies (digitalSignature), as the Go
/// depot's certificate does (the Go depot omits keyEncipherment; Apple's SCEP client does not insist on it, but
/// RFC 8894 section 2.2 asks for it of the RA certificate). It has a random positive serial and a subject key
/// identifier.
pub fn generate_ca(common_name: &str, organization: &str, validity_years: u32, now: OffsetDateTime) -> Result<CaIdentity, CaError> {
    generate(common_name, organization, validity_years, now, CA_KEY_BITS)
}

/// A one-time identity for a secret a device sends back encrypted (FileVault's new recovery key): a self-signed certificate
/// the device encrypts to, and its key, which the server keeps sealed until the answer arrives and then drops. RSA 2048,
/// valid for a year (it is only a vessel: it is never trusted for anything and signs nothing a device checks), so a rotation
/// of many Macs does not wait for a 4096-bit key each. It is **not** an authority: nothing makes this the key of one.
pub fn generate_escrow_identity(common_name: &str, now: OffsetDateTime) -> Result<CaIdentity, CaError> {
    generate(common_name, "fleetcore", 1, now, ESCROW_KEY_BITS)
}

/// The size of a one-time escrow key: Apple's own default for the certificates a payload carries.
pub const ESCROW_KEY_BITS: usize = 2048;

/// [`generate_ca`] with a chosen modulus size (2048 to 8192): for tests, which cannot wait for a 4096-bit key. It
/// exists only under the `test-util` feature, which no production build enables.
#[cfg(feature = "test-util")]
pub fn generate_ca_with_bits(common_name: &str, organization: &str, validity_years: u32, now: OffsetDateTime, bits: usize) -> Result<CaIdentity, CaError> {
    generate(common_name, organization, validity_years, now, bits)
}

fn generate(common_name: &str, organization: &str, validity_years: u32, now: OffsetDateTime, bits: usize) -> Result<CaIdentity, CaError> {
    if !(2048..=8192).contains(&bits) {
        return Err(CaError::Params("a CA key is 2048 to 8192 bits".into()));
    }
    if validity_years == 0 || validity_years > 50 {
        return Err(CaError::Params("a CA is valid for 1 to 50 years".into()));
    }
    let key = RsaPrivateKey::new(&mut OsRng, bits).map_err(|e| CaError::Key(e.to_string()))?;
    let spki_doc = RsaPublicKey::from(&key).to_public_key_der().map_err(|e| CaError::Encode(e.to_string()))?;
    let spki = SubjectPublicKeyInfoOwned::from_der(spki_doc.as_bytes()).map_err(|e| CaError::Encode(e.to_string()))?;
    let name = build_name(&SubjectName { common_name: common_name.into(), organization: Some(organization.into()), ..Default::default() }).map_err(CaError::Params)?;
    let ski = key_identifier(&spki);
    let not_before = now.unix_timestamp() - BACKDATE_SECS;
    let not_after = add_years(now, validity_years).unix_timestamp();
    let enc = |e: String| CaError::Encode(e);
    let usage = KeyUsages::DigitalSignature | KeyUsages::KeyEncipherment | KeyUsages::KeyCertSign | KeyUsages::CRLSign;
    let extensions = vec![
        extension(&BasicConstraints { ca: true, path_len_constraint: Some(0) }, true).map_err(enc)?,
        extension(&KeyUsage(usage), true).map_err(enc)?,
        extension(&SubjectKeyIdentifier(OctetString::new(ski.clone()).map_err(|e| enc(e.to_string()))?), false).map_err(enc)?,
        extension(&AuthorityKeyIdentifier { key_identifier: Some(OctetString::new(ski).map_err(|e| enc(e.to_string()))?), authority_cert_issuer: None, authority_cert_serial_number: None }, false).map_err(enc)?,
    ];
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&random_serial()).map_err(|e| enc(e.to_string()))?,
        signature: sha256_with_rsa(),
        issuer: name.clone(),
        validity: Validity { not_before: time_from_unix(not_before).map_err(enc)?, not_after: time_from_unix(not_after).map_err(enc)? },
        subject: name,
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };
    let cert_der = sign_certificate(tbs, &key).map_err(enc)?;
    let key_der = key.to_pkcs8_der().map_err(|e| CaError::Key(e.to_string()))?;
    Ok(CaIdentity { cert_der, key_pkcs8_der: Zeroizing::new(key_der.as_bytes().to_vec()) })
}
