use crate::error::CertError;
use base64::{engine::general_purpose::STANDARD, Engine};
use der::asn1::ObjectIdentifier;
use der::{Decode, Tag, Tagged};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::{pkcs1::DecodeRsaPrivateKey, RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use x509_cert::Certificate;

const OID_CN: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
/// The UID attribute (RFC 4519). Apple puts the APNs topic here.
const OID_UID: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.9.2342.19200300.100.1.1");
const OID_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const TOPIC_PREFIX: &str = "com.apple.mgmt";

/// SHA-256 of the certificate's DER: the key under which an enrollment's certificates are recorded.
pub fn cert_sha256(der: &[u8]) -> [u8; 32] {
    Sha256::digest(der).into()
}

/// What fleetcore keeps to know about a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    pub subject_cn: Option<String>,
    pub not_after: OffsetDateTime,
    /// The serial number as uppercase hex, without leading zero bytes.
    pub serial: String,
}

fn parse_der(der: &[u8]) -> Result<Certificate, CertError> {
    Certificate::from_der(der).map_err(|e| CertError::Parse(e.to_string()))
}

fn attr_string(v: &der::Any) -> Option<String> {
    match v.tag() {
        Tag::Utf8String | Tag::PrintableString | Tag::Ia5String | Tag::TeletexString => core::str::from_utf8(v.value()).ok().map(str::to_owned),
        Tag::BmpString => {
            let units = v.value().chunks(2).filter(|c| c.len() == 2).map(|c| u16::from_be_bytes([c[0], c[1]]));
            char::decode_utf16(units).collect::<Result<String, _>>().ok()
        }
        _ => None,
    }
}

fn subject_attr(cert: &Certificate, oid: ObjectIdentifier) -> Option<String> {
    cert.tbs_certificate
        .subject
        .0
        .iter()
        .flat_map(|rdn| rdn.0.iter())
        .find(|atv| atv.oid == oid)
        .and_then(|atv| attr_string(&atv.value))
}

fn not_after(cert: &Certificate) -> Result<OffsetDateTime, CertError> {
    let secs = cert.tbs_certificate.validity.not_after.to_unix_duration().as_secs();
    i64::try_from(secs).ok().and_then(|s| OffsetDateTime::from_unix_timestamp(s).ok()).ok_or(CertError::BadDate)
}

impl CertInfo {
    pub fn parse(der: &[u8]) -> Result<Self, CertError> {
        let cert = parse_der(der)?;
        let serial_bytes = cert.tbs_certificate.serial_number.as_bytes();
        let start = serial_bytes.iter().position(|b| *b != 0).unwrap_or(serial_bytes.len().saturating_sub(1));
        let mut serial = String::with_capacity(serial_bytes.len() * 2);
        for b in serial_bytes.get(start..).unwrap_or_default() {
            serial.push_str(&format!("{b:02X}"));
        }
        Ok(CertInfo { subject_cn: subject_attr(&cert, OID_CN), not_after: not_after(&cert)?, serial })
    }
}

fn percent_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
        }
        // A '+' stays a '+': it is base64 in a PEM body, and the proxies that escape a certificate write spaces as %20.
        out.push(b[i]);
        i += 1;
    }
    out
}

fn pem_to_der(pem: &[u8]) -> Result<Vec<u8>, CertError> {
    let start = pem.windows(5).position(|w| w == b"-----").ok_or_else(|| CertError::Encoding("no PEM block".into()))?;
    // nginx's unescaped form folds lines with a tab; tabs are never valid in PEM.
    let cleaned: Vec<u8> = pem[start..].iter().copied().filter(|b| *b != b'\t').collect();
    let (label, der) = der::pem::decode_vec(&cleaned).map_err(|e| CertError::Encoding(e.to_string()))?;
    if label != "CERTIFICATE" {
        return Err(CertError::Encoding(format!("PEM label is {label}, not CERTIFICATE")));
    }
    Ok(der)
}

/// Reads a client certificate a reverse proxy passed in a header and returns its DER. Accepts a URL-encoded PEM
/// (nginx `$ssl_client_escaped_cert`, Caddy, HAProxy) and the RFC 9440 `:base64:` form. The result is checked to
/// be an X.509 certificate.
pub fn cert_from_header(value: &str) -> Result<Vec<u8>, CertError> {
    header_cert(value).map(|(der, _)| der)
}

/// A device's identity certificate as the edge needs it: its DER (for the hash that identifies it) and its subject
/// (for a person to read, when a request is kept for review).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCertificate {
    pub der: Vec<u8>,
    /// The subject as RFC 4514 text, for example `CN=device 1234`.
    pub subject: String,
}

pub(crate) fn device_certificate(der: Vec<u8>, cert: &Certificate) -> DeviceCertificate {
    DeviceCertificate { der, subject: cert.tbs_certificate.subject.to_string() }
}

/// [`cert_from_header`], with the subject taken from the certificate that was parsed to check it.
pub fn device_cert_from_header(value: &str) -> Result<DeviceCertificate, CertError> {
    let (der, cert) = header_cert(value)?;
    Ok(device_certificate(der, &cert))
}

fn header_cert(value: &str) -> Result<(Vec<u8>, Certificate), CertError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(CertError::Empty);
    }
    let der = if value.len() >= 2 && value.starts_with(':') && value.ends_with(':') {
        STANDARD.decode(&value[1..value.len() - 1]).map_err(|e| CertError::Encoding(e.to_string()))?
    } else {
        pem_to_der(&percent_decode(value))?
    };
    let cert = parse_der(&der)?;
    Ok((der, cert))
}

/// Reads the APNs topic and expiry from a push certificate in PEM. The topic is the subject's UID attribute and
/// must begin with `com.apple.mgmt`, as Apple issues it.
pub fn push_topic(cert_pem: &[u8]) -> Result<(String, OffsetDateTime), CertError> {
    let cert = parse_der(&pem_to_der(cert_pem)?)?;
    let topic = subject_attr(&cert, OID_UID).ok_or(CertError::NoTopic)?;
    if !topic.starts_with(TOPIC_PREFIX) {
        return Err(CertError::InvalidTopic(topic));
    }
    Ok((topic, not_after(&cert)?))
}

/// Checks that an RSA private key (PEM, PKCS#8 or PKCS#1, unencrypted) belongs to the certificate (PEM).
pub fn key_matches_cert(cert_pem: &[u8], key_pem: &[u8]) -> Result<(), CertError> {
    let cert = parse_der(&pem_to_der(cert_pem)?)?;
    let spki = &cert.tbs_certificate.subject_public_key_info;
    if spki.algorithm.oid != OID_RSA {
        return Err(CertError::NotRsa);
    }
    let cert_key = RsaPublicKey::from_pkcs1_der(spki.subject_public_key.raw_bytes()).map_err(|e| CertError::Parse(e.to_string()))?;
    let key_pem = core::str::from_utf8(key_pem).map_err(|e| CertError::BadKey(e.to_string()))?;
    let key = RsaPrivateKey::from_pkcs8_pem(key_pem)
        .or_else(|_| RsaPrivateKey::from_pkcs1_pem(key_pem))
        .map_err(|e| CertError::BadKey(e.to_string()))?;
    if RsaPublicKey::from(&key) == cert_key {
        Ok(())
    } else {
        Err(CertError::KeyMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decoding_keeps_plus_and_bad_escapes() {
        assert_eq!(percent_decode("a%0Ab+c%2"), b"a\nb+c%2");
        assert_eq!(percent_decode("%41%zz"), b"A%zz");
        assert_eq!(percent_decode("x%4"), b"x%4");
        assert_eq!(percent_decode("%41"), b"A");
    }
}
