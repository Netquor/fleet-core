//! Apple Managed Device Attestation as ACME's `device-attest-01` challenge carries it.
//!
//! The device answers the challenge with `{"attObj": <base64url>}`. The attestation object is CBOR in the WebAuthn
//! attestation-object shape, with Apple's format: `{"fmt": "apple", "attStmt": {"x5c": [leaf, intermediate]}}` (and an
//! `authData` the ACME draft says to leave out; if present it is ignored). The leaf certificate holds the attested public
//! key and, in Apple's own extensions, what Apple's attestation servers say about the device.
//!
//! Checked, in Apple's order ("Validating a Managed Device Attestation"): the chain from the leaf to a root the caller
//! trusts; the freshness code in the leaf equals the SHA-256 of the challenge `token`; the leaf's key is an EC key (P-256
//! or P-384, the Secure Enclave's). Returned: that key and the device's properties. Whether the key is the one in the CSR,
//! and whether the serial number and UDID are the expected ones, is the caller's: it has the order.
//!
//! What no real device confirmed is listed in `ACME-NOTES.md`.

use crate::algs::*;
use crate::x509util::{parse_cert, unix_secs};
use der::{Decode, Encode};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use x509_cert::ext::pkix::BasicConstraints;
use x509_cert::Certificate;

/// Apple Enterprise Attestation Root CA (P-384, valid 2022-02-16 to 2047-02-20), fetched from
/// `https://www.apple.com/certificateauthority/Apple_Enterprise_Attestation_Root_CA.pem` on 2026-12-04. SHA-256 of its
/// DER: `CCF59EF8FCB3017D97F8B5FA6FA90E7A3F9283F76B55AC6CF6EDA8B8B949F05B`.
pub const APPLE_ENTERPRISE_ATTESTATION_ROOT_PEM: &str = include_str!("apple_enterprise_attestation_root.pem");

/// Apple's attestation extensions (Apple Platform Security, "Managed Device Attestation"). Their values are the raw bytes
/// of the extension (text for strings, the 32-byte hash for the freshness code), which is how Apple's attestation
/// servers write them as far as can be told; a value wrapped in a DER string or octet string is accepted too.
pub const OID_SERIAL_NUMBER: &str = "1.2.840.113635.100.8.9.1";
pub const OID_UDID: &str = "1.2.840.113635.100.8.9.2";
pub const OID_SOFTWARE_UPDATE_DEVICE_ID: &str = "1.2.840.113635.100.8.9.4";
pub const OID_OS_VERSION: &str = "1.2.840.113635.100.8.10.1";
pub const OID_SEPOS_VERSION: &str = "1.2.840.113635.100.8.10.2";
pub const OID_LLB_VERSION: &str = "1.2.840.113635.100.8.10.3";
pub const OID_FRESHNESS_CODE: &str = "1.2.840.113635.100.8.11.1";
pub const OID_SIP_STATUS: &str = "1.2.840.113635.100.8.13.1";
pub const OID_SECURE_BOOT: &str = "1.2.840.113635.100.8.13.2";
pub const OID_THIRD_PARTY_KEXTS: &str = "1.2.840.113635.100.8.13.3";

/// The properties the leaf carries, by the name they are reported under.
const PROPERTIES: [(&str, &str); 9] = [
    (OID_SERIAL_NUMBER, "serial_number"),
    (OID_UDID, "udid"),
    (OID_SOFTWARE_UPDATE_DEVICE_ID, "software_update_device_id"),
    (OID_OS_VERSION, "os_version"),
    (OID_SEPOS_VERSION, "sepos_version"),
    (OID_LLB_VERSION, "llb_version"),
    (OID_SIP_STATUS, "sip_status"),
    (OID_SECURE_BOOT, "secure_boot"),
    (OID_THIRD_PARTY_KEXTS, "third_party_kexts"),
];

/// The most certificates an attestation statement may carry, and the longest chain walked.
const MAX_CHAIN: usize = 5;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AttestError {
    #[error("the attestation object is malformed: {0}")]
    Malformed(String),
    #[error("the attestation format {0:?} is not supported (only \"apple\")")]
    UnsupportedFormat(String),
    #[error("the attestation certificate does not chain to a trusted root")]
    Untrusted,
    #[error("a certificate in the attestation chain is not valid now")]
    Expired,
    #[error("the attestation has no freshness code")]
    NoFreshness,
    #[error("the freshness code is not the hash of this challenge's token")]
    FreshnessMismatch,
    #[error("the attested key is not an EC key on P-256 or P-384")]
    BadKey,
}

/// What a verified attestation says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attested {
    /// The attested public key, a DER SubjectPublicKeyInfo: what the CSR's key must equal.
    pub public_key_spki_der: Vec<u8>,
    /// Apple's serial number of the device; absent under User Enrollment.
    pub serial_number: Option<String>,
    /// Absent under User Enrollment.
    pub udid: Option<String>,
    /// Every property the leaf carried, by name (`serial_number`, `udid`, `sepos_version`, `os_version`, `llb_version`,
    /// `sip_status`, `secure_boot`, `third_party_kexts`, `software_update_device_id`). Values that are not text are
    /// shown as `hex:...`.
    pub properties: BTreeMap<String, String>,
    /// SHA-256 of the leaf certificate's DER.
    pub leaf_sha256: [u8; 32],
}

/// The base64url `attObj` decoded to its parts: the leaf and the other certificates, DER.
pub(crate) fn decode_object(att_obj: &[u8]) -> Result<(Vec<u8>, Vec<Vec<u8>>), AttestError> {
    use ciborium::value::Value;
    let bad = |s: &str| AttestError::Malformed(s.to_owned());
    let v: Value = ciborium::de::from_reader(att_obj).map_err(|e| AttestError::Malformed(format!("not CBOR: {e}")))?;
    let Value::Map(entries) = v else { return Err(bad("not a map")) };
    let get = |name: &str| entries.iter().find(|(k, _)| matches!(k, Value::Text(t) if t == name)).map(|(_, v)| v);
    match get("fmt") {
        Some(Value::Text(f)) if f == "apple" => {}
        Some(Value::Text(f)) => return Err(AttestError::UnsupportedFormat(f.chars().take(32).collect())),
        _ => return Err(bad("no fmt")),
    }
    let Some(Value::Map(stmt)) = get("attStmt") else { return Err(bad("no attStmt")) };
    let Some(Value::Array(x5c)) = stmt.iter().find(|(k, _)| matches!(k, Value::Text(t) if t == "x5c")).map(|(_, v)| v) else {
        return Err(bad("no x5c"));
    };
    if x5c.is_empty() || x5c.len() > MAX_CHAIN {
        return Err(bad("x5c holds one to five certificates"));
    }
    let mut certs = x5c.iter().map(|c| if let Value::Bytes(b) = c { Ok(b.clone()) } else { Err(bad("x5c holds byte strings")) });
    let leaf = certs.next().ok_or_else(|| bad("empty x5c"))??;
    Ok((leaf, certs.collect::<Result<_, _>>()?))
}

fn valid_at(c: &Certificate, t: i64) -> bool {
    let v = &c.tbs_certificate.validity;
    unix_secs(&v.not_before) <= t && t <= unix_secs(&v.not_after)
}

fn is_ca(c: &Certificate) -> bool {
    c.tbs_certificate
        .extensions
        .as_deref()
        .and_then(|e| e.iter().find(|e| e.extn_id == OID_BASIC_CONSTRAINTS))
        .and_then(|e| BasicConstraints::from_der(e.extn_value.as_bytes()).ok())
        .is_some_and(|b| b.ca)
}

/// Whether `cert` carries a valid signature by `issuer`'s key (the name match is the caller's).
fn signed_by(cert: &Certificate, issuer: &Certificate) -> bool {
    let Some((family, hash)) = resolve_sig_alg(cert.signature_algorithm.oid, None) else { return false };
    let (Ok(tbs), Some(sig)) = (cert.tbs_certificate.to_der(), cert.signature.as_bytes()) else { return false };
    verify_signature(&issuer.tbs_certificate.subject_public_key_info, family, hash, &tbs, sig).is_ok()
}

/// Walks from `cert` to one of `roots` through `others`: each link is signed by the next, named by it, valid at `now`,
/// and every issuer is a CA. Returns why not when it fails: `Expired` when a link that would have worked is out of date.
fn chain_to_root(cert: &Certificate, others: &[Certificate], roots: &[Certificate], now: i64, depth: usize) -> Result<(), AttestError> {
    if depth >= MAX_CHAIN {
        return Err(AttestError::Untrusted);
    }
    if !valid_at(cert, now) {
        return Err(AttestError::Expired);
    }
    let mut failure = AttestError::Untrusted;
    let issuer = &cert.tbs_certificate.issuer;
    for root in roots.iter().filter(|r| &r.tbs_certificate.subject == issuer && signed_by(cert, r)) {
        if valid_at(root, now) {
            return Ok(());
        }
        failure = AttestError::Expired;
    }
    for inter in others.iter().filter(|c| &c.tbs_certificate.subject == issuer && *c != cert && is_ca(c) && signed_by(cert, c)) {
        match chain_to_root(inter, others, roots, now, depth + 1) {
            Ok(()) => return Ok(()),
            Err(AttestError::Expired) => failure = AttestError::Expired,
            Err(_) => {}
        }
    }
    Err(failure)
}

/// An Apple extension's value as bytes: the extension's own bytes, unless they are exactly one DER string, octet string
/// or integer, in which case that value.
fn unwrap_value(v: &[u8]) -> &[u8] {
    if let [tag, len, rest @ ..] = v {
        // Short-form lengths only: every value Apple writes is far under 128 bytes.
        if matches!(tag, 0x04 | 0x0c | 0x13 | 0x16 | 0x02) && usize::from(*len) == rest.len() && *len < 0x80 {
            return rest;
        }
    }
    v
}

fn show(v: &[u8]) -> String {
    match std::str::from_utf8(v) {
        Ok(t) if !t.is_empty() && t.chars().all(|c| !c.is_control()) => t.to_owned(),
        _ => format!("hex:{}", v.iter().map(|b| format!("{b:02x}")).collect::<String>()),
    }
}

/// Verifies an attestation object for the challenge whose `token` is given.
///
/// `roots_der` are the certificates the chain must end at (Apple's root, or the test root a setting names); `now` is the
/// time chain validity is judged at.
pub fn verify_attestation(att_obj: &[u8], token: &str, roots_der: &[Vec<u8>], now: OffsetDateTime) -> Result<Attested, AttestError> {
    let (leaf_der, others_der) = decode_object(att_obj)?;
    let leaf = parse_cert(&leaf_der).map_err(|e| AttestError::Malformed(format!("the leaf certificate: {e}")))?;
    // A certificate in the statement that does not parse is not usable as an intermediate; it is not an error.
    let others: Vec<Certificate> = others_der.iter().filter_map(|d| Certificate::from_der(d).ok()).collect();
    let roots: Vec<Certificate> = roots_der.iter().filter_map(|d| Certificate::from_der(d).ok()).collect();
    if roots.is_empty() {
        return Err(AttestError::Untrusted);
    }
    chain_to_root(&leaf, &others, &roots, now.unix_timestamp(), 0)?;

    let spki = &leaf.tbs_certificate.subject_public_key_info;
    if ec_curve(spki).is_none() {
        return Err(AttestError::BadKey);
    }
    let mut properties = BTreeMap::new();
    let mut freshness = None;
    for ext in leaf.tbs_certificate.extensions.as_deref().unwrap_or_default() {
        let oid = ext.extn_id.to_string();
        let value = unwrap_value(ext.extn_value.as_bytes());
        if oid == OID_FRESHNESS_CODE {
            freshness = Some(value);
        } else if let Some((_, name)) = PROPERTIES.iter().find(|(o, _)| *o == oid) {
            properties.insert((*name).to_owned(), show(value));
        }
    }
    let freshness = freshness.ok_or(AttestError::NoFreshness)?;
    // Apple: "the freshness code is the SHA-256 hash of the token from the device-attest-01 challenge".
    let expected = Sha256::digest(token.as_bytes());
    if !constant_time_eq(freshness, &expected) {
        return Err(AttestError::FreshnessMismatch);
    }
    Ok(Attested {
        public_key_spki_der: spki.to_der().map_err(|e| AttestError::Malformed(e.to_string()))?,
        serial_number: properties.get("serial_number").cloned(),
        udid: properties.get("udid").cloned(),
        properties,
        leaf_sha256: Sha256::digest(&leaf_der).into(),
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The roots in a block of PEM text, as DER. Text that is not a certificate is skipped, never trusted.
pub fn pem_certificates(text: &str) -> Vec<Vec<u8>> {
    use base64::Engine;
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let Some(end) = after.find(END) else { break };
        let body: String = after[..end].chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(body) {
            out.push(der);
        }
        rest = &after[end + END.len()..];
    }
    out
}

/// Apple's Enterprise Attestation Root CA, as DER.
pub fn apple_attestation_roots() -> Vec<Vec<u8>> {
    pem_certificates(APPLE_ENTERPRISE_ATTESTATION_ROOT_PEM)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_root_is_apples() {
        let roots = apple_attestation_roots();
        assert_eq!(roots.len(), 1);
        let cert = Certificate::from_der(&roots[0]).unwrap();
        assert!(cert.tbs_certificate.subject.to_string().contains("CN=Apple Enterprise Attestation Root CA"));
        assert_eq!(cert.tbs_certificate.subject, cert.tbs_certificate.issuer);
        assert_eq!(ec_curve(&cert.tbs_certificate.subject_public_key_info), Some(Curve::P384));
        let fp: String = Sha256::digest(&roots[0]).iter().map(|b| format!("{b:02X}")).collect();
        assert_eq!(fp, "CCF59EF8FCB3017D97F8B5FA6FA90E7A3F9283F76B55AC6CF6EDA8B8B949F05B");
        // It is a root: it verifies its own signature.
        assert!(signed_by(&cert, &cert));
    }

    #[test]
    fn extension_values_are_raw_or_one_der_string() {
        assert_eq!(unwrap_value(b"C02XYZ"), b"C02XYZ");
        assert_eq!(unwrap_value(&[0x0c, 3, b'a', b'b', b'c']), b"abc");
        assert_eq!(unwrap_value(&[0x04, 2, 1, 2]), &[1, 2]);
        // A length that does not match is not a wrapper.
        assert_eq!(unwrap_value(&[0x0c, 9, b'a']), &[0x0c, 9, b'a']);
        assert_eq!(show(b"17.2"), "17.2");
        assert_eq!(show(&[0xff, 0x00]), "hex:ff00");
    }

    #[test]
    fn what_is_not_an_attestation() {
        let not_cbor = decode_object(b"\xff\xff");
        assert!(matches!(not_cbor, Err(AttestError::Malformed(_))));
        let mut other = Vec::new();
        ciborium::ser::into_writer(&ciborium::value::Value::Map(vec![(ciborium::value::Value::Text("fmt".into()), ciborium::value::Value::Text("packed".into()))]), &mut other).unwrap();
        assert_eq!(decode_object(&other), Err(AttestError::UnsupportedFormat("packed".into())));
        assert!(matches!(verify_attestation(&other, "t", &[], OffsetDateTime::now_utc()), Err(AttestError::UnsupportedFormat(_))));
    }
}
