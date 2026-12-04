//! Real OpenSSL output (see tests/fixtures/gen.sh): the shape devices send, built by an encoder that is not ours.

use base64::{engine::general_purpose::STANDARD, Engine};
use fc_apple::*;

const BODY: &[u8] = include_bytes!("fixtures/body.bin");
const RSA_CERT: &[u8] = include_bytes!("fixtures/rsa_cert.pem");
const EC_CERT: &[u8] = include_bytes!("fixtures/ec_cert.pem");
const RSA_SHA256_ATTRS: &str = include_str!("fixtures/rsa_sha256_attrs.b64");
const RSA_SHA1_ATTRS: &str = include_str!("fixtures/rsa_sha1_attrs.b64");
const RSA_SHA256_NOATTR: &str = include_str!("fixtures/rsa_sha256_noattr.b64");
const EC_SHA256_ATTRS: &str = include_str!("fixtures/ec_sha256_attrs.b64");
const PUSH_CERT: &[u8] = include_bytes!("fixtures/push_cert.pem");
const PUSH_KEY_PKCS8: &[u8] = include_bytes!("fixtures/push_key_pkcs8.pem");
const PUSH_KEY_PKCS1: &[u8] = include_bytes!("fixtures/push_key_pkcs1.pem");

fn pem_der(pem: &[u8]) -> Vec<u8> {
    let s = std::str::from_utf8(pem).unwrap();
    let b64: String = s.lines().filter(|l| !l.starts_with("-----")).collect();
    STANDARD.decode(b64).unwrap()
}

fn header(s: &str) -> &str {
    s.trim()
}

#[test]
fn openssl_rsa_signatures_verify_and_return_the_signer() {
    let want = pem_der(RSA_CERT);
    for sig in [RSA_SHA256_ATTRS, RSA_SHA1_ATTRS, RSA_SHA256_NOATTR] {
        let der = verify_mdm_signature(header(sig), BODY).expect("verifies");
        assert_eq!(der, want, "the signer certificate comes back as sent");
    }
}

#[test]
fn openssl_ecdsa_p256_signature_verifies() {
    let der = verify_mdm_signature(header(EC_SHA256_ATTRS), BODY).expect("verifies");
    assert_eq!(der, pem_der(EC_CERT));
    assert_eq!(CertInfo::parse(&der).unwrap().subject_cn.as_deref(), Some("ec-device"));
}

#[test]
fn a_tampered_body_fails() {
    for sig in [RSA_SHA256_ATTRS, RSA_SHA1_ATTRS, RSA_SHA256_NOATTR, EC_SHA256_ATTRS] {
        let mut body = BODY.to_vec();
        body[10] ^= 1;
        assert!(verify_mdm_signature(header(sig), &body).is_err());
        assert!(verify_mdm_signature(header(sig), &[]).is_err());
    }
}

#[test]
fn a_tampered_signature_fails() {
    for sig in [RSA_SHA256_ATTRS, RSA_SHA256_NOATTR, EC_SHA256_ATTRS] {
        let mut raw = STANDARD.decode(header(sig)).unwrap();
        // The signature value is the last element of the SignerInfo, which ends the message.
        let n = raw.len();
        raw[n - 5] ^= 0x01;
        let err = verify_mdm_signature(&STANDARD.encode(&raw), BODY).unwrap_err();
        assert!(matches!(err, SignatureError::BadSignature | SignatureError::Malformed(_)), "{err}");
    }
}

#[test]
fn tampered_signed_attributes_fail() {
    // Flip a byte inside the message-digest attribute: the digest then disagrees with the body.
    let mut raw = STANDARD.decode(header(RSA_SHA256_ATTRS)).unwrap();
    let digest = {
        use sha2::{Digest, Sha256};
        Sha256::digest(BODY)
    };
    let at = raw.windows(32).position(|w| w == &digest[..]).expect("digest is in the message");
    raw[at] ^= 1;
    assert!(matches!(verify_mdm_signature(&STANDARD.encode(&raw), BODY), Err(SignatureError::DigestMismatch)));
}

#[test]
fn garbage_headers_fail_cleanly() {
    assert!(matches!(verify_mdm_signature("", BODY), Err(SignatureError::Malformed(_))));
    assert!(matches!(verify_mdm_signature("not base64!!", BODY), Err(SignatureError::Base64(_))));
    assert!(matches!(verify_mdm_signature(&STANDARD.encode(b"hello"), BODY), Err(SignatureError::Malformed(_))));
}

#[test]
fn a_folded_header_still_verifies() {
    let s = header(RSA_SHA256_ATTRS);
    let folded: String = s.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("\r\n ");
    verify_mdm_signature(&folded, BODY).unwrap();
}

#[test]
fn certificate_details() {
    let der = pem_der(RSA_CERT);
    let info = CertInfo::parse(&der).unwrap();
    assert_eq!(info.subject_cn.as_deref(), Some("device"));
    assert!(info.not_after.year() >= 2035);
    assert!(!info.serial.is_empty() && info.serial.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));
    assert_eq!(cert_sha256(&der).len(), 32);
    assert_ne!(cert_sha256(&der), cert_sha256(&pem_der(EC_CERT)));
}

fn escape(pem: &[u8]) -> String {
    let mut out = String::new();
    for b in pem {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(*b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[test]
fn certificates_in_headers() {
    let der = pem_der(RSA_CERT);
    assert_eq!(cert_from_header(&escape(RSA_CERT)).unwrap(), der);
    let rfc9440 = format!(":{}:", STANDARD.encode(&der));
    assert_eq!(cert_from_header(&rfc9440).unwrap(), der);
    assert!(matches!(cert_from_header(""), Err(CertError::Empty)));
    assert!(cert_from_header("::").is_err());
    assert!(cert_from_header(":AAAA:").is_err(), "valid base64 that is not a certificate");
    assert!(cert_from_header(":not base64:").is_err());
    assert!(cert_from_header("hello").is_err());
    assert!(cert_from_header(&escape(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")).is_err());
}

#[test]
fn push_certificate_topic_and_expiry() {
    let (topic, not_after) = push_topic(PUSH_CERT).unwrap();
    assert_eq!(topic, "com.apple.mgmt.External.0a1b2c3d");
    assert!(not_after > time::OffsetDateTime::now_utc() - time::Duration::days(1));
    // A certificate with no UID has no topic.
    assert!(matches!(push_topic(RSA_CERT), Err(CertError::NoTopic)));
    assert!(push_topic(b"junk").is_err());
}

#[test]
fn push_key_matching() {
    key_matches_cert(PUSH_CERT, PUSH_KEY_PKCS8).unwrap();
    key_matches_cert(PUSH_CERT, PUSH_KEY_PKCS1).unwrap();
    // The other certificate's key is a different one: reuse the push key against the device certificate.
    assert!(matches!(key_matches_cert(RSA_CERT, PUSH_KEY_PKCS8), Err(CertError::KeyMismatch)));
    assert!(matches!(key_matches_cert(PUSH_CERT, b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), Err(CertError::BadKey(_))));
    assert!(matches!(key_matches_cert(EC_CERT, PUSH_KEY_PKCS8), Err(CertError::NotRsa)));
}
