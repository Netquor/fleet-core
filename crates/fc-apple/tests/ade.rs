//! Automated Device Enrollment requests: OpenSSL-made messages (tests/fixtures/gen_ade.sh), messages built here for
//! shapes OpenSSL will not write, and the chain check.

use base64::{engine::general_purpose::STANDARD, Engine};
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{CertificateSet, DigestAlgorithmIdentifiers, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos};
use der::asn1::{ObjectIdentifier as Oid, OctetString, SetOfVec};
use der::{Any, Decode, Encode};
use fc_apple::{decode_ade_message, decode_ade_request, verify_chain_to, AdeError, ChainError, SignatureError};
use rsa::pkcs8::DecodePrivateKey;
use rsa::{Pkcs1v15Sign, RsaPrivateKey};
use sha2::{Digest, Sha256};
use spki::AlgorithmIdentifierOwned;
use time::OffsetDateTime;
use x509_cert::attr::Attribute;
use x509_cert::Certificate;

const CHAIN: &str = include_str!("fixtures/ade_chain.b64");
const CHAIN_STREAM: &str = include_str!("fixtures/ade_chain_stream.b64");
const CHAIN_SHA1_NOATTR: &str = include_str!("fixtures/ade_chain_sha1_noattr.b64");
const EC: &str = include_str!("fixtures/ade_ec.b64");
const DETACHED: &str = include_str!("fixtures/rsa_sha256_attrs.b64");
const ROOT: &[u8] = include_bytes!("fixtures/ade_root.pem");
const CA: &[u8] = include_bytes!("fixtures/ade_ca.pem");
const LEAF: &[u8] = include_bytes!("fixtures/ade_leaf.pem");
const OTHER_ROOT: &[u8] = include_bytes!("fixtures/ade_other_root.pem");
const EC_CERT: &[u8] = include_bytes!("fixtures/ade_ec_cert.pem");

fn pem_der(pem: &[u8]) -> Vec<u8> {
    let b64: String = std::str::from_utf8(pem).unwrap().lines().filter(|l| !l.starts_with("-----")).collect();
    STANDARD.decode(b64).unwrap()
}

fn msg(b64: &str) -> Vec<u8> {
    STANDARD.decode(b64.trim()).unwrap()
}

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

fn check_request(r: &fc_domain::AdeRequest) {
    assert_eq!(r.serial, "C02XJ0AAAAAA");
    assert_eq!(r.udid.as_deref(), Some("00008027-001234567890002E"));
    assert_eq!(r.product.as_deref(), Some("iPad8,1"));
    assert_eq!(r.version.as_deref(), Some("21A5248v"));
    assert_eq!(r.imei.as_deref(), Some("12 345678 901234 5"));
    assert_eq!(r.meid.as_deref(), Some("A1000000000000"));
    assert_eq!(r.language.as_deref(), Some("en"));
    assert_eq!(r.supported_languages, ["en", "fr"]);
}

#[test]
fn openssl_messages_decode_and_return_the_signer() {
    for (name, b64) in [("sha256 attrs", CHAIN), ("sha1 no attrs", CHAIN_SHA1_NOATTR)] {
        let (req, signer) = decode_ade_request(&msg(b64)).unwrap_or_else(|e| panic!("{name}: {e}"));
        check_request(&req);
        assert_eq!(signer, pem_der(LEAF), "{name}");
    }
    let (req, signer) = decode_ade_request(&msg(EC)).unwrap();
    check_request(&req);
    assert_eq!(signer, pem_der(EC_CERT));
}

#[test]
fn a_streamed_ber_message_decodes_like_the_der_one() {
    let raw = msg(CHAIN_STREAM);
    assert_eq!(&raw[..2], [0x30, 0x80], "the fixture really has indefinite lengths");
    let streamed = decode_ade_message(&raw).unwrap();
    let plain = decode_ade_message(&msg(CHAIN)).unwrap();
    assert_eq!(streamed.request, plain.request);
    assert_eq!(streamed.signer_der, plain.signer_der);
}

#[test]
fn the_message_returns_its_certificates_for_the_chain_check() {
    let m = decode_ade_message(&msg(CHAIN)).unwrap();
    assert_eq!(m.certificates_der.len(), 2);
    assert!(m.certificates_der.contains(&pem_der(LEAF)) && m.certificates_der.contains(&pem_der(CA)));
    verify_chain_to(&[pem_der(ROOT)], &m.certificates_der, &m.signer_der, now()).unwrap();
}

#[test]
fn chain_validation() {
    let m = decode_ade_message(&msg(CHAIN)).unwrap();
    let (root, ca, leaf) = (pem_der(ROOT), pem_der(CA), pem_der(LEAF));
    // Without the intermediate there is no path.
    assert_eq!(verify_chain_to(std::slice::from_ref(&root), &[], &leaf, now()), Err(ChainError::Untrusted));
    // A root that did not issue anything here.
    assert_eq!(verify_chain_to(&[pem_der(OTHER_ROOT)], &m.certificates_der, &leaf, now()), Err(ChainError::Untrusted));
    // The intermediate alone is not a trust anchor unless the caller says so.
    verify_chain_to(std::slice::from_ref(&ca), &[], &leaf, now()).unwrap();
    // Valid certificates in 2100 are expired.
    let later = OffsetDateTime::from_unix_timestamp(4_102_444_800).unwrap();
    assert_eq!(verify_chain_to(std::slice::from_ref(&root), &m.certificates_der, &leaf, later), Err(ChainError::Expired));
    // And not yet valid in 2000.
    let earlier = OffsetDateTime::from_unix_timestamp(946_684_800).unwrap();
    assert_eq!(verify_chain_to(std::slice::from_ref(&root), &m.certificates_der, &leaf, earlier), Err(ChainError::Expired));
    // A root presented as the leaf is trusted as itself.
    verify_chain_to(std::slice::from_ref(&root), &[], &root, now()).unwrap();
    // A self-signed leaf that is not a root is not trusted.
    assert_eq!(verify_chain_to(std::slice::from_ref(&root), &[], &pem_der(EC_CERT), now()), Err(ChainError::Untrusted));
    assert!(matches!(verify_chain_to(std::slice::from_ref(&root), &[], b"junk", now()), Err(ChainError::Parse(_))));
    assert!(matches!(verify_chain_to(&[b"junk".to_vec()], &[], &leaf, now()), Err(ChainError::Parse(_))));
    // A garbage certificate among the intermediates is ignored.
    let mut inter = m.certificates_der.clone();
    inter.push(b"junk".to_vec());
    verify_chain_to(&[root], &inter, &leaf, now()).unwrap();
}

#[test]
fn a_leaf_signed_by_a_non_ca_is_not_trusted() {
    // The device certificate is not a CA, so it cannot vouch for a certificate. Use it as the "intermediate" for the
    // device CA: the CA's issuer is the root, so this only checks that non-CA certificates are skipped as issuers.
    let (root, leaf) = (pem_der(ROOT), pem_der(LEAF));
    assert_eq!(verify_chain_to(&[root], std::slice::from_ref(&leaf), &leaf, now()), Err(ChainError::Untrusted));
}

#[test]
fn tampered_content_fails() {
    for b64 in [CHAIN, CHAIN_STREAM, CHAIN_SHA1_NOATTR, EC] {
        let mut raw = msg(b64);
        let at = raw.windows(12).position(|w| w == b"C02XJ0AAAAAA").expect("the serial is in the clear");
        raw[at + 5] ^= 0x01;
        assert!(matches!(decode_ade_request(&raw), Err(AdeError::Signature(_))), "tampered content must not verify");
    }
}

#[test]
fn a_tampered_signature_fails() {
    for b64 in [CHAIN, EC] {
        let mut raw = msg(b64);
        let n = raw.len();
        raw[n - 4] ^= 0x01;
        assert!(decode_ade_request(&raw).is_err());
    }
}

#[test]
fn malformed_and_wrong_messages() {
    assert!(matches!(decode_ade_request(b""), Err(AdeError::Empty)));
    assert!(matches!(decode_ade_request(b"not cms"), Err(AdeError::Signature(SignatureError::Malformed(_)))));
    let good = msg(CHAIN);
    for cut in [1, 10, good.len() / 2, good.len() - 1] {
        assert!(decode_ade_request(&good[..cut]).is_err(), "truncated at {cut}");
    }
    let mut trailing = good.clone();
    trailing.push(0);
    // DER with trailing bytes is not a message (the BER path refuses it too).
    assert!(decode_ade_request(&trailing).is_err());
    // A detached signature carries no content to read.
    assert!(matches!(decode_ade_request(&msg(DETACHED)), Err(AdeError::NoContent)));
    // Not SignedData.
    let ci = ContentInfo { content_type: ID_DATA, content: Any::encode_from(&OctetString::new(b"x".to_vec()).unwrap()).unwrap() };
    assert!(matches!(decode_ade_request(&ci.to_der().unwrap()), Err(AdeError::Signature(SignatureError::NotSignedData))));
    // A plist body is not a CMS message either.
    assert!(decode_ade_request(include_bytes!("fixtures/ade_body.plist")).is_err());
}

// ---- messages built here, signed with the push certificate's key ----

const KEY_CERT: &[u8] = include_bytes!("fixtures/push_cert.pem");
const KEY: &str = include_str!("fixtures/push_key_pkcs8.pem");
const ID_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.1");
const SIGNED_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.2");
const CONTENT_TYPE: Oid = Oid::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: Oid = Oid::new_unwrap("1.2.840.113549.1.9.4");
const SHA256: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.1");
const RSA_ENCRYPTION: Oid = Oid::new_unwrap("1.2.840.113549.1.1.1");

fn alg(oid: Oid) -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned { oid, parameters: None }
}

fn attr(oid: Oid, value: Any) -> Attribute {
    Attribute { oid, values: SetOfVec::try_from(vec![value]).unwrap() }
}

/// An attached SignedData over `content`, with signed attributes (content type and digest).
fn attached(content: &[u8]) -> Vec<u8> {
    let c = Certificate::from_der(&pem_der(KEY_CERT)).unwrap();
    let attrs = SetOfVec::try_from(vec![
        attr(CONTENT_TYPE, Any::encode_from(&ID_DATA).unwrap()),
        attr(MESSAGE_DIGEST, Any::encode_from(&OctetString::new(Sha256::digest(content).to_vec()).unwrap()).unwrap()),
    ])
    .unwrap();
    let to_sign = Sha256::digest(attrs.to_der().unwrap());
    let sig = RsaPrivateKey::from_pkcs8_pem(KEY).unwrap().sign(Pkcs1v15Sign::new::<Sha256>(), &to_sign).unwrap();
    let si = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber { issuer: c.tbs_certificate.issuer.clone(), serial_number: c.tbs_certificate.serial_number.clone() }),
        digest_alg: alg(SHA256),
        signed_attrs: Some(attrs),
        signature_algorithm: alg(RSA_ENCRYPTION),
        signature: OctetString::new(sig).unwrap(),
        unsigned_attrs: None,
    };
    let sd = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: DigestAlgorithmIdentifiers::try_from(vec![alg(SHA256)]).unwrap(),
        encap_content_info: EncapsulatedContentInfo { econtent_type: ID_DATA, econtent: Some(Any::encode_from(&OctetString::new(content.to_vec()).unwrap()).unwrap()) },
        certificates: Some(CertificateSet(SetOfVec::try_from(vec![CertificateChoices::Certificate(c)]).unwrap())),
        crls: None,
        signer_infos: SignerInfos(SetOfVec::try_from(vec![si]).unwrap()),
    };
    ContentInfo { content_type: SIGNED_DATA, content: Any::encode_from(&sd).unwrap() }.to_der().unwrap()
}

const MINIMAL: &[u8] = br#"<?xml version="1.0"?><plist version="1.0"><dict><key>SERIAL</key><string>S1</string></dict></plist>"#;

#[test]
fn a_built_message_decodes_and_only_serial_is_required() {
    let (req, signer) = decode_ade_request(&attached(MINIMAL)).unwrap();
    assert_eq!(req.serial, "S1");
    assert_eq!((req.udid, req.product, req.version, req.imei, req.meid, req.language), (None, None, None, None, None, None));
    assert!(req.supported_languages.is_empty());
    assert_eq!(signer, pem_der(KEY_CERT));
}

#[test]
fn a_signed_request_without_a_serial_or_plist_is_refused() {
    let no_serial = br#"<?xml version="1.0"?><plist version="1.0"><dict><key>UDID</key><string>U</string></dict></plist>"#;
    assert!(matches!(decode_ade_request(&attached(no_serial)), Err(AdeError::MissingField("SERIAL"))));
    let empty_serial = br#"<?xml version="1.0"?><plist version="1.0"><dict><key>SERIAL</key><string></string></dict></plist>"#;
    assert!(matches!(decode_ade_request(&attached(empty_serial)), Err(AdeError::MissingField("SERIAL"))));
    assert!(matches!(decode_ade_request(&attached(b"not a plist")), Err(AdeError::Plist(_))));
}

#[test]
fn a_built_message_with_altered_content_fails() {
    let mut raw = attached(MINIMAL);
    let at = raw.windows(2).position(|w| w == b"S1").unwrap();
    raw[at + 1] = b'2';
    assert!(matches!(decode_ade_request(&raw), Err(AdeError::Signature(SignatureError::DigestMismatch))));
}
