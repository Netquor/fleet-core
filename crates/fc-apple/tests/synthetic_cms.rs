//! SignedData built here, signed with the fixture RSA key, to reach shapes OpenSSL will not write: other digests,
//! other algorithm OIDs, and signed attributes that lie.

use base64::{engine::general_purpose::STANDARD, Engine};
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{CertificateSet, DigestAlgorithmIdentifiers, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos};
use der::asn1::{ObjectIdentifier as Oid, OctetString, SetOfVec};
use der::{Any, Decode, Encode};
use fc_apple::{verify_mdm_signature, SignatureError};
use rsa::pkcs8::DecodePrivateKey;
use rsa::{Pkcs1v15Sign, RsaPrivateKey};
use sha2::{Digest, Sha256, Sha384};
use spki::AlgorithmIdentifierOwned;
use x509_cert::attr::Attribute;
use x509_cert::Certificate;

const CERT: &[u8] = include_bytes!("fixtures/push_cert.pem");
const KEY: &str = include_str!("fixtures/push_key_pkcs8.pem");
const BODY: &[u8] = b"<plist>check-in</plist>";

const ID_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.1");
const SIGNED_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.2");
const CONTENT_TYPE: Oid = Oid::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: Oid = Oid::new_unwrap("1.2.840.113549.1.9.4");
const SHA256: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.1");
const SHA384: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.2");
const RSA_ENCRYPTION: Oid = Oid::new_unwrap("1.2.840.113549.1.1.1");
const SHA256_WITH_RSA: Oid = Oid::new_unwrap("1.2.840.113549.1.1.11");
const SHA1_WITH_RSA: Oid = Oid::new_unwrap("1.2.840.113549.1.1.5");
const RSA_PSS: Oid = Oid::new_unwrap("1.2.840.113549.1.1.10");

fn cert() -> Certificate {
    let b64: String = std::str::from_utf8(CERT).unwrap().lines().filter(|l| !l.starts_with("-----")).collect();
    Certificate::from_der(&STANDARD.decode(b64).unwrap()).unwrap()
}

fn alg(oid: Oid) -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned { oid, parameters: None }
}

fn attr(oid: Oid, value: Any) -> Attribute {
    Attribute { oid, values: SetOfVec::try_from(vec![value]).unwrap() }
}

struct Knobs {
    digest: Oid,
    sig_alg: Oid,
    attrs: Option<Vec<Attribute>>,
    /// Sign these bytes instead of what the rules say (to prove the verifier checks the right thing).
    body_digest_attr: Option<Vec<u8>>,
}

fn sha(oid: Oid, data: &[u8]) -> Vec<u8> {
    if oid == SHA384 {
        Sha384::digest(data).to_vec()
    } else {
        Sha256::digest(data).to_vec()
    }
}

fn sign_with(oid: Oid, hash: &[u8]) -> Vec<u8> {
    let key = RsaPrivateKey::from_pkcs8_pem(KEY).unwrap();
    let scheme = if oid == SHA384 { Pkcs1v15Sign::new::<Sha384>() } else { Pkcs1v15Sign::new::<Sha256>() };
    key.sign(scheme, hash).unwrap()
}

fn build(k: Knobs) -> String {
    let c = cert();
    let signed_attrs = k.attrs.map(|mut extra| {
        let md = k.body_digest_attr.unwrap_or_else(|| sha(k.digest, BODY));
        let mut v = vec![attr(MESSAGE_DIGEST, Any::encode_from(&OctetString::new(md).unwrap()).unwrap())];
        v.append(&mut extra);
        SetOfVec::try_from(v).unwrap()
    });
    let to_sign = match &signed_attrs {
        Some(a) => sha(k.digest, &a.to_der().unwrap()),
        None => sha(k.digest, BODY),
    };
    let si = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber { issuer: c.tbs_certificate.issuer.clone(), serial_number: c.tbs_certificate.serial_number.clone() }),
        digest_alg: alg(k.digest),
        signed_attrs,
        signature_algorithm: alg(k.sig_alg),
        signature: OctetString::new(sign_with(k.digest, &to_sign)).unwrap(),
        unsigned_attrs: None,
    };
    let sd = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: DigestAlgorithmIdentifiers::try_from(vec![alg(k.digest)]).unwrap(),
        encap_content_info: EncapsulatedContentInfo { econtent_type: ID_DATA, econtent: None },
        certificates: Some(CertificateSet(SetOfVec::try_from(vec![CertificateChoices::Certificate(c)]).unwrap())),
        crls: None,
        signer_infos: SignerInfos(SetOfVec::try_from(vec![si]).unwrap()),
    };
    let ci = ContentInfo { content_type: SIGNED_DATA, content: Any::encode_from(&sd).unwrap() };
    STANDARD.encode(ci.to_der().unwrap())
}

fn plain(digest: Oid, sig_alg: Oid, attrs: bool) -> Knobs {
    Knobs { digest, sig_alg, attrs: attrs.then(Vec::new), body_digest_attr: None }
}

#[test]
fn with_and_without_signed_attributes() {
    for digest in [SHA256, SHA384] {
        for sig_alg in [RSA_ENCRYPTION, SHA256_WITH_RSA] {
            if digest == SHA384 && sig_alg == SHA256_WITH_RSA {
                continue;
            }
            for attrs in [false, true] {
                let h = build(plain(digest, sig_alg, attrs));
                let der = verify_mdm_signature(&h, BODY).unwrap_or_else(|e| panic!("{digest} {sig_alg} attrs={attrs}: {e}"));
                assert_eq!(der, cert().to_der().unwrap());
                assert!(verify_mdm_signature(&h, b"other body").is_err());
            }
        }
    }
}

#[test]
fn a_content_type_attribute_must_agree() {
    let ok = Knobs { attrs: Some(vec![attr(CONTENT_TYPE, Any::encode_from(&ID_DATA).unwrap())]), ..plain(SHA256, RSA_ENCRYPTION, true) };
    verify_mdm_signature(&build(ok), BODY).unwrap();
    let bad = Knobs { attrs: Some(vec![attr(CONTENT_TYPE, Any::encode_from(&SIGNED_DATA).unwrap())]), ..plain(SHA256, RSA_ENCRYPTION, true) };
    assert!(matches!(verify_mdm_signature(&build(bad), BODY), Err(SignatureError::AttributeMismatch(_))));
}

#[test]
fn a_lying_message_digest_fails_even_though_the_signature_is_valid() {
    let k = Knobs { body_digest_attr: Some(sha(SHA256, b"something else")), ..plain(SHA256, RSA_ENCRYPTION, true) };
    assert!(matches!(verify_mdm_signature(&build(k), BODY), Err(SignatureError::DigestMismatch)));
}

#[test]
fn unsupported_and_inconsistent_algorithms_are_refused() {
    assert!(matches!(verify_mdm_signature(&build(plain(SHA256, RSA_PSS, false)), BODY), Err(SignatureError::Unsupported(_))));
    assert!(matches!(verify_mdm_signature(&build(plain(SHA256, SHA1_WITH_RSA, false)), BODY), Err(SignatureError::Unsupported(_))));
}

#[test]
fn not_signed_data_and_no_certificate() {
    let ci = ContentInfo { content_type: ID_DATA, content: Any::encode_from(&OctetString::new(b"x".to_vec()).unwrap()).unwrap() };
    assert!(matches!(verify_mdm_signature(&STANDARD.encode(ci.to_der().unwrap()), BODY), Err(SignatureError::NotSignedData)));

    // Remove the certificate from a valid message: the signer cannot be found.
    let h = build(plain(SHA256, RSA_ENCRYPTION, true));
    let ci = ContentInfo::from_der(&STANDARD.decode(h).unwrap()).unwrap();
    let mut sd: SignedData = ci.content.decode_as().unwrap();
    sd.certificates = None;
    let ci = ContentInfo { content_type: SIGNED_DATA, content: Any::encode_from(&sd).unwrap() };
    assert!(matches!(verify_mdm_signature(&STANDARD.encode(ci.to_der().unwrap()), BODY), Err(SignatureError::SignerNotFound)));
}

/// A real Mac (and `openssl cms -sign -stream`) writes BER: indefinite lengths, a constructed OCTET STRING. That is
/// valid CMS and invalid DER, so the strict read must fall back to the BER rewrite instead of refusing the device.
/// The fixture is the OpenSSL `-stream` message over `ade_body.plist`, signed by the ADE leaf.
#[test]
fn a_ber_indefinite_length_signature_verifies() {
    let header = include_str!("fixtures/ade_chain_stream.b64").trim();
    let body = include_bytes!("fixtures/ade_body.plist");
    // The bytes really are indefinite-length: the outer SEQUENCE's length octet is 0x80.
    let raw = STANDARD.decode(header).unwrap();
    assert_eq!(raw[1], 0x80, "the fixture must be BER, not DER");

    let signer = verify_mdm_signature(header, body).expect("a BER Mdm-Signature must verify");
    let leaf: String = std::str::from_utf8(include_bytes!("fixtures/ade_leaf.pem"))
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    assert_eq!(signer, STANDARD.decode(leaf).unwrap());
}
