//! `Mdm-Signature` from a device whose identity key is an EC key (an ACME identity: Apple's hardware-bound keys are
//! ECDSA P-256 or P-384), signed with ECDSA, with and without signed attributes.

use base64::{engine::general_purpose::STANDARD, Engine};
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{CertificateSet, DigestAlgorithmIdentifiers, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos};
use der::asn1::{ObjectIdentifier as Oid, OctetString, SetOfVec};
use der::{Any, Decode, Encode};
use fc_apple::{verify_chain_to, verify_mdm_signature, verify_mdm_signer, SignatureError};
use rcgen::{CertificateParams, DnType, KeyPair, SigningKey};
use sha2::{Digest, Sha256, Sha384};
use spki::AlgorithmIdentifierOwned;
use x509_cert::attr::Attribute;
use x509_cert::Certificate;

const BODY: &[u8] = b"<plist>an EC device</plist>";
const ID_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.1");
const SIGNED_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.2");
const CONTENT_TYPE: Oid = Oid::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: Oid = Oid::new_unwrap("1.2.840.113549.1.9.4");
const SHA256: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.1");
const SHA384: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.2");
const ECDSA_SHA256: Oid = Oid::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_SHA384: Oid = Oid::new_unwrap("1.2.840.10045.4.3.3");
const EC_PUBLIC_KEY: Oid = Oid::new_unwrap("1.2.840.10045.2.1");

fn alg(oid: Oid) -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned { oid, parameters: None }
}

fn attr(oid: Oid, value: Any) -> Attribute {
    Attribute { oid, values: SetOfVec::try_from(vec![value]).unwrap() }
}

/// A self-signed certificate for `key`, the way a test makes a device identity.
fn identity(key: &KeyPair) -> Certificate {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, "ec-device");
    Certificate::from_der(p.self_signed(key).unwrap().der()).unwrap()
}

/// `digest` is SHA256 or SHA384; `sig_alg` the signature OID written in the SignerInfo (`ecdsa-with-SHA*` or the bare key OID).
fn sign(key: &KeyPair, cert: &Certificate, digest: Oid, sig_alg: Oid, attrs: bool, body: &[u8]) -> String {
    let h = |d: &[u8]| if digest == SHA384 { Sha384::digest(d).to_vec() } else { Sha256::digest(d).to_vec() };
    let signed_attrs = attrs.then(|| {
        SetOfVec::try_from(vec![attr(CONTENT_TYPE, Any::encode_from(&ID_DATA).unwrap()), attr(MESSAGE_DIGEST, Any::encode_from(&OctetString::new(h(body)).unwrap()).unwrap())]).unwrap()
    });
    // rcgen hashes with the algorithm of the key (SHA-256 for P-256, SHA-384 for P-384) and writes a DER signature.
    let to_sign = match &signed_attrs {
        Some(a) => a.to_der().unwrap(),
        None => body.to_vec(),
    };
    let signature = key.sign(&to_sign).unwrap();
    let si = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber { issuer: cert.tbs_certificate.issuer.clone(), serial_number: cert.tbs_certificate.serial_number.clone() }),
        digest_alg: alg(digest),
        signed_attrs,
        signature_algorithm: alg(sig_alg),
        signature: OctetString::new(signature).unwrap(),
        unsigned_attrs: None,
    };
    let sd = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: DigestAlgorithmIdentifiers::try_from(vec![alg(digest)]).unwrap(),
        encap_content_info: EncapsulatedContentInfo { econtent_type: ID_DATA, econtent: None },
        certificates: Some(CertificateSet(SetOfVec::try_from(vec![CertificateChoices::Certificate(cert.clone())]).unwrap())),
        crls: None,
        signer_infos: SignerInfos(SetOfVec::try_from(vec![si]).unwrap()),
    };
    STANDARD.encode(ContentInfo { content_type: SIGNED_DATA, content: Any::encode_from(&sd).unwrap() }.to_der().unwrap())
}

#[test]
fn p256_and_p384_signers_verify_with_and_without_signed_attributes() {
    for (key_alg, digest, named) in [(&rcgen::PKCS_ECDSA_P256_SHA256, SHA256, ECDSA_SHA256), (&rcgen::PKCS_ECDSA_P384_SHA384, SHA384, ECDSA_SHA384)] {
        let key = KeyPair::generate_for(key_alg).unwrap();
        let cert = identity(&key);
        assert_eq!(cert.tbs_certificate.subject_public_key_info.algorithm.oid, EC_PUBLIC_KEY);
        for sig_alg in [named, EC_PUBLIC_KEY] {
            for attrs in [false, true] {
                let h = sign(&key, &cert, digest, sig_alg, attrs, BODY);
                assert_eq!(verify_mdm_signature(&h, BODY).unwrap_or_else(|e| panic!("{key_alg:?} {sig_alg} attrs={attrs}: {e}")), cert.to_der().unwrap());
                let who = verify_mdm_signer(&h, BODY).unwrap();
                assert!(who.subject.contains("ec-device"), "{}", who.subject);
                assert!(matches!(verify_mdm_signature(&h, b"another body"), Err(SignatureError::DigestMismatch | SignatureError::BadSignature)));
            }
        }
    }
}

#[test]
fn another_devices_key_does_not_verify() {
    let (a, b) = (KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap(), KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap());
    let cert_a = identity(&a);
    // Signed by b, but carrying a's certificate.
    let h = sign(&b, &cert_a, SHA256, ECDSA_SHA256, true, BODY);
    assert!(matches!(verify_mdm_signature(&h, BODY), Err(SignatureError::BadSignature)));
}

#[test]
fn a_p384_certificate_chain_verifies() {
    // The chain check (used for Apple Business requests) reads P-384 issuers too.
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.distinguished_name.push(DnType::CommonName, "Test P-384 root");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, "leaf");
    let leaf = p.signed_by(&leaf_key, &issuer).unwrap();
    verify_chain_to(&[ca.der().to_vec()], &[], leaf.der(), time::OffsetDateTime::now_utc()).unwrap();
    let other = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let mut op = CertificateParams::new(Vec::<String>::new()).unwrap();
    op.distinguished_name.push(DnType::CommonName, "Test P-384 root");
    let other_root = op.self_signed(&other).unwrap();
    assert!(verify_chain_to(&[other_root.der().to_vec()], &[], leaf.der(), time::OffsetDateTime::now_utc()).is_err());
}
