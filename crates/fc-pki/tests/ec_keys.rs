//! Certificates for EC device keys, the kind Apple's Secure Enclave makes (P-256 and P-384): the authority (RSA) signs
//! them, and a request signed with ECDSA verifies.

mod common;

use common::*;
use der::{Decode, Encode};
use fc_pki::*;
use rcgen::{CertificateParams, DnType, KeyPair, PublicKeyData};
use time::OffsetDateTime;
use x509_cert::certificate::Certificate;
use x509_cert::ext::pkix::KeyUsage;
use x509_cert::ext::pkix::KeyUsages;

fn csr_for(alg: &'static rcgen::SignatureAlgorithm, cn: &str) -> (KeyPair, Vec<u8>) {
    let key = KeyPair::generate_for(alg).unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, cn);
    let csr = p.serialize_request(&key).unwrap();
    (key, csr.der().to_vec())
}

#[test]
fn p256_and_p384_requests_are_inspected_and_certified() {
    let (id, ca) = test_ca();
    for (alg, want) in [(&rcgen::PKCS_ECDSA_P256_SHA256, KeyAlgorithm::EcdsaP256), (&rcgen::PKCS_ECDSA_P384_SHA384, KeyAlgorithm::EcdsaP384)] {
        let (key, csr) = csr_for(alg, "ec-device");
        let info = inspect_csr(&csr).unwrap();
        assert_eq!((info.key_algorithm, info.common_name.as_deref()), (want, Some("ec-device")));
        assert_eq!(info.public_key_info_der, key.subject_public_key_info());
        let cert = issue_from_csr(ca, &csr, &IssueParams::valid_for_days(OffsetDateTime::now_utc(), 30)).unwrap();
        issued_by(&id.cert_der, &cert.cert_der, OffsetDateTime::now_utc()).unwrap();
        let c = Certificate::from_der(&cert.cert_der).unwrap();
        assert_eq!(c.tbs_certificate.subject_public_key_info.to_der().unwrap(), key.subject_public_key_info(), "the certificate carries the device's key");
        // An EC key signs; it is never encrypted to.
        let ku = c.tbs_certificate.extensions.unwrap().into_iter().find(|e| e.extn_id == oid("2.5.29.15")).unwrap();
        let ku = KeyUsage::from_der(ku.extn_value.as_bytes()).unwrap();
        assert!(ku.0.contains(KeyUsages::DigitalSignature) && !ku.0.contains(KeyUsages::KeyEncipherment));
    }
}

#[test]
fn a_request_with_a_bad_signature_is_refused() {
    let (key, mut csr) = csr_for(&rcgen::PKCS_ECDSA_P256_SHA256, "x");
    let n = csr.len();
    csr[n - 3] ^= 0xff;
    assert!(matches!(inspect_csr(&csr), Err(IssueError::BadCsrSignature)));
    drop(key);
}
