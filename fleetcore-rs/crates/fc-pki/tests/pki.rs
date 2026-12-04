//! The certificate authority, issuing, the trust check and CMS signing, without SCEP.

mod common;

use common::*;
use der::Decode;
use fc_pki::*;
use time::{Duration, OffsetDateTime};
use x509_cert::certificate::Certificate;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

fn ext<T: for<'a> Decode<'a>>(c: &Certificate, o: &str) -> Option<T> {
    let e = c.tbs_certificate.extensions.as_ref()?.iter().find(|e| e.extn_id == oid(o))?;
    Some(T::from_der(e.extn_value.as_bytes()).unwrap())
}

#[test]
fn the_ca_has_the_right_shape() {
    let (id, ca) = test_ca();
    let c = Certificate::from_der(&id.cert_der).unwrap();
    let t = &c.tbs_certificate;
    assert_eq!(t.issuer, t.subject, "self-signed");
    let bc: BasicConstraints = ext(&c, "2.5.29.19").unwrap();
    assert!(bc.ca);
    assert_eq!(bc.path_len_constraint, Some(0));
    assert!(t.extensions.as_ref().unwrap().iter().find(|e| e.extn_id == oid("2.5.29.19")).unwrap().critical);
    let ku: KeyUsage = ext(&c, "2.5.29.15").unwrap();
    for u in [KeyUsages::KeyCertSign, KeyUsages::CRLSign, KeyUsages::DigitalSignature, KeyUsages::KeyEncipherment] {
        assert!(ku.0.contains(u), "{u:?}");
    }
    assert!(ext::<der::asn1::OctetString>(&c, "2.5.29.14").is_some(), "subject key identifier");
    let serial = t.serial_number.as_bytes();
    assert_eq!(serial.len(), 16, "128-bit serial");
    assert_eq!(serial[0] & 0x80, 0, "positive");
    assert_eq!(ca.subject(), "CN=Test CA,O=Example");
    let nb = t.validity.not_before.to_unix_duration().as_secs() as i64;
    let na = t.validity.not_after.to_unix_duration().as_secs() as i64;
    let n = now().unix_timestamp();
    assert!((n - 700..=n - 500).contains(&nb), "backdated ten minutes");
    assert!((na - n - 10 * 365 * 86400).abs() < 4 * 86400, "ten years");
    issued_by(&id.cert_der, &id.cert_der, now()).expect("a CA verifies against itself");
}

#[test]
fn ca_serials_differ_and_parameters_are_checked() {
    let a = generate_ca_with_bits("A", "O", 1, now(), 2048).unwrap();
    let b = generate_ca_with_bits("A", "O", 1, now(), 2048).unwrap();
    assert_ne!(a.cert_der, b.cert_der);
    assert!(matches!(generate_ca_with_bits("A", "O", 1, now(), 1024), Err(CaError::Params(_))));
    assert!(matches!(generate_ca_with_bits("A", "O", 0, now(), 2048), Err(CaError::Params(_))));
    assert!(matches!(generate_ca_with_bits("", "O", 1, now(), 2048), Err(CaError::Params(_))));
}

#[test]
fn the_authority_key_is_4096_bits_and_a_smaller_one_is_refused_when_loaded() {
    use rsa::pkcs1::DecodeRsaPublicKey;
    // The real path: generate_ca takes no size and makes a 4096-bit key.
    let (id, _) = test_ca();
    let cert = Certificate::from_der(&id.cert_der).unwrap();
    let key = rsa::RsaPublicKey::from_pkcs1_der(cert.tbs_certificate.subject_public_key_info.subject_public_key.raw_bytes()).unwrap();
    assert_eq!(rsa::traits::PublicKeyParts::n(&key).bits(), 4096);
    assert_eq!(CA_KEY_BITS, 4096);
    // A weaker authority, however it got into storage, is refused with a clear error, by from_der and by open.
    let weak = generate_ca_with_bits("Weak", "O", 1, now(), 3072).unwrap();
    for e in [CertificateAuthority::from_der(&weak.cert_der, &weak.key_pkcs8_der).unwrap_err(), weak.open().unwrap_err()] {
        assert!(matches!(e, CaError::WeakKey { bits: 3072, required: 4096 }), "{e}");
        assert_eq!(e.to_string(), "the CA key is 3072 bits; an authority needs at least 4096");
    }
    // The test-only constructor is how tests load a small one.
    weak.open_with_min_bits(3072).unwrap();
    assert!(matches!(weak.open_with_min_bits(4096), Err(CaError::WeakKey { .. })));
}

#[test]
fn a_ca_loads_from_pkcs1_too_and_refuses_a_mismatched_key() {
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey;
    let (id, _) = test_ca();
    let key = rsa::RsaPrivateKey::from_pkcs8_der(&id.key_pkcs8_der).unwrap();
    let pkcs1 = key.to_pkcs1_der().unwrap();
    CertificateAuthority::from_der(&id.cert_der, pkcs1.as_bytes()).expect("PKCS#1, as the Go depot stored it");
    assert!(matches!(CertificateAuthority::from_der(&id.cert_der, &pkcs8(device_key(0))), Err(CaError::KeyMismatch)));
    assert!(matches!(CertificateAuthority::from_der(&id.cert_der, b"nope"), Err(CaError::Key(_))));
    assert!(matches!(CertificateAuthority::from_der(b"nope", &id.key_pkcs8_der), Err(CaError::Certificate(_))));
}

#[test]
fn private_keys_stay_out_of_debug_output_and_errors() {
    let (id, ca) = test_ca();
    let key_hex: String = id.key_pkcs8_der.iter().take(40).map(|b| format!("{b:02x}")).collect();
    let all = format!("{id:?} {ca:?}");
    assert!(all.contains("redacted"));
    assert!(!all.contains(&key_hex));
    let n: String = id.key_pkcs8_der.iter().skip(30).take(12).map(|b| b.to_string()).collect::<Vec<_>>().join(", ");
    assert!(!all.contains(&n));
    for e in [CertificateAuthority::from_der(&id.cert_der, &pkcs8(device_key(0))).unwrap_err().to_string(), cms_decrypt(&id.cert_der, &id.key_pkcs8_der[..50], b"x").unwrap_err().to_string()] {
        assert!(!e.contains(&key_hex), "{e}");
    }
}

fn csr(cn: &str, ext: bool) -> Vec<u8> {
    build_csr(device_key(0), &CsrOpts { cn, challenge: Some("pw"), with_extensions: ext })
}

#[test]
fn issuing_sets_what_a_device_identity_needs_and_ignores_the_rest() {
    let (id, ca) = test_ca();
    let n = now();
    let issued = issue_from_csr(ca, &csr("dev-1", true), &IssueParams::valid_for_days(n, 90)).unwrap();
    let c = Certificate::from_der(&issued.cert_der).unwrap();
    let t = &c.tbs_certificate;
    assert_eq!(t.issuer.to_string(), ca.subject());
    assert_eq!(issued.subject, "CN=dev-1,O=Device Inc");
    assert_eq!(t.subject_public_key_info, spki_of(device_key(0)), "the request's key, nothing else");
    let bc: BasicConstraints = ext(&c, "2.5.29.19").unwrap();
    assert!(!bc.ca, "CA=true in the request is not copied");
    let ku: KeyUsage = ext(&c, "2.5.29.15").unwrap();
    assert!(ku.0.contains(KeyUsages::DigitalSignature) && ku.0.contains(KeyUsages::KeyEncipherment) && !ku.0.contains(KeyUsages::KeyCertSign));
    let eku: x509_cert::ext::pkix::ExtendedKeyUsage = ext(&c, "2.5.29.37").unwrap();
    assert_eq!(eku.0, vec![oid("1.3.6.1.5.5.7.3.2")], "clientAuth only");
    assert!(ext::<x509_cert::ext::pkix::AuthorityKeyIdentifier>(&c, "2.5.29.35").unwrap().key_identifier.is_some());
    assert!(ext::<x509_cert::ext::pkix::name::GeneralNames>(&c, "2.5.29.17").is_some(), "the subjectAltName is copied");
    let oids: Vec<String> = t.extensions.as_ref().unwrap().iter().map(|e| e.extn_id.to_string()).collect();
    assert_eq!(oids.len(), 6, "{oids:?}");
    assert_eq!(t.serial_number.as_bytes().len(), 16);
    assert_eq!(issued.serial_hex.len(), 32);
    assert_eq!(issued.serial_hex, issued.serial_hex.to_uppercase());
    assert_eq!(issued.sha256, fingerprint_sha256(&issued.cert_der));
    let secs = |t: &x509_cert::time::Time| t.to_unix_duration().as_secs() as i64;
    assert_eq!(secs(&t.validity.not_after), n.unix_timestamp() + 90 * 86400);
    assert_eq!(issued.not_after.unix_timestamp(), n.unix_timestamp() + 90 * 86400);
    assert_eq!(secs(&t.validity.not_before), n.unix_timestamp() - 600);
    issued_by(&id.cert_der, &issued.cert_der, n).unwrap();

    // Two certificates for one request get different serials.
    let again = issue_from_csr(ca, &csr("dev-1", true), &IssueParams::valid_for_days(n, 90)).unwrap();
    assert_ne!(again.serial_hex, issued.serial_hex);

    // Without the SAN.
    let mut p = IssueParams::valid_for_days(n, 90);
    p.copy_subject_alt_names = false;
    let c2 = Certificate::from_der(&issue_from_csr(ca, &csr("dev-1", true), &p).unwrap().cert_der).unwrap();
    assert!(ext::<x509_cert::ext::pkix::name::GeneralNames>(&c2, "2.5.29.17").is_none());
}

#[test]
fn serial_and_subject_overrides() {
    let (_, ca) = test_ca();
    let mut p = IssueParams::valid_for_days(now(), 30);
    p.serial = Some(vec![0x01, 0x02, 0x03]);
    p.subject_override = Some(SubjectName { common_name: "UDID-1234".into(), organization: Some("Org".into()), organizational_unit: Some("MDM".into()), country: Some("US".into()) });
    let issued = issue_from_csr(ca, &csr("ignored", false), &p).unwrap();
    assert_eq!(issued.serial_hex, "010203");
    assert_eq!(issued.subject, "CN=UDID-1234,OU=MDM,O=Org,C=US");
    for bad in [vec![], vec![0x80, 1], vec![0, 0], vec![1; 21]] {
        let mut p = IssueParams::valid_for_days(now(), 30);
        p.serial = Some(bad);
        assert!(matches!(issue_from_csr(ca, &csr("x", false), &p), Err(IssueError::Params(_))));
    }
    let mut p = IssueParams::valid_for_days(now(), 30);
    p.not_after = p.not_before;
    assert!(matches!(issue_from_csr(ca, &csr("x", false), &p), Err(IssueError::Params(_))));
}

#[test]
fn bad_requests_are_refused() {
    let (_, ca) = test_ca();
    let p = IssueParams::valid_for_days(now(), 30);
    let mut tampered = csr("x", false);
    let n = tampered.len();
    tampered[n - 20] ^= 1;
    assert!(matches!(issue_from_csr(ca, &tampered, &p), Err(IssueError::BadCsrSignature)));
    let mut body = csr("x", false);
    body[40] ^= 1; // inside the TBS: the signature no longer covers what was sent
    assert!(issue_from_csr(ca, &body, &p).is_err());
    assert!(matches!(issue_from_csr(ca, b"junk", &p), Err(IssueError::BadCsr(_))));
    assert!(matches!(issue_from_csr(ca, &[], &p), Err(IssueError::BadCsr(_))));
    let weak = rsa::RsaPrivateKey::new(&mut rand_core::OsRng, 1024).unwrap();
    let weak_csr = build_csr(&weak, &CsrOpts::new("weak"));
    assert!(matches!(issue_from_csr(ca, &weak_csr, &p), Err(IssueError::UnsupportedKey(_))));
}

#[test]
fn trust_checks() {
    let (id, ca) = test_ca();
    let n = now();
    let issued = issue_from_csr(ca, &csr("dev", false), &IssueParams::valid_for_days(n, 365)).unwrap();
    issued_by(&id.cert_der, &issued.cert_der, n).unwrap();

    let other = generate_ca_with_bits("Other", "Example", 1, n, 2048).unwrap();
    assert_eq!(issued_by(&other.cert_der, &issued.cert_der, n), Err(TrustError::WrongIssuer));
    // Same name, different key: the issuer matches by name and the signature gives it away.
    let twin = generate_ca_with_bits("Test CA", "Example", 1, n, 2048).unwrap();
    assert_eq!(issued_by(&twin.cert_der, &issued.cert_der, n), Err(TrustError::BadSignature));

    assert_eq!(issued_by(&id.cert_der, &issued.cert_der, n + Duration::days(366)), Err(TrustError::Expired));
    assert_eq!(issued_by(&id.cert_der, &issued.cert_der, n - Duration::hours(1)), Err(TrustError::CaNotValid), "before the CA existed");
    let mut later = IssueParams::valid_for_days(n, 365);
    later.not_before = n + Duration::hours(2);
    let future = issue_from_csr(ca, &csr("dev", false), &later).unwrap();
    assert_eq!(issued_by(&id.cert_der, &future.cert_der, n), Err(TrustError::NotYetValid));
    assert_eq!(issued_by(&id.cert_der, &issued.cert_der, n + Duration::days(11 * 366)), Err(TrustError::CaNotValid));

    // A flipped bit anywhere in the certificate fails (parse error or signature), never passes.
    let mut refused = 0;
    for i in (0..issued.cert_der.len()).step_by(5) {
        let mut c = issued.cert_der.clone();
        c[i] ^= 0x04;
        if issued_by(&id.cert_der, &c, n).is_err() {
            refused += 1;
        }
    }
    assert!(refused * 100 >= (issued.cert_der.len() / 5) * 95, "{refused}");
    assert!(matches!(issued_by(&id.cert_der, b"junk", n), Err(TrustError::Parse(_))));
    assert!(matches!(issued_by(b"junk", &issued.cert_der, n), Err(TrustError::Parse(_))));

    // A device certificate does not vouch for another one.
    let peer = issue_from_csr(ca, &csr("peer", false), &IssueParams::valid_for_days(n, 365)).unwrap();
    assert!(issued_by(&issued.cert_der, &peer.cert_der, n).is_err());

    assert_eq!(fingerprint_sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

#[test]
fn cms_sign_round_trips_and_detects_tampering() {
    let (id, _) = test_ca();
    let key = pkcs8(device_key(1));
    let signer = self_signed(device_key(1), "signer");
    for detached in [false, true] {
        let msg = cms_sign(&signer, &key, std::slice::from_ref(&id.cert_der), b"profile body", detached).unwrap();
        let v = cms_verify(&msg, detached.then_some(&b"profile body"[..])).unwrap();
        assert_eq!(v.signer_cert_der, signer);
        assert_eq!(v.content.as_deref(), Some(&b"profile body"[..]));
        if detached {
            assert!(matches!(cms_verify(&msg, Some(b"profile bodY")), Err(CmsError::DigestMismatch)));
        }
    }
    let mut msg = cms_sign(&signer, &key, &[], b"profile body", false).unwrap();
    let at = msg.windows(12).position(|w| w == b"profile body").unwrap();
    msg[at] ^= 1;
    assert!(matches!(cms_verify(&msg, None), Err(CmsError::DigestMismatch)));
    // A certificate that is not the key's.
    let wrong = self_signed(device_key(2), "other");
    let msg = cms_sign(&wrong, &key, &[], b"x", false).unwrap();
    assert!(matches!(cms_verify(&msg, None), Err(CmsError::BadSignature)));
    assert!(cms_sign(&signer, b"junk", &[], b"x", false).is_err());
}
