//! Interop with OpenSSL: bytes OpenSSL wrote (tests/fixtures, made by gen.sh) must open here, and what this crate
//! writes must be accepted by the `openssl` command line. The dynamic tests skip, with a message, when there is
//! no `openssl` on the PATH; the build VM has it.

mod common;

use common::*;
use fc_pki::*;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use time::OffsetDateTime;

const PLAIN: &[u8] = include_bytes!("fixtures/plain.txt");
const RCPT_CERT: &[u8] = include_bytes!("fixtures/rcpt_cert.der");
const RCPT_KEY: &[u8] = include_bytes!("fixtures/rcpt_key.pk8.der");

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)).unwrap()
}

fn has_openssl() -> bool {
    let ok = Command::new("openssl").arg("version").output().map(|o| o.status.success()).unwrap_or(false);
    if !ok {
        eprintln!("SKIPPED: no openssl on the PATH");
    }
    ok
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("fc-pki-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn pem(label: &str, der: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let b64 = STANDARD.encode(der);
    let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

fn openssl(args: &[&str]) -> Output {
    Command::new("openssl").args(args).output().expect("run openssl")
}

fn ok(o: &Output, what: &str) -> String {
    assert!(o.status.success(), "{what} failed: {}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr)
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

// ---- OpenSSL's bytes, read here ----

#[test]
fn decrypts_what_openssl_encrypted() {
    for f in ["enc_aes256.der", "enc_aes128.der", "enc_des3.der", "enc_aes256_stream.der"] {
        let pt = cms_decrypt(RCPT_CERT, RCPT_KEY, &fixture(f)).unwrap_or_else(|e| panic!("{f}: {e}"));
        assert_eq!(pt, PLAIN, "{f}");
    }
}

#[test]
fn decrypts_the_smime_token_form() {
    let text = String::from_utf8(fixture("enc_aes256.p7m")).unwrap();
    assert!(text.starts_with("MIME-Version"));
    let der = smime_unwrap(&text).unwrap();
    assert_eq!(cms_decrypt(RCPT_CERT, RCPT_KEY, &der).unwrap(), PLAIN);
    // CRLF line ends, as a download from a portal has them.
    let crlf = text.replace('\n', "\r\n");
    assert_eq!(smime_unwrap(&crlf).unwrap(), der);
}

#[test]
fn decrypt_failures_are_the_right_errors() {
    let enc = fixture("enc_aes256.der");
    // Addressed to someone else.
    let (id, _) = test_ca();
    assert!(matches!(cms_decrypt(&id.cert_der, &id.key_pkcs8_der, &enc), Err(CmsError::NotForRecipient)));
    // The right certificate with a key that is not its own: the unwrap fails and it reads as a generic failure.
    let wrong = pkcs8(device_key(2));
    assert!(matches!(cms_decrypt(RCPT_CERT, &wrong, &enc), Err(CmsError::Decrypt)));
    // A flipped bit in the encrypted content.
    let mut t = enc.clone();
    let n = t.len();
    t[n - 17] ^= 1;
    assert!(matches!(cms_decrypt(RCPT_CERT, RCPT_KEY, &t), Err(CmsError::Decrypt)));
    // Not CMS at all, and not enveloped.
    assert!(cms_decrypt(RCPT_CERT, RCPT_KEY, b"junk").is_err());
    assert!(matches!(cms_decrypt(RCPT_CERT, RCPT_KEY, &fixture("signed_attached.der")), Err(CmsError::NotEnvelopedData)));
    // A bad key.
    assert!(matches!(cms_decrypt(RCPT_CERT, b"nope", &enc), Err(CmsError::Key(_))));
    let err = cms_decrypt(RCPT_CERT, b"nope", &enc).unwrap_err().to_string();
    assert!(!err.contains("nope"));
}

#[test]
fn verifies_what_openssl_signed() {
    for f in ["signed_attached.der", "signed_stream.der"] {
        let v = cms_verify(&fixture(f), None).unwrap_or_else(|e| panic!("{f}: {e}"));
        assert_eq!(v.content.as_deref(), Some(PLAIN), "{f}");
        assert_eq!(v.signer_cert_der, RCPT_CERT);
    }
    // Detached, SHA-1.
    let v = cms_verify(&fixture("signed_detached_sha1.der"), Some(PLAIN)).unwrap();
    assert_eq!(v.signer_cert_der, RCPT_CERT);
    assert!(matches!(cms_verify(&fixture("signed_detached_sha1.der"), Some(b"other")), Err(CmsError::DigestMismatch)));
    let mut t = fixture("signed_attached.der");
    let n = t.len();
    t[n - 5] ^= 1;
    assert!(cms_verify(&t, None).is_err());
}

// ---- this crate's bytes, read by OpenSSL ----

#[test]
fn openssl_accepts_the_ca_and_an_issued_certificate() {
    if !has_openssl() {
        return;
    }
    let (id, ca) = test_ca();
    let dir = scratch("chain");
    std::fs::write(dir.join("ca.pem"), pem("CERTIFICATE", &id.cert_der)).unwrap();
    let t = ok(&openssl(&["x509", "-in", s(&dir.join("ca.pem")), "-noout", "-text"]), "x509 on the CA");
    for want in ["CA:TRUE", "pathlen:0", "Certificate Sign", "CRL Sign", "Digital Signature", "Key Encipherment", "sha256WithRSAEncryption", "Public-Key: (4096 bit)", "Subject Key Identifier", "O = Example", "CN = Test CA"] {
        assert!(t.contains(want), "CA lacks {want}:\n{t}");
    }
    ok(&openssl(&["verify", "-CAfile", s(&dir.join("ca.pem")), s(&dir.join("ca.pem"))]), "verify the CA");

    // A request OpenSSL wrote (RSA, SHA-256), carrying CA:TRUE and a SAN that must not all be copied.
    std::fs::write(
        dir.join("req.cnf"),
        "[req]\ndistinguished_name=dn\nreq_extensions=ext\nprompt=no\n[dn]\nCN=ossl-device\nO=Dev Inc\n[ext]\nbasicConstraints=critical,CA:TRUE\nsubjectAltName=DNS:ossl.example.com,email:a@example.com\nkeyUsage=keyCertSign\n",
    )
    .unwrap();
    ok(&openssl(&["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", s(&dir.join("k.pem")), "-outform", "DER", "-out", s(&dir.join("req.der")), "-config", s(&dir.join("req.cnf")), "-sha256"]), "req");
    let csr = std::fs::read(dir.join("req.der")).unwrap();
    let issued = issue_from_csr(ca, &csr, &IssueParams::valid_for_days(now(), 365)).unwrap();
    std::fs::write(dir.join("dev.pem"), pem("CERTIFICATE", &issued.cert_der)).unwrap();
    ok(&openssl(&["verify", "-CAfile", s(&dir.join("ca.pem")), "-purpose", "sslclient", s(&dir.join("dev.pem"))]), "verify the device certificate");
    let t = ok(&openssl(&["x509", "-in", s(&dir.join("dev.pem")), "-noout", "-text", "-serial", "-fingerprint", "-sha256"]), "x509 on the device certificate");
    for want in ["CA:FALSE", "TLS Web Client Authentication", "Digital Signature, Key Encipherment", "DNS:ossl.example.com", "email:a@example.com", "CN = ossl-device", "Public-Key: (2048 bit)", "Subject Key Identifier", "Authority Key Identifier"] {
        assert!(t.contains(want), "device certificate lacks {want}:\n{t}");
    }
    assert!(!t.contains("CA:TRUE") && !t.contains("Certificate Sign"), "nothing of the request's CA extensions was copied:\n{t}");
    assert!(t.contains(&format!("serial={}", issued.serial_hex)), "serial_hex matches OpenSSL's reading:\n{t}");
    let fp = fingerprint_sha256_hex(&issued.cert_der).to_uppercase();
    let colon: String = fp.as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(":");
    assert!(t.contains(&colon), "sha256 fingerprint matches");
    assert_eq!(issued.sha256, fingerprint_sha256(&issued.cert_der));
    issued_by(&id.cert_der, &issued.cert_der, now()).unwrap();
}

#[test]
fn issues_for_an_openssl_ecdsa_request() {
    if !has_openssl() {
        return;
    }
    let (id, ca) = test_ca();
    let dir = scratch("ec");
    ok(&openssl(&["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", s(&dir.join("k.pem")), "-outform", "DER", "-out", s(&dir.join("req.der")), "-subj", "/CN=ec-device", "-sha256"]), "ec req");
    let csr = std::fs::read(dir.join("req.der")).unwrap();
    assert_eq!(inspect_csr(&csr).unwrap().key_algorithm, KeyAlgorithm::EcdsaP256);
    let issued = issue_from_csr(ca, &csr, &IssueParams::valid_for_days(now(), 30)).unwrap();
    std::fs::write(dir.join("ca.pem"), pem("CERTIFICATE", &id.cert_der)).unwrap();
    std::fs::write(dir.join("dev.pem"), pem("CERTIFICATE", &issued.cert_der)).unwrap();
    ok(&openssl(&["verify", "-CAfile", s(&dir.join("ca.pem")), "-purpose", "sslclient", s(&dir.join("dev.pem"))]), "verify the EC device certificate");
    let t = ok(&openssl(&["x509", "-in", s(&dir.join("dev.pem")), "-noout", "-text"]), "x509");
    assert!(t.contains("id-ecPublicKey") && t.contains("prime256v1"), "{t}");
    // P-384 is the other curve of the Secure Enclave: certified, and OpenSSL verifies the result.
    ok(&openssl(&["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-keyout", s(&dir.join("k3.pem")), "-outform", "DER", "-out", s(&dir.join("req3.der")), "-subj", "/CN=x384", "-sha384"]), "p384 req");
    let csr3 = std::fs::read(dir.join("req3.der")).unwrap();
    assert_eq!(inspect_csr(&csr3).unwrap().key_algorithm, KeyAlgorithm::EcdsaP384);
    let issued3 = issue_from_csr(ca, &csr3, &IssueParams::valid_for_days(now(), 30)).unwrap();
    std::fs::write(dir.join("dev3.pem"), pem("CERTIFICATE", &issued3.cert_der)).unwrap();
    ok(&openssl(&["verify", "-CAfile", s(&dir.join("ca.pem")), "-purpose", "sslclient", s(&dir.join("dev3.pem"))]), "verify the P-384 device certificate");
    // Any other curve is refused.
    ok(&openssl(&["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-521", "-nodes", "-keyout", s(&dir.join("k2.pem")), "-outform", "DER", "-out", s(&dir.join("req2.der")), "-subj", "/CN=x", "-sha512"]), "p521 req");
    assert!(matches!(issue_from_csr(ca, &std::fs::read(dir.join("req2.der")).unwrap(), &IssueParams::valid_for_days(now(), 30)), Err(IssueError::UnsupportedKey(_))));
}

#[test]
fn openssl_verifies_cms_sign_output() {
    if !has_openssl() {
        return;
    }
    let dir = scratch("sign");
    std::fs::write(dir.join("cert.pem"), pem("CERTIFICATE", RCPT_CERT)).unwrap();
    std::fs::write(dir.join("plain.txt"), PLAIN).unwrap();
    for detached in [false, true] {
        let sig = cms_sign(RCPT_CERT, RCPT_KEY, &[], PLAIN, detached).unwrap();
        std::fs::write(dir.join("sig.der"), &sig).unwrap();
        let p = |n: &str| s(&dir.join(n)).to_owned();
        let mut args: Vec<String> = ["cms", "-verify", "-binary", "-inform", "DER", "-in"].iter().map(|x| x.to_string()).collect();
        args.extend([p("sig.der"), "-CAfile".into(), p("cert.pem"), "-out".into(), p("out.txt")]);
        if detached {
            args.extend(["-content".into(), p("plain.txt")]);
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let t = ok(&openssl(&args), "cms -verify");
        assert!(t.contains("Verification successful"), "{t}");
        assert_eq!(std::fs::read(dir.join("out.txt")).unwrap(), PLAIN);
        // And this crate reads its own output.
        let v = cms_verify(&sig, detached.then_some(PLAIN)).unwrap();
        assert_eq!(v.signer_cert_der, RCPT_CERT);
        // A different content fails.
        if detached {
            std::fs::write(dir.join("other.txt"), b"other").unwrap();
            let o = openssl(&["cms", "-verify", "-binary", "-inform", "DER", "-in", s(&dir.join("sig.der")), "-CAfile", s(&dir.join("cert.pem")), "-content", s(&dir.join("other.txt")), "-out", s(&dir.join("o.txt"))]);
            assert!(!o.status.success());
        }
    }
}

#[test]
fn openssl_verifies_a_profile_signed_with_a_ca_issued_certificate_and_its_chain() {
    if !has_openssl() {
        return;
    }
    let (id, ca) = test_ca();
    let key = device_key(1);
    let csr = build_csr(key, &CsrOpts::new("Profile Signer"));
    let issued = issue_from_csr(ca, &csr, &IssueParams::valid_for_days(now(), 30)).unwrap();
    let sig = cms_sign_at(&issued.cert_der, &pkcs8(key), std::slice::from_ref(&id.cert_der), b"<plist/>", false, Some(now())).unwrap();
    let dir = scratch("profile");
    std::fs::write(dir.join("ca.pem"), pem("CERTIFICATE", &id.cert_der)).unwrap();
    std::fs::write(dir.join("sig.der"), &sig).unwrap();
    let t = ok(&openssl(&["cms", "-verify", "-binary", "-inform", "DER", "-in", s(&dir.join("sig.der")), "-CAfile", s(&dir.join("ca.pem")), "-purpose", "any", "-out", s(&dir.join("out"))]), "cms -verify");
    assert!(t.contains("Verification successful"), "{t}");
    assert_eq!(std::fs::read(dir.join("out")).unwrap(), b"<plist/>");
    let v = cms_verify(&sig, None).unwrap();
    issued_by(&id.cert_der, &v.signer_cert_der, now()).unwrap();
}

#[test]
fn openssl_decrypts_cms_encrypt_output() {
    if !has_openssl() {
        return;
    }
    let dir = scratch("enc");
    std::fs::write(dir.join("key.der"), RCPT_KEY).unwrap();
    std::fs::write(dir.join("cert.pem"), pem("CERTIFICATE", RCPT_CERT)).unwrap();
    for c in [ContentCipher::Aes128, ContentCipher::Aes192, ContentCipher::Aes256, ContentCipher::Des3] {
        let enc = cms_encrypt(RCPT_CERT, PLAIN, c).unwrap();
        std::fs::write(dir.join("enc.der"), &enc).unwrap();
        ok(&openssl(&["cms", "-decrypt", "-inform", "DER", "-in", s(&dir.join("enc.der")), "-recip", s(&dir.join("cert.pem")), "-inkey", s(&dir.join("key.der")), "-keyform", "DER", "-out", s(&dir.join("out.txt"))]), "cms -decrypt");
        assert_eq!(std::fs::read(dir.join("out.txt")).unwrap(), PLAIN, "{c:?}");
        assert_eq!(cms_decrypt(RCPT_CERT, RCPT_KEY, &enc).unwrap(), PLAIN);
    }
    assert!(cms_encrypt(RCPT_CERT, PLAIN, ContentCipher::Des).is_err(), "single DES is never written");
}

#[test]
fn openssl_reads_a_scep_certrep() {
    if !has_openssl() {
        return;
    }
    let (id, ca) = test_ca();
    let key = device_key(0);
    let signer = self_signed(key, "scep-client");
    let csr = build_csr(key, &CsrOpts::new("device-0002"));
    let sent = pkcs_req(&ReqOpts { ca_cert_der: &id.cert_der, signer_cert_der: &signer, signer_key: key, csr_der: &csr, message_type: "19", cipher: ContentCipher::Aes256, digest: Digest1::Sha256, transaction_id: "t2" });
    let req = scep_open(ca, &sent.message).unwrap();
    let issued = issue_from_csr(ca, &req.csr_der, &IssueParams::valid_for_days(now(), 365)).unwrap();
    let reply = scep_success(ca, &req, &issued).unwrap();
    let dir = scratch("certrep");
    std::fs::write(dir.join("ca.pem"), pem("CERTIFICATE", &id.cert_der)).unwrap();
    std::fs::write(dir.join("signer.pem"), pem("CERTIFICATE", &signer)).unwrap();
    std::fs::write(dir.join("key.der"), pkcs8(key)).unwrap();
    std::fs::write(dir.join("rep.der"), &reply).unwrap();
    // The outer SignedData verifies with the CA certificate; its content is the EnvelopedData.
    let t = ok(&openssl(&["cms", "-verify", "-inform", "DER", "-in", s(&dir.join("rep.der")), "-CAfile", s(&dir.join("ca.pem")), "-purpose", "any", "-binary", "-out", s(&dir.join("env.der"))]), "cms -verify the CertRep");
    assert!(t.contains("Verification successful"), "{t}");
    ok(&openssl(&["cms", "-decrypt", "-inform", "DER", "-in", s(&dir.join("env.der")), "-recip", s(&dir.join("signer.pem")), "-inkey", s(&dir.join("key.der")), "-keyform", "DER", "-binary", "-outform", "DER", "-out", s(&dir.join("deg.der"))]), "cms -decrypt the envelope");
    let certs = ok(&openssl(&["pkcs7", "-inform", "DER", "-in", s(&dir.join("deg.der")), "-print_certs"]), "pkcs7 -print_certs");
    assert!(certs.contains("CN = device-0002"), "{certs}");
    assert_eq!(certs.matches("BEGIN CERTIFICATE").count(), 1);
}
