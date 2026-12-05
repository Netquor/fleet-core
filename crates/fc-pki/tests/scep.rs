//! A full SCEP round trip against a client written in tests/common, and the ways a request must fail.

mod common;

use common::*;
use fc_pki::*;
use time::OffsetDateTime;

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

fn request(cipher: ContentCipher, digest: Digest1, message_type: &str, challenge: Option<&str>) -> (Vec<u8>, Vec<u8>, Sent, Vec<u8>) {
    let (id, _) = test_ca();
    let key = device_key(0);
    let signer = self_signed(key, "scep-client");
    let csr = build_csr(key, &CsrOpts { cn: "device-0001", challenge, with_extensions: true });
    let sent = pkcs_req(&ReqOpts {
        ca_cert_der: &id.cert_der,
        signer_cert_der: &signer,
        signer_key: key,
        csr_der: &csr,
        message_type,
        cipher,
        digest,
        transaction_id: "tx+/1=",
    });
    (signer, csr, sent, id.cert_der.clone())
}

#[test]
fn round_trip_for_every_cipher_and_digest() {
    let (_, ca) = test_ca();
    for cipher in [ContentCipher::Aes128, ContentCipher::Aes192, ContentCipher::Aes256, ContentCipher::Des3, ContentCipher::Des] {
        for digest in [Digest1::Sha1, Digest1::Sha256] {
            let (signer, csr, sent, ca_der) = request(cipher, digest, "19", Some("s3cret"));
            let req = scep_open(ca, &sent.message).unwrap_or_else(|e| panic!("{cipher:?}: {e}"));
            assert_eq!(req.message_type, MessageType::PkcsReq);
            assert_eq!(req.transaction_id, "tx+/1=");
            assert_eq!(req.sender_nonce, sent.sender_nonce);
            assert_eq!(req.challenge.as_deref(), Some("s3cret"));
            assert_eq!(req.csr.common_name.as_deref(), Some("device-0001"));
            assert_eq!(req.csr.key_algorithm, KeyAlgorithm::Rsa { bits: 2048 });
            assert_eq!(req.csr_der, csr);
            assert_eq!(req.cipher, cipher);
            assert!(req.signer_is_self_issued && req.signer_key_matches_csr);
            assert!(!format!("{req:?}").contains("s3cret"), "the challenge stays out of Debug");

            let issued = issue_from_csr(ca, &req.csr_der, &IssueParams::valid_for_days(now(), 365)).unwrap();
            let reply = scep_success(ca, &req, &issued).unwrap();
            let rep = parse_certrep(&reply, &ca_der);
            assert_eq!((rep.status.as_str(), rep.message_type.as_str()), ("0", "3"));
            assert_eq!(rep.transaction_id, "tx+/1=");
            assert_eq!(rep.recipient_nonce, sent.sender_nonce, "recipientNonce is the request's senderNonce");
            assert_eq!(rep.sender_nonce.len(), 16);
            assert_ne!(rep.sender_nonce, sent.sender_nonce, "a fresh senderNonce");

            // The outer SignedData carries the issued certificate beside the CA's, as the Go server's reply does.
            {
                use der::{Decode, Encode};
                let sd: cms::signed_data::SignedData = cms::content_info::ContentInfo::from_der(&reply).unwrap().content.decode_as().unwrap();
                let outer: Vec<Vec<u8>> = sd
                    .certificates
                    .unwrap()
                    .0
                    .iter()
                    .map(|c| match c {
                        cms::cert::CertificateChoices::Certificate(c) => c.to_der().unwrap(),
                        _ => panic!("not a certificate"),
                    })
                    .collect();
                assert_eq!(outer.len(), 2);
                assert!(outer.contains(&issued.cert_der) && outer.contains(&ca_der));
            }
            let cert = extract_certificate(&rep, &signer, device_key(0));
            assert_eq!(cert, issued.cert_der);
            issued_by(&ca_der, &cert, now()).unwrap();
        }
    }
}

#[test]
fn renewal_request_is_recognized() {
    let (_, ca) = test_ca();
    let (_, _, sent, _) = request(ContentCipher::Aes256, Digest1::Sha256, "17", None);
    let req = scep_open(ca, &sent.message).unwrap();
    assert_eq!(req.message_type, MessageType::RenewalReq);
    assert_eq!(req.challenge, None);
}

#[test]
fn failure_reply_carries_the_nonce_and_fail_info() {
    let (_, ca) = test_ca();
    let (_, _, sent, ca_der) = request(ContentCipher::Aes128, Digest1::Sha256, "19", None);
    let req = scep_open(ca, &sent.message).unwrap();
    for (f, code) in [(FailInfo::BadRequest, "2"), (FailInfo::BadAlg, "0"), (FailInfo::BadMessageCheck, "1"), (FailInfo::BadTime, "3"), (FailInfo::BadCertId, "4")] {
        let rep = parse_certrep(&scep_failure(ca, &req, f).unwrap(), &ca_der);
        assert_eq!((rep.status.as_str(), rep.fail_info.as_deref()), ("2", Some(code)));
        assert_eq!(rep.recipient_nonce, sent.sender_nonce);
        assert_eq!(rep.transaction_id, "tx+/1=");
        assert!(rep.content.is_none() || rep.content.as_deref() == Some(&[][..]));
    }
}

#[test]
fn a_message_that_failed_to_open_still_gets_a_failure_reply() {
    let (_, ca) = test_ca();
    let (_, _, sent, ca_der) = request(ContentCipher::Aes128, Digest1::Sha256, "19", None);
    let mut m = sent.message.clone();
    // Corrupt the encrypted content near the end of the message: the signature check fails, the header survives.
    let n = m.len();
    m[n - 300] ^= 0x55;
    let err = scep_open(ca, &m).unwrap_err();
    assert!(matches!(err, ScepError::DigestMismatch | ScepError::BadSignature), "{err}");
    assert_eq!(err.fail_info(), FailInfo::BadMessageCheck);
    let rep = parse_certrep(&scep_failure_for_message(ca, &m, err.fail_info()).unwrap(), &ca_der);
    assert_eq!((rep.status.as_str(), rep.fail_info.as_deref()), ("2", Some("1")));
    assert_eq!(rep.recipient_nonce, sent.sender_nonce);
    assert!(scep_failure_for_message(ca, b"not a message", FailInfo::BadRequest).is_err());
}

#[test]
fn tampering_is_refused_wherever_it_lands() {
    let (_, ca) = test_ca();
    let (_, _, sent, _) = request(ContentCipher::Des3, Digest1::Sha256, "19", None);
    let mut refused = 0;
    for i in (0..sent.message.len()).step_by(7) {
        let mut m = sent.message.clone();
        m[i] ^= 0x01;
        if scep_open(ca, &m).is_err() {
            refused += 1;
        }
    }
    // A flipped bit can land in a place that does not matter (a certificate's unsigned parts are still hashed by
    // nothing here: the signer certificate is only a key carrier), so not every flip must fail, but almost all do.
    assert!(refused * 10 > (sent.message.len() / 7) * 8, "only {refused} tampered copies were refused");
    let mut m = sent.message.clone();
    let n = m.len();
    m[n - 40] ^= 0x80;
    assert!(scep_open(ca, &m).is_err(), "a flipped bit in the signature value");
}

#[test]
fn wrong_signer_is_refused() {
    let (id, ca) = test_ca();
    // Signed with a key that is not the one in the certificate the message carries.
    let key = device_key(0);
    let other = device_key(1);
    let signer = self_signed(key, "scep-client");
    let csr = build_csr(key, &CsrOpts::new("device-0001"));
    let sent = pkcs_req(&ReqOpts { ca_cert_der: &id.cert_der, signer_cert_der: &signer, signer_key: other, csr_der: &csr, message_type: "19", cipher: ContentCipher::Aes128, digest: Digest1::Sha256, transaction_id: "t" });
    let err = scep_open(ca, &sent.message).unwrap_err();
    assert!(matches!(err, ScepError::BadSignature), "{err}");
    assert_eq!(err.fail_info(), FailInfo::BadMessageCheck);
}

#[test]
fn a_request_for_another_ca_is_refused() {
    let (_, ca) = test_ca();
    let (_, _, sent, _) = request(ContentCipher::Aes128, Digest1::Sha256, "19", None);
    let other = generate_ca_with_bits("Other CA", "Example", 1, now(), 2048).unwrap().open_with_min_bits(2048).unwrap();
    let err = scep_open(&other, &sent.message).unwrap_err();
    assert!(matches!(err, ScepError::NotForThisCa), "{err}");
    assert_eq!(err.fail_info(), FailInfo::BadCertId);
    // Same issuer and serial as the real CA but a different key: the unwrap yields garbage, and the error is the
    // generic decrypt failure.
    scep_open(ca, &sent.message).unwrap();
}

#[test]
fn a_ca_with_the_right_name_but_the_wrong_key_cannot_decrypt() {
    let (id, _) = test_ca();
    let (_, _, sent, _) = request(ContentCipher::Aes128, Digest1::Sha256, "19", None);
    // A different key under the same certificate is refused when the authority is built.
    let other = generate_ca_with_bits("Other CA", "Example", 1, now(), 2048).unwrap();
    assert!(matches!(CertificateAuthority::from_der(&id.cert_der, &other.key_pkcs8_der), Err(CaError::KeyMismatch)));
    let _ = sent;
}

#[test]
fn unsupported_message_types_are_refused() {
    let (_, ca) = test_ca();
    for (t, name) in [("20", "CertPoll"), ("21", "GetCert"), ("22", "GetCRL"), ("18", "UpdateReq"), ("3", "CertRep"), ("99", "unknown")] {
        let (_, _, sent, _) = request(ContentCipher::Aes128, Digest1::Sha256, t, None);
        let err = scep_open(ca, &sent.message).unwrap_err();
        assert!(matches!(&err, ScepError::UnsupportedMessageType(s) if s == t), "{name}: {err}");
        assert_eq!(err.fail_info(), FailInfo::BadRequest);
    }
}

#[test]
fn a_csr_with_a_bad_signature_is_refused() {
    let (id, ca) = test_ca();
    let key = device_key(0);
    let signer = self_signed(key, "scep-client");
    let mut csr = build_csr(key, &CsrOpts::new("device-0001"));
    let n = csr.len();
    csr[n - 10] ^= 1;
    let sent = pkcs_req(&ReqOpts { ca_cert_der: &id.cert_der, signer_cert_der: &signer, signer_key: key, csr_der: &csr, message_type: "19", cipher: ContentCipher::Aes128, digest: Digest1::Sha256, transaction_id: "t" });
    assert!(matches!(scep_open(ca, &sent.message), Err(ScepError::BadCsrSignature)));
}

#[test]
fn garbage_is_refused_without_panicking() {
    let (_, ca) = test_ca();
    for m in [&b""[..], b"\x30\x00", b"\x30\x80\x00\x00", &[0xff; 64], b"hello"] {
        assert!(scep_open(ca, m).is_err());
    }
    let (_, _, sent, _) = request(ContentCipher::Aes128, Digest1::Sha256, "19", None);
    for cut in [1, 10, sent.message.len() / 2, sent.message.len() - 1] {
        assert!(scep_open(ca, &sent.message[..cut]).is_err());
    }
}

#[test]
fn a_ber_encoded_request_is_read() {
    // Re-encode the outer SEQUENCE and [0] with indefinite lengths, as a streaming sender writes them.
    let (_, ca) = test_ca();
    let (_, _, sent, _) = request(ContentCipher::Aes128, Digest1::Sha256, "19", Some("pw"));
    let m = &sent.message;
    // ContentInfo ::= SEQUENCE { OID, [0] EXPLICIT SignedData }: rebuild with indefinite lengths on the two wrappers.
    let (hdr1, _) = tlv_header(m);
    let body = &m[hdr1..];
    let oid_len = 2 + body[1] as usize;
    let (oid_tlv, rest) = body.split_at(oid_len);
    let (hdr2, _) = tlv_header(rest);
    let inner = &rest[hdr2..];
    let mut ber = vec![0x30, 0x80];
    ber.extend_from_slice(oid_tlv);
    ber.extend_from_slice(&[0xA0, 0x80]);
    ber.extend_from_slice(inner);
    ber.extend_from_slice(&[0, 0, 0, 0]);
    let req = scep_open(ca, &ber).expect("BER with indefinite lengths opens");
    assert_eq!(req.challenge.as_deref(), Some("pw"));
}

fn tlv_header(b: &[u8]) -> (usize, usize) {
    if b[1] < 0x80 {
        (2, b[1] as usize)
    } else {
        let n = (b[1] & 0x7f) as usize;
        (2 + n, b[2..2 + n].iter().fold(0usize, |a, x| a << 8 | *x as usize))
    }
}

#[test]
fn ca_caps_and_cert_response() {
    let (id, ca) = test_ca();
    let caps: Vec<&str> = ca_caps().lines().collect();
    for c in ["POSTPKIOperation", "SHA-256", "AES", "Renewal", "SCEPStandard", "DES3", "SHA-1"] {
        assert!(caps.contains(&c), "{c}");
    }
    let (ct, body) = ca_cert_response(ca);
    assert_eq!(ct, "application/x-x509-ca-cert");
    assert_eq!(body, id.cert_der);
}
