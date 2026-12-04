//! A SCEP client written from the RFC with the RustCrypto crates directly, not through fc-pki's builders, so a
//! mistake in the library's encoding is not mirrored here. It builds the request a device builds.
#![allow(dead_code)]

use cbc::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::enveloped_data::{EncryptedContentInfo, EnvelopedData, KeyTransRecipientInfo, RecipientIdentifier, RecipientInfo, RecipientInfos};
use cms::signed_data::{CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos};
use der::asn1::{BitString, ObjectIdentifier as Oid, OctetString, SetOfVec};
use der::{Any, Decode, Encode, Tag};
use fc_pki::{CaIdentity, CertificateAuthority, ContentCipher};
use rand_core::{OsRng, RngCore};
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::EncodePrivateKey;
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::{Pkcs1v15Encrypt, Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use std::sync::OnceLock;
use time::OffsetDateTime;
use x509_cert::attr::{Attribute, AttributeTypeAndValue};
use x509_cert::certificate::{Certificate, TbsCertificate, Version};
use x509_cert::name::{Name, RdnSequence, RelativeDistinguishedName};
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};

pub fn oid(s: &str) -> Oid {
    Oid::new_unwrap(s)
}

/// Generated once per test binary; the first caller pays for the key generation.
pub fn test_ca() -> &'static (CaIdentity, CertificateAuthority) {
    static CA: OnceLock<(CaIdentity, CertificateAuthority)> = OnceLock::new();
    CA.get_or_init(|| {
        let t = std::time::Instant::now();
        let id = fc_pki::generate_ca("Test CA", "Example", 10, OffsetDateTime::now_utc()).unwrap();
        eprintln!("generate_ca (default {} bits): {:?}", fc_pki::DEFAULT_CA_KEY_BITS, t.elapsed());
        let ca = id.open().unwrap();
        (id, ca)
    })
}

/// Device keys: a few cached 2048-bit keys, so tests do not each pay for key generation.
pub fn device_key(i: usize) -> &'static RsaPrivateKey {
    static KEYS: OnceLock<Vec<RsaPrivateKey>> = OnceLock::new();
    &KEYS.get_or_init(|| (0..3).map(|_| RsaPrivateKey::new(&mut OsRng, 2048).unwrap()).collect())[i]
}

pub fn pkcs8(key: &RsaPrivateKey) -> Vec<u8> {
    key.to_pkcs8_der().unwrap().as_bytes().to_vec()
}

fn rdn(o: &str, v: &str, tag: Tag) -> RelativeDistinguishedName {
    let atv = AttributeTypeAndValue { oid: oid(o), value: Any::new(tag, v.as_bytes().to_vec()).unwrap() };
    RelativeDistinguishedName(SetOfVec::try_from(vec![atv]).unwrap())
}

pub fn name(cn: &str) -> Name {
    RdnSequence(vec![rdn("2.5.4.10", "Device Inc", Tag::Utf8String), rdn("2.5.4.3", cn, Tag::Utf8String)])
}

pub fn spki_of(key: &RsaPrivateKey) -> SubjectPublicKeyInfoOwned {
    use rsa::pkcs8::EncodePublicKey;
    SubjectPublicKeyInfoOwned::from_der(RsaPublicKey::from(key).to_public_key_der().unwrap().as_bytes()).unwrap()
}

pub fn sha256_rsa() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned { oid: oid("1.2.840.113549.1.1.11"), parameters: Some(Any::null()) }
}

fn sign_sha256(key: &RsaPrivateKey, msg: &[u8]) -> Vec<u8> {
    SigningKey::<Sha256>::new(key.clone()).sign_with_rng(&mut OsRng, msg).to_vec()
}

fn attr(o: &str, v: Any) -> Attribute {
    Attribute { oid: oid(o), values: SetOfVec::try_from(vec![v]).unwrap() }
}

pub struct CsrOpts<'a> {
    pub cn: &'a str,
    pub challenge: Option<&'a str>,
    /// Adds an extensionRequest with a CA=true basicConstraints and a DNS subjectAltName.
    pub with_extensions: bool,
}

impl<'a> CsrOpts<'a> {
    pub fn new(cn: &'a str) -> Self {
        Self { cn, challenge: None, with_extensions: false }
    }
}

pub fn build_csr(key: &RsaPrivateKey, o: &CsrOpts) -> Vec<u8> {
    let mut attrs = SetOfVec::<Attribute>::new();
    if let Some(c) = o.challenge {
        attrs.insert(attr("1.2.840.113549.1.9.7", Any::new(Tag::PrintableString, c.as_bytes().to_vec()).unwrap())).unwrap();
    }
    if o.with_extensions {
        use x509_cert::ext::pkix::{name::GeneralName, BasicConstraints, SubjectAltName};
        use x509_cert::ext::Extension;
        let bc = BasicConstraints { ca: true, path_len_constraint: None }.to_der().unwrap();
        let san = SubjectAltName(vec![GeneralName::DnsName(der::asn1::Ia5String::new("device.example.com").unwrap())]).to_der().unwrap();
        let exts = vec![
            Extension { extn_id: oid("2.5.29.19"), critical: true, extn_value: OctetString::new(bc).unwrap() },
            Extension { extn_id: oid("2.5.29.17"), critical: false, extn_value: OctetString::new(san).unwrap() },
        ];
        attrs.insert(attr("1.2.840.113549.1.9.14", Any::encode_from(&exts).unwrap())).unwrap();
    }
    let info = x509_cert::request::CertReqInfo { version: x509_cert::request::Version::V1, subject: name(o.cn), public_key: spki_of(key), attributes: attrs };
    let sig = sign_sha256(key, &info.to_der().unwrap());
    x509_cert::request::CertReq { info, algorithm: sha256_rsa(), signature: BitString::from_bytes(&sig).unwrap() }.to_der().unwrap()
}

/// The throwaway self-signed certificate a device signs its first request with.
pub fn self_signed(key: &RsaPrivateKey, cn: &str) -> Vec<u8> {
    let n = name(cn);
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&[1, 2, 3, 4]).unwrap(),
        signature: sha256_rsa(),
        issuer: n.clone(),
        validity: Validity {
            not_before: Time::try_from(std::time::SystemTime::now() - std::time::Duration::from_secs(3600)).unwrap(),
            not_after: Time::try_from(std::time::SystemTime::now() + std::time::Duration::from_secs(86400)).unwrap(),
        },
        subject: n,
        subject_public_key_info: spki_of(key),
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: None,
    };
    let sig = sign_sha256(key, &tbs.to_der().unwrap());
    Certificate { tbs_certificate: tbs, signature_algorithm: sha256_rsa(), signature: BitString::from_bytes(&sig).unwrap() }.to_der().unwrap()
}

pub fn cipher_oid(c: ContentCipher) -> &'static str {
    match c {
        ContentCipher::Des => "1.3.14.3.2.7",
        ContentCipher::Des3 => "1.2.840.113549.3.7",
        ContentCipher::Aes128 => "2.16.840.1.101.3.4.1.2",
        ContentCipher::Aes192 => "2.16.840.1.101.3.4.1.22",
        ContentCipher::Aes256 => "2.16.840.1.101.3.4.1.42",
    }
}

pub fn encrypt_content(c: ContentCipher, key: &[u8], iv: &[u8], pt: &[u8]) -> Vec<u8> {
    match c {
        ContentCipher::Des => cbc::Encryptor::<des::Des>::new_from_slices(key, iv).unwrap().encrypt_padded_vec_mut::<Pkcs7>(pt),
        ContentCipher::Des3 => cbc::Encryptor::<des::TdesEde3>::new_from_slices(key, iv).unwrap().encrypt_padded_vec_mut::<Pkcs7>(pt),
        ContentCipher::Aes128 => cbc::Encryptor::<aes::Aes128>::new_from_slices(key, iv).unwrap().encrypt_padded_vec_mut::<Pkcs7>(pt),
        ContentCipher::Aes192 => cbc::Encryptor::<aes::Aes192>::new_from_slices(key, iv).unwrap().encrypt_padded_vec_mut::<Pkcs7>(pt),
        ContentCipher::Aes256 => cbc::Encryptor::<aes::Aes256>::new_from_slices(key, iv).unwrap().encrypt_padded_vec_mut::<Pkcs7>(pt),
    }
}

pub fn key_len(c: ContentCipher) -> usize {
    match c {
        ContentCipher::Des => 8,
        ContentCipher::Des3 | ContentCipher::Aes192 => 24,
        ContentCipher::Aes128 => 16,
        ContentCipher::Aes256 => 32,
    }
}

pub fn iv_len(c: ContentCipher) -> usize {
    if matches!(c, ContentCipher::Des | ContentCipher::Des3) {
        8
    } else {
        16
    }
}

pub fn octets(b: &[u8]) -> Any {
    Any::encode_from(&OctetString::new(b.to_vec()).unwrap()).unwrap()
}

pub fn printable(s: &str) -> Any {
    Any::new(Tag::PrintableString, s.as_bytes().to_vec()).unwrap()
}

/// EnvelopedData ContentInfo for `recipient`, built independently of the library.
pub fn envelope(recipient_der: &[u8], pt: &[u8], c: ContentCipher) -> Vec<u8> {
    let recipient = Certificate::from_der(recipient_der).unwrap();
    let spki = &recipient.tbs_certificate.subject_public_key_info;
    let pubkey = <RsaPublicKey as rsa::pkcs1::DecodeRsaPublicKey>::from_pkcs1_der(spki.subject_public_key.raw_bytes()).unwrap();
    let mut cek = vec![0u8; key_len(c)];
    let mut iv = vec![0u8; iv_len(c)];
    OsRng.fill_bytes(&mut cek);
    OsRng.fill_bytes(&mut iv);
    let ct = encrypt_content(c, &cek, &iv, pt);
    let wrapped = pubkey.encrypt(&mut OsRng, Pkcs1v15Encrypt, &cek).unwrap();
    let ktri = KeyTransRecipientInfo {
        version: CmsVersion::V0,
        rid: RecipientIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber { issuer: recipient.tbs_certificate.issuer.clone(), serial_number: recipient.tbs_certificate.serial_number.clone() }),
        key_enc_alg: AlgorithmIdentifierOwned { oid: oid("1.2.840.113549.1.1.1"), parameters: Some(Any::null()) },
        enc_key: OctetString::new(wrapped).unwrap(),
    };
    let ed = EnvelopedData {
        version: CmsVersion::V0,
        originator_info: None,
        recip_infos: RecipientInfos(SetOfVec::try_from(vec![RecipientInfo::Ktri(ktri)]).unwrap()),
        encrypted_content: EncryptedContentInfo {
            content_type: oid("1.2.840.113549.1.7.1"),
            content_enc_alg: AlgorithmIdentifierOwned { oid: oid(cipher_oid(c)), parameters: Some(octets(&iv)) },
            encrypted_content: Some(OctetString::new(ct).unwrap()),
        },
        unprotected_attrs: None,
    };
    ContentInfo { content_type: oid("1.2.840.113549.1.7.3"), content: Any::encode_from(&ed).unwrap() }.to_der().unwrap()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Digest1 {
    Sha1,
    Sha256,
}

pub struct ReqOpts<'a> {
    pub ca_cert_der: &'a [u8],
    pub signer_cert_der: &'a [u8],
    pub signer_key: &'a RsaPrivateKey,
    pub csr_der: &'a [u8],
    pub message_type: &'a str,
    pub cipher: ContentCipher,
    pub digest: Digest1,
    pub transaction_id: &'a str,
}

pub struct Sent {
    pub message: Vec<u8>,
    pub sender_nonce: Vec<u8>,
}

/// A signed SCEP message with the given inner content (`pkcs_req` encrypts a CSR; tests may pass anything).
pub fn scep_message(o: &ReqOpts, content_info: &[u8]) -> Sent {
    let signer = Certificate::from_der(o.signer_cert_der).unwrap();
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let digest_alg = AlgorithmIdentifierOwned { oid: oid(if o.digest == Digest1::Sha1 { "1.3.14.3.2.26" } else { "2.16.840.1.101.3.4.2.1" }), parameters: Some(Any::null()) };
    let md = if o.digest == Digest1::Sha1 { Sha1::digest(content_info).to_vec() } else { Sha256::digest(content_info).to_vec() };
    let mut attrs = SetOfVec::<Attribute>::new();
    for a in [
        attr("1.2.840.113549.1.9.3", Any::encode_from(&oid("1.2.840.113549.1.7.1")).unwrap()),
        attr("1.2.840.113549.1.9.4", octets(&md)),
        attr("2.16.840.1.113733.1.9.2", printable(o.message_type)),
        attr("2.16.840.1.113733.1.9.7", printable(o.transaction_id)),
        attr("2.16.840.1.113733.1.9.5", octets(&nonce)),
    ] {
        attrs.insert(a).unwrap();
    }
    let to_sign = attrs.to_der().unwrap();
    let sig = match o.digest {
        Digest1::Sha1 => o.signer_key.sign_with_rng(&mut OsRng, Pkcs1v15Sign::new::<Sha1>(), &Sha1::digest(&to_sign)).unwrap(),
        Digest1::Sha256 => o.signer_key.sign_with_rng(&mut OsRng, Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(&to_sign)).unwrap(),
    };
    let si = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber { issuer: signer.tbs_certificate.issuer.clone(), serial_number: signer.tbs_certificate.serial_number.clone() }),
        digest_alg: digest_alg.clone(),
        signed_attrs: Some(attrs),
        signature_algorithm: AlgorithmIdentifierOwned { oid: oid("1.2.840.113549.1.1.1"), parameters: Some(Any::null()) },
        signature: OctetString::new(sig).unwrap(),
        unsigned_attrs: None,
    };
    let mut certs = SetOfVec::new();
    certs.insert(CertificateChoices::Certificate(signer)).unwrap();
    let sd = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: SetOfVec::try_from(vec![digest_alg]).unwrap(),
        encap_content_info: EncapsulatedContentInfo { econtent_type: oid("1.2.840.113549.1.7.1"), econtent: Some(octets(content_info)) },
        certificates: Some(CertificateSet(certs)),
        crls: None,
        signer_infos: SignerInfos(SetOfVec::try_from(vec![si]).unwrap()),
    };
    let message = ContentInfo { content_type: oid("1.2.840.113549.1.7.2"), content: Any::encode_from(&sd).unwrap() }.to_der().unwrap();
    Sent { message, sender_nonce: nonce.to_vec() }
}

pub fn pkcs_req(o: &ReqOpts) -> Sent {
    scep_message(o, &envelope(o.ca_cert_der, o.csr_der, o.cipher))
}

pub struct CertRep {
    pub signer_cert_der: Vec<u8>,
    pub status: String,
    pub fail_info: Option<String>,
    pub message_type: String,
    pub transaction_id: String,
    pub recipient_nonce: Vec<u8>,
    pub sender_nonce: Vec<u8>,
    /// The EnvelopedData ContentInfo in the content, if any.
    pub content: Option<Vec<u8>>,
}

fn text(a: &[Attribute], o: &str) -> Option<String> {
    a.iter().find(|x| x.oid == oid(o)).and_then(|x| x.values.iter().next()).map(|v| String::from_utf8(v.value().to_vec()).unwrap())
}

fn bytes(a: &[Attribute], o: &str) -> Vec<u8> {
    a.iter().find(|x| x.oid == oid(o)).and_then(|x| x.values.iter().next()).map(|v| v.value().to_vec()).unwrap_or_default()
}

/// Verifies a CertRep with the CA certificate and reads its attributes.
pub fn parse_certrep(reply: &[u8], ca_cert_der: &[u8]) -> CertRep {
    let v = fc_pki::cms_verify(reply, None).expect("the CertRep verifies");
    assert_eq!(v.signer_cert_der, ca_cert_der, "the CertRep is signed by the CA");
    let ci = ContentInfo::from_der(reply).unwrap();
    let sd: SignedData = ci.content.decode_as().unwrap();
    let si = sd.signer_infos.0.iter().next().unwrap();
    assert_eq!(si.digest_alg.oid, oid("2.16.840.1.101.3.4.2.1"), "SHA-256");
    let attrs: Vec<Attribute> = si.signed_attrs.as_ref().unwrap().iter().cloned().collect();
    CertRep {
        signer_cert_der: v.signer_cert_der,
        status: text(&attrs, "2.16.840.1.113733.1.9.3").unwrap(),
        fail_info: text(&attrs, "2.16.840.1.113733.1.9.4"),
        message_type: text(&attrs, "2.16.840.1.113733.1.9.2").unwrap(),
        transaction_id: text(&attrs, "2.16.840.1.113733.1.9.7").unwrap(),
        recipient_nonce: bytes(&attrs, "2.16.840.1.113733.1.9.6"),
        sender_nonce: bytes(&attrs, "2.16.840.1.113733.1.9.5"),
        content: v.content,
    }
}

/// What a device does with a successful CertRep: decrypt with its signing key, take the certificate out.
pub fn extract_certificate(rep: &CertRep, signer_cert_der: &[u8], signer_key: &RsaPrivateKey) -> Vec<u8> {
    let degenerate = fc_pki::cms_decrypt(signer_cert_der, &pkcs8(signer_key), rep.content.as_ref().unwrap()).expect("the device decrypts the reply");
    let ci = ContentInfo::from_der(&degenerate).unwrap();
    let sd: SignedData = ci.content.decode_as().unwrap();
    assert!(sd.signer_infos.0.is_empty(), "certs-only");
    let certs: Vec<_> = sd.certificates.unwrap().0.iter().cloned().collect();
    assert_eq!(certs.len(), 1, "the issued certificate alone, as the Go depot sends it");
    let CertificateChoices::Certificate(c) = &certs[0] else { panic!("not a certificate") };
    c.to_der().unwrap()
}
