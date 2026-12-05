//! A test attestation authority: signs Apple-shaped attestation certificates, so the whole `device-attest-01` path runs in
//! tests without an Apple device. It exists only under the `test-util` feature, which no build of the server enables, and
//! its root is trusted only where a test names it (the `acme.trust_roots_pem` setting).
//!
//! Its shape follows what is known of Apple's: a P-384 root, a P-384 intermediate, and a leaf that certifies the device's
//! key (P-256 or P-384) and carries Apple's extensions (see `attest.rs`) with the freshness code, serial number, UDID and
//! the versions.

use crate::algs::*;
use crate::x509util::*;
use der::asn1::{BitString, OctetString};
use der::{Any, Encode};
use p384::ecdsa::{signature::Signer, SigningKey};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use time::OffsetDateTime;
use x509_cert::certificate::{Certificate, TbsCertificate, Version};
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};
use x509_cert::ext::Extension;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Validity;

const ECDSA_SHA384: Oid = Oid::new_unwrap("1.2.840.10045.4.3.3");
use der::asn1::ObjectIdentifier as Oid;

/// What a test says about the device being attested.
#[derive(Debug, Clone)]
pub struct DeviceFacts {
    /// The attested key, a DER SubjectPublicKeyInfo.
    pub public_key_spki_der: Vec<u8>,
    pub serial_number: Option<String>,
    pub udid: Option<String>,
    pub os_version: Option<String>,
    pub sepos_version: Option<String>,
    /// The freshness code to embed. [`freshness_for`] gives the right one for a token.
    pub freshness: Option<Vec<u8>>,
    /// Write each extension value as a DER string or octet string instead of raw bytes.
    pub der_wrapped: bool,
    /// The leaf's validity: `None` is a day before and a year after `now`.
    pub validity: Option<(OffsetDateTime, OffsetDateTime)>,
}

impl DeviceFacts {
    pub fn new(public_key_spki_der: Vec<u8>, token: &str) -> Self {
        Self {
            public_key_spki_der,
            serial_number: Some("C02TEST0001".into()),
            udid: Some("00008103-000A1B2C3D4E5F60".into()),
            os_version: Some("17.2".into()),
            sepos_version: Some("21C62".into()),
            freshness: Some(freshness_for(token)),
            der_wrapped: false,
            validity: None,
        }
    }
}

/// The freshness code a device embeds for the challenge `token`: its SHA-256.
pub fn freshness_for(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

struct Signer384 {
    key: SigningKey,
    name: x509_cert::name::Name,
    cert: Certificate,
}

/// A root, an intermediate under it, and the means to sign leaves.
pub struct TestAttestationAuthority {
    root: Signer384,
    intermediate: Signer384,
}

fn spki_of(key: &SigningKey) -> SubjectPublicKeyInfoOwned {
    let point = key.verifying_key().to_encoded_point(false);
    SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned { oid: EC_PUBLIC_KEY, parameters: Some(Any::encode_from(&SECP384R1).unwrap()) },
        subject_public_key: BitString::from_bytes(point.as_bytes()).unwrap(),
    }
}

fn sign_tbs(tbs: TbsCertificate, key: &SigningKey) -> Certificate {
    let sig: p384::ecdsa::Signature = key.sign(&tbs.to_der().unwrap());
    Certificate {
        tbs_certificate: tbs,
        signature_algorithm: AlgorithmIdentifierOwned { oid: ECDSA_SHA384, parameters: None },
        signature: BitString::from_bytes(sig.to_der().as_bytes()).unwrap(),
    }
}

fn tbs(subject: x509_cert::name::Name, issuer: x509_cert::name::Name, spki: SubjectPublicKeyInfoOwned, nb: i64, na: i64, extensions: Vec<Extension>) -> TbsCertificate {
    TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&random_serial()).unwrap(),
        signature: AlgorithmIdentifierOwned { oid: ECDSA_SHA384, parameters: None },
        issuer,
        validity: Validity { not_before: time_from_unix(nb).unwrap(), not_after: time_from_unix(na).unwrap() },
        subject,
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    }
}

fn ca_extensions(path_len: u8) -> Vec<Extension> {
    vec![extension(&BasicConstraints { ca: true, path_len_constraint: Some(path_len) }, true).unwrap(), extension(&KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign), true).unwrap()]
}

fn name(cn: &str) -> x509_cert::name::Name {
    build_name(&SubjectName { common_name: cn.into(), organization: Some("Apple Inc.".into()), country: Some("US".into()), ..Default::default() }).unwrap()
}

impl TestAttestationAuthority {
    /// A fresh root and intermediate, valid from a day before `now` for twenty years.
    pub fn new(now: OffsetDateTime) -> Self {
        let (nb, na) = (now.unix_timestamp() - 86_400, now.unix_timestamp() + 20 * 365 * 86_400);
        let root_key = SigningKey::random(&mut OsRng);
        let root_name = name("Test Enterprise Attestation Root CA");
        let root_cert = sign_tbs(tbs(root_name.clone(), root_name.clone(), spki_of(&root_key), nb, na, ca_extensions(1)), &root_key);
        let inter_key = SigningKey::random(&mut OsRng);
        let inter_name = name("Test Enterprise Attestation Sub CA 1");
        let inter_cert = sign_tbs(tbs(inter_name.clone(), root_name.clone(), spki_of(&inter_key), nb, na, ca_extensions(0)), &root_key);
        Self {
            root: Signer384 { key: root_key, name: root_name, cert: root_cert },
            intermediate: Signer384 { key: inter_key, name: inter_name, cert: inter_cert },
        }
    }

    pub fn root_der(&self) -> Vec<u8> {
        self.root.cert.to_der().unwrap()
    }

    pub fn root_pem(&self) -> String {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(self.root_der());
        let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
        out
    }

    /// The leaf and the intermediate, DER, as an attestation statement carries them.
    pub fn leaf_chain(&self, f: &DeviceFacts, now: OffsetDateTime) -> Vec<Vec<u8>> {
        let ext = |oid: &str, value: &[u8]| -> Extension {
            let v = if f.der_wrapped {
                let mut w = vec![0x04, u8::try_from(value.len()).unwrap()];
                w.extend_from_slice(value);
                w
            } else {
                value.to_vec()
            };
            Extension { extn_id: Oid::new_unwrap(oid), critical: false, extn_value: OctetString::new(v).unwrap() }
        };
        let mut exts = Vec::new();
        if let Some(fr) = &f.freshness {
            exts.push(ext(crate::attest::OID_FRESHNESS_CODE, fr));
        }
        for (oid, v) in [
            (crate::attest::OID_SERIAL_NUMBER, &f.serial_number),
            (crate::attest::OID_UDID, &f.udid),
            (crate::attest::OID_OS_VERSION, &f.os_version),
            (crate::attest::OID_SEPOS_VERSION, &f.sepos_version),
        ] {
            if let Some(v) = v {
                exts.push(ext(oid, v.as_bytes()));
            }
        }
        let (nb, na) = f.validity.map(|(a, b)| (a.unix_timestamp(), b.unix_timestamp())).unwrap_or((now.unix_timestamp() - 86_400, now.unix_timestamp() + 365 * 86_400));
        let spki = {
            use der::Decode;
            SubjectPublicKeyInfoOwned::from_der(&f.public_key_spki_der).unwrap()
        };
        let leaf = sign_tbs(tbs(name("Test device attestation"), self.intermediate.name.clone(), spki, nb, na, exts), &self.intermediate.key);
        vec![leaf.to_der().unwrap(), self.intermediate.cert.to_der().unwrap()]
    }

    /// The attestation object (CBOR) a device sends for `facts`.
    pub fn attestation_object(&self, f: &DeviceFacts, now: OffsetDateTime) -> Vec<u8> {
        use ciborium::value::Value;
        let x5c = self.leaf_chain(f, now).into_iter().map(Value::Bytes).collect();
        let obj = Value::Map(vec![
            (Value::Text("fmt".into()), Value::Text("apple".into())),
            (Value::Text("attStmt".into()), Value::Map(vec![(Value::Text("x5c".into()), Value::Array(x5c))])),
        ]);
        let mut out = Vec::new();
        ciborium::ser::into_writer(&obj, &mut out).unwrap();
        out
    }
}

/// An EC key pair for a test device: its SubjectPublicKeyInfo, DER.
pub fn p256_spki_of(key: &p256::ecdsa::SigningKey) -> Vec<u8> {
    let point = key.verifying_key().to_encoded_point(false);
    SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned { oid: EC_PUBLIC_KEY, parameters: Some(Any::encode_from(&SECP256R1).unwrap()) },
        subject_public_key: BitString::from_bytes(point.as_bytes()).unwrap(),
    }
    .to_der()
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attest::*;

    fn device() -> (p256::ecdsa::SigningKey, Vec<u8>) {
        let k = p256::ecdsa::SigningKey::random(&mut OsRng);
        let spki = p256_spki_of(&k);
        (k, spki)
    }

    #[test]
    fn a_good_attestation_verifies_and_reports_the_device() {
        let now = OffsetDateTime::now_utc();
        let auth = TestAttestationAuthority::new(now);
        let (_, spki) = device();
        let obj = auth.attestation_object(&DeviceFacts::new(spki.clone(), "tok-123"), now);
        let a = verify_attestation(&obj, "tok-123", &[auth.root_der()], now).unwrap();
        assert_eq!(a.public_key_spki_der, spki);
        assert_eq!(a.serial_number.as_deref(), Some("C02TEST0001"));
        assert_eq!(a.udid.as_deref(), Some("00008103-000A1B2C3D4E5F60"));
        assert_eq!(a.properties["sepos_version"], "21C62");
        assert_eq!(a.properties["os_version"], "17.2");
    }

    #[test]
    fn der_wrapped_values_are_read_the_same() {
        let now = OffsetDateTime::now_utc();
        let auth = TestAttestationAuthority::new(now);
        let mut f = DeviceFacts::new(device().1, "t");
        f.der_wrapped = true;
        let a = verify_attestation(&auth.attestation_object(&f, now), "t", &[auth.root_der()], now).unwrap();
        assert_eq!(a.serial_number.as_deref(), Some("C02TEST0001"));
    }

    #[test]
    fn user_enrollment_attestations_have_no_serial_or_udid() {
        let now = OffsetDateTime::now_utc();
        let auth = TestAttestationAuthority::new(now);
        let mut f = DeviceFacts::new(device().1, "t");
        (f.serial_number, f.udid) = (None, None);
        let a = verify_attestation(&auth.attestation_object(&f, now), "t", &[auth.root_der()], now).unwrap();
        assert_eq!((a.serial_number, a.udid), (None, None));
    }

    #[test]
    fn the_wrong_root_a_stale_token_and_the_wrong_time_are_refused() {
        let now = OffsetDateTime::now_utc();
        let auth = TestAttestationAuthority::new(now);
        let other = TestAttestationAuthority::new(now);
        let obj = auth.attestation_object(&DeviceFacts::new(device().1, "t1"), now);
        assert_eq!(verify_attestation(&obj, "t1", &[other.root_der()], now), Err(AttestError::Untrusted));
        assert_eq!(verify_attestation(&obj, "t1", &[], now), Err(AttestError::Untrusted));
        assert_eq!(verify_attestation(&obj, "t2", &[auth.root_der()], now), Err(AttestError::FreshnessMismatch));
        let later = now + time::Duration::days(400);
        assert_eq!(verify_attestation(&obj, "t1", &[auth.root_der()], later), Err(AttestError::Expired));
        // Apple's real root does not vouch for a test chain.
        assert_eq!(verify_attestation(&obj, "t1", &apple_attestation_roots(), now), Err(AttestError::Untrusted));
    }

    #[test]
    fn a_missing_freshness_code_and_a_bad_key_are_refused() {
        let now = OffsetDateTime::now_utc();
        let auth = TestAttestationAuthority::new(now);
        let mut f = DeviceFacts::new(device().1, "t");
        f.freshness = None;
        assert_eq!(verify_attestation(&auth.attestation_object(&f, now), "t", &[auth.root_der()], now), Err(AttestError::NoFreshness));
        f.freshness = Some(Vec::new());
        assert_eq!(verify_attestation(&auth.attestation_object(&f, now), "t", &[auth.root_der()], now), Err(AttestError::FreshnessMismatch));
        // An RSA key cannot be a Secure Enclave key.
        let rsa = rsa::RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let spki = {
            use rsa::pkcs8::EncodePublicKey;
            rsa::RsaPublicKey::from(&rsa).to_public_key_der().unwrap().as_bytes().to_vec()
        };
        let obj = auth.attestation_object(&DeviceFacts::new(spki, "t"), now);
        assert_eq!(verify_attestation(&obj, "t", &[auth.root_der()], now), Err(AttestError::BadKey));
    }

    #[test]
    fn a_tampered_leaf_does_not_verify() {
        let now = OffsetDateTime::now_utc();
        let auth = TestAttestationAuthority::new(now);
        let f = DeviceFacts::new(device().1, "t");
        let mut chain = auth.leaf_chain(&f, now);
        // Flip a bit inside the serial number text.
        let at = chain[0].windows(11).position(|w| w == b"C02TEST0001").unwrap();
        chain[0][at + 3] ^= 1;
        let obj = {
            use ciborium::value::Value;
            let mut out = Vec::new();
            let x5c = chain.into_iter().map(Value::Bytes).collect();
            let v = Value::Map(vec![
                (Value::Text("fmt".into()), Value::Text("apple".into())),
                (Value::Text("attStmt".into()), Value::Map(vec![(Value::Text("x5c".into()), Value::Array(x5c))])),
            ]);
            ciborium::ser::into_writer(&v, &mut out).unwrap();
            out
        };
        assert_eq!(verify_attestation(&obj, "t", &[auth.root_der()], now), Err(AttestError::Untrusted));
    }
}
