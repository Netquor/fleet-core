//! Small X.509 helpers: names, times, extensions, serials, and signing a TBSCertificate.

use crate::algs::*;
use der::asn1::{BitString, GeneralizedTime, ObjectIdentifier as Oid, OctetString, SetOfVec, UtcTime};
use der::oid::AssociatedOid;
use der::{Any, AnyRef, Decode, Encode, Reader, SliceReader, Tag, Tagged};
use rand_core::{OsRng, RngCore};
use rsa::{Pkcs1v15Sign, RsaPrivateKey};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use std::time::Duration;
use time::OffsetDateTime;
use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::certificate::{Certificate, TbsCertificate};
use x509_cert::ext::Extension;
use x509_cert::name::{Name, RdnSequence, RelativeDistinguishedName};
use x509_cert::time::Time;

/// A subject for a certificate the authority names itself (an override, or the CA's own).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubjectName {
    pub common_name: String,
    pub organization: Option<String>,
    pub organizational_unit: Option<String>,
    /// Two letters.
    pub country: Option<String>,
}

pub(crate) fn rsa_alg_null() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned { oid: RSA_ENCRYPTION, parameters: Some(Any::null()) }
}

pub(crate) fn sha256_with_rsa() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned { oid: SHA256_WITH_RSA, parameters: Some(Any::null()) }
}

pub(crate) fn alg(oid: Oid) -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned { oid, parameters: None }
}

fn rdn(oid: Oid, value: &str, tag: Tag) -> Result<RelativeDistinguishedName, String> {
    let any = Any::new(tag, value.as_bytes().to_vec()).map_err(|e| e.to_string())?;
    let set = SetOfVec::try_from(vec![AttributeTypeAndValue { oid, value: any }]).map_err(|e| e.to_string())?;
    Ok(RelativeDistinguishedName(set))
}

pub(crate) fn build_name(s: &SubjectName) -> Result<Name, String> {
    if s.common_name.is_empty() {
        return Err("a subject needs a common name".into());
    }
    let mut v = Vec::new();
    if let Some(c) = s.country.as_deref().filter(|c| !c.is_empty()) {
        if c.len() != 2 || !c.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err("a country is two letters".into());
        }
        v.push(rdn(OID_C, c, Tag::PrintableString)?);
    }
    if let Some(o) = s.organization.as_deref().filter(|c| !c.is_empty()) {
        v.push(rdn(OID_O, o, Tag::Utf8String)?);
    }
    if let Some(o) = s.organizational_unit.as_deref().filter(|c| !c.is_empty()) {
        v.push(rdn(OID_OU, o, Tag::Utf8String)?);
    }
    v.push(rdn(OID_CN, &s.common_name, Tag::Utf8String)?);
    Ok(RdnSequence(v))
}

pub(crate) fn string_value(v: &Any) -> Option<String> {
    match v.tag() {
        Tag::Utf8String | Tag::PrintableString | Tag::Ia5String | Tag::TeletexString => core::str::from_utf8(v.value()).ok().map(str::to_owned),
        Tag::BmpString => {
            let units = v.value().chunks(2).filter(|c| c.len() == 2).map(|c| u16::from_be_bytes([c[0], c[1]]));
            char::decode_utf16(units).collect::<Result<String, _>>().ok()
        }
        _ => None,
    }
}

pub(crate) fn common_name(name: &Name) -> Option<String> {
    name.0.iter().flat_map(|r| r.0.iter()).find(|a| a.oid == OID_CN).and_then(|a| string_value(&a.value))
}

pub(crate) fn time_from_unix(secs: i64) -> Result<Time, String> {
    let d = Duration::from_secs(u64::try_from(secs).map_err(|_| "a date before 1970".to_string())?);
    // RFC 5280 4.1.2.5: UTCTime through 2049, GeneralizedTime from 2050.
    match UtcTime::from_unix_duration(d) {
        Ok(t) => Ok(Time::UtcTime(t)),
        Err(_) => GeneralizedTime::from_unix_duration(d).map(Time::GeneralTime).map_err(|e| e.to_string()),
    }
}

pub(crate) fn unix_secs(t: &Time) -> i64 {
    i64::try_from(t.to_unix_duration().as_secs()).unwrap_or(i64::MAX)
}

pub(crate) fn datetime(secs: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(secs).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

pub(crate) fn extension<T: AssociatedOid + Encode>(value: &T, critical: bool) -> Result<Extension, String> {
    let der = value.to_der().map_err(|e| e.to_string())?;
    Ok(Extension { extn_id: T::OID, critical, extn_value: OctetString::new(der).map_err(|e| e.to_string())? })
}

/// RFC 5280 4.2.1.2 method 1: SHA-1 of the subjectPublicKey bits.
pub(crate) fn key_identifier(spki: &SubjectPublicKeyInfoOwned) -> Vec<u8> {
    Sha1::digest(spki.subject_public_key.raw_bytes()).to_vec()
}

/// A random positive serial of `len` bytes whose first byte is not zero.
pub(crate) fn random_serial() -> Vec<u8> {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b[0] &= 0x7f;
    if b[0] == 0 {
        b[0] = 0x40 | (b[1] & 0x3f);
        if b[0] == 0 {
            b[0] = 1;
        }
    }
    b.to_vec()
}

/// Uppercase hex without leading zero bytes, as `fc-apple` records serials.
pub(crate) fn serial_hex(bytes: &[u8]) -> String {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len().saturating_sub(1));
    bytes.get(start..).unwrap_or_default().iter().map(|b| format!("{b:02X}")).collect()
}

pub(crate) fn parse_cert(der: &[u8]) -> Result<Certificate, String> {
    Certificate::from_der(der).map_err(|e| e.to_string())
}

/// Signs a TBSCertificate with sha256WithRSAEncryption.
pub(crate) fn sign_certificate(tbs: TbsCertificate, key: &RsaPrivateKey) -> Result<Vec<u8>, String> {
    let tbs_der = tbs.to_der().map_err(|e| e.to_string())?;
    let sig = sign_rsa_sha256(key, &tbs_der)?;
    let cert = Certificate { tbs_certificate: tbs, signature_algorithm: sha256_with_rsa(), signature: BitString::from_bytes(&sig).map_err(|e| e.to_string())? };
    cert.to_der().map_err(|e| e.to_string())
}

/// RSASSA-PKCS1-v1_5 over SHA-256, with blinding.
pub(crate) fn sign_rsa_sha256(key: &RsaPrivateKey, message: &[u8]) -> Result<Vec<u8>, String> {
    let digest = Sha256::digest(message);
    key.sign_with_rng(&mut OsRng, Pkcs1v15Sign::new::<Sha256>(), &digest).map_err(|e| e.to_string())
}

/// The three parts of `SEQUENCE { tbs, signatureAlgorithm, signature }` (a certificate or a CSR), with the TBS as
/// the sender encoded it: a signature covers those bytes, not a re-encoding of them.
pub(crate) struct SignedParts<'a> {
    pub tbs: &'a [u8],
    pub alg: AlgorithmIdentifierOwned,
    pub signature: BitString,
}

pub(crate) fn split_signed(der: &[u8]) -> Result<SignedParts<'_>, String> {
    let outer = AnyRef::from_der(der).map_err(|e| e.to_string())?;
    if outer.tag() != Tag::Sequence {
        return Err("not a SEQUENCE".into());
    }
    let mut r = SliceReader::new(outer.value()).map_err(|e| e.to_string())?;
    let tbs = r.tlv_bytes().map_err(|e| e.to_string())?;
    let alg = AlgorithmIdentifierOwned::decode(&mut r).map_err(|e| e.to_string())?;
    let signature = BitString::decode(&mut r).map_err(|e| e.to_string())?;
    r.finish(()).map_err(|e| e.to_string())?;
    Ok(SignedParts { tbs, alg, signature })
}

pub(crate) fn unix_secs_of(t: OffsetDateTime) -> i64 {
    t.unix_timestamp()
}
