//! PKCS#10 certificate requests: parsing, the proof-of-possession signature, and what SCEP and issuing need from one.

use crate::algs::*;
use crate::error::IssueError;
use crate::x509util::*;
use der::{AnyRef, Decode, Encode, Reader, SliceReader, Tag, TagNumber, Tagged};
use rsa::traits::PublicKeyParts;
use spki::SubjectPublicKeyInfoOwned;
use x509_cert::attr::Attribute;
use x509_cert::ext::Extension;
use x509_cert::name::Name;

/// The smallest RSA key the authority will certify.
pub const MIN_RSA_BITS: usize = 2048;
const MAX_RSA_BITS: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    Rsa { bits: usize },
    EcdsaP256,
    EcdsaP384,
}

/// What a certificate request says, for a caller deciding whether to issue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsrInfo {
    /// The subject as RFC 4514 text, for example `CN=device 1234,O=Example`.
    pub subject: String,
    pub common_name: Option<String>,
    /// The requested public key as a DER SubjectPublicKeyInfo.
    pub public_key_info_der: Vec<u8>,
    pub key_algorithm: KeyAlgorithm,
}

pub(crate) struct ParsedCsr {
    pub subject: Name,
    pub spki: SubjectPublicKeyInfoOwned,
    pub challenge: Option<String>,
    /// The subjectAltName extension from the request's extensionRequest attribute, if there is one.
    pub san: Option<Extension>,
    pub info: CsrInfo,
}

fn bad(e: impl ToString) -> IssueError {
    IssueError::BadCsr(e.to_string())
}

fn key_algorithm(spki: &SubjectPublicKeyInfoOwned) -> Result<KeyAlgorithm, IssueError> {
    if spki.algorithm.oid == RSA_ENCRYPTION {
        let key = rsa_public_key(spki).ok_or_else(|| IssueError::UnsupportedKey("malformed RSA public key".into()))?;
        let bits = key.n().bits();
        if bits < MIN_RSA_BITS {
            return Err(IssueError::UnsupportedKey(format!("RSA keys under {MIN_RSA_BITS} bits are refused")));
        }
        if bits > MAX_RSA_BITS {
            return Err(IssueError::UnsupportedKey(format!("RSA keys over {MAX_RSA_BITS} bits are refused")));
        }
        Ok(KeyAlgorithm::Rsa { bits })
    } else if spki.algorithm.oid == EC_PUBLIC_KEY {
        // The two curves of Apple's hardware-bound keys (ECSECPrimeRandom, 256 or 384 bits).
        match ec_curve(spki) {
            Some(Curve::P256) => {
                p256::ecdsa::VerifyingKey::from_sec1_bytes(spki.subject_public_key.raw_bytes()).map_err(|_| IssueError::UnsupportedKey("not a point on P-256".into()))?;
                Ok(KeyAlgorithm::EcdsaP256)
            }
            Some(Curve::P384) => {
                p384::ecdsa::VerifyingKey::from_sec1_bytes(spki.subject_public_key.raw_bytes()).map_err(|_| IssueError::UnsupportedKey("not a point on P-384".into()))?;
                Ok(KeyAlgorithm::EcdsaP384)
            }
            None => Err(IssueError::UnsupportedKey("only the P-256 and P-384 curves are accepted".into())),
        }
    } else {
        Err(IssueError::UnsupportedKey(format!("public key algorithm {}", spki.algorithm.oid)))
    }
}

/// Parses a CSR and verifies its signature with its own public key (RSA PKCS#1 v1.5 or ECDSA P-256; SHA-1, 256,
/// 384 or 512). The TBS bytes are verified as received, so a request from a sender that does not sort its
/// attributes in DER order still verifies.
pub(crate) fn parse(csr_der: &[u8]) -> Result<ParsedCsr, IssueError> {
    let parts = split_signed(csr_der).map_err(bad)?;
    let tbs_any = AnyRef::from_der(parts.tbs).map_err(bad)?;
    if tbs_any.tag() != Tag::Sequence {
        return Err(bad("the request body is not a SEQUENCE"));
    }
    let mut r = SliceReader::new(tbs_any.value()).map_err(bad)?;
    let version = u8::decode(&mut r).map_err(bad)?;
    if version != 0 {
        return Err(bad("unsupported request version"));
    }
    let subject = Name::decode(&mut r).map_err(bad)?;
    let spki = SubjectPublicKeyInfoOwned::decode(&mut r).map_err(bad)?;
    let attrs_any = AnyRef::decode(&mut r).map_err(bad)?;
    if attrs_any.tag() != (Tag::ContextSpecific { constructed: true, number: TagNumber::N0 }) {
        return Err(bad("missing attributes"));
    }
    r.finish(()).map_err(bad)?;

    let mut challenge = None;
    let mut san = None;
    let mut ar = SliceReader::new(attrs_any.value()).map_err(bad)?;
    while !ar.is_finished() {
        let a = Attribute::decode(&mut ar).map_err(bad)?;
        let Some(v) = a.values.iter().next() else { continue };
        if a.oid == ATTR_CHALLENGE_PASSWORD {
            challenge = Some(string_value(v).ok_or_else(|| bad("the challengePassword is not a string"))?);
        } else if a.oid == ATTR_EXTENSION_REQUEST {
            let exts: Vec<Extension> = v.decode_as().map_err(bad)?;
            san = exts.into_iter().find(|e| e.extn_id == OID_SUBJECT_ALT_NAME);
        }
    }

    let (family, hash) = resolve_sig_alg(parts.alg.oid, None).ok_or_else(|| IssueError::UnsupportedKey(format!("signature algorithm {}", parts.alg.oid)))?;
    match verify_signature(&spki, family, hash, parts.tbs, parts.signature.raw_bytes()) {
        Ok(()) => {}
        Err(SigFail::Bad) => return Err(IssueError::BadCsrSignature),
        Err(SigFail::Unsupported(s)) => return Err(IssueError::UnsupportedKey(s)),
    }
    let key_algorithm = key_algorithm(&spki)?;
    let info = CsrInfo { subject: subject.to_string(), common_name: common_name(&subject), public_key_info_der: spki.to_der().map_err(bad)?, key_algorithm };
    Ok(ParsedCsr { subject, spki, challenge, san, info })
}

/// Reads a CSR without issuing anything: its subject, key and (verified) self-signature.
pub fn inspect_csr(csr_der: &[u8]) -> Result<CsrInfo, IssueError> {
    parse(csr_der).map(|p| p.info)
}

