//! Object identifiers, hashes and signature verification shared by the other modules.

use der::asn1::ObjectIdentifier as Oid;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::{Pkcs1v15Sign, RsaPublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use spki::SubjectPublicKeyInfoOwned;

pub(crate) const ID_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.1");
pub(crate) const ID_SIGNED_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.2");
pub(crate) const ID_ENVELOPED_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.3");
pub(crate) const ATTR_CONTENT_TYPE: Oid = Oid::new_unwrap("1.2.840.113549.1.9.3");
pub(crate) const ATTR_MESSAGE_DIGEST: Oid = Oid::new_unwrap("1.2.840.113549.1.9.4");
pub(crate) const ATTR_SIGNING_TIME: Oid = Oid::new_unwrap("1.2.840.113549.1.9.5");
pub(crate) const ATTR_CHALLENGE_PASSWORD: Oid = Oid::new_unwrap("1.2.840.113549.1.9.7");
pub(crate) const ATTR_EXTENSION_REQUEST: Oid = Oid::new_unwrap("1.2.840.113549.1.9.14");

pub(crate) const RSA_ENCRYPTION: Oid = Oid::new_unwrap("1.2.840.113549.1.1.1");
pub(crate) const SHA256_WITH_RSA: Oid = Oid::new_unwrap("1.2.840.113549.1.1.11");
pub(crate) const EC_PUBLIC_KEY: Oid = Oid::new_unwrap("1.2.840.10045.2.1");
pub(crate) const SECP256R1: Oid = Oid::new_unwrap("1.2.840.10045.3.1.7");
pub(crate) const SECP384R1: Oid = Oid::new_unwrap("1.3.132.0.34");

pub(crate) const OID_CN: Oid = Oid::new_unwrap("2.5.4.3");
pub(crate) const OID_C: Oid = Oid::new_unwrap("2.5.4.6");
pub(crate) const OID_O: Oid = Oid::new_unwrap("2.5.4.10");
pub(crate) const OID_OU: Oid = Oid::new_unwrap("2.5.4.11");
pub(crate) const OID_SUBJECT_ALT_NAME: Oid = Oid::new_unwrap("2.5.29.17");
pub(crate) const OID_SUBJECT_KEY_ID: Oid = Oid::new_unwrap("2.5.29.14");
pub(crate) const OID_BASIC_CONSTRAINTS: Oid = Oid::new_unwrap("2.5.29.19");
pub(crate) const ID_KP_CLIENT_AUTH: Oid = Oid::new_unwrap("1.3.6.1.5.5.7.3.2");

pub(crate) const SCEP_MESSAGE_TYPE: Oid = Oid::new_unwrap("2.16.840.1.113733.1.9.2");
pub(crate) const SCEP_PKI_STATUS: Oid = Oid::new_unwrap("2.16.840.1.113733.1.9.3");
pub(crate) const SCEP_FAIL_INFO: Oid = Oid::new_unwrap("2.16.840.1.113733.1.9.4");
pub(crate) const SCEP_SENDER_NONCE: Oid = Oid::new_unwrap("2.16.840.1.113733.1.9.5");
pub(crate) const SCEP_RECIPIENT_NONCE: Oid = Oid::new_unwrap("2.16.840.1.113733.1.9.6");
pub(crate) const SCEP_TRANSACTION_ID: Oid = Oid::new_unwrap("2.16.840.1.113733.1.9.7");

pub(crate) const DES_CBC: Oid = Oid::new_unwrap("1.3.14.3.2.7");
pub(crate) const DES_EDE3_CBC: Oid = Oid::new_unwrap("1.2.840.113549.3.7");
pub(crate) const AES128_CBC: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.1.2");
pub(crate) const AES192_CBC: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.1.22");
pub(crate) const AES256_CBC: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.1.42");

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub(crate) fn from_oid(o: Oid) -> Option<Self> {
        const SHA1: Oid = Oid::new_unwrap("1.3.14.3.2.26");
        const SHA256: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.1");
        const SHA384: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.2");
        const SHA512: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.3");
        Some(if o == SHA1 {
            Self::Sha1
        } else if o == SHA256 {
            Self::Sha256
        } else if o == SHA384 {
            Self::Sha384
        } else if o == SHA512 {
            Self::Sha512
        } else {
            return None;
        })
    }

    pub(crate) fn oid(self) -> Oid {
        Oid::new_unwrap(match self {
            Self::Sha1 => "1.3.14.3.2.26",
            Self::Sha256 => "2.16.840.1.101.3.4.2.1",
            Self::Sha384 => "2.16.840.1.101.3.4.2.2",
            Self::Sha512 => "2.16.840.1.101.3.4.2.3",
        })
    }

    pub(crate) fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => Sha1::digest(data).to_vec(),
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Family {
    Rsa,
    Ecdsa,
}

/// Maps a signature algorithm OID to its key family and hash. The bare `rsaEncryption` and `id-ecPublicKey` forms
/// (what CMS signers write) take their hash from `digest`, the SignerInfo's digestAlgorithm.
pub(crate) fn resolve_sig_alg(oid: Oid, digest: Option<Hash>) -> Option<(Family, Hash)> {
    const TABLE: [(&str, Family, Option<Hash>); 10] = [
        ("1.2.840.113549.1.1.1", Family::Rsa, None),
        ("1.2.840.113549.1.1.5", Family::Rsa, Some(Hash::Sha1)),
        ("1.2.840.113549.1.1.11", Family::Rsa, Some(Hash::Sha256)),
        ("1.2.840.113549.1.1.12", Family::Rsa, Some(Hash::Sha384)),
        ("1.2.840.113549.1.1.13", Family::Rsa, Some(Hash::Sha512)),
        ("1.2.840.10045.2.1", Family::Ecdsa, None),
        ("1.2.840.10045.4.1", Family::Ecdsa, Some(Hash::Sha1)),
        ("1.2.840.10045.4.3.2", Family::Ecdsa, Some(Hash::Sha256)),
        ("1.2.840.10045.4.3.3", Family::Ecdsa, Some(Hash::Sha384)),
        ("1.2.840.10045.4.3.4", Family::Ecdsa, Some(Hash::Sha512)),
    ];
    let s = oid.to_string();
    TABLE.iter().find(|(t, _, _)| *t == s).and_then(|(_, f, h)| Some((*f, (*h).or(digest)?)))
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SigFail {
    Bad,
    Unsupported(String),
}

pub(crate) fn rsa_public_key(spki: &SubjectPublicKeyInfoOwned) -> Option<RsaPublicKey> {
    if spki.algorithm.oid != RSA_ENCRYPTION {
        return None;
    }
    RsaPublicKey::from_pkcs1_der(spki.subject_public_key.raw_bytes()).ok()
}

/// Verifies `sig` over `message` (hashed here with `hash`) with the key in `spki`.
pub(crate) fn verify_signature(spki: &SubjectPublicKeyInfoOwned, family: Family, hash: Hash, message: &[u8], sig: &[u8]) -> Result<(), SigFail> {
    let digest = hash.digest(message);
    match family {
        Family::Rsa => {
            let key = rsa_public_key(spki).ok_or_else(|| SigFail::Unsupported("the signature algorithm does not match the certificate's key type".into()))?;
            let scheme = match hash {
                Hash::Sha1 => Pkcs1v15Sign::new::<Sha1>(),
                Hash::Sha256 => Pkcs1v15Sign::new::<Sha256>(),
                Hash::Sha384 => Pkcs1v15Sign::new::<Sha384>(),
                Hash::Sha512 => Pkcs1v15Sign::new::<Sha512>(),
            };
            key.verify(scheme, &digest, sig).map_err(|_| SigFail::Bad)
        }
        Family::Ecdsa => verify_ecdsa(spki, &digest, sig),
    }
}

/// The curves of the EC keys the authority knows how to verify (and, for a device's CSR, certify).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Curve {
    P256,
    P384,
}

/// The curve of an EC public key, when it is one of the two Apple's Secure Enclave keys use (ECSECPrimeRandom, 256
/// or 384 bits).
pub(crate) fn ec_curve(spki: &SubjectPublicKeyInfoOwned) -> Option<Curve> {
    if spki.algorithm.oid != EC_PUBLIC_KEY {
        return None;
    }
    match spki.algorithm.parameters.as_ref().and_then(|p| p.decode_as::<Oid>().ok())? {
        c if c == SECP256R1 => Some(Curve::P256),
        c if c == SECP384R1 => Some(Curve::P384),
        _ => None,
    }
}

/// An ECDSA signature in DER over an already hashed message, by a P-256 or P-384 key.
fn verify_ecdsa(spki: &SubjectPublicKeyInfoOwned, digest: &[u8], sig: &[u8]) -> Result<(), SigFail> {
    if spki.algorithm.oid != EC_PUBLIC_KEY {
        return Err(SigFail::Unsupported("the signature algorithm does not match the certificate's key type".into()));
    }
    match ec_curve(spki) {
        Some(Curve::P256) => {
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(spki.subject_public_key.raw_bytes()).map_err(|_| SigFail::Bad)?;
            let sig = p256::ecdsa::Signature::from_der(sig).map_err(|_| SigFail::Bad)?;
            key.verify_prehash(digest, &sig).map_err(|_| SigFail::Bad)
        }
        Some(Curve::P384) => {
            let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(spki.subject_public_key.raw_bytes()).map_err(|_| SigFail::Bad)?;
            let sig = p384::ecdsa::Signature::from_der(sig).map_err(|_| SigFail::Bad)?;
            key.verify_prehash(digest, &sig).map_err(|_| SigFail::Bad)
        }
        None => Err(SigFail::Unsupported("EC curve other than P-256 and P-384".into())),
    }
}

/// A raw `r || s` ECDSA signature (what JWS ES256 and ES384 carry) over `message`, hashed with `hash`.
pub(crate) fn verify_ecdsa_raw(spki: &SubjectPublicKeyInfoOwned, hash: Hash, message: &[u8], sig: &[u8]) -> Result<(), SigFail> {
    let digest = hash.digest(message);
    match ec_curve(spki) {
        Some(Curve::P256) => {
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(spki.subject_public_key.raw_bytes()).map_err(|_| SigFail::Bad)?;
            let sig = p256::ecdsa::Signature::from_slice(sig).map_err(|_| SigFail::Bad)?;
            key.verify_prehash(&digest, &sig).map_err(|_| SigFail::Bad)
        }
        Some(Curve::P384) => {
            let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(spki.subject_public_key.raw_bytes()).map_err(|_| SigFail::Bad)?;
            let sig = p384::ecdsa::Signature::from_slice(sig).map_err(|_| SigFail::Bad)?;
            key.verify_prehash(&digest, &sig).map_err(|_| SigFail::Bad)
        }
        None => Err(SigFail::Unsupported("EC curve other than P-256 and P-384".into())),
    }
}
