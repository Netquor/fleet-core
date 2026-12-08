//! The `Mdm-Signature` header: base64 of a detached CMS SignedData over the request body (Apple, "Pass an Identity
//! Certificate Through a Proxy"). The device signs with its identity certificate, which rides inside the message.
//!
//! Verified: RSA PKCS#1 v1.5 and ECDSA P-256 and P-384 (the curves of Apple's hardware-bound keys), with SHA-1, SHA-256, SHA-384 or SHA-512, with or without signed
//! attributes. Not verified: RSASSA-PSS, other curves, EdDSA. The signer's certificate is NOT validated against any
//! authority here (no chain, no dates); the caller decides whether it is trusted.

use crate::ber;
use crate::certificate::{device_certificate, DeviceCertificate};
use crate::error::SignatureError as E;
use base64::{engine::general_purpose::STANDARD, Engine};
use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier, SignerInfo};
use der::asn1::{ObjectIdentifier as Oid, OctetStringRef};
use der::{Decode, Encode, Tag, Tagged};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::{Pkcs1v15Sign, RsaPublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_cert::Certificate;

const SIGNED_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.2");
const CONTENT_TYPE: Oid = Oid::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: Oid = Oid::new_unwrap("1.2.840.113549.1.9.4");
const SUBJECT_KEY_ID: Oid = Oid::new_unwrap("2.5.29.14");

const RSA_ENCRYPTION: Oid = Oid::new_unwrap("1.2.840.113549.1.1.1");
const EC_PUBLIC_KEY: Oid = Oid::new_unwrap("1.2.840.10045.2.1");
const P256: Oid = Oid::new_unwrap("1.2.840.10045.3.1.7");
const P384: Oid = Oid::new_unwrap("1.3.132.0.34");

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

/// A digest on the stack: no allocation per request.
struct Digested {
    buf: [u8; 64],
    len: usize,
}

impl Digested {
    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

const SHA1: Oid = Oid::new_unwrap("1.3.14.3.2.26");
const SHA256: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.1");
const SHA384: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.2");
const SHA512: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.3");

impl Hash {
    fn from_oid(o: Oid) -> Option<Self> {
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

    fn digest(self, data: &[u8]) -> Digested {
        fn pack<D: Digest>(data: &[u8]) -> Digested {
            let out = D::digest(data);
            let mut buf = [0u8; 64];
            buf[..out.len()].copy_from_slice(&out);
            Digested { buf, len: out.len() }
        }
        match self {
            Self::Sha1 => pack::<Sha1>(data),
            Self::Sha256 => pack::<Sha256>(data),
            Self::Sha384 => pack::<Sha384>(data),
            Self::Sha512 => pack::<Sha512>(data),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    Rsa,
    Ecdsa,
}

/// Maps a SignerInfo signatureAlgorithm to its key family and, when the OID names one, its hash. The bare
/// `rsaEncryption` and `id-ecPublicKey` forms (what OpenSSL and Apple's own code write) leave the hash to digestAlgorithm.
fn signature_algorithm(o: Oid) -> Option<(Family, Option<Hash>)> {
    const TABLE: [(Oid, Family, Option<Hash>); 10] = [
        (Oid::new_unwrap("1.2.840.113549.1.1.1"), Family::Rsa, None),
        (Oid::new_unwrap("1.2.840.113549.1.1.5"), Family::Rsa, Some(Hash::Sha1)),
        (Oid::new_unwrap("1.2.840.113549.1.1.11"), Family::Rsa, Some(Hash::Sha256)),
        (Oid::new_unwrap("1.2.840.113549.1.1.12"), Family::Rsa, Some(Hash::Sha384)),
        (Oid::new_unwrap("1.2.840.113549.1.1.13"), Family::Rsa, Some(Hash::Sha512)),
        (Oid::new_unwrap("1.2.840.10045.2.1"), Family::Ecdsa, None),
        (Oid::new_unwrap("1.2.840.10045.4.1"), Family::Ecdsa, Some(Hash::Sha1)),
        (Oid::new_unwrap("1.2.840.10045.4.3.2"), Family::Ecdsa, Some(Hash::Sha256)),
        (Oid::new_unwrap("1.2.840.10045.4.3.3"), Family::Ecdsa, Some(Hash::Sha384)),
        (Oid::new_unwrap("1.2.840.10045.4.3.4"), Family::Ecdsa, Some(Hash::Sha512)),
    ];
    TABLE.iter().find(|(t, _, _)| *t == o).map(|(_, f, h)| (*f, *h))
}

fn subject_key_id(cert: &Certificate) -> Option<&[u8]> {
    let ext = cert.tbs_certificate.extensions.as_deref()?.iter().find(|e| e.extn_id == SUBJECT_KEY_ID)?;
    OctetStringRef::from_der(ext.extn_value.as_bytes()).ok().map(|o| o.as_bytes())
}

fn find_signer<'a>(sd: &'a SignedData, si: &SignerInfo) -> Option<&'a Certificate> {
    sd.certificates.as_ref()?.0.iter().find_map(|choice| {
        let CertificateChoices::Certificate(c) = choice else { return None };
        let hit = match &si.sid {
            SignerIdentifier::IssuerAndSerialNumber(is) => {
                is.serial_number == c.tbs_certificate.serial_number && is.issuer == c.tbs_certificate.issuer
            }
            SignerIdentifier::SubjectKeyIdentifier(ski) => subject_key_id(c) == Some(ski.0.as_bytes()),
        };
        hit.then_some(c)
    })
}

fn verify_with_key(cert: &Certificate, family: Family, hash: Hash, digest: &Digested, sig: &[u8]) -> Result<(), E> {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let key_bits = spki.subject_public_key.raw_bytes();
    let key_oid = spki.algorithm.oid;
    match family {
        Family::Rsa if key_oid == RSA_ENCRYPTION => {
            let key = RsaPublicKey::from_pkcs1_der(key_bits).map_err(|e| E::BadKey(e.to_string()))?;
            let scheme = match hash {
                Hash::Sha1 => Pkcs1v15Sign::new::<Sha1>(),
                Hash::Sha256 => Pkcs1v15Sign::new::<Sha256>(),
                Hash::Sha384 => Pkcs1v15Sign::new::<Sha384>(),
                Hash::Sha512 => Pkcs1v15Sign::new::<Sha512>(),
            };
            key.verify(scheme, digest.as_slice(), sig).map_err(|_| E::BadSignature)
        }
        Family::Ecdsa if key_oid == EC_PUBLIC_KEY => {
            let curve = spki.algorithm.parameters.as_ref().and_then(|p| p.decode_as::<Oid>().ok());
            if curve == Some(P256) {
                let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(key_bits).map_err(|e| E::BadKey(e.to_string()))?;
                let sig = p256::ecdsa::Signature::from_der(sig).map_err(|_| E::BadSignature)?;
                key.verify_prehash(digest.as_slice(), &sig).map_err(|_| E::BadSignature)
            } else if curve == Some(P384) {
                let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(key_bits).map_err(|e| E::BadKey(e.to_string()))?;
                let sig = p384::ecdsa::Signature::from_der(sig).map_err(|_| E::BadSignature)?;
                key.verify_prehash(digest.as_slice(), &sig).map_err(|_| E::BadSignature)
            } else {
                Err(E::Unsupported("EC curve other than P-256 and P-384".into()))
            }
        }
        _ => Err(E::Unsupported("signature algorithm does not match the certificate's key type".into())),
    }
}

/// Verifies an `Mdm-Signature` header over `body` and returns the signer's certificate as DER.
///
/// The certificate is re-encoded from the parsed message, so it is byte-identical to what the device sent only
/// when the device encoded it as strict DER (Apple's certificates are).
pub fn verify_mdm_signature(header_value: &str, body: &[u8]) -> Result<Vec<u8>, E> {
    verify(header_value, body, false).map(|c| c.der)
}

/// [`verify_mdm_signature`], and the signer's subject taken from the certificate that was parsed to verify, so the
/// edge does not parse it a second time.
pub fn verify_mdm_signer(header_value: &str, body: &[u8]) -> Result<DeviceCertificate, E> {
    verify(header_value, body, true)
}

/// Decodes a `ContentInfo` and checks that it holds SignedData.
///
/// Apple's CMS encoder may write BER: indefinite lengths, and a constructed OCTET STRING. That is valid CMS but not
/// DER, so a strict DER read is tried first and, only when it fails, the bytes are rewritten as DER and read again.
/// The signature is still checked over the original body, never over the re-encoded message.
pub(crate) fn parse_signed_data(raw: &[u8]) -> Result<SignedData, E> {
    let ci = match ContentInfo::from_der(raw) {
        Ok(ci) => ci,
        Err(first) => match ber::to_der(raw).map(|d| ContentInfo::from_der(&d)) {
            Some(Ok(ci)) => ci,
            // Report the first error: it is about the bytes the device actually sent.
            _ => return Err(E::Malformed(first.to_string())),
        },
    };
    if ci.content_type != SIGNED_DATA {
        return Err(E::NotSignedData);
    }
    ci.content.decode_as().map_err(|e| E::Malformed(e.to_string()))
}

/// Verifies the one signer of `sd` over `body` (the detached content, or the encapsulated content of an attached
/// message) and returns the signer's certificate from the message. The certificate is not validated.
pub(crate) fn verify_signed_data<'a>(sd: &'a SignedData, body: &[u8]) -> Result<&'a Certificate, E> {
    let signers = &sd.signer_infos.0;
    if signers.len() != 1 {
        return Err(E::SignerCount(signers.len()));
    }
    let si = signers.iter().next().ok_or(E::SignerCount(0))?;
    let cert = find_signer(sd, si).ok_or(E::SignerNotFound)?;

    let (family, implied) = signature_algorithm(si.signature_algorithm.oid)
        .ok_or_else(|| E::Unsupported(format!("signature algorithm {}", si.signature_algorithm.oid)))?;
    let hash = Hash::from_oid(si.digest_alg.oid).ok_or_else(|| E::Unsupported(format!("digest algorithm {}", si.digest_alg.oid)))?;
    if implied.is_some_and(|h| h != hash) {
        return Err(E::Unsupported("signature algorithm and digest algorithm name different hashes".into()));
    }

    let content_digest = hash.digest(body);
    let signed = match &si.signed_attrs {
        None => content_digest,
        Some(attrs) => {
            let mut md = None;
            for a in attrs.iter() {
                let Some(v) = a.values.iter().next() else { continue };
                if a.oid == MESSAGE_DIGEST {
                    if v.tag() != Tag::OctetString {
                        return Err(E::MissingDigestAttribute);
                    }
                    md = Some(v.value());
                } else if a.oid == CONTENT_TYPE && v.decode_as::<Oid>().ok() != Some(sd.encap_content_info.econtent_type) {
                    return Err(E::AttributeMismatch("content-type"));
                }
            }
            if md.ok_or(E::MissingDigestAttribute)? != content_digest.as_slice() {
                return Err(E::DigestMismatch);
            }
            // RFC 5652 5.4: with signed attributes the signature covers their DER encoding, whose [0] tag is
            // replaced by SET. Decoding enforces DER, so encoding them again reproduces what was signed.
            let der = attrs.to_der().map_err(|e| E::Malformed(e.to_string()))?;
            hash.digest(&der)
        }
    };

    verify_with_key(cert, family, hash, &signed, si.signature.as_bytes())?;
    Ok(cert)
}

/// Checks that `cert` carries a valid signature by `issuer`'s key over its TBS part. Only the signature: names,
/// dates and constraints are the caller's to check.
pub(crate) fn verify_issued_by(cert: &Certificate, issuer: &Certificate) -> Result<(), E> {
    let (family, implied) = signature_algorithm(cert.signature_algorithm.oid)
        .ok_or_else(|| E::Unsupported(format!("signature algorithm {}", cert.signature_algorithm.oid)))?;
    // A certificate's signature OID always names its hash; the bare key-type OIDs are not valid there.
    let hash = implied.ok_or_else(|| E::Unsupported(format!("signature algorithm {} names no hash", cert.signature_algorithm.oid)))?;
    let tbs = cert.tbs_certificate.to_der().map_err(|e| E::Malformed(e.to_string()))?;
    let sig = cert.signature.as_bytes().ok_or_else(|| E::Malformed("signature is not whole bytes".into()))?;
    verify_with_key(issuer, family, hash, &hash.digest(&tbs), sig)
}

fn verify(header_value: &str, body: &[u8], with_subject: bool) -> Result<DeviceCertificate, E> {
    let header = header_value.trim();
    let raw = if header.bytes().any(|b| b.is_ascii_whitespace()) {
        // Some proxies fold long header values.
        let flat: String = header.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        STANDARD.decode(flat)?
    } else {
        STANDARD.decode(header)?
    };

    let sd = parse_signed_data(&raw)?;
    let cert = verify_signed_data(&sd, body)?;
    let der = cert.to_der().map_err(|e| E::Malformed(e.to_string()))?;
    Ok(if with_subject { device_certificate(der, cert) } else { DeviceCertificate { der, subject: String::new() } })
}
