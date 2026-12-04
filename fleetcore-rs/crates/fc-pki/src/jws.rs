//! JSON Web Signatures as ACME uses them (RFC 8555 section 6): the flattened JSON serialization, signed by an account key,
//! with `ES256`, `ES384` or `RS256`.
//!
//! Pure functions. A request is first parsed ([`parse_jws`]: structure, header rules, no key needed), then verified with
//! the account's key ([`Jws::verify`]). What is not checked here is what needs state: whether the nonce was used, whether
//! `url` is the URL that was called, and which account `kid` names; the caller decides those.

use crate::algs::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use der::asn1::BitString;
use der::Any;
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, RsaPublicKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

/// The signature algorithms an account key may use: the ones Apple's ACME client and the RFC's examples use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwsAlg {
    Es256,
    Es384,
    Rs256,
}

impl JwsAlg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Rs256 => "RS256",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "ES256" => Self::Es256,
            "ES384" => Self::Es384,
            "RS256" => Self::Rs256,
            _ => return None,
        })
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum JwsError {
    #[error("malformed JWS: {0}")]
    Malformed(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("malformed key: {0}")]
    BadKey(String),
    #[error("the signature does not verify")]
    BadSignature,
}

fn malformed(s: impl ToString) -> JwsError {
    JwsError::Malformed(s.to_string())
}

fn b64(s: &str, what: &str) -> Result<Vec<u8>, JwsError> {
    URL_SAFE_NO_PAD.decode(s).map_err(|_| malformed(format!("{what} is not base64url without padding")))
}

enum Key {
    Ec(SubjectPublicKeyInfoOwned),
    Rsa(RsaPublicKey),
}

/// A public key in the JWK form (RFC 7517), reduced to the members its thumbprint uses (RFC 7638).
pub struct Jwk {
    canonical: String,
    key: Key,
}

impl std::fmt::Debug for Jwk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Jwk").field(&self.canonical).finish()
    }
}

const MAX_RSA_BITS: usize = 8192;

impl Jwk {
    /// Reads a JWK (an object). Accepts EC keys on P-256 and P-384, and RSA keys of 2048 to 8192 bits; refuses anything
    /// else, a private key, and values that are not in their minimal encoding.
    pub fn parse(v: &Value) -> Result<Jwk, JwsError> {
        let o = v.as_object().ok_or_else(|| JwsError::BadKey("a JWK is an object".into()))?;
        let text = |k: &str| o.get(k).and_then(Value::as_str).ok_or_else(|| JwsError::BadKey(format!("the JWK has no {k}")));
        if ["d", "p", "q", "dp", "dq", "qi", "k"].iter().any(|k| o.contains_key(*k)) {
            return Err(JwsError::BadKey("a JWK must not carry private key material".into()));
        }
        match text("kty")? {
            "EC" => {
                let (curve, len, oid) = match text("crv")? {
                    "P-256" => (Curve::P256, 32, SECP256R1),
                    "P-384" => (Curve::P384, 48, SECP384R1),
                    other => return Err(JwsError::Unsupported(format!("the curve {other}"))),
                };
                let (x, y) = (b64(text("x")?, "x")?, b64(text("y")?, "y")?);
                if x.len() != len || y.len() != len {
                    return Err(JwsError::BadKey("an EC coordinate has the length of the curve".into()));
                }
                let mut point = Vec::with_capacity(1 + 2 * len);
                point.push(4);
                point.extend_from_slice(&x);
                point.extend_from_slice(&y);
                let on_curve = match curve {
                    Curve::P256 => p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).is_ok(),
                    Curve::P384 => p384::ecdsa::VerifyingKey::from_sec1_bytes(&point).is_ok(),
                };
                if !on_curve {
                    return Err(JwsError::BadKey("the point is not on the curve".into()));
                }
                let spki = SubjectPublicKeyInfoOwned {
                    algorithm: AlgorithmIdentifierOwned { oid: EC_PUBLIC_KEY, parameters: Some(Any::encode_from(&oid).map_err(|e| JwsError::BadKey(e.to_string()))?) },
                    subject_public_key: BitString::from_bytes(&point).map_err(|e| JwsError::BadKey(e.to_string()))?,
                };
                let canonical = format!(r#"{{"crv":"{}","kty":"EC","x":"{}","y":"{}"}}"#, if curve == Curve::P256 { "P-256" } else { "P-384" }, URL_SAFE_NO_PAD.encode(&x), URL_SAFE_NO_PAD.encode(&y));
                Ok(Jwk { canonical, key: Key::Ec(spki) })
            }
            "RSA" => {
                let (n, e) = (b64(text("n")?, "n")?, b64(text("e")?, "e")?);
                if n.first() == Some(&0) || e.first() == Some(&0) || e.is_empty() {
                    return Err(JwsError::BadKey("n and e are written without leading zero bytes".into()));
                }
                let key = RsaPublicKey::new(BigUint::from_bytes_be(&n), BigUint::from_bytes_be(&e)).map_err(|e| JwsError::BadKey(e.to_string()))?;
                let bits = key.n().bits();
                if !(crate::MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
                    return Err(JwsError::Unsupported(format!("an RSA key of {bits} bits (accepted: {} to {MAX_RSA_BITS})", crate::MIN_RSA_BITS)));
                }
                let canonical = format!(r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#, URL_SAFE_NO_PAD.encode(&e), URL_SAFE_NO_PAD.encode(&n));
                Ok(Jwk { canonical, key: Key::Rsa(key) })
            }
            other => Err(JwsError::Unsupported(format!("the key type {other}"))),
        }
    }

    /// Reads a JWK from the canonical text [`Jwk::canonical_json`] gave.
    pub fn from_canonical(text: &str) -> Result<Jwk, JwsError> {
        Self::parse(&serde_json::from_str(text).map_err(|e| JwsError::BadKey(e.to_string()))?)
    }

    /// The key in the form RFC 7638 hashes: the required members only, names in order, no spaces.
    pub fn canonical_json(&self) -> &str {
        &self.canonical
    }

    /// The RFC 7638 thumbprint (base64url of the SHA-256 of [`Jwk::canonical_json`]): what names an account.
    pub fn thumbprint(&self) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(self.canonical.as_bytes()))
    }

    fn alg_fits(&self, alg: JwsAlg) -> bool {
        match (&self.key, alg) {
            (Key::Ec(spki), JwsAlg::Es256) => ec_curve(spki) == Some(Curve::P256),
            (Key::Ec(spki), JwsAlg::Es384) => ec_curve(spki) == Some(Curve::P384),
            (Key::Rsa(_), JwsAlg::Rs256) => true,
            _ => false,
        }
    }
}

/// A parsed request. Nothing in it is trusted until [`Jws::verify`] succeeds.
#[derive(Debug)]
pub struct Jws {
    pub alg: JwsAlg,
    pub nonce: Option<String>,
    pub url: Option<String>,
    /// The account URL, for a request from an existing account.
    pub kid: Option<String>,
    /// The key itself, for a request that has no account yet (new-account).
    pub jwk: Option<Jwk>,
    /// The decoded payload; empty for a POST-as-GET.
    pub payload: Vec<u8>,
    /// Whether the payload member was the empty string (POST-as-GET, RFC 8555 section 6.3).
    pub payload_empty: bool,
    signing_input: Vec<u8>,
    signature: Vec<u8>,
}

/// The longest request body ACME reads: a CSR and an attestation are a few kilobytes.
pub const MAX_JWS_BYTES: usize = 64 * 1024;

/// Parses a flattened JWS (`{"protected", "payload", "signature"}`). The protected header must name a supported `alg`,
/// exactly one of `jwk` and `kid`, and must not carry `crit` or `b64`; the JWS must not carry an unprotected header.
pub fn parse_jws(body: &[u8]) -> Result<Jws, JwsError> {
    if body.len() > MAX_JWS_BYTES {
        return Err(malformed("the request is too large"));
    }
    let v: Value = serde_json::from_slice(body).map_err(|e| malformed(format!("not JSON: {e}")))?;
    let o = v.as_object().ok_or_else(|| malformed("not a JSON object"))?;
    if o.keys().any(|k| !matches!(k.as_str(), "protected" | "payload" | "signature")) {
        return Err(malformed("only the flattened form with protected, payload and signature is accepted"));
    }
    let member = |k: &str| o.get(k).and_then(Value::as_str).ok_or_else(|| malformed(format!("no {k}")));
    let protected_b64 = member("protected")?;
    let payload_b64 = member("payload")?;
    let signature = b64(member("signature")?, "signature")?;
    let header: Value = serde_json::from_slice(&b64(protected_b64, "protected")?).map_err(|e| malformed(format!("the protected header is not JSON: {e}")))?;
    let h = header.as_object().ok_or_else(|| malformed("the protected header is not an object"))?;
    if h.contains_key("crit") || h.contains_key("b64") {
        return Err(JwsError::Unsupported("crit and b64 in the protected header".into()));
    }
    let alg = h.get("alg").and_then(Value::as_str).and_then(JwsAlg::parse).ok_or_else(|| JwsError::Unsupported("the alg (accepted: ES256, ES384, RS256)".into()))?;
    let opt = |k: &str| -> Result<Option<String>, JwsError> {
        match h.get(k) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(malformed(format!("{k} is not a string"))),
        }
    };
    let (kid, jwk) = (opt("kid")?, h.get("jwk"));
    let jwk = match (&kid, jwk) {
        (Some(_), Some(_)) | (None, None) => return Err(malformed("the protected header carries exactly one of jwk and kid")),
        (_, Some(j)) => Some(Jwk::parse(j)?),
        _ => None,
    };
    let payload_empty = payload_b64.is_empty();
    let payload = b64(payload_b64, "payload")?;
    let mut signing_input = Vec::with_capacity(protected_b64.len() + 1 + payload_b64.len());
    signing_input.extend_from_slice(protected_b64.as_bytes());
    signing_input.push(b'.');
    signing_input.extend_from_slice(payload_b64.as_bytes());
    Ok(Jws { alg, nonce: opt("nonce")?, url: opt("url")?, kid, jwk, payload, payload_empty, signing_input, signature })
}

impl Jws {
    /// Verifies the signature with `key`. The algorithm must fit the key (ES256 with a P-256 key, ES384 with P-384, RS256
    /// with RSA).
    pub fn verify(&self, key: &Jwk) -> Result<(), JwsError> {
        if !key.alg_fits(self.alg) {
            return Err(JwsError::Unsupported("the alg does not fit the key".into()));
        }
        match &key.key {
            Key::Ec(spki) => {
                let hash = if self.alg == JwsAlg::Es256 { Hash::Sha256 } else { Hash::Sha384 };
                verify_ecdsa_raw(spki, hash, &self.signing_input, &self.signature).map_err(|_| JwsError::BadSignature)
            }
            Key::Rsa(k) => {
                let digest = Sha256::digest(&self.signing_input);
                k.verify(rsa::Pkcs1v15Sign::new::<Sha256>(), &digest, &self.signature).map_err(|_| JwsError::BadSignature)
            }
        }
    }

    /// The key a new-account request signs with. `None` for a request from an account.
    pub fn jwk(&self) -> Option<&Jwk> {
        self.jwk.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey};
    use rand_core::OsRng;

    fn jwk_of(k: &SigningKey) -> Value {
        let p = k.verifying_key().to_encoded_point(false);
        serde_json::json!({"kty":"EC","crv":"P-256","x":URL_SAFE_NO_PAD.encode(p.x().unwrap()),"y":URL_SAFE_NO_PAD.encode(p.y().unwrap())})
    }

    fn sign(k: &SigningKey, header: Value, payload: &[u8]) -> Vec<u8> {
        let p = URL_SAFE_NO_PAD.encode(header.to_string());
        let pl = URL_SAFE_NO_PAD.encode(payload);
        let sig: p256::ecdsa::Signature = k.sign(format!("{p}.{pl}").as_bytes());
        serde_json::json!({"protected": p, "payload": pl, "signature": URL_SAFE_NO_PAD.encode(sig.to_bytes())}).to_string().into_bytes()
    }

    #[test]
    fn a_signed_request_verifies_and_the_thumbprint_is_rfc_7638() {
        let k = SigningKey::random(&mut OsRng);
        let jwk = jwk_of(&k);
        let body = sign(&k, serde_json::json!({"alg":"ES256","nonce":"n","url":"https://x/acme/new-account","jwk":jwk}), b"{\"a\":1}");
        let j = parse_jws(&body).unwrap();
        assert_eq!((j.nonce.as_deref(), j.url.as_deref()), (Some("n"), Some("https://x/acme/new-account")));
        assert_eq!(j.payload, b"{\"a\":1}");
        let key = j.jwk().unwrap();
        j.verify(key).unwrap();
        assert_eq!(Jwk::from_canonical(key.canonical_json()).unwrap().thumbprint(), key.thumbprint());
        assert_eq!(key.thumbprint().len(), 43);
        let other = Jwk::parse(&jwk_of(&SigningKey::random(&mut OsRng))).unwrap();
        assert_eq!(j.verify(&other), Err(JwsError::BadSignature));
    }

    #[test]
    fn rfc_7638_example_thumbprint() {
        // RFC 7638 section 3.1: the RSA example key and its thumbprint.
        let jwk: Value = serde_json::from_str(r#"{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}"#).unwrap();
        assert_eq!(Jwk::parse(&jwk).unwrap().thumbprint(), "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
    }

    #[test]
    fn what_is_not_accepted() {
        let k = SigningKey::random(&mut OsRng);
        let jwk = jwk_of(&k);
        for header in [
            serde_json::json!({"alg":"none","jwk":jwk}),
            serde_json::json!({"alg":"HS256","kid":"x"}),
            serde_json::json!({"alg":"ES256"}),
            serde_json::json!({"alg":"ES256","kid":"x","jwk":jwk}),
            serde_json::json!({"alg":"ES256","kid":"x","crit":["b64"]}),
            serde_json::json!({"alg":"ES256","kid":7}),
        ] {
            assert!(parse_jws(&sign(&k, header.clone(), b"")).is_err(), "{header}");
        }
        assert!(parse_jws(b"{}").is_err());
        assert!(parse_jws(b"not json").is_err());
        assert!(parse_jws(&vec![b' '; MAX_JWS_BYTES + 1]).is_err());
        // An unprotected header member is refused.
        let mut v: Value = serde_json::from_slice(&sign(&k, serde_json::json!({"alg":"ES256","kid":"x"}), b"")).unwrap();
        v["header"] = serde_json::json!({"kid":"y"});
        assert!(parse_jws(v.to_string().as_bytes()).is_err());
        // ES384 with a P-256 key does not fit.
        let body = sign(&k, serde_json::json!({"alg":"ES384","jwk":jwk}), b"");
        let j = parse_jws(&body).unwrap();
        assert!(matches!(j.verify(j.jwk().unwrap()), Err(JwsError::Unsupported(_))));
        // Private key material and a point off the curve are not keys.
        let mut bad = jwk_of(&k);
        bad["d"] = serde_json::json!("AA");
        assert!(Jwk::parse(&bad).is_err());
        let mut off = jwk_of(&k);
        off["y"] = off["x"].clone();
        assert!(Jwk::parse(&off).is_err());
    }

    #[test]
    fn post_as_get_has_an_empty_payload() {
        let k = SigningKey::random(&mut OsRng);
        let j = parse_jws(&sign(&k, serde_json::json!({"alg":"ES256","kid":"https://x/acme/account/1"}), b"")).unwrap();
        assert!(j.payload_empty && j.payload.is_empty());
        assert_eq!(j.kid.as_deref(), Some("https://x/acme/account/1"));
    }
}
