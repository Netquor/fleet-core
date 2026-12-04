//! Is this certificate one of ours?

use crate::algs::*;
use crate::error::TrustError;
use crate::x509util::*;
use der::Decode;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use x509_cert::ext::pkix::BasicConstraints;

/// SHA-256 of the certificate's DER. This is the key under which a device's certificates are recorded.
pub fn fingerprint_sha256(cert_der: &[u8]) -> [u8; 32] {
    Sha256::digest(cert_der).into()
}

/// Lowercase hex of [`fingerprint_sha256`].
pub fn fingerprint_sha256_hex(cert_der: &[u8]) -> String {
    fingerprint_sha256(cert_der).iter().map(|b| format!("{b:02x}")).collect()
}

/// Checks that `cert_der` was signed by the key of `ca_cert_der` and that both are valid at `now`.
///
/// Verified: the certificate's issuer name equals the CA's subject, the signature (RSA PKCS#1 v1.5 with SHA-1,
/// 256, 384 or 512, or ECDSA P-256) over the TBS bytes as issued, both validity periods, and that the CA
/// certificate is a CA when it carries BasicConstraints. Not checked: revocation, name constraints, path length
/// (there is exactly one level), key usages of the device certificate.
pub fn issued_by(ca_cert_der: &[u8], cert_der: &[u8], now: OffsetDateTime) -> Result<(), TrustError> {
    let ca = parse_cert(ca_cert_der).map_err(TrustError::Parse)?;
    let cert = parse_cert(cert_der).map_err(TrustError::Parse)?;
    if cert.tbs_certificate.issuer != ca.tbs_certificate.subject {
        return Err(TrustError::WrongIssuer);
    }
    let t = now.unix_timestamp();
    let ca_v = &ca.tbs_certificate.validity;
    if t < unix_secs(&ca_v.not_before) || t > unix_secs(&ca_v.not_after) {
        return Err(TrustError::CaNotValid);
    }
    if let Some(e) = ca.tbs_certificate.extensions.as_deref().and_then(|e| e.iter().find(|e| e.extn_id == OID_BASIC_CONSTRAINTS)) {
        let bc = BasicConstraints::from_der(e.extn_value.as_bytes()).map_err(|e| TrustError::Parse(e.to_string()))?;
        if !bc.ca {
            return Err(TrustError::NotACa);
        }
    }
    let parts = split_signed(cert_der).map_err(TrustError::Parse)?;
    let (family, hash) = resolve_sig_alg(parts.alg.oid, None).ok_or_else(|| TrustError::Unsupported(format!("signature algorithm {}", parts.alg.oid)))?;
    match verify_signature(&ca.tbs_certificate.subject_public_key_info, family, hash, parts.tbs, parts.signature.raw_bytes()) {
        Ok(()) => {}
        Err(SigFail::Bad) => return Err(TrustError::BadSignature),
        Err(SigFail::Unsupported(s)) => return Err(TrustError::Unsupported(s)),
    }
    let v = &cert.tbs_certificate.validity;
    if t < unix_secs(&v.not_before) {
        return Err(TrustError::NotYetValid);
    }
    if t > unix_secs(&v.not_after) {
        return Err(TrustError::Expired);
    }
    Ok(())
}
