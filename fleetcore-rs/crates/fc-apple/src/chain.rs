//! Certificate chain validation for the signer of an Automated Device Enrollment request: does this leaf chain, through
//! the intermediates the device sent, to a root the caller trusts (Apple's device CA roots)?
//!
//! Checked: each certificate's signature by its issuer (RSA PKCS#1 v1.5 or ECDSA P-256 or P-384 with SHA-1/256/384/512), that
//! the issuer's subject equals the certificate's issuer, that every certificate is valid at `now`, and that every
//! intermediate is a CA (basicConstraints `cA`). Not checked: key usage, path length, name constraints, policies,
//! revocation. A root is trusted because the caller named it, so its own signature and extensions are not examined.

use crate::signature::verify_issued_by;
use der::asn1::ObjectIdentifier as Oid;
use der::{Decode, Encode};
use time::OffsetDateTime;
use x509_cert::ext::pkix::BasicConstraints;
use x509_cert::Certificate;

const BASIC_CONSTRAINTS: Oid = Oid::new_unwrap("2.5.29.19");
/// Longest chain considered: leaf, intermediates, root.
const MAX_DEPTH: usize = 8;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ChainError {
    #[error("not a valid X.509 certificate: {0}")]
    Parse(String),
    #[error("a certificate in the chain is not valid at the given time")]
    Expired,
    #[error("the certificate does not chain to a trusted root")]
    Untrusted,
}

fn parse(der: &[u8]) -> Result<Certificate, ChainError> {
    Certificate::from_der(der).map_err(|e| ChainError::Parse(e.to_string()))
}

fn valid_at(c: &Certificate, now: i64) -> bool {
    let v = &c.tbs_certificate.validity;
    let secs = |d: core::time::Duration| i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
    secs(v.not_before.to_unix_duration()) <= now && now <= secs(v.not_after.to_unix_duration())
}

fn is_ca(c: &Certificate) -> bool {
    c.tbs_certificate
        .extensions
        .as_deref()
        .and_then(|exts| exts.iter().find(|e| e.extn_id == BASIC_CONSTRAINTS))
        .and_then(|e| BasicConstraints::from_der(e.extn_value.as_bytes()).ok())
        .is_some_and(|b| b.ca)
}

struct Pool<'a> {
    roots: &'a [Certificate],
    intermediates: &'a [Certificate],
    now: i64,
}

impl Pool<'_> {
    fn walk(&self, cert: &Certificate, depth: usize) -> Result<(), ChainError> {
        if depth >= MAX_DEPTH {
            return Err(ChainError::Untrusted);
        }
        if !valid_at(cert, self.now) {
            return Err(ChainError::Expired);
        }
        let mut failure = ChainError::Untrusted;
        let issuer = &cert.tbs_certificate.issuer;
        for root in self.roots.iter().filter(|r| &r.tbs_certificate.subject == issuer) {
            if verify_issued_by(cert, root).is_ok() {
                if valid_at(root, self.now) {
                    return Ok(());
                }
                failure = ChainError::Expired;
            }
        }
        for inter in self.intermediates.iter().filter(|c| &c.tbs_certificate.subject == issuer && is_ca(c)) {
            if verify_issued_by(cert, inter).is_err() {
                continue;
            }
            match self.walk(inter, depth + 1) {
                Ok(()) => return Ok(()),
                Err(ChainError::Expired) => failure = ChainError::Expired,
                Err(_) => {}
            }
        }
        Err(failure)
    }
}

/// Checks that `leaf_der` chains to one of `roots_der` through some of `intermediates_der`, at time `now`. A leaf that
/// is itself one of the roots is accepted. See the module documentation for what is and is not checked.
pub fn verify_chain_to(roots_der: &[Vec<u8>], intermediates_der: &[Vec<u8>], leaf_der: &[u8], now: OffsetDateTime) -> Result<(), ChainError> {
    let leaf = parse(leaf_der)?;
    let roots = roots_der.iter().map(|d| parse(d)).collect::<Result<Vec<_>, _>>()?;
    // A certificate in the message that does not parse is just not usable as an intermediate.
    let intermediates: Vec<Certificate> = intermediates_der.iter().filter_map(|d| Certificate::from_der(d).ok()).collect();
    let now = now.unix_timestamp();
    if roots.iter().any(|r| r.to_der().ok().as_deref() == Some(leaf_der) || r == &leaf) {
        return if valid_at(&leaf, now) { Ok(()) } else { Err(ChainError::Expired) };
    }
    Pool { roots: &roots, intermediates: &intermediates, now }.walk(&leaf, 0)
}
