//! ACME's cryptography behind `fc-app`'s [`AcmeCrypto`] port: `fc-pki` verifies the request signatures, reads certificate
//! requests and checks Apple's attestation. Glue in the binary crate, like `authority.rs`: `fc-pki` stays pure functions and
//! `fc-app` stays free of cryptography crates.

use fc_app::ports::{AcmeCrypto, AttestFailure, AttestedDevice, CsrFacts, JwsRequest};
use fc_pki as pki;
use std::sync::Arc;
use time::OffsetDateTime;

#[derive(Default)]
pub struct PkiAcme;

impl AcmeCrypto for PkiAcme {
    fn parse_jws(&self, body: &[u8]) -> Result<JwsRequest, String> {
        let j = pki::parse_jws(body).map_err(|e| e.to_string())?;
        Ok(JwsRequest {
            alg: j.alg.as_str().to_owned(),
            nonce: j.nonce.clone(),
            url: j.url.clone(),
            kid: j.kid.clone(),
            jwk: j.jwk.as_ref().map(|k| k.canonical_json().to_owned()),
            payload: j.payload.clone(),
            payload_empty: j.payload_empty,
            opaque: Arc::new(j),
        })
    }

    fn thumbprint(&self, jwk: &str) -> Result<String, String> {
        pki::Jwk::from_canonical(jwk).map(|k| k.thumbprint()).map_err(|e| e.to_string())
    }

    fn verify_jws(&self, req: &JwsRequest, jwk: &str) -> Result<(), String> {
        let j = req.opaque.downcast_ref::<pki::Jws>().ok_or_else(|| "the request was not parsed by this adapter".to_owned())?;
        let key = pki::Jwk::from_canonical(jwk).map_err(|e| e.to_string())?;
        j.verify(&key).map_err(|e| e.to_string())
    }

    fn inspect_csr(&self, csr_der: &[u8]) -> Result<CsrFacts, String> {
        let i = pki::inspect_csr(csr_der).map_err(|e| e.to_string())?;
        Ok(CsrFacts { public_key_spki_der: i.public_key_info_der, common_name: i.common_name })
    }

    fn verify_attestation(&self, att_obj: &[u8], token: &str, roots_pem: &str, now: OffsetDateTime) -> Result<AttestedDevice, AttestFailure> {
        let roots = if roots_pem.trim().is_empty() { pki::apple_attestation_roots() } else { pki::pem_certificates(roots_pem) };
        match pki::verify_attestation(att_obj, token, &roots, now) {
            Ok(a) => Ok(AttestedDevice { public_key_spki_der: a.public_key_spki_der, serial_number: a.serial_number, udid: a.udid, properties: a.properties }),
            Err(e) => {
                tracing::info!(reason = %e, "an attestation was refused");
                Err(match e {
                    pki::AttestError::Malformed(_) | pki::AttestError::UnsupportedFormat(_) => AttestFailure::Malformed,
                    pki::AttestError::Untrusted | pki::AttestError::Expired => AttestFailure::Chain,
                    pki::AttestError::NoFreshness | pki::AttestError::FreshnessMismatch => AttestFailure::Freshness,
                    pki::AttestError::BadKey => AttestFailure::Key,
                })
            }
        }
    }
}
