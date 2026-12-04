//! The certificate authority's cryptography, as `fc-app`'s ports: `fc-pki` behind [`AuthorityFactory`] and
//! [`Authority`].
//!
//! This adapter lives in the binary crate rather than in `fc-pki` so that `fc-pki` stays what its documentation says:
//! pure functions with no database, no async and no knowledge of the use cases. It is the same kind of glue as
//! `sealer.rs` and `pusher.rs`.

use fc_app::ports::{Authority, AuthorityFactory, CaSubject, IssuedCertificate, NewAuthority, ScepFail, ScepKind, ScepRefusal, ScepRequest};
use fc_pki as pki;
use pki::{CertificateAuthority, FailInfo, IssueParams, MessageType};
use std::sync::Arc;
use time::OffsetDateTime;
use zeroize::Zeroizing;

/// How long the authority's own certificate is valid. It signs every device certificate and the profiles, so it
/// outlives them by a wide margin.
const CA_VALIDITY_YEARS: u32 = 20;

pub struct PkiFactory;

impl AuthorityFactory for PkiFactory {
    fn generate(&self, subject: &CaSubject, now: OffsetDateTime) -> Result<NewAuthority, String> {
        // Always 4096 bits: fc-pki's `generate_ca` takes no size.
        let id = pki::generate_ca(&subject.common_name, &subject.organization, CA_VALIDITY_YEARS, now).map_err(|e| e.to_string())?;
        Ok(NewAuthority { cert_der: id.cert_der.clone(), key_der: id.key_pkcs8_der.clone() })
    }

    fn open(&self, cert_der: &[u8], key_der: &[u8]) -> Result<Arc<dyn Authority>, String> {
        // `from_der` refuses a key under 4096 bits, so a weaker authority cannot be slipped in through the database.
        let ca = CertificateAuthority::from_der(cert_der, key_der).map_err(|e| e.to_string())?;
        build(ca, cert_der, key_der)
    }
}

fn build(ca: CertificateAuthority, cert_der: &[u8], key_der: &[u8]) -> Result<Arc<dyn Authority>, String> {
    let info = fc_apple::CertInfo::parse(cert_der).map_err(|e| e.to_string())?;
    Ok(Arc::new(PkiAuthority { ca, cert_der: cert_der.to_vec(), key_der: Zeroizing::new(key_der.to_vec()), not_after: info.not_after }))
}

/// An authority with a small key, so tests do not wait seconds for one. It exists only under the `test-util` feature,
/// which `fleetcore`'s own tests enable and no build of the server does.
#[cfg(feature = "test-util")]
pub struct SmallKeyFactory {
    pub bits: usize,
}

#[cfg(feature = "test-util")]
impl AuthorityFactory for SmallKeyFactory {
    fn generate(&self, subject: &CaSubject, now: OffsetDateTime) -> Result<NewAuthority, String> {
        let id = pki::generate_ca_with_bits(&subject.common_name, &subject.organization, CA_VALIDITY_YEARS, now, self.bits).map_err(|e| e.to_string())?;
        Ok(NewAuthority { cert_der: id.cert_der.clone(), key_der: id.key_pkcs8_der.clone() })
    }

    fn open(&self, cert_der: &[u8], key_der: &[u8]) -> Result<Arc<dyn Authority>, String> {
        let ca = CertificateAuthority::from_der_with_min_bits(cert_der, key_der, self.bits).map_err(|e| e.to_string())?;
        build(ca, cert_der, key_der)
    }
}

struct PkiAuthority {
    ca: CertificateAuthority,
    cert_der: Vec<u8>,
    key_der: Zeroizing<Vec<u8>>,
    not_after: OffsetDateTime,
}

fn fail(f: ScepFail) -> FailInfo {
    match f {
        ScepFail::BadAlg => FailInfo::BadAlg,
        ScepFail::BadMessageCheck => FailInfo::BadMessageCheck,
        ScepFail::BadRequest => FailInfo::BadRequest,
        ScepFail::BadTime => FailInfo::BadTime,
        ScepFail::BadCertId => FailInfo::BadCertId,
    }
}

fn port_fail(f: FailInfo) -> ScepFail {
    match f {
        FailInfo::BadAlg => ScepFail::BadAlg,
        FailInfo::BadMessageCheck => ScepFail::BadMessageCheck,
        FailInfo::BadRequest => ScepFail::BadRequest,
        FailInfo::BadTime => ScepFail::BadTime,
        FailInfo::BadCertId => ScepFail::BadCertId,
    }
}

fn pki_request(req: &ScepRequest) -> Result<&pki::ScepRequest, String> {
    req.opaque.downcast_ref::<pki::ScepRequest>().ok_or_else(|| "the request was not opened by this authority".to_owned())
}

impl Authority for PkiAuthority {
    fn certificate_der(&self) -> &[u8] {
        &self.cert_der
    }

    fn subject(&self) -> String {
        self.ca.subject()
    }

    fn not_after(&self) -> OffsetDateTime {
        self.not_after
    }

    fn fingerprint_sha256(&self) -> [u8; 32] {
        pki::fingerprint_sha256(&self.cert_der)
    }

    fn fingerprint_sha1(&self) -> Vec<u8> {
        use sha1::Digest;
        sha1::Sha1::digest(&self.cert_der).to_vec()
    }

    fn scep_capabilities(&self) -> &'static str {
        pki::ca_caps()
    }

    fn open_request(&self, message: &[u8]) -> Result<ScepRequest, ScepRefusal> {
        let r = pki::scep_open(&self.ca, message).map_err(|e| ScepRefusal { fail: port_fail(e.fail_info()), reason: e.to_string() })?;
        Ok(ScepRequest {
            kind: match r.message_type {
                MessageType::PkcsReq => ScepKind::Enrollment,
                MessageType::RenewalReq => ScepKind::Renewal,
            },
            transaction_id: r.transaction_id.clone(),
            challenge: r.challenge.clone(),
            common_name: r.csr.common_name.clone(),
            subject: r.csr.subject.clone(),
            csr_der: r.csr_der.clone(),
            signer_cert_der: r.signer_cert_der.clone(),
            signer_sha256: pki::fingerprint_sha256(&r.signer_cert_der),
            opaque: Arc::new(r),
        })
    }

    fn refusal_reply(&self, message: &[u8], refusal: &ScepRefusal) -> Result<Vec<u8>, String> {
        pki::scep_failure_for_message(&self.ca, message, fail(refusal.fail)).map_err(|e| e.to_string())
    }

    fn failure_reply(&self, req: &ScepRequest, f: ScepFail) -> Result<Vec<u8>, String> {
        pki::scep_failure(&self.ca, pki_request(req)?, fail(f)).map_err(|e| e.to_string())
    }

    fn success_reply(&self, req: &ScepRequest, cert: &IssuedCertificate) -> Result<Vec<u8>, String> {
        let issued = pki::IssuedCert { cert_der: cert.cert_der.clone(), serial_hex: cert.serial_hex.clone(), sha256: cert.sha256, subject: cert.subject.clone(), not_after: cert.not_after };
        pki::scep_success(&self.ca, pki_request(req)?, &issued).map_err(|e| e.to_string())
    }

    fn issue(&self, req: &ScepRequest, valid_days: u32, now: OffsetDateTime) -> Result<IssuedCertificate, String> {
        let params = IssueParams::valid_for_days(now, i64::from(valid_days));
        let c = pki::issue_from_csr(&self.ca, &req.csr_der, &params).map_err(|e| e.to_string())?;
        Ok(IssuedCertificate { cert_der: c.cert_der, serial_hex: c.serial_hex, sha256: c.sha256, subject: c.subject, not_after: c.not_after })
    }

    fn issue_for_csr(&self, csr_der: &[u8], valid_days: u32, now: OffsetDateTime) -> Result<IssuedCertificate, String> {
        // The request's subject and key, nothing else: a subjectAltName in it (an ACME client may put the permanent
        // identifier there) is not copied into the certificate.
        let mut params = IssueParams::valid_for_days(now, i64::from(valid_days));
        params.copy_subject_alt_names = false;
        let c = pki::issue_from_csr(&self.ca, csr_der, &params).map_err(|e| e.to_string())?;
        Ok(IssuedCertificate { cert_der: c.cert_der, serial_hex: c.serial_hex, sha256: c.sha256, subject: c.subject, not_after: c.not_after })
    }

    fn issued_by_us(&self, cert_der: &[u8], now: OffsetDateTime) -> Result<(), String> {
        pki::issued_by(&self.cert_der, cert_der, now).map_err(|e| e.to_string())
    }

    fn sign(&self, content: &[u8]) -> Result<Vec<u8>, String> {
        pki::cms_sign(&self.cert_der, &self.key_der, &[], content, false).map_err(|e| e.to_string())
    }
}

#[cfg(all(test, feature = "test-util"))]
mod tests {
    use super::*;

    #[test]
    fn a_generated_authority_opens_and_describes_itself() {
        let now = OffsetDateTime::now_utc();
        let made = SmallKeyFactory { bits: 3072 }.generate(&CaSubject { common_name: "Test CA".into(), organization: "Example".into() }, now).unwrap();
        let ca = SmallKeyFactory { bits: 3072 }.open(&made.cert_der, &made.key_der).unwrap();
        assert!(ca.subject().contains("Test CA"));
        assert!(ca.not_after() > now + time::Duration::days(365 * 19));
        assert_eq!(ca.fingerprint_sha1().len(), 20);
        assert_eq!(ca.fingerprint_sha256(), pki::fingerprint_sha256(ca.certificate_der()));
        assert!(ca.scep_capabilities().contains("POSTPKIOperation"));
        // It signs a profile and refuses nothing it issued itself; the CA certificate verifies against itself.
        let signed = ca.sign(b"<plist/>").unwrap();
        assert_eq!(pki::cms_verify(&signed, None).unwrap().content.as_deref(), Some(b"<plist/>".as_slice()));
        assert!(PkiFactory.open(&made.cert_der, b"not a key").is_err());
        // The production factory refuses the 3072-bit authority that the test factory made.
        let e = PkiFactory.open(&made.cert_der, &made.key_der).err().unwrap();
        assert!(e.contains("3072 bits") && e.contains("at least 4096"), "{e}");
    }
}
