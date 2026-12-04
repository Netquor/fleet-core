//! Identity: the certificate authority, enrollment links (codes), the enrollment profile, SCEP and the certificates
//! the authority issued.
//!
//! The authority's cryptography is behind the [`Authority`] port and runs on blocking threads. What this module decides
//! is who may have a certificate: a one-use challenge (enrollment) or a certificate the authority issued and has not
//! revoked (renewal), and every one of those decisions is one transaction with the thing it spends.

use crate::cert_exceptions::hex;
use crate::ports::{Authority, AuthorityFactory, CaSubject, IssuedCertificate, ScepFail, ScepKind, ScepRequest};
use crate::settings::Settings;
use crate::{App, AppError, DeviceCert, Result};
use fc_domain::link::{self, LinkState, Params};
use fc_domain::{EnrollmentId, EnrollmentMode, EnrollmentProfile, Event, EventKind, ScepSettings};
use fc_store::certs::{self, CertState, NewCert};
use fc_store::links::{self, NewLink as StoreNewLink};
use fc_store::{authority as store_authority, push_certs};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use zeroize::Zeroizing;

pub use fc_store::certs::{Filter as CertFilter, IssuedCert, Target as RevokeTarget};
pub use fc_store::links::EnrollmentLink;

const MAX_PAGE: i64 = 1001;
const DEFAULT_PAGE: i64 = 100;
/// How long an instance waits for another that is generating the authority.
const CREATE_WAIT_SECS: u32 = 300;
/// Expired and revoked codes stay listed this long before housekeeping deletes them.
pub(crate) const LINK_GRACE_SECS: f64 = 86_400.0;
const MAX_NOTE: usize = 500;
/// The most a SCEP request or `message` parameter may be, in bytes.
pub const MAX_SCEP_MESSAGE: usize = 256 * 1024;

/// The opened authority and what is known about it.
pub(crate) struct AuthorityHolder {
    pub port: Arc<dyn Authority>,
    pub created_at: OffsetDateTime,
    cert_der: Vec<u8>,
    key_sealed: Vec<u8>,
}

/// The authority as the management API shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityInfo {
    pub cert_der: Vec<u8>,
    pub subject: String,
    pub fingerprint_sha256: [u8; 32],
    pub fingerprint_sha1: Vec<u8>,
    pub not_after: OffsetDateTime,
    pub created_at: OffsetDateTime,
}

/// A code to mint.
#[derive(Debug, Clone)]
pub struct NewLink {
    pub mode: EnrollmentMode,
    pub params: Params,
    /// `None`: one hour.
    pub expires_in: Option<Duration>,
    /// `None`: one use.
    pub max_uses: Option<u32>,
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct MintedLink {
    pub link: EnrollmentLink,
    /// The code. Not stored: this is the only time it exists.
    pub code: String,
    /// The address a device opens, when `server.public_url` is set.
    pub enroll_url: Option<String>,
}

/// A profile ready to be encoded by the edge (`fc-apple`) and, when `sign` is true, signed with
/// [`App::sign_profile`].
#[derive(Debug, Clone)]
pub struct ProfileHandout {
    pub profile: EnrollmentProfile,
    pub sign: bool,
    pub link_id: Option<String>,
}

/// What an enrollment profile is built from: see [`App::handout_context`].
pub(crate) struct HandoutContext {
    pub settings: Arc<Settings>,
    pub public: String,
    pub authority: Arc<dyn Authority>,
    pub topic: String,
}

impl HandoutContext {
    /// A device enrollment profile with a one-use SCEP challenge. `params` ride in the query of its MDM and check-in URLs,
    /// so every request the device makes carries them.
    pub(crate) fn profile(&self, challenge: String, params: &Params) -> Result<EnrollmentProfile> {
        let s = &self.settings;
        let identifier = nonempty(s.text("enroll.profile_identifier"))
            .map(str::to_owned)
            .or_else(|| link::default_profile_identifier(&self.public))
            .ok_or_else(|| AppError::NotConfigured("server.public_url has no host".into()))?;
        let mut scep = ScepSettings::new(format!("{}/scep", self.public), challenge);
        scep.ca_fingerprint = Some(self.authority.fingerprint_sha1());
        let mut profile = EnrollmentProfile::new_scep(identifier, s.text("enroll.organization").trim(), self.topic.clone(), link::with_query(&format!("{}/mdm", self.public), params), scep);
        profile.check_in_url = Some(link::with_query(&format!("{}/checkin", self.public), params));
        // A device that signs its requests is what makes this work behind any proxy (see `device.cert_source`).
        profile.sign_message = s.cert_source() == "signature";
        profile.validate()?;
        Ok(profile)
    }
}

pub(crate) async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f).await.map_err(|e| AppError::Internal(format!("a cryptography task failed: {e}")))
}

pub(crate) fn random_token(uuids: usize) -> String {
    (0..uuids).map(|_| uuid::Uuid::new_v4().simple().to_string()).collect()
}

fn nonempty(s: &str) -> Option<&str> {
    Some(s).filter(|s| !s.trim().is_empty())
}

fn secs(d: Duration) -> f64 {
    d.as_secs_f64()
}

impl App {
    /// Gives the instance the means to make and open an authority. Call once, before [`App::ensure_authority`].
    pub fn set_authority_factory(&self, factory: Arc<dyn AuthorityFactory>) {
        let _ = self.inner.authority_factory.set(factory);
    }

    /// Whether this instance is meant to hold an authority (a factory was given).
    pub fn authority_expected(&self) -> bool {
        self.inner.authority_factory.get().is_some()
    }

    /// Whether the authority is loaded. `/readyz` is 503 until it is, when one is expected.
    pub fn authority_ready(&self) -> bool {
        self.inner.authority.load().is_some()
    }

    pub(crate) fn authority_port(&self) -> Result<Arc<dyn Authority>> {
        self.inner
            .authority
            .load_full()
            .map(|h| h.port.clone())
            .ok_or_else(|| AppError::NotConfigured("this server has no certificate authority loaded yet".into()))
    }

    pub fn authority_info(&self) -> Result<AuthorityInfo> {
        let h = self.inner.authority.load_full().ok_or_else(|| AppError::NotConfigured("this server has no certificate authority loaded yet".into()))?;
        Ok(AuthorityInfo {
            cert_der: h.port.certificate_der().to_vec(),
            subject: h.port.subject(),
            fingerprint_sha256: h.port.fingerprint_sha256(),
            fingerprint_sha1: h.port.fingerprint_sha1(),
            not_after: h.port.not_after(),
            created_at: h.created_at,
        })
    }

    async fn open_stored(&self, factory: &Arc<dyn AuthorityFactory>, st: &store_authority::StoredAuthority) -> Result<AuthorityHolder> {
        let key = self.inner.sealer.open(&st.key_sealed).map_err(|e| AppError::Internal(format!("the authority's key cannot be opened: {e}")))?;
        let key = Zeroizing::new(key);
        let (f, cert) = (factory.clone(), st.cert_der.clone());
        let port = blocking(move || f.open(&cert, &key)).await?.map_err(|e| AppError::Internal(format!("the stored authority is not usable: {e}")))?;
        Ok(AuthorityHolder { port, created_at: st.created_at, cert_der: st.cert_der.clone(), key_sealed: st.key_sealed.clone() })
    }

    /// Loads the stored authority into memory (replacing what was loaded when it changed). `false`: none is stored.
    pub(crate) async fn reload_authority(&self) -> Result<bool> {
        let Some(factory) = self.inner.authority_factory.get().cloned() else { return Ok(false) };
        let stored = {
            let mut c = self.acquire().await?;
            store_authority::get(&mut c).await?
        };
        let Some(st) = stored else { return Ok(false) };
        if let Some(cur) = self.inner.authority.load_full() {
            if cur.cert_der == st.cert_der && cur.key_sealed == st.key_sealed {
                return Ok(true);
            }
        }
        let holder = self.open_stored(&factory, &st).await?;
        self.inner.authority.store(Some(Arc::new(holder)));
        tracing::info!("the certificate authority is loaded");
        Ok(true)
    }

    /// Makes sure the instance holds the authority, creating it if none exists. However many instances start at once,
    /// exactly one authority is created: creation takes a database lock, the others wait for it and then load what
    /// was made. The key is generated on a blocking thread (a few seconds at 4096 bits).
    ///
    /// Without an authority factory (see [`App::set_authority_factory`]) it does nothing.
    pub async fn ensure_authority(&self) -> Result<()> {
        let Some(factory) = self.inner.authority_factory.get().cloned() else { return Ok(()) };
        if self.reload_authority().await? {
            return Ok(());
        }
        self.ensure_settings().await?;
        let s = self.settings();
        let subject = CaSubject { common_name: s.text("ca.common_name").to_owned(), organization: s.text("ca.organization").to_owned() };

        let mut tx = self.begin().await?;
        store_authority::lock_for_creation(&mut tx, CREATE_WAIT_SECS).await?;
        if let Some(st) = store_authority::get(&mut tx).await? {
            // Another instance made it while this one waited.
            let holder = self.open_stored(&factory, &st).await?;
            tx.commit().await?;
            self.inner.authority.store(Some(Arc::new(holder)));
            return Ok(());
        }
        tracing::info!("creating the certificate authority");
        let started = std::time::Instant::now();
        let now = self.inner.clock.now();
        let (f, sub) = (factory.clone(), subject.clone());
        let generated = blocking(move || f.generate(&sub, now)).await?.map_err(|e| AppError::Internal(format!("could not generate the authority: {e}")))?;
        let sealed = self.inner.sealer.seal(&generated.key_der);
        let stored = store_authority::StoredAuthority { cert_der: generated.cert_der.clone(), key_sealed: sealed.clone(), created_at: now, created_by: self.inner.cfg.holder_id.clone() };
        let holder = self.open_stored(&factory, &stored).await?;
        if !store_authority::create(&mut tx, &generated.cert_der, &sealed, &self.inner.cfg.holder_id).await? {
            return Err(AppError::Internal("the authority already exists".into()));
        }
        let payload = json!({
            "subject": holder.port.subject(),
            "fingerprint_sha256": hex(&holder.port.fingerprint_sha256()),
            "not_after": holder.port.not_after().unix_timestamp(),
            "created_by": self.inner.cfg.holder_id,
        });
        self.append_event(&mut tx, &Event { kind: EventKind::AuthorityCreated, enrollment_id: EnrollmentId(String::new()), payload, raw: None }).await?;
        tx.commit().await?;
        // `created_at` is the database's; the loaded copy is replaced by the first notification-driven reload.
        self.inner.authority.store(Some(Arc::new(holder)));
        tracing::info!(took_ms = started.elapsed().as_millis() as u64, "the certificate authority was created");
        Ok(())
    }

    /// Wraps a profile in a CMS signature made with the authority's key.
    pub async fn sign_profile(&self, profile: Vec<u8>) -> Result<Vec<u8>> {
        let ca = self.authority_port()?;
        blocking(move || ca.sign(&profile)).await?.map_err(|e| AppError::Internal(format!("could not sign the profile: {e}")))
    }

    // -----------------------------------------------------------------------------------------------------------
    // Enrollment links
    // -----------------------------------------------------------------------------------------------------------

    /// Mints a code. Only a hash of it is stored; the code is in the returned value and nowhere else.
    pub async fn mint_link(&self, n: NewLink, actor: &str) -> Result<MintedLink> {
        let ttl = n.expires_in.unwrap_or(Duration::from_secs(u64::from(link::DEFAULT_LINK_TTL_SECS)));
        if ttl.is_zero() || ttl.as_secs() > u64::from(link::MAX_LINK_TTL_SECS) {
            return Err(AppError::Invalid(format!("a code lasts from 1 second to {} days", link::MAX_LINK_TTL_SECS / 86_400)));
        }
        let max_uses = n.max_uses.unwrap_or(link::DEFAULT_MAX_USES);
        if !(1..=link::MAX_MAX_USES).contains(&max_uses) {
            return Err(AppError::Invalid(format!("a code allows 1 to {} uses", link::MAX_MAX_USES)));
        }
        if let Some(id) = n.mode.managed_apple_id() {
            if id.trim().is_empty() {
                return Err(AppError::Invalid("this enrollment mode needs the person's Managed Apple Account".into()));
            }
        }
        if n.note.len() > MAX_NOTE {
            return Err(AppError::Invalid(format!("the note is longer than {MAX_NOTE} characters")));
        }
        let id = uuid::Uuid::now_v7().to_string();
        let code = random_token(2);
        let mut tx = self.begin().await?;
        let l = links::create(
            &mut tx,
            &StoreNewLink { id: &id, code: &code, mode: &n.mode, params: &n.params, max_uses: max_uses as i32, expires_in_secs: secs(ttl), created_by: actor, note: &n.note },
        )
        .await?;
        let payload = json!({
            "link_id": l.id, "mode": n.mode, "params": n.params, "max_uses": l.max_uses,
            "expires_at": l.expires_at.unix_timestamp(), "actor": actor, "note": n.note,
        });
        self.append_event(&mut tx, &Event { kind: EventKind::EnrollmentLinkMinted, enrollment_id: EnrollmentId(String::new()), payload, raw: None }).await?;
        tx.commit().await?;
        self.ensure_settings().await?;
        let public = self.settings().public_url().to_owned();
        let enroll_url = nonempty(&public).map(|p| format!("{p}/enroll?code={code}"));
        Ok(MintedLink { link: l, code, enroll_url })
    }

    /// Oldest first; page with the last id of the previous page as `after`. A `limit` of zero or less means 100.
    pub async fn list_links(&self, state: Option<LinkState>, limit: i64, after: Option<&str>) -> Result<Vec<EnrollmentLink>> {
        let limit = if limit <= 0 { DEFAULT_PAGE } else { crate::rules::clamp_limit(limit, MAX_PAGE) };
        let mut c = self.acquire().await?;
        Ok(links::list(&mut c, state, limit, after).await?)
    }

    /// Revokes a code and its unused challenges. Returns false when it was revoked before; `NotFound` when there is
    /// no such code.
    pub async fn revoke_link(&self, id: &str, actor: &str) -> Result<bool> {
        let mut tx = self.begin().await?;
        let fresh = links::revoke(&mut tx, id, actor).await?.ok_or_else(|| AppError::NotFound(format!("enrollment link {id}")))?;
        if fresh {
            let payload = json!({ "link_id": id, "actor": actor });
            self.append_event(&mut tx, &Event { kind: EventKind::EnrollmentLinkRevoked, enrollment_id: EnrollmentId(String::new()), payload, raw: None }).await?;
        }
        tx.commit().await?;
        Ok(fresh)
    }

    /// The enrollment profile for a code (or, with `None` and `enroll.open`, an open enrollment), with a fresh
    /// one-use SCEP challenge bound to the code. Counts one use of the code, atomically with making the challenge.
    ///
    /// A code that is unknown, expired, used up or revoked is `NotFound` with no detail. What the server is missing
    /// (`server.public_url`, a push certificate, the authority) is `NotConfigured` and is checked first, so a
    /// misconfigured server does not burn the code.
    pub async fn handout_profile(&self, code: Option<&str>) -> Result<ProfileHandout> {
        let ctx = self.handout_context().await?;
        let s = ctx.settings.clone();
        let code = match code {
            Some(c) if !c.is_empty() => Some(c),
            Some(_) => return Err(AppError::NotFound("enrollment code".into())),
            None if s.get_bool("enroll.open") == Some(true) => None,
            None => return Err(AppError::NotFound("enrollment code".into())),
        };
        let challenge = random_token(2);
        let challenge_secs = s.get_i64("enroll.challenge_seconds").unwrap_or(86_400) as f64;
        let mut tx = self.begin().await?;
        let handed = match code {
            Some(c) => links::take_use(&mut tx, c, &challenge, challenge_secs).await?.ok_or_else(|| AppError::NotFound("enrollment code".into()))?,
            None => {
                links::put_open_challenge(&mut tx, &challenge, challenge_secs).await?;
                links::HandedOut { link_id: String::new(), mode: EnrollmentMode::Device, params: Params::new() }
            }
        };
        if handed.mode != EnrollmentMode::Device {
            // Dropping the transaction gives the use back.
            return Err(AppError::NotConfigured("this enrollment mode is not available yet: only device enrollment is".into()));
        }
        let profile = ctx.profile(challenge, &handed.params)?;
        tx.commit().await?;
        let link_id = (!handed.link_id.is_empty()).then_some(handed.link_id);
        Ok(ProfileHandout { profile, sign: s.get_bool("enroll.sign_profiles").unwrap_or(true), link_id })
    }

    /// What every enrollment profile needs and the server may still lack: the address devices use, the authority and the
    /// push topic. Checked before anything is spent, so a server that is not set up burns nothing.
    pub(crate) async fn handout_context(&self) -> Result<HandoutContext> {
        self.ensure_settings().await?;
        let settings: Arc<Settings> = self.settings();
        let public = settings.public_url().to_owned();
        if public.is_empty() {
            return Err(AppError::NotConfigured("enrollment is not set up: set server.public_url to the address devices use to reach this server".into()));
        }
        let authority = self.authority_port()?;
        let topic = {
            let mut c = self.acquire().await?;
            match push_certs::get(&mut c, None).await {
                Ok(Some(p)) => p.topic,
                Ok(None) => return Err(AppError::NotConfigured("enrollment is not set up: store the push certificate first (PushCertService/Put)".into())),
                Err(fc_store::StoreError::Ambiguous(_)) => {
                    return Err(AppError::NotConfigured("enrollment is not set up: more than one push certificate is stored".into()));
                }
                Err(e) => return Err(e.into()),
            }
        };
        Ok(HandoutContext { settings, public, authority, topic })
    }

    // -----------------------------------------------------------------------------------------------------------
    // SCEP
    // -----------------------------------------------------------------------------------------------------------

    /// The GetCACaps answer.
    pub fn scep_capabilities(&self) -> Result<&'static str> {
        Ok(self.authority_port()?.scep_capabilities())
    }

    /// The GetCACert answer: the authority's certificate, DER.
    pub fn scep_ca_certificate(&self) -> Result<Vec<u8>> {
        Ok(self.authority_port()?.certificate_der().to_vec())
    }

    /// The PKIOperation answer for one SCEP message: the CertRep to send back, whether it grants a certificate or
    /// refuses (a refusal is a failure CertRep with the failInfo that fits, answered with HTTP 200, as SCEP wants).
    /// `Invalid` only when the message cannot even be matched to a transaction.
    pub async fn scep_pki_operation(&self, message: Vec<u8>) -> Result<Vec<u8>> {
        let ca = self.authority_port()?;
        self.ensure_settings().await?;
        let days = u32::try_from(self.settings().get_i64("ca.device_cert_days").unwrap_or(365)).unwrap_or(365);
        let (c, m) = (ca.clone(), message.clone());
        let req = match blocking(move || c.open_request(&m)).await? {
            Ok(r) => Arc::new(r),
            Err(refusal) => {
                tracing::info!(reason = %refusal.reason, "SCEP message refused before it was opened");
                let c = ca.clone();
                return blocking(move || c.refusal_reply(&message, &refusal)).await?.map_err(|e| AppError::Invalid(format!("not a SCEP message: {e}")));
            }
        };
        let decided = match req.kind {
            ScepKind::Enrollment => self.scep_enroll(&ca, &req, days).await?,
            ScepKind::Renewal => self.scep_renew(&ca, &req, days).await?,
        };
        let reply = match decided {
            Ok(cert) => {
                let (c, r) = (ca.clone(), req.clone());
                blocking(move || c.success_reply(&r, &cert)).await?
            }
            Err((fail, why)) => {
                tracing::info!(transaction = %req.transaction_id, reason = why, "SCEP request refused");
                let (c, r) = (ca.clone(), req.clone());
                blocking(move || c.failure_reply(&r, fail)).await?
            }
        };
        reply.map_err(|e| AppError::Internal(format!("could not build the SCEP reply: {e}")))
    }

    /// A first enrollment: the challenge is consumed in the same transaction that records the certificate, so two
    /// devices presenting one challenge cannot both get one, and a certificate that fails to be made gives the
    /// challenge back.
    async fn scep_enroll(&self, ca: &Arc<dyn Authority>, req: &Arc<ScepRequest>, days: u32) -> Result<std::result::Result<IssuedCertificate, (ScepFail, &'static str)>> {
        let Some(challenge) = req.challenge.as_deref().filter(|c| !c.is_empty()) else {
            return Ok(Err((ScepFail::BadRequest, "the request carries no challenge")));
        };
        let mut tx = self.begin().await?;
        let Some(consumed) = links::consume_challenge(&mut tx, challenge).await? else {
            return Ok(Err((ScepFail::BadRequest, "the challenge is not valid")));
        };
        let (c, r, now) = (ca.clone(), req.clone(), self.inner.clock.now());
        let cert = match blocking(move || c.issue(&r, days, now)).await? {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(transaction = %req.transaction_id, error = %e, "could not issue a certificate");
                return Ok(Err((ScepFail::BadRequest, "the certificate request cannot be served")));
            }
        };
        self.record_issued(&mut tx, req, &cert, consumed.link_id.as_deref(), None, None, &consumed.params).await?;
        tx.commit().await?;
        tracing::info!(transaction = %req.transaction_id, serial = %cert.serial_hex, "certificate issued");
        Ok(Ok(cert))
    }

    /// A renewal needs no challenge: its proof is the certificate it is signed with, which must be one this authority
    /// issued, on record, not revoked and not expired, and the request must keep its name.
    async fn scep_renew(&self, ca: &Arc<dyn Authority>, req: &Arc<ScepRequest>, days: u32) -> Result<std::result::Result<IssuedCertificate, (ScepFail, &'static str)>> {
        let old = {
            let mut c = self.acquire().await?;
            certs::get_by_sha(&mut c, &req.signer_sha256).await?
        };
        let Some(old) = old else { return Ok(Err((ScepFail::BadCertId, "the signing certificate is not one this authority issued"))) };
        match old.state {
            CertState::Active => {}
            CertState::Revoked => return Ok(Err((ScepFail::BadCertId, "the signing certificate was revoked"))),
            CertState::Expired => return Ok(Err((ScepFail::BadTime, "the signing certificate has expired"))),
        }
        if req.common_name.as_deref().unwrap_or_default() != old.common_name {
            return Ok(Err((ScepFail::BadRequest, "a renewal keeps the certificate's name")));
        }
        let now = self.inner.clock.now();
        let (c, der) = (ca.clone(), req.signer_cert_der.clone());
        if blocking(move || c.issued_by_us(&der, now)).await?.is_err() {
            return Ok(Err((ScepFail::BadCertId, "the signing certificate does not verify against this authority")));
        }
        let mut tx = self.begin().await?;
        let (c, r) = (ca.clone(), req.clone());
        let cert = match blocking(move || c.issue(&r, days, now)).await? {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(transaction = %req.transaction_id, error = %e, "could not renew a certificate");
                return Ok(Err((ScepFail::BadRequest, "the certificate request cannot be served")));
            }
        };
        self.record_issued(&mut tx, req, &cert, old.link_id.as_deref(), old.enrollment_id.as_ref(), Some(&old.serial), &Params::new()).await?;
        if let Some(device) = &old.enrollment_id {
            // The device keeps speaking: its next request with the new certificate needs no new Authenticate.
            certs::associate_renewal(&mut tx, device, &cert.sha256).await?;
        }
        tx.commit().await?;
        if let Some(device) = &old.enrollment_id {
            self.forget_cached(fc_store::notify::device_of(device)).await;
        }
        tracing::info!(transaction = %req.transaction_id, serial = %cert.serial_hex, renewed = %old.serial, "certificate renewed");
        Ok(Ok(cert))
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_issued(
        &self,
        tx: &mut fc_store::PgConnection,
        req: &ScepRequest,
        cert: &IssuedCertificate,
        link_id: Option<&str>,
        enrollment_id: Option<&EnrollmentId>,
        renewed_from: Option<&str>,
        challenge_params: &Params,
    ) -> Result<()> {
        let cn = req.common_name.clone().unwrap_or_default();
        certs::insert(
            tx,
            &NewCert { sha256: &cert.sha256, serial: &cert.serial_hex, subject: &cert.subject, common_name: &cn, not_after: cert.not_after, link_id, enrollment_id, renewed_from },
        )
        .await?;
        let params = match link_id {
            Some(l) => links::get(tx, l).await?.map(|l| l.params).unwrap_or_default(),
            None => challenge_params.clone(),
        };
        let payload = json!({
            "serial": cert.serial_hex, "sha256": hex(&cert.sha256), "subject": cert.subject, "common_name": cn,
            "not_after": cert.not_after.unix_timestamp(), "link_id": link_id, "params": params, "renewal_of": renewed_from,
        });
        // A device puts its UDID in the common name (`%HardwareUUID%`): it is a hint for whoever reads the event, not
        // what binds the certificate to a device (see `check_own_certificate`).
        let e = Event { kind: EventKind::CertificateIssued, enrollment_id: EnrollmentId(cn), payload, raw: None };
        self.append_event(tx, &e).await?;
        Ok(())
    }

    // -----------------------------------------------------------------------------------------------------------
    // Issued certificates
    // -----------------------------------------------------------------------------------------------------------

    /// Issued certificates, oldest first; page with the `seq` of the last row of the previous page as `after`.
    pub async fn list_certificates(&self, filter: &CertFilter<'_>, limit: i64, after: Option<i64>) -> Result<Vec<IssuedCert>> {
        let limit = if limit <= 0 { DEFAULT_PAGE } else { crate::rules::clamp_limit(limit, MAX_PAGE) };
        let mut c = self.acquire().await?;
        Ok(certs::list(&mut c, filter, limit, after).await?)
    }

    /// Revokes the active certificates the target names and returns their serial numbers. The devices they served
    /// stop being accepted on every instance within moments (this one at once). Repeatable: a certificate that is
    /// revoked already is not named again. `NotFound` for a serial that was never issued.
    pub async fn revoke_certificates(&self, target: RevokeTarget<'_>, note: &str, actor: &str) -> Result<Vec<String>> {
        if note.len() > MAX_NOTE {
            return Err(AppError::Invalid(format!("the note is longer than {MAX_NOTE} characters")));
        }
        let upper;
        let target = match target {
            RevokeTarget::Serial(s) => {
                upper = s.trim().to_ascii_uppercase();
                let mut c = self.acquire().await?;
                if certs::get_by_serial(&mut c, &upper).await?.is_none() {
                    return Err(AppError::NotFound(format!("certificate {upper}")));
                }
                RevokeTarget::Serial(&upper)
            }
            other => other,
        };
        let mut tx = self.begin().await?;
        let r = certs::revoke(&mut tx, target, note, actor).await?;
        if !r.serials.is_empty() {
            let (kind, value, enrollment) = match target {
                RevokeTarget::Serial(s) => ("serial", s, r.devices.first().cloned().unwrap_or_default()),
                RevokeTarget::Enrollment(e) => ("enrollment", e, e.to_owned()),
                RevokeTarget::Link(l) => ("link", l, String::new()),
            };
            let shown: Vec<&String> = r.serials.iter().take(100).collect();
            let payload = json!({ "by": kind, "value": value, "count": r.serials.len(), "serials": shown, "actor": actor, "note": note });
            self.append_event(&mut tx, &Event { kind: EventKind::CertificateRevoked, enrollment_id: EnrollmentId(enrollment), payload, raw: None }).await?;
        }
        tx.commit().await?;
        for d in &r.devices {
            self.forget_cached(d).await;
        }
        Ok(r.serials)
    }

    // -----------------------------------------------------------------------------------------------------------
    // What binds a certificate to a device
    // -----------------------------------------------------------------------------------------------------------

    /// Under `auth.require_own_certificates`, checks the certificate of an Authenticate: the authority must have
    /// issued it (signature and validity, [`Authority::issued_by_us`]), it must be on record in `issued_certs` and
    /// not revoked or expired. Returns the record (so the caller can bind it to the device and tell the event which
    /// code it came from), or `None` when the setting is off. Called once per Authenticate, never per request: later
    /// requests are matched against `cert_auth`, which only an accepted Authenticate writes.
    pub(crate) async fn check_own_certificate(&self, cert: DeviceCert<'_>) -> Result<Option<IssuedCert>> {
        if !self.inner.settings.load().require_own_certificates {
            return Ok(None);
        }
        let refuse = |m: &str| AppError::Unauthorized(m.to_owned());
        let Some(holder) = self.inner.authority.load_full() else {
            return Err(refuse("this server has no certificate authority to check the certificate against"));
        };
        let Some(der) = cert.der else { return Err(refuse("the certificate is not available to check against the authority")) };
        let (port, der, now) = (holder.port.clone(), der.to_vec(), self.inner.clock.now());
        blocking(move || port.issued_by_us(&der, now)).await?.map_err(|_| refuse("this certificate was not issued by this server's authority"))?;
        let row = {
            let mut c = self.acquire().await?;
            certs::get_by_sha(&mut c, cert.sha256).await?
        };
        match row {
            None => Err(refuse("this certificate is not on record here")),
            Some(r) if r.state == CertState::Revoked => Err(refuse("this certificate has been revoked")),
            Some(r) if r.state == CertState::Expired => Err(refuse("this certificate has expired")),
            Some(r) => Ok(Some(r)),
        }
    }
}
