use crate::app::{case, lock_cert};
use crate::rules::{self, CertVerdict};
use crate::{App, AppError, DeviceCert, Result};
use fc_domain::{CheckIn, EnrollmentId, Event, EventKind, Identity, Resolved};
use fc_store::enrollments::{self, AuthenticateInfo, TokenInfo};
use fc_store::cert_auth;

/// What the device is told in answer to a check-in message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckInReply {
    /// An empty 200.
    Empty,
    /// The bootstrap token, opened. (No escrowed token is `Empty`.)
    BootstrapToken(Vec<u8>),
    /// The answer to a `DeclarativeManagement` request: a JSON document the device reads (tokens, declaration items or a
    /// declaration). A status report is answered `Empty`.
    Json(Vec<u8>),
    /// GetToken and UserAuthenticate are not served; the edge answers 501 (410 for UserAuthenticate).
    NotImplemented,
}

/// Adds the URL parameters of the request (the ones an enrollment link put in the profile) to an event payload as
/// `url_params`, so a product can attribute an enrollment.
pub(crate) fn with_params(payload: &mut serde_json::Value, cert: DeviceCert<'_>) {
    if let (Some(p), Some(obj)) = (cert.params, payload.as_object_mut()) {
        obj.insert("url_params".into(), serde_json::json!(p));
    }
}

/// The request time, in the payload as `last_seen_at`, so a consumer of the stream can keep presence current from the
/// event without a second read. The enrollment's stored `last_seen_at` is written in batches; this is the request itself.
fn with_seen(payload: &mut serde_json::Value, at: i64) {
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("last_seen_at".into(), serde_json::json!(at));
    }
}

/// How the enrollment came in, as the certificate records it, in the payload as `origin`.
fn with_origin(payload: &mut serde_json::Value, origin: Option<&fc_store::certs::Origin>) {
    if let (Some(o), Some(obj)) = (origin.and_then(|o| o.certificate.as_ref()), payload.as_object_mut()) {
        obj.insert("origin".into(), o.origin.clone());
    }
}

fn event(kind: EventKind, id: &EnrollmentId, payload: serde_json::Value, raw: Option<&[u8]>) -> Event {
    Event { kind, enrollment_id: id.clone(), payload, raw: raw.map(<[u8]>::to_vec) }
}

impl App {
    /// One check-in message, authorized and applied in one transaction together with its event.
    ///
    /// Events carry the device's plist whole (`raw`), except when it holds a secret that is stored sealed
    /// (TokenUpdate with an UnlockToken, SetBootstrapToken): those carry none, so a secret never sits unsealed in
    /// the event log.
    pub async fn check_in(&self, identity: &Identity, msg: CheckIn, raw: &[u8], cert: DeviceCert<'_>) -> Result<CheckInReply> {
        let who = identity.resolve()?;
        if let CheckIn::Authenticate { topic, serial_number, model, os_version, device_name } = &msg {
            let info = AuthenticateInfo {
                topic,
                serial_number: serial_number.as_deref(),
                model: model.as_deref(),
                os_version: os_version.as_deref(),
                device_name: device_name.as_deref(),
            };
            self.authenticate(&who, &info, raw, cert).await?;
            return Ok(CheckInReply::Empty);
        }
        self.authorize_known(who.parent.as_ref().unwrap_or(&who.id), cert).await?;
        self.touch(&who.id);
        let id = &who.id;
        match msg {
            CheckIn::Authenticate { .. } => unreachable!("handled above"),
            CheckIn::TokenUpdate(t) => {
                let sealed = t.unlock_token.as_deref().map(|u| self.inner.sealer.seal(u));
                let info = TokenInfo { topic: &t.topic, token: &t.token, push_magic: &t.push_magic, unlock_token: sealed.as_deref() };
                let mut tx = self.begin().await?;
                let tally = enrollments::token_update(&mut tx, &who, &info).await?;
                let raw = if t.unlock_token.is_some() { None } else { Some(raw) };
                let first = tally == 1;
                let mut payload = serde_json::json!({ "first": first });
                with_seen(&mut payload, self.inner.clock.now().unix_timestamp());
                if first {
                    let device = who.parent.as_ref().unwrap_or(&who.id);
                    with_origin(&mut payload, fc_store::certs::get_origin(&mut tx, device).await?.as_ref());
                }
                with_params(&mut payload, cert);
                self.append_event(&mut tx, &event(EventKind::TokenUpdate, id, payload, raw)).await?;
                tx.commit().await?;
                Ok(CheckInReply::Empty)
            }
            CheckIn::CheckOut => {
                let mut tx = self.begin().await?;
                if enrollments::checkout(&mut tx, id).await? {
                    let mut payload = serde_json::json!({});
                    with_seen(&mut payload, self.inner.clock.now().unix_timestamp());
                    with_params(&mut payload, cert);
                    self.append_event(&mut tx, &event(EventKind::Checkout, id, payload, Some(raw))).await?;
                }
                tx.commit().await?;
                // The device's certificates were deleted with the check-out.
                self.forget_cached(fc_store::notify::device_of(id)).await;
                Ok(CheckInReply::Empty)
            }
            CheckIn::SetBootstrapToken { token } => {
                let sealed = self.inner.sealer.seal(&token);
                let mut tx = self.begin().await?;
                if !enrollments::set_bootstrap_token(&mut tx, id, &sealed).await? {
                    return Err(AppError::NotFound(format!("enrollment {id}")));
                }
                let mut payload = serde_json::json!({});
                with_seen(&mut payload, self.inner.clock.now().unix_timestamp());
                with_params(&mut payload, cert);
                self.append_event(&mut tx, &event(EventKind::BootstrapToken, id, payload, None)).await?;
                tx.commit().await?;
                Ok(CheckInReply::Empty)
            }
            CheckIn::GetBootstrapToken => {
                let sealed = {
                    let mut c = self.acquire().await?;
                    enrollments::get_bootstrap_token(&mut c, id).await?
                };
                match sealed {
                    None => Ok(CheckInReply::Empty),
                    Some(s) => {
                        let plain = self.inner.sealer.open(&s).map_err(|e| AppError::Internal(e.to_string()))?;
                        Ok(CheckInReply::BootstrapToken(plain))
                    }
                }
            }
            CheckIn::DeclarativeManagement { endpoint, data } => self.declarative_management(id, &endpoint, &data, cert).await,
            CheckIn::UserAuthenticate { .. } | CheckIn::GetToken { .. } => Ok(CheckInReply::NotImplemented),
        }
    }

    /// Authenticate: the certificate rules, the new enrollment state, the certificate record and the event,
    /// atomically. A refused certificate leaves nothing behind in this transaction; a request that
    /// `auth.duplicate_certificates` says to review is recorded on its own, outside it.
    ///
    /// The certificate becomes the device's only one: a new Authenticate starts the enrollment afresh, so
    /// certificates the device authenticated with before stop being accepted (on every instance, at once).
    async fn authenticate(&self, who: &Resolved, info: &AuthenticateInfo<'_>, raw: &[u8], cert: DeviceCert<'_>) -> Result<()> {
        let device = who.parent.as_ref().unwrap_or(&who.id);
        if !who.kind.is_device_channel() {
            // A user channel never authenticates on its own: it rides on its device's certificate.
            self.authorize_known(device, cert).await?;
        } else {
            self.ensure_settings().await?;
        }
        // Under `auth.require_own_certificates` only a certificate this authority issued gets this far; nothing is
        // recorded for one that does not.
        let own = if who.kind.is_device_channel() { self.check_own_certificate(cert).await? } else { None };
        if let (Some(own), true) = (&own, who.kind.is_device_channel()) {
            self.check_attested_identity(own, info.serial_number, who)?;
        }
        let policies = self.policies();
        let mut tx = self.begin().await?;
        if who.kind.is_device_channel() {
            lock_cert(&mut tx, cert.sha256).await?;
            let mut facts = cert_auth::facts(&mut tx, device, cert.sha256).await?;
            if let Some(refused) = self.revoked_or_bound_elsewhere(&mut facts, own.as_ref(), device) {
                let _ = tx.rollback().await;
                return Err(refused);
            }
            match rules::certificate_verdict(&policies, &case(&facts, true)) {
                CertVerdict::Accept | CertVerdict::AcceptAndAssociate => {}
                refused => {
                    let _ = tx.rollback().await;
                    return Err(self.refusal(refused, device, cert, &facts).await);
                }
            }
        }
        enrollments::authenticate(&mut tx, who, info).await?;
        if who.kind.is_device_channel() {
            // What the model and OS version say about the device: desired state is judged by them.
            self.note_facts(&mut tx, who.id.as_str(), info.model, info.os_version, None).await?;
        }
        let mut payload = serde_json::json!({});
        with_seen(&mut payload, self.inner.clock.now().unix_timestamp());
        if who.kind.is_device_channel() {
            cert_auth::replace(&mut tx, device, cert.sha256).await?;
            if let Some(own) = &own {
                // The first Authenticate binds the certificate to the device; the event says which code it came from.
                fc_store::certs::bind(&mut tx, cert.sha256, device).await?;
                payload["link_id"] = serde_json::json!(own.link_id);
            }
            // The device enrolled (or re-enrolled): its inventory is due now.
            fc_store::inventory::mark_due(&mut tx, device.as_str()).await?;
        }
        // How it came in: the link, Apple Business profile or account sign-in the certificate records.
        with_origin(&mut payload, fc_store::certs::get_origin(&mut tx, device).await?.as_ref());
        with_params(&mut payload, cert);
        self.append_event(&mut tx, &event(EventKind::Authenticate, &who.id, payload, Some(raw))).await?;
        tx.commit().await?;
        self.forget_cached(device.as_str()).await;
        self.touch(&who.id);
        Ok(())
    }
}
