//! Apple Business (Automated Device Enrollment): server tokens, the device sync, enrollment profiles and what the device
//! in Setup Assistant is handed.
//!
//! Apple's side is behind the [`AppleBusiness`] port, so everything here runs against a fake in tests. What this module
//! decides: which instance syncs which token (a lease per token, plus a guard so one process does not sync a token
//! twice), how a page of devices is stored (one transaction: the devices, their events and the cursor together, in a
//! fixed number of statements however large the page), when a cursor is given up on, what an unknown outcome of
//! defining a profile means, and who may be handed an enrollment profile.

use crate::identity::{blocking, random_token, Proof};
use crate::ports::{AbAccount, AbAssignOutcome, AbOptions, AbProfileDefinition, AppleBusiness, AppleBusinessFactory};
use crate::{App, AppError, ProfileHandout, Result};
use fc_domain::ade::{
    self, check_token_name, dedupe_latest, enrollment_params, enrollment_url, expiry_of, normalize_serial, plausible_serial, validate_profile, AbError, AdeDevice, AdeProfileSettings, AssignResult, DefineState,
    Expiry, Position, Step, SyncState,
};
use fc_domain::{AdeRequest, EnrollmentId, Event, EventKind, IdentityKind};
use fc_store::acme as acme_store;
use fc_store::ade as store;
use fc_store::{leases, links};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::sync::watch;
use tokio::task::JoinSet;
use zeroize::Zeroizing;

pub use fc_store::ade::{DeviceFilter as AdeDeviceFilter, DeviceRow as AdeDeviceRow, Profile as AdeProfile};

/// A token's sync lease lasts this long and is renewed for every page.
const SYNC_LEASE_TTL: Duration = Duration::from_secs(120);
/// The worker looks for due work this often (a sync requested on this instance wakes it at once).
const POLL: Duration = Duration::from_secs(5);
/// Calls to Apple that assign profiles in one sync run: at most this many thousand devices.
const MAX_ASSIGN_CALLS_PER_RUN: usize = 100;
/// Serial numbers one assign or remove request may name.
pub const MAX_SERIALS_PER_REQUEST: usize = 50_000;
/// Apple's account call is repeated at most this often by a sync.
const ACCOUNT_REFRESH_SECS: i64 = 86_400;
const EXPIRY_LEASE: &str = "ade-expiry";
/// An expiry notice is repeated this often until the token is replaced.
const EXPIRY_REPEAT_SECS: f64 = 86_400.0;

/// An account opened from a token, and what it was opened from: a new token or a changed setting replaces it.
pub(crate) struct CachedClient {
    version: i64,
    opts: AbOptions,
    client: Arc<dyn AppleBusiness>,
}

/// A server token as the management API shows it. No secret is in it.
#[derive(Debug, Clone)]
pub struct AdeTokenInfo {
    pub id: String,
    pub name: String,
    /// The certificate to upload to Apple Business.
    pub cert_der: Vec<u8>,
    /// A replacement certificate, while one is waiting for its token (see [`App::ade_rotate_token`]).
    pub next_cert_der: Option<Vec<u8>>,
    pub has_token: bool,
    pub expires_at: Option<OffsetDateTime>,
    pub expiry: Expiry,
    pub account: AbAccount,
    pub account_checked_at: Option<OffsetDateTime>,
    pub default_profile_id: Option<String>,
    pub auto_assign: bool,
    pub sync_state: SyncState,
    pub sync_message: String,
    /// What a person should do about the state, when there is something to do.
    pub sync_advice: &'static str,
    pub last_sync_started_at: Option<OffsetDateTime>,
    pub last_sync_at: Option<OffsetDateTime>,
    pub last_sync_ok_at: Option<OffsetDateTime>,
    pub last_sync_changes: i64,
    pub sync_requested_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub created_by: String,
}

/// What one run of a token's sync did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub pages: u32,
    pub added: u64,
    pub modified: u64,
    pub deleted: u64,
    /// Times the run started over because Apple gave up on its cursor.
    pub restarts: u32,
    /// Devices a profile was assigned to (or throttled) in this run.
    pub assigned: u64,
    pub state: SyncState,
    pub message: String,
    /// The run was cut short by a shutdown or by losing its lease.
    pub stopped: bool,
}

impl SyncReport {
    fn new() -> Self {
        Self { pages: 0, added: 0, modified: 0, deleted: 0, restarts: 0, assigned: 0, state: SyncState::Never, message: String::new(), stopped: false }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncOutcome {
    /// Another instance (or this one) is syncing the token.
    Busy,
    Ran(SyncReport),
}

/// The result for one serial of an assign or remove request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssignRow {
    pub serial: String,
    /// `success`, `throttled`, `failed`, `not_accessible`, `removed` or `not_found` (the token's list does not hold it).
    pub result: String,
    pub message: String,
}

enum Fail {
    Ab(AbError),
    App(AppError),
}

impl From<AbError> for Fail {
    fn from(e: AbError) -> Self {
        Fail::Ab(e)
    }
}

impl From<AppError> for Fail {
    fn from(e: AppError) -> Self {
        Fail::App(e)
    }
}

impl From<fc_store::StoreError> for Fail {
    fn from(e: fc_store::StoreError) -> Self {
        Fail::App(e.into())
    }
}

impl From<sqlx::Error> for Fail {
    fn from(e: sqlx::Error) -> Self {
        Fail::App(e.into())
    }
}

/// An `AbError` as the caller of a management call sees it.
fn ab_to_app(e: AbError) -> AppError {
    match e {
        AbError::TokenRejected | AbError::TermsNotSigned | AbError::AccessDenied => AppError::NotConfigured(SyncState::of(&e).advice().to_owned()),
        AbError::Transient(m) => AppError::NotConfigured(format!("Apple Business could not be reached: {m}")),
        AbError::OutcomeUnknown(m) => AppError::NotConfigured(format!("the outcome of the call to Apple Business is unknown: {m}")),
        e @ AbError::Refused { .. } => AppError::Invalid(e.to_string()),
        e => AppError::Internal(e.to_string()),
    }
}

fn fail_to_app(f: Fail) -> AppError {
    match f {
        Fail::Ab(e) => ab_to_app(e),
        Fail::App(e) => e,
    }
}

/// What a person reads for a failed sync: the advice for the states that have one, else what Apple said.
fn message_of(e: &AbError) -> String {
    let advice = SyncState::of(e).advice();
    if advice.is_empty() || matches!(e, AbError::Transient(_)) {
        e.to_string()
    } else {
        advice.to_owned()
    }
}

fn account_json(a: &AbAccount) -> Value {
    json!({
        "server_name": a.server_name, "server_uuid": a.server_uuid, "admin_id": a.admin_id, "org_name": a.org_name, "org_email": a.org_email,
        "org_phone": a.org_phone, "org_address": a.org_address, "org_id": a.org_id, "org_type": a.org_type,
    })
}

fn account_of(v: &Value) -> AbAccount {
    let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    AbAccount {
        server_name: s("server_name"),
        server_uuid: s("server_uuid"),
        admin_id: s("admin_id"),
        org_name: s("org_name"),
        org_email: s("org_email"),
        org_phone: s("org_phone"),
        org_address: s("org_address"),
        org_id: s("org_id"),
        org_type: s("org_type"),
    }
}

fn stamp(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

fn event(kind: EventKind, key: &str, payload: Value) -> Event {
    Event { kind, enrollment_id: EnrollmentId(key.to_owned()), payload, raw: None }
}

/// Keeps a token in the "being synced by this process" set for as long as it lives.
struct Active {
    app: App,
    id: String,
}

impl Active {
    fn take(app: &App, id: &str) -> Option<Self> {
        let mut set = app.inner.ade_active.lock().unwrap_or_else(|p| p.into_inner());
        set.insert(id.to_owned()).then(|| Self { app: app.clone(), id: id.to_owned() })
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.app.inner.ade_active.lock().unwrap_or_else(|p| p.into_inner()).remove(&self.id);
    }
}

/// What defining a profile with Apple came to.
enum Defined {
    Ready(Box<store::Profile>),
    /// Not usable yet. `refused`: Apple said no, so trying again unchanged will not help.
    NotReady { state: DefineState, message: String, refused: bool },
}

impl App {
    /// Gives the instance the means to reach Apple Business. Without it every Apple Business use case says so.
    pub fn set_apple_business(&self, factory: Arc<dyn AppleBusinessFactory>) {
        let _ = self.inner.apple.set(factory);
    }

    fn ab_factory(&self) -> Result<Arc<dyn AppleBusinessFactory>> {
        self.inner.apple.get().cloned().ok_or_else(|| AppError::NotConfigured("Apple Business is not available in this build".into()))
    }

    fn ab_opts(&self) -> AbOptions {
        let s = self.settings();
        AbOptions {
            base_url: s.text("ade.api_url").trim_end_matches('/').to_owned(),
            requests_per_second: u32::try_from(s.get_i64("ade.rate_limit_per_second").unwrap_or(1).clamp(1, 100)).unwrap_or(1),
        }
    }

    /// The account of a token, opened (and kept while the token and the settings stay as they are).
    async fn ab_client(&self, t: &store::Token) -> std::result::Result<Arc<dyn AppleBusiness>, AbError> {
        let factory = self.inner.apple.get().cloned().ok_or_else(|| AbError::Other("Apple Business is not available in this build".into()))?;
        let opts = self.ab_opts();
        {
            let m = self.inner.ade_clients.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(c) = m.get(&t.id) {
                if c.version == t.token_version && c.opts == opts {
                    return Ok(c.client.clone());
                }
            }
        }
        let sealed = t.token_sealed.as_deref().ok_or_else(|| AbError::Other(format!("no server token is stored for {:?}", t.name)))?;
        let plain = Zeroizing::new(self.inner.sealer.open(sealed).map_err(|_| AbError::Other("the stored server token cannot be opened with this server's master key".into()))?);
        let client = factory.open(&plain, &opts)?;
        self.inner.ade_clients.lock().unwrap_or_else(|p| p.into_inner()).insert(t.id.clone(), CachedClient { version: t.token_version, opts, client: client.clone() });
        Ok(client)
    }

    fn forget_client(&self, token_id: &str) {
        self.inner.ade_clients.lock().unwrap_or_else(|p| p.into_inner()).remove(token_id);
    }

    fn token_info(&self, t: &store::Token) -> AdeTokenInfo {
        let warn = self.settings().get_i64("ade.expiry_warning_days").unwrap_or(30);
        AdeTokenInfo {
            id: t.id.clone(),
            name: t.name.clone(),
            cert_der: t.cert_der.clone(),
            next_cert_der: t.next_cert_der.clone(),
            has_token: t.token_sealed.is_some(),
            expires_at: t.token_expires_at,
            expiry: expiry_of(t.token_expires_at, self.inner.clock.now(), warn),
            account: account_of(&t.account),
            account_checked_at: t.account_checked_at,
            default_profile_id: t.default_profile_id.clone(),
            auto_assign: t.auto_assign,
            sync_state: t.sync_state,
            sync_message: t.sync_message.clone(),
            sync_advice: t.sync_state.advice(),
            last_sync_started_at: t.last_sync_started_at,
            last_sync_at: t.last_sync_at,
            last_sync_ok_at: t.last_sync_ok_at,
            last_sync_changes: t.last_sync_changes,
            sync_requested_at: t.sync_requested_at,
            created_at: t.created_at,
            created_by: t.created_by.clone(),
        }
    }

    async fn load_token(&self, id: &str) -> Result<store::Token> {
        let mut c = self.acquire().await?;
        store::get_token(&mut c, id).await?.ok_or_else(|| AppError::NotFound(format!("Apple Business token {id}")))
    }

    // -----------------------------------------------------------------------------------------------------------
    // Token lifecycle
    // -----------------------------------------------------------------------------------------------------------

    /// Makes a key pair for a new server token and returns it with the certificate to upload to Apple Business. The
    /// token itself is stored later, with [`App::ade_put_token`], once Apple Business has offered the file for download.
    pub async fn ade_create_token(&self, name: &str, actor: &str) -> Result<AdeTokenInfo> {
        check_token_name(name)?;
        let name = name.trim().to_owned();
        let factory = self.ab_factory()?;
        let keys = self.generate_keys(&factory, &name).await?;
        let sealed = self.inner.sealer.seal(&keys.1);
        let id = uuid::Uuid::now_v7().to_string();
        let mut tx = self.begin().await?;
        let t = store::create_token(&mut tx, &id, &name, &keys.0, &sealed, actor).await?;
        self.append_event(&mut tx, &event(EventKind::AdeTokenCreated, &id, json!({ "token_id": id, "name": name, "actor": actor }))).await?;
        tx.commit().await?;
        Ok(self.token_info(&t))
    }

    async fn generate_keys(&self, factory: &Arc<dyn AppleBusinessFactory>, name: &str) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let (f, cn, now) = (factory.clone(), format!("fleetcore Apple Business ({name})"), self.inner.clock.now());
        let k = blocking(move || f.generate_keys(&cn, now)).await?.map_err(|e| AppError::Internal(format!("could not generate a key pair: {e}")))?;
        Ok((k.cert_der, k.key_der))
    }

    /// Makes a replacement key pair for a token, for when its key must change. The certificate is returned (and listed as
    /// the token's next certificate): upload it to Apple Business, download the token it offers, and store that with
    /// [`App::ade_put_token`], which then makes the new key the token's key. Until then the current key and token keep
    /// working. A fresh token encrypted to the key the token already has needs no rotation: store it as it is.
    pub async fn ade_rotate_token(&self, id: &str, actor: &str) -> Result<AdeTokenInfo> {
        let t = self.load_token(id).await?;
        let factory = self.ab_factory()?;
        let keys = self.generate_keys(&factory, &t.name).await?;
        let sealed = self.inner.sealer.seal(&keys.1);
        let mut tx = self.begin().await?;
        if !store::set_next_key(&mut tx, id, &keys.0, &sealed).await? {
            return Err(AppError::NotFound(format!("Apple Business token {id}")));
        }
        self.append_event(&mut tx, &event(EventKind::AdeTokenCreated, id, json!({ "token_id": id, "name": t.name, "rotation": true, "actor": actor }))).await?;
        let t = store::get_token(&mut tx, id).await?.ok_or_else(|| AppError::NotFound(format!("Apple Business token {id}")))?;
        tx.commit().await?;
        Ok(self.token_info(&t))
    }

    /// Opens the token file Apple Business offered (the `.p7m`) with the token's key (or its replacement key), checks it
    /// is a server token that has not expired, and stores it sealed. Replaces a token stored before. The sync starts at
    /// once; whether Apple accepts the token shows in the token's sync state, not as an error here.
    pub async fn ade_put_token(&self, id: &str, file: &[u8], actor: &str) -> Result<AdeTokenInfo> {
        if file.is_empty() || file.len() > 64 * 1024 {
            return Err(AppError::Invalid("the token file is empty or larger than 64 KiB: upload the .p7m file Apple Business offers".into()));
        }
        let t = self.load_token(id).await?;
        let factory = self.ab_factory()?;
        let mut candidates: Vec<(bool, Vec<u8>, Vec<u8>)> = Vec::new();
        for (promote, cert, key) in [(false, Some(&t.cert_der), Some(&t.key_sealed)), (true, t.next_cert_der.as_ref(), t.next_key_sealed.as_ref())] {
            if let (Some(cert), Some(key)) = (cert, key) {
                let key = self.inner.sealer.open(key).map_err(|_| AppError::Internal("a stored key cannot be opened with this server's master key".into()))?;
                candidates.push((promote, cert.clone(), key));
            }
        }
        let (f, file_owned) = (factory.clone(), file.to_vec());
        let opened = blocking(move || {
            let candidates: Vec<(bool, Vec<u8>, Zeroizing<Vec<u8>>)> = candidates.into_iter().map(|(p, c, k)| (p, c, Zeroizing::new(k))).collect();
            candidates.iter().find_map(|(promote, cert, key)| f.decrypt_token(cert, key, &file_owned).ok().map(|plain| (*promote, plain)))
        })
        .await?;
        let Some((promote, plain)) = opened else {
            return Err(AppError::Invalid(
                "this file is not a server token encrypted to this token's certificate: upload the certificate shown for this token to Apple Business, download the token again and upload that file".into(),
            ));
        };
        let facts = factory.inspect_token(&plain).map_err(|e| AppError::Invalid(format!("the file opens but is not a server token: {e}")))?;
        let now = self.inner.clock.now();
        if facts.expires_at.is_some_and(|e| e <= now) {
            return Err(AppError::Invalid("this server token has expired: download a new one from Apple Business".into()));
        }
        let sealed = self.inner.sealer.seal(&plain);
        let promoted = promote.then(|| (t.next_cert_der.clone().unwrap_or_default(), t.next_key_sealed.clone().unwrap_or_default()));
        let mut tx = self.begin().await?;
        let promote_arg = promoted.as_ref().map(|(c, k)| (c.as_slice(), k.as_slice()));
        if !store::store_token(&mut tx, id, &sealed, facts.expires_at, promote_arg).await? {
            return Err(AppError::NotFound(format!("Apple Business token {id}")));
        }
        let payload = json!({ "token_id": id, "name": t.name, "expires_at": facts.expires_at.map(stamp), "replaced": t.token_sealed.is_some(), "key_replaced": promote, "actor": actor });
        self.append_event(&mut tx, &event(EventKind::AdeTokenStored, id, payload)).await?;
        tx.commit().await?;
        self.forget_client(id);
        self.refresh_account_quietly(id).await;
        self.inner.ade_wake.notify_one();
        Ok(self.token_info(&self.load_token(id).await?))
    }

    /// Asks Apple for the account of the token, to show who it belongs to. A refusal is not an error of the call that
    /// stored the token: it is the token's state, and an operator reads it there.
    async fn refresh_account_quietly(&self, id: &str) {
        let Ok(t) = self.load_token(id).await else { return };
        let outcome = match self.ab_client(&t).await {
            Ok(c) => c.account().await,
            Err(e) => Err(e),
        };
        let Ok(mut conn) = self.acquire().await else { return };
        match outcome {
            Ok(a) => {
                let _ = store::set_account(&mut conn, id, &account_json(&a)).await;
            }
            Err(e) => {
                tracing::warn!(token = %t.name, error = %e, "Apple Business did not accept the account call for the token");
                let state = SyncState::of(&e);
                let _ = store::record_sync_end(&mut conn, id, state, &message_of(&e), 0).await;
            }
        }
    }

    /// Asks Apple for the token's account now and stores it. The error says why Apple refused.
    pub async fn ade_refresh_account(&self, id: &str) -> Result<AdeTokenInfo> {
        let t = self.load_token(id).await?;
        let client = self.ab_client(&t).await.map_err(ab_to_app)?;
        let account = client.account().await.map_err(ab_to_app)?;
        let mut c = self.acquire().await?;
        store::set_account(&mut c, id, &account_json(&account)).await?;
        drop(c);
        Ok(self.token_info(&self.load_token(id).await?))
    }

    pub async fn ade_list_tokens(&self) -> Result<Vec<AdeTokenInfo>> {
        let mut c = self.acquire().await?;
        Ok(store::list_tokens(&mut c).await?.iter().map(|t| self.token_info(t)).collect())
    }

    pub async fn ade_get_token(&self, id: &str) -> Result<AdeTokenInfo> {
        Ok(self.token_info(&self.load_token(id).await?))
    }

    /// The token's certificate, DER: what to upload to Apple Business (the current one, or with `next` the replacement).
    pub async fn ade_token_certificate(&self, id: &str, next: bool) -> Result<Vec<u8>> {
        let t = self.load_token(id).await?;
        if next {
            t.next_cert_der.ok_or_else(|| AppError::NotFound("a replacement certificate for this token (rotate it first)".into()))
        } else {
            Ok(t.cert_der)
        }
    }

    /// Deletes the token with its profiles and devices. The token's own validity at Apple is untouched.
    pub async fn ade_delete_token(&self, id: &str, actor: &str) -> Result<()> {
        let t = self.load_token(id).await?;
        let mut tx = self.begin().await?;
        if !store::delete_token(&mut tx, id).await? {
            return Err(AppError::NotFound(format!("Apple Business token {id}")));
        }
        self.append_event(&mut tx, &event(EventKind::AdeTokenDeleted, id, json!({ "token_id": id, "name": t.name, "actor": actor }))).await?;
        tx.commit().await?;
        self.forget_client(id);
        Ok(())
    }

    /// Makes a profile the one assigned to devices newly listed with none (`auto_assign`), or clears it with `None`. The
    /// `ade.auto_assign` setting is the master switch over every token.
    pub async fn ade_set_default_profile(&self, id: &str, profile_id: Option<&str>, auto_assign: bool) -> Result<AdeTokenInfo> {
        let mut conn = self.acquire().await?;
        if let Some(p) = profile_id {
            let profile = store::get_profile(&mut conn, p).await?.ok_or_else(|| AppError::NotFound(format!("profile {p}")))?;
            if profile.token_id != id {
                return Err(AppError::Invalid("the profile belongs to another token".into()));
            }
        } else if auto_assign {
            return Err(AppError::Invalid("auto_assign needs a default profile".into()));
        }
        if !store::set_default_profile(&mut conn, id, profile_id, auto_assign).await? {
            return Err(AppError::NotFound(format!("Apple Business token {id}")));
        }
        drop(conn);
        Ok(self.token_info(&self.load_token(id).await?))
    }

    /// Asks for a sync of the token as soon as an instance can run one (within a few seconds). It returns at once.
    pub async fn ade_sync_now(&self, id: &str) -> Result<AdeTokenInfo> {
        let t = self.load_token(id).await?;
        if t.token_sealed.is_none() {
            return Err(AppError::NotConfigured("this token has no server token yet: upload the file Apple Business offers".into()));
        }
        let mut c = self.acquire().await?;
        store::request_sync(&mut c, id).await?;
        drop(c);
        self.inner.ade_wake.notify_one();
        Ok(self.token_info(&self.load_token(id).await?))
    }

    // -----------------------------------------------------------------------------------------------------------
    // The device sync
    // -----------------------------------------------------------------------------------------------------------

    /// One pass over the tokens that are due: syncs each under its lease, and announces tokens near their expiry. Used by
    /// the worker; tests call it directly.
    pub async fn ade_round(&self, stop: Option<&watch::Receiver<bool>>) -> Result<Vec<(String, SyncOutcome)>> {
        self.ensure_settings().await?;
        let interval = self.settings().get_i64("ade.sync_interval_seconds").unwrap_or(900) as f64;
        let due = {
            let mut c = self.acquire().await?;
            store::due_tokens(&mut c, interval).await?
        };
        let mut out = Vec::new();
        for id in due {
            let outcome = self.ade_sync_token(&id, stop).await?;
            out.push((id, outcome));
        }
        self.ade_expiry_round().await?;
        Ok(out)
    }

    /// Syncs one token now, if no other instance (and not this one) is doing so. Returns what it did.
    ///
    /// The lease is taken for two minutes and renewed for every page; an instance that dies mid-sync loses it and another
    /// takes over from the last stored cursor. A page is written in one transaction together with its events and the
    /// cursor, so a crash repeats at most the page it was on.
    pub async fn ade_sync_token(&self, id: &str, stop: Option<&watch::Receiver<bool>>) -> Result<SyncOutcome> {
        let Some(_active) = Active::take(self, id) else {
            self.inner.metrics.ade_sync_run("busy");
            return Ok(SyncOutcome::Busy);
        };
        let lease = format!("ade-sync:{id}");
        if !self.ade_lease(&lease).await? {
            self.inner.metrics.ade_sync_run("busy");
            return Ok(SyncOutcome::Busy);
        }
        let result = self.ade_sync_locked(id, &lease, stop).await;
        if let Ok(mut c) = self.acquire().await {
            let _ = leases::release(&mut c, &lease, &self.inner.cfg.holder_id).await;
        }
        result
    }

    async fn ade_lease(&self, name: &str) -> Result<bool> {
        let mut c = self.acquire().await?;
        Ok(leases::try_acquire(&mut c, name, &self.inner.cfg.holder_id, SYNC_LEASE_TTL).await?)
    }

    async fn ade_sync_locked(&self, id: &str, lease: &str, stop: Option<&watch::Receiver<bool>>) -> Result<SyncOutcome> {
        let token = self.load_token(id).await?;
        let mut report = SyncReport::new();
        if token.token_sealed.is_none() {
            report.message = "no server token is stored".into();
            return Ok(SyncOutcome::Ran(report));
        }
        let started = Instant::now();
        {
            let mut c = self.acquire().await?;
            store::record_sync_start(&mut c, id).await?;
        }
        let s = self.settings();
        let limit = u32::try_from(s.get_i64("ade.page_size").unwrap_or(1000).clamp(1, 1000)).unwrap_or(1000);
        let default_profile = (s.get_bool("ade.auto_assign").unwrap_or(true) && token.auto_assign).then(|| token.default_profile_id.clone()).flatten();

        let result: std::result::Result<(), Fail> = async {
            let client = self.ab_client(&token).await?;
            self.ade_pages(&token, lease, &client, limit, default_profile.as_deref(), stop, &mut report).await?;
            if !report.stopped {
                let stale = token.account_checked_at.is_none_or(|t| (self.inner.clock.now() - t).whole_seconds() > ACCOUNT_REFRESH_SECS);
                if stale {
                    // The organization's details are for display: a failure here is not the sync's.
                    if let Ok(a) = client.account().await {
                        let mut c = self.acquire().await?;
                        store::set_account(&mut c, id, &account_json(&a)).await?;
                    }
                }
                report.assigned += self.ade_assign_pass(&token, lease, &client).await?;
            }
            Ok(())
        }
        .await;

        if report.stopped {
            // Cut short by a shutdown or a lost lease: what it wrote stays, the state is not touched (the run did not
            // finish, so it did not succeed or fail), and the token is due again at once.
            let mut c = self.acquire().await?;
            store::request_sync(&mut c, id).await?;
            report.state = token.sync_state;
            return Ok(SyncOutcome::Ran(report));
        }
        let (state, message) = match result {
            Ok(()) => (SyncState::Ok, String::new()),
            Err(Fail::Ab(e)) => (SyncState::of(&e), message_of(&e)),
            Err(Fail::App(e)) => return Err(e),
        };
        report.state = state;
        report.message = message.clone();
        let changes = (report.added + report.modified + report.deleted) as i64;
        {
            let mut tx = self.begin().await?;
            let previous = store::record_sync_end(&mut tx, id, state, &message, changes).await?;
            if previous != Some(state) {
                let payload = json!({
                    "token_id": id, "name": token.name, "state": state.as_str(), "previous": previous.map(SyncState::as_str),
                    "message": message, "advice": state.advice(),
                });
                self.append_event(&mut tx, &event(EventKind::AdeSyncState, id, payload)).await?;
            }
            tx.commit().await?;
        }
        let outcome = if state == SyncState::Ok { "ok" } else { state.as_str() };
        self.inner.metrics.ade_sync_run(outcome);
        if report.pages > 0 {
            self.inner.metrics.ade_sync_took(started.elapsed());
        }
        if state != SyncState::Ok {
            tracing::warn!(token = %token.name, state = state.as_str(), %message, "Apple Business sync did not complete");
        }
        Ok(SyncOutcome::Ran(report))
    }

    /// Pages of devices until Apple says the list is caught up.
    #[allow(clippy::too_many_arguments)]
    async fn ade_pages(
        &self,
        token: &store::Token,
        lease: &str,
        client: &Arc<dyn AppleBusiness>,
        limit: u32,
        default_profile: Option<&str>,
        stop: Option<&watch::Receiver<bool>>,
        report: &mut SyncReport,
    ) -> std::result::Result<(), Fail> {
        let mut pos = Position::resume(token.cursor.clone());
        let (mut epoch, mut sweep) = (token.epoch, token.sweep_pending);
        loop {
            if stop.is_some_and(|s| *s.borrow()) {
                report.stopped = true;
                return Ok(());
            }
            // Taking the lease again renews it, and tells us if another instance has taken over.
            if !self.ade_lease(lease).await? {
                tracing::warn!(token = %token.name, "the sync lease was lost; stopping");
                report.stopped = true;
                return Ok(());
            }
            let answer = match ade::plan(&pos) {
                ade::Call::Fetch { cursor } => client.fetch(cursor.as_deref(), limit).await,
                ade::Call::Sync { cursor } => client.sync(&cursor, limit).await,
            };
            match ade::decide(&pos, answer)? {
                Step::Restart(r) => {
                    if r.clear_stored_cursor {
                        let mut c = self.acquire().await?;
                        epoch = store::restart_fetch(&mut c, &token.id).await?;
                        sweep = true;
                        report.restarts += 1;
                        self.inner.metrics.ade_cursor_restart();
                        tracing::info!(token = %token.name, "Apple Business gave up on the cursor; fetching the whole device list again");
                    }
                    pos = r.next;
                }
                Step::Page(p) => {
                    let finishing_fetch = p.was_fetch && !p.page.more_to_follow;
                    self.inner.metrics.ade_page(if p.was_fetch { "fetch" } else { "sync" });
                    if p.page.skipped_records > 0 || p.page.degraded_records > 0 {
                        tracing::warn!(token = %token.name, skipped = p.page.skipped_records, degraded = p.page.degraded_records, "some device records could not be used in full");
                    }
                    self.ade_apply_page(token, epoch, finishing_fetch && sweep, default_profile, &p, report).await?;
                    if finishing_fetch {
                        sweep = false;
                    }
                    report.pages += 1;
                    pos = p.next;
                    if !p.continue_now {
                        return Ok(());
                    }
                }
            }
        }
    }

    /// One page, in one transaction: the devices (one statement), their events (one statement), the default profile
    /// marking (one statement) and the cursor. The same statements however many devices the page holds.
    async fn ade_apply_page(&self, token: &store::Token, epoch: i64, sweep_now: bool, default_profile: Option<&str>, p: &ade::PageStep, report: &mut SyncReport) -> Result<()> {
        let devices = dedupe_latest(
            p.page
                .devices
                .iter()
                .filter(|d| !d.serial.trim().is_empty())
                .map(|d| AdeDevice { serial: normalize_serial(&d.serial), ..d.clone() })
                .collect(),
        );
        let mut tx = self.begin().await?;
        let changed = store::apply_page(&mut tx, &token.id, epoch, &devices).await?;
        let swept = if sweep_now { store::sweep_unseen(&mut tx, &token.id, epoch).await? } else { Vec::new() };
        let by_serial: HashMap<&str, &AdeDevice> = devices.iter().map(|d| (d.serial.as_str(), d)).collect();
        let mut events = Vec::with_capacity(changed.len() + swept.len());
        let (mut added, mut modified, mut deleted) = (0usize, 0usize, swept.len());
        for c in &changed {
            let Some(d) = by_serial.get(c.serial.as_str()) else { continue };
            let kind = match c.change {
                store::Change::Added => {
                    added += 1;
                    EventKind::AdeDeviceAdded
                }
                store::Change::Modified => {
                    modified += 1;
                    EventKind::AdeDeviceModified
                }
                store::Change::Deleted => {
                    deleted += 1;
                    EventKind::AdeDeviceDeleted
                }
            };
            events.push(event(kind, &c.serial, d.event_payload(&token.id, &token.name)));
        }
        for serial in &swept {
            let payload = json!({ "token_id": token.id, "token_name": token.name, "serial": serial, "op_type": "deleted", "reason": "not listed by a full fetch" });
            events.push(event(EventKind::AdeDeviceDeleted, serial, payload));
        }
        self.append_events(&mut tx, &events).await?;
        if let Some(profile) = default_profile {
            let new: Vec<String> = changed.iter().filter(|c| c.change == store::Change::Added && c.lacks_profile).map(|c| c.serial.clone()).collect();
            if !new.is_empty() {
                store::mark_pending_if_unassigned(&mut tx, &token.id, profile, &new).await?;
            }
        }
        if p.cursor_changed && !p.page.cursor.is_empty() {
            store::store_cursor(&mut tx, &token.id, &p.page.cursor).await?;
        }
        tx.commit().await?;
        let m = &self.inner.metrics;
        m.ade_device_changes("added", added);
        m.ade_device_changes("modified", modified);
        m.ade_device_changes("deleted", deleted);
        report.added += added as u64;
        report.modified += modified as u64;
        report.deleted += deleted as u64;
        Ok(())
    }

    /// Tells Apple about the devices waiting for a profile (new ones given the default profile, and throttled ones that
    /// are due again), in batches of Apple's limit, and records what it said for each serial. Returns how many serials
    /// were settled. A failure that needs an operator, or Apple being unreachable, ends the pass with an error; the
    /// devices stay pending and are tried again at the next sync.
    async fn ade_assign_pass(&self, token: &store::Token, lease: &str, client: &Arc<dyn AppleBusiness>) -> std::result::Result<u64, Fail> {
        let mut settled = 0u64;
        for _ in 0..MAX_ASSIGN_CALLS_PER_RUN {
            // The pass can take longer than the lease lasts: renew it, and stop if another instance has it now.
            if !self.ade_lease(lease).await? {
                break;
            }
            let pending = {
                let mut c = self.acquire().await?;
                store::pending_assignments(&mut c, &token.id, ade::MAX_SERIALS_PER_CALL as i64).await?
            };
            let Some(first) = pending.first() else { break };
            let profile_id = first.1.clone();
            let serials: Vec<String> = pending.iter().take_while(|(_, p)| *p == profile_id).map(|(s, _)| s.clone()).collect();
            let profile = {
                let mut c = self.acquire().await?;
                store::get_profile(&mut c, &profile_id).await?
            };
            let Some(profile) = profile else {
                self.record_failed(&token.id, &serials, "the profile no longer exists").await?;
                continue;
            };
            let profile = match self.ade_ensure_defined(token, client, profile, "sync").await? {
                Defined::Ready(p) => *p,
                Defined::NotReady { message, refused: true, .. } => {
                    self.record_failed(&token.id, &serials, &format!("the profile could not be defined with Apple: {message}")).await?;
                    continue;
                }
                // Not decided (Apple unreachable, or the outcome unknown): leave them pending; the next run tries again.
                Defined::NotReady { .. } => break,
            };
            let uuid = profile.apple_uuid.clone().unwrap_or_default();
            match self.ade_assign_batch(&token.id, client, &uuid, &serials).await {
                Ok(rows) => settled += rows.len() as u64,
                Err(Fail::Ab(AbError::Refused { message, .. })) => {
                    self.record_failed(&token.id, &serials, &message).await?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(settled)
    }

    async fn record_failed(&self, token_id: &str, serials: &[String], message: &str) -> std::result::Result<(), Fail> {
        let results = vec!["failed".to_owned(); serials.len()];
        let messages = vec![message.to_owned(); serials.len()];
        let mut c = self.acquire().await?;
        store::record_assign(&mut c, token_id, serials, &results, &messages, 0.0).await?;
        self.inner.metrics.ade_assigned("failed", serials.len());
        Ok(())
    }

    /// One assign call of at most 1000 serials, and the record of what Apple said for each.
    async fn ade_assign_batch(&self, token_id: &str, client: &Arc<dyn AppleBusiness>, profile_uuid: &str, serials: &[String]) -> std::result::Result<Vec<AssignRow>, Fail> {
        let outcome: AbAssignOutcome = client.assign(profile_uuid, serials).await?;
        let by: HashMap<&str, &AssignResult> = outcome.results.iter().map(|(s, r)| (s.as_str(), r)).collect();
        let mut rows = Vec::with_capacity(serials.len());
        for s in serials {
            let (result, message) = match by.get(s.as_str()) {
                Some(AssignResult::Success) => ("success".to_owned(), String::new()),
                Some(AssignResult::Throttled) => ("throttled".to_owned(), "Apple asked to try again later".to_owned()),
                Some(AssignResult::NotAccessible) => ("not_accessible".to_owned(), "Apple does not list this device for this server".to_owned()),
                Some(AssignResult::Failed) => ("failed".to_owned(), "Apple could not assign the profile".to_owned()),
                Some(AssignResult::Other(o)) => ("failed".to_owned(), format!("Apple answered {o:?}")),
                None => ("failed".to_owned(), "Apple's answer did not mention this serial number".to_owned()),
            };
            rows.push(AssignRow { serial: s.clone(), result, message });
        }
        let serials_v: Vec<String> = rows.iter().map(|r| r.serial.clone()).collect();
        let results: Vec<String> = rows.iter().map(|r| r.result.clone()).collect();
        let messages: Vec<String> = rows.iter().map(|r| r.message.clone()).collect();
        // Apple's own wait when it throttled, else a minute: a throttled device is offered again by the next pass after that.
        let retry = outcome.retry_after_seconds.map_or(60.0, |s| s as f64);
        let mut c = self.acquire().await?;
        store::record_assign(&mut c, token_id, &serials_v, &results, &messages, retry).await?;
        drop(c);
        let m = &self.inner.metrics;
        for k in ["success", "throttled", "not_accessible", "failed"] {
            m.ade_assigned(k, rows.iter().filter(|r| r.result == k).count());
        }
        Ok(rows)
    }

    // -----------------------------------------------------------------------------------------------------------
    // Token expiry
    // -----------------------------------------------------------------------------------------------------------

    /// Writes an `ade_token_expiring` event for each token within `ade.expiry_warning_days` of its expiry (or past it)
    /// that was not announced in the last day. One instance at a time (a lease). Returns the names announced.
    pub async fn ade_expiry_round(&self) -> Result<Vec<String>> {
        if !self.ade_lease(EXPIRY_LEASE).await? {
            return Ok(Vec::new());
        }
        let days = self.settings().get_i64("ade.expiry_warning_days").unwrap_or(30);
        let now = self.inner.clock.now();
        let mut tx = self.begin().await?;
        let due = store::claim_expiring(&mut tx, (days * 86_400) as f64, EXPIRY_REPEAT_SECS).await?;
        let events: Vec<Event> = due
            .iter()
            .map(|t| {
                let left = (t.expires_at - now).whole_days();
                let payload = json!({ "token_id": t.id, "name": t.name, "expires_at": stamp(t.expires_at), "days_left": left.max(0), "expired": t.expires_at <= now });
                event(EventKind::AdeTokenExpiring, &t.id, payload)
            })
            .collect();
        self.append_events(&mut tx, &events).await?;
        tx.commit().await?;
        self.inner.metrics.ade_expiry_announced(due.len());
        let mut c = self.acquire().await?;
        let _ = leases::release(&mut c, EXPIRY_LEASE, &self.inner.cfg.holder_id).await;
        Ok(due.into_iter().map(|t| t.name).collect())
    }

    // -----------------------------------------------------------------------------------------------------------
    // Profiles
    // -----------------------------------------------------------------------------------------------------------

    /// Defines a profile with Apple unless it is defined. A failure is an outcome, not an error, so callers choose what to do.
    ///
    /// When the outcome of an earlier attempt is unknown (it timed out, or Apple answered 5xx: the profile may exist) the
    /// state says so, and this is the reconciliation: nothing in Apple's API lists profiles, so the only way to a profile
    /// whose uuid is known is to define it again. That may leave an unused duplicate on Apple's side, which costs nothing.
    async fn ade_ensure_defined(&self, token: &store::Token, client: &Arc<dyn AppleBusiness>, profile: store::Profile, actor: &str) -> std::result::Result<Defined, Fail> {
        if profile.define_state == DefineState::Defined && profile.apple_uuid.is_some() {
            return Ok(Defined::Ready(Box::new(profile)));
        }
        let public = self.settings().public_url().to_owned();
        if public.is_empty() {
            return Err(Fail::App(AppError::NotConfigured("set server.public_url first: the profile gives Apple the address devices enroll at".into())));
        }
        let url = enrollment_url(&public, &profile.id);
        let def = AbProfileDefinition { name: &profile.name, url: &url, settings: &profile.settings };
        let (state, uuid, message, outcome, refused) = match client.define_profile(&def).await {
            Ok(uuid) => (DefineState::Defined, Some(uuid), String::new(), "defined", false),
            Err(AbError::OutcomeUnknown(m)) => (DefineState::Unknown, None, m, "unknown", false),
            Err(e @ AbError::Refused { .. }) => (DefineState::Pending, None, e.to_string(), "refused", true),
            Err(e) => (DefineState::Pending, None, message_of(&e), "failed", false),
        };
        self.inner.metrics.ade_profile_define(outcome);
        let mut tx = self.begin().await?;
        store::record_define(&mut tx, &profile.id, state, uuid.as_deref(), &message).await?;
        let payload = json!({
            "token_id": token.id, "profile_id": profile.id, "name": profile.name, "outcome": outcome, "apple_uuid": uuid,
            "previous_state": profile.define_state.as_str(), "message": message, "actor": actor,
        });
        self.append_event(&mut tx, &event(EventKind::AdeProfileDefined, &token.id, payload)).await?;
        let fresh = store::get_profile(&mut tx, &profile.id).await?;
        tx.commit().await?;
        match (state, fresh) {
            (DefineState::Defined, Some(p)) => Ok(Defined::Ready(Box::new(p))),
            _ => Ok(Defined::NotReady { state, message, refused }),
        }
    }

    async fn load_profile(&self, id: &str) -> Result<store::Profile> {
        let mut c = self.acquire().await?;
        store::get_profile(&mut c, id).await?.ok_or_else(|| AppError::NotFound(format!("profile {id}")))
    }

    /// Stores a profile for a token and defines it with Apple. A definition Apple refuses is not kept (the error says
    /// why); one whose outcome is unknown, or that failed for a reason that may pass, is kept and its state says so
    /// ([`App::ade_redefine_profile`] tries again).
    pub async fn ade_create_profile(&self, token_id: &str, name: &str, settings: AdeProfileSettings, actor: &str) -> Result<AdeProfile> {
        self.ade_create_profile_with(token_id, name, settings, None, actor).await
    }

    /// [`App::ade_create_profile`] with the way devices of the profile get their identity certificate (`None`: the
    /// `enroll.identity_source` setting decides).
    pub async fn ade_create_profile_with(&self, token_id: &str, name: &str, settings: AdeProfileSettings, identity: Option<IdentityKind>, actor: &str) -> Result<AdeProfile> {
        validate_profile(name, &settings)?;
        let name = name.trim();
        let token = self.load_token(token_id).await?;
        if token.token_sealed.is_none() {
            return Err(AppError::NotConfigured("this token has no server token yet: upload the file Apple Business offers".into()));
        }
        self.ensure_settings().await?;
        if self.settings().public_url().is_empty() {
            return Err(AppError::NotConfigured("set server.public_url first: the profile gives Apple the address devices enroll at".into()));
        }
        let id = uuid::Uuid::now_v7().to_string();
        let profile = {
            let mut c = self.acquire().await?;
            let mut p = store::create_profile(&mut c, &id, token_id, name, &settings, actor).await?;
            if identity.is_some() {
                store::set_profile_identity(&mut c, &id, identity).await?;
                p.identity_source = identity;
            }
            p
        };
        let client = self.ab_client(&token).await.map_err(ab_to_app)?;
        match self.ade_ensure_defined(&token, &client, profile, actor).await.map_err(fail_to_app)? {
            Defined::Ready(p) => Ok(*p),
            Defined::NotReady { message, refused: true, .. } => {
                let mut c = self.acquire().await?;
                store::delete_profile(&mut c, &id).await?;
                Err(AppError::Invalid(format!("Apple refused the profile: {message}")))
            }
            Defined::NotReady { .. } => self.load_profile(&id).await,
        }
    }

    /// Defines a profile with Apple again: after an unknown outcome or a failure, or with new settings (Apple has no call
    /// to change a profile, so changed settings are a new profile on Apple's side with a new uuid; devices that have the
    /// old one keep it until assigned again).
    pub async fn ade_redefine_profile(&self, id: &str, settings: Option<AdeProfileSettings>, actor: &str) -> Result<AdeProfile> {
        let profile = self.load_profile(id).await?;
        let token = self.load_token(&profile.token_id).await?;
        let profile = match settings {
            Some(s) => {
                validate_profile(&profile.name, &s)?;
                let mut c = self.acquire().await?;
                store::update_profile(&mut c, id, &s).await?.ok_or_else(|| AppError::NotFound(format!("profile {id}")))?
            }
            None => profile,
        };
        let client = self.ab_client(&token).await.map_err(ab_to_app)?;
        // A profile that is defined is defined again only when its settings were just changed (it is pending then).
        match self.ade_ensure_defined(&token, &client, profile, actor).await.map_err(fail_to_app)? {
            Defined::Ready(p) => Ok(*p),
            Defined::NotReady { message, refused: true, .. } => Err(AppError::Invalid(format!("Apple refused the profile: {message}"))),
            Defined::NotReady { .. } => self.load_profile(id).await,
        }
    }

    /// Chooses how devices of a profile get their identity certificate (`None`: follow `enroll.identity_source`). It
    /// applies to profile requests from now on; a device that has its profile already keeps what it has.
    pub async fn ade_set_profile_identity(&self, id: &str, identity: Option<IdentityKind>) -> Result<AdeProfile> {
        let mut c = self.acquire().await?;
        if store::get_profile(&mut c, id).await?.is_none() {
            return Err(AppError::NotFound(format!("profile {id}")));
        }
        store::set_profile_identity(&mut c, id, identity).await?;
        store::get_profile(&mut c, id).await?.ok_or_else(|| AppError::NotFound(format!("profile {id}")))
    }

    pub async fn ade_get_profile(&self, id: &str) -> Result<AdeProfile> {
        self.load_profile(id).await
    }

    /// Oldest first; `after` is the last id of the previous page.
    pub async fn ade_list_profiles(&self, token_id: Option<&str>, limit: i64, after: Option<&str>) -> Result<Vec<AdeProfile>> {
        let limit = if limit <= 0 { 100 } else { crate::rules::clamp_limit(limit, 1001) };
        let mut c = self.acquire().await?;
        Ok(store::list_profiles(&mut c, token_id, limit, after).await?)
    }

    /// Deletes a profile from fleetcore (Apple has no call to delete one). Refused while devices still want it.
    pub async fn ade_delete_profile(&self, id: &str) -> Result<()> {
        let mut tx = self.begin().await?;
        let wanting = store::count_wanting(&mut tx, id).await?;
        if wanting > 0 {
            return Err(AppError::Invalid(format!("{wanting} devices still have this profile assigned or pending: remove it from them first (RemoveProfile)")));
        }
        if !store::delete_profile(&mut tx, id).await? {
            return Err(AppError::NotFound(format!("profile {id}")));
        }
        tx.commit().await?;
        Ok(())
    }

    fn clean_serials(serials: &[String]) -> Result<Vec<String>> {
        let mut seen = HashSet::new();
        let out: Vec<String> = serials.iter().map(|s| normalize_serial(s)).filter(|s| !s.is_empty() && seen.insert(s.clone())).collect();
        if out.is_empty() {
            return Err(AppError::Invalid("name at least one serial number".into()));
        }
        if out.len() > MAX_SERIALS_PER_REQUEST {
            return Err(AppError::Invalid(format!("at most {MAX_SERIALS_PER_REQUEST} serial numbers per request")));
        }
        if let Some(bad) = out.iter().find(|s| !plausible_serial(s)) {
            return Err(AppError::Invalid(format!("{bad:?} is not a serial number")));
        }
        Ok(out)
    }

    /// Assigns a profile to devices: marks them, tells Apple in batches of 1000 (defining the profile first if it is not
    /// defined) and returns the result for each serial. A serial the token's list does not hold is `not_found` and is
    /// not sent. If Apple cannot be reached part way, the devices not yet settled stay pending and the sync assigns them;
    /// the call then fails with the reason.
    pub async fn ade_assign_profile(&self, profile_id: &str, serials: &[String], actor: &str) -> Result<Vec<AssignRow>> {
        let serials = Self::clean_serials(serials)?;
        let profile = self.load_profile(profile_id).await?;
        let token = self.load_token(&profile.token_id).await?;
        let client = self.ab_client(&token).await.map_err(ab_to_app)?;
        let profile = match self.ade_ensure_defined(&token, &client, profile, actor).await.map_err(fail_to_app)? {
            Defined::Ready(p) => *p,
            Defined::NotReady { state, message, .. } => {
                let how = if state == DefineState::Unknown {
                    "the outcome of defining it with Apple is unknown (the profile may exist there); try again and it is defined again"
                } else {
                    "Apple did not accept the definition"
                };
                return Err(AppError::NotConfigured(format!("the profile is not defined with Apple: {how}: {message}")));
            }
        };
        let uuid = profile.apple_uuid.clone().unwrap_or_default();
        let known = {
            let mut c = self.acquire().await?;
            store::known_of(&mut c, &token.id, &serials).await?
        };
        let known_set: HashSet<&str> = known.iter().map(String::as_str).collect();
        let mut rows: Vec<AssignRow> = serials
            .iter()
            .filter(|s| !known_set.contains(s.as_str()))
            .map(|s| AssignRow { serial: s.clone(), result: "not_found".into(), message: "the token's device list does not hold this serial number".into() })
            .collect();
        self.inner.metrics.ade_assigned("not_found", rows.len());
        {
            let mut tx = self.begin().await?;
            store::mark_pending(&mut tx, &token.id, profile_id, &known).await?;
            tx.commit().await?;
        }
        let mut failure = None;
        for chunk in known.chunks(ade::MAX_SERIALS_PER_CALL) {
            match self.ade_assign_batch(&token.id, &client, &uuid, chunk).await {
                Ok(r) => rows.extend(r),
                Err(Fail::Ab(AbError::Refused { message, .. })) => {
                    self.record_failed(&token.id, chunk, &message).await.map_err(fail_to_app)?;
                    rows.extend(chunk.iter().map(|s| AssignRow { serial: s.clone(), result: "failed".into(), message: message.clone() }));
                }
                Err(e) => {
                    failure = Some(fail_to_app(e));
                    break;
                }
            }
        }
        self.write_assignment_event(&token, profile_id, "assign", &rows, actor).await?;
        match failure {
            Some(e) => Err(e),
            None => Ok(rows),
        }
    }

    /// Removes the profile from devices at Apple (in batches of 1000) and from what fleetcore wants for them. Apple says
    /// a device that already took the profile keeps it until it is wiped and activated again.
    pub async fn ade_remove_profile(&self, token_id: &str, serials: &[String], actor: &str) -> Result<Vec<AssignRow>> {
        let serials = Self::clean_serials(serials)?;
        let token = self.load_token(token_id).await?;
        let client = self.ab_client(&token).await.map_err(ab_to_app)?;
        let known = {
            let mut c = self.acquire().await?;
            store::known_of(&mut c, &token.id, &serials).await?
        };
        let known_set: HashSet<&str> = known.iter().map(String::as_str).collect();
        let mut rows: Vec<AssignRow> =
            serials.iter().filter(|s| !known_set.contains(s.as_str())).map(|s| AssignRow { serial: s.clone(), result: "not_found".into(), message: "the token's device list does not hold this serial number".into() }).collect();
        self.inner.metrics.ade_assigned("not_found", rows.len());
        let mut failure = None;
        for chunk in known.chunks(ade::MAX_SERIALS_PER_CALL) {
            let outcome = match client.remove(chunk).await {
                Ok(o) => o,
                Err(e) => {
                    failure = Some(ab_to_app(e));
                    break;
                }
            };
            let by: HashMap<&str, &AssignResult> = outcome.results.iter().map(|(s, r)| (s.as_str(), r)).collect();
            let mut part = Vec::with_capacity(chunk.len());
            for s in chunk {
                let (result, message) = match by.get(s.as_str()) {
                    Some(AssignResult::Success) => ("success", String::new()),
                    Some(AssignResult::NotAccessible) => ("not_accessible", "Apple does not list this device for this server".into()),
                    Some(other) => ("failed", format!("Apple answered {:?}", other.as_str())),
                    None => ("failed", "Apple's answer did not mention this serial number".into()),
                };
                part.push(AssignRow { serial: s.clone(), result: result.into(), message });
            }
            let ss: Vec<String> = part.iter().map(|r| r.serial.clone()).collect();
            let rs: Vec<String> = part.iter().map(|r| r.result.clone()).collect();
            let ms: Vec<String> = part.iter().map(|r| r.message.clone()).collect();
            {
                let mut c = self.acquire().await?;
                store::record_removed(&mut c, &token.id, &ss, &rs, &ms).await?;
            }
            let ok = part.iter().filter(|r| r.result == "success").count();
            self.inner.metrics.ade_assigned("removed", ok);
            rows.extend(part.into_iter().map(|mut r| {
                if r.result == "success" {
                    r.result = "removed".into();
                }
                r
            }));
        }
        self.write_assignment_event(&token, "", "remove", &rows, actor).await?;
        match failure {
            Some(e) => Err(e),
            None => Ok(rows),
        }
    }

    async fn write_assignment_event(&self, token: &store::Token, profile_id: &str, action: &str, rows: &[AssignRow], actor: &str) -> Result<()> {
        let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
        for r in rows {
            *counts.entry(r.result.as_str()).or_default() += 1;
        }
        let payload = json!({ "token_id": token.id, "name": token.name, "profile_id": profile_id, "action": action, "total": rows.len(), "results": counts, "actor": actor });
        let mut tx = self.begin().await?;
        self.append_event(&mut tx, &event(EventKind::AdeProfilesAssigned, &token.id, payload)).await?;
        tx.commit().await?;
        Ok(())
    }

    // -----------------------------------------------------------------------------------------------------------
    // Reading devices
    // -----------------------------------------------------------------------------------------------------------

    /// Devices in `(token, serial)` order; page with the last row's token id and serial as `after`.
    pub async fn ade_list_devices(&self, filter: &AdeDeviceFilter<'_>, limit: i64, after: Option<(&str, &str)>) -> Result<Vec<AdeDeviceRow>> {
        let limit = if limit <= 0 { 100 } else { crate::rules::clamp_limit(limit, 1001) };
        let upper;
        let mut f = filter.clone();
        if let Some(p) = f.serial_prefix {
            upper = normalize_serial(p);
            f.serial_prefix = Some(&upper);
        }
        let mut c = self.acquire().await?;
        Ok(store::list_devices(&mut c, &f, limit, after).await?)
    }

    /// One device by serial number. With no token named and the serial in several, it asks for one.
    pub async fn ade_get_device(&self, token_id: Option<&str>, serial: &str) -> Result<AdeDeviceRow> {
        let serial = normalize_serial(serial);
        let mut c = self.acquire().await?;
        let mut rows = store::get_device(&mut c, token_id, &serial).await?;
        match rows.len() {
            0 => Err(AppError::NotFound(format!("device {serial}"))),
            1 => Ok(rows.remove(0)),
            _ => Err(AppError::Invalid("this serial number is listed by more than one token: name the token".into())),
        }
    }

    pub async fn ade_profile_for_device(&self, row: &AdeDeviceRow) -> Result<Option<AdeProfile>> {
        match &row.desired_profile_id {
            Some(id) => {
                let mut c = self.acquire().await?;
                Ok(store::get_profile(&mut c, id).await?)
            }
            None => Ok(None),
        }
    }

    // -----------------------------------------------------------------------------------------------------------
    // The device in Setup Assistant
    // -----------------------------------------------------------------------------------------------------------

    /// The MDM enrollment profile for a device that Setup Assistant sent to the URL of one of our profiles, with a
    /// one-use SCEP challenge. The edge has verified the request's signature and that the device certificate chains to
    /// Apple's root (or the roots `ade.trust_roots_pem` names); this decides whether the serial number is one the
    /// token's list holds (`ade.unknown_serials`).
    ///
    /// The profile's MDM and check-in URLs carry the token, profile and serial number as query parameters, and the
    /// challenge records the same for the certificate it buys, so the first events of the enrollment say where it came from.
    ///
    /// A refusal is `Unauthorized` (a device is answered 400, never 401). What the server still lacks to enroll anyone
    /// (address, push certificate, authority) is `NotConfigured`, as for an enrollment link, and spends nothing.
    pub async fn ade_handout(&self, profile_id: &str, req: &AdeRequest) -> Result<ProfileHandout> {
        let ctx = self.handout_context().await?;
        let serial = normalize_serial(&req.serial);
        if !plausible_serial(&serial) {
            self.inner.metrics.ade_enrollment("invalid");
            return Err(AppError::Invalid("the request names no usable serial number".into()));
        }
        let profile = {
            let mut c = self.acquire().await?;
            store::get_profile(&mut c, profile_id).await?
        };
        let Some(profile) = profile else {
            self.inner.metrics.ade_enrollment("invalid");
            return Err(AppError::NotFound("enrollment profile".into()));
        };
        let known = {
            let mut c = self.acquire().await?;
            store::is_known(&mut c, &profile.token_id, &serial).await?
        };
        if !known && ctx.settings.text("ade.unknown_serials") != "allow" {
            self.inner.metrics.ade_enrollment("unknown_serial");
            tracing::info!(profile = %profile.id, "an Automated Device Enrollment request names a serial number the token does not list");
            return Err(AppError::Unauthorized("this device is not assigned to this server".into()));
        }
        let params = enrollment_params(&profile.token_id, &profile.id, &serial);
        let source = IdentityKind::resolve(profile.identity_source, ctx.default_source());
        let secret = random_token(2);
        let enrollment = ctx.profile_for(&Proof::new(source, secret.clone()), fc_domain::EnrollmentMode::Device, None, &params)?;
        let secs = ctx.settings.get_i64("enroll.challenge_seconds").unwrap_or(86_400) as f64;
        let origin = json!({ "source": "ade", "token_id": profile.token_id, "profile_id": profile.id, "serial": serial, "identity_source": source.as_str() });
        let mut tx = self.begin().await?;
        match source {
            IdentityKind::Scep => links::put_challenge(&mut tx, &secret, secs, &params, &origin).await?,
            IdentityKind::Acme => {
                // The device that attests must be the one Setup Assistant named (and Apple Business lists).
                let grant = acme_store::Grant {
                    link_id: None,
                    mode: "device".into(),
                    params: params.clone(),
                    origin: origin.clone(),
                    expected: fc_domain::acme::Expected { serial: Some(serial.clone()), udid: req.udid.clone().filter(|u| !u.is_empty()) },
                };
                acme_store::put_grant(&mut tx, &secret, secs, &grant).await?;
            }
        }
        let payload = json!({
            "token_id": profile.token_id, "profile_id": profile.id, "serial": serial, "listed": known, "identity_source": source.as_str(),
            "udid": req.udid, "product": req.product, "version": req.version, "language": req.language,
        });
        self.append_event(&mut tx, &event(EventKind::AdeEnrollmentStarted, &serial, payload)).await?;
        tx.commit().await?;
        self.inner.metrics.ade_enrollment("issued");
        Ok(ProfileHandout { profile: enrollment, sign: ctx.settings.get_bool("enroll.sign_profiles").unwrap_or(true), link_id: None })
    }
}

/// The worker: syncs the tokens that are due, announces tokens near their expiry, and wakes at once when a sync is
/// requested on this instance. A token's sync runs as a task of its own, so a large one does not hold up another.
pub(crate) async fn ade_loop(app: App, mut stop: watch::Receiver<bool>) {
    let mut running: JoinSet<()> = JoinSet::new();
    loop {
        while running.try_join_next().is_some() {}
        if *stop.borrow() {
            break;
        }
        // Only the tokens that are due and not being synced here.
        match app.ade_due().await {
            Ok(ids) => {
                for id in ids {
                    let (a, rx) = (app.clone(), stop.clone());
                    running.spawn(async move {
                        if let Err(e) = a.ade_sync_token(&id, Some(&rx)).await {
                            tracing::warn!(error = %e, "Apple Business sync failed; will retry");
                        }
                    });
                }
            }
            Err(e) => tracing::warn!(error = %e, "could not look for Apple Business syncs that are due"),
        }
        if let Err(e) = app.ade_expiry_round().await {
            tracing::warn!(error = %e, "Apple Business token expiry check failed");
        }
        let nap = POLL.mul_f64(0.8 + 0.4 * (uuid::Uuid::new_v4().as_u128() % 1000) as f64 / 1000.0);
        tokio::select! {
            _ = tokio::time::sleep(nap) => {}
            _ = app.inner.ade_wake.notified() => {}
            r = stop.changed() => if r.is_err() || *stop.borrow() { break },
        }
    }
    while running.join_next().await.is_some() {}
}

impl App {
    /// Ids of the tokens due for a sync that this process is not already syncing.
    async fn ade_due(&self) -> Result<Vec<String>> {
        self.ensure_settings().await?;
        let interval = self.settings().get_i64("ade.sync_interval_seconds").unwrap_or(900) as f64;
        let mut c = self.acquire().await?;
        let due = store::due_tokens(&mut c, interval).await?;
        let active = self.inner.ade_active.lock().unwrap_or_else(|p| p.into_inner());
        Ok(due.into_iter().filter(|id| !active.contains(id)).collect())
    }
}
