//! Apps and Books (formerly VPP): service tokens, the assets (apps and their license counts), and licenses assigned to devices
//! by serial number.
//!
//! Who does what, so that instances share the work and nothing is a timer per device:
//!
//! - **The reconciler** (an app item in a blueprint) writes what it wants as rows of `vpp_assignments` (one statement for a batch
//!   of devices) and sends `InstallApplication` only once the device holds the license (an input of its rules, read with the
//!   rest in one statement). Taking an app off a device asks for its license back.
//! - **The license worker** claims rows that are not in step (`FOR UPDATE SKIP LOCKED`), groups them by app and direction, and
//!   asks Apple in calls of at most the location's batch size. Apple accepts a request and carries it out afterwards, so the rows
//!   wait for the event Apple names; a second worker (`apps_event_round`) polls those events. A license that has been assigned
//!   marks its device to be looked at again, and the reconciler sends the install.
//! - **The sync** reads assets and assignments from Apple under a lease (`apps-sync:<token>`) every
//!   `apps.sync_interval_seconds`, a page a transaction.
//! - **Tokens** are stored sealed and never shown.

use crate::ports::{AppsAndBooks, VppError, VppEventStatus};
use crate::{App, AppError, Result};
use fc_domain::vpp::{self, Want};
use fc_domain::{EnrollmentId, Event, EventKind};
use fc_store::vpp::{self as store, LicenseWant, TokenRow, Work};
use fc_store::{desired, leases};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::watch;

pub use fc_store::vpp::LicenseRow;

/// A location opened from a token, with what it was opened from, so a replaced token or a changed setting opens a new one.
pub(crate) struct CachedApps {
    client: Arc<dyn AppsAndBooks>,
    opened_from: (OffsetDateTime, String, u32),
}

const SYNC_LEASE_PREFIX: &str = "apps-sync:";
const SYNC_LEASE: Duration = Duration::from_secs(300);

/// What the license worker did in one round.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LicenseRound {
    pub claimed: usize,
    /// Rows Apple accepted (they now wait for an event).
    pub requested: usize,
    pub failed: usize,
    /// Rows put back to be tried again (Apple asked to wait, or could not be reached).
    pub deferred: usize,
}

/// What the event worker did in one round.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EventRound {
    pub events: usize,
    pub assigned: usize,
    pub revoked: usize,
    pub failed: usize,
}

/// What a sync did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppsSyncReport {
    pub assets: usize,
    pub assignments: usize,
    pub state: String,
}

/// Who a license request is for.
#[derive(Debug, Clone, Default)]
pub struct LicenseTarget {
    pub serials: Vec<String>,
    pub enrollment_ids: Vec<EnrollmentId>,
    pub group_id: String,
}

/// What asking for licenses did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LicenseRequested {
    /// License rows written (a license already wanted this way is left alone).
    pub written: u64,
    /// Serial numbers (or enrollments) that gave no serial number to license.
    pub no_serial: Vec<String>,
}

fn call_outcome(e: &std::result::Result<(), &VppError>) -> &'static str {
    match e {
        Ok(()) => "ok",
        Err(VppError::RateLimited(_)) => "rate_limited",
        Err(VppError::Rejected(_)) => "rejected",
        Err(VppError::Unavailable(_)) => "unavailable",
        Err(_) => "failed",
    }
}

impl App {
    /// Gives the instance the HTTP client of Apps and Books. Without it the service is not available (the use cases say so).
    pub fn set_apps_and_books(&self, factory: Arc<dyn crate::ports::AppsAndBooksFactory>) {
        let _ = self.inner.apps_factory.set(factory);
    }

    fn apps_factory(&self) -> Result<&Arc<dyn crate::ports::AppsAndBooksFactory>> {
        self.inner.apps_factory.get().ok_or_else(|| AppError::NotConfigured("this instance has no Apps and Books client".into()))
    }

    /// An opened location for a stored token.
    async fn apps_client(&self, token: &TokenRow) -> Result<Arc<dyn AppsAndBooks>> {
        let s = self.settings();
        let url = s.text("apps.api_url").to_owned();
        let rps = s.get_i64("apps.rate_limit_per_second").unwrap_or(5).clamp(1, 100) as u32;
        let key = (token.updated_at, url.clone(), rps);
        if let Some(c) = self.inner.apps_clients.lock().unwrap_or_else(|p| p.into_inner()).get(&token.id) {
            if c.opened_from == key {
                return Ok(c.client.clone());
            }
        }
        let sealed = {
            let mut c = self.acquire().await?;
            store::token_secret(&mut c, &token.id).await?
        }
        .ok_or_else(|| AppError::NotFound(format!("Apps and Books token {}", token.name)))?;
        let raw = zeroize::Zeroizing::new(self.inner.sealer.open(&sealed).map_err(|_| AppError::Internal("a stored service token cannot be opened: was the master key changed?".into()))?);
        let text = std::str::from_utf8(&raw).map_err(|_| AppError::Internal("a stored service token is not text".into()))?;
        let client = self.apps_factory()?.open(text, &url, rps).map_err(|e| AppError::Internal(e.to_string()))?;
        self.inner.apps_clients.lock().unwrap_or_else(|p| p.into_inner()).insert(token.id.clone(), CachedApps { client: client.clone(), opened_from: key });
        Ok(client)
    }

    // -----------------------------------------------------------------------------------------------------------
    // Tokens
    // -----------------------------------------------------------------------------------------------------------

    /// Stores a service token under `name` (replacing the one of that name), after Apple has accepted it. The token is sealed;
    /// nothing returns it.
    pub async fn put_apps_token(&self, name: &str, service_token: &str, actor: &str) -> Result<TokenRow> {
        let name = name.trim();
        if name.is_empty() || name.len() > 100 {
            return Err(AppError::Invalid("a token needs a name of 1 to 100 characters".into()));
        }
        let parsed = vpp::parse_token(service_token).map_err(AppError::Invalid)?;
        if parsed.expires_at.is_some_and(|e| e <= self.inner.clock.now()) {
            return Err(AppError::Invalid("the service token has expired: download a new one from Apps and Books".into()));
        }
        let url = self.settings().text("apps.api_url").to_owned();
        let rps = self.settings().get_i64("apps.rate_limit_per_second").unwrap_or(5).clamp(1, 100) as u32;
        let client = self.apps_factory()?.open(&parsed.raw, &url, rps).map_err(|e| AppError::Invalid(e.to_string()))?;
        let loc = client.location().await.map_err(|e| match e {
            VppError::Rejected(m) => AppError::Invalid(format!("Apple did not accept the token: {m}")),
            VppError::Unavailable(m) => AppError::Unavailable(format!("Apple's Apps and Books service: {m}")),
            other => AppError::Invalid(other.to_string()),
        })?;
        let id = uuid::Uuid::now_v7().to_string();
        let sealed = self.inner.sealer.seal(parsed.raw.as_bytes());
        let mut tx = self.begin().await?;
        let row = store::put_token(
            &mut tx,
            &store::NewToken { id: &id, name, sealed: &sealed, org_name: &parsed.org_name, location_name: &loc.location_name, country: &loc.country, expires_at: parsed.expires_at, max_batch: i32::try_from(loc.max_batch.clamp(1, 1000)).unwrap_or(1000) },
        )
        .await?;
        self.append_event(&mut tx, &Event { kind: EventKind::AppsTokenChanged, enrollment_id: EnrollmentId(String::new()), payload: json!({ "action": "stored", "name": name, "location": loc.location_name, "organization": parsed.org_name, "by": actor }), raw: None }).await?;
        tx.commit().await?;
        self.inner.apps_clients.lock().unwrap_or_else(|p| p.into_inner()).remove(&row.id);
        self.inner.apps_wake.notify_waiters();
        Ok(row)
    }

    pub async fn list_apps_tokens(&self) -> Result<Vec<TokenRow>> {
        let mut c = self.acquire().await?;
        Ok(store::list_tokens(&mut c).await?)
    }

    pub async fn get_apps_token(&self, id_or_name: &str) -> Result<TokenRow> {
        let mut c = self.acquire().await?;
        store::get_token(&mut c, id_or_name).await?.ok_or_else(|| AppError::NotFound(format!("Apps and Books token {id_or_name}")))
    }

    /// Forgets a token with its assets and licenses (not at Apple).
    pub async fn delete_apps_token(&self, id_or_name: &str, actor: &str) -> Result<()> {
        let mut tx = self.begin().await?;
        let Some(t) = store::get_token(&mut tx, id_or_name).await? else { return Err(AppError::NotFound(format!("Apps and Books token {id_or_name}"))) };
        store::delete_token(&mut tx, &t.id).await?;
        self.append_event(&mut tx, &Event { kind: EventKind::AppsTokenChanged, enrollment_id: EnrollmentId(String::new()), payload: json!({ "action": "deleted", "name": t.name, "by": actor }), raw: None }).await?;
        tx.commit().await?;
        self.inner.apps_clients.lock().unwrap_or_else(|p| p.into_inner()).remove(&t.id);
        Ok(())
    }

    /// Asks for a sync of a token as soon as a worker looks.
    pub async fn request_apps_sync(&self, id_or_name: &str) -> Result<TokenRow> {
        let mut c = self.acquire().await?;
        let t = store::get_token(&mut c, id_or_name).await?.ok_or_else(|| AppError::NotFound(format!("Apps and Books token {id_or_name}")))?;
        store::request_sync(&mut c, &t.id).await?;
        self.inner.apps_wake.notify_waiters();
        Ok(store::get_token(&mut c, &t.id).await?.unwrap_or(t))
    }

    pub async fn list_apps_assets(&self, token: &str, after: &str, limit: i64) -> Result<Vec<vpp::Asset>> {
        let t = self.get_apps_token(token).await?;
        let mut c = self.acquire().await?;
        Ok(store::list_assets(&mut c, &t.id, after, crate::rules::clamp_limit(limit, 1001)).await?)
    }

    pub async fn list_apps_licenses(&self, token: &str, adam_id: Option<&str>, serial: Option<&str>, state: Option<&str>, after: Option<(&str, &str)>, limit: i64) -> Result<Vec<LicenseRow>> {
        let t = self.get_apps_token(token).await?;
        let mut c = self.acquire().await?;
        Ok(store::list_licenses(&mut c, &t.id, adam_id, serial, state, after, crate::rules::clamp_limit(limit, 1001)).await?)
    }

    // -----------------------------------------------------------------------------------------------------------
    // Asking for licenses
    // -----------------------------------------------------------------------------------------------------------

    /// Assigns (or takes back) the license of each app for each device named: by serial number, by enrollment, or for every
    /// member of a group. The rows are written in one statement each; the license worker does the asking.
    pub async fn request_licenses(&self, token: &str, adam_ids: &[String], target: &LicenseTarget, want: Want, actor: &str) -> Result<LicenseRequested> {
        if adam_ids.is_empty() || adam_ids.iter().any(|a| a.is_empty() || a.len() > 20 || !a.bytes().all(|b| b.is_ascii_digit())) {
            return Err(AppError::Invalid("name the apps by their App Store ids (digits only)".into()));
        }
        let named = usize::from(!target.serials.is_empty()) + usize::from(!target.enrollment_ids.is_empty()) + usize::from(!target.group_id.is_empty());
        if named != 1 {
            return Err(AppError::Invalid("name the devices one way: serial numbers, enrollment ids or a group".into()));
        }
        let max = self.settings().get_i64("commands.bulk_max").unwrap_or(1_000_000);
        if (target.serials.len().max(target.enrollment_ids.len()) as i64) * adam_ids.len() as i64 > max {
            return Err(AppError::Invalid(format!("the call asks for more than {max} licenses (commands.bulk_max): split it")));
        }
        let mut tx = self.begin().await?;
        let tok = if token.is_empty() {
            let all = store::list_tokens(&mut tx).await?;
            match all.as_slice() {
                [only] => only.clone(),
                [] => return Err(AppError::NotFound("no Apps and Books token is stored".into())),
                _ => return Err(AppError::Invalid("there is more than one Apps and Books token: say which".into())),
            }
        } else {
            store::get_token(&mut tx, token).await?.ok_or_else(|| AppError::NotFound(format!("Apps and Books token {token}")))?
        };
        let mut out = LicenseRequested::default();
        if !target.group_id.is_empty() {
            if fc_store::groups::get(&mut tx, &target.group_id).await?.is_none() {
                return Err(AppError::NotFound(format!("group {}", target.group_id)));
            }
            for adam in adam_ids {
                out.written += store::request_group(&mut tx, &tok.name, adam, &target.group_id, want, actor).await?.written;
            }
        } else {
            let serials: Vec<String> = if target.serials.is_empty() {
                let ids: Vec<&str> = target.enrollment_ids.iter().map(|i| i.as_str()).collect();
                let found: Vec<(String, Option<String>)> =
                    sqlx::query_as("SELECT id, serial_number FROM enrollments WHERE id = ANY($1) AND parent_id IS NULL ORDER BY id").bind(&ids).fetch_all(&mut *tx).await?;
                out.no_serial = ids.iter().filter(|i| !found.iter().any(|(id, s)| id == **i && s.is_some())).take(20).map(|s| (*s).to_owned()).collect();
                found.into_iter().filter_map(|(_, s)| s).collect()
            } else {
                target.serials.iter().map(|s| vpp::normalize_serial(s)).filter(|s| !s.is_empty()).collect()
            };
            let mut wants: Vec<LicenseWant> = Vec::with_capacity(adam_ids.len() * serials.len());
            for a in adam_ids {
                for s in &serials {
                    wants.push(LicenseWant { token: tok.name.clone(), adam_id: a.clone(), serial: s.clone() });
                }
            }
            out.written = store::request(&mut tx, &wants, want, actor).await?.written;
        }
        tx.commit().await?;
        if out.written > 0 {
            self.inner.apps_wake.notify_waiters();
        }
        Ok(out)
    }

    // -----------------------------------------------------------------------------------------------------------
    // The license worker
    // -----------------------------------------------------------------------------------------------------------

    /// Takes license rows that are not in step and asks Apple, in calls of at most the location's batch size. `None` when there
    /// is nothing to ask.
    pub async fn apps_license_round(&self) -> Result<Option<LicenseRound>> {
        let s = self.settings();
        let limit = s.get_i64("apps.license_batch").unwrap_or(2000).clamp(10, 20_000);
        let work: Vec<Work> = {
            let mut c = self.acquire().await?;
            store::claim_work(&mut c, limit, Duration::from_secs(300), vpp::MAX_ATTEMPTS as i32).await?
        };
        if work.is_empty() {
            return Ok(None);
        }
        let mut round = LicenseRound { claimed: work.len(), ..Default::default() };
        let tokens: HashMap<String, TokenRow> = {
            let mut c = self.acquire().await?;
            store::list_tokens(&mut c).await?.into_iter().map(|t| (t.id.clone(), t)).collect()
        };
        // Grouped by token, app and direction, in the order the rows came.
        let mut groups: BTreeMap<(String, String, &'static str), Vec<&Work>> = BTreeMap::new();
        for w in &work {
            groups.entry((w.token_id.clone(), w.adam_id.clone(), w.desired.as_str())).or_default().push(w);
        }
        for ((token_id, adam_id, _), rows) in groups {
            let want = rows[0].desired;
            let mut serials: Vec<String> = rows.iter().map(|w| w.serial.clone()).collect();
            serials.sort();
            let Some(token) = tokens.get(&token_id) else {
                let mut c = self.acquire().await?;
                store::mark_failed(&mut c, &token_id, &adam_id, want, &serials, "the token was deleted", false).await?;
                round.failed += serials.len();
                continue;
            };
            let client = match self.apps_client(token).await {
                Ok(c) => c,
                Err(e) => {
                    let mut c = self.acquire().await?;
                    store::unclaim(&mut c, &token_id, &adam_id, want, &serials, Duration::from_secs(60)).await?;
                    round.deferred += serials.len();
                    tracing::warn!(token = %token.name, error = %e, "cannot open the Apps and Books client");
                    continue;
                }
            };
            // What the app can still cover (counts from the last sync; none yet means Apple decides).
            let mut covered = serials.len();
            let mut pricing = "STDQ".to_owned();
            if want == Want::Assigned {
                let mut c = self.acquire().await?;
                let asset = store::assets_of(&mut c, &token_id, std::slice::from_ref(&adam_id)).await?.into_iter().next();
                // An app the last sync did not list is not owned; before any sync, Apple is the one to say.
                if let Err(why) = vpp::check_assignable(&adam_id, asset.as_ref(), None) {
                    if asset.is_some() || token.synced_at.is_some() {
                        store::mark_failed(&mut c, &token_id, &adam_id, want, &serials, &why, false).await?;
                        round.failed += serials.len();
                        continue;
                    }
                }
                covered = vpp::coverable(asset.as_ref(), serials.len());
                if let Some(a) = &asset {
                    pricing = a.pricing_param.clone();
                    if covered < serials.len() {
                        let why = vpp::no_licenses_left(&adam_id, a);
                        store::mark_failed(&mut c, &token_id, &adam_id, want, &serials[covered..], &why, true).await?;
                        round.failed += serials.len() - covered;
                    }
                }
            }
            for chunk in serials[..covered].chunks(usize::try_from(token.max_batch.max(1)).unwrap_or(1000)) {
                let called = match want {
                    Want::Assigned => client.associate(&adam_id, &pricing, chunk).await,
                    Want::Revoked => client.disassociate(&adam_id, &pricing, chunk).await,
                };
                self.inner.metrics.apps_call(if want == Want::Assigned { "associate" } else { "disassociate" }, call_outcome(&called.as_ref().map(|_| ())));
                let mut c = self.acquire().await?;
                match called {
                    Ok(ev) => {
                        let poll = Duration::from_secs(self.settings().get_i64("apps.event_poll_seconds").unwrap_or(15).max(1) as u64);
                        store::mark_sent(&mut c, &token_id, &adam_id, want, chunk, &ev.event_id, poll).await?;
                        round.requested += chunk.len();
                    }
                    Err(VppError::RateLimited(secs)) => {
                        store::unclaim(&mut c, &token_id, &adam_id, want, chunk, Duration::from_secs(secs.clamp(1, 3600))).await?;
                        round.deferred += chunk.len();
                    }
                    Err(VppError::Unavailable(why)) => {
                        tracing::warn!(token = %token.name, %why, "Apps and Books is not available; the licenses are asked for again shortly");
                        store::unclaim(&mut c, &token_id, &adam_id, want, chunk, Duration::from_secs(30)).await?;
                        round.deferred += chunk.len();
                    }
                    Err(VppError::Rejected(why)) => {
                        store::mark_failed(&mut c, &token_id, &adam_id, want, chunk, &format!("Apple did not accept the token: {why}"), false).await?;
                        store::end_sync(&mut c, &token_id, "token_rejected", &why, false).await?;
                        round.failed += chunk.len();
                    }
                    Err(e) => {
                        store::mark_failed(&mut c, &token_id, &adam_id, want, chunk, &e.to_string(), true).await?;
                        round.failed += chunk.len();
                    }
                }
            }
        }
        self.inner.metrics.apps_license("failed", round.failed);
        Ok(Some(round))
    }

    /// Asks Apple how the requests it accepted are doing, and settles the licenses: assigned ones mark their devices to be
    /// looked at again (so the install is sent). `None` when no event is due.
    pub async fn apps_event_round(&self) -> Result<Option<EventRound>> {
        let events = {
            let mut c = self.acquire().await?;
            store::claim_events(&mut c, 5000, Duration::from_secs(120)).await?
        };
        if events.is_empty() {
            return Ok(None);
        }
        let tokens: HashMap<String, TokenRow> = {
            let mut c = self.acquire().await?;
            store::list_tokens(&mut c).await?.into_iter().map(|t| (t.id.clone(), t)).collect()
        };
        let poll = Duration::from_secs(self.settings().get_i64("apps.event_poll_seconds").unwrap_or(15).max(1) as u64);
        let mut round = EventRound { events: events.len(), ..Default::default() };
        for (token_id, event_id) in events {
            let Some(token) = tokens.get(&token_id) else { continue };
            let client = match self.apps_client(token).await {
                Ok(c) => c,
                Err(_) => {
                    let mut c = self.acquire().await?;
                    store::defer_event(&mut c, &token_id, &event_id, poll).await?;
                    continue;
                }
            };
            let status = client.event_status(&event_id).await;
            self.inner.metrics.apps_call("status", call_outcome(&status.as_ref().map(|_| ())));
            let mut tx = self.begin().await?;
            let (complete, failed_text) = match status {
                Ok((VppEventStatus::Complete, _)) => (true, String::new()),
                Ok((VppEventStatus::Failed, why)) => (false, if why.is_empty() { "Apple could not carry the request out".to_owned() } else { why }),
                Ok((VppEventStatus::Processing, _)) | Err(VppError::RateLimited(_) | VppError::Unavailable(_)) => {
                    store::defer_event(&mut tx, &token_id, &event_id, poll).await?;
                    tx.commit().await?;
                    continue;
                }
                Err(e) => (false, e.to_string()),
            };
            let settled = store::settle_event(&mut tx, &token_id, &event_id, complete, &failed_text).await?;
            if settled.is_empty() {
                tx.commit().await?;
                continue;
            }
            let (adam, want) = (settled[0].0.clone(), settled[0].2);
            let serials: Vec<String> = settled.iter().map(|s| s.1.clone()).collect();
            if complete && want == Want::Assigned {
                desired::mark_dirty_by_serials(&mut tx, &serials).await?;
                round.assigned += serials.len();
            } else if complete {
                round.revoked += serials.len();
            } else {
                round.failed += serials.len();
            }
            self.append_event(
                &mut tx,
                &Event {
                    kind: EventKind::AppsLicensesChanged,
                    enrollment_id: EnrollmentId(String::new()),
                    payload: json!({ "token": token.name, "adam_id": adam, "desired": want.as_str(), "result": if complete { want.as_str() } else { "failed" }, "licenses": serials.len(), "error": failed_text }),
                    raw: None,
                },
            )
            .await?;
            tx.commit().await?;
            self.inner.metrics.apps_license(if complete { want.as_str() } else { "failed" }, serials.len());
            if complete && want == Want::Assigned {
                self.inner.reconcile_wake.notify_waiters();
            }
        }
        Ok(Some(round))
    }

    // -----------------------------------------------------------------------------------------------------------
    // The sync
    // -----------------------------------------------------------------------------------------------------------

    /// Reads assets and assignments from Apple for the tokens that are due, each under its lease. Returns what it did for each.
    pub async fn apps_sync_round(&self) -> Result<Vec<(String, AppsSyncReport)>> {
        let interval = Duration::from_secs(self.settings().get_i64("apps.sync_interval_seconds").unwrap_or(3600).max(60) as u64);
        let due = {
            let mut c = self.acquire().await?;
            store::due_tokens(&mut c, interval).await?
        };
        let mut out = Vec::new();
        for id in due {
            if let Some(r) = self.sync_apps_token(&id).await? {
                out.push((id, r));
            }
        }
        Ok(out)
    }

    async fn sync_apps_token(&self, id: &str) -> Result<Option<AppsSyncReport>> {
        let holder = self.inner.cfg.holder_id.clone();
        let lease = format!("{SYNC_LEASE_PREFIX}{id}");
        {
            let mut c = self.acquire().await?;
            if !leases::try_acquire(&mut c, &lease, &holder, SYNC_LEASE).await? {
                self.inner.metrics.apps_sync("busy");
                return Ok(None);
            }
        }
        let result = self.run_sync(id, &holder, &lease).await;
        let mut c = self.acquire().await?;
        let _ = leases::release(&mut c, &lease, &holder).await;
        let (state, message, ok) = match &result {
            Ok(r) => (r.state.clone(), String::new(), true),
            Err(SyncFailure(state, why)) => ((*state).to_owned(), why.clone(), false),
        };
        let Some(before) = store::end_sync(&mut c, id, &state, &message, ok).await? else { return Ok(None) };
        self.inner.metrics.apps_sync(if ok { "ok" } else { state_label(&state) });
        if before != state {
            self.append_event(&mut c, &Event { kind: EventKind::AppsSyncState, enrollment_id: EnrollmentId(String::new()), payload: json!({ "token": id, "from": before, "to": state, "message": message }), raw: None }).await?;
        }
        Ok(result.ok())
    }

    async fn run_sync(&self, id: &str, holder: &str, lease: &str) -> std::result::Result<AppsSyncReport, SyncFailure> {
        let fail = |e: VppError| match e {
            VppError::Rejected(m) => SyncFailure("token_rejected", m),
            VppError::Unavailable(m) => SyncFailure("unavailable", m),
            VppError::RateLimited(s) => SyncFailure("unavailable", format!("Apple asked to wait {s} seconds")),
            other => SyncFailure("error", other.to_string()),
        };
        let internal = |e: AppError| SyncFailure("error", e.to_string());
        let token = self.get_apps_token(id).await.map_err(internal)?;
        let client = self.apps_client(&token).await.map_err(internal)?;
        let started = {
            let mut c = self.acquire().await.map_err(internal)?;
            store::begin_sync(&mut c, id).await.map_err(|e| internal(e.into()))?
        };
        let renew = || async {
            let mut c = self.acquire().await?;
            leases::try_acquire(&mut c, lease, holder, SYNC_LEASE).await.map_err(AppError::from)
        };
        let loc = client.location().await;
        self.inner.metrics.apps_call("config", call_outcome(&loc.as_ref().map(|_| ())));
        let loc = loc.map_err(fail)?;
        {
            let mut c = self.acquire().await.map_err(internal)?;
            store::set_location(&mut c, id, &loc.location_name, &loc.country, i32::try_from(loc.max_batch.clamp(1, 1000)).unwrap_or(1000)).await.map_err(|e| internal(e.into()))?;
        }
        let mut report = AppsSyncReport { state: "ok".into(), ..Default::default() };
        let mut page = String::new();
        loop {
            let got = client.assets(&page).await;
            self.inner.metrics.apps_call("assets", call_outcome(&got.as_ref().map(|_| ())));
            let got = got.map_err(fail)?;
            report.assets += got.items.len();
            {
                let mut c = self.acquire().await.map_err(internal)?;
                store::upsert_assets(&mut c, id, &got.items, started).await.map_err(|e| internal(e.into()))?;
            }
            if !renew().await.map_err(internal)? {
                return Err(SyncFailure("error", "the sync lease was lost to another instance".into()));
            }
            if got.next.is_empty() {
                break;
            }
            page = got.next;
        }
        {
            let mut c = self.acquire().await.map_err(internal)?;
            store::drop_unseen_assets(&mut c, id, started).await.map_err(|e| internal(e.into()))?;
        }
        if self.settings().get_bool("apps.sync_assignments").unwrap_or(true) {
            let mut page = String::new();
            loop {
                let got = client.assignments(&page).await;
                self.inner.metrics.apps_call("assignments", call_outcome(&got.as_ref().map(|_| ())));
                let got = got.map_err(fail)?;
                report.assignments += got.items.len();
                {
                    let mut tx = self.begin().await.map_err(internal)?;
                    let changed = store::sync_assignments_page(&mut tx, id, &got.items).await.map_err(|e| internal(e.into()))?;
                    desired::mark_dirty_by_serials(&mut tx, &changed).await.map_err(|e| internal(e.into()))?;
                    tx.commit().await.map_err(|e| internal(e.into()))?;
                }
                if !renew().await.map_err(internal)? {
                    return Err(SyncFailure("error", "the sync lease was lost to another instance".into()));
                }
                if got.next.is_empty() {
                    break;
                }
                page = got.next;
            }
        }
        self.inner.reconcile_wake.notify_waiters();
        Ok(report)
    }
}

struct SyncFailure(&'static str, String);

fn state_label(state: &str) -> &'static str {
    match state {
        "token_rejected" => "token_rejected",
        "unavailable" => "unavailable",
        _ => "error",
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The workers
// ---------------------------------------------------------------------------------------------------------------

async fn pause(app: &App, rx: &mut watch::Receiver<bool>) -> bool {
    let poll = Duration::from_millis(app.settings().get_i64("apps.poll_interval_ms").unwrap_or(2000).max(50) as u64);
    tokio::select! {
        _ = tokio::time::sleep(poll) => {}
        _ = app.inner.apps_wake.notified() => {}
        r = rx.changed() => if r.is_err() || *rx.borrow() { return true },
    }
    *rx.borrow()
}

pub(crate) async fn apps_license_loop(app: App, mut rx: watch::Receiver<bool>) {
    while !*rx.borrow() {
        let did = match app.apps_license_round().await {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(e) => {
                tracing::warn!(error = %e, "the Apps and Books license round failed");
                false
            }
        };
        if !did && pause(&app, &mut rx).await {
            break;
        }
    }
}

pub(crate) async fn apps_event_loop(app: App, mut rx: watch::Receiver<bool>) {
    while !*rx.borrow() {
        let did = match app.apps_event_round().await {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(e) => {
                tracing::warn!(error = %e, "the Apps and Books event round failed");
                false
            }
        };
        if !did && pause(&app, &mut rx).await {
            break;
        }
    }
}

pub(crate) async fn apps_sync_loop(app: App, mut rx: watch::Receiver<bool>) {
    while !*rx.borrow() {
        if let Err(e) = app.apps_sync_round().await {
            tracing::warn!(error = %e, "the Apps and Books sync round failed");
        }
        if pause(&app, &mut rx).await {
            break;
        }
    }
}
