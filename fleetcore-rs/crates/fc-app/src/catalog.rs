//! The catalogs desired state is judged by: Apple's device-management schemas, the operating-system release catalog and the
//! applicability overrides. Every instance holds them in memory (replaced whole, never edited in place); the database holds
//! what was fetched, and one instance at a time (under a lease) fetches.
//!
//! Nothing here runs at start-up in a way that can stop the server: the instance starts with the snapshot built into the
//! binary, loads what is stored when its worker first runs, and a fetch that fails is logged, counted, and tried again
//! at the next interval.

use crate::{App, AppError, Result};
use fc_domain::applicability::{default_overrides, Override};
use fc_domain::blueprint::Blueprint;
use fc_domain::event::{Event, EventKind};
use fc_domain::osrelease::{self, Catalog, Release};
use fc_domain::platform::Platform;
use fc_domain::schema::SchemaSet;
use fc_store::{blueprints, catalog, leases};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

const CATALOG_LEASE: &str = "catalog";
const OVERRIDES_SEEDED: &str = "overrides_seeded";
const RELEASES_VERSION: &str = "releases_version";
const OFFERED: &str = "offered";
const SCHEMAS_CHECK: &str = "schemas_check";
const RELEASES_CHECK: &str = "releases_check";

/// What this instance judges with. Cheap to share; replaced whole when a catalog changes.
#[derive(Debug)]
pub struct CatalogView {
    pub schemas: SchemaSet,
    pub overrides: Vec<Override>,
    pub releases: Catalog,
    /// The version of the releases (`catalog_meta`) this view was built from.
    pub releases_version: i64,
    /// Where the schemas came from: `builtin`, or `stored` once a fetched set was loaded.
    pub schemas_source: &'static str,
}

impl CatalogView {
    pub fn builtin() -> Self {
        Self { schemas: SchemaSet::builtin(), overrides: default_overrides(), releases: Catalog::default(), releases_version: 0, schemas_source: "builtin" }
    }
}

/// What the schemas in use are, for a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaStatus {
    pub reference: String,
    pub fetched_at: String,
    pub source: &'static str,
    pub profile_payloads: usize,
    pub declarations: usize,
    pub status_items: usize,
    pub last_check_at: Option<OffsetDateTime>,
    pub last_error: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseStatus {
    pub releases: usize,
    pub offered_known: bool,
    pub last_check_at: Option<OffsetDateTime>,
    pub last_error: String,
}

/// What a catalog round did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogReport {
    /// `updated`, `unchanged`, `failed`, `skipped` (turned off, not due, or no source) or `busy`; empty when not looked at.
    pub schemas: String,
    pub releases: String,
    /// Reconcile jobs queued because a catalog changed.
    pub jobs: usize,
}

fn parse_time(s: &str) -> OffsetDateTime {
    OffsetDateTime::parse(s, &Rfc3339).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

impl App {
    /// The catalogs this instance judges with now.
    pub fn catalog_view(&self) -> Arc<CatalogView> {
        self.inner.catalog.load_full()
    }

    /// Loads the stored catalogs once (and seeds the default overrides the first time ever). A failure leaves the snapshot
    /// built into the binary in use and is tried again by the next call.
    pub(crate) async fn ensure_catalog(&self) -> Result<()> {
        if self.inner.catalog_loaded.load(Ordering::Acquire) {
            return Ok(());
        }
        self.load_catalog().await?;
        self.inner.catalog_loaded.store(true, Ordering::Release);
        Ok(())
    }

    /// Replaces the catalogs in use with what the database holds.
    pub async fn load_catalog(&self) -> Result<()> {
        let mut c = self.acquire().await?;
        if catalog::get_meta(&mut c, OVERRIDES_SEEDED).await?.is_none() {
            if catalog::count_overrides(&mut c).await? == 0 {
                for o in default_overrides() {
                    let row = override_row(&o);
                    catalog::put_override(&mut c, &row, "fleetcore").await?;
                }
            }
            catalog::set_meta(&mut c, OVERRIDES_SEEDED, &json!(true)).await?;
        }
        let (schemas, source) = match catalog::load_schemas(&mut c).await? {
            Some((reference, _, doc)) => match serde_json::from_value::<SchemaSet>(doc) {
                Ok(mut s) => {
                    s.index();
                    (s, "stored")
                }
                // A stored set that cannot be read must not stop desired state: the snapshot in the binary is used until
                // a fetch replaces it.
                Err(e) => {
                    tracing::warn!(reference, error = %e, "the stored schema set is not valid; the snapshot built into the binary is used");
                    (SchemaSet::builtin(), "builtin")
                }
            },
            None => (SchemaSet::builtin(), "builtin"),
        };
        let overrides: Vec<Override> = catalog::list_overrides(&mut c)
            .await?
            .into_iter()
            .filter_map(|r| Some(Override { id: r.id, match_: r.match_, platforms: serde_json::from_value(r.platforms).ok()?, note: r.note }))
            .collect();
        let releases: Vec<Release> = catalog::load_releases(&mut c).await?.into_iter().filter_map(|v| serde_json::from_value(v).ok()).collect();
        let offered: Option<BTreeSet<String>> = catalog::get_meta(&mut c, OFFERED).await?.and_then(|(v, _)| serde_json::from_value(v).ok());
        let version = catalog::get_meta(&mut c, RELEASES_VERSION).await?.and_then(|(v, _)| v.as_i64()).unwrap_or(0);
        drop(c);
        self.inner.catalog.store(Arc::new(CatalogView { schemas, overrides, releases: Catalog::new(releases, offered), releases_version: version, schemas_source: source }));
        Ok(())
    }

    /// Reloads when another instance stored a newer catalog than this one holds.
    async fn catalog_changed_elsewhere(&self) -> Result<bool> {
        let held = self.catalog_view();
        let mut c = self.acquire().await?;
        let stored_ref = catalog::schemas_ref(&mut c).await?;
        let version = catalog::get_meta(&mut c, RELEASES_VERSION).await?.and_then(|(v, _)| v.as_i64()).unwrap_or(0);
        let schemas_moved = match stored_ref {
            Some(r) => r != held.schemas.reference,
            None => false,
        };
        Ok(schemas_moved || version != held.releases_version)
    }

    pub async fn schema_status(&self) -> Result<SchemaStatus> {
        self.ensure_catalog().await?;
        let v = self.catalog_view();
        let mut c = self.acquire().await?;
        let (last_check_at, last_error) = check_meta(&mut c, SCHEMAS_CHECK).await?;
        Ok(SchemaStatus {
            reference: v.schemas.reference.clone(),
            fetched_at: v.schemas.fetched_at.clone(),
            source: v.schemas_source,
            profile_payloads: v.schemas.profiles.len(),
            declarations: v.schemas.declarations.len(),
            status_items: v.schemas.status_items.len(),
            last_check_at,
            last_error,
        })
    }

    pub async fn release_status(&self) -> Result<ReleaseStatus> {
        self.ensure_catalog().await?;
        let v = self.catalog_view();
        let mut c = self.acquire().await?;
        let (last_check_at, last_error) = check_meta(&mut c, RELEASES_CHECK).await?;
        Ok(ReleaseStatus { releases: v.releases.all().len(), offered_known: v.releases.offered_keys().is_some(), last_check_at, last_error })
    }

    /// The releases known, newest first, optionally of one platform.
    pub async fn list_releases(&self, platform: Option<Platform>) -> Result<Vec<Release>> {
        self.ensure_catalog().await?;
        Ok(self.catalog_view().releases.all().iter().filter(|r| platform.is_none_or(|p| r.platform == p)).cloned().collect())
    }

    pub async fn list_overrides(&self) -> Result<Vec<Override>> {
        self.ensure_catalog().await?;
        Ok(self.catalog_view().overrides.clone())
    }

    /// Adds or replaces an override and reconciles the blueprints that have profiles, which it may change the outcome of.
    pub async fn put_override(&self, o: Override, actor: &str) -> Result<()> {
        o.check().map_err(AppError::Invalid)?;
        let mut tx = self.begin().await?;
        catalog::put_override(&mut tx, &override_row(&o), actor).await?;
        let jobs = self.queue_catalog_jobs(&mut tx, |b| b.depends_on_schemas(), "an applicability override changed", actor).await?;
        let event = Event { kind: EventKind::CatalogUpdated, enrollment_id: fc_domain::EnrollmentId(String::new()), payload: json!({"what": "override", "id": o.id, "by": actor, "jobs": jobs}), raw: None };
        self.append_event(&mut tx, &event).await?;
        tx.commit().await?;
        self.load_catalog().await?;
        self.inner.reconcile_wake.notify_waiters();
        Ok(())
    }

    pub async fn delete_override(&self, id: &str, actor: &str) -> Result<()> {
        let mut tx = self.begin().await?;
        if !catalog::delete_override(&mut tx, id).await? {
            return Err(AppError::NotFound(format!("override {id}")));
        }
        let jobs = self.queue_catalog_jobs(&mut tx, |b| b.depends_on_schemas(), "an applicability override was deleted", actor).await?;
        let event = Event { kind: EventKind::CatalogUpdated, enrollment_id: fc_domain::EnrollmentId(String::new()), payload: json!({"what": "override_deleted", "id": id, "by": actor, "jobs": jobs}), raw: None };
        self.append_event(&mut tx, &event).await?;
        tx.commit().await?;
        self.load_catalog().await?;
        self.inner.reconcile_wake.notify_waiters();
        Ok(())
    }

    /// Queues one reconcile job for the blueprints `wants` selects (every page of them), with the groups they are assigned
    /// to and their directly assigned enrollments as its targets. Returns how many jobs were queued (0 or 1).
    pub(crate) async fn queue_catalog_jobs(&self, tx: &mut sqlx::PgConnection, wants: impl Fn(&Blueprint) -> bool, reason: &str, actor: &str) -> Result<usize> {
        let mut targets: Vec<crate::desired::Target> = Vec::new();
        let mut groups = BTreeSet::new();
        let mut after: Option<String> = None;
        loop {
            let page = blueprints::list(&mut *tx, 200, after.as_deref()).await?;
            let Some(last) = page.last() else { break };
            after = Some(last.blueprint.id.clone());
            for row in page.iter().filter(|r| wants(&r.blueprint)) {
                targets.push(crate::desired::Target::BlueprintEnrollments { id: row.blueprint.id.clone() });
                groups.extend(blueprints::assigned_groups(&mut *tx, &row.blueprint.id).await?);
            }
        }
        if targets.is_empty() {
            return Ok(0);
        }
        targets.extend(groups.into_iter().map(|id| crate::desired::Target::Group { id }));
        self.create_job(tx, reason, actor, &targets, false).await?;
        Ok(1)
    }

    /// One look at Apple's catalogs, under the `catalog` lease so one instance in the fleet fetches. Every instance first
    /// reloads when another stored something newer. `force_*` fetch now whatever the interval says.
    pub async fn catalog_round(&self, force_schemas: bool, force_releases: bool) -> Result<CatalogReport> {
        self.ensure_catalog().await?;
        if self.catalog_changed_elsewhere().await? {
            self.load_catalog().await?;
        }
        let Some(source) = self.inner.catalog_source.get().cloned() else { return Ok(CatalogReport { schemas: "skipped".into(), releases: "skipped".into(), jobs: 0 }) };
        let s = self.settings();
        let (schema_hours, release_hours) = (s.get_i64("catalog.schemas_refresh_hours").unwrap_or(24), s.get_i64("catalog.releases_refresh_hours").unwrap_or(6));
        let mut report = CatalogReport::default();
        let due = |hours: i64, force: bool, last: Option<OffsetDateTime>, now: OffsetDateTime| {
            force || (hours > 0 && last.is_none_or(|t| now - t >= time::Duration::hours(hours)))
        };
        let now = self.inner.clock.now();
        let (schemas_due, releases_due) = {
            let mut c = self.acquire().await?;
            let (sl, _) = check_meta(&mut c, SCHEMAS_CHECK).await?;
            let (rl, _) = check_meta(&mut c, RELEASES_CHECK).await?;
            (due(schema_hours, force_schemas, sl, now), due(release_hours, force_releases, rl, now))
        };
        if !schemas_due && !releases_due {
            report.schemas = "skipped".into();
            report.releases = "skipped".into();
            return Ok(report);
        }
        let holder = &self.inner.cfg.holder_id;
        {
            let mut c = self.acquire().await?;
            if !leases::try_acquire(&mut c, CATALOG_LEASE, holder, Duration::from_secs(600)).await? {
                self.inner.metrics.catalog_refresh("busy");
                return Ok(CatalogReport { schemas: "busy".into(), releases: "busy".into(), jobs: 0 });
            }
        }
        if schemas_due {
            let (outcome, jobs) = self.refresh_schemas(source.as_ref()).await;
            report.schemas = outcome;
            report.jobs += jobs;
        } else {
            report.schemas = "skipped".into();
        }
        if releases_due {
            let (outcome, jobs) = self.refresh_releases(source.as_ref()).await;
            report.releases = outcome;
            report.jobs += jobs;
        } else {
            report.releases = "skipped".into();
        }
        let mut c = self.acquire().await?;
        leases::release(&mut c, CATALOG_LEASE, holder).await?;
        Ok(report)
    }

    async fn record_check(&self, key: &str, error: &str) {
        let at = self.inner.clock.now().format(&Rfc3339).unwrap_or_default();
        let res = async {
            let mut c = self.acquire().await?;
            catalog::set_meta(&mut c, key, &json!({ "at": at, "error": error })).await?;
            Ok::<_, AppError>(())
        }
        .await;
        if let Err(e) = res {
            tracing::warn!(error = %e, "could not record a catalog check");
        }
    }

    async fn refresh_schemas(&self, source: &dyn crate::ports::CatalogSource) -> (String, usize) {
        let result = self.try_refresh_schemas(source).await;
        match result {
            Ok((outcome, jobs)) => {
                self.record_check(SCHEMAS_CHECK, "").await;
                self.inner.metrics.catalog_refresh(if outcome == "updated" { "updated" } else { "unchanged" });
                (outcome, jobs)
            }
            Err(e) => {
                tracing::warn!(error = %e, "checking Apple's device-management schemas failed; the set in use stays in use");
                self.record_check(SCHEMAS_CHECK, &e.to_string()).await;
                self.inner.metrics.catalog_refresh("failed");
                ("failed".into(), 0)
            }
        }
    }

    async fn try_refresh_schemas(&self, source: &dyn crate::ports::CatalogSource) -> Result<(String, usize)> {
        let s = self.settings();
        let (api, download, reference) = (s.text("catalog.github_api_url").to_owned(), s.text("catalog.github_download_url").to_owned(), s.text("catalog.schemas_ref").to_owned());
        let commit = source.schemas_commit(&api, &reference).await.map_err(AppError::Unavailable)?;
        let held = self.catalog_view();
        if held.schemas.reference == commit {
            return Ok(("unchanged".into(), 0));
        }
        let set = source.fetch_schemas(&download, &commit).await.map_err(AppError::Unavailable)?;
        set.check_against(&held.schemas).map_err(|e| AppError::Invalid(e.to_string()))?;
        let doc = serde_json::to_value(&set).map_err(|e| AppError::Internal(e.to_string()))?;
        let mut tx = self.begin().await?;
        if !catalog::store_schemas(&mut tx, &set.reference, parse_time(&set.fetched_at), &doc).await? {
            // Another instance stored a set that is at least as new.
            let _ = tx.rollback().await;
            self.load_catalog().await?;
            return Ok(("unchanged".into(), 0));
        }
        let jobs = self.queue_catalog_jobs(&mut tx, |b| b.depends_on_schemas(), "Apple's device-management schemas were updated", "catalog").await?;
        let event = Event {
            kind: EventKind::CatalogUpdated,
            enrollment_id: fc_domain::EnrollmentId(String::new()),
            payload: json!({"what": "schemas", "ref": set.reference, "profiles": set.profiles.len(), "declarations": set.declarations.len(), "jobs": jobs}),
            raw: None,
        };
        self.append_event(&mut tx, &event).await?;
        tx.commit().await?;
        self.load_catalog().await?;
        self.inner.reconcile_wake.notify_waiters();
        Ok(("updated".into(), jobs))
    }

    async fn refresh_releases(&self, source: &dyn crate::ports::CatalogSource) -> (String, usize) {
        match self.try_refresh_releases(source).await {
            Ok((outcome, jobs)) => {
                self.record_check(RELEASES_CHECK, "").await;
                self.inner.metrics.catalog_refresh(if outcome == "updated" { "updated" } else { "unchanged" });
                (outcome, jobs)
            }
            Err(e) => {
                tracing::warn!(error = %e, "reading Apple's release catalogs failed; the releases in use stay in use");
                self.record_check(RELEASES_CHECK, &e.to_string()).await;
                self.inner.metrics.catalog_refresh("failed");
                ("failed".into(), 0)
            }
        }
    }

    async fn try_refresh_releases(&self, source: &dyn crate::ports::CatalogSource) -> Result<(String, usize)> {
        let s = self.settings();
        let (feed_url, gdmf_url) = (s.text("catalog.releases_feed_url").to_owned(), s.text("catalog.gdmf_url").to_owned());
        // GDMF and the feed each may fail; only both failing is a failure.
        let gdmf = match source.gdmf(&gdmf_url).await {
            Ok(body) => osrelease::parse_gdmf(&body).map(Some),
            Err(e) => Err(e),
        };
        let feed = match source.release_feed(&feed_url).await {
            Ok(body) => {
                let r = osrelease::parse_rss(&body);
                if r.is_empty() {
                    Err("the releases feed has no releases (the format may have changed)".to_owned())
                } else {
                    Ok(r)
                }
            }
            Err(e) => Err(e),
        };
        if let (Err(g), Err(f)) = (&gdmf, &feed) {
            return Err(AppError::Unavailable(format!("GDMF: {g}; releases feed: {f}")));
        }
        let held = self.catalog_view();
        let mut now_catalog = held.releases.clone();
        let mut changed_offered = false;
        let mut added = 0;
        let mut touched: Vec<Release> = Vec::new();
        if let Ok(Some((public, offered))) = &gdmf {
            let (m, n) = now_catalog.merged(public);
            added += n;
            touched.extend(public.iter().cloned());
            changed_offered = now_catalog.offered_keys() != Some(offered);
            now_catalog = m.with_offered(offered.clone());
        } else if let Err(e) = &gdmf {
            tracing::warn!(error = %e, "GDMF was not read; the feed alone is used");
        }
        if let Ok(f) = &feed {
            let (m, n) = now_catalog.merged(f);
            added += n;
            touched.extend(f.iter().cloned());
            now_catalog = m;
        } else if let Err(e) = &feed {
            tracing::warn!(error = %e, "the releases feed was not read; GDMF alone is used");
        }
        let rows: Vec<(String, String, Value)> = now_catalog
            .all()
            .iter()
            .filter(|r| touched.iter().any(|t| t.key() == r.key()))
            .map(|r| (r.platform.schema_os().to_owned(), r.version.clone(), serde_json::to_value(r).unwrap_or(Value::Null)))
            .collect();
        let mut tx = self.begin().await?;
        let changed = catalog::store_releases(&mut tx, &rows).await?;
        if changed == 0 && !changed_offered {
            let _ = tx.rollback().await;
            return Ok(("unchanged".into(), 0));
        }
        if changed_offered {
            if let Some(o) = now_catalog.offered_keys() {
                catalog::set_meta(&mut tx, OFFERED, &json!(o)).await?;
            }
        }
        let version = catalog::get_meta(&mut tx, RELEASES_VERSION).await?.and_then(|(v, _)| v.as_i64()).unwrap_or(0) + 1;
        catalog::set_meta(&mut tx, RELEASES_VERSION, &json!(version)).await?;
        let jobs = self.queue_catalog_jobs(&mut tx, |b| b.depends_on_releases(), "Apple's operating-system releases changed", "catalog").await?;
        let event = Event {
            kind: EventKind::CatalogUpdated,
            enrollment_id: fc_domain::EnrollmentId(String::new()),
            payload: json!({"what": "releases", "new": added, "rows_changed": changed, "offered_changed": changed_offered, "jobs": jobs}),
            raw: None,
        };
        self.append_event(&mut tx, &event).await?;
        tx.commit().await?;
        self.load_catalog().await?;
        self.inner.reconcile_wake.notify_waiters();
        Ok(("updated".into(), jobs))
    }
}

fn override_row(o: &Override) -> catalog::OverrideRow {
    catalog::OverrideRow { id: o.id.clone(), match_: o.match_.clone(), platforms: serde_json::to_value(&o.platforms).unwrap_or(Value::Null), note: o.note.clone(), updated_at: OffsetDateTime::UNIX_EPOCH, updated_by: String::new() }
}

async fn check_meta(c: &mut sqlx::PgConnection, key: &str) -> Result<(Option<OffsetDateTime>, String)> {
    Ok(match catalog::get_meta(c, key).await? {
        Some((v, _)) => (v.get("at").and_then(Value::as_str).map(parse_time), v.get("error").and_then(Value::as_str).unwrap_or_default().to_owned()),
        None => (None, String::new()),
    })
}

/// The catalog worker: loads what is stored, then checks Apple's catalogs about once a minute (the settings decide when a
/// fetch is due), and reloads when another instance stored something newer. It starts a little late, at a different moment
/// on each instance, so a restart of everything is not a fetch from everything.
pub(crate) async fn catalog_loop(app: App, mut rx: tokio::sync::watch::Receiver<bool>) {
    let first = Duration::from_millis(200 + (uuid::Uuid::new_v4().as_u128() % 2000) as u64);
    tokio::select! { _ = tokio::time::sleep(first) => {} r = rx.changed() => if r.is_err() || *rx.borrow() { return } }
    loop {
        if let Err(e) = app.catalog_round(false, false).await {
            tracing::warn!(error = %e, "catalog round failed; will retry");
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            r = rx.changed() => if r.is_err() || *rx.borrow() { break },
        }
    }
}
