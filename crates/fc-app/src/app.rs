use crate::coherence::{Coherence, ListenerStatus};
use crate::metrics::Metrics;
use crate::identity::AuthorityHolder;
use crate::ports::{AcmeCrypto, AppleBusinessFactory, AuthorityFactory, Clock, Pusher, Sealer};
use crate::rules::{self, CertCase, CertPolicies, CertVerdict};
use crate::settings::Settings;
use crate::EventSignals;
use crate::{AppError, Config, Result};
use arc_swap::{ArcSwap, ArcSwapOption};
use fc_domain::{EnrollmentId, Resolved};
use fc_store::cert_auth::{self, CertFacts};
use fc_store::{enrollments, PgConnection, PgPool};
use sqlx::pool::PoolConnection;
use sqlx::{Postgres, Transaction};
use moka::future::Cache;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Notify};

/// Which kind of caller a use case is serving, which decides how long it may wait for a database connection
/// (`device.db_wait_ms`, `api.db_wait_ms`) and how the wait is labeled in the metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbClass {
    /// A device request: refused fast, so a storm queues at the load balancer and not in this process.
    Device,
    /// A management call.
    Api,
    /// The workers and the notification listener.
    Background,
}

impl DbClass {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::Api => "api",
            Self::Background => "background",
        }
    }
}

/// How long a worker may wait for a connection. Workers retry on their own schedule, so this only bounds a stuck one.
const BACKGROUND_DB_WAIT: Duration = Duration::from_secs(10);

pub(crate) struct Inner {
    pub pool: PgPool,
    pub metrics: Arc<Metrics>,
    pub pusher: Arc<dyn Pusher>,
    pub clock: Arc<dyn Clock>,
    pub sealer: Arc<dyn Sealer>,
    pub cfg: Config,
    /// The certificate cache and the state of the listener that keeps it honest.
    pub co: Coherence,
    pub settings: ArcSwap<Settings>,
    pub settings_loaded: AtomicBool,
    /// Counts snapshot changes; workers wait on it to notice a changed interval at once.
    pub settings_version: watch::Sender<u64>,
    /// When the last idle event of an enrollment was written by this instance.
    pub idle_seen: Cache<EnrollmentId, Instant>,
    seen: Mutex<HashSet<EnrollmentId>>,
    /// Commands handed out and not yet recorded as sent (see `App::flush_sent`).
    pub sent: Mutex<Vec<(EnrollmentId, String)>>,
    /// A refused request is written to `cert_exceptions` at most once a minute per device and certificate.
    pub exception_throttle: Cache<Vec<u8>, ()>,
    /// How many times this instance wrote a refused request to the database (a metric, and what tests count).
    pub exception_writes: AtomicU64,
    pub push_wake: Notify,
    /// How many wake-ups may be on their way, and the live instances that share an operator ceiling (see `pacing.rs`).
    pub pacing: crate::pacing::Pacing,
    /// Shards (bit i is shard i) that have events written since the readers were last told, and what wakes the task
    /// that tells them.
    pub dirty_shards: AtomicU64,
    pub events_written: Notify,
    pub events: Arc<EventSignals>,
    /// Set once by the binary; without it the instance has no authority and enrollment is not available.
    pub authority_factory: OnceLock<Arc<dyn AuthorityFactory>>,
    /// The opened authority, loaded at start and reloaded when it is replaced.
    pub authority: ArcSwapOption<AuthorityHolder>,
    /// Set once by the binary; without it Apple Business is not available (the use cases say so).
    pub apple: OnceLock<Arc<dyn AppleBusinessFactory>>,
    /// Opened Apple Business accounts by token id, each with what it was opened from (see `ade.rs`).
    pub ade_clients: Mutex<HashMap<String, crate::ade::CachedClient>>,
    /// Tokens this process is syncing now: a lease alone would let the same process start a second sync of one token.
    pub ade_active: Mutex<HashSet<String>>,
    /// Wakes the Apple Business worker (a sync was requested on this instance).
    pub ade_wake: Notify,
    /// Set once by the binary; without it ACME is not served.
    pub acme_crypto: OnceLock<Arc<dyn AcmeCrypto>>,
    /// Set by the binary to replace the default sign-in step of account-driven enrollment (the bearer grant).
    pub account_auth: OnceLock<Arc<dyn crate::account::AccountAuthenticator>>,
    /// Set once by the binary; without it desired state cannot make commands or profiles (the use cases say so).
    pub plist_encoder: OnceLock<Arc<dyn crate::ports::PlistEncoder>>,
    /// Set by the binary; without it the catalogs are never fetched (the built-in snapshot and what is stored are used).
    pub catalog_source: OnceLock<Arc<dyn crate::ports::CatalogSource>>,
    /// Apple's schemas, the overrides and the releases in use (see `catalog.rs`).
    pub catalog: ArcSwap<crate::catalog::CatalogView>,
    pub catalog_loaded: AtomicBool,
    /// Wakes the reconcile workers: a change was made on this instance.
    pub reconcile_wake: Notify,
    /// A diagnostic for measurements: when set, the largest number of rows a reconcile batch had written when it committed.
    pub batch_writes: OnceLock<Arc<std::sync::atomic::AtomicI64>>,
    /// Set once by the binary; without it a FileVault rotation cannot make its one-time key.
    pub escrow_crypto: OnceLock<Arc<dyn crate::ports::EscrowCrypto>>,
    /// Set once by the binary; without it Apps and Books is not available (the use cases say so).
    pub apps_factory: OnceLock<Arc<dyn crate::ports::AppsAndBooksFactory>>,
    /// Opened Apps and Books locations by token id, each with what it was opened from (see `apps.rs`).
    pub apps_clients: Mutex<HashMap<String, crate::apps::CachedApps>>,
    /// Wakes the workflow workers: a workflow was started, or a device answered one, on this instance.
    pub workflow_wake: Notify,
    /// Wakes the license workers: licenses were asked for on this instance.
    pub apps_wake: Notify,
    /// The last answer of the readiness probe and when it was taken (see [`App::database_readiness`]).
    pub ready: Mutex<Option<(Instant, DbReadiness)>>,
    /// When a probe that found the database read-only last retired the pool's connections.
    pub ro_purged: Mutex<Option<Instant>>,
    /// The database timeline last seen by an event reader; 0 until one has read.
    pub timeline: std::sync::atomic::AtomicI32,
}

/// What the database is to this instance, for `/readyz`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbReadiness {
    /// Answers, and accepts writes.
    Ready,
    /// Answers but refuses writes: a standby, or a primary that was demoted while the endpoint still points at it.
    ReadOnly,
    /// Does not answer in time.
    Unreachable,
}

/// How long an answer of the readiness probe is reused. A probe is one cheap statement, but a load balancer asks every
/// instance every second or so, and a crowd of them should not each cost a round trip.
const READY_CACHE: Duration = Duration::from_secs(1);

/// The certificate a device request came with, as the edge read it, and the URL parameters it was sent to. Plain
/// data: the use cases never parse certificates or URLs.
#[derive(Debug, Clone, Copy)]
pub struct DeviceCert<'a> {
    /// SHA-256 of the certificate's DER: what is recorded for an enrollment.
    pub sha256: &'a [u8; 32],
    /// The certificate's subject for a person to read, when the edge has it. It is stored with a certificate
    /// exception and nowhere else; `None` records [`crate::CERT_SUBJECT_NOT_PROVIDED`].
    pub subject: Option<&'a str>,
    /// The certificate's DER, when the edge has it. An Authenticate under `auth.require_own_certificates` needs it
    /// to check the certificate against the authority; without it such an Authenticate is refused.
    pub der: Option<&'a [u8]>,
    /// The query parameters of the URL the device called (the ones an enrollment link put in the profile). They go
    /// into the payload of the events the request produces as `url_params`.
    pub params: Option<&'a std::collections::BTreeMap<String, String>>,
}

impl<'a> DeviceCert<'a> {
    /// A certificate known only by its hash.
    pub fn sha(sha256: &'a [u8; 32]) -> Self {
        Self { sha256, subject: None, der: None, params: None }
    }

    pub fn with_subject(sha256: &'a [u8; 32], subject: &'a str) -> Self {
        Self { sha256, subject: Some(subject).filter(|s| !s.is_empty()), der: None, params: None }
    }

    pub fn with_der(self, der: &'a [u8]) -> Self {
        Self { der: Some(der), ..self }
    }

    pub fn with_params(self, params: &'a std::collections::BTreeMap<String, String>) -> Self {
        Self { params: Some(params).filter(|p| !p.is_empty()), ..self }
    }
}

/// The use cases. Cheap to clone; every clone shares the pool and the in-process caches.
#[derive(Clone)]
pub struct App {
    pub(crate) inner: Arc<Inner>,
    pub(crate) class: DbClass,
}

impl App {
    /// `cfg` holds what is per process, and the *initial defaults* of the settings that used to be `Config` fields
    /// (a value stored in the database wins; see [`crate::settings`]). The settings snapshot starts as those
    /// defaults: call [`App::reload_settings`] before serving, or start the listener ([`App::spawn_background`],
    /// [`App::spawn_listener`]), which loads them.
    pub fn new(pool: PgPool, pusher: Arc<dyn Pusher>, clock: Arc<dyn Clock>, sealer: Arc<dyn Sealer>, cfg: Config) -> Self {
        // Entries live at most a day: the interval itself is the `events.idle_interval_seconds` setting.
        let idle_seen = Cache::builder().max_capacity(cfg.idle_cache_capacity).time_to_live(Duration::from_secs(86_400)).build();
        let exception_throttle = Cache::builder().max_capacity(100_000).time_to_live(Duration::from_secs(60)).build();
        let settings = ArcSwap::from_pointee(Settings::build(&cfg, &[]));
        Self {
            class: DbClass::Api,
            inner: Arc::new(Inner {
                metrics: Arc::new(Metrics::new()),
                pool,
                pusher,
                clock,
                sealer,
                co: Coherence::new(cfg.auth_cache_capacity),
                cfg,
                settings,
                settings_loaded: AtomicBool::new(false),
                settings_version: watch::channel(0).0,
                idle_seen,
                seen: Mutex::new(HashSet::new()),
                sent: Mutex::new(Vec::new()),
                exception_throttle,
                exception_writes: AtomicU64::new(0),
                push_wake: Notify::new(),
                pacing: crate::pacing::Pacing::new(),
                dirty_shards: AtomicU64::new(0),
                events_written: Notify::new(),
                events: Arc::new(EventSignals::new()),
                authority_factory: OnceLock::new(),
                authority: ArcSwapOption::empty(),
                apple: OnceLock::new(),
                ade_clients: Mutex::new(HashMap::new()),
                ade_active: Mutex::new(HashSet::new()),
                ade_wake: Notify::new(),
                acme_crypto: OnceLock::new(),
                account_auth: OnceLock::new(),
                plist_encoder: OnceLock::new(),
                catalog_source: OnceLock::new(),
                catalog: ArcSwap::from_pointee(crate::catalog::CatalogView::builtin()),
                catalog_loaded: AtomicBool::new(false),
                reconcile_wake: Notify::new(),
                batch_writes: OnceLock::new(),
                escrow_crypto: OnceLock::new(),
                apps_factory: OnceLock::new(),
                apps_clients: Mutex::new(HashMap::new()),
                workflow_wake: Notify::new(),
                apps_wake: Notify::new(),
                ready: Mutex::new(None),
                ro_purged: Mutex::new(None),
                timeline: std::sync::atomic::AtomicI32::new(0),
            }),
        }
    }

    pub fn pool(&self) -> &PgPool {
        &self.inner.pool
    }

    /// The same app serving device requests: a wait for a database connection is bounded by `device.db_wait_ms`.
    pub fn for_devices(&self) -> App {
        self.with_class(DbClass::Device)
    }

    /// The same app for workers and the listener (a wait is bounded by a fixed ten seconds).
    pub(crate) fn for_background(&self) -> App {
        self.with_class(DbClass::Background)
    }

    fn with_class(&self, class: DbClass) -> App {
        App { inner: self.inner.clone(), class }
    }

    /// How long this caller may wait for a database connection.
    fn db_wait(&self) -> Duration {
        let s = self.inner.settings.load();
        match self.class {
            DbClass::Device => s.device_db_wait,
            DbClass::Api => s.api_db_wait,
            DbClass::Background => BACKGROUND_DB_WAIT,
        }
    }

    /// A pooled connection, or `AppError::Unavailable` when none is free within this caller's budget. The wait is
    /// measured, and one that runs out is counted; a refused call has done nothing and holds nothing. This is the
    /// only way the use cases take a connection, so no request waits on the pool for longer than its budget.
    pub(crate) async fn acquire(&self) -> Result<PoolConnection<Postgres>> {
        let budget = self.db_wait();
        let started = Instant::now();
        let got = tokio::time::timeout(budget, self.inner.pool.acquire()).await;
        self.inner.metrics.acquired(self.class, started.elapsed());
        match got {
            Ok(conn) => Ok(conn?),
            Err(_) => {
                self.inner.metrics.acquire_timed_out(self.class);
                Err(AppError::Unavailable(format!("no database connection was free within {} ms", budget.as_millis())))
            }
        }
    }

    /// Like [`App::acquire`], then `BEGIN`. If `BEGIN` itself finds the connection dead (the usual first sign of a
    /// failover on a pooled connection), nothing has been done yet, so it is sent again once on a fresh connection.
    pub(crate) async fn begin(&self) -> Result<Transaction<'static, Postgres>> {
        let mut attempt = 0;
        loop {
            let conn = self.acquire().await?;
            match Transaction::begin(conn, None).await {
                Err(e) if self.retry_fresh(&e, &mut attempt) => continue,
                r => return Ok(r?),
            }
        }
    }

    /// Whether a statement that failed with `e` did nothing and should be sent once more on another connection: a dead
    /// or shut-down connection, the first time. It records the fault, which retires the connections opened before it,
    /// so the next `acquire` opens a fresh one instead of handing out another dead one. Used only where the statement
    /// is a read or the opening of a transaction: a write that failed on the way may or may not have happened.
    pub(crate) fn retry_fresh(&self, e: &sqlx::Error, attempt: &mut u32) -> bool {
        if *attempt > 0 {
            return false;
        }
        let Some(fault) = fc_store::health::fault_of(e).filter(|f| f.retry_on_fresh_connection()) else { return false };
        fc_store::health::note_fault(fault);
        self.inner.metrics.db_retried();
        *attempt += 1;
        true
    }

    /// Like [`App::retry_fresh`] for a store error.
    pub(crate) fn retry_fresh_store(&self, e: &fc_store::StoreError, attempt: &mut u32) -> bool {
        matches!(e, fc_store::StoreError::Db(e) if self.retry_fresh(e, attempt))
    }

    /// Whether the database answers and accepts writes, for `/readyz`. One statement on a pooled connection, reused for a
    /// second, so a crowd of probes costs one. A server that answers but refuses writes is not ready: this instance
    /// could serve nothing a device sends except its idle poll, and the load balancer should look elsewhere. When
    /// it finds one, it retires the connections opened before, so a pool that was pointed at the old primary does not
    /// keep using it.
    pub async fn database_readiness(&self, budget: Duration) -> DbReadiness {
        {
            let cached = self.inner.ready.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((at, r)) = *cached {
                if at.elapsed() < READY_CACHE {
                    return r;
                }
            }
        }
        let probe = async {
            let mut c = self.inner.pool.acquire().await?;
            fc_store::health::writable(&mut c).await.map_err(|e| match e {
                fc_store::StoreError::Db(e) => e,
                other => sqlx::Error::Protocol(other.to_string()),
            })
        };
        let verdict = match tokio::time::timeout(budget, probe).await {
            Ok(Ok(true)) => DbReadiness::Ready,
            Ok(Ok(false)) => DbReadiness::ReadOnly,
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "not ready: the database failed the probe");
                if let Some(f) = fc_store::health::fault_of(&e) {
                    fc_store::health::note_fault(f);
                }
                DbReadiness::Unreachable
            }
            Err(_) => {
                tracing::warn!("not ready: the database probe timed out");
                DbReadiness::Unreachable
            }
        };
        let mut cached = self.inner.ready.lock().unwrap_or_else(|p| p.into_inner());
        let before = cached.map(|(_, r)| r);
        if verdict == DbReadiness::ReadOnly {
            // The connections opened before this may be to the old primary, so they are retired: when it starts, and again
            // every few seconds while it lasts (the pool refills from an endpoint that may still lead to the old primary).
            // Doing it on every probe would reconnect the whole pool every second for as long as the database stays read-only.
            let mut purged = self.inner.ro_purged.lock().unwrap_or_else(|p| p.into_inner());
            if purged.is_none_or(|at| at.elapsed() >= Duration::from_secs(5)) {
                fc_store::health::note_fault(fc_store::health::Fault::ReadOnly);
                *purged = Some(Instant::now());
            }
            if before != Some(DbReadiness::ReadOnly) {
                tracing::warn!("not ready: the database refuses writes (a standby, or a primary that was demoted); the endpoint may still point at the old primary");
            }
        } else if verdict == DbReadiness::Ready && matches!(before, Some(DbReadiness::ReadOnly | DbReadiness::Unreachable)) {
            tracing::info!("the database answers and accepts writes again");
        }
        self.inner.metrics.db_writable(verdict == DbReadiness::Ready);
        *cached = Some((Instant::now(), verdict));
        verdict
    }

    /// Tells the pool that a database call hung until the request gave up on it: the connection may be half open (a
    /// server that vanished without closing it), so connections opened before now are retired.
    pub fn note_database_stall(&self) {
        fc_store::health::note_fault(fc_store::health::Fault::Connection);
    }

    /// Wake-ups for event readers, signalled by the notification listener (see [`EventSignals`]). The edge's open
    /// event streams wait on these instead of holding a connection of their own.
    pub fn event_signals(&self) -> Arc<EventSignals> {
        self.inner.events.clone()
    }

    pub fn config(&self) -> &Config {
        &self.inner.cfg
    }

    /// The state of the notification listener, for a readiness or metrics endpoint. While `connected` is false the
    /// certificate cache is not used: every device request checks the database.
    pub fn listener_status(&self) -> ListenerStatus {
        self.inner.co.status()
    }

    /// How many refused requests this instance has written to `cert_exceptions` (for metrics).
    pub fn cert_exception_writes(&self) -> u64 {
        self.inner.exception_writes.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Remembers that the enrollment was heard from; [`App::flush_last_seen`] writes it.
    pub(crate) fn touch(&self, id: &EnrollmentId) {
        // A device that was woken has come back: its place in the wake-up window is free again.
        self.inner.pacing.seen(id.as_str(), self.inner.pacing.now());
        let mut s = self.inner.seen.lock().unwrap_or_else(|p| p.into_inner());
        if !s.contains(id) {
            s.insert(id.clone());
        }
    }

    fn requeue(&self, ids: &[EnrollmentId]) {
        let mut s = self.inner.seen.lock().unwrap_or_else(|p| p.into_inner());
        s.extend(ids.iter().cloned());
    }

    /// Writes `last_seen_at` for everything seen since the last flush, in chunks. On failure the enrollments that
    /// were not written are kept for the next flush. Returns how many rows changed.
    pub async fn flush_last_seen(&self) -> Result<u64> {
        let batch: Vec<EnrollmentId> = {
            let mut s = self.inner.seen.lock().unwrap_or_else(|p| p.into_inner());
            if s.is_empty() {
                return Ok(0);
            }
            s.drain().collect()
        };
        let now = self.inner.clock.now();
        let size = self.inner.cfg.last_seen_chunk.max(1);
        let mut changed = 0;
        for (i, chunk) in batch.chunks(size).enumerate() {
            let res = async {
                let mut c = self.acquire().await?;
                Ok::<_, AppError>(enrollments::touch_last_seen(&mut c, chunk, now).await?)
            }
            .await;
            match res {
                Ok(n) => changed += n,
                Err(e) => {
                    self.requeue(&batch[i * size..]);
                    return Err(e);
                }
            }
        }
        Ok(changed)
    }

    pub(crate) fn policies(&self) -> CertPolicies {
        let s = self.inner.settings.load();
        CertPolicies { duplicate: s.duplicate_certificates, missing: s.missing_certificate }
    }

    /// Whether the certificate may speak for this enrollment.
    ///
    /// `is_authenticate` is true for an Authenticate check-in on a device channel: the certificate is then
    /// checked against the duplicate rule (`auth.duplicate_certificates`, see [`rules::certificate_verdict`]) and
    /// made the device's certificate if the enrollment exists. (`check_in` does the same inside its own
    /// transaction, which also creates the enrollment, so the edge does not call this for check-ins; it is for
    /// other device endpoints.) Every other request needs a certificate on record for the enrollment's device
    /// channel, or an enrolled device with none on record that `auth.missing_certificate` lets through: a user
    /// channel is accepted with its device's certificate.
    ///
    /// Successful checks are cached in this process while the notification listener is connected, and only then.
    /// Anything that revokes or changes a device's certificates (forgetting it, a check-out, a new Authenticate, a
    /// decision on an exception) sends a notification that makes every instance drop its entries for the device at
    /// once; the lifetime (`auth.cache_ttl_seconds`) only bounds memory. While the listener is down (at start, or
    /// after an error) the cache is neither read nor written.
    pub async fn authorize(&self, who: &Resolved, cert: DeviceCert<'_>, is_authenticate: bool) -> Result<()> {
        let device = who.parent.as_ref().unwrap_or(&who.id);
        if is_authenticate && who.kind.is_device_channel() {
            self.ensure_settings().await?;
            let own = self.check_own_certificate(cert).await?;
            let policies = self.policies();
            let mut tx = self.begin().await?;
            lock_cert(&mut tx, cert.sha256).await?;
            let mut facts = cert_auth::facts(&mut tx, device, cert.sha256).await?;
            if let Some(refused) = self.revoked_or_bound_elsewhere(&mut facts, own.as_ref(), device) {
                let _ = tx.rollback().await;
                return Err(refused);
            }
            let verdict = rules::certificate_verdict(&policies, &case(&facts, true));
            match verdict {
                CertVerdict::Accept => {}
                CertVerdict::AcceptAndAssociate => {
                    if facts.enrolled {
                        cert_auth::replace(&mut tx, device, cert.sha256).await?;
                        if own.is_some() {
                            fc_store::certs::bind(&mut tx, cert.sha256, device).await?;
                        }
                    }
                }
                refused => {
                    let _ = tx.rollback().await;
                    return Err(self.refusal(refused, device, cert, &facts).await);
                }
            }
            tx.commit().await?;
            return Ok(());
        }
        self.authorize_known(device, cert).await
    }

    /// The request path: the cache (while the listener is connected), then one query; only a certificate that is
    /// not on record goes on to the rules.
    pub(crate) async fn authorize_known(&self, device: &EnrollmentId, cert: DeviceCert<'_>) -> Result<()> {
        let co = &self.inner.co;
        let use_cache = co.connected();
        // Taken before the database is read: anything revoked after this makes the entry written below worthless.
        let stamp = co.stamp(device.as_str());
        if use_cache {
            let ttl = self.inner.settings.load().auth_cache_ttl;
            if co.hit(cert.sha256, device.as_str(), &stamp, ttl).await {
                self.inner.metrics.cache_hit();
                return Ok(());
            }
        }
        self.inner.metrics.cache_miss();
        // A read, so a dead connection is retried once on a fresh one (see `retry_fresh`).
        let on_record = {
            let mut attempt = 0;
            loop {
                let mut c = self.acquire().await?;
                match cert_auth::is_associated(&mut c, device, cert.sha256).await {
                    Err(e) if self.retry_fresh_store(&e, &mut attempt) => continue,
                    r => break r?,
                }
            }
        };
        if on_record {
            if use_cache {
                co.insert(cert.sha256, device.as_str(), stamp).await;
            }
            return Ok(());
        }
        self.authorize_unrecorded(device, cert).await
    }

    /// A certificate that is not on record for the device: refused, unless the rules and a person's decision let it
    /// in, in which case it is put on record.
    async fn authorize_unrecorded(&self, device: &EnrollmentId, cert: DeviceCert<'_>) -> Result<()> {
        self.ensure_settings().await?;
        let policies = self.policies();
        let facts = {
            let mut c = self.acquire().await?;
            cert_auth::facts(&mut c, device, cert.sha256).await?
        };
        // A certificate the authority issued and then revoked is never let back in, whatever the policies say.
        if facts.revoked {
            return Err(AppError::Unauthorized("this certificate has been revoked".into()));
        }
        match rules::certificate_verdict(&policies, &case(&facts, false)) {
            // It was recorded between the two reads.
            CertVerdict::Accept => Ok(()),
            CertVerdict::AcceptAndAssociate => {
                // Look again under the certificate's lock, so two devices cannot both be given it.
                let mut tx = self.begin().await?;
                lock_cert(&mut tx, cert.sha256).await?;
                let facts = cert_auth::facts(&mut tx, device, cert.sha256).await?;
                if facts.revoked {
                    let _ = tx.rollback().await;
                    return Err(AppError::Unauthorized("this certificate has been revoked".into()));
                }
                match rules::certificate_verdict(&policies, &case(&facts, false)) {
                    CertVerdict::Accept => {}
                    CertVerdict::AcceptAndAssociate => cert_auth::associate(&mut tx, device, cert.sha256).await?,
                    refused => {
                        let _ = tx.rollback().await;
                        return Err(self.refusal(refused, device, cert, &facts).await);
                    }
                }
                tx.commit().await?;
                Ok(())
            }
            refused => Err(self.refusal(refused, device, cert, &facts).await),
        }
    }

    /// The error for a refused certificate. When the verdict says to record it, the request is written to
    /// `cert_exceptions` on its own (the refusal rolls back the caller's transaction, and the record must survive).
    pub(crate) async fn refusal(&self, verdict: CertVerdict, device: &EnrollmentId, cert: DeviceCert<'_>, facts: &CertFacts) -> AppError {
        let recorded = if let CertVerdict::RefuseAndRecord(reason) = verdict {
            self.record_exception(device, cert, reason, &facts.others).await;
            true
        } else {
            false
        };
        let in_use = !facts.others.is_empty();
        let msg = match (in_use, recorded) {
            (true, true) => "this certificate is already used by another device; the request is kept for review",
            (true, false) => "this certificate is already used by another device",
            (false, true) => "no certificate is on record for this enrollment; the request is kept for review",
            (false, false) => "no such certificate is on record for this enrollment",
        };
        AppError::Unauthorized(msg.into())
    }

    /// What an Authenticate must not get past, whatever the review settings say: a certificate the authority
    /// revoked. And a certificate of the authority's that an earlier Authenticate bound to another device counts as
    /// serving that device (it is added to the devices the certificate "already serves"), so the duplicate rules
    /// decide, even when a check-out has since cleared the other device's record in `cert_auth`.
    pub(crate) fn revoked_or_bound_elsewhere(&self, facts: &mut CertFacts, own: Option<&fc_store::certs::IssuedCert>, device: &EnrollmentId) -> Option<AppError> {
        if facts.revoked {
            return Some(AppError::Unauthorized("this certificate has been revoked".into()));
        }
        if let Some(bound) = own.and_then(|r| r.enrollment_id.as_ref()) {
            if bound != device && !facts.others.contains(bound) {
                facts.others.push(bound.clone());
            }
        }
        None
    }

    /// Stops accepting what this instance cached for the device, at once. Other instances learn through the
    /// notification the revoking transaction sent.
    pub(crate) async fn forget_cached(&self, device: &str) {
        self.inner.co.drop_device(device);
        self.inner.idle_seen.invalidate(&EnrollmentId(device.to_owned())).await;
    }
}

pub(crate) fn case(f: &CertFacts, is_authenticate: bool) -> CertCase<'_> {
    CertCase { is_authenticate, enrolled: f.enrolled, on_record: f.on_record, has_any: f.has_any, others: &f.others, decision: f.decision }
}

/// Serializes Authenticate check-ins that carry the same certificate, so two devices cannot both pass the reuse
/// check before either records it. Held until the transaction ends.
pub(crate) async fn lock_cert(conn: &mut PgConnection, cert: &[u8; 32]) -> Result<()> {
    let key = i64::from_be_bytes(cert[..8].try_into().expect("8 bytes"));
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(key).execute(conn).await?;
    Ok(())
}
