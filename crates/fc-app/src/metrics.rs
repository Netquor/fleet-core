//! What the process measures about itself, in Prometheus' text format.
//!
//! Each [`App`] owns one [`Metrics`] (a `prometheus-client` registry and the metrics registered in it); there is no
//! global recorder, so two instances in one process (the tests do this) keep separate numbers. The edge (`fc-http`)
//! records device and management calls through the methods here, and serves [`App::render_metrics`] at `/metrics`.
//!
//! Three rules keep the numbers worth reading:
//!
//! - **Label cardinality is bounded.** Labels are fixed sets (endpoint, outcome, message type, event kind) or text
//!   that passes through [`Bounded`], which admits a fixed number of distinct values and calls the rest `other`
//!   (request types, consumer names, service and method names). Nothing is labeled by device, enrollment,
//!   certificate or connection.
//! - **Gauges of shared state come from the database.** The queue depth, the age of the oldest pending command, the
//!   wake-up queue and the lag of every open event stream are read by a sampler ([`App::sample_metrics`]) every
//!   `metrics.sample_seconds` on every instance, not counted in memory, where a count can drift. Gauges of this
//!   process (pool, cache, listener, uptime) are read when the endpoint is scraped.
//! - **Recording is cheap.** A counter increment or a histogram observation is a few atomic operations; nothing here
//!   blocks on I/O.

use crate::{App, DbClass, Result};
use fc_domain::EventKind;
use prometheus_client::encoding::{prometheus_text, EncodeLabelSet};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::Histogram;
use prometheus_client::registry::Registry;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// The `Content-Type` of [`App::render_metrics`].
pub const CONTENT_TYPE: &str = prometheus_text::CONTENT_TYPE;

/// How a device request ended, as a label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Answered as the protocol wants (2xx).
    Ok,
    /// The request was not acceptable: malformed, an unknown or refused certificate, too large (4xx).
    Refused,
    /// The server could not take it now: no database connection in time, too many requests in flight, not set up
    /// (503). The device is told to try again later.
    Unavailable,
    /// A bug or an unexpected failure (5xx other than 503).
    Error,
}

impl Outcome {
    /// The outcome of an HTTP status.
    pub fn of_status(status: u16) -> Self {
        match status {
            200..=299 => Self::Ok,
            503 => Self::Unavailable,
            500..=599 => Self::Error,
            _ => Self::Refused,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Refused => "refused",
            Self::Unavailable => "unavailable",
            Self::Error => "error",
        }
    }
}

/// The device-facing endpoints, as a label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceEndpoint {
    /// A check-in message (`Authenticate`, `TokenUpdate`, ...), on `/checkin` or `/mdm`.
    CheckIn,
    /// A command report or an Idle, on `/mdm`.
    Command,
    /// `GET /enroll`: the enrollment profile.
    Enroll,
    /// `/scep`.
    Scep,
    /// `POST /enroll/ade/{profile}`: a device in Setup Assistant asking for the MDM enrollment profile.
    EnrollAde,
    /// ACME (RFC 8555) as the device's client uses it.
    AcmeDirectory,
    AcmeNonce,
    AcmeAccount,
    AcmeNewOrder,
    /// An order, an authorization or a certificate fetched (POST-as-GET).
    AcmeFetch,
    AcmeChallenge,
    AcmeFinalize,
    /// `GET /.well-known/com.apple.remotemanagement`.
    AccountDiscovery,
    /// `GET /enroll/account/authenticate`: the sign-in step (the redirect to the product, and the one back to the device).
    AccountAuthenticate,
    /// `POST /enroll/account/{byod,adde}`: the device asking for its enrollment profile.
    AccountEnroll,
}

impl DeviceEndpoint {
    fn as_str(self) -> &'static str {
        match self {
            Self::CheckIn => "checkin",
            Self::Command => "command",
            Self::Enroll => "enroll",
            Self::Scep => "scep",
            Self::EnrollAde => "enroll_ade",
            Self::AcmeDirectory => "acme_directory",
            Self::AcmeNonce => "acme_nonce",
            Self::AcmeAccount => "acme_account",
            Self::AcmeNewOrder => "acme_new_order",
            Self::AcmeFetch => "acme_fetch",
            Self::AcmeChallenge => "acme_challenge",
            Self::AcmeFinalize => "acme_finalize",
            Self::AccountDiscovery => "account_discovery",
            Self::AccountAuthenticate => "account_authenticate",
            Self::AccountEnroll => "account_enroll",
        }
    }
}

/// Why a device request was turned away before it was looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// `device.max_in_flight` requests were already being served.
    InFlight,
}

impl Refusal {
    fn as_str(self) -> &'static str {
        match self {
            Self::InFlight => "in_flight",
        }
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct DeviceLabels {
    endpoint: &'static str,
    outcome: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct CheckInLabels {
    message_type: &'static str,
    outcome: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct MessageLabels {
    message_type: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct RefusalLabels {
    endpoint: &'static str,
    reason: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ClassLabels {
    class: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct CallLabels {
    service: String,
    method: String,
    code: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct CallNameLabels {
    service: String,
    method: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct RequestTypeLabels {
    request_type: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct AnsweredLabels {
    request_type: String,
    status: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct OutcomeLabels {
    outcome: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct AppsCallLabels {
    call: &'static str,
    outcome: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct PhaseLabels {
    phase: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ChangeLabels {
    change: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct KindLabels {
    kind: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ConsumerLabels {
    consumer: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ShardLabels {
    shard: String,
    consumer: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct BuildLabels {
    version: String,
    commit: String,
    built: String,
}

type Seconds = Gauge<f64, AtomicU64>;
/// An event stream's resume cursor: timeline, transaction id and sequence.
type Cursor = Option<fc_store::events::Cursor>;
/// What the sampler published last time: `(shard, consumer)` series and `consumer` series.
type Published = (HashSet<(u16, String)>, HashSet<String>);
type Hist = fn() -> Histogram;

/// 1 ms to 10 s: where a device request is fast, slow, and hopeless.
const LATENCY: [f64; 13] = [0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1, 0.2, 0.5, 1.0, 2.0, 5.0, 10.0];
/// Waiting for a database connection is usually nothing and, under pressure, up to the budget.
const WAIT: [f64; 15] = [0.0001, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0];
const BATCH: [f64; 12] = [1.0, 2.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0];

fn latency() -> Histogram {
    Histogram::new(LATENCY)
}

fn wait() -> Histogram {
    Histogram::new(WAIT)
}

/// Distinct values admitted per label that takes free text.
const MAX_REQUEST_TYPES: usize = 128;
const MAX_CONSUMERS: usize = 32;
const MAX_CALLS: usize = 256;
/// A lag count is exact up to this many events per stream, and "at least" beyond.
const LAG_COUNT_LIMIT: i64 = 100_000;
/// The longest label value kept, in characters.
const MAX_LABEL: usize = 64;

/// A label that admits a fixed number of distinct values, and calls any further one `other`. The values are cleaned
/// to letters, digits and `.`, `-`, `_`, `/`, so what a caller sends cannot break the exposition format.
struct Bounded {
    cap: usize,
    seen: Mutex<HashSet<String>>,
}

impl Bounded {
    fn new(cap: usize) -> Self {
        Self { cap, seen: Mutex::new(HashSet::new()) }
    }

    fn label(&self, raw: &str) -> String {
        let v: String = raw.chars().take(MAX_LABEL).map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/') { c } else { '_' }).collect();
        let v = if v.is_empty() { "unknown".to_owned() } else { v };
        let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        if seen.contains(&v) {
            v
        } else if seen.len() < self.cap {
            seen.insert(v.clone());
            v
        } else {
            "other".to_owned()
        }
    }
}

/// One open event stream, as the sampler sees it.
struct StreamEntry {
    shard: u16,
    consumer: String,
    /// The cursor of the last batch sent (the stream's resume point).
    cursor: Mutex<Option<fc_store::events::Cursor>>,
}

/// An open event stream's registration. Dropping it (the stream ended, or the client went away) removes the stream
/// from the lag metrics.
pub struct StreamGuard {
    id: u64,
    entry: Arc<StreamEntry>,
    metrics: Arc<Metrics>,
}

impl StreamGuard {
    /// A batch of `events` was handed to the client; `cursor` is where the stream resumes after it.
    pub fn sent(&self, events: usize, cursor: Option<fc_store::events::Cursor>) {
        *self.entry.cursor.lock().unwrap_or_else(|p| p.into_inner()) = cursor;
        let c = ConsumerLabels { consumer: self.entry.consumer.clone() };
        if events == 0 {
            self.metrics.event_heartbeats.inc();
            return;
        }
        self.metrics.events_sent.get_or_create(&c).inc_by(events as u64);
        self.metrics.event_batches_sent.get_or_create(&c).inc();
        self.metrics.event_batch_size.observe(events as f64);
    }
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.metrics.streams.lock().unwrap_or_else(|p| p.into_inner()).remove(&self.id);
    }
}

/// How far behind one open stream is, as the sampler measured it.
#[derive(Debug, Clone, PartialEq)]
pub struct LagSample {
    pub shard: u16,
    pub consumer: String,
    /// Age in seconds of the oldest event the stream has not been sent; 0 when it is caught up.
    pub age_seconds: f64,
    /// Events not sent yet, counted up to a limit.
    pub behind: u64,
}

/// The build a binary was made from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildInfo {
    pub version: String,
    /// The git commit (short hash, `-dirty` when the tree was modified), or `unknown`.
    pub commit: String,
    /// When it was built (RFC 3339, UTC), or `unknown`.
    pub built: String,
}

impl Default for BuildInfo {
    fn default() -> Self {
        Self { version: env!("CARGO_PKG_VERSION").into(), commit: "unknown".into(), built: "unknown".into() }
    }
}

/// Every metric of one instance.
pub struct Metrics {
    registry: Registry,
    started: Instant,
    build: OnceLock<BuildInfo>,

    device_requests: Family<DeviceLabels, Counter>,
    device_latency: Family<DeviceLabels, Histogram, Hist>,
    checkin_messages: Family<CheckInLabels, Counter>,
    checkin_latency: Family<MessageLabels, Histogram, Hist>,
    device_refusals: Family<RefusalLabels, Counter>,
    device_in_flight: Gauge,
    device_in_flight_limit: Gauge,

    management_calls: Family<CallLabels, Counter>,
    management_latency: Family<CallNameLabels, Histogram, Hist>,
    management_auth_failures: Counter,

    pool_size: Gauge,
    pool_idle: Gauge,
    pool_in_use: Gauge,
    pool_max: Gauge,
    acquire_wait: Family<ClassLabels, Histogram, Hist>,
    acquire_timeouts: Family<ClassLabels, Counter>,

    commands_pending: Gauge,
    commands_oldest_pending_age: Seconds,
    commands_queued: Family<RequestTypeLabels, Counter>,
    commands_handed_out: Family<RequestTypeLabels, Counter>,
    commands_answered: Family<AnsweredLabels, Counter>,

    push_queue_depth: Gauge,
    push_oldest_due_age: Seconds,
    push_wakeups: Family<OutcomeLabels, Counter>,
    push_apns_seconds: Histogram,
    push_window: Gauge<f64, AtomicU64>,
    push_outstanding: Gauge,
    push_rate_ceiling: Gauge<f64, AtomicU64>,
    push_instances: Gauge,
    push_rate_decreases: Family<KindLabels, Counter>,
    /// What the device path saw, for the push worker's pacing (see `pacing.rs`).
    pub(crate) health: crate::pacing::Health,

    events_appended: Family<KindLabels, Counter>,
    event_streams_open: Gauge,
    event_shard_lag_seconds: Family<ShardLabels, Seconds>,
    event_shard_lag_events: Family<ShardLabels, Gauge>,
    event_lag_seconds: Family<ConsumerLabels, Seconds>,
    event_lag_events: Family<ConsumerLabels, Gauge>,
    events_sent: Family<ConsumerLabels, Counter>,
    event_batches_sent: Family<ConsumerLabels, Counter>,
    event_batch_size: Histogram,
    event_heartbeats: Counter,

    ade_tokens: Gauge,
    ade_token_expiry: Seconds,
    ade_sync_runs: Family<OutcomeLabels, Counter>,
    ade_sync_pages: Family<PhaseLabels, Counter>,
    ade_sync_seconds: Histogram,
    ade_devices: Family<ChangeLabels, Counter>,
    ade_cursor_restarts: Counter,
    ade_assignments: Family<OutcomeLabels, Counter>,
    ade_profile_defines: Family<OutcomeLabels, Counter>,
    ade_enrollments: Family<OutcomeLabels, Counter>,
    ade_tokens_expiring: Counter,

    reconcile_devices: Family<OutcomeLabels, Counter>,
    reconcile_commands: Family<KindLabels, Counter>,
    reconcile_batches: Family<KindLabels, Counter>,
    reconcile_batch_seconds: Histogram,
    reconcile_jobs_open: Family<OutcomeLabels, Gauge>,
    reconcile_dirty: Gauge,
    ddm_requests: Family<KindLabels, Counter>,
    ddm_status_reports: Family<OutcomeLabels, Counter>,
    catalog_refreshes: Family<OutcomeLabels, Counter>,

    typed_commands: Family<OutcomeLabels, Counter>,
    typed_results: Family<KindLabels, Counter>,
    workflows_started: Family<KindLabels, Counter>,
    workflow_steps: Family<OutcomeLabels, Counter>,
    workflows_finished: Family<OutcomeLabels, Counter>,
    workflows_running: Gauge,
    workflows_due: Gauge,
    workflow_oldest_due_age: Seconds,
    vault_stored: Family<KindLabels, Counter>,
    vault_reveals: Family<OutcomeLabels, Counter>,
    vault_secrets: Gauge,
    vault_unconfirmed: Gauge,
    apps_tokens: Gauge,
    apps_syncs: Family<OutcomeLabels, Counter>,
    apps_api_calls: Family<AppsCallLabels, Counter>,
    apps_licenses: Family<OutcomeLabels, Counter>,
    apps_license_rows: Family<OutcomeLabels, Gauge>,

    acme_orders: Family<OutcomeLabels, Counter>,
    acme_attestations: Family<OutcomeLabels, Counter>,
    acme_certificates: Family<OutcomeLabels, Counter>,
    acme_nonces: Family<OutcomeLabels, Counter>,
    acme_pruned: Family<KindLabels, Counter>,
    account_grants: Family<OutcomeLabels, Counter>,
    account_enrollments: Family<OutcomeLabels, Counter>,

    listener_connected: Gauge,
    listener_reconnects: Counter,
    auth_cache_hits: Counter,
    auth_cache_misses: Counter,
    auth_cache_entries: Gauge,
    settings_reloads: Counter,

    build_info: Family<BuildLabels, Gauge>,
    uptime_seconds: Seconds,
    tokio_workers: Gauge,
    tokio_alive_tasks: Gauge,
    tokio_queue_depth: Gauge,
    sampler_errors: Counter,

    db_faults: Family<KindLabels, Counter>,
    /// What `db_faults` has been given so far of the process-wide counts (they live in `fc_store::health`).
    db_faults_reported: Mutex<[u64; 3]>,
    db_retries: Counter,
    db_writable: Gauge,
    db_timeline: Gauge,
    event_feed_rewinds: Family<KindLabels, Counter>,

    request_types: Bounded,
    consumers: Bounded,
    calls: Bounded,
    streams: Mutex<HashMap<u64, Arc<StreamEntry>>>,
    next_stream: AtomicU64,
    /// The `(shard, consumer)` and `consumer` label sets the sampler published last time, so a stream that has gone
    /// takes its series with it instead of leaving a stale number.
    published: Mutex<Published>,
}

impl std::fmt::Debug for Metrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Metrics").finish_non_exhaustive()
    }
}

impl Metrics {
    pub(crate) fn new() -> Self {
        let mut r = Registry::with_prefix("fleetcore");
        // Registers a clone and keeps the original: both share the same state.
        fn add<M: prometheus_client::registry::Metric + Clone>(r: &mut Registry, name: &str, help: &str, m: M) -> M {
            r.register(name, help, m.clone());
            m
        }
        macro_rules! reg {
            ($name:literal, $help:literal, $metric:expr) => {
                add(&mut r, $name, $help, $metric)
            };
        }
        let hist = latency as Hist;
        let wait = wait as Hist;
        let m = Self {
            started: Instant::now(),
            build: OnceLock::new(),
            device_requests: reg!("device_requests", "Device requests by endpoint and outcome (ok, refused, unavailable, error).", Family::default()),
            device_latency: reg!("device_request_duration_seconds", "Device request latency by endpoint and outcome.", Family::new_with_constructor(hist)),
            checkin_messages: reg!("checkin_messages", "Check-in messages by MessageType and outcome.", Family::default()),
            checkin_latency: reg!("checkin_duration_seconds", "Check-in latency by MessageType.", Family::new_with_constructor(hist)),
            device_refusals: reg!("device_refusals", "Device requests turned away before they were looked at, by reason.", Family::default()),
            device_in_flight: reg!("device_requests_in_flight", "Device requests being served now.", Gauge::default()),
            device_in_flight_limit: reg!("device_requests_in_flight_limit", "The most device requests served at once (device.max_in_flight, or 512 x the pool).", Gauge::default()),
            management_calls: reg!("management_calls", "Management API calls by service, method and Connect code.", Family::default()),
            management_latency: reg!("management_call_duration_seconds", "Management API call latency by service and method (a stream: time to its first response).", Family::new_with_constructor(hist)),
            management_auth_failures: reg!("management_auth_failures", "Management API calls refused for a missing or wrong API key.", Counter::default()),
            pool_size: reg!("db_pool_connections", "Connections the pool holds now, in use or idle.", Gauge::default()),
            pool_idle: reg!("db_pool_idle_connections", "Idle connections in the pool.", Gauge::default()),
            pool_in_use: reg!("db_pool_in_use_connections", "Connections checked out now.", Gauge::default()),
            pool_max: reg!("db_pool_max_connections", "The most connections the pool may hold.", Gauge::default()),
            acquire_wait: reg!("db_acquire_wait_seconds", "Time spent waiting for a database connection, by class (device, api, background).", Family::new_with_constructor(wait)),
            acquire_timeouts: reg!("db_acquire_timeouts", "Waits for a database connection that ran out of their budget (device.db_wait_ms, api.db_wait_ms), by class.", Family::default()),
            commands_pending: reg!("commands_pending", "Queue rows waiting for a device (queued or not-now). Read from the database.", Gauge::default()),
            commands_oldest_pending_age: reg!("commands_oldest_pending_age_seconds", "Age of the oldest queue row waiting for a device. Read from the database.", Seconds::default()),
            commands_queued: reg!("commands_queued", "Command queue rows added, by request type.", Family::default()),
            commands_handed_out: reg!("commands_handed_out", "Commands handed to a device, by request type.", Family::default()),
            commands_answered: reg!("commands_answered", "Device answers to commands, by request type and status.", Family::default()),
            push_queue_depth: reg!("push_queue_depth", "Wake-ups waiting to be sent. Read from the database.", Gauge::default()),
            push_oldest_due_age: reg!("push_oldest_due_age_seconds", "How long the oldest due wake-up has been due. Read from the database.", Seconds::default()),
            push_wakeups: reg!("push_wakeups", "Wake-ups by outcome (sent, invalid, retrying, dropped).", Family::default()),
            push_apns_seconds: reg!("push_apns_duration_seconds", "Time APNs took to take a batch of wake-ups.", Histogram::new(LATENCY)),
            push_window: reg!("push_window", "The most wake-ups this instance lets be outstanding (sent, device not yet seen): what it adapts to the database's health.", Gauge::default()),
            push_outstanding: reg!("push_outstanding", "Wake-ups this instance has sent whose device has not been seen yet, within the window.", Gauge::default()),
            push_rate_ceiling: reg!("push_rate_ceiling_per_second", "This instance's share of push.max_per_second (the setting divided by the live instances); 0 when there is no ceiling.", Gauge::default()),
            push_instances: reg!("push_instances", "Instances this one counts as running, to divide push.max_per_second.", Gauge::default()),
            push_rate_decreases: reg!("push_rate_decreases", "Times the wake-up window was cut, by reason (refusal, slow_acquire, saturated).", Family::default()),
            health: crate::pacing::Health::new(),
            events_appended: reg!("events_appended", "Events written to the outbox by this instance, by kind (counted when written, before the transaction commits).", Family::default()),
            event_streams_open: reg!("event_streams_open", "Event streams open on this instance.", Gauge::default()),
            event_shard_lag_seconds: reg!("event_shard_lag_seconds", "Age of the oldest event an open stream has not been sent, by shard and consumer.", Family::default()),
            event_shard_lag_events: reg!("event_shard_lag_events", "Events an open stream has not been sent, by shard and consumer (at least this many beyond 100000).", Family::default()),
            event_lag_seconds: reg!("event_lag_seconds", "Age of the oldest event not yet sent to a consumer: the maximum over its shards.", Family::default()),
            event_lag_events: reg!("event_lag_events", "Events not yet sent to a consumer, summed over its shards.", Family::default()),
            events_sent: reg!("events_sent", "Events sent over streams, by consumer.", Family::default()),
            event_batches_sent: reg!("event_batches_sent", "Non-empty batches sent over streams, by consumer.", Family::default()),
            event_batch_size: reg!("event_batch_size", "Events per batch sent.", Histogram::new(BATCH)),
            event_heartbeats: reg!("event_heartbeats", "Empty batches sent to keep idle streams open.", Counter::default()),
            ade_tokens: reg!("ade_tokens", "Apple Business server tokens stored. Read from the database.", Gauge::default()),
            ade_token_expiry: reg!("ade_token_expiry_seconds", "Seconds until the soonest Apple Business server token expires (negative once one has). 0 when there is none: read fleetcore_ade_tokens with it. Read from the database.", Seconds::default()),
            ade_sync_runs: reg!("ade_sync_runs", "Apple Business sync runs by outcome (ok, busy, token_rejected, terms_not_signed, access_denied, unavailable, error).", Family::default()),
            ade_sync_pages: reg!("ade_sync_pages", "Pages of devices received from Apple Business, by phase (fetch, sync).", Family::default()),
            ade_sync_seconds: reg!("ade_sync_duration_seconds", "How long a sync run of one token took, when it did work.", Histogram::new([0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 300.0, 1800.0])),
            ade_devices: reg!("ade_devices_written", "Devices written by syncs, by change (added, modified, deleted).", Family::default()),
            ade_cursor_restarts: reg!("ade_cursor_restarts", "Syncs that started over because Apple said the cursor was expired or invalid.", Counter::default()),
            ade_assignments: reg!("ade_assignments", "Devices an assign call to Apple Business settled, by result (success, failed, not_accessible, throttled, removed, not_found).", Family::default()),
            ade_profile_defines: reg!("ade_profile_defines", "Attempts to define an enrollment profile with Apple Business, by outcome (defined, unknown, refused, failed).", Family::default()),
            ade_enrollments: reg!("ade_enrollments", "Requests of devices in Setup Assistant for the enrollment profile, by outcome (issued, unknown_serial, invalid).", Family::default()),
            ade_tokens_expiring: reg!("ade_token_expiry_announcements", "ade_token_expiring events written by this instance.", Counter::default()),
            reconcile_devices: reg!("reconcile_devices", "Enrollments the reconciler looked at, by outcome (changed: its desired state was rewritten; unchanged; superseded: a newer reconcile had already written it).", Family::default()),
            reconcile_commands: reg!("reconcile_commands", "Commands the reconciler queued, counted once per enrollment, by kind (declarative_management, install_profile, remove_profile, command).", Family::default()),
            reconcile_batches: reg!("reconcile_batches", "Reconcile batches (one transaction each), by source (job, dirty).", Family::default()),
            reconcile_batch_seconds: reg!("reconcile_batch_seconds", "How long a reconcile batch took, from reading its inputs to its commit.", Histogram::new([0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0])),
            reconcile_jobs_open: reg!("reconcile_jobs_open", "Reconcile jobs not finished, by state (queued, running). Read from the database.", Family::default()),
            reconcile_dirty: reg!("reconcile_dirty", "Enrollments waiting to be looked at again. Read from the database.", Gauge::default()),
            ddm_requests: reg!("ddm_requests", "Declarative management requests from devices, by endpoint (tokens, declaration_items, declaration, status).", Family::default()),
            ddm_status_reports: reg!("ddm_status_reports", "Declarative status reports by outcome (stored, refused).", Family::default()),
            catalog_refreshes: reg!("catalog_refreshes", "Checks of Apple's schemas and release catalogs, by outcome (updated, unchanged, failed, busy).", Family::default()),
            typed_commands: reg!("typed_commands", "Typed commands queued through the management API, by outcome (queued, refused).", Family::default()),
            typed_results: reg!("typed_results", "Answers to typed commands that were read into a typed result on the event feed, by type.", Family::default()),
            workflows_started: reg!("workflows_started", "Workflows started, by kind (a built-in's name, or custom).", Family::default()),
            workflow_steps: reg!("workflow_steps", "Workflow steps that ended, by result (ok, failed, timed_out).", Family::default()),
            workflows_finished: reg!("workflows_finished", "Workflows that ended, by state (succeeded, failed, timed_out, canceled).", Family::default()),
            workflows_running: reg!("workflows_running", "Workflows running. Read from the database.", Gauge::default()),
            workflows_due: reg!("workflows_due", "Running workflows a worker should look at now (an answer is in, a step is due to be sent, or its time is up). Read from the database.", Gauge::default()),
            workflow_oldest_due_age: reg!("workflow_oldest_due_age_seconds", "How long the longest-waiting due workflow has been due.", Seconds::default()),
            vault_stored: reg!("vault_secrets_stored", "Secrets filed in the vault, by kind.", Family::default()),
            vault_reveals: reg!("vault_reveals", "Requests to reveal a secret, by outcome (revealed, refused, not_found).", Family::default()),
            vault_secrets: reg!("vault_secrets_total", "Secrets in the vault, every version. Read from the database.", Gauge::default()),
            vault_unconfirmed: reg!("vault_secrets_unconfirmed", "Secrets filed as unconfirmed: a device may have taken them but never said so. Read from the database.", Gauge::default()),
            apps_tokens: reg!("apps_tokens", "Apps and Books service tokens stored. Read from the database.", Gauge::default()),
            apps_syncs: reg!("apps_syncs", "Apps and Books syncs of a token, by outcome (ok, token_rejected, unavailable, error, busy).", Family::default()),
            apps_api_calls: reg!("apps_api_calls", "Calls to the Apps and Books service, by call and outcome (ok, rate_limited, rejected, unavailable, failed).", Family::default()),
            apps_licenses: reg!("apps_licenses", "License rows settled by the license worker, by result (assigned, revoked, failed).", Family::default()),
            apps_license_rows: reg!("apps_license_rows", "License rows by state (requested, pending, assigned, revoked, failed). Read from the database.", Family::default()),
            acme_orders: reg!("acme_orders", "ACME order requests by outcome (opened, repeated, refused: the grant was not good).", Family::default()),
            acme_attestations: reg!("acme_attestations", "Answers to the device-attest-01 challenge by outcome (verified, absent, ignored, or refused_chain, refused_freshness, refused_malformed, refused_key, refused_mismatch).", Family::default()),
            acme_certificates: reg!("acme_certificates", "Certificates issued over ACME, by whether the key was attested (attested, unattested).", Family::default()),
            acme_nonces: reg!("acme_nonces", "ACME nonces by outcome (issued, used, replayed, expired, invalid).", Family::default()),
            acme_pruned: reg!("acme_pruned", "ACME rows deleted by housekeeping, by kind (nonces, grants, orders, accounts).", Family::default()),
            account_grants: reg!("account_grants", "Account-driven enrollment grants by event (minted, revoked, redeemed, refused).", Family::default()),
            account_enrollments: reg!("account_enrollments", "Account-driven enrollment requests by outcome (challenged, issued, refused, not_offered).", Family::default()),
            listener_connected: reg!("listener_connected", "1 while the LISTEN connection is up (the certificate cache is used only then).", Gauge::default()),
            listener_reconnects: reg!("listener_reconnects", "Times the LISTEN connection was lost and re-established.", Counter::default()),
            auth_cache_hits: reg!("auth_cache_hits", "Device requests whose certificate was accepted from the cache.", Counter::default()),
            auth_cache_misses: reg!("auth_cache_misses", "Device requests that had to check the database (not cached, expired, or the listener was down).", Counter::default()),
            auth_cache_entries: reg!("auth_cache_entries", "Certificates in the authorization cache.", Gauge::default()),
            settings_reloads: reg!("settings_reloads", "Times the settings snapshot was reloaded.", Counter::default()),
            build_info: reg!("build_info", "Always 1; the labels say which build this is.", Family::default()),
            uptime_seconds: reg!("uptime_seconds", "Seconds since the instance started.", Seconds::default()),
            tokio_workers: reg!("tokio_workers", "Worker threads of the async runtime.", Gauge::default()),
            tokio_alive_tasks: reg!("tokio_alive_tasks", "Tasks alive in the async runtime.", Gauge::default()),
            tokio_queue_depth: reg!("tokio_global_queue_depth", "Tasks waiting in the runtime's global queue.", Gauge::default()),
            sampler_errors: reg!("sampler_errors", "Times the database sampler failed (its gauges keep their last values).", Counter::default()),
            db_faults: reg!("db_faults", "Database faults a failover produces, by kind (connection: a dead connection; shutdown: the server going down or refusing connections; read_only: a write refused because the server is read-only). Counted for the process, not per instance of the app.", Family::default()),
            db_faults_reported: Mutex::new([0; 3]),
            db_retries: reg!("db_retries", "Statements sent a second time on a fresh connection because the first found its connection dead (reads and the opening of a transaction only).", Counter::default()),
            db_writable: reg!("db_writable", "1 when the last readiness probe found the database accepting writes, 0 when it was read-only or unreachable.", Gauge::default()),
            db_timeline: reg!("db_timeline", "The PostgreSQL timeline the last event read saw (0: not read yet or a standby). A change means the database was promoted.", Gauge::default()),
            event_feed_rewinds: reg!("event_feed_rewinds", "Event readers whose cursor named a position this database does not have, by reason (ahead_of_database, other_timeline). Each was told once to resync; the feed went on from the last event the database has before it.", Family::default()),
            request_types: Bounded::new(MAX_REQUEST_TYPES),
            consumers: Bounded::new(MAX_CONSUMERS),
            calls: Bounded::new(MAX_CALLS),
            streams: Mutex::new(HashMap::new()),
            next_stream: AtomicU64::new(1),
            published: Mutex::new((HashSet::new(), HashSet::new())),
            registry: Registry::default(),
        };
        // The registry is built above and moved in last: the metrics registered in it are clones sharing state.
        Self { registry: r, ..m }
    }

    // --- device requests ------------------------------------------------------------------------------------------

    /// One device request finished.
    pub fn device_request(&self, endpoint: DeviceEndpoint, outcome: Outcome, took: Duration) {
        if outcome == Outcome::Ok {
            self.health.served();
        }
        let l = DeviceLabels { endpoint: endpoint.as_str(), outcome: outcome.as_str() };
        self.device_requests.get_or_create(&l).inc();
        self.device_latency.get_or_create(&l).observe(took.as_secs_f64());
    }

    /// One check-in message was handled.
    pub fn checkin_message(&self, message_type: &'static str, outcome: Outcome, took: Duration) {
        self.checkin_messages.get_or_create(&CheckInLabels { message_type, outcome: outcome.as_str() }).inc();
        self.checkin_latency.get_or_create(&MessageLabels { message_type }).observe(took.as_secs_f64());
    }

    /// A device request was turned away before it was read.
    pub fn device_refused(&self, endpoint: DeviceEndpoint, reason: Refusal) {
        self.health.refused();
        self.device_refusals.get_or_create(&RefusalLabels { endpoint: endpoint.as_str(), reason: reason.as_str() }).inc();
        self.device_requests.get_or_create(&DeviceLabels { endpoint: endpoint.as_str(), outcome: Outcome::Unavailable.as_str() }).inc();
    }

    /// A device request is being served. Returns how many were being served before it.
    pub fn in_flight_enter(&self) -> i64 {
        self.device_in_flight.inc()
    }

    pub fn in_flight_exit(&self) {
        self.device_in_flight.dec();
    }

    // --- management calls -----------------------------------------------------------------------------------------

    /// One management call finished with Connect code `code` (`ok` for success).
    pub fn management_call(&self, service: &str, method: &str, code: &'static str, took: Duration) {
        let (service, method) = (self.calls.label(service), self.calls.label(method));
        self.management_latency.get_or_create(&CallNameLabels { service: service.clone(), method: method.clone() }).observe(took.as_secs_f64());
        self.management_calls.get_or_create(&CallLabels { service, method, code }).inc();
    }

    pub fn management_auth_failure(&self) {
        self.management_auth_failures.inc();
    }

    // --- the database ---------------------------------------------------------------------------------------------

    pub(crate) fn acquired(&self, class: DbClass, waited: Duration) {
        if class == DbClass::Device {
            self.health.acquired(waited);
        }
        self.acquire_wait.get_or_create(&ClassLabels { class: class.as_str() }).observe(waited.as_secs_f64());
    }

    pub(crate) fn acquire_timed_out(&self, class: DbClass) {
        if class == DbClass::Device {
            self.health.refused();
        }
        self.acquire_timeouts.get_or_create(&ClassLabels { class: class.as_str() }).inc();
    }

    // --- commands, wake-ups, events -------------------------------------------------------------------------------

    pub(crate) fn command_queued(&self, request_type: &str, rows: u64) {
        if rows > 0 {
            self.commands_queued.get_or_create(&RequestTypeLabels { request_type: self.request_types.label(request_type) }).inc_by(rows);
        }
    }

    pub(crate) fn command_handed_out(&self, request_type: &str) {
        self.commands_handed_out.get_or_create(&RequestTypeLabels { request_type: self.request_types.label(request_type) }).inc();
    }

    pub(crate) fn command_answered(&self, request_type: &str, status: &'static str) {
        self.commands_answered.get_or_create(&AnsweredLabels { request_type: self.request_types.label(request_type), status }).inc();
    }

    pub(crate) fn push_window_cut(&self, reason: crate::pacing::Reason) {
        self.push_rate_decreases.get_or_create(&KindLabels { kind: reason.as_str() }).inc();
    }

    pub(crate) fn in_flight_now(&self) -> i64 {
        self.device_in_flight.get()
    }

    pub(crate) fn publish_pacing(&self, window: f64, outstanding: usize, ceiling: f64, instances: u32) {
        self.push_window.set(window);
        self.push_outstanding.set(outstanding as i64);
        self.push_rate_ceiling.set(ceiling);
        self.push_instances.set(i64::from(instances));
    }

    pub(crate) fn wakeups(&self, outcome: &'static str, n: usize) {
        if n > 0 {
            self.push_wakeups.get_or_create(&OutcomeLabels { outcome }).inc_by(n as u64);
        }
    }

    pub(crate) fn apns_took(&self, took: Duration) {
        self.push_apns_seconds.observe(took.as_secs_f64());
    }

    pub(crate) fn event_appended(&self, kind: EventKind) {
        self.events_appended.get_or_create(&KindLabels { kind: kind.as_str() }).inc();
    }

    pub(crate) fn ade_sync_run(&self, outcome: &'static str) {
        self.ade_sync_runs.get_or_create(&OutcomeLabels { outcome }).inc();
    }

    pub(crate) fn ade_page(&self, phase: &'static str) {
        self.ade_sync_pages.get_or_create(&PhaseLabels { phase }).inc();
    }

    pub(crate) fn ade_sync_took(&self, took: Duration) {
        self.ade_sync_seconds.observe(took.as_secs_f64());
    }

    pub(crate) fn ade_device_changes(&self, change: &'static str, n: usize) {
        if n > 0 {
            self.ade_devices.get_or_create(&ChangeLabels { change }).inc_by(n as u64);
        }
    }

    pub(crate) fn ade_cursor_restart(&self) {
        self.ade_cursor_restarts.inc();
    }

    pub(crate) fn ade_assigned(&self, outcome: &'static str, n: usize) {
        if n > 0 {
            self.ade_assignments.get_or_create(&OutcomeLabels { outcome }).inc_by(n as u64);
        }
    }

    pub(crate) fn ade_profile_define(&self, outcome: &'static str) {
        self.ade_profile_defines.get_or_create(&OutcomeLabels { outcome }).inc();
    }

    pub(crate) fn ade_enrollment(&self, outcome: &'static str) {
        self.ade_enrollments.get_or_create(&OutcomeLabels { outcome }).inc();
    }

    pub(crate) fn ade_expiry_announced(&self, n: usize) {
        self.ade_tokens_expiring.inc_by(n as u64);
    }

    pub(crate) fn acme_order(&self, outcome: &'static str) {
        self.acme_orders.get_or_create(&OutcomeLabels { outcome }).inc();
    }

    pub(crate) fn acme_attestation(&self, outcome: &'static str) {
        self.acme_attestations.get_or_create(&OutcomeLabels { outcome }).inc();
    }

    pub(crate) fn acme_certificate(&self, attested: bool) {
        self.acme_certificates.get_or_create(&OutcomeLabels { outcome: if attested { "attested" } else { "unattested" } }).inc();
    }

    pub(crate) fn acme_nonce(&self, outcome: &'static str) {
        self.acme_nonces.get_or_create(&OutcomeLabels { outcome }).inc();
    }

    pub(crate) fn acme_pruned(&self, kind: &'static str, n: u64) {
        if n > 0 {
            self.acme_pruned.get_or_create(&KindLabels { kind }).inc_by(n);
        }
    }

    pub(crate) fn account_grant(&self, event: &'static str) {
        self.account_grants.get_or_create(&OutcomeLabels { outcome: event }).inc();
    }

    pub(crate) fn reconciled(&self, outcome: &'static str, n: usize) {
        if n > 0 {
            self.reconcile_devices.get_or_create(&OutcomeLabels { outcome }).inc_by(n as u64);
        }
    }

    pub(crate) fn reconcile_commands_queued(&self, kind: &'static str, n: usize) {
        if n > 0 {
            self.reconcile_commands.get_or_create(&KindLabels { kind }).inc_by(n as u64);
        }
    }

    pub(crate) fn reconcile_batch(&self, source: &'static str, took: Duration) {
        self.reconcile_batches.get_or_create(&KindLabels { kind: source }).inc();
        self.reconcile_batch_seconds.observe(took.as_secs_f64());
    }

    pub(crate) fn typed_command(&self, outcome: &'static str) {
        self.typed_commands.get_or_create(&OutcomeLabels { outcome }).inc();
    }

    pub(crate) fn typed_result(&self, kind: &'static str) {
        self.typed_results.get_or_create(&KindLabels { kind }).inc();
    }

    pub(crate) fn workflow_started(&self, kind: &'static str, n: usize) {
        if n > 0 {
            self.workflows_started.get_or_create(&KindLabels { kind }).inc_by(n as u64);
        }
    }

    pub(crate) fn workflow_step(&self, result: &'static str, n: usize) {
        if n > 0 {
            self.workflow_steps.get_or_create(&OutcomeLabels { outcome: result }).inc_by(n as u64);
        }
    }

    pub(crate) fn workflow_finished(&self, state: &'static str, n: usize) {
        if n > 0 {
            self.workflows_finished.get_or_create(&OutcomeLabels { outcome: state }).inc_by(n as u64);
        }
    }

    pub(crate) fn vault_secret_stored(&self, kind: &'static str) {
        self.vault_stored.get_or_create(&KindLabels { kind }).inc();
    }

    pub(crate) fn vault_reveal(&self, outcome: &'static str) {
        self.vault_reveals.get_or_create(&OutcomeLabels { outcome }).inc();
    }

    pub(crate) fn apps_sync(&self, outcome: &'static str) {
        self.apps_syncs.get_or_create(&OutcomeLabels { outcome }).inc();
    }

    pub(crate) fn apps_call(&self, call: &'static str, outcome: &'static str) {
        self.apps_api_calls.get_or_create(&AppsCallLabels { call, outcome }).inc();
    }

    pub(crate) fn apps_license(&self, result: &'static str, n: usize) {
        if n > 0 {
            self.apps_licenses.get_or_create(&OutcomeLabels { outcome: result }).inc_by(n as u64);
        }
    }

    pub(crate) fn ddm_request(&self, endpoint: &'static str) {
        self.ddm_requests.get_or_create(&KindLabels { kind: endpoint }).inc();
    }

    pub(crate) fn ddm_status(&self, outcome: &'static str) {
        self.ddm_status_reports.get_or_create(&OutcomeLabels { outcome }).inc();
    }

    pub(crate) fn catalog_refresh(&self, outcome: &'static str) {
        self.catalog_refreshes.get_or_create(&OutcomeLabels { outcome }).inc();
    }

    pub(crate) fn account_enrollment(&self, outcome: &'static str) {
        self.account_enrollments.get_or_create(&OutcomeLabels { outcome }).inc();
    }

    pub(crate) fn cache_hit(&self) {
        self.auth_cache_hits.inc();
    }

    pub(crate) fn cache_miss(&self) {
        self.auth_cache_misses.inc();
    }

    pub(crate) fn settings_reloaded(&self) {
        self.settings_reloads.inc();
    }

    pub(crate) fn listener_reconnected(&self) {
        self.listener_reconnects.inc();
    }

    /// The name an event consumer is shown under: cleaned and bounded, `anonymous` when it gave none.
    pub fn consumer_label(&self, raw: &str) -> String {
        if raw.trim().is_empty() {
            "anonymous".to_owned()
        } else {
            self.consumers.label(raw.trim())
        }
    }

    /// Registers an open event stream for the lag metrics. `cursor` is where it starts.
    pub fn open_stream(self: &Arc<Self>, consumer: &str, shard: u16, cursor: Option<fc_store::events::Cursor>) -> StreamGuard {
        let entry = Arc::new(StreamEntry { shard, consumer: self.consumer_label(consumer), cursor: Mutex::new(cursor) });
        let id = self.next_stream.fetch_add(1, Ordering::Relaxed);
        self.streams.lock().unwrap_or_else(|p| p.into_inner()).insert(id, entry.clone());
        StreamGuard { id, entry, metrics: self.clone() }
    }

    /// The open streams: shard, consumer and resume cursor.
    pub fn open_streams(&self) -> Vec<(u16, String, Cursor)> {
        let s = self.streams.lock().unwrap_or_else(|p| p.into_inner());
        s.values().map(|e| (e.shard, e.consumer.clone(), *e.cursor.lock().unwrap_or_else(|p| p.into_inner()))).collect()
    }

    /// Publishes what the sampler measured, and removes the series of streams that are no longer open.
    pub(crate) fn publish_lag(&self, samples: &[LagSample]) {
        let mut per_consumer: HashMap<&str, (f64, u64)> = HashMap::new();
        let mut shards = HashSet::new();
        for s in samples {
            let l = ShardLabels { shard: s.shard.to_string(), consumer: s.consumer.clone() };
            self.event_shard_lag_seconds.get_or_create(&l).set(s.age_seconds);
            self.event_shard_lag_events.get_or_create(&l).set(s.behind as i64);
            shards.insert((s.shard, s.consumer.clone()));
            let e = per_consumer.entry(&s.consumer).or_insert((0.0, 0));
            e.0 = e.0.max(s.age_seconds);
            e.1 += s.behind;
        }
        let consumers: HashSet<String> = per_consumer.keys().map(|c| (*c).to_owned()).collect();
        for (c, (age, behind)) in &per_consumer {
            let l = ConsumerLabels { consumer: (*c).to_owned() };
            self.event_lag_seconds.get_or_create(&l).set(*age);
            self.event_lag_events.get_or_create(&l).set(*behind as i64);
        }
        let mut last = self.published.lock().unwrap_or_else(|p| p.into_inner());
        for (shard, consumer) in last.0.difference(&shards) {
            let l = ShardLabels { shard: shard.to_string(), consumer: consumer.clone() };
            self.event_shard_lag_seconds.remove(&l);
            self.event_shard_lag_events.remove(&l);
        }
        for consumer in last.1.difference(&consumers) {
            let l = ConsumerLabels { consumer: consumer.clone() };
            self.event_lag_seconds.remove(&l);
            self.event_lag_events.remove(&l);
        }
        *last = (shards, consumers);
    }

    pub(crate) fn sampler_failed(&self) {
        self.sampler_errors.inc();
    }

    pub(crate) fn db_retried(&self) {
        self.db_retries.inc();
    }

    pub(crate) fn db_writable(&self, writable: bool) {
        self.db_writable.set(i64::from(writable));
    }

    pub(crate) fn db_timeline(&self, timeline: i32) {
        self.db_timeline.set(i64::from(timeline));
    }

    pub(crate) fn feed_rewound(&self, reason: &'static str) {
        self.event_feed_rewinds.get_or_create(&KindLabels { kind: reason }).inc();
    }

    /// Adds what the process-wide fault counters have counted since the last scrape.
    fn publish_db_faults(&self) {
        let mut reported = self.db_faults_reported.lock().unwrap_or_else(|p| p.into_inner());
        for (i, (fault, total)) in fc_store::health::fault_counts().into_iter().enumerate() {
            let delta = total.saturating_sub(reported[i]);
            self.db_faults.get_or_create(&KindLabels { kind: fault.as_str() }).inc_by(delta);
            reported[i] = total;
        }
    }

    pub(crate) fn set_build(&self, b: BuildInfo) {
        if self.build.set(b.clone()).is_ok() {
            self.build_info.get_or_create(&BuildLabels { version: b.version, commit: b.commit, built: b.built }).set(1);
        }
    }

    pub(crate) fn build(&self) -> BuildInfo {
        self.build.get().cloned().unwrap_or_default()
    }
}

impl App {
    /// This instance's metrics, for the edge to record device and management calls with.
    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.inner.metrics
    }

    /// Records the build this binary was made from (the binary does it once, at start): it appears as
    /// `fleetcore_build_info` and in `SystemService/Version`.
    pub fn set_build_info(&self, info: BuildInfo) {
        self.inner.metrics.set_build(info);
    }

    pub fn build_info(&self) -> BuildInfo {
        self.inner.metrics.build()
    }

    /// Writes many events in the caller's transaction in one statement (in chunks), for work that changes many rows at
    /// once. The readers are told by the same coalesced notification as for one event.
    pub(crate) async fn append_events(&self, conn: &mut sqlx::PgConnection, events: &[fc_domain::Event]) -> Result<()> {
        const CHUNK: usize = 2000;
        for chunk in events.chunks(CHUNK) {
            let shards = fc_store::events::append_many_quiet(conn, chunk).await?;
            for e in chunk {
                self.inner.metrics.event_appended(e.kind);
            }
            let mask = shards.iter().fold(0u64, |m, s| m | (1u64 << (*s as u32 % 64)));
            self.inner.dirty_shards.fetch_or(mask, Ordering::AcqRel);
        }
        if !events.is_empty() {
            self.inner.events_written.notify_one();
        }
        Ok(())
    }

    /// Writes an event in the caller's transaction (see `fc_store::events::append`) and counts it by kind. It is counted
    /// when written: a transaction that then rolls back still counts, which the use cases do rarely.
    ///
    /// No notification is sent from inside the transaction: see `fc_store::events::append_quiet`. The shard is marked
    /// and [`App::notify_events`] tells the readers, for many events at once.
    pub(crate) async fn append_event(&self, conn: &mut sqlx::PgConnection, e: &fc_domain::Event) -> Result<(u64, i64)> {
        let at = fc_store::events::append_quiet(conn, e).await?;
        self.inner.metrics.event_appended(e.kind);
        let shard = fc_domain::event::shard_of(&e.enrollment_id);
        self.inner.dirty_shards.fetch_or(1u64 << (shard % 64), Ordering::AcqRel);
        self.inner.events_written.notify_one();
        Ok(at)
    }

    /// The most device requests that may be served at once: `device.max_in_flight`, or with 0, 512 times the pool.
    /// The limit is a guard on memory, not on the database: a burst of woken devices is short work that queues for a
    /// connection for a few milliseconds, and `device.db_wait_ms` is what refuses when the database cannot keep up.
    pub fn device_in_flight_limit(&self) -> usize {
        match self.inner.settings.load().device_max_in_flight {
            0 => 512 * self.inner.pool.options().get_max_connections() as usize,
            n => n as usize,
        }
    }

    /// The metrics in Prometheus' text format. The gauges of this process are read now; the ones of shared state
    /// were read by the sampler (see the module docs).
    pub fn render_metrics(&self) -> String {
        let m = &self.inner.metrics;
        let (size, idle) = (i64::from(self.inner.pool.size()), self.inner.pool.num_idle() as i64);
        m.pool_size.set(size);
        m.pool_idle.set(idle);
        m.pool_in_use.set((size - idle).max(0));
        m.pool_max.set(i64::from(self.inner.pool.options().get_max_connections()));
        m.device_in_flight_limit.set(self.device_in_flight_limit() as i64);
        {
            let p = self.inner.pacing.lock();
            let s = self.settings();
            let ceiling = if s.push_max_per_second > 0 { s.push_max_per_second as f64 / f64::from(self.inner.pacing.instances()) } else { 0.0 };
            m.publish_pacing(p.window(), p.outstanding(), ceiling, self.inner.pacing.instances());
        }
        m.listener_connected.set(i64::from(self.inner.co.connected()));
        m.auth_cache_entries.set(self.inner.co.entries() as i64);
        m.event_streams_open.set(m.streams.lock().unwrap_or_else(|p| p.into_inner()).len() as i64);
        m.uptime_seconds.set(m.started.elapsed().as_secs_f64());
        m.publish_db_faults();
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            let rt = h.metrics();
            m.tokio_workers.set(rt.num_workers() as i64);
            m.tokio_alive_tasks.set(rt.num_alive_tasks() as i64);
            m.tokio_queue_depth.set(rt.global_queue_depth() as i64);
        }
        let mut out = String::with_capacity(16 * 1024);
        // Writing to a String cannot fail.
        let _ = prometheus_text::encode(&mut out, &m.registry);
        out
    }

    /// Reads the shared state the gauges describe from the database: the command queue, the wake-up queue and the lag
    /// of every event stream open on this instance. Every instance does this (there is no lease): the values are
    /// gauges of state all instances share, and a scrape of any one gives the same answer.
    pub async fn sample_metrics(&self) -> Result<()> {
        let m = &self.inner.metrics;
        let mut c = self.acquire().await?;
        let (pending, oldest) = fc_store::commands::pending_stats(&mut c).await?;
        m.commands_pending.set(pending as i64);
        m.commands_oldest_pending_age.set(oldest.unwrap_or(0.0).max(0.0));
        let (depth, due) = fc_store::push::queue_stats(&mut c).await?;
        m.push_queue_depth.set(depth as i64);
        m.push_oldest_due_age.set(due.unwrap_or(0.0).max(0.0));
        let mut lag = Vec::new();
        for (shard, consumer, cursor) in m.open_streams() {
            let (age, behind) = fc_store::events::lag(&mut c, shard, cursor, LAG_COUNT_LIMIT).await?;
            lag.push(LagSample { shard, consumer, age_seconds: age.unwrap_or(0.0).max(0.0), behind });
        }
        m.publish_lag(&lag);
        let (soonest, tokens) = fc_store::ade::expiry_stats(&mut c).await?;
        m.ade_tokens.set(tokens);
        m.ade_token_expiry.set(soonest.unwrap_or(0.0));
        let (queued, running, _) = fc_store::desired::job_summary(&mut c).await?;
        m.reconcile_jobs_open.get_or_create(&OutcomeLabels { outcome: "queued" }).set(queued);
        m.reconcile_jobs_open.get_or_create(&OutcomeLabels { outcome: "running" }).set(running);
        m.reconcile_dirty.set(fc_store::desired::dirty_count(&mut c).await?);
        let (running, due, oldest) = fc_store::workflows::stats(&mut c).await?;
        m.workflows_running.set(running);
        m.workflows_due.set(due);
        m.workflow_oldest_due_age.set(oldest.unwrap_or(0.0).max(0.0));
        let (secrets, _, unconfirmed) = fc_store::vault::stats(&mut c).await?;
        m.vault_secrets.set(secrets);
        m.vault_unconfirmed.set(unconfirmed);
        m.apps_tokens.set(fc_store::vpp::list_tokens(&mut c).await?.len() as i64);
        let counts = fc_store::vpp::license_counts(&mut c).await?;
        for state in ["requested", "pending", "assigned", "revoked", "failed"] {
            m.apps_license_rows.get_or_create(&OutcomeLabels { outcome: state }).set(counts.iter().find(|(s, _)| s == state).map_or(0, |(_, n)| *n));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_text_labels_are_cleaned_and_bounded() {
        let b = Bounded::new(2);
        assert_eq!(b.label("Install Profile\n\"x\""), "Install_Profile__x_");
        assert_eq!(b.label(&"a".repeat(200)).len(), MAX_LABEL);
        assert_eq!(b.label("third"), "other");
        assert_eq!(b.label("Install Profile\n\"x\""), "Install_Profile__x_", "an admitted value stays admitted");
        assert_eq!(Bounded::new(1).label(""), "unknown");
    }

    #[test]
    fn outcomes_follow_the_status() {
        assert_eq!(Outcome::of_status(200), Outcome::Ok);
        assert_eq!(Outcome::of_status(400), Outcome::Refused);
        assert_eq!(Outcome::of_status(413), Outcome::Refused);
        assert_eq!(Outcome::of_status(503), Outcome::Unavailable);
        assert_eq!(Outcome::of_status(500), Outcome::Error);
    }

    #[test]
    fn the_text_has_the_names_and_a_stream_leaves_no_stale_series() {
        let m = Arc::new(Metrics::new());
        m.device_request(DeviceEndpoint::Command, Outcome::Ok, Duration::from_millis(3));
        m.set_build(BuildInfo { version: "1.2.3".into(), commit: "abc1234".into(), built: "2026-01-01T00:00:00Z".into() });
        let guard = m.open_stream("fleet", 7, None);
        m.publish_lag(&[LagSample { shard: 7, consumer: "fleet".into(), age_seconds: 12.5, behind: 40 }]);
        let mut text = String::new();
        prometheus_text::encode(&mut text, &m.registry).unwrap();
        for want in [
            "fleetcore_device_requests_total{endpoint=\"command\",outcome=\"ok\"} 1",
            "fleetcore_device_request_duration_seconds_bucket{endpoint=\"command\",outcome=\"ok\",le=\"0.005\"} 1",
            "fleetcore_build_info{version=\"1.2.3\",commit=\"abc1234\",built=\"2026-01-01T00:00:00Z\"} 1",
            "fleetcore_event_shard_lag_seconds{shard=\"7\",consumer=\"fleet\"} 12.5",
            "fleetcore_event_lag_seconds{consumer=\"fleet\"} 12.5",
            "fleetcore_event_lag_events{consumer=\"fleet\"} 40",
        ] {
            assert!(text.contains(want), "missing {want:?} in:\n{text}");
        }
        assert_eq!(m.open_streams().len(), 1);
        drop(guard);
        assert!(m.open_streams().is_empty());
        m.publish_lag(&[]);
        let mut text = String::new();
        prometheus_text::encode(&mut text, &m.registry).unwrap();
        assert!(!text.contains("fleetcore_event_lag_seconds{"), "the consumer's series went with its stream:\n{text}");
        assert!(!text.contains("fleetcore_event_shard_lag_seconds{"), "{text}");
    }
}
