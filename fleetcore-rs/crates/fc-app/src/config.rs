use std::time::Duration;

/// What is per process, plus the *initial defaults* of the settings that used to be fields here.
/// `Config::default()` is what production uses unless told otherwise.
///
/// Tunables live in the database as settings (see [`crate::settings`]): a stored setting always wins over the
/// field of the same meaning below, and the field wins over the setting's built-in default. So a field here is
/// "what the setting is until someone changes it", it is what a reset goes back to, and unlike a setting it may hold
/// a sub-second value (tests do). Each such field names its setting. Everything else is per process and stays here.
#[derive(Debug, Clone)]
pub struct Config {
    /// Initial default of `auth.cache_ttl_seconds`: how long a successful certificate check is remembered in this
    /// process. It only bounds memory: revocations are delivered by notification. Default 60 s.
    pub auth_cache_ttl: Duration,
    /// Most certificates remembered at once (about 100 bytes each). Default 250 000.
    pub auth_cache_capacity: u64,
    /// When true the initial default of `auth.missing_certificate` is `allow` (NanoMDM's `-retro`) instead of
    /// `review`. Default false.
    pub allow_retroactive: bool,
    /// Initial default of `auth.require_own_certificates`: an Authenticate is accepted only from a certificate this
    /// server's own authority issued. Default true.
    pub require_own_certificates: bool,
    /// Initial default of `events.idle_interval_seconds`: an enrollment's `idle` event is written at most this often
    /// per instance. Default 5 minutes.
    pub idle_event_interval: Duration,
    /// Most enrollments tracked by the idle throttle. Default 500 000.
    pub idle_cache_capacity: u64,
    /// Initial default of `device.last_seen_interval_seconds`: how often seen enrollments are written to
    /// `last_seen_at`. Default 5 s.
    pub last_seen_interval: Duration,
    /// Enrollments per `touch_last_seen` statement. Default 10 000.
    pub last_seen_chunk: usize,
    /// Initial default of `push.batch`: wake-ups claimed per round. Default 500.
    pub push_batch: i64,
    /// Initial default of `push.lease_seconds`: how long a claimed wake-up stays invisible to other workers, which
    /// covers a worker that crashes (a failed push is rescheduled with backoff, not left to the lease). Default 60 s.
    pub push_lease: Duration,
    /// Initial default of `push.max_attempts`: a wake-up claimed this many times (counted on its row, so across
    /// instances) that still fails is dropped and logged. Default 5.
    pub push_max_attempts: u32,
    /// Initial default of `push.poll_interval_ms`: sleep between rounds when the queue is empty (jittered by plus or
    /// minus 20%). Default 1 s.
    pub push_poll_interval: Duration,
    /// Initial default of `housekeeping.interval_seconds`. Default 1 hour.
    pub housekeeping_interval: Duration,
    /// How long the `housekeeping` lease lasts. Default 30 minutes.
    pub housekeeping_lease_ttl: Duration,
    /// Initial default of `events.retention_days`: day partitions of the event log older than this are dropped.
    /// Default 7 days.
    pub event_retention: Duration,
    /// Initial default of `idempotency.retention_days`: idempotency keys older than this are deleted. Default 7 days.
    pub idempotency_retention: Duration,
    /// Day partitions created ahead of today. Default 2.
    pub partitions_ahead: u32,
    /// Names this process on leases. Default `fleetcore-<random>`.
    pub holder_id: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            auth_cache_ttl: Duration::from_secs(60),
            auth_cache_capacity: 250_000,
            allow_retroactive: false,
            require_own_certificates: true,
            idle_event_interval: Duration::from_secs(300),
            idle_cache_capacity: 500_000,
            last_seen_interval: Duration::from_secs(5),
            last_seen_chunk: 10_000,
            push_batch: 500,
            push_lease: Duration::from_secs(60),
            push_max_attempts: 5,
            push_poll_interval: Duration::from_secs(1),
            housekeeping_interval: Duration::from_secs(3600),
            housekeeping_lease_ttl: Duration::from_secs(1800),
            event_retention: Duration::from_secs(7 * 86_400),
            idempotency_retention: Duration::from_secs(7 * 86_400),
            partitions_ahead: 2,
            holder_id: format!("fleetcore-{}", uuid::Uuid::new_v4().simple()),
        }
    }
}
