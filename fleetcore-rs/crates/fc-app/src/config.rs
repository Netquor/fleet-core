use std::time::Duration;

/// Tunables of the use cases and workers. `Config::default()` is what production uses unless told otherwise.
#[derive(Debug, Clone)]
pub struct Config {
    /// How long a successful certificate check is remembered in this process. This is also the bound on how long
    /// another instance may keep accepting an enrollment that was forgotten here. Default 60 s.
    pub auth_cache_ttl: Duration,
    /// Most certificates remembered at once (about 100 bytes each). Default 250 000.
    pub auth_cache_capacity: u64,
    /// Allow a certificate to be recorded for an existing enrollment that has none (NanoMDM's `-retro`), for
    /// enrollments migrated without their certificate hashes. Never replaces an existing record. Default false.
    pub allow_retroactive: bool,
    /// An enrollment's `idle` event is written at most this often per instance. Default 5 minutes.
    pub idle_event_interval: Duration,
    /// Most enrollments tracked by the idle throttle. Default 500 000.
    pub idle_cache_capacity: u64,
    /// How often seen enrollments are written to `last_seen_at`. Default 5 s.
    pub last_seen_interval: Duration,
    /// Enrollments per `touch_last_seen` statement. Default 10 000.
    pub last_seen_chunk: usize,
    /// Wake-ups claimed per round. Default 500.
    pub push_batch: i64,
    /// How long a claimed wake-up stays invisible to other workers; a failed push is retried after it. Default 60 s.
    pub push_lease: Duration,
    /// Pushes that failed this many times in this process are dropped (and logged). Default 5.
    pub push_max_attempts: u32,
    /// Sleep between rounds when the queue is empty (jittered by plus or minus 20%). Default 1 s.
    pub push_poll_interval: Duration,
    /// Time between housekeeping rounds. Default 1 hour.
    pub housekeeping_interval: Duration,
    /// How long the `housekeeping` lease lasts. Default 30 minutes.
    pub housekeeping_lease_ttl: Duration,
    /// Day partitions of the event log older than this are dropped. Default 7 days.
    pub event_retention: Duration,
    /// Idempotency keys older than this are deleted. Default 7 days.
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
