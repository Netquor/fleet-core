//! How a database that is failing over looks to the engine, and what the engine remembers about it.
//!
//! Three things live here:
//!
//! - [`fault_of`] classifies an error: did the connection die, did the server shut down or refuse connections, or
//!   did it refuse a write because it is (now) read-only? These are the errors a failover produces; anything else is
//!   an ordinary error.
//! - [`note_fault`] and [`is_stale`] retire connections. sqlx pings a connection when it is handed back to the pool,
//!   which drops a dead one, but a connection to a server that was demoted answers pings happily and refuses every
//!   write (SQLSTATE 25006). When any connection of this process meets a fault, every connection that was opened before
//!   that moment is retired as it is released or taken from the pool, without a round trip. A connection opened after
//!   the fault is kept until it meets one itself.
//! - [`writable`] asks the server whether it accepts writes.
//!
//! The stamp is per process, not per pool: a process has one pool, and two pools in one process (the tests) only cost
//! each other a reconnect after a fault.

use crate::Result;
use sqlx::PgConnection;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// What went wrong with the database, in the terms of a failover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The connection died or cannot be made (I/O error, SQLSTATE class 08).
    Connection,
    /// The server is shutting down, or cannot accept connections now (57P01, 57P02, 57P03).
    Shutdown,
    /// The server refused a write because it is read-only (25006): a standby, or a primary that was demoted while the
    /// endpoint still points at it.
    ReadOnly,
}

impl Fault {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connection => "connection",
            Self::Shutdown => "shutdown",
            Self::ReadOnly => "read_only",
        }
    }

    /// Whether a statement that failed this way did nothing and may be sent again on another connection. A read-only
    /// refusal is not retried: the next connection may reach the same server.
    pub fn retry_on_fresh_connection(self) -> bool {
        matches!(self, Self::Connection | Self::Shutdown)
    }

    const ALL: [Fault; 3] = [Self::Connection, Self::Shutdown, Self::ReadOnly];
}

/// The failover fault an error is, if it is one.
pub fn fault_of(e: &sqlx::Error) -> Option<Fault> {
    match e {
        sqlx::Error::Io(_) | sqlx::Error::Tls(_) | sqlx::Error::WorkerCrashed | sqlx::Error::Protocol(_) => Some(Fault::Connection),
        sqlx::Error::Database(d) => d.code().and_then(|c| fault_of_code(&c)),
        _ => None,
    }
}

/// The fault a SQLSTATE is, if it is one.
pub fn fault_of_code(code: &str) -> Option<Fault> {
    match code {
        "25006" => Some(Fault::ReadOnly),
        "57P01" | "57P02" | "57P03" => Some(Fault::Shutdown),
        c if c.starts_with("08") => Some(Fault::Connection),
        _ => None,
    }
}

static BASE: OnceLock<Instant> = OnceLock::new();
/// Nanoseconds after `BASE` of the last fault, plus one; 0 means none yet.
static LAST_FAULT: AtomicU64 = AtomicU64::new(0);
static COUNTS: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

fn since_base(at: Instant) -> u64 {
    at.saturating_duration_since(*BASE.get_or_init(Instant::now)).as_nanos() as u64
}

/// Records a fault: every connection opened before now is retired (see the module docs).
pub fn note_fault(f: Fault) {
    COUNTS[f as usize].fetch_add(1, Ordering::Relaxed);
    LAST_FAULT.store(since_base(Instant::now()) + 1, Ordering::Release);
}

/// How many faults of each kind this process has met.
pub fn fault_counts() -> [(Fault, u64); 3] {
    Fault::ALL.map(|f| (f, COUNTS[f as usize].load(Ordering::Relaxed)))
}

/// Whether a connection that was opened `age` ago predates the last fault and must be retired.
pub fn is_stale(age: Duration) -> bool {
    let last = LAST_FAULT.load(Ordering::Acquire);
    if last == 0 {
        return false;
    }
    let now = since_base(Instant::now()) + 1;
    now.saturating_sub(age.as_nanos() as u64) < last
}

/// Whether the server accepts writes: it is not in recovery (a standby) and its sessions are not read-only
/// (`default_transaction_read_only`, which is how a demoted primary or a managed service says no).
pub async fn writable(conn: &mut PgConnection) -> Result<bool> {
    let (in_recovery, read_only): (bool, String) =
        sqlx::query_as("SELECT pg_is_in_recovery(), current_setting('transaction_read_only')").fetch_one(conn).await?;
    Ok(!in_recovery && read_only == "off")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlstates_are_classified() {
        assert_eq!(fault_of_code("25006"), Some(Fault::ReadOnly));
        assert_eq!(fault_of_code("57P01"), Some(Fault::Shutdown));
        assert_eq!(fault_of_code("57P03"), Some(Fault::Shutdown));
        assert_eq!(fault_of_code("08006"), Some(Fault::Connection));
        assert_eq!(fault_of_code("08P01"), Some(Fault::Connection));
        for ordinary in ["23505", "40001", "40P01", "53300", "55P03", "42P01", "57014"] {
            assert_eq!(fault_of_code(ordinary), None, "{ordinary}");
        }
    }

    #[test]
    fn io_errors_are_connection_faults_and_pool_timeouts_are_not() {
        let io = sqlx::Error::Io(std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset"));
        assert_eq!(fault_of(&io), Some(Fault::Connection));
        assert_eq!(fault_of(&sqlx::Error::PoolTimedOut), None);
        assert_eq!(fault_of(&sqlx::Error::RowNotFound), None);
    }

    #[test]
    fn only_connections_that_predate_a_fault_are_stale() {
        // The stamp is process-wide and other tests may set it, so this test sets it itself and reasons about ages.
        note_fault(Fault::ReadOnly);
        std::thread::sleep(Duration::from_millis(20));
        assert!(is_stale(Duration::from_secs(3600)), "a connection opened an hour ago predates the fault");
        assert!(!is_stale(Duration::from_millis(5)), "a connection opened after the fault is kept");
    }

    #[test]
    fn retrying_applies_to_dead_connections_not_to_a_read_only_server() {
        assert!(Fault::Connection.retry_on_fresh_connection());
        assert!(Fault::Shutdown.retry_on_fresh_connection());
        assert!(!Fault::ReadOnly.retry_on_fresh_connection());
    }
}
