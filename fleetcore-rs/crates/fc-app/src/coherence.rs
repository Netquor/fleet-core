//! What keeps this instance's caches honest: a certificate cache that can be dropped per device without a scan,
//! and the state of the listener that tells this instance when to drop.
//!
//! The rule: the cache is used only while the listener is connected, and everything in it was read after the
//! listener was. Entries carry two stamps taken *before* the database was read: the instance-wide `epoch` (bumped
//! when the listener (re)connects) and a per-bucket generation (bumped when a notification names a device in that
//! bucket). An entry whose stamps are no longer current is a miss, so a revocation that lands while a request is
//! between its read and its insert can never leave a stale entry behind.

use moka::future::Cache;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Devices are spread over this many generation counters. A notification bumps one, which also (harmlessly) drops
/// the entries of the other devices in that bucket: 1 in 4 096 of the cache, found without looking at any entry.
const BUCKETS: usize = 4096;

/// What a listener tells the outside about itself.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListenerStatus {
    /// LISTEN is established: notifications are arriving and the certificate cache is in use.
    pub connected: bool,
    /// The last thing that went wrong, kept after recovery.
    pub last_error: Option<String>,
    /// How many times the listener had to reconnect after losing its connection.
    pub reconnects: u64,
}

#[derive(Clone)]
struct Entry {
    device: Arc<str>,
    epoch: u64,
    gen: u64,
    at: Instant,
}

/// Taken before reading the database; handed back when inserting.
#[derive(Clone, Copy)]
pub(crate) struct Stamp {
    epoch: u64,
    bucket: usize,
    gen: u64,
}

pub(crate) struct Coherence {
    cache: Cache<[u8; 32], Entry>,
    epoch: AtomicU64,
    gens: Box<[AtomicU64]>,
    connected: AtomicBool,
    reconnects: AtomicU64,
    last_error: Mutex<Option<String>>,
}

fn bucket_of(device: &str) -> usize {
    // FNV-1a: cheap, and the same on every instance (not that it has to be).
    let mut h: u32 = 0x811c9dc5;
    for b in device.as_bytes() {
        h ^= *b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    h as usize % BUCKETS
}

impl Coherence {
    pub fn new(capacity: u64) -> Self {
        Self {
            // The lifetime only bounds memory: validity is decided by the stamps and the `auth.cache_ttl_seconds` setting.
            cache: Cache::builder().max_capacity(capacity).time_to_live(Duration::from_secs(3600)).build(),
            epoch: AtomicU64::new(0),
            gens: (0..BUCKETS).map(|_| AtomicU64::new(0)).collect(),
            connected: AtomicBool::new(false),
            reconnects: AtomicU64::new(0),
            last_error: Mutex::new(None),
        }
    }

    /// Certificates cached now (approximate: the cache settles its counts lazily).
    pub fn entries(&self) -> u64 {
        self.cache.entry_count()
    }

    pub fn connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    pub fn stamp(&self, device: &str) -> Stamp {
        let bucket = bucket_of(device);
        Stamp { epoch: self.epoch.load(Ordering::Acquire), bucket, gen: self.gens[bucket].load(Ordering::Acquire) }
    }

    fn current(&self, s: &Stamp) -> bool {
        s.epoch == self.epoch.load(Ordering::Acquire) && s.gen == self.gens[s.bucket].load(Ordering::Acquire)
    }

    /// Whether a fresh entry says this certificate belongs to this device. Allocates nothing.
    pub async fn hit(&self, cert: &[u8; 32], device: &str, now_stamp: &Stamp, ttl: Duration) -> bool {
        match self.cache.get(cert).await {
            Some(e) => {
                &*e.device == device
                    && e.epoch == now_stamp.epoch
                    && e.gen == now_stamp.gen
                    && self.current(now_stamp)
                    && e.at.elapsed() < ttl
            }
            None => false,
        }
    }

    /// Remembers the certificate, unless the listener is down or anything was revoked since `stamp` was taken.
    pub async fn insert(&self, cert: &[u8; 32], device: &str, stamp: Stamp) {
        if !self.connected() || !self.current(&stamp) {
            return;
        }
        self.cache.insert(*cert, Entry { device: Arc::from(device), epoch: stamp.epoch, gen: stamp.gen, at: Instant::now() }).await;
    }

    /// Stops accepting this device's cached certificates on this instance, at once.
    pub fn drop_device(&self, device: &str) {
        self.gens[bucket_of(device)].fetch_add(1, Ordering::AcqRel);
    }

    /// Stops accepting anything cached.
    pub fn drop_all(&self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.cache.invalidate_all();
    }

    pub fn set_connected(&self, up: bool) {
        self.connected.store(up, Ordering::Release);
    }

    pub fn note_error(&self, e: String) {
        *self.last_error.lock().unwrap_or_else(|p| p.into_inner()) = Some(e);
    }

    pub fn note_reconnect(&self) {
        self.reconnects.fetch_add(1, Ordering::AcqRel);
    }

    pub fn status(&self) -> ListenerStatus {
        ListenerStatus {
            connected: self.connected(),
            last_error: self.last_error.lock().unwrap_or_else(|p| p.into_inner()).clone(),
            reconnects: self.reconnects.load(Ordering::Acquire),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TTL: Duration = Duration::from_secs(60);

    #[tokio::test]
    async fn an_entry_is_used_only_while_connected_and_unrevoked() {
        let c = Coherence::new(100);
        let cert = [7u8; 32];
        let s = c.stamp("dev");
        c.insert(&cert, "dev", s).await;
        assert!(!c.hit(&cert, "dev", &c.stamp("dev"), TTL).await, "nothing is cached while the listener is down");

        c.set_connected(true);
        let s = c.stamp("dev");
        c.insert(&cert, "dev", s).await;
        assert!(c.hit(&cert, "dev", &c.stamp("dev"), TTL).await);
        assert!(!c.hit(&cert, "other", &c.stamp("other"), TTL).await, "a certificate belongs to one device");

        c.drop_device("dev");
        assert!(!c.hit(&cert, "dev", &c.stamp("dev"), TTL).await);
    }

    #[tokio::test]
    async fn a_revocation_between_the_read_and_the_insert_wins() {
        let c = Coherence::new(100);
        c.set_connected(true);
        let cert = [1u8; 32];
        let stamp = c.stamp("dev");
        c.drop_device("dev");
        c.insert(&cert, "dev", stamp).await;
        assert!(!c.hit(&cert, "dev", &c.stamp("dev"), TTL).await);

        let stamp = c.stamp("dev");
        c.drop_all();
        c.insert(&cert, "dev", stamp).await;
        assert!(!c.hit(&cert, "dev", &c.stamp("dev"), TTL).await);
    }

    #[tokio::test]
    async fn drop_all_forgets_everything_and_the_ttl_is_honored() {
        let c = Coherence::new(100);
        c.set_connected(true);
        let (a, b) = ([1u8; 32], [2u8; 32]);
        c.insert(&a, "a", c.stamp("a")).await;
        c.insert(&b, "b", c.stamp("b")).await;
        assert!(c.hit(&a, "a", &c.stamp("a"), TTL).await && c.hit(&b, "b", &c.stamp("b"), TTL).await);
        assert!(!c.hit(&a, "a", &c.stamp("a"), Duration::ZERO).await, "older than the ttl");
        c.drop_all();
        assert!(!c.hit(&a, "a", &c.stamp("a"), TTL).await && !c.hit(&b, "b", &c.stamp("b"), TTL).await);
    }

    #[test]
    fn status_reports_errors_and_reconnects() {
        let c = Coherence::new(1);
        assert_eq!(c.status(), ListenerStatus::default());
        c.note_error("boom".into());
        c.note_reconnect();
        c.set_connected(true);
        assert_eq!(c.status(), ListenerStatus { connected: true, last_error: Some("boom".into()), reconnects: 1 });
    }
}
