//! Wake-ups for event readers: one [`Notify`] per shard of the event log, signalled by the listener when any
//! instance (this one included) writes events. A notification is a hint, never the truth: it can be missed, and it
//! arrives when the writer commits, which may be before the rows are visible to a reader (see "The event feed" in
//! ARCHITECTURE.md). Readers therefore also poll.

use fc_domain::event::EVENT_SHARDS;
use tokio::sync::Notify;

pub struct EventSignals {
    shards: Box<[Notify]>,
}

impl EventSignals {
    pub(crate) fn new() -> Self {
        Self { shards: (0..EVENT_SHARDS).map(|_| Notify::new()).collect() }
    }

    /// The signal of one shard. Create the `notified()` future before reading, so a notification that lands between
    /// the read and the wait is not lost. A shard outside the range gets a valid one (the reader validates its input).
    pub fn shard(&self, shard: u16) -> &Notify {
        &self.shards[usize::from(shard) % self.shards.len()]
    }

    pub(crate) fn wake_all(&self) {
        for s in self.shards.iter() {
            s.notify_waiters();
        }
    }

    /// The payload of `fleetcore_events` is the shard number; anything else wakes every shard.
    pub(crate) fn wake_payload(&self, payload: &str) {
        match payload.parse::<usize>() {
            Ok(s) if s < self.shards.len() => self.shards[s].notify_waiters(),
            _ => self.wake_all(),
        }
    }
}
