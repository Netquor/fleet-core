//! One PostgreSQL `LISTEN` per process, fanned out to the open event streams.

use fc_domain::event::EVENT_SHARDS;
use fc_store::events::NOTIFY_CHANNEL;
use fc_store::PgPool;
use sqlx::postgres::PgListener;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

/// Wakes streams when events are written to their shard, by any instance.
///
/// A notification is a hint, never the truth: it can be missed (connection loss) and arrives when the writer
/// commits, which may be before the event is visible to the reader (see "The event feed" in ARCHITECTURE.md).
/// Streams therefore also poll.
pub(crate) struct EventHub {
    shards: Arc<[Notify]>,
    task: JoinHandle<()>,
}

impl EventHub {
    /// Starts the listener. Must be called inside a Tokio runtime. The listener holds one pooled connection.
    pub fn start(pool: PgPool) -> Self {
        let shards: Arc<[Notify]> = (0..EVENT_SHARDS).map(|_| Notify::new()).collect::<Vec<_>>().into();
        let task = tokio::spawn(listen(pool, shards.clone()));
        Self { shards, task }
    }

    pub fn shards(&self) -> Arc<[Notify]> {
        self.shards.clone()
    }
}

impl Drop for EventHub {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn wake_all(shards: &[Notify]) {
    for s in shards {
        s.notify_waiters();
    }
}

async fn listen(pool: PgPool, shards: Arc<[Notify]>) {
    let mut backoff = Duration::from_millis(200);
    loop {
        match PgListener::connect_with(&pool).await {
            Ok(mut l) => match l.listen(NOTIFY_CHANNEL).await {
                Ok(()) => {
                    backoff = Duration::from_millis(200);
                    // Anything may have been written while nobody listened.
                    wake_all(&shards);
                    loop {
                        match l.recv().await {
                            Ok(n) => match n.payload().parse::<usize>() {
                                Ok(s) if s < shards.len() => shards[s].notify_waiters(),
                                _ => wake_all(&shards),
                            },
                            Err(e) => {
                                tracing::warn!(error = %e, "event listener lost its connection; reconnecting");
                                wake_all(&shards);
                                break;
                            }
                        }
                    }
                }
                Err(e) => tracing::warn!(error = %e, "event listener cannot LISTEN; retrying"),
            },
            Err(e) => tracing::warn!(error = %e, "event listener cannot connect; retrying"),
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(10));
    }
}
