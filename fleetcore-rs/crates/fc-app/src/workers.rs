use crate::ports::PushOutcome;
use crate::rules::{push_decision, PushDecision};
use crate::{App, Result};
use fc_domain::EnrollmentId;
use fc_store::{events, idempotency, leases, push};
use std::collections::HashSet;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const HOUSEKEEPING_LEASE: &str = "housekeeping";

/// What one push round did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PushRound {
    pub claimed: usize,
    pub sent: usize,
    /// APNs refused the token; the enrollment is marked until its next TokenUpdate.
    pub invalid: usize,
    /// Failed and left to come back after the lease.
    pub retrying: usize,
    /// Completed without a push: no push info (gone, disabled, no token), or failed too often.
    pub dropped: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HousekeepingReport {
    pub partitions_created: Vec<String>,
    pub partitions_dropped: Vec<String>,
    pub idempotency_pruned: u64,
}

fn jitter(base: Duration) -> Duration {
    let r = (uuid::Uuid::new_v4().as_u128() % 1000) as f64 / 1000.0;
    base.mul_f64(0.8 + 0.4 * r)
}

impl App {
    /// Claims due wake-ups, pushes them and settles each. Safe to run on many instances at once: a claimed
    /// wake-up is invisible to the others until its lease ends.
    pub async fn push_round(&self) -> Result<PushRound> {
        let cfg = &self.inner.cfg;
        let (claimed, info) = {
            let mut c = self.inner.pool.acquire().await?;
            let claimed = push::claim_pushes(&mut c, cfg.push_batch, cfg.push_lease).await?;
            if claimed.is_empty() {
                return Ok(PushRound::default());
            }
            let info = push::push_info(&mut c, &claimed).await?;
            (claimed, info)
        };
        let mut round = PushRound { claimed: claimed.len(), ..Default::default() };
        let have: HashSet<&EnrollmentId> = info.iter().map(|(i, _)| i).collect();
        let mut done: Vec<EnrollmentId> = claimed.iter().filter(|i| !have.contains(i)).cloned().collect();
        round.dropped += done.len();
        let mut invalid = Vec::new();

        let outcomes = if info.is_empty() { Vec::new() } else { self.inner.pusher.push(&info).await };
        for (i, (id, _)) in info.iter().enumerate() {
            let outcome = outcomes.get(i).cloned().unwrap_or_else(|| PushOutcome::Failed("pusher gave no answer".into()));
            let before = self.inner.push_failures.get(id).await.unwrap_or(0);
            match push_decision(&outcome, before, cfg.push_max_attempts) {
                PushDecision::Complete => {
                    round.sent += 1;
                    done.push(id.clone());
                }
                PushDecision::CompleteInvalid => {
                    round.invalid += 1;
                    invalid.push(id.clone());
                    done.push(id.clone());
                }
                PushDecision::Retry => {
                    round.retrying += 1;
                    if let PushOutcome::Failed(why) = &outcome {
                        tracing::warn!(enrollment = %id, attempt = before + 1, %why, "push failed; will retry");
                    }
                    self.inner.push_failures.insert(id.clone(), before + 1).await;
                }
                PushDecision::Drop => {
                    round.dropped += 1;
                    tracing::warn!(enrollment = %id, attempts = before + 1, "push failed too often; giving up");
                    done.push(id.clone());
                }
            }
            if !matches!(outcome, PushOutcome::Failed(_)) {
                self.inner.push_failures.invalidate(id).await;
            }
        }
        if !done.is_empty() {
            let mut tx = self.inner.pool.begin().await?;
            push::mark_push_invalid(&mut tx, &invalid).await?;
            push::complete_pushes(&mut tx, &done).await?;
            tx.commit().await?;
        }
        Ok(round)
    }

    /// One housekeeping pass under the `housekeeping` lease: `None` when another instance holds it.
    pub async fn housekeeping_round(&self) -> Result<Option<HousekeepingReport>> {
        let cfg = &self.inner.cfg;
        let mut c = self.inner.pool.acquire().await?;
        if !leases::try_acquire(&mut c, HOUSEKEEPING_LEASE, &cfg.holder_id, cfg.housekeeping_lease_ttl).await? {
            return Ok(None);
        }
        let now: OffsetDateTime = self.inner.clock.now();
        let cutoff = now - time::Duration::seconds(cfg.event_retention.as_secs() as i64);
        let partitions_created = events::ensure_partitions(&mut c, now, cfg.partitions_ahead).await?;
        let partitions_dropped = events::drop_partitions_older_than(&mut c, cutoff).await?;
        let idempotency_pruned = idempotency::prune(&mut c, cfg.idempotency_retention).await?;
        Ok(Some(HousekeepingReport { partitions_created, partitions_dropped, idempotency_pruned }))
    }

    /// Starts the last-seen flusher, the push worker and the housekeeping worker.
    pub fn spawn_background(&self) -> Background {
        let (tx, rx) = watch::channel(false);
        let handles = vec![
            tokio::spawn(last_seen_loop(self.clone(), rx.clone())),
            tokio::spawn(push_loop(self.clone(), rx.clone())),
            tokio::spawn(housekeeping_loop(self.clone(), rx)),
        ];
        Background { app: self.clone(), stop: tx, handles }
    }
}

/// The running workers. Dropping it does not stop them; call [`Background::shutdown`].
pub struct Background {
    app: App,
    stop: watch::Sender<bool>,
    handles: Vec<JoinHandle<()>>,
}

impl Background {
    /// Stops the workers (a push round in progress finishes), waits for them, then flushes last-seen once more.
    pub async fn shutdown(self) {
        let _ = self.stop.send(true);
        for h in self.handles {
            let _ = h.await;
        }
        if let Err(e) = self.app.flush_last_seen().await {
            tracing::warn!(error = %e, "final last-seen flush failed");
        }
    }
}

/// Sleeps `d` or until told to stop (true).
async fn sleep_or_stop(d: Duration, rx: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(d) => *rx.borrow(),
        _ = rx.changed() => true,
    }
}

async fn last_seen_loop(app: App, mut rx: watch::Receiver<bool>) {
    while !sleep_or_stop(app.inner.cfg.last_seen_interval, &mut rx).await {
        if let Err(e) = app.flush_last_seen().await {
            tracing::warn!(error = %e, "last-seen flush failed; will retry");
        }
    }
}

async fn push_loop(app: App, mut rx: watch::Receiver<bool>) {
    while !*rx.borrow() {
        let busy = match app.push_round().await {
            Ok(r) => r.claimed >= app.inner.cfg.push_batch as usize,
            Err(e) => {
                tracing::warn!(error = %e, "push round failed");
                false
            }
        };
        if busy {
            continue;
        }
        tokio::select! {
            _ = tokio::time::sleep(jitter(app.inner.cfg.push_poll_interval)) => {}
            _ = app.inner.push_wake.notified() => {}
            r = rx.changed() => if r.is_err() { break },
        }
    }
}

async fn housekeeping_loop(app: App, mut rx: watch::Receiver<bool>) {
    loop {
        match app.housekeeping_round().await {
            Ok(Some(r)) => tracing::info!(created = ?r.partitions_created, dropped = ?r.partitions_dropped, pruned = r.idempotency_pruned, "housekeeping"),
            Ok(None) => tracing::debug!("housekeeping lease held elsewhere"),
            // A lock timeout (a long transaction blocks partition DDL) lands here too: try again next round.
            Err(e) => tracing::warn!(error = %e, "housekeeping failed; will retry next round"),
        }
        if sleep_or_stop(jitter(app.inner.cfg.housekeeping_interval), &mut rx).await {
            break;
        }
    }
}
