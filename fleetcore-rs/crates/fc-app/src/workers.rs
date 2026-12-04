use crate::ports::PushOutcome;
use crate::rules::{push_backoff, push_decision, PushDecision};
use crate::settings::Settings;
use crate::{listener, App, Result};
use fc_domain::EnrollmentId;
use fc_store::{events, idempotency, leases, push};
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

const HOUSEKEEPING_LEASE: &str = "housekeeping";
const REPUSH_LEASE: &str = "repush";
/// A re-push batch is spread over this long, and the sweep pauses about this long between batches: a system that
/// has just recovered is brought back in a trickle, not all at once.
const REPUSH_SPREAD: Duration = Duration::from_secs(5);
const REPUSH_PAUSE: Duration = Duration::from_millis(250);
/// The sweeper never runs more often than this, whatever `push.repush_after_seconds` says.
const REPUSH_MIN_INTERVAL: Duration = Duration::from_secs(60);

/// What one push round did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PushRound {
    pub claimed: usize,
    pub sent: usize,
    /// APNs refused the token and it is still the enrollment's token; the enrollment is marked until its next
    /// TokenUpdate.
    pub invalid: usize,
    /// Put back to be tried again: failed (after a backoff), or refused for a token that has changed since (at once,
    /// so the new token gets the wake-up).
    pub retrying: usize,
    /// Completed without a push: no push info (gone, disabled, no token), or failed too often.
    pub dropped: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HousekeepingReport {
    pub partitions_created: Vec<String>,
    pub partitions_dropped: Vec<String>,
    pub idempotency_pruned: u64,
    /// Expired SCEP challenges deleted.
    pub challenges_pruned: u64,
    /// Enrollment codes deleted (expired or revoked more than a day ago).
    pub links_pruned: u64,
}

/// What one re-push sweep did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RepushReport {
    /// Enrollments with a command waiting longer than `push.repush_after_seconds` that the sweep looked at.
    pub examined: u64,
    /// Wake-ups queued for them (the rest were disabled, had no usable token or were already queued).
    pub queued: u64,
    pub batches: u32,
}

fn unit() -> f64 {
    (uuid::Uuid::new_v4().as_u128() % 1000) as f64 / 1000.0
}

fn jitter(base: Duration) -> Duration {
    base.mul_f64(0.8 + 0.4 * unit())
}

impl App {
    /// Claims due wake-ups, pushes them and settles each. Safe to run on many instances at once: a claimed
    /// wake-up is invisible to the others until its lease ends. Reads `push.batch`, `push.lease_seconds` and
    /// `push.max_attempts` from the settings snapshot.
    ///
    /// Settling: a push that was sent is done. One APNs refused marks the enrollment's token invalid, but only if
    /// the token is still the one that was refused (a TokenUpdate may have arrived meanwhile; that wake-up is then
    /// tried again at once). One that failed goes back to the queue after a backoff (30 s, doubling to 15 min);
    /// after `push.max_attempts` claims, counted on the row so every instance agrees, it is given up.
    pub async fn push_round(&self) -> Result<PushRound> {
        let s = self.settings();
        if !s.push_enabled() {
            // Nothing is claimed, so every wake-up stays queued until push is turned on again.
            return Ok(PushRound::default());
        }
        let (claimed, info) = {
            let mut c = self.inner.pool.acquire().await?;
            let claimed = push::claim_pushes(&mut c, s.push_batch, s.push_lease).await?;
            if claimed.is_empty() {
                return Ok(PushRound::default());
            }
            let ids: Vec<EnrollmentId> = claimed.iter().map(|c| c.id.clone()).collect();
            let info = push::push_info(&mut c, &ids).await?;
            (claimed, info)
        };
        let mut round = PushRound { claimed: claimed.len(), ..Default::default() };
        let attempts: HashMap<&EnrollmentId, i32> = claimed.iter().map(|c| (&c.id, c.attempts)).collect();
        let have: HashSet<&EnrollmentId> = info.iter().map(|(i, _)| i).collect();
        let mut done: Vec<EnrollmentId> = claimed.iter().filter(|c| !have.contains(&c.id)).map(|c| c.id.clone()).collect();
        round.dropped += done.len();
        let mut refused: Vec<(EnrollmentId, Vec<u8>)> = Vec::new();
        let mut retry: Vec<(EnrollmentId, Duration)> = Vec::new();

        let outcomes = if info.is_empty() { Vec::new() } else { self.inner.pusher.push(&info).await };
        for (i, (id, target)) in info.iter().enumerate() {
            let outcome = outcomes.get(i).cloned().unwrap_or_else(|| PushOutcome::Failed("pusher gave no answer".into()));
            let tried = attempts.get(id).copied().unwrap_or(1);
            match push_decision(&outcome, (tried - 1).max(0) as u32, s.push_max_attempts as u32) {
                PushDecision::Complete => {
                    round.sent += 1;
                    done.push(id.clone());
                }
                PushDecision::CompleteInvalid => {
                    refused.push((id.clone(), target.token.clone()));
                    done.push(id.clone());
                }
                PushDecision::Retry => {
                    if let PushOutcome::Failed(why) = &outcome {
                        tracing::warn!(enrollment = %id, attempt = tried, %why, "push failed; will retry");
                    }
                    retry.push((id.clone(), push_backoff(tried, unit())));
                }
                PushDecision::Drop => {
                    round.dropped += 1;
                    tracing::warn!(enrollment = %id, attempts = tried, "push failed too often; giving up");
                    done.push(id.clone());
                }
            }
        }
        round.retrying += retry.len();
        let mut tx = self.inner.pool.begin().await?;
        if !refused.is_empty() {
            let marked: HashSet<EnrollmentId> = push::mark_push_invalid(&mut tx, &refused).await?.into_iter().collect();
            round.invalid = marked.len();
            // Not marked: the token changed since APNs saw it (or the enrollment is gone or already marked). Keep
            // the wake-up and try it again now; the next round either sends it to the new token or drops it.
            let lost: HashSet<&EnrollmentId> = refused.iter().map(|(i, _)| i).filter(|i| !marked.contains(*i)).collect();
            if !lost.is_empty() {
                done.retain(|i| !lost.contains(i));
                round.retrying += lost.len();
                retry.extend(lost.into_iter().map(|i| (i.clone(), Duration::ZERO)));
            }
        }
        push::complete_pushes(&mut tx, &done).await?;
        push::reschedule_pushes(&mut tx, &retry).await?;
        tx.commit().await?;
        Ok(round)
    }

    /// One housekeeping pass under the `housekeeping` lease: `None` when another instance holds it.
    pub async fn housekeeping_round(&self) -> Result<Option<HousekeepingReport>> {
        let cfg = &self.inner.cfg;
        let s = self.settings();
        let mut c = self.inner.pool.acquire().await?;
        if !leases::try_acquire(&mut c, HOUSEKEEPING_LEASE, &cfg.holder_id, cfg.housekeeping_lease_ttl).await? {
            return Ok(None);
        }
        let now: OffsetDateTime = self.inner.clock.now();
        let cutoff = now - time::Duration::seconds(s.event_retention.as_secs() as i64);
        let partitions_created = events::ensure_partitions(&mut c, now, cfg.partitions_ahead).await?;
        let partitions_dropped = events::drop_partitions_older_than(&mut c, cutoff).await?;
        let idempotency_pruned = idempotency::prune(&mut c, s.idempotency_retention).await?;
        let (challenges_pruned, links_pruned) = fc_store::links::prune(&mut c, crate::identity::LINK_GRACE_SECS).await?;
        Ok(Some(HousekeepingReport { partitions_created, partitions_dropped, idempotency_pruned, challenges_pruned, links_pruned }))
    }

    /// One re-push sweep under the `repush` lease: `None` when `push.repush_after_seconds` is 0 or another
    /// instance holds the lease. Wakes every enabled enrollment that has a usable token, is not queued already and
    /// has had a command waiting longer than `push.repush_after_seconds`, in batches of `push.batch`, each spread
    /// over a few seconds. A command that nobody answers is woken again by the next sweep, one interval later (the
    /// lease lasts one interval, so the instances together sweep at most once per interval).
    pub async fn repush_round(&self) -> Result<Option<RepushReport>> {
        self.repush_until(None).await
    }

    async fn repush_until(&self, mut stop: Option<&mut watch::Receiver<bool>>) -> Result<Option<RepushReport>> {
        let s = self.settings();
        if s.push_repush_after.is_zero() {
            return Ok(None);
        }
        let ttl = s.push_repush_after.max(REPUSH_MIN_INTERVAL);
        let holder = &self.inner.cfg.holder_id;
        let mut report = RepushReport::default();
        let mut after = String::new();
        loop {
            // Taking the lease again renews it, and tells us if another instance has taken over.
            {
                let mut c = self.inner.pool.acquire().await?;
                if !leases::try_acquire(&mut c, REPUSH_LEASE, holder, ttl).await? {
                    return Ok(if report.batches == 0 { None } else { Some(report) });
                }
            }
            let b = {
                let mut c = self.inner.pool.acquire().await?;
                push::enqueue_stale(&mut c, &after, s.push_repush_after, s.push_batch, REPUSH_SPREAD).await?
            };
            report.batches += 1;
            report.examined += b.examined;
            report.queued += b.queued;
            if b.queued > 0 {
                self.inner.push_wake.notify_one();
            }
            let Some(last) = b.last else { return Ok(Some(report)) };
            after = last;
            let pause = jitter(REPUSH_PAUSE);
            match stop.as_deref_mut() {
                Some(rx) => {
                    tokio::select! {
                        _ = tokio::time::sleep(pause) => {}
                        r = rx.changed() => if r.is_err() || *rx.borrow() { return Ok(Some(report)) },
                    }
                }
                None => tokio::time::sleep(pause).await,
            }
        }
    }

    /// Starts the notification listener, the last-seen flusher, the push worker, the housekeeping worker and the
    /// re-push sweeper.
    pub fn spawn_background(&self) -> Background {
        let (tx, rx) = watch::channel(false);
        let handles = vec![
            tokio::spawn(listener::run(self.clone(), rx.clone())),
            tokio::spawn(last_seen_loop(self.clone(), rx.clone())),
            tokio::spawn(push_loop(self.clone(), rx.clone())),
            tokio::spawn(housekeeping_loop(self.clone(), rx.clone())),
            tokio::spawn(repush_loop(self.clone(), rx)),
        ];
        Background { app: self.clone(), stop: tx, handles }
    }

    /// Starts only the notification listener (see [`App::spawn_background`], which includes it). For tools and tests
    /// that need instances to stay in step but must not run the workers.
    pub fn spawn_listener(&self) -> Background {
        let (tx, rx) = watch::channel(false);
        Background { app: self.clone(), stop: tx, handles: vec![tokio::spawn(listener::run(self.clone(), rx))] }
    }
}

/// The running workers. Dropping it does not stop them; call [`Background::shutdown`].
pub struct Background {
    app: App,
    stop: watch::Sender<bool>,
    handles: Vec<JoinHandle<()>>,
}

impl Background {
    /// Stops the workers (a push round in progress finishes), waits for them, then flushes last-seen once more. The
    /// listener stops too, so the certificate cache is out of use from then on.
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

/// Waits until `since` is `interval` ago, where `interval` is read from the settings snapshot and read again
/// whenever the settings change, so a new interval applies at once. Returns true when told to stop.
async fn wait_interval(app: &App, rx: &mut watch::Receiver<bool>, since: Instant, spread: bool, interval: impl Fn(&Settings) -> Duration) -> bool {
    let factor = if spread { 0.8 + 0.4 * unit() } else { 1.0 };
    let mut changed = app.inner.settings_version.subscribe();
    loop {
        if *rx.borrow() {
            return true;
        }
        changed.borrow_and_update();
        let want = interval(&app.inner.settings.load()).mul_f64(factor);
        let elapsed = since.elapsed();
        if elapsed >= want {
            return false;
        }
        tokio::select! {
            _ = tokio::time::sleep(want - elapsed) => {}
            _ = changed.changed() => {}
            r = rx.changed() => if r.is_err() || *rx.borrow() { return true },
        }
    }
}

async fn last_seen_loop(app: App, mut rx: watch::Receiver<bool>) {
    loop {
        let since = Instant::now();
        if wait_interval(&app, &mut rx, since, false, |s| s.last_seen_interval).await {
            break;
        }
        if let Err(e) = app.flush_last_seen().await {
            tracing::warn!(error = %e, "last-seen flush failed; will retry");
        }
    }
}

async fn push_loop(app: App, mut rx: watch::Receiver<bool>) {
    while !*rx.borrow() {
        let busy = match app.push_round().await {
            Ok(r) => r.claimed as i64 >= app.inner.settings.load().push_batch,
            Err(e) => {
                tracing::warn!(error = %e, "push round failed");
                false
            }
        };
        if busy {
            continue;
        }
        let poll = app.inner.settings.load().push_poll_interval;
        tokio::select! {
            _ = tokio::time::sleep(jitter(poll)) => {}
            _ = app.inner.push_wake.notified() => {}
            r = rx.changed() => if r.is_err() { break },
        }
    }
}

async fn housekeeping_loop(app: App, mut rx: watch::Receiver<bool>) {
    loop {
        match app.housekeeping_round().await {
            Ok(Some(r)) => tracing::info!(created = ?r.partitions_created, dropped = ?r.partitions_dropped, pruned = r.idempotency_pruned, challenges = r.challenges_pruned, links = r.links_pruned, "housekeeping"),
            Ok(None) => tracing::debug!("housekeeping lease held elsewhere"),
            // A lock timeout (a long transaction blocks partition DDL) lands here too: try again next round.
            Err(e) => tracing::warn!(error = %e, "housekeeping failed; will retry next round"),
        }
        let since = Instant::now();
        if wait_interval(&app, &mut rx, since, true, |s| s.housekeeping_interval).await {
            break;
        }
    }
}

async fn repush_loop(app: App, mut rx: watch::Receiver<bool>) {
    // The first sweep waits a little, at a different moment on each instance, so a restart of everything is not a
    // sweep from everything.
    let first = Duration::from_secs(5 + (unit() * 30.0) as u64);
    if wait_interval(&app, &mut rx, Instant::now(), false, move |_| first).await {
        return;
    }
    loop {
        let started = Instant::now();
        match app.repush_until(Some(&mut rx)).await {
            Ok(Some(r)) => tracing::info!(examined = r.examined, queued = r.queued, batches = r.batches, "re-push sweep"),
            Ok(None) => tracing::debug!("re-push sweep off, or its lease is held elsewhere"),
            Err(e) => tracing::warn!(error = %e, "re-push sweep failed; will retry next round"),
        }
        let every = |s: &Settings| if s.push_repush_after.is_zero() { REPUSH_MIN_INTERVAL } else { s.push_repush_after.max(REPUSH_MIN_INTERVAL) };
        if wait_interval(&app, &mut rx, started, false, every).await {
            break;
        }
    }
}
