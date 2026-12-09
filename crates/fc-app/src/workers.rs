use crate::ports::PushOutcome;
use crate::rules::{push_backoff, push_decision, PushDecision};
use crate::settings::Settings;
use crate::{listener, App, Result};
use fc_domain::EnrollmentId;
use crate::pacing::{Pace, Signals, BEAT_LIVE};
use fc_store::{events, idempotency, instances, leases, push};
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
/// After being woken for new wake-ups the push worker waits this long, so a stream of them is sent in batches.
const PUSH_COALESCE: Duration = Duration::from_millis(50);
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
    /// ACME rows deleted: used nonces, expired grants, finished or expired orders, accounts with no order.
    pub acme_nonces_pruned: u64,
    pub acme_grants_pruned: u64,
    pub acme_orders_pruned: u64,
    pub acme_accounts_pruned: u64,
    /// Account-driven enrollment grants deleted (expired or revoked more than a day ago).
    pub account_grants_pruned: u64,
    /// Finished reconcile jobs and the declaration bodies of deleted blueprints deleted.
    pub reconcile_jobs_pruned: u64,
    pub declaration_bodies_pruned: u64,
    /// Finished workflows deleted, and license rows taken back more than a week ago.
    pub workflows_pruned: u64,
    pub licenses_pruned: u64,
}

/// ACME rows are deleted this many at a time, so a pass over a million dead orders is many short statements and never one
/// long lock; a pass stops after [`PRUNE_BATCHES`] of them and the next housekeeping round goes on.
const PRUNE_BATCH: i64 = 5_000;
const PRUNE_BATCHES: usize = 100;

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
    /// Claims due wake-ups, pushes them and settles each, as fast as they are due, up to `push.batch`: no pacing
    /// (see [`App::push_paced_round_at`], which the push worker uses). Safe to run on many instances at once: a claimed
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
        Ok(self.push_claimed(&s, s.push_batch, 0).await?.0)
    }

    /// One paced round of the push worker at `now` (time on the pacing clock: [`App::pacing_now`] in production, a
    /// simulated clock in a test). It reads what the device path has seen, adapts the window (see `pacing.rs`), works out
    /// how many wake-ups may go out now (the window's room, at most `push.batch`, and this instance's share of
    /// `push.max_per_second`), claims **only that many**, sends them and records them as outstanding. Wake-ups that are
    /// not claimed stay in `push_queue` for any instance. Returns the round and whether to come back after a tick
    /// (`Pace::Held`), straight away (`Pace::More`, as many as were allowed were claimed) or after the poll interval (`Pace::Drained`).
    pub async fn push_paced_round_at(&self, now: Duration) -> Result<(PushRound, Pace)> {
        let s = self.settings();
        if !s.push_enabled() {
            return Ok((PushRound::default(), Pace::Drained));
        }
        let m = &self.inner.metrics;
        let pacing = &self.inner.pacing;
        let ceiling = (s.push_max_per_second > 0).then(|| s.push_max_per_second as f64 / f64::from(pacing.instances()));
        let cap = s.push_batch.max(1) as usize;
        let allowed = {
            m.health.set_slow_after(s.device_db_wait);
            let (refused, served, acquires, slow) = m.health.take();
            let pool = &self.inner.pool;
            let pool_max = pool.options().get_max_connections();
            let signals = Signals { refused, served, acquires, slow, saturated: pool.num_idle() == 0 && pool.size() >= pool_max, in_flight: m.in_flight_now(), pool_max };
            let mut p = pacing.lock();
            let n = if s.push_adaptive {
                if let Some(reason) = p.tick(now, &signals) {
                    m.push_window_cut(reason);
                    tracing::info!(reason = reason.as_str(), window = p.window() as u64, "wake-up window cut");
                }
                p.allowance(now, ceiling, cap)
            } else {
                p.allowance_unwindowed(now, ceiling, cap)
            };
            pacing.publish(&p);
            n
        };
        if allowed == 0 {
            return Ok((PushRound::default(), Pace::Held));
        }
        let young = allowed / 4;
        let (round, sent) = self.push_claimed(&s, (allowed - young) as i64, young as i64).await?;
        {
            let mut p = pacing.lock();
            if s.push_adaptive {
                p.sent(now, sent.iter().map(EnrollmentId::as_str));
            } else {
                p.spend(sent.len());
            }
            pacing.publish(&p);
        }
        Ok((round, if round.claimed >= allowed { Pace::More } else { Pace::Drained }))
    }

    /// The clock the push worker's pacing runs on.
    pub fn pacing_now(&self) -> Duration {
        self.inner.pacing.now()
    }

    /// Tells the pacing that the device `id` was seen at `now` on the pacing clock: its wake-up has been answered. The
    /// request path does this itself, on the real clock; a test with a simulated clock calls it.
    pub fn pacing_seen_at(&self, id: &str, now: Duration) {
        self.inner.pacing.seen(id, now);
    }

    /// Whether this instance has sent wake-ups that no device has answered yet: devices that come back now are
    /// probably the ones it woke.
    pub fn waking(&self) -> bool {
        self.inner.pacing.waking()
    }

    /// Says this instance is running and learns how many are (rows in `instances` no older than 15 s), which divides
    /// `push.max_per_second`. The push worker does it every five seconds.
    pub async fn push_heartbeat(&self) -> Result<u32> {
        let mut c = self.acquire().await?;
        let live = instances::heartbeat(&mut c, &self.inner.cfg.holder_id, BEAT_LIVE).await?;
        let live = live.clamp(1, 100_000) as u32;
        self.inner.pacing.set_instances(live);
        Ok(live)
    }

    /// Claims `oldest` due wake-ups oldest first and `youngest` more newest first, pushes and settles them. Returns the
    /// round and the wake-ups that were sent.
    async fn push_claimed(&self, s: &Settings, oldest: i64, youngest: i64) -> Result<(PushRound, Vec<EnrollmentId>)> {
        let (claimed, info) = {
            let mut c = self.acquire().await?;
            let claimed = if youngest > 0 { push::claim_pushes_fair(&mut c, oldest, youngest, s.push_lease).await? } else { push::claim_pushes(&mut c, oldest, s.push_lease).await? };
            if claimed.is_empty() {
                return Ok((PushRound::default(), Vec::new()));
            }
            let ids: Vec<EnrollmentId> = claimed.iter().map(|c| c.id.clone()).collect();
            let info = push::push_info(&mut c, &ids).await?;
            (claimed, info)
        };
        let mut sent_ids: Vec<EnrollmentId> = Vec::new();
        let mut round = PushRound { claimed: claimed.len(), ..Default::default() };
        let attempts: HashMap<&EnrollmentId, i32> = claimed.iter().map(|c| (&c.id, c.attempts)).collect();
        let have: HashSet<&EnrollmentId> = info.iter().map(|(i, _)| i).collect();
        let mut done: Vec<EnrollmentId> = claimed.iter().filter(|c| !have.contains(&c.id)).map(|c| c.id.clone()).collect();
        round.dropped += done.len();
        let mut refused: Vec<(EnrollmentId, Vec<u8>)> = Vec::new();
        let mut retry: Vec<(EnrollmentId, Duration)> = Vec::new();

        let apns_started = std::time::Instant::now();
        let outcomes = if info.is_empty() { Vec::new() } else { self.inner.pusher.push(&info).await };
        if !info.is_empty() {
            self.inner.metrics.apns_took(apns_started.elapsed());
        }
        for (i, (id, target)) in info.iter().enumerate() {
            let outcome = outcomes.get(i).cloned().unwrap_or_else(|| PushOutcome::Failed("pusher gave no answer".into()));
            let tried = attempts.get(id).copied().unwrap_or(1);
            match push_decision(&outcome, (tried - 1).max(0) as u32, s.push_max_attempts as u32) {
                PushDecision::Complete => {
                    round.sent += 1;
                    sent_ids.push(id.clone());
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
        let mut tx = self.begin().await?;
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
        let m = &self.inner.metrics;
        m.wakeups("sent", round.sent);
        m.wakeups("invalid", round.invalid);
        m.wakeups("retrying", round.retrying);
        m.wakeups("dropped", round.dropped);
        Ok((round, sent_ids))
    }

    /// One housekeeping pass under the `housekeeping` lease: `None` when another instance holds it.
    pub async fn housekeeping_round(&self) -> Result<Option<HousekeepingReport>> {
        let cfg = &self.inner.cfg;
        let s = self.settings();
        let mut c = self.acquire().await?;
        if !leases::try_acquire(&mut c, HOUSEKEEPING_LEASE, &cfg.holder_id, cfg.housekeeping_lease_ttl).await? {
            return Ok(None);
        }
        let now: OffsetDateTime = self.inner.clock.now();
        let cutoff = now - time::Duration::seconds(s.event_retention.as_secs() as i64);
        let partitions_created = events::ensure_partitions(&mut c, now, cfg.partitions_ahead).await?;
        let partitions_dropped = events::drop_partitions_older_than(&mut c, cutoff).await?;
        let idempotency_pruned = idempotency::prune(&mut c, s.idempotency_retention).await?;
        let (challenges_pruned, links_pruned) = fc_store::links::prune(&mut c, crate::identity::LINK_GRACE_SECS).await?;
        let retention = s.get_i64("acme.retention_seconds").unwrap_or(86_400) as f64;
        let mut acme = fc_store::acme::Pruned::default();
        for _ in 0..PRUNE_BATCHES {
            let p = fc_store::acme::prune(&mut c, retention, PRUNE_BATCH).await?;
            acme = fc_store::acme::Pruned { nonces: acme.nonces + p.nonces, grants: acme.grants + p.grants, orders: acme.orders + p.orders, accounts: acme.accounts + p.accounts };
            if [p.nonces, p.grants, p.orders, p.accounts].iter().all(|n| (*n as i64) < PRUNE_BATCH) {
                break;
            }
        }
        let m = &self.inner.metrics;
        m.acme_pruned("nonces", acme.nonces);
        m.acme_pruned("grants", acme.grants);
        m.acme_pruned("orders", acme.orders);
        m.acme_pruned("accounts", acme.accounts);
        let mut account_grants_pruned = 0;
        for _ in 0..PRUNE_BATCHES {
            let n = fc_store::account::prune(&mut c, crate::identity::LINK_GRACE_SECS, PRUNE_BATCH).await?;
            account_grants_pruned += n;
            if (n as i64) < PRUNE_BATCH {
                break;
            }
        }
        let mut reconcile_jobs_pruned = 0;
        let job_keep = Duration::from_secs(s.get_i64("desired.job_retention_seconds").unwrap_or(604_800).max(60) as u64);
        for _ in 0..PRUNE_BATCHES {
            let n = fc_store::desired::prune_jobs(&mut c, job_keep, PRUNE_BATCH).await?;
            reconcile_jobs_pruned += n;
            if (n as i64) < PRUNE_BATCH {
                break;
            }
        }
        let mut declaration_bodies_pruned = 0;
        let body_keep = Duration::from_secs(s.get_i64("desired.body_retention_seconds").unwrap_or(604_800).max(3600) as u64);
        for _ in 0..PRUNE_BATCHES {
            let n = fc_store::desired::prune_bodies(&mut c, body_keep, PRUNE_BATCH).await?;
            declaration_bodies_pruned += n;
            if (n as i64) < PRUNE_BATCH {
                break;
            }
        }
        let mut workflows_pruned = 0;
        for _ in 0..PRUNE_BATCHES {
            let n = self.prune_workflows(&mut c, PRUNE_BATCH).await?;
            workflows_pruned += n;
            if (n as i64) < PRUNE_BATCH {
                break;
            }
        }
        // License rows that were taken back and are no longer wanted are kept a week for people to read, then forgotten.
        let mut licenses_pruned = 0;
        for _ in 0..PRUNE_BATCHES {
            let n = fc_store::vpp::prune_revoked(&mut c, Duration::from_secs(7 * 86_400), PRUNE_BATCH).await?;
            licenses_pruned += n;
            if (n as i64) < PRUNE_BATCH {
                break;
            }
        }
        Ok(Some(HousekeepingReport {
            workflows_pruned,
            licenses_pruned,
            partitions_created,
            partitions_dropped,
            idempotency_pruned,
            challenges_pruned,
            links_pruned,
            acme_nonces_pruned: acme.nonces,
            acme_grants_pruned: acme.grants,
            acme_orders_pruned: acme.orders,
            acme_accounts_pruned: acme.accounts,
            account_grants_pruned,
            reconcile_jobs_pruned,
            declaration_bodies_pruned,
        }))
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
                let mut c = self.acquire().await?;
                if !leases::try_acquire(&mut c, REPUSH_LEASE, holder, ttl).await? {
                    return Ok(if report.batches == 0 { None } else { Some(report) });
                }
            }
            let b = {
                let mut c = self.acquire().await?;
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

    /// Starts the notification listener, the last-seen flusher, the push worker, the housekeeping worker, the
    /// metrics sampler, the re-push sweeper and the Apple Business sync worker.
    pub fn spawn_background(&self) -> Background {
        let (tx, rx) = watch::channel(false);
        let app = self.for_background();
        let handles = vec![
            supervise("listener", &app, &rx, listener::run),
            supervise("last-seen", &app, &rx, last_seen_loop),
            supervise("push", &app, &rx, push_loop),
            supervise("housekeeping", &app, &rx, housekeeping_loop),
            supervise("sampler", &app, &rx, sampler_loop),
            supervise("event-notifier", &app, &rx, event_notifier),
            supervise("apple-business", &app, &rx, crate::ade::ade_loop),
            supervise("catalog", &app, &rx, crate::catalog::catalog_loop),
            supervise("reconcile-jobs", &app, &rx, crate::desired::reconcile_job_loop),
            supervise("reconcile-dirty", &app, &rx, crate::desired::reconcile_dirty_loop),
            supervise("group-recompute", &app, &rx, crate::groups::group_recompute_loop),
            supervise("compliance", &app, &rx, crate::compliance::compliance_loop),
            supervise("workflows", &app, &rx, crate::workflows::workflow_loop),
            supervise("apps-licenses", &app, &rx, crate::apps::apps_license_loop),
            supervise("apps-events", &app, &rx, crate::apps::apps_event_loop),
            supervise("apps-sync", &app, &rx, crate::apps::apps_sync_loop),
            supervise("repush", &app, &rx, repush_loop),
            supervise("inventory", &app, &rx, crate::inventory::inventory_loop),
        ];
        Background { app: self.clone(), stop: tx, handles }
    }

    /// Starts only the notification listener (see [`App::spawn_background`], which includes it). For tools and tests
    /// that need instances to stay in step but must not run the workers.
    pub fn spawn_listener(&self) -> Background {
        let (tx, rx) = watch::channel(false);
        let app = self.for_background();
        Background { app: self.clone(), stop: tx, handles: vec![supervise("listener", &app, &rx, listener::run), supervise("event-notifier", &app, &rx, event_notifier)] }
    }
}

/// Runs a worker loop and starts it again if it panics, so a bug met once (on data a failover left half written, say)
/// does not leave the process without, for example, its push worker until someone restarts it. A loop that returns
/// has been told to stop. Every loop already survives a database error on its own (it logs and tries again on its
/// schedule); this is for what it does not expect.
fn supervise<F, Fut>(name: &'static str, app: &App, stop: &watch::Receiver<bool>, run: F) -> JoinHandle<()>
where
    F: Fn(App, watch::Receiver<bool>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (app, stop) = (app.clone(), stop.clone());
    tokio::spawn(async move {
        loop {
            match tokio::spawn(run(app.clone(), stop.clone())).await {
                Ok(()) => break,
                Err(e) if e.is_panic() && !*stop.borrow() => {
                    tracing::error!(worker = name, "a background worker panicked; starting it again in a second");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                Err(_) => break,
            }
        }
    })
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
        if let Err(e) = self.app.flush_sent().await {
            tracing::warn!(error = %e, "final sent-at flush failed");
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
        if let Err(e) = app.flush_sent().await {
            tracing::warn!(error = %e, "sent-at flush failed; will retry");
        }
        if let Err(e) = app.roll_up_link_uses().await {
            tracing::warn!(error = %e, "enrollment link use roll-up failed; will retry");
        }
    }
}

impl App {
    /// Folds the uses that enrollment links with large limits counted in rows of their own into the links' counters
    /// (see `fc_store::links::roll_up_uses`). Cheap when there is nothing to fold. Returns how many it folded.
    pub async fn roll_up_link_uses(&self) -> Result<u64> {
        let mut c = self.acquire().await?;
        let mut total = 0;
        loop {
            let n = fc_store::links::roll_up_uses(&mut c).await?;
            total += n;
            if n < 100_000 {
                return Ok(total);
            }
        }
    }
}

/// How long the push worker waits between rounds while wake-ups are held back or more are waiting.
const PACE_TICK: Duration = Duration::from_millis(100);

async fn push_loop(app: App, mut rx: watch::Receiver<bool>) {
    while !*rx.borrow() {
        if app.inner.pacing.beat_due() {
            if let Err(e) = app.push_heartbeat().await {
                tracing::warn!(error = %e, "instance heartbeat failed; keeping the last count of instances");
            }
        }
        let (batch, paced) = {
            let s = app.inner.settings.load();
            (s.push_batch, s.push_adaptive || s.push_max_per_second > 0)
        };
        let pace = if paced {
            match app.push_paced_round_at(app.pacing_now()).await {
                Ok((_, pace)) => pace,
                Err(e) => {
                    tracing::warn!(error = %e, "push round failed");
                    Pace::Drained
                }
            }
        } else {
            match app.push_round().await {
                Ok(r) if r.claimed as i64 >= batch => Pace::More,
                Ok(_) => Pace::Drained,
                Err(e) => {
                    tracing::warn!(error = %e, "push round failed");
                    Pace::Drained
                }
            }
        };
        match pace {
            Pace::More => continue,
            Pace::Held => {
                tokio::select! {
                    _ = tokio::time::sleep(PACE_TICK) => {}
                    r = rx.changed() => if r.is_err() { break },
                }
                continue;
            }
            Pace::Drained => {}
        }
        let poll = app.inner.settings.load().push_poll_interval;
        let woken = tokio::select! {
            _ = tokio::time::sleep(jitter(poll)) => false,
            _ = app.inner.push_wake.notified() => true,
            r = rx.changed() => if r.is_err() { break } else { false },
        };
        if woken {
            // Commands queued one by one wake this worker one by one; waiting a moment makes one round, one claim and one
            // settlement (two commits) cover all of them instead of two commits each.
            tokio::time::sleep(PUSH_COALESCE).await;
        }
    }
    // The others take this instance's share of push.max_per_second at their next heartbeat, not after the live window.
    if let Ok(mut c) = app.acquire().await {
        let _ = instances::leave(&mut c, &app.inner.cfg.holder_id).await;
    }
}

async fn housekeeping_loop(app: App, mut rx: watch::Receiver<bool>) {
    loop {
        match app.housekeeping_round().await {
            Ok(Some(r)) => tracing::info!(created = ?r.partitions_created, dropped = ?r.partitions_dropped, pruned = r.idempotency_pruned, challenges = r.challenges_pruned, links = r.links_pruned, acme_orders = r.acme_orders_pruned, acme_accounts = r.acme_accounts_pruned, "housekeeping"),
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

/// How long events written by this instance are held before the readers are told, so one notification covers every
/// shard written in the meantime (each announcement is a commit of its own, which costs a flush of the log). A reader that wakes before its event is visible re-reads soon after (see the event
/// stream), so this only has to be short.
const EVENT_NOTIFY_COALESCE: Duration = Duration::from_millis(100);

impl App {
    /// Tells the readers of every shard written since the last call that there is something to read, in one statement
    /// (Postgres delivers it to every instance's listener, this one included, which wakes its open streams). Returns
    /// how many shards it announced. If it cannot, the shards stay marked for the next call.
    pub async fn notify_events(&self) -> Result<usize> {
        let mask = self.inner.dirty_shards.swap(0, std::sync::atomic::Ordering::AcqRel);
        if mask == 0 {
            return Ok(0);
        }
        let shards: Vec<i16> = (0..64i16).filter(|s| mask & (1u64 << s) != 0).collect();
        let sent = async {
            let mut c = self.acquire().await?;
            fc_store::events::notify_shards(&mut c, &shards).await?;
            Ok::<_, crate::AppError>(())
        }
        .await;
        match sent {
            Ok(()) => Ok(shards.len()),
            Err(e) => {
                self.inner.dirty_shards.fetch_or(mask, std::sync::atomic::Ordering::AcqRel);
                Err(e)
            }
        }
    }
}

/// Announces new events to the readers, at most once every [`EVENT_NOTIFY_COALESCE`].
async fn event_notifier(app: App, mut rx: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            _ = app.inner.events_written.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            r = rx.changed() => if r.is_err() || *rx.borrow() { break },
        }
        tokio::time::sleep(EVENT_NOTIFY_COALESCE).await;
        if let Err(e) = app.notify_events().await {
            tracing::warn!(error = %e, "could not announce new events; readers see them at their next poll");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    // Whatever was written just before stopping.
    let _ = app.notify_events().await;
}

/// Reads the shared state the metrics describe (queues, event lag) every `metrics.sample_seconds`, on every instance.
async fn sampler_loop(app: App, mut rx: watch::Receiver<bool>) {
    loop {
        if let Err(e) = app.sample_metrics().await {
            app.inner.metrics.sampler_failed();
            tracing::warn!(error = %e, "metrics sampling failed; the gauges keep their last values");
        }
        if wait_interval(&app, &mut rx, Instant::now(), false, |s| s.metrics_sample).await {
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
