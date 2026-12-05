//! Pacing of wake-ups against a database and a simulated population of devices that serves a fixed number of
//! requests a second. The clock is simulated (a step is 100 ms of "device time"), so nothing here depends on how fast
//! the machine is; the database is real, and so are the claims, leases and settlements.
//!
//! The tests share one table (`push_queue`) with each other, so each holds `LOCK` for its whole run and empties what it
//! used before and after.

use async_trait::async_trait;
use fc_app::ports::{PushOutcome, Pusher, SealError, Sealer, SystemClock};
use fc_app::{App, Config, DeviceEndpoint, Outcome as RequestOutcome, Refusal};
use fc_domain::{EnrollmentId, PushInfo};
use serde_json::json;
use sqlx::PgPool;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const STEP_MS: u64 = 100;

#[derive(Default)]
struct Sink {
    sent: Mutex<Vec<EnrollmentId>>,
}

impl Sink {
    fn take(&self) -> Vec<EnrollmentId> {
        std::mem::take(&mut *self.sent.lock().unwrap())
    }
}

#[async_trait]
impl Pusher for Sink {
    async fn push(&self, t: &[(EnrollmentId, PushInfo)]) -> Vec<PushOutcome> {
        self.sent.lock().unwrap().extend(t.iter().map(|(i, _)| i.clone()));
        vec![PushOutcome::Sent; t.len()]
    }
}

struct PlainSealer;

impl Sealer for PlainSealer {
    fn seal(&self, plain: &[u8]) -> Vec<u8> {
        plain.to_vec()
    }
    fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, SealError> {
        Ok(sealed.to_vec())
    }
}

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let pool = sqlx::postgres::PgPoolOptions::new().max_connections(10).connect(&url).await.unwrap();
    fc_store::migrate(&pool).await.unwrap();
    pool
}

async fn clean(pool: &PgPool) {
    // The settings are stored in the database the tests share: put back the ones these tests change.
    for sql in ["DELETE FROM push_queue", "DELETE FROM instances", "DELETE FROM enrollments WHERE id LIKE 'pace-%'", "DELETE FROM settings WHERE key IN ('push.adaptive', 'push.max_per_second')"] {
        sqlx::query(sql).execute(pool).await.unwrap();
    }
}

fn name(i: usize) -> String {
    format!("pace-{i:08}")
}

/// `n` enrollments that can be pushed, named `pace-00000000` and on.
async fn enrollments(pool: &PgPool, n: usize) {
    sqlx::query(
        "INSERT INTO enrollments (id, kind, enabled, topic, push_token, push_magic, model, os_version, os_num, platform)
         SELECT 'pace-' || lpad(i::text, 8, '0'), 'device', true, 'com.apple.mgmt.test', '\\x0102', 'magic', 'Mac14,2', '14.0', 14000000, 'macOS'
         FROM generate_series(0, $1 - 1) i ON CONFLICT DO NOTHING",
    )
    .bind(n as i64)
    .execute(pool)
    .await
    .unwrap();
}

fn app_with(pool: &PgPool, sink: Arc<Sink>, holder: &str) -> App {
    App::new(pool.clone(), sink, Arc::new(SystemClock), Arc::new(PlainSealer), Config { holder_id: holder.into(), ..Config::default() })
}

#[derive(Debug, Default)]
struct Outcome {
    /// Simulated seconds until every device had reported.
    seconds: f64,
    wakes: usize,
    distinct: usize,
    served: u64,
    refused: u64,
    /// Served requests a second over the middle half of the run.
    middle_rate: f64,
    /// Seconds from a wake-up being sent to the device's report being served: median and 95th percentile.
    p50: f64,
    p95: f64,
    cuts: u64,
}

impl Outcome {
    fn refused_share(&self) -> f64 {
        self.refused as f64 / (self.served + self.refused) as f64
    }
}

/// Queues `devices` wake-ups at once, `waves` times (a minute of quiet between waves, on the same instance), and plays
/// the devices against `app`: each is woken, polls 0.5 to 2 s later and reports 0.3 s after that; the population serves
/// `capacity` requests a second and refuses the rest, and a refused device tries again after `Retry-After` (2 to 8 s, or
/// the old 15 to 45 s). Returns what each wave did.
async fn simulate(pool: &PgPool, devices: usize, capacity: usize, adaptive: bool, short_retry: bool, waves: usize) -> Vec<Outcome> {
    let sink = Arc::new(Sink::default());
    let app = app_with(pool, sink.clone(), "sim");
    app.reload_settings().await.unwrap();
    app.update_settings(&[("push.adaptive".into(), json!(adaptive))], "test").await.unwrap();
    let per_step = capacity * STEP_MS as usize / 1000;
    let mut rng = 12_345u64;
    let mut step = 0u64;
    let mut outcomes = Vec::new();
    for _ in 0..waves {
        sqlx::query("DELETE FROM push_queue").execute(pool).await.unwrap();
        sqlx::query("INSERT INTO push_queue (enrollment_id, not_before) SELECT id, now() FROM enrollments WHERE id LIKE 'pace-%'").execute(pool).await.unwrap();
        let mut events: BinaryHeap<Reverse<(u64, u32, u8)>> = BinaryHeap::new();
        let mut woke = vec![u64::MAX; devices];
        let mut out = Outcome::default();
        let (mut done, mut served_per_step) = (0usize, Vec::new());
        let mut rtts = Vec::new();
        let start = step;
        while done < devices {
            step += 1;
            assert!(step - start < 200_000, "the simulation did not finish: {done} of {devices} devices reported");
            let now = Duration::from_millis(step * STEP_MS);
            let mut served_now = 0usize;
            while let Some(&Reverse((at, dev, kind))) = events.peek() {
                if at > step {
                    break;
                }
                events.pop();
                if served_now < per_step {
                    served_now += 1;
                    out.served += 1;
                    app.metrics().device_request(DeviceEndpoint::Command, RequestOutcome::Ok, Duration::from_millis(5));
                    if kind == 0 {
                        app.pacing_seen_at(&name(dev as usize), now);
                        events.push(Reverse((step + 3, dev, 1)));
                    } else {
                        done += 1;
                        rtts.push((step - woke[dev as usize]) as f64 * STEP_MS as f64 / 1000.0);
                    }
                } else {
                    out.refused += 1;
                    app.metrics().device_refused(DeviceEndpoint::Command, Refusal::InFlight);
                    rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    let r = (rng >> 33) % 1000;
                    let wait_ms = if short_retry { 2000 + r * 6 } else { 15_000 + r * 30 };
                    events.push(Reverse((step + wait_ms / STEP_MS, dev, kind)));
                }
            }
            served_per_step.push(served_now);
            app.push_paced_round_at(now).await.unwrap();
            for id in sink.take() {
                let dev: usize = id.as_str().strip_prefix("pace-").unwrap().parse().unwrap();
                out.wakes += 1;
                if woke[dev] == u64::MAX {
                    out.distinct += 1;
                }
                woke[dev] = step;
                events.push(Reverse((step + 5 + (dev as u64 * 37) % 16, dev as u32, 0)));
            }
        }
        out.seconds = (step - start) as f64 * STEP_MS as f64 / 1000.0;
        let (lo, hi) = (served_per_step.len() / 4, served_per_step.len() * 3 / 4);
        out.middle_rate = served_per_step[lo..hi].iter().sum::<usize>() as f64 / ((hi - lo) as f64 * STEP_MS as f64 / 1000.0);
        rtts.sort_by(f64::total_cmp);
        out.p50 = rtts[rtts.len() / 2];
        out.p95 = rtts[rtts.len() * 95 / 100];
        let text = app.render_metrics();
        out.cuts = text.lines().filter(|l| l.starts_with("fleetcore_push_rate_decreases_total{")).filter_map(|l| l.rsplit(' ').next()?.parse::<u64>().ok()).sum();
        let queued: i64 = sqlx::query_scalar("SELECT count(*) FROM push_queue").fetch_one(pool).await.unwrap();
        assert_eq!(queued, 0, "every wake-up must have been sent");
        outcomes.push(out);
        step += 600;
    }
    outcomes
}

#[tokio::test(flavor = "multi_thread")]
async fn pacing_converges_near_capacity_and_beats_sending_everything_at_once() {
    let _lock = LOCK.lock().await;
    let pool = pool().await;
    clean(&pool).await;
    let (devices, capacity) = (40_000usize, 3_000usize);
    enrollments(&pool, devices).await;
    let ideal = (devices * 2) as f64 / capacity as f64;

    let paced_waves = simulate(&pool, devices, capacity, true, true, 2).await;
    let (paced, second) = (&paced_waves[0], &paced_waves[1]);
    let unpaced = simulate(&pool, devices, capacity, false, true, 1).await.remove(0);
    let before = simulate(&pool, devices, capacity, false, false, 1).await.remove(0);
    println!("capacity {capacity} requests/s, {devices} devices, two requests each: ideal {ideal:.0} s");
    println!("paced, first wave (adaptive window, 2-8 s Retry-After):   {paced:#?}");
    println!("paced share refused {:.3}", paced.refused_share());
    println!("paced, second wave a minute later, same instance:         {second:#?}");
    println!("second wave share refused {:.3}", second.refused_share());
    println!("unpaced (2-8 s Retry-After):                  {unpaced:#?}");
    println!("unpaced share refused {:.3}", unpaced.refused_share());
    println!("unpaced, old 15-45 s Retry-After:             {before:#?}");
    println!("before share refused {:.3}", before.refused_share());

    assert_eq!((paced.wakes, paced.distinct), (devices, devices), "every wake-up is sent, once");
    assert!(paced.refused_share() < 0.2, "refusals must stay a small share: {:.3}", paced.refused_share());
    assert!(paced.refused_share() < unpaced.refused_share() / 2.0);
    assert!(paced.seconds < ideal * 1.6, "{} s against an ideal of {ideal:.0} s", paced.seconds);
    assert!(paced.middle_rate > 0.75 * capacity as f64 && paced.middle_rate <= capacity as f64, "{}", paced.middle_rate);
    assert!(paced.p95 < 20.0, "{}", paced.p95);
    // The second wave starts from what the first one learned: fewer refusals, faster, nothing lost.
    assert_eq!((second.wakes, second.distinct), (devices, devices));
    assert!(second.refused_share() < paced.refused_share() + 0.02, "{:.3} against {:.3}", second.refused_share(), paced.refused_share());
    assert!(second.seconds < ideal * 1.6 && second.p95 < 20.0);

    assert_eq!(unpaced.distinct, devices);
    assert!(unpaced.refused_share() > 0.3, "{:.3}", unpaced.refused_share());
    assert!(unpaced.p95 > 1.3 * paced.p95, "{} against {}", unpaced.p95, paced.p95);
    assert!(before.p95 > 1.5 * paced.p95, "{} against {}", before.p95, paced.p95);
    clean(&pool).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_small_command_goes_out_at_once_and_a_big_one_does_not_block_a_later_small_one() {
    let _lock = LOCK.lock().await;
    let pool = pool().await;
    clean(&pool).await;
    enrollments(&pool, 5_020).await;
    // 5,000 wake-ups queued a minute ago, oldest first by index, and 20 queued now.
    sqlx::query("INSERT INTO push_queue (enrollment_id, not_before) SELECT 'pace-' || lpad(i::text, 8, '0'), now() - interval '1 minute' + i * interval '1 millisecond' FROM generate_series(0, 4999) i")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO push_queue (enrollment_id, not_before) SELECT 'pace-' || lpad(i::text, 8, '0'), now() FROM generate_series(5000, 5019) i").execute(&pool).await.unwrap();
    let sink = Arc::new(Sink::default());
    let app = app_with(&pool, sink.clone(), "fair");
    app.reload_settings().await.unwrap();
    app.update_settings(&[("push.max_per_second".into(), json!(400))], "test").await.unwrap();
    let (round, _) = app.push_paced_round_at(Duration::from_millis(100)).await.unwrap();
    let sent: Vec<usize> = sink.take().iter().map(|i| i.as_str().strip_prefix("pace-").unwrap().parse().unwrap()).collect();
    // The ceiling's burst is half a second of 400 a second: 200 wake-ups, three quarters oldest first.
    assert_eq!((round.claimed, round.sent, sent.len()), (200, 200, 200));
    assert!((0..150).all(|i| sent.contains(&i)), "the oldest 150 go first");
    assert!((5000..5020).all(|i| sent.contains(&i)), "the new small command is not behind the big one");
    let mut unique = sent.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), 200);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM push_queue").fetch_one(&pool).await.unwrap();
    assert_eq!(left, 5020 - 200, "what was not sent stays queued");
    clean(&pool).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_instances_stay_within_the_cluster_ceiling_and_hold_no_lease_they_are_not_sending() {
    let _lock = LOCK.lock().await;
    let pool = pool().await;
    clean(&pool).await;
    enrollments(&pool, 3_000).await;
    sqlx::query("INSERT INTO push_queue (enrollment_id, not_before) SELECT id, now() FROM enrollments WHERE id LIKE 'pace-%'").execute(&pool).await.unwrap();
    let (sa, sb) = (Arc::new(Sink::default()), Arc::new(Sink::default()));
    let (a, b) = (app_with(&pool, sa.clone(), "ha-a"), app_with(&pool, sb.clone(), "ha-b"));
    a.reload_settings().await.unwrap();
    b.reload_settings().await.unwrap();
    a.update_settings(&[("push.max_per_second".into(), json!(200))], "test").await.unwrap();
    b.reload_settings().await.unwrap();
    assert_eq!(a.push_heartbeat().await.unwrap(), 1);
    assert_eq!(b.push_heartbeat().await.unwrap(), 2);
    assert_eq!(a.push_heartbeat().await.unwrap(), 2, "each counts the other");

    let mut sent = [0usize; 2];
    for step in 1..=100u64 {
        let now = Duration::from_millis(step * STEP_MS);
        for (k, (app, sink)) in [(&a, &sa), (&b, &sb)].into_iter().enumerate() {
            let (round, _) = app.push_paced_round_at(now).await.unwrap();
            let ids = sink.take();
            assert_eq!(round.claimed, ids.len(), "everything an instance claims, it sends in that round");
            assert!(round.claimed <= 50, "one round never takes more than half a second of its share: {}", round.claimed);
            sent[k] += ids.len();
            for id in &ids {
                app.pacing_seen_at(id.as_str(), now);
            }
            let leased: i64 = sqlx::query_scalar("SELECT count(*) FROM push_queue WHERE not_before > now()").fetch_one(&pool).await.unwrap();
            assert_eq!(leased, 0, "no wake-up is left claimed and unsent");
        }
    }
    let total = sent[0] + sent[1];
    // Ten simulated seconds at 200 a second for the cluster, plus each instance's first half second of burst.
    assert!((1_900..=2_100).contains(&total), "{sent:?}");
    assert!(sent[0] > 800 && sent[1] > 800, "the instances share the queue and the ceiling: {sent:?}");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM push_queue").fetch_one(&pool).await.unwrap();
    assert_eq!(left as usize, 3_000 - total);
    clean(&pool).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hundred_wake_ups_are_not_throttled_and_a_stopped_instance_leaves_the_count() {
    let _lock = LOCK.lock().await;
    let pool = pool().await;
    clean(&pool).await;
    enrollments(&pool, 100).await;
    sqlx::query("INSERT INTO push_queue (enrollment_id, not_before) SELECT id, now() FROM enrollments WHERE id LIKE 'pace-%'").execute(&pool).await.unwrap();
    let sink = Arc::new(Sink::default());
    let app = app_with(&pool, sink.clone(), "small");
    app.reload_settings().await.unwrap();
    let (round, _) = app.push_paced_round_at(Duration::from_millis(100)).await.unwrap();
    assert_eq!((round.claimed, round.sent), (100, 100), "a command to a hundred devices goes out in one round");
    assert!(app.waking(), "the wake-ups are outstanding until the devices are seen");
    for id in sink.take() {
        app.pacing_seen_at(id.as_str(), Duration::from_millis(900));
    }
    assert!(!app.waking());
    let other = app_with(&pool, Arc::new(Sink::default()), "small-other");
    other.reload_settings().await.unwrap();
    assert_eq!(app.push_heartbeat().await.unwrap(), 1);
    assert_eq!(other.push_heartbeat().await.unwrap(), 2);
    let mut c = pool.acquire().await.unwrap();
    fc_store::instances::leave(&mut c, "small-other").await.unwrap();
    drop(c);
    assert_eq!(app.push_heartbeat().await.unwrap(), 1);
    clean(&pool).await;
}
