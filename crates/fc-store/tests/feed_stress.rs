//! The event feed under concurrent writers: delivery must be exact, in order, once, and complete, per shard.
//!
//! Ignored by default: it wants a database of its own whose transaction ids are about to pass ten million, and it runs
//! for half a minute. `scripts/feed-stress.sh` makes that cluster (a primary with a synchronous standby) and runs it.
//!
//! Writers append events in transactions that commit after random pauses; some obtain their transaction id and write
//! much later, some hold the id for a long time, some write inside a savepoint. Readers page through all 64 shards the
//! way the stream loop does (state, cursor check, read), on a small pool so that acquiring a connection often times out
//! (the "database is unavailable, trying again" path), and sometimes restart from the last cursor they received, with
//! or without its timeline. At the end each shard's delivery is compared with what the table holds.

mod common;
use common::*;
use fc_domain::event::EVENT_SHARDS;
use fc_domain::{Event, EventKind};
use fc_store::events as ev;
use sqlx::postgres::PgPoolOptions;
use sqlx::Row;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// xorshift64*: enough randomness for a test, no dependency.
struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn ms(&mut self, lo: u64, hi: u64) -> Duration {
        Duration::from_millis(lo + self.below(hi - lo + 1))
    }
}

fn event(run: &str, rng: &mut Rng) -> Event {
    Event {
        kind: EventKind::Idle,
        enrollment_id: id(&format!("{run}-{}", rng.below(5000))),
        payload: serde_json::json!({ "n": rng.next() % 1000 }),
        raw: None,
    }
}

async fn writer(pool: sqlx::PgPool, run: String, seed: u64, until: Instant, committed: Arc<AtomicU64>) {
    let mut rng = Rng::new(seed);
    while Instant::now() < until {
        let Ok(mut tx) = pool.begin().await else { continue };
        let n = 1 + rng.below(3);
        let mode = rng.below(100);
        let ok = async {
            match mode {
                // The common case: write, then take a while to commit.
                0..=54 => {
                    for _ in 0..n {
                        ev::append_quiet(&mut tx, &event(&run, &mut rng)).await.map_err(|e| e.to_string())?;
                    }
                    tokio::time::sleep(rng.ms(0, 30)).await;
                }
                // Obtain the transaction id first, write after a pause.
                55..=74 => {
                    sqlx::query("SELECT pg_current_xact_id()").execute(&mut *tx).await?;
                    tokio::time::sleep(rng.ms(5, 200)).await;
                    for _ in 0..n {
                        ev::append_quiet(&mut tx, &event(&run, &mut rng)).await.map_err(|e| e.to_string())?;
                    }
                }
                // Hold the id for a long time.
                75..=79 => {
                    sqlx::query("SELECT pg_current_xact_id()").execute(&mut *tx).await?;
                    tokio::time::sleep(rng.ms(300, 1200)).await;
                    ev::append_quiet(&mut tx, &event(&run, &mut rng)).await.map_err(|e| e.to_string())?;
                }
                // Inside a savepoint, committed after a pause.
                80..=89 => {
                    use sqlx::Connection;
                    let conn: &mut sqlx::PgConnection = &mut tx;
                    let mut sp = conn.begin().await?;
                    for _ in 0..n {
                        ev::append_quiet(&mut sp, &event(&run, &mut rng)).await.map_err(|e| e.to_string())?;
                    }
                    sp.commit().await?;
                    tokio::time::sleep(rng.ms(0, 60)).await;
                }
                // One statement for many events, then notify like the instance does.
                _ => {
                    let evs: Vec<Event> = (0..1 + rng.below(8)).map(|_| event(&run, &mut rng)).collect();
                    let shards = ev::append_many_quiet(&mut tx, &evs).await.map_err(|e| e.to_string())?;
                    ev::notify_shards(&mut tx, &shards).await.map_err(|e| e.to_string())?;
                    tokio::time::sleep(rng.ms(0, 15)).await;
                }
            }
            Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
        }
        .await;
        if ok.is_ok() && tx.commit().await.is_ok() {
            committed.fetch_add(1, Ordering::Relaxed);
        }
    }
}

type Truth = Arc<tokio::sync::OnceCell<Vec<Vec<ev::Cursor>>>>;

/// One shard's reader. Returns what it delivered, in delivery order.
async fn reader(pool: sqlx::PgPool, shard: u16, truth: Truth, problems: Arc<Mutex<Vec<String>>>, deadline: Instant) -> Vec<ev::Cursor> {
    let mut rng = Rng::new(1000 + u64::from(shard));
    let mut delivered: Vec<ev::Cursor> = Vec::new();
    let mut cursor: Option<ev::Cursor> = None;
    let mut trail: std::collections::VecDeque<String> = Default::default();
    let note = |s: String| {
        let mut p = problems.lock().unwrap();
        if p.len() < 40 {
            p.push(s);
        }
    };
    while Instant::now() < deadline {
        if let Some(t) = truth.get() {
            if delivered.len() >= t[shard as usize].len() {
                // Everything that exists was delivered; one more read to catch an extra.
                if rng.below(3) == 0 {
                    break;
                }
            }
        }
        // The stream loop's step: a connection within the budget or "unavailable", then state, cursor check, read.
        let Ok(Ok(mut c)) = tokio::time::timeout(Duration::from_millis(3), pool.acquire()).await else {
            tokio::time::sleep(rng.ms(1, 8)).await;
            continue;
        };
        let Ok(state) = ev::feed_state(&mut c).await else { continue };
        let from = match cursor {
            None => None,
            Some(p) => match ev::check_cursor(&mut c, shard, p, &state).await {
                Ok(ev::Checked::Sound(found)) => Some(found),
                Ok(ev::Checked::Rewound { reason, was, resume }) => {
                    note(format!("shard {shard}: spurious rewind {reason:?}: cursor {was:?} resume {resume:?}"));
                    cursor = Some(resume);
                    continue;
                }
                Err(_) => continue,
            },
        };
        let span = if rng.below(4) == 0 { 400 } else { 20 };
        let limit = 1 + rng.below(span) as i64;
        let Ok(rows) = ev::read(&mut c, shard, from, limit, &[]).await else { continue };
        drop(c);
        trail.push_back(format!("from {from:?} limit {limit} -> {} rows, first {:?} last {:?}; state {state:?}", rows.len(), rows.first().map(|e| e.cursor()), rows.last().map(|e| e.cursor())));
        if trail.len() > 4 {
            trail.pop_front();
        }
        for e in &rows {
            let cur = e.cursor();
            if let Some(last) = delivered.last() {
                if cur <= *last {
                    let what = if delivered.contains(&cur) { "duplicate" } else { "out of order" };
                    note(format!("shard {shard}: {what}: {cur:?} after {last:?}\n      {}", trail.iter().cloned().collect::<Vec<_>>().join("\n      ")));
                }
            }
            delivered.push(cur);
        }
        if let Some(e) = rows.last() {
            cursor = Some(e.cursor());
        } else {
            cursor = from;
            tokio::time::sleep(rng.ms(1, 10)).await;
        }
        // A consumer that comes back from the last cursor it holds, sometimes without its timeline.
        if rng.below(30) == 0 {
            cursor = delivered.last().map(|l| if rng.below(2) == 0 { ev::Cursor { timeline: 0, ..*l } } else { *l });
        }
    }
    delivered
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "needs its own cluster: run scripts/feed-stress.sh"]
async fn the_feed_delivers_every_event_once_and_in_order_under_concurrent_writers() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let admin = pool().await;
    ev::ensure_partitions(&mut admin.acquire().await.unwrap(), time::OffsetDateTime::now_utc(), 2).await.unwrap();
    let start_xid: String = sqlx::query_scalar("SELECT pg_current_snapshot()::text").fetch_one(&admin).await.unwrap();
    let write_pool = PgPoolOptions::new().max_connections(48).connect(&url).await.unwrap();
    // Few connections for the readers, so that waiting for one often fails, as it did under load.
    let read_pool = PgPoolOptions::new().max_connections(6).connect(&url).await.unwrap();

    let run = uniq("fs");
    let secs: u64 = 25;
    let until = Instant::now() + Duration::from_secs(secs);
    let committed = Arc::new(AtomicU64::new(0));
    let truth: Truth = Arc::new(tokio::sync::OnceCell::new());
    let problems = Arc::new(Mutex::new(Vec::new()));
    let deadline = until + Duration::from_secs(60);

    let readers: Vec<_> = (0..EVENT_SHARDS).map(|s| tokio::spawn(reader(read_pool.clone(), s, truth.clone(), problems.clone(), deadline))).collect();
    let writers: Vec<_> = (0..40).map(|i| tokio::spawn(writer(write_pool.clone(), run.clone(), i + 1, until, committed.clone()))).collect();
    for w in writers {
        w.await.unwrap();
    }

    // Everything the table holds of this run, per shard, in the feed's order.
    let mut expected: Vec<Vec<ev::Cursor>> = vec![Vec::new(); EVENT_SHARDS as usize];
    let rows = sqlx::query("SELECT shard, timeline, txid::text AS txid_text, seq FROM events WHERE enrollment_id LIKE $1 ORDER BY events.shard, events.timeline, events.txid, events.seq")
        .bind(format!("{run}-%"))
        .fetch_all(&admin)
        .await
        .unwrap();
    for r in &rows {
        let shard: i16 = r.get("shard");
        let txid: String = r.get("txid_text");
        expected[shard as usize].push(ev::Cursor { timeline: r.get("timeline"), txid: txid.parse().unwrap(), seq: r.get("seq") });
    }
    let total: usize = expected.iter().map(Vec::len).sum();
    let last_xid: String = sqlx::query_scalar("SELECT pg_current_snapshot()::text").fetch_one(&admin).await.unwrap();
    truth.set(expected.clone()).unwrap();
    let mut got: Vec<Vec<ev::Cursor>> = Vec::new();
    for r in readers {
        got.push(r.await.unwrap());
    }

    let mut report = Vec::new();
    for s in 0..EVENT_SHARDS as usize {
        let (d, e) = (&got[s], &expected[s]);
        // Compare only the events of this run: the readers see everything in the shard, so filter by the run's set.
        let want: std::collections::HashSet<_> = e.iter().copied().collect();
        let mine: Vec<_> = d.iter().copied().filter(|c| want.contains(c)).collect();
        let missing = e.iter().filter(|c| !mine.contains(c)).count();
        let dups = mine.len() - mine.iter().collect::<std::collections::HashSet<_>>().len();
        let unordered = mine.windows(2).filter(|w| w[1] <= w[0]).count();
        if missing > 0 || dups > 0 || unordered > 0 {
            report.push(format!("shard {s}: expected {} delivered {} missing {missing} duplicates {dups} out-of-order {unordered}", e.len(), mine.len()));
        }
    }
    eprintln!("transactions committed {}, events {total}, xids {start_xid} .. {last_xid}", committed.load(Ordering::Relaxed));
    let problems = problems.lock().unwrap();
    for p in problems.iter().take(15) {
        eprintln!("  {p}");
    }
    for r in report.iter().take(15) {
        eprintln!("  {r}");
    }
    assert!(report.is_empty() && problems.is_empty(), "{} shards wrong, {} problems seen while reading", report.len(), problems.len());
    assert!(total > 5000, "the writers did too little: {total} events");
}
