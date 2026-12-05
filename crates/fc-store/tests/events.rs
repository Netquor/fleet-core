mod common;
use common::*;
use fc_domain::event::shard_of;
use fc_domain::{Event, EventKind};
use fc_store::events as ev;
use fc_store::PgPool;
use sqlx::postgres::PgListener;
use std::time::Duration;
use time::{Date, Month, OffsetDateTime};
use tokio::sync::{Mutex, OnceCell};

/// Dropping a partition needs a brief exclusive lock on `events`, which waits for open transactions that wrote to it.
/// The test that holds one open on purpose therefore runs apart from the DDL tests (a second write on another
/// connection queues behind the waiting DDL, which would deadlock the test until the lock timeout).
static DDL: Mutex<()> = Mutex::const_new(());

/// Today's partitions exist before any test writes, so no row lands in events_default.
async fn ready() -> PgPool {
    static ONCE: OnceCell<()> = OnceCell::const_new();
    let pool = pool().await;
    ONCE.get_or_init(|| async {
        ev::ensure_partitions(&mut pool.acquire().await.unwrap(), OffsetDateTime::now_utc(), 2).await.unwrap();
    })
    .await;
    pool
}

fn event(kind: EventKind, who: &str, n: i64) -> Event {
    Event { kind, enrollment_id: id(who), payload: serde_json::json!({ "n": n }), raw: Some(vec![1, 2, 3]) }
}

/// Everything of one device in its shard that the reader will give, polling while unrelated transactions are open.
async fn read_mine(pool: &PgPool, device: &str, after: Option<(u64, i64)>, want: usize) -> Vec<ev::StoredEvent> {
    let shard = shard_of(&id(device));
    for _ in 0..50 {
        let all = ev::read(&mut pool.acquire().await.unwrap(), shard, after, 100_000, &[]).await.unwrap();
        let mine: Vec<_> = all.into_iter().filter(|e| e.enrollment_id.as_str().split(':').next() == Some(device)).collect();
        if mine.len() >= want {
            return mine;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Vec::new()
}

#[tokio::test(flavor = "multi_thread")]
async fn append_read_and_filter_by_kind() {
    let pool = ready().await;
    let mut c = pool.acquire().await.unwrap();
    let d = uniq("evt");
    let (t1, s1) = ev::append(&mut c, &event(EventKind::Authenticate, &d, 1)).await.unwrap();
    let (t2, s2) = ev::append(&mut c, &event(EventKind::TokenUpdate, &format!("{d}:user"), 2)).await.unwrap();
    assert!(s2 > s1 && t2 >= t1);

    let got = read_mine(&pool, &d, None, 2).await;
    assert_eq!(got.len(), 2);
    assert_eq!((got[0].txid, got[0].seq, got[0].kind), (t1, s1, EventKind::Authenticate));
    assert_eq!(got[0].payload, serde_json::json!({ "n": 1 }));
    assert_eq!(got[0].raw.as_deref(), Some(&[1u8, 2, 3][..]));
    assert_eq!(got[1].enrollment_id.as_str(), format!("{d}:user"));

    let only_tu = ev::read(&mut c, shard_of(&id(&d)), Some((t1, s1)), 100_000, &[EventKind::TokenUpdate]).await.unwrap();
    assert!(only_tu.iter().any(|e| e.seq == s2));
    assert!(only_tu.iter().all(|e| e.kind == EventKind::TokenUpdate));
    // After the last cursor, nothing of ours.
    assert!(read_mine(&pool, &d, Some((t2, s2)), 1).await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_late_commit_is_not_skipped() {
    let _g = DDL.lock().await;
    let pool = ready().await;
    let d = uniq("late");
    let (ua, ub) = (format!("{d}:a"), format!("{d}:b")); // same shard

    // A: open transaction with an event, not committed.
    let mut tx_a = pool.begin().await.unwrap();
    let (ta, sa) = ev::append(&mut tx_a, &event(EventKind::Idle, &ua, 1)).await.unwrap();
    // B: appended and committed on another connection, after A took its txid.
    let (tb, sb) = ev::append(&mut pool.acquire().await.unwrap(), &event(EventKind::Idle, &ub, 2)).await.unwrap();
    assert!(tb > ta);

    // While A is open the reader must not hand out B (it would let a cursor pass A's rows).
    let shard = shard_of(&id(&d));
    let seen = ev::read(&mut pool.acquire().await.unwrap(), shard, None, 100_000, &[]).await.unwrap();
    assert!(!seen.iter().any(|e| e.seq == sb || e.seq == sa), "unsafe row returned while an older transaction is open");

    tx_a.commit().await.unwrap();
    // Reading again from the same (earlier) cursor delivers both, in order.
    let got = read_mine(&pool, &d, None, 2).await;
    let order: Vec<_> = got.iter().map(|e| (e.txid, e.seq)).collect();
    assert_eq!(order, [(ta, sa), (tb, sb)]);
}

#[tokio::test(flavor = "multi_thread")]
async fn append_notifies_the_shard_on_commit() {
    let pool = ready().await;
    let mut l = PgListener::connect_with(&pool).await.unwrap();
    l.listen(ev::NOTIFY_CHANNEL).await.unwrap();
    let d = uniq("ntf");
    ev::append(&mut pool.acquire().await.unwrap(), &event(EventKind::Idle, &d, 1)).await.unwrap();
    let want = shard_of(&id(&d)).to_string();
    // Other tests notify too; ours must be among them.
    let found = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if l.recv().await.unwrap().payload() == want {
                break;
            }
        }
    })
    .await;
    assert!(found.is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn cursors_round_trip() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let who = uniq("consumer");
    assert_eq!(ev::get_cursor(&mut c, &who, 5).await.unwrap(), None);
    ev::set_cursor(&mut c, &who, 5, (1_000_000_000_000, 42)).await.unwrap();
    ev::set_cursor(&mut c, &who, 6, (7, 8)).await.unwrap();
    assert_eq!(ev::get_cursor(&mut c, &who, 5).await.unwrap(), Some((1_000_000_000_000, 42)));
    ev::set_cursor(&mut c, &who, 5, (u64::from(u32::MAX) + 9, 43)).await.unwrap();
    assert_eq!(ev::get_cursor(&mut c, &who, 5).await.unwrap(), Some((u64::from(u32::MAX) + 9, 43)));
    assert_eq!(ev::get_cursor(&mut c, &who, 6).await.unwrap(), Some((7, 8)));
}

fn at(y: i32, m: Month, d: u8) -> OffsetDateTime {
    Date::from_calendar_date(y, m, d).unwrap().midnight().assume_utc() + time::Duration::hours(5)
}

#[tokio::test(flavor = "multi_thread")]
async fn partitions_are_created_once_even_when_racing() {
    let _g = DDL.lock().await;
    let pool = pool().await;
    let start = at(2041, Month::March, 10);
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let pool = pool.clone();
        tasks.push(tokio::spawn(async move { ev::ensure_partitions(&mut pool.acquire().await.unwrap(), start, 3).await.unwrap() }));
    }
    let mut created: Vec<String> = Vec::new();
    for t in tasks {
        created.extend(t.await.unwrap());
    }
    created.sort();
    // Four days, each created by exactly one of the callers (or by an earlier run of this test).
    assert!(created.len() <= 4);
    let mut c = pool.acquire().await.unwrap();
    assert!(ev::ensure_partitions(&mut c, start, 3).await.unwrap().is_empty());
    for n in ["events_20410310", "events_20410311", "events_20410312", "events_20410313"] {
        let there: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL").bind(n).fetch_one(&mut *c).await.unwrap();
        assert!(there, "{n}");
    }
    // A row for that day now goes to its own partition.
    sqlx::query("INSERT INTO events (shard, kind, enrollment_id, at) VALUES (0, 'idle', 'p', $1)").bind(start).execute(&mut *c).await.unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM events_20410310").fetch_one(&mut *c).await.unwrap();
    assert_eq!(n, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn rows_already_in_the_default_partition_move_into_the_days_partition() {
    let _g = DDL.lock().await;
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let day = at(2042, Month::June, 1);
    sqlx::query("DELETE FROM events_default WHERE at >= '2042-06-01' AND at < '2042-06-02'").execute(&mut *c).await.unwrap();
    let before: (i64, String) =
        sqlx::query_as("INSERT INTO events (shard, kind, enrollment_id, at) VALUES (0, 'idle', 'p', $1) RETURNING seq, txid::text").bind(day).fetch_one(&mut *c).await.unwrap();
    let created = ev::ensure_partitions(&mut c, day, 1).await.unwrap();
    assert_eq!(created, ["events_20420601", "events_20420602"]);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM events_default WHERE at >= '2042-06-01' AND at < '2042-06-02'").fetch_one(&mut *c).await.unwrap();
    assert_eq!(left, 0, "nothing for that day stays in the default partition");
    // The row kept its place in the feed: same sequence and transaction numbers.
    let after: (i64, String) = sqlx::query_as("SELECT seq, txid::text FROM events_20420601").fetch_one(&mut *c).await.unwrap();
    assert_eq!(after, before);
    // New rows for the day go straight to its partition, with a sequence number from the same counter.
    let next: i64 = sqlx::query_scalar("INSERT INTO events (shard, kind, enrollment_id, at) VALUES (0, 'idle', 'p', $1) RETURNING seq").bind(day).fetch_one(&mut *c).await.unwrap();
    assert!(next > before.0);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM events_20420601").fetch_one(&mut *c).await.unwrap();
    assert_eq!(n, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn old_partitions_are_dropped() {
    let _g = DDL.lock().await;
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let start = at(2001, Month::January, 1);
    ev::ensure_partitions(&mut c, start, 3).await.unwrap(); // Jan 1..4
    // Jan 1 and 2 ended before Jan 3 00:00; Jan 3 ends after it.
    let cutoff = Date::from_calendar_date(2001, Month::January, 3).unwrap().midnight().assume_utc();
    let dropped = ev::drop_partitions_older_than(&mut c, cutoff).await.unwrap();
    assert!(dropped.contains(&"events_20010101".to_string()) && dropped.contains(&"events_20010102".to_string()));
    assert!(!dropped.contains(&"events_20010103".to_string()));
    let gone: bool = sqlx::query_scalar("SELECT to_regclass('events_20010101') IS NULL").fetch_one(&mut *c).await.unwrap();
    assert!(gone);
    let kept: bool = sqlx::query_scalar("SELECT to_regclass('events_20010103') IS NOT NULL").fetch_one(&mut *c).await.unwrap();
    assert!(kept);
    // events_default is never touched.
    assert!(!dropped.iter().any(|n| n == "events_default"));
    let cleanup = Date::from_calendar_date(2001, Month::February, 1).unwrap().midnight().assume_utc();
    ev::drop_partitions_older_than(&mut c, cleanup).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn lag_counts_what_a_reader_has_not_been_sent_and_ages_the_first_of_it() {
    let _ddl = DDL.lock().await;
    let pool = ready().await;
    let who = uniq("lag");
    let mut c = pool.acquire().await.unwrap();
    let first = ev::append(&mut c, &event(EventKind::Idle, &who, 1)).await.unwrap();
    ev::append(&mut c, &event(EventKind::Idle, &who, 2)).await.unwrap();
    ev::append(&mut c, &event(EventKind::Idle, &who, 3)).await.unwrap();
    let shard = shard_of(&id(&who));
    // After the first, at least the other two are unsent (other tests write to the shard too), and the oldest of them
    // is no older than the clock allows.
    let (age, behind) = ev::lag(&mut c, shard, Some((first.0, first.1)), 1000).await.unwrap();
    assert!(behind >= 2, "{behind}");
    assert!(age.expect("something is unsent") >= 0.0);
    // The count stops at its limit.
    let (_, capped) = ev::lag(&mut c, shard, Some((first.0, first.1)), 1).await.unwrap();
    assert_eq!(capped, 1);
    // A cursor beyond everything: caught up.
    assert_eq!(ev::lag(&mut c, shard, Some((i64::MAX as u64, 0)), 1000).await.unwrap(), (None, 0));
}

// ---------------------------------------------------------------------------------------------------------------
// Failover: a cursor that this database's history no longer contains
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn the_feed_state_says_which_history_the_database_is_on_and_how_far_it_has_come() {
    let pool = ready().await;
    let mut c = pool.acquire().await.unwrap();
    let d = uniq("fs");
    let (t, _) = ev::append(&mut c, &event(EventKind::Idle, &d, 1)).await.unwrap();
    let state = ev::feed_state(&mut c).await.unwrap();
    assert!(state.next_xid > t, "every committed event has a transaction id below the next one");
    assert!(state.horizon <= state.next_xid);
    // The timeline is the one the server's WAL is on.
    let file: String = sqlx::query_scalar("SELECT pg_walfile_name(pg_current_wal_lsn())").fetch_one(&mut *c).await.unwrap();
    assert_eq!(i64::from(state.timeline), i64::from_str_radix(&file[..8], 16).unwrap());
    assert!(state.timeline >= 1);
    // Nothing the database has committed is flagged.
    assert_eq!(ev::rewound(t, state.timeline, &state), None);
    assert_eq!(ev::rewound(t, 0, &state), None, "a cursor that does not say its timeline is compared by id only");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stored_cursor_from_a_lost_history_is_reported_once_and_moved_to_a_safe_position() {
    let pool = ready().await;
    let mut c = pool.acquire().await.unwrap();
    let (d, who) = (uniq("rw"), uniq("consumer"));
    let shard = shard_of(&id(&d));
    let state = ev::feed_state(&mut c).await.unwrap();

    // A cursor past everything this database has committed: what a promoted replica that was behind leaves a consumer with.
    let ahead = (state.next_xid + 5_000_000, 77);
    ev::set_cursor_on(&mut c, &who, shard, ahead, state.timeline).await.unwrap();
    let resume = match ev::resume_from_stored(&mut c, &who, shard).await.unwrap() {
        ev::Resume::Rewound { reason, was, resume } => {
            assert_eq!(reason, ev::Rewind::AheadOfDatabase);
            assert_eq!(was, ahead);
            resume
        }
        other => panic!("expected a rewind, got {other:?}"),
    };
    // Reported once: the stored cursor was moved, so the next ask resumes from there.
    assert_eq!(ev::resume_from_stored(&mut c, &who, shard).await.unwrap(), ev::Resume::At(resume));

    // Every event written from now on is after it, and nothing older is.
    let (t_new, s_new) = ev::append(&mut c, &event(EventKind::Idle, &d, 2)).await.unwrap();
    assert!((t_new, s_new) > resume);
    let got = read_mine(&pool, &d, Some(resume), 1).await;
    assert_eq!(got.len(), 1);
    assert_eq!((got[0].txid, got[0].seq), (t_new, s_new));

    // A cursor whose number looks fine but that was issued on another timeline (ids caught up after a promotion).
    let other = uniq("consumer");
    ev::set_cursor_on(&mut c, &other, shard, (1, 1), state.timeline + 1).await.unwrap();
    assert!(matches!(
        ev::resume_from_stored(&mut c, &other, shard).await.unwrap(),
        ev::Resume::Rewound { reason: ev::Rewind::OtherTimeline, .. }
    ));

    // A cursor stored before the timeline was recorded is sound by its id and is stamped, so the next promotion is caught.
    let old = uniq("consumer");
    ev::set_cursor_on(&mut c, &old, shard, (1, 1), 0).await.unwrap();
    assert_eq!(ev::resume_from_stored(&mut c, &old, shard).await.unwrap(), ev::Resume::At((1, 1)));
    let stamped: i32 = sqlx::query_scalar("SELECT timeline FROM event_cursors WHERE consumer = $1 AND shard = $2").bind(&old).bind(shard as i16).fetch_one(&mut *c).await.unwrap();
    assert_eq!(stamped, state.timeline);

    // No cursor at all: from the oldest event kept.
    assert_eq!(ev::resume_from_stored(&mut c, &uniq("nobody"), shard).await.unwrap(), ev::Resume::Fresh);

    // `set_cursor` stamps the timeline the database is on.
    let plain = uniq("consumer");
    ev::set_cursor(&mut c, &plain, shard, (2, 2)).await.unwrap();
    let stamped: i32 = sqlx::query_scalar("SELECT timeline FROM event_cursors WHERE consumer = $1 AND shard = $2").bind(&plain).bind(shard as i16).fetch_one(&mut *c).await.unwrap();
    assert_eq!(stamped, state.timeline);
}
