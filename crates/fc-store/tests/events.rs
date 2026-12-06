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
/// Every test in this file holds this lock: they share one events table, an event is readable only once no older transaction is
/// open anywhere (so one test's open transaction hides another's events), and partition changes take locks the readers need.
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

/// The cursor of an event `append` returned, on the timeline the test database is on.
async fn cur(c: &mut sqlx::PgConnection, (txid, seq): (u64, i64)) -> ev::Cursor {
    ev::Cursor { timeline: ev::feed_state(c).await.unwrap().timeline, txid, seq }
}

fn event(kind: EventKind, who: &str, n: i64) -> Event {
    Event { kind, enrollment_id: id(who), payload: serde_json::json!({ "n": n }), raw: Some(vec![1, 2, 3]) }
}

/// Everything of one device in its shard that the reader will give, polling while unrelated transactions are open.
async fn read_mine(pool: &PgPool, device: &str, after: Option<ev::Cursor>, want: usize) -> Vec<ev::StoredEvent> {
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
    let _g = DDL.lock().await;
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

    assert!(got.iter().all(|e| e.timeline >= 1), "every event carries the timeline it was committed on");
    let first = cur(&mut c, (t1, s1)).await;
    assert_eq!(got[0].cursor(), first, "the cursor of an event is its timeline, transaction id and sequence");
    let only_tu = ev::read(&mut c, shard_of(&id(&d)), Some(first), 100_000, &[EventKind::TokenUpdate]).await.unwrap();
    assert!(only_tu.iter().any(|e| e.seq == s2));
    assert!(only_tu.iter().all(|e| e.kind == EventKind::TokenUpdate));
    // After the last cursor, nothing of ours.
    let last = cur(&mut c, (t2, s2)).await;
    assert!(read_mine(&pool, &d, Some(last), 1).await.is_empty());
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
    let _g = DDL.lock().await;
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
    let _g = DDL.lock().await;
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let who = uniq("consumer");
    assert_eq!(ev::get_cursor(&mut c, &who, 5).await.unwrap(), None);
    let k = |timeline, txid, seq| ev::Cursor { timeline, txid, seq };
    ev::set_cursor(&mut c, &who, 5, k(1, 1_000_000_000_000, 42)).await.unwrap();
    ev::set_cursor(&mut c, &who, 6, k(2, 7, 8)).await.unwrap();
    assert_eq!(ev::get_cursor(&mut c, &who, 5).await.unwrap(), Some(k(1, 1_000_000_000_000, 42)));
    ev::set_cursor(&mut c, &who, 5, k(3, u64::from(u32::MAX) + 9, 43)).await.unwrap();
    assert_eq!(ev::get_cursor(&mut c, &who, 5).await.unwrap(), Some(k(3, u64::from(u32::MAX) + 9, 43)), "the timeline is part of the cursor");
    assert_eq!(ev::get_cursor(&mut c, &who, 6).await.unwrap(), Some(k(2, 7, 8)));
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
    // And its timeline, which the partition code copies column by column.
    let (stamped, now): (i32, i32) = sqlx::query_as("SELECT timeline, fc_timeline() FROM events_20420601").fetch_one(&mut *c).await.unwrap();
    assert_eq!(stamped, now);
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
    let first = cur(&mut c, first).await;
    let (age, behind) = ev::lag(&mut c, shard, Some(first), 1000).await.unwrap();
    assert!(behind >= 2, "{behind}");
    assert!(age.expect("something is unsent") >= 0.0);
    // The count stops at its limit.
    let (_, capped) = ev::lag(&mut c, shard, Some(first), 1).await.unwrap();
    assert_eq!(capped, 1);
    // A cursor beyond everything: caught up.
    assert_eq!(ev::lag(&mut c, shard, Some(ev::Cursor::END), 1000).await.unwrap(), (None, 0));
}

// ---------------------------------------------------------------------------------------------------------------
// Failover: timelines, reused transaction ids, and a cursor that names a position this database does not have
// ---------------------------------------------------------------------------------------------------------------

fn k(timeline: i32, txid: u64, seq: i64) -> ev::Cursor {
    ev::Cursor { timeline, txid, seq }
}

/// Inserts an event with an explicit timeline and transaction id, as a promoted database's history looks: ids are not
/// unique across timelines. Returns the sequence number.
async fn put(c: &mut sqlx::PgConnection, shard: u16, who: &str, timeline: i32, txid: u64) -> i64 {
    sqlx::query_scalar("INSERT INTO events (shard, kind, enrollment_id, timeline, txid) VALUES ($1, 'idle', $2, $3, $4::text::xid8) RETURNING seq")
        .bind(shard as i16)
        .bind(who)
        .bind(timeline)
        .bind(txid.to_string())
        .fetch_one(c)
        .await
        .unwrap()
}

/// Everything of `who` after `after`, read one event at a time the way a stream would (so the order and the cursor
/// arithmetic are what is tested), as cursors.
async fn page_through(c: &mut sqlx::PgConnection, shard: u16, who: &str, mut after: Option<ev::Cursor>) -> Vec<ev::Cursor> {
    let mut out = Vec::new();
    loop {
        let got = ev::read(&mut *c, shard, after, 1, &[]).await.unwrap();
        let Some(e) = got.first() else { return out };
        after = Some(e.cursor());
        if e.enrollment_id.as_str() == who {
            out.push(e.cursor());
        }
    }
}

/// The timelines 5 and 6 are used by this test only (the database under test is on timeline 1), so what it inserts is
/// the only thing there, and nothing else sorts between its rows.

#[tokio::test(flavor = "multi_thread")]
async fn after_a_promotion_the_feed_sends_the_rest_of_the_old_history_then_the_new_one_without_skipping_or_repeating() {
    let _only = DDL.lock().await;
    let pool = ready().await;
    let mut c = pool.acquire().await.unwrap();
    let who = uniq("tl");
    let shard = shard_of(&id(&who));
    sqlx::query("DELETE FROM events WHERE timeline IN (5, 6)").execute(&mut *c).await.unwrap();

    // The old history, timeline 5: transactions 10, 11, 12 survived the promotion. Transactions 13 and up were lost.
    let (a, b, cc) = (put(&mut c, shard, &who, 5, 10).await, put(&mut c, shard, &who, 5, 11).await, put(&mut c, shard, &who, 5, 12).await);
    // The new history, timeline 6, reuses the numbers 11 and 12 (and 10 is missing from it): ids that sort below the
    // old cursors, which is what used to make a consumer skip them.
    let (d, e, f) = (put(&mut c, shard, &who, 6, 11).await, put(&mut c, shard, &who, 6, 12).await, put(&mut c, shard, &who, 6, 20).await);
    let now = ev::FeedState { timeline: 6, next_xid: 1000, horizon: 1000 };
    let all = vec![k(5, 10, a), k(5, 11, b), k(5, 12, cc), k(6, 11, d), k(6, 12, e), k(6, 20, f)];
    let before_all = k(4, i64::MAX as u64, i64::MAX); // after everything of timeline 4 and before, which is all these tests have not made
    assert_eq!(page_through(&mut c, shard, &who, Some(before_all)).await, all, "a reader from before them gets both histories, old first, each event once");

    // A consumer that read up to (5, 11): its event survived. It is told nothing, and gets the rest of the old
    // timeline and then every event of the new one, including those whose numbers are below its cursor's.
    let at_b = k(5, 11, b);
    assert_eq!(ev::check_cursor(&mut c, shard, at_b, &now).await.unwrap(), ev::Checked::Sound(at_b));
    assert_eq!(page_through(&mut c, shard, &who, Some(at_b)).await, all[2..], "nothing skipped, nothing twice");

    // A consumer that had read up to a transaction that was lost (5, 13): told once; it resumes after the last event
    // this database has before its cursor, and receives every new-timeline event.
    let lost = k(5, 13, cc + 500);
    let ev::Checked::Rewound { reason, was, resume } = ev::check_cursor(&mut c, shard, lost, &now).await.unwrap() else { panic!("expected a notice") };
    assert_eq!((reason, was, resume), (ev::Rewind::OtherTimeline, lost, k(5, 12, cc)));
    assert_eq!(ev::check_cursor(&mut c, shard, resume, &now).await.unwrap(), ev::Checked::Sound(resume), "told once: the position it resumes from exists");
    assert_eq!(page_through(&mut c, shard, &who, Some(resume)).await, all[3..]);

    // Between surviving events of the old timeline, in a hole: also told, resumes at the one before the hole.
    let hole = k(5, 11, b + 1);
    assert!(matches!(ev::check_cursor(&mut c, shard, hole, &now).await.unwrap(), ev::Checked::Rewound { resume, .. } if resume == k(5, 11, b)));

    // A cursor on the database's own timeline is sound by its number; past the next id it is ahead of the database.
    assert_eq!(ev::check_cursor(&mut c, shard, k(6, 12, e), &now).await.unwrap(), ev::Checked::Sound(k(6, 12, e)));
    let ahead = k(6, 5000, 1);
    let ev::Checked::Rewound { reason, resume, .. } = ev::check_cursor(&mut c, shard, ahead, &now).await.unwrap() else { panic!("expected a notice") };
    assert_eq!((reason, resume), (ev::Rewind::AheadOfDatabase, k(6, 20, f)), "it resumes after the last event the database has");
    // A timeline the database has not reached is ahead of it too.
    assert!(matches!(ev::check_cursor(&mut c, shard, k(7, 5, 1), &now).await.unwrap(), ev::Checked::Rewound { reason: ev::Rewind::AheadOfDatabase, .. }));

    // A cursor that does not say its timeline: found by its transaction id and sequence number, or told.
    assert_eq!(ev::check_cursor(&mut c, shard, k(0, 11, b), &now).await.unwrap(), ev::Checked::Sound(k(5, 11, b)));
    assert_eq!(ev::check_cursor(&mut c, shard, k(0, 12, e), &now).await.unwrap(), ev::Checked::Sound(k(6, 12, e)), "the same id on the other timeline is told apart by the sequence number");
    assert!(matches!(ev::check_cursor(&mut c, shard, k(0, 11, 99_999_999), &now).await.unwrap(), ev::Checked::Rewound { reason: ev::Rewind::OtherTimeline, .. }));
    assert!(matches!(ev::check_cursor(&mut c, shard, k(0, 5000, 1), &now).await.unwrap(), ev::Checked::Rewound { reason: ev::Rewind::AheadOfDatabase, .. }));

    // A stored cursor follows the same rules, and the notice is stored away: reported once.
    let who_c = uniq("consumer");
    ev::set_cursor(&mut c, &who_c, shard, lost).await.unwrap();
    let ev::Resume::Rewound { reason, was, resume } = ev::resume_from_stored_in(&mut c, &who_c, shard, &now).await.unwrap() else { panic!("expected a notice") };
    assert_eq!((reason, was, resume), (ev::Rewind::OtherTimeline, lost, k(5, 12, cc)));
    assert_eq!(ev::get_cursor(&mut c, &who_c, shard).await.unwrap(), Some(resume));
    assert_eq!(ev::resume_from_stored_in(&mut c, &who_c, shard, &now).await.unwrap(), ev::Resume::At(resume));
    ev::set_cursor(&mut c, &who_c, shard, at_b).await.unwrap();
    assert_eq!(ev::resume_from_stored_in(&mut c, &who_c, shard, &now).await.unwrap(), ev::Resume::At(at_b), "a surviving cursor is left as it is");
    // An unstamped stored cursor is stamped once its event is found.
    ev::set_cursor(&mut c, &who_c, shard, k(0, 11, b)).await.unwrap();
    assert_eq!(ev::resume_from_stored_in(&mut c, &who_c, shard, &now).await.unwrap(), ev::Resume::At(at_b));
    assert_eq!(ev::get_cursor(&mut c, &who_c, shard).await.unwrap(), Some(at_b));

    // The lag of a consumer follows the same order: after (5, 11) the three events of the new timeline and the last
    // of the old one are behind it, though two of them have smaller transaction ids.
    let (_, behind) = ev::lag(&mut c, shard, Some(at_b), 1000).await.unwrap();
    assert!(behind >= 4, "{behind}");
    sqlx::query("DELETE FROM events WHERE timeline IN (5, 6)").execute(&mut *c).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn events_of_an_older_timeline_are_readable_at_once_and_those_of_the_current_one_wait_for_older_transactions() {
    let _only = DDL.lock().await;
    let pool = ready().await;
    let mut c = pool.acquire().await.unwrap();
    let who = uniq("vis");
    let shard = shard_of(&id(&who));
    let state = ev::feed_state(&mut c).await.unwrap();
    // A transaction id the database has not handed out: not finished as far as the horizon is concerned.
    let far = state.next_xid + 1_000_000;
    let (old, current) = (put(&mut c, shard, &who, state.timeline - 1, far).await, put(&mut c, shard, &who, state.timeline, far).await);
    let mine = |got: Vec<ev::StoredEvent>| got.into_iter().filter(|e| e.enrollment_id.as_str() == who).map(|e| e.seq).collect::<Vec<_>>();
    let got = mine(ev::read(&mut c, shard, None, 100_000, &[]).await.unwrap());
    assert_eq!(got, [old], "the older timeline's event is finished by definition; the current one's transaction may still be running");
    assert!(current > old);
    sqlx::query("DELETE FROM events WHERE enrollment_id = $1").bind(&who).execute(&mut *c).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_feed_state_says_which_history_the_database_is_on_and_new_events_carry_its_timeline() {
    let _g = DDL.lock().await;
    let pool = ready().await;
    let mut c = pool.acquire().await.unwrap();
    let d = uniq("fs");
    let (t, s) = ev::append(&mut c, &event(EventKind::Idle, &d, 1)).await.unwrap();
    let state = ev::feed_state(&mut c).await.unwrap();
    assert!(state.next_xid > t, "every committed event has a transaction id below the next one");
    assert!(state.horizon <= state.next_xid);
    // The timeline is the one the server's WAL is on, read from the current WAL file name (exact the moment a promotion finishes).
    let file: String = sqlx::query_scalar("SELECT pg_walfile_name(pg_current_wal_lsn())").fetch_one(&mut *c).await.unwrap();
    assert_eq!(i64::from(state.timeline), i64::from_str_radix(&file[..8], 16).unwrap());
    assert!(state.timeline >= 1);
    let stamped: i32 = sqlx::query_scalar("SELECT timeline FROM events WHERE seq = $1").bind(s).fetch_one(&mut *c).await.unwrap();
    assert_eq!(stamped, state.timeline, "an event is stamped with the timeline it was committed on");
    // Adding the column did not rewrite the table: the constant is held in the catalog for the rows that existed.
    let fast: bool = sqlx::query_scalar("SELECT atthasmissing FROM pg_attribute WHERE attrelid = 'events_default'::regclass AND attname = 'timeline'").fetch_one(&mut *c).await.unwrap();
    assert!(fast, "the column was added with a constant default, which PostgreSQL stores without rewriting");
    // Nothing the database has committed is flagged.
    let own = k(state.timeline, t, s);
    assert_eq!(ev::check_cursor(&mut c, shard_of(&id(&d)), own, &state).await.unwrap(), ev::Checked::Sound(own));
    assert_eq!(ev::check_cursor(&mut c, shard_of(&id(&d)), k(0, t, s), &state).await.unwrap(), ev::Checked::Sound(own), "a cursor that does not say its timeline is found");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stored_cursor_past_everything_is_reported_once_and_moved_to_the_last_event_the_database_has() {
    let _only = DDL.lock().await; // the last event the database has must not be one of the other test's
    let pool = ready().await;
    let mut c = pool.acquire().await.unwrap();
    let (d, who) = (uniq("rw"), uniq("consumer"));
    let shard = shard_of(&id(&d));
    let (t0, s0) = ev::append(&mut c, &event(EventKind::Idle, &d, 1)).await.unwrap();
    let state = ev::feed_state(&mut c).await.unwrap();

    // A cursor past everything this database has committed: what a promoted replica that was behind leaves a consumer with.
    let ahead = k(state.timeline, state.next_xid + 5_000_000, 77);
    ev::set_cursor(&mut c, &who, shard, ahead).await.unwrap();
    let ev::Resume::Rewound { reason, was, resume } = ev::resume_from_stored(&mut c, &who, shard).await.unwrap() else { panic!("expected a notice") };
    assert_eq!((reason, was), (ev::Rewind::AheadOfDatabase, ahead));
    assert!(resume < ahead && resume.timeline <= state.timeline, "it resumes after the last event the database has: {resume:?}");
    assert_eq!(ev::resume_from_stored(&mut c, &who, shard).await.unwrap(), ev::Resume::At(resume), "reported once");
    let (t_new, s_new) = ev::append(&mut c, &event(EventKind::Idle, &d, 2)).await.unwrap();
    // Everything after the resume position, of this device: the new event, and (when nothing was readable yet, so the resume
    // position is the start) the first one too, which was still hidden behind an older running transaction then.
    // Wait until the new event is readable: another test's open transaction can hide it (and the first event) for a while,
    // and one of the two may become visible before the other.
    let new = k(state.timeline, t_new, s_new);
    let mut seen: Vec<ev::Cursor> = Vec::new();
    for _ in 0..100 {
        seen = read_mine(&pool, &d, Some(resume), 1).await.iter().map(|e| e.cursor()).collect();
        if seen.last() == Some(&new) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let now = ev::feed_state(&mut c).await.unwrap();
    assert_eq!(seen.last(), Some(&new), "resume {resume:?}, seen {seen:?}, state before {state:?} and now {now:?}");
    assert!(seen.iter().all(|x| *x > resume), "nothing at or before the resume position is sent again: {seen:?} after {resume:?}");
    assert!(seen.len() == 1 || (resume == ev::Cursor::START && seen == [k(state.timeline, t0, s0), new]), "{seen:?} after {resume:?}");

    // A cursor of a timeline the database has not reached.
    let other = uniq("consumer");
    ev::set_cursor(&mut c, &other, shard, k(state.timeline + 1, 1, 1)).await.unwrap();
    assert!(matches!(ev::resume_from_stored(&mut c, &other, shard).await.unwrap(), ev::Resume::Rewound { reason: ev::Rewind::AheadOfDatabase, .. }));

    // A cursor stored before timelines were recorded is found by its event and stamped.
    let old = uniq("consumer");
    ev::set_cursor(&mut c, &old, shard, k(0, t0, s0)).await.unwrap();
    assert_eq!(ev::resume_from_stored(&mut c, &old, shard).await.unwrap(), ev::Resume::At(k(state.timeline, t0, s0)));
    assert_eq!(ev::get_cursor(&mut c, &old, shard).await.unwrap(), Some(k(state.timeline, t0, s0)));

    // No cursor at all: from the oldest event kept.
    assert_eq!(ev::resume_from_stored(&mut c, &uniq("nobody"), shard).await.unwrap(), ev::Resume::Fresh);
}

/// The feed is ordered by the number of the transaction id, not by its text: "9999996" is before "10000019" (a seven-digit
/// id before an eight-digit one). An output column named `txid` once made the `ORDER BY` sort by the text, which broke
/// delivery the first time the ids passed ten million (see `scripts/feed-stress.sh` for the same under concurrent writers).
#[tokio::test(flavor = "multi_thread")]
async fn the_feed_orders_transaction_ids_as_numbers_across_a_digit_boundary() {
    let _g = DDL.lock().await;
    let pool = ready().await;
    let mut c = pool.acquire().await.unwrap();
    let who = uniq("digits");
    // Timeline 0 sorts before everything real and is older than the database's, so these rows are readable at once.
    for txid in ["9999996", "10000019", "10000020", "9999999", "100000000"] {
        sqlx::query("INSERT INTO events (shard, kind, enrollment_id, txid, timeline) VALUES (63, 'idle', $1, $2::text::xid8, 0)")
            .bind(&who)
            .bind(txid)
            .execute(&mut *c)
            .await
            .unwrap();
    }
    let ids = |rows: &[ev::StoredEvent]| rows.iter().filter(|e| e.enrollment_id.as_str() == who).map(|e| e.txid).collect::<Vec<_>>();
    let all = ev::read(&mut c, 63, None, 1000, &[]).await.unwrap();
    assert_eq!(ids(&all), [9_999_996, 9_999_999, 10_000_019, 10_000_020, 100_000_000]);
    // Paged one at a time, each page continues after the one before it: nothing twice, nothing skipped.
    let mut after = None;
    let mut paged = Vec::new();
    loop {
        let page = ev::read(&mut c, 63, after, 1, &[]).await.unwrap();
        let Some(e) = page.last() else { break };
        after = Some(e.cursor());
        paged.extend(ids(&page));
    }
    assert_eq!(paged, [9_999_996, 9_999_999, 10_000_019, 10_000_020, 100_000_000]);
    // The last readable event at or before a position is the numerically last one.
    let at = ev::Cursor { timeline: 0, txid: 10_000_019, seq: i64::MAX };
    let last = ev::last_readable_at_or_before(&mut c, 63, at).await.unwrap();
    assert_eq!(last.txid, 10_000_019);
    sqlx::query("DELETE FROM events WHERE enrollment_id = $1").bind(&who).execute(&mut *c).await.unwrap();
}
