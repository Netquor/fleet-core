mod common;
use common::*;
use fc_domain::EnrollmentId;
use fc_store::enrollments::{self as e, TokenInfo};
use fc_store::push as p;
use std::collections::HashSet;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::Mutex;

/// Tests that claim from the shared push_queue run one at a time so they do not take each other's rows.
static CLAIMS: Mutex<()> = Mutex::const_new(());

async fn nb(c: &mut sqlx::PgConnection, i: &EnrollmentId) -> i64 {
    let t: OffsetDateTime = sqlx::query_scalar("SELECT not_before FROM push_queue WHERE enrollment_id = $1").bind(i.as_str()).fetch_one(c).await.unwrap();
    t.unix_timestamp()
}

fn past() -> OffsetDateTime {
    OffsetDateTime::now_utc() - time::Duration::minutes(1)
}

#[tokio::test(flavor = "multi_thread")]
async fn push_info_only_for_enabled_valid_tokens() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let t = |tok| TokenInfo { topic: "com.apple.mgmt.x", token: tok, push_magic: "M", unlock_token: None };
    let (a, b, d, n) = (device(&uniq("a")), device(&uniq("b")), device(&uniq("d")), device(&uniq("n")));
    for x in [&a, &b, &d] {
        e::token_update(&mut c, x, &t(&[1, 2, 255])).await.unwrap();
    }
    e::checkout(&mut c, &d.id).await.unwrap(); // disabled
    let refused = |i: &EnrollmentId| vec![(i.clone(), vec![1u8, 2, 255])];
    assert_eq!(p::mark_push_invalid(&mut c, &refused(&b.id)).await.unwrap(), vec![b.id.clone()]);
    assert!(p::mark_push_invalid(&mut c, &refused(&b.id)).await.unwrap().is_empty(), "already marked");

    let got = p::push_info(&mut c, &[a.id.clone(), b.id.clone(), d.id.clone(), n.id.clone()]).await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, a.id);
    assert_eq!((got[0].1.topic.as_str(), got[0].1.token_hex().as_str()), ("com.apple.mgmt.x", "0102ff"));
    assert!(p::push_info(&mut c, &[]).await.unwrap().is_empty());

    // A new TokenUpdate makes it pushable again.
    e::token_update(&mut c, &b, &t(&[9])).await.unwrap();
    assert_eq!(p::push_info(&mut c, std::slice::from_ref(&b.id)).await.unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn enqueue_keeps_the_earliest_not_before() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let i = id(&uniq("early"));
    let later = OffsetDateTime::now_utc() + time::Duration::hours(1);
    p::enqueue_push(&mut c, &[i.clone(), i.clone()], later).await.unwrap();
    assert_eq!(nb(&mut c, &i).await, later.unix_timestamp());
    let sooner = later - time::Duration::minutes(30);
    p::enqueue_push(&mut c, std::slice::from_ref(&i), sooner).await.unwrap();
    assert_eq!(nb(&mut c, &i).await, sooner.unix_timestamp());
    p::enqueue_push(&mut c, std::slice::from_ref(&i), later).await.unwrap(); // does not move it back
    assert_eq!(nb(&mut c, &i).await, sooner.unix_timestamp());
    assert_eq!(p::complete_pushes(&mut c, std::slice::from_ref(&i)).await.unwrap(), 1);
    assert_eq!(p::complete_pushes(&mut c, &[i]).await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn two_claimers_never_get_the_same_enrollment() {
    let _g = CLAIMS.lock().await;
    let pool = pool().await;
    let pre = uniq("race");
    let ids: Vec<EnrollmentId> = (0..2000).map(|i| id(&format!("{pre}-{i}"))).collect();
    p::enqueue_push(&mut pool.acquire().await.unwrap(), &ids, past()).await.unwrap();

    let mut tasks = Vec::new();
    for _ in 0..4 {
        let pool = pool.clone();
        tasks.push(tokio::spawn(async move {
            let mut mine = Vec::new();
            loop {
                let got = p::claim_pushes(&mut pool.acquire().await.unwrap(), 100, Duration::from_secs(60)).await.unwrap();
                if got.is_empty() {
                    break;
                }
                mine.extend(got);
            }
            mine
        }));
    }
    let mut all = Vec::new();
    for t in tasks {
        all.extend(t.await.unwrap());
    }
    let ours: Vec<_> = all.iter().map(|c| &c.id).filter(|i| i.as_str().starts_with(&pre)).collect();
    let unique: HashSet<_> = ours.iter().collect();
    assert_eq!(ours.len(), 2000);
    assert_eq!(unique.len(), 2000, "an enrollment was claimed twice");
    p::complete_pushes(&mut pool.acquire().await.unwrap(), &ids).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_claim_expires_and_comes_back() {
    let _g = CLAIMS.lock().await;
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let i = id(&uniq("lease"));
    let future = id(&uniq("notyet"));
    p::enqueue_push(&mut c, std::slice::from_ref(&i), past()).await.unwrap();
    p::enqueue_push(&mut c, std::slice::from_ref(&future), OffsetDateTime::now_utc() + time::Duration::hours(1)).await.unwrap();

    let first = p::claim_pushes(&mut c, 10_000, Duration::from_secs(1)).await.unwrap();
    let ids = |v: &[p::Claimed]| v.iter().map(|c| c.id.clone()).collect::<Vec<_>>();
    assert!(ids(&first).contains(&i) && !ids(&first).contains(&future));
    assert!(!ids(&p::claim_pushes(&mut c, 10_000, Duration::from_secs(1)).await.unwrap()).contains(&i), "still leased");
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let again = p::claim_pushes(&mut c, 10_000, Duration::from_secs(60)).await.unwrap();
    assert!(ids(&again).contains(&i));
    assert_eq!(again.iter().find(|x| x.id == i).unwrap().attempts, 2, "the claim reports the count on the row");
    let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM push_queue WHERE enrollment_id = $1").bind(i.as_str()).fetch_one(&mut *c).await.unwrap();
    assert_eq!(attempts, 2);
    p::complete_pushes(&mut c, &[i, future]).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn claim_respects_the_limit() {
    let _g = CLAIMS.lock().await;
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let pre = uniq("lim");
    let ids: Vec<_> = (0..5).map(|i| id(&format!("{pre}-{i}"))).collect();
    p::enqueue_push(&mut c, &ids, past() - time::Duration::days(300)).await.unwrap(); // oldest first
    let got = p::claim_pushes(&mut c, 3, Duration::from_secs(60)).await.unwrap();
    assert_eq!(got.len(), 3);
    p::complete_pushes(&mut c, &ids).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_that_changed_since_the_push_is_not_marked_invalid() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let d = device(&uniq("race"));
    let t = |tok| TokenInfo { topic: "com.apple.mgmt.x", token: tok, push_magic: "M", unlock_token: None };
    e::token_update(&mut c, &d, &t(&[1])).await.unwrap();
    // The wake-up went to token [1]; APNs refused it; meanwhile the device sent a new token.
    e::token_update(&mut c, &d, &t(&[2])).await.unwrap();
    assert!(p::mark_push_invalid(&mut c, &[(d.id.clone(), vec![1])]).await.unwrap().is_empty());
    assert!(!e::get(&mut c, &d.id).await.unwrap().unwrap().push_invalid, "the new token must stay usable");
    assert_eq!(p::push_info(&mut c, std::slice::from_ref(&d.id)).await.unwrap().len(), 1);
    // Refusing the current token does mark it, in a batch with others, each compared to its own token.
    let e2 = device(&uniq("race2"));
    e::token_update(&mut c, &e2, &t(&[7])).await.unwrap();
    let marked = p::mark_push_invalid(&mut c, &[(d.id.clone(), vec![2]), (e2.id.clone(), vec![8]), (id("nobody-at-all"), vec![1])]).await.unwrap();
    assert_eq!(marked, vec![d.id.clone()]);
    assert!(p::mark_push_invalid(&mut c, &[]).await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn reschedule_sets_a_new_due_time_from_now() {
    // Due rows sit in the shared queue here, so a claiming test running beside this one would take them.
    let _g = CLAIMS.lock().await;
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let (a, b) = (id(&uniq("resched-a")), id(&uniq("resched-b")));
    p::enqueue_push(&mut c, &[a.clone(), b.clone()], past()).await.unwrap();
    let n = p::reschedule_pushes(&mut c, &[(a.clone(), Duration::from_secs(600)), (id("not-queued"), Duration::ZERO)]).await.unwrap();
    assert_eq!(n, 1);
    let want = (OffsetDateTime::now_utc() + time::Duration::seconds(600)).unix_timestamp();
    assert!((nb(&mut c, &a).await - want).abs() <= 5);
    assert!(nb(&mut c, &b).await < OffsetDateTime::now_utc().unix_timestamp(), "others are left alone");
    assert_eq!(p::reschedule_pushes(&mut c, &[]).await.unwrap(), 0);
    p::complete_pushes(&mut c, &[a, b]).await.unwrap();
}

async fn make_stale(c: &mut sqlx::PgConnection, ids: &[&EnrollmentId], state: &str) {
    let v: Vec<&str> = ids.iter().map(|i| i.as_str()).collect();
    sqlx::query("UPDATE command_queue SET queued_at = now() - interval '2 hours', state = $2 WHERE enrollment_id = ANY($1)")
        .bind(v)
        .bind(state)
        .execute(c)
        .await
        .unwrap();
}

/// Eight enrollments, each in a different situation; only two should be woken.
async fn stale_fixture(c: &mut sqlx::PgConnection, pre: &str) -> Vec<EnrollmentId> {
    let t = TokenInfo { topic: "com.apple.mgmt.x", token: &[5], push_magic: "M", unlock_token: None };
    let names = ["a-old-queued", "b-recent", "c-already-in-push-queue", "d-invalid-token", "e-disabled", "f-answered", "g-no-token", "h-old-not-now"];
    let ids: Vec<EnrollmentId> = names.iter().map(|n| id(&format!("{pre}-{n}"))).collect();
    for i in &ids {
        e::token_update(c, &device(i.as_str()), &t).await.unwrap();
        fc_store::commands::enqueue(c, &command(&uniq("c")), std::slice::from_ref(i)).await.unwrap();
    }
    make_stale(c, &[&ids[0], &ids[2], &ids[3], &ids[4], &ids[6]], "queued").await;
    make_stale(c, &[&ids[5]], "acknowledged").await;
    make_stale(c, &[&ids[7]], "not_now").await;
    p::mark_push_invalid(c, &[(ids[3].clone(), vec![5])]).await.unwrap();
    sqlx::query("UPDATE enrollments SET enabled = false WHERE id = $1").bind(ids[4].as_str()).execute(&mut *c).await.unwrap();
    sqlx::query("UPDATE enrollments SET push_token = NULL WHERE id = $1").bind(ids[6].as_str()).execute(&mut *c).await.unwrap();
    p::enqueue_push(c, std::slice::from_ref(&ids[2]), OffsetDateTime::now_utc() + time::Duration::hours(1)).await.unwrap();
    ids
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sweep_queues_only_stale_pushable_enrollments_not_yet_queued() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let pre = uniq("sweep");
    let ids = stale_fixture(&mut c, &pre).await;
    // Keyset paging, two at a time, from just before our prefix.
    let mut after = after_of(&pre);
    let mut queued = 0;
    loop {
        let b = p::enqueue_stale(&mut c, &after, Duration::from_secs(3600), 2, Duration::from_secs(2)).await.unwrap();
        queued += b.queued;
        match b.last {
            Some(l) => after = l,
            None => break,
        }
    }
    assert!(queued >= 2);
    let in_queue = |i: &EnrollmentId| {
        let (pool, i) = (pool.clone(), i.clone());
        async move { sqlx::query_scalar::<_, i64>("SELECT count(*) FROM push_queue WHERE enrollment_id = $1").bind(i.0).fetch_one(&pool).await.unwrap() }
    };
    assert_eq!(in_queue(&ids[0]).await, 1, "old pending command: woken");
    assert_eq!(in_queue(&ids[7]).await, 1, "a not_now command counts as pending");
    for (n, i) in ids.iter().enumerate().filter(|(n, _)| ![0, 2, 7].contains(n)) {
        assert_eq!(in_queue(i).await, 0, "enrollment #{n} must not be woken");
    }
    // The one that was queued already kept its later time.
    assert!(nb(&mut c, &ids[2]).await > OffsetDateTime::now_utc().unix_timestamp() + 3000);
    // Spread: due within the spread, not instantly for everyone.
    assert!(nb(&mut c, &ids[0]).await <= OffsetDateTime::now_utc().unix_timestamp() + 3);
    // A second sweep adds nothing for them.
    p::enqueue_stale(&mut c, &after_of(&pre), Duration::from_secs(3600), 100, Duration::ZERO).await.unwrap();
    assert_eq!(in_queue(&ids[0]).await + in_queue(&ids[7]).await, 2);
    p::complete_pushes(&mut c, &ids).await.unwrap();
}

fn after_of(pre: &str) -> String {
    let mut s = format!("{pre}-");
    s.pop();
    s
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sweep_reads_the_pending_index_not_the_queue_history() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    // Make sure the statement has something to plan against.
    let _ = stale_fixture(&mut c, &uniq("plan")).await;
    sqlx::query("ANALYZE command_queue").execute(&mut *c).await.unwrap();
    let partial: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid JOIN pg_inherits h ON h.inhrelid = i.indrelid
         WHERE h.inhparent = 'command_queue'::regclass AND i.indpred IS NOT NULL",
    )
    .fetch_all(&mut *c)
    .await
    .unwrap();
    assert_eq!(partial.len(), 128, "two partial indexes per partition: pending rows by enrollment, and by queue time (for the age of the oldest)");
    let mut tx = sqlx::Connection::begin(&mut *c).await.unwrap();
    sqlx::query("SET LOCAL enable_seqscan = off").execute(&mut *tx).await.unwrap();
    let plan: Vec<String> = sqlx::query_scalar(&format!("EXPLAIN {}", p::ENQUEUE_STALE_SQL))
        .bind("")
        .bind(3600f64)
        .bind(500i64)
        .bind(5f64)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
    let plan = plan.join("\n");
    assert!(!plan.contains("Seq Scan on command_queue"), "{plan}");
    assert!(partial.iter().any(|n| plan.contains(n.as_str())), "the plan should use the pending partial index:\n{plan}");
    tx.rollback().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn queue_stats_count_waiting_wake_ups_and_age_the_oldest_due() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let d = id(&uniq("pushstat"));
    seed(&pool, std::slice::from_ref(&d)).await;
    let past = time::OffsetDateTime::now_utc() - time::Duration::hours(2);
    p::enqueue_push(&mut c, std::slice::from_ref(&d), past).await.unwrap();
    let (depth, oldest_due) = p::queue_stats(&mut c).await.unwrap();
    assert!(depth >= 1);
    assert!(oldest_due.expect("one is due") >= 7199.0, "{oldest_due:?}");
}
