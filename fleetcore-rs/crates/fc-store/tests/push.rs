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
    assert_eq!(p::mark_push_invalid(&mut c, std::slice::from_ref(&b.id)).await.unwrap(), 1);
    assert_eq!(p::mark_push_invalid(&mut c, std::slice::from_ref(&b.id)).await.unwrap(), 0);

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
    let ours: Vec<_> = all.iter().filter(|i| i.as_str().starts_with(&pre)).collect();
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
    assert!(first.contains(&i) && !first.contains(&future));
    assert!(!p::claim_pushes(&mut c, 10_000, Duration::from_secs(1)).await.unwrap().contains(&i), "still leased");
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert!(p::claim_pushes(&mut c, 10_000, Duration::from_secs(60)).await.unwrap().contains(&i));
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
