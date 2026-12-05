mod common;
use common::*;
use fc_store::push_certs::{self as certs, PushCert};
use fc_store::{idempotency, leases, StoreError};
use std::time::Duration;
use time::OffsetDateTime;

#[tokio::test(flavor = "multi_thread")]
async fn leases_are_exclusive_until_released_or_expired() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let name = uniq("lease");
    assert!(leases::try_acquire(&mut c, &name, "a", Duration::from_secs(60)).await.unwrap());
    assert!(!leases::try_acquire(&mut c, &name, "b", Duration::from_secs(60)).await.unwrap());
    assert!(leases::try_acquire(&mut c, &name, "a", Duration::from_secs(60)).await.unwrap(), "holder renews");
    assert!(!leases::release(&mut c, &name, "b").await.unwrap());
    assert!(leases::release(&mut c, &name, "a").await.unwrap());
    assert!(leases::try_acquire(&mut c, &name, "b", Duration::from_millis(300)).await.unwrap());
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(leases::try_acquire(&mut c, &name, "a", Duration::from_secs(60)).await.unwrap(), "expired");
}

#[tokio::test(flavor = "multi_thread")]
async fn one_of_many_racers_gets_the_lease() {
    let pool = pool().await;
    let name = uniq("race");
    let mut tasks = Vec::new();
    for i in 0..10 {
        let (pool, name) = (pool.clone(), name.clone());
        tasks.push(tokio::spawn(async move {
            leases::try_acquire(&mut pool.acquire().await.unwrap(), &name, &format!("h{i}"), Duration::from_secs(60)).await.unwrap()
        }));
    }
    let mut won = 0;
    for t in tasks {
        won += t.await.unwrap() as u32;
    }
    assert_eq!(won, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn idempotency_keys() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let key = uniq("idem");
    assert_eq!(idempotency::get(&mut c, &key).await.unwrap(), None);
    let v = serde_json::json!({ "queued": 3, "nested": { "a": [1, 2] } });
    assert!(idempotency::put(&mut c, &key, &v).await.unwrap());
    assert!(!idempotency::put(&mut c, &key, &serde_json::json!({ "other": 1 })).await.unwrap());
    assert_eq!(idempotency::get(&mut c, &key).await.unwrap(), Some(v));

    let old = uniq("idem-old");
    idempotency::put(&mut c, &old, &serde_json::json!(1)).await.unwrap();
    sqlx::query("UPDATE idempotency SET created_at = now() - interval '2 days' WHERE key = $1").bind(&old).execute(&mut *c).await.unwrap();
    assert!(idempotency::prune(&mut c, Duration::from_secs(86_400)).await.unwrap() >= 1);
    assert_eq!(idempotency::get(&mut c, &old).await.unwrap(), None);
    assert!(idempotency::get(&mut c, &key).await.unwrap().is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn push_certs_put_get_delete() {
    // This table is global to the database, so everything is in one test.
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    sqlx::query("DELETE FROM push_certs").execute(&mut *c).await.unwrap();
    assert_eq!(certs::get(&mut c, None).await.unwrap(), None);
    let a = PushCert { topic: "com.apple.mgmt.A".into(), cert_pem: "PEM-A".into(), key_sealed: vec![1, 2, 3], not_after: OffsetDateTime::now_utc() + time::Duration::days(300) };
    certs::put(&mut c, &a).await.unwrap();
    let got = certs::get(&mut c, None).await.unwrap().unwrap();
    assert_eq!((got.topic.as_str(), got.cert_pem.as_str(), got.key_sealed.as_slice()), ("com.apple.mgmt.A", "PEM-A", &[1u8, 2, 3][..]));
    assert_eq!(got.not_after.unix_timestamp(), a.not_after.unix_timestamp());

    let a2 = PushCert { cert_pem: "PEM-A2".into(), ..a.clone() };
    certs::put(&mut c, &a2).await.unwrap(); // replaces
    assert_eq!(certs::get(&mut c, Some("com.apple.mgmt.A")).await.unwrap().unwrap().cert_pem, "PEM-A2");

    let b = PushCert { topic: "com.apple.mgmt.B".into(), ..a.clone() };
    certs::put(&mut c, &b).await.unwrap();
    assert!(matches!(certs::get(&mut c, None).await, Err(StoreError::Ambiguous(_))));
    assert_eq!(certs::get(&mut c, Some("com.apple.mgmt.B")).await.unwrap().unwrap().topic, "com.apple.mgmt.B");
    assert_eq!(certs::get(&mut c, Some("nope")).await.unwrap(), None);

    assert!(certs::delete(&mut c, "com.apple.mgmt.B").await.unwrap());
    assert!(!certs::delete(&mut c, "com.apple.mgmt.B").await.unwrap());
    assert_eq!(certs::get(&mut c, None).await.unwrap().unwrap().topic, "com.apple.mgmt.A");
}

#[tokio::test(flavor = "multi_thread")]
async fn migrate_is_safe_to_run_many_times_at_once() {
    let pool = pool().await;
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let pool = pool.clone();
        tasks.push(tokio::spawn(async move { fc_store::migrate(&pool).await.unwrap() }));
    }
    for t in tasks {
        t.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lease_written_under_a_clock_that_ran_behind_does_not_block_for_long() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let ttl = Duration::from_secs(60);

    // The old primary's clock was a day behind this one's: its holder's lease looks like it lies a day in the future.
    let name = uniq("skew");
    sqlx::query("INSERT INTO leases (name, holder, expires_at) VALUES ($1, 'ghost', now() + interval '1 day')").bind(&name).execute(&mut *c).await.unwrap();
    assert!(leases::try_acquire(&mut c, &name, "b", ttl).await.unwrap(), "a lease further out than ttl plus the grace cannot be a correct one, so it is taken");

    // A skew within ttl plus the grace is a wait, not a failure; and the holder, if it is alive, renews and heals it.
    let name = uniq("skew");
    sqlx::query("INSERT INTO leases (name, holder, expires_at) VALUES ($1, 'ghost', now() + interval '100 seconds')").bind(&name).execute(&mut *c).await.unwrap();
    assert!(!leases::try_acquire(&mut c, &name, "b", ttl).await.unwrap(), "100 s ahead is within ttl (60 s) plus the grace (60 s)");
    assert!(leases::try_acquire(&mut c, &name, "ghost", ttl).await.unwrap(), "its holder renews");
    let left: f64 = sqlx::query_scalar("SELECT extract(epoch FROM expires_at - now())::float8 FROM leases WHERE name = $1").bind(&name).fetch_one(&mut *c).await.unwrap();
    assert!(left <= 60.5, "renewing pulls a lease that lay too far ahead back to now plus ttl: {left}");

    // A clock that is ahead only makes a lease expire early, which `try_acquire` already treats as expired.
    let name = uniq("skew");
    sqlx::query("INSERT INTO leases (name, holder, expires_at) VALUES ($1, 'ghost', now() - interval '1 second')").bind(&name).execute(&mut *c).await.unwrap();
    assert!(leases::try_acquire(&mut c, &name, "b", ttl).await.unwrap());
}
