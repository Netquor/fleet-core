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
