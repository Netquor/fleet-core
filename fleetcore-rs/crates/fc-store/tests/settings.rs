mod common;
use common::*;
use fc_store::settings as s;
use serde_json::json;
use sqlx::postgres::PgListener;
use std::time::Duration;

/// Every write notifies everyone, so the tests of this file take turns.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn listener(pool: &fc_store::PgPool) -> PgListener {
    let mut l = PgListener::connect_with(pool).await.unwrap();
    l.listen(s::NOTIFY_CHANNEL).await.unwrap();
    l
}

/// Whether a notification arrives within `wait`.
async fn heard(l: &mut PgListener, wait: Duration) -> bool {
    matches!(tokio::time::timeout(wait, l.recv()).await, Ok(Ok(_)))
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_are_stored_replaced_and_deleted_in_one_statement_each() {
    let _t = TURN.lock().await;
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let (a, b, z) = (uniq("test.a"), uniq("test.b"), uniq("test.z"));
    let n = s::upsert_many(&mut c, &[(a.clone(), json!(5)), (b.clone(), json!({"k": ["v", 1]}))], "alice").await.unwrap();
    assert_eq!(n, 2);
    assert_eq!(s::upsert_many(&mut c, &[], "alice").await.unwrap(), 0);

    let all = s::load_all(&mut c).await.unwrap();
    let get = |k: &str| all.iter().find(|x| x.key == k).cloned();
    let sa = get(&a).unwrap();
    assert_eq!((sa.value.clone(), sa.updated_by.as_str()), (json!(5), "alice"));
    assert_eq!(get(&b).unwrap().value, json!({"k": ["v", 1]}), "any JSON is stored whole");
    assert!(get(&z).is_none());

    s::upsert_many(&mut c, &[(a.clone(), json!("now text"))], "bob").await.unwrap();
    let sa2 = s::load_all(&mut c).await.unwrap().into_iter().find(|x| x.key == a).unwrap();
    assert_eq!((sa2.value, sa2.updated_by.as_str()), (json!("now text"), "bob"));
    assert!(sa2.updated_at >= sa.updated_at);

    assert_eq!(s::delete_many(&mut c, &[a.clone(), b.clone(), z.clone()]).await.unwrap(), 2);
    assert_eq!(s::delete_many(&mut c, &[a, b]).await.unwrap(), 0);
    assert_eq!(s::delete_many(&mut c, &[]).await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn every_write_notifies_when_it_commits_and_not_when_it_rolls_back() {
    let _t = TURN.lock().await;
    let pool = pool().await;
    let mut l = listener(&pool).await;
    let key = uniq("test.notify");

    let mut tx = pool.begin().await.unwrap();
    s::upsert_many(&mut tx, &[(key.clone(), json!(1))], "t").await.unwrap();
    assert!(!heard(&mut l, Duration::from_millis(300)).await, "nothing is sent before the commit");
    tx.rollback().await.unwrap();
    assert!(!heard(&mut l, Duration::from_millis(300)).await, "a rolled back write is never announced");

    let mut tx = pool.begin().await.unwrap();
    s::upsert_many(&mut tx, &[(key.clone(), json!(1))], "t").await.unwrap();
    tx.commit().await.unwrap();
    assert!(heard(&mut l, Duration::from_secs(5)).await);

    s::delete_many(&mut pool.acquire().await.unwrap(), std::slice::from_ref(&key)).await.unwrap();
    assert!(heard(&mut l, Duration::from_secs(5)).await);
}
