//! Every store operation that revokes or changes what a certificate may do announces it on `fleetcore_invalidate`,
//! in its own transaction.

mod common;
use common::*;
use fc_domain::EnrollmentId;
use fc_store::cert_exceptions::{self as x, Decision, ExceptionReason, Target};
use fc_store::enrollments::{self as e, AuthenticateInfo, TokenInfo};
use fc_store::notify::{self, INVALIDATE_CHANNEL};
use fc_store::{cert_auth, PgPool};
use sqlx::postgres::PgListener;
use std::time::Duration;

async fn listener(pool: &PgPool) -> PgListener {
    let mut l = PgListener::connect_with(pool).await.unwrap();
    l.listen(INVALIDATE_CHANNEL).await.unwrap();
    l
}

/// Reads notifications until one carries `payload`; false if none does within `wait`.
async fn hears(l: &mut PgListener, payload: &str, wait: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + wait;
    while let Ok(Ok(n)) = tokio::time::timeout_at(deadline, l.recv()).await {
        if n.payload() == payload {
            return true;
        }
    }
    false
}

fn info() -> AuthenticateInfo<'static> {
    AuthenticateInfo { topic: "com.apple.mgmt.test", serial_number: None, model: None, os_version: None, device_name: None }
}

fn tok() -> TokenInfo<'static> {
    TokenInfo { topic: "com.apple.mgmt.test", token: b"t", push_magic: "M", unlock_token: None }
}

#[tokio::test(flavor = "multi_thread")]
async fn authenticate_checkout_forget_and_certificate_changes_are_announced() {
    let pool = pool().await;
    let mut l = listener(&pool).await;
    let mut c = pool.acquire().await.unwrap();
    let w = Duration::from_secs(5);

    // A device that is new has nothing cached anywhere, and announcing it would make its transaction take the lock every
    // notifying transaction queues for until its commit is durable: first enrollments are silent.
    let d = uniq("n-dev");
    e::authenticate(&mut c, &device(&d), &info()).await.unwrap();
    cert_auth::replace(&mut c, &id(&d), b"first").await.unwrap();
    assert!(!hears(&mut l, &d, Duration::from_millis(500)).await, "the first authenticate of a device announces nothing");
    // Authenticating again starts the enrollment afresh: that is announced.
    e::authenticate(&mut c, &device(&d), &info()).await.unwrap();
    assert!(hears(&mut l, &d, w).await, "authenticate");
    // Replacing the certificate with the same one removes nothing; with another one it does.
    cert_auth::replace(&mut c, &id(&d), b"first").await.unwrap();
    assert!(!hears(&mut l, &d, Duration::from_millis(500)).await, "nothing was removed");
    cert_auth::replace(&mut c, &id(&d), b"second").await.unwrap();
    assert!(hears(&mut l, &d, w).await, "a certificate was removed");

    // A user channel announces its device, when it was there before.
    let d2 = uniq("n-dev2");
    e::authenticate(&mut c, &user(&d2, "u"), &info()).await.unwrap();
    assert!(!hears(&mut l, &d2, Duration::from_millis(500)).await, "a new user channel is silent too");
    e::authenticate(&mut c, &user(&d2, "u"), &info()).await.unwrap();
    assert!(hears(&mut l, &d2, w).await, "a user channel's authenticate names the device");
    // A device that authenticates again also starts its user channels afresh.
    e::authenticate(&mut c, &device(&d2), &info()).await.unwrap();
    assert!(hears(&mut l, &d2, w).await, "the device's authenticate");

    let d3 = uniq("n-dev3");
    seed(&pool, &[id(&d3)]).await;
    cert_auth::associate(&mut c, &id(&d3), b"h1").await.unwrap();
    assert!(hears(&mut l, &d3, w).await, "associate");
    cert_auth::replace(&mut c, &id(&d3), b"h2").await.unwrap();
    assert!(hears(&mut l, &d3, w).await, "replace");
    assert!(!cert_auth::is_associated(&mut c, &id(&d3), b"h1").await.unwrap(), "replace leaves only the new certificate");
    assert!(cert_auth::is_associated(&mut c, &id(&d3), b"h2").await.unwrap());

    let d4 = uniq("n-dev4");
    e::token_update(&mut c, &device(&d4), &tok()).await.unwrap();
    cert_auth::associate(&mut c, &id(&d4), b"h").await.unwrap();
    assert!(hears(&mut l, &d4, w).await, "associate");
    e::checkout(&mut c, &id(&d4)).await.unwrap();
    assert!(hears(&mut l, &d4, w).await, "checkout");
    assert!(!cert_auth::has_any(&mut c, &id(&d4)).await.unwrap(), "a check-out removes the device's certificates");
    assert!(e::get(&mut c, &id(&d4)).await.unwrap().is_some(), "but not the enrollment");

    // A user channel's check-out leaves the device's certificates alone.
    let d5 = uniq("n-dev5");
    e::token_update(&mut c, &device(&d5), &tok()).await.unwrap();
    e::token_update(&mut c, &user(&d5, "u"), &tok()).await.unwrap();
    cert_auth::associate(&mut c, &id(&d5), b"h").await.unwrap();
    e::checkout(&mut c, &id(&format!("{d5}:u"))).await.unwrap();
    assert!(cert_auth::has_any(&mut c, &id(&d5)).await.unwrap());

    let d6 = uniq("n-dev6");
    e::token_update(&mut c, &device(&d6), &tok()).await.unwrap();
    assert!(e::forget(&mut c, &id(&d6)).await.unwrap());
    assert!(hears(&mut l, &d6, w).await, "forget");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rolled_back_change_is_never_announced() {
    let pool = pool().await;
    let mut l = listener(&pool).await;
    let (ghost, real) = (uniq("n-ghost"), uniq("n-real"));
    seed(&pool, &[id(&ghost), id(&real)]).await;
    let mut tx = pool.begin().await.unwrap();
    cert_auth::associate(&mut tx, &id(&ghost), b"h").await.unwrap();
    tx.rollback().await.unwrap();
    cert_auth::associate(&mut pool.acquire().await.unwrap(), &id(&real), b"h").await.unwrap();
    // Notifications arrive in commit order, so once the later one is here the earlier one would have been.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut saw_real = false;
    while let Ok(Ok(n)) = tokio::time::timeout_at(deadline, l.recv()).await {
        assert_ne!(n.payload(), ghost);
        if n.payload() == real {
            saw_real = true;
            break;
        }
    }
    assert!(saw_real);
}

#[tokio::test(flavor = "multi_thread")]
async fn exception_decisions_are_announced_per_device() {
    let pool = pool().await;
    let mut l = listener(&pool).await;
    let mut c = pool.acquire().await.unwrap();
    let d = id(&uniq("n-exc"));
    let rec = x::record(&mut c, &d, b"cert", "", ExceptionReason::NoCertificateOnRecord, &[]).await.unwrap().unwrap();
    // Recording changes nothing a certificate may do.
    assert!(!hears(&mut l, d.as_str(), Duration::from_millis(400)).await);
    let out = x::decide(&mut c, Target::Ids(&[rec.id]), Decision::Approve, "ok", "me").await.unwrap();
    assert_eq!(out.decided, 1);
    assert!(hears(&mut l, d.as_str(), Duration::from_secs(5)).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn helpers_notify_devices_and_everything() {
    let pool = pool().await;
    let mut l = listener(&pool).await;
    let mut c = pool.acquire().await.unwrap();
    notify::invalidate(&mut c, &[]).await.unwrap();
    let (a, b) = (uniq("n-a"), uniq("n-b"));
    notify::invalidate(&mut c, &[a.as_str(), b.as_str()]).await.unwrap();
    assert!(hears(&mut l, &a, Duration::from_secs(5)).await);
    assert!(hears(&mut l, &b, Duration::from_secs(5)).await);
    notify::invalidate_all(&mut c).await.unwrap();
    assert!(hears(&mut l, notify::INVALIDATE_ALL, Duration::from_secs(5)).await);
    // A payload too long for NOTIFY becomes "everything" rather than an error that fails the caller's transaction.
    let long = "x".repeat(6000);
    notify::invalidate(&mut c, &[long.as_str()]).await.unwrap();
    assert!(hears(&mut l, "", Duration::from_secs(5)).await);
    assert_eq!(notify::device_of(&EnrollmentId("dev:user".into())), "dev");
}
