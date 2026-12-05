//! ACME state, account-driven grants and how an enrollment came in, against Postgres. The races are real: many tasks on many
//! connections.

mod common;

use common::*;
use fc_domain::acme::{Expected, OrderStatus};
use fc_domain::link::Params;
use fc_domain::{EnrollmentMode, IdentityKind};
use fc_store::account::{self, GrantState};
use fc_store::acme::{self, Grant, NewOrder};
use fc_store::certs::{self, NewCert};
use fc_store::links::{self, NewLink};
use serde_json::json;
use time::OffsetDateTime;

fn grant() -> Grant {
    Grant { link_id: None, mode: "device".into(), params: Params::new(), origin: json!({"source": "open"}), expected: Expected::default() }
}

async fn order(pool: &fc_store::PgPool, account: &str, identifier: &str, status: OrderStatus) -> String {
    let id = uniq("order");
    let g = grant();
    let mut c = pool.acquire().await.unwrap();
    acme::create_order(&mut c, &NewOrder { id: &id, account_id: account, identifier, status, policy: "require", token: "tok", ttl_secs: 600.0, grant: &g }).await.unwrap();
    id
}

/// Two tests below expire every grant in the table; a test that needs a live grant must not run beside them.
static GRANTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_nonce_is_used_once_even_when_many_requests_race_for_it() {
    let pool = pool().await;
    for _ in 0..5 {
        let id = uuid::Uuid::new_v4().as_bytes().to_vec();
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let (pool, id) = (pool.clone(), id.clone());
            tasks.push(tokio::spawn(async move {
                let mut c = pool.acquire().await.unwrap();
                acme::use_nonce(&mut c, &id, OffsetDateTime::now_utc() + time::Duration::minutes(5)).await.unwrap()
            }));
        }
        let mut won = 0;
        for t in tasks {
            won += usize::from(t.await.unwrap());
        }
        assert_eq!(won, 1, "exactly one of eight uses of one nonce is accepted");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_account_is_made_once_per_key() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let id = uniq("acct");
    assert!(acme::put_account(&mut c, &id, r#"{"kty":"EC"}"#).await.unwrap());
    assert!(!acme::put_account(&mut c, &id, r#"{"kty":"EC"}"#).await.unwrap(), "the key has its account");
    assert_eq!(acme::get_account(&mut c, &id).await.unwrap().as_deref(), Some(r#"{"kty":"EC"}"#));
    assert_eq!(acme::get_account(&mut c, "nobody").await.unwrap(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_opens_one_order_even_when_devices_race_for_it() {
    let _grants = GRANTS.lock().await;
    let pool = pool().await;
    for _ in 0..5 {
        let secret = uniq("grant");
        {
            let mut c = pool.acquire().await.unwrap();
            let g = Grant { expected: Expected { serial: Some("C02X".into()), udid: None }, origin: json!({"source": "ade", "serial": "C02X"}), ..grant() };
            acme::put_grant(&mut c, &secret, 600.0, &g).await.unwrap();
        }
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let (pool, secret) = (pool.clone(), secret.clone());
            tasks.push(tokio::spawn(async move {
                let mut tx = pool.begin().await.unwrap();
                let got = acme::take_grant(&mut tx, &secret).await.unwrap();
                tx.commit().await.unwrap();
                got
            }));
        }
        let mut won = Vec::new();
        for t in tasks {
            won.extend(t.await.unwrap());
        }
        assert_eq!(won.len(), 1, "exactly one of eight orders gets the grant (secret {secret}, got {won:?})");
        assert_eq!(won[0].expected.serial.as_deref(), Some("C02X"), "what the grant says the device must be comes with it");
        assert_eq!(won[0].origin["source"], "ade");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expired_grant_and_a_grant_taken_as_a_challenge_are_not_found() {
    let _grants = GRANTS.lock().await;
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let secret = uniq("grant");
    acme::put_grant(&mut c, &secret, 600.0, &grant()).await.unwrap();
    // A SCEP challenge with the same text is another thing: the hashes are domain separated.
    assert!(links::consume_challenge(&mut c, &secret).await.unwrap().is_none());
    sqlx::query("UPDATE acme_grants SET expires_at = now() - interval '1 second'").execute(&pool).await.unwrap();
    assert!(acme::take_grant(&mut c, &secret).await.unwrap().is_none(), "expired");
    assert!(acme::take_grant(&mut c, "never-stored").await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_order_is_found_again_by_its_identifier_and_is_unique_per_account() {
    let pool = pool().await;
    let (a, b) = (uniq("acct"), uniq("acct"));
    let ident = uniq("ident");
    let id = order(&pool, &a, &ident, OrderStatus::Pending).await;
    let mut c = pool.acquire().await.unwrap();
    let again = acme::find_by_identifier(&mut c, &a, &ident).await.unwrap().unwrap();
    assert_eq!((again.id.as_str(), again.status, again.identifier.as_str()), (id.as_str(), OrderStatus::Pending, ident.as_str()));
    assert!(acme::find_by_identifier(&mut c, &b, &ident).await.unwrap().is_none(), "another account does not see it");
    // The same account cannot open a second order with it.
    let g = grant();
    let dup = acme::create_order(&mut c, &NewOrder { id: &uniq("order"), account_id: &a, identifier: &ident, status: OrderStatus::Pending, policy: "require", token: "t", ttl_secs: 60.0, grant: &g }).await;
    assert!(dup.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_challenge_is_answered_once_and_an_order_is_finalized_once() {
    let pool = pool().await;
    let acct = uniq("acct");
    let id = order(&pool, &acct, &uniq("ident"), OrderStatus::Pending).await;
    let mut c = pool.acquire().await.unwrap();
    let key = vec![1, 2, 3];
    assert!(acme::record_attestation(&mut c, &id, OrderStatus::Ready, "verified", Some(&json!({"serial_number": "C02"})), Some(&key), "").await.unwrap());
    assert!(!acme::record_attestation(&mut c, &id, OrderStatus::Invalid, "refused", None, None, "late").await.unwrap(), "answered already");
    let o = acme::get_order(&mut c, &id).await.unwrap().unwrap();
    assert_eq!((o.status, o.attestation.as_str(), o.attested_key.as_deref()), (OrderStatus::Ready, "verified", Some(key.as_slice())));

    // Eight finalizations race: one wins.
    let mut tasks = Vec::new();
    for i in 0..8u8 {
        let (pool, id) = (pool.clone(), id.clone());
        tasks.push(tokio::spawn(async move {
            let mut tx = pool.begin().await.unwrap();
            let won = acme::finish_order(&mut tx, &id, &[i; 32], b"cert").await.unwrap();
            tx.commit().await.unwrap();
            won
        }));
    }
    let mut won = 0;
    for t in tasks {
        won += usize::from(t.await.unwrap());
    }
    assert_eq!(won, 1);
    let o = acme::get_order(&mut c, &id).await.unwrap().unwrap();
    assert_eq!((o.status, o.cert_der.as_deref()), (OrderStatus::Valid, Some(b"cert".as_slice())));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_order_that_ran_out_of_time_is_invalid_and_cannot_be_answered_or_finalized() {
    let pool = pool().await;
    let id = order(&pool, &uniq("acct"), &uniq("ident"), OrderStatus::Pending).await;
    sqlx::query("UPDATE acme_orders SET expires_at = now() - interval '1 second' WHERE id = $1").bind(&id).execute(&pool).await.unwrap();
    let mut c = pool.acquire().await.unwrap();
    let o = acme::get_order(&mut c, &id).await.unwrap().unwrap();
    assert_eq!((o.status, o.expired), (OrderStatus::Invalid, true));
    assert!(!acme::record_attestation(&mut c, &id, OrderStatus::Ready, "verified", None, None, "").await.unwrap());
    let ready = order(&pool, &uniq("acct"), &uniq("ident"), OrderStatus::Ready).await;
    sqlx::query("UPDATE acme_orders SET expires_at = now() - interval '1 second' WHERE id = $1").bind(&ready).execute(&pool).await.unwrap();
    assert!(!acme::finish_order(&mut c, &ready, &[0; 32], b"x").await.unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn housekeeping_deletes_what_is_dead_in_bounded_batches_and_keeps_what_is_not() {
    let _grants = GRANTS.lock().await;
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    // Isolate from other tests: this one counts what it deletes, so it makes its own rows and checks them by id.
    let acct = uniq("acct");
    acme::put_account(&mut c, &acct, "{}").await.unwrap();
    let mut dead = Vec::new();
    for i in 0..25 {
        let id = order(&pool, &acct, &uniq("ident"), if i % 2 == 0 { OrderStatus::Ready } else { OrderStatus::Pending }).await;
        // Finished long ago, or expired long ago.
        if i % 3 == 0 {
            sqlx::query("UPDATE acme_orders SET status = 'valid', done_at = now() - interval '2 days' WHERE id = $1").bind(&id).execute(&pool).await.unwrap();
        } else {
            sqlx::query("UPDATE acme_orders SET expires_at = now() - interval '2 days' WHERE id = $1").bind(&id).execute(&pool).await.unwrap();
        }
        dead.push(id);
    }
    let live = order(&pool, &acct, &uniq("ident"), OrderStatus::Pending).await;
    let recent = order(&pool, &acct, &uniq("ident"), OrderStatus::Ready).await;
    sqlx::query("UPDATE acme_orders SET status = 'valid', done_at = now() WHERE id = $1").bind(&recent).execute(&pool).await.unwrap();
    // Old nonces, expired grants.
    for _ in 0..7 {
        acme::use_nonce(&mut c, uuid::Uuid::new_v4().as_bytes(), OffsetDateTime::now_utc() - time::Duration::hours(1)).await.unwrap();
    }
    let gone = uniq("grant");
    acme::put_grant(&mut c, &gone, 600.0, &grant()).await.unwrap();
    sqlx::query("UPDATE acme_grants SET expires_at = now() - interval '1 hour'").execute(&pool).await.unwrap();

    // A batch of 10 deletes at most 10 orders per kind: many short statements, never one long one.
    let first = acme::prune(&mut c, 86_400.0, 10).await.unwrap();
    assert!(first.orders <= 20, "two kinds of dead order, ten each at most: {first:?}");
    let mut total = first.orders;
    for _ in 0..20 {
        let p = acme::prune(&mut c, 86_400.0, 10).await.unwrap();
        total += p.orders;
        if p.orders == 0 {
            break;
        }
    }
    assert!(total >= 25, "all 25 dead orders were deleted, other tests' too: {total}");
    for id in &dead {
        assert!(acme::get_order(&mut c, id).await.unwrap().is_none(), "{id} is gone");
    }
    assert!(acme::get_order(&mut c, &live).await.unwrap().is_some(), "a pending order stays");
    assert!(acme::get_order(&mut c, &recent).await.unwrap().is_some(), "a recent one stays for its retention");
    assert!(acme::take_grant(&mut c, &gone).await.unwrap().is_none());
    // The account has orders left, so it stays however old it gets.
    sqlx::query("UPDATE acme_accounts SET created_at = now() - interval '3 days' WHERE id = $1").bind(&acct).execute(&pool).await.unwrap();
    for _ in 0..3 {
        acme::prune(&mut c, 86_400.0, 1000).await.unwrap();
    }
    assert!(acme::get_account(&mut c, &acct).await.unwrap().is_some());
    sqlx::query("DELETE FROM acme_orders WHERE account_id = $1").bind(&acct).execute(&pool).await.unwrap();
    acme::prune(&mut c, 86_400.0, 1000).await.unwrap();
    assert!(acme::get_account(&mut c, &acct).await.unwrap().is_none(), "an old account with no order goes");
}

fn new_link<'a>(id: &'a str, code: &'a str, mode: &'a EnrollmentMode, params: &'a Params, source: Option<IdentityKind>) -> NewLink<'a> {
    NewLink { id, code, mode, params, max_uses: 2, expires_in_secs: 600.0, created_by: "test", note: "", identity_source: source }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_hands_out_a_challenge_or_an_acme_grant_by_its_identity_source_and_revoking_it_removes_both() {
    let _grants = GRANTS.lock().await;
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let mut params = Params::new();
    params.insert("team".into(), "ops".into());
    for (source, default, expect) in [
        (None, IdentityKind::Scep, IdentityKind::Scep),
        (None, IdentityKind::Acme, IdentityKind::Acme),
        (Some(IdentityKind::Acme), IdentityKind::Scep, IdentityKind::Acme),
        (Some(IdentityKind::Scep), IdentityKind::Acme, IdentityKind::Scep),
    ] {
        let (id, code, secret) = (uniq("link"), uniq("code"), uniq("secret"));
        links::create(&mut c, &new_link(&id, &code, &EnrollmentMode::Device, &params, source)).await.unwrap();
        let h = links::take_use(&mut c, &code, &secret, 60.0, default).await.unwrap().unwrap();
        assert_eq!((h.identity_source, h.link_id.as_str()), (Some(expect), id.as_str()));
        match expect {
            IdentityKind::Scep => {
                let got = links::consume_challenge(&mut c, &secret).await.unwrap().unwrap();
                assert_eq!(got.link_id.as_deref(), Some(id.as_str()));
                assert_eq!(got.origin["source"], "link", "the challenge says where it came from");
                assert!(acme::take_grant(&mut c, &secret).await.unwrap().is_none(), "no ACME grant was made");
            }
            IdentityKind::Acme => {
                assert!(links::consume_challenge(&mut c, &secret).await.unwrap().is_none(), "no SCEP challenge was made");
                // Revoking the link removes the unused grant.
                links::revoke(&mut c, &id, "test").await.unwrap();
                assert!(acme::take_grant(&mut c, &secret).await.unwrap().is_none(), "revoked with its link");
                continue;
            }
        }
    }
    // A grant that is taken has the link, its mode and its parameters.
    let (id, code, secret) = (uniq("link"), uniq("code"), uniq("secret"));
    links::create(&mut c, &new_link(&id, &code, &EnrollmentMode::Device, &params, Some(IdentityKind::Acme))).await.unwrap();
    links::take_use(&mut c, &code, &secret, 60.0, IdentityKind::Scep).await.unwrap().unwrap();
    let g = acme::take_grant(&mut c, &secret).await.unwrap().unwrap();
    assert_eq!((g.link_id.as_deref(), g.mode.as_str(), g.params.get("team").map(String::as_str)), (Some(id.as_str()), "device", Some("ops")));
    assert_eq!(g.origin["link_id"], id.as_str());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_account_grant_is_redeemed_once_and_its_token_fetches_the_profile_a_limited_number_of_times() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let (id, secret, user) = (uniq("g"), uniq("secret"), uniq("user"));
    let mut params = Params::new();
    params.insert("dept".into(), "eng".into());
    let g = account::create(&mut c, &account::NewGrant { id: &id, secret: &secret, user_identifier: &user, managed_apple_id: "a@appleid.example.com", mode: "byod", identity_source: None, params: &params, note: "n", created_by: "test", expires_in_secs: 60.0 })
        .await
        .unwrap();
    assert_eq!((g.state, g.mode.as_str()), (GrantState::Active, "byod"));
    let token = uniq("token");
    // Eight browsers bring the grant back at once: one gets the token.
    let mut tasks = Vec::new();
    for i in 0..8 {
        let (pool, secret) = (pool.clone(), secret.clone());
        tasks.push(tokio::spawn(async move {
            let mut c = pool.acquire().await.unwrap();
            account::redeem(&mut c, &secret, &format!("tok-{i}"), 60.0).await.unwrap().is_some()
        }));
    }
    let mut won = 0;
    for t in tasks {
        won += usize::from(t.await.unwrap());
    }
    assert_eq!(won, 1, "a grant is redeemed once");
    // Which token won is not known here; redeem again with a known one on a fresh grant for the rest.
    let (id2, secret2) = (uniq("g"), uniq("secret"));
    account::create(&mut c, &account::NewGrant { id: &id2, secret: &secret2, user_identifier: &user, managed_apple_id: "a@appleid.example.com", mode: "adde", identity_source: Some("acme"), params: &params, note: "", created_by: "test", expires_in_secs: 60.0 }).await.unwrap();
    assert!(account::redeem(&mut c, "wrong-grant", &token, 60.0).await.unwrap().is_none());
    let r = account::redeem(&mut c, &secret2, &token, 60.0).await.unwrap().unwrap();
    assert_eq!((r.id.as_str(), r.mode.as_str()), (id2.as_str(), "adde"));
    assert!(account::redeem(&mut c, &secret2, &uniq("t"), 60.0).await.unwrap().is_none(), "the grant is spent");
    assert_eq!(account::get(&mut c, &id2).await.unwrap().unwrap().state, GrantState::Redeemed);

    // The token fetches the profile, for its mode only, at most `max` times.
    assert!(account::take_profile_use(&mut c, &token, "byod", 2).await.unwrap().is_none(), "another mode's endpoint");
    assert!(account::take_profile_use(&mut c, "unknown", "adde", 2).await.unwrap().is_none());
    let who = account::take_profile_use(&mut c, &token, "adde", 2).await.unwrap().unwrap();
    assert_eq!((who.managed_apple_id.as_str(), who.identity_source.as_deref(), who.params.get("dept").map(String::as_str)), ("a@appleid.example.com", Some("acme"), Some("eng")));
    account::take_profile_use(&mut c, &token, "adde", 2).await.unwrap().unwrap();
    assert!(account::take_profile_use(&mut c, &token, "adde", 2).await.unwrap().is_none(), "used up");
    let done = account::get(&mut c, &id2).await.unwrap().unwrap();
    assert_eq!((done.state, done.profile_uses), (GrantState::Used, 2));

    // Revoking stops it.
    let (id3, secret3, token3) = (uniq("g"), uniq("secret"), uniq("token"));
    account::create(&mut c, &account::NewGrant { id: &id3, secret: &secret3, user_identifier: &user, managed_apple_id: "b@appleid.example.com", mode: "byod", identity_source: None, params: &Params::new(), note: "", created_by: "t", expires_in_secs: 60.0 }).await.unwrap();
    account::redeem(&mut c, &secret3, &token3, 60.0).await.unwrap().unwrap();
    assert_eq!(account::revoke(&mut c, &id3, "admin").await.unwrap(), Some(true));
    assert_eq!(account::revoke(&mut c, &id3, "admin").await.unwrap(), Some(false));
    assert_eq!(account::revoke(&mut c, "no-such", "admin").await.unwrap(), None);
    assert!(account::take_profile_use(&mut c, &token3, "byod", 5).await.unwrap().is_none(), "revoked");
    assert_eq!(account::get(&mut c, &id3).await.unwrap().unwrap().state, GrantState::Revoked);

    // Listing by person and by state.
    let mine = account::list(&mut c, None, Some(&user), 10, None).await.unwrap();
    assert_eq!(mine.len(), 3);
    assert_eq!(account::list(&mut c, Some(GrantState::Revoked), Some(&user), 10, None).await.unwrap().len(), 1);
    assert_eq!(account::list(&mut c, None, Some(&user), 2, Some(&mine[0].id)).await.unwrap().len(), 2, "keyset paging by id");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_account_grant_that_is_not_redeemed_in_time_or_whose_token_ran_out_is_expired() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let (id, secret) = (uniq("g"), uniq("secret"));
    account::create(&mut c, &account::NewGrant { id: &id, secret: &secret, user_identifier: "u", managed_apple_id: "m", mode: "byod", identity_source: None, params: &Params::new(), note: "", created_by: "t", expires_in_secs: 60.0 }).await.unwrap();
    sqlx::query("UPDATE account_grants SET expires_at = now() - interval '1 second' WHERE id = $1").bind(&id).execute(&pool).await.unwrap();
    assert!(account::redeem(&mut c, &secret, "tok", 60.0).await.unwrap().is_none());
    assert_eq!(account::get(&mut c, &id).await.unwrap().unwrap().state, GrantState::Expired);

    let (id2, secret2, token2) = (uniq("g"), uniq("secret"), uniq("token"));
    account::create(&mut c, &account::NewGrant { id: &id2, secret: &secret2, user_identifier: "u", managed_apple_id: "m", mode: "byod", identity_source: None, params: &Params::new(), note: "", created_by: "t", expires_in_secs: 60.0 }).await.unwrap();
    account::redeem(&mut c, &secret2, &token2, 60.0).await.unwrap().unwrap();
    sqlx::query("UPDATE account_grants SET token_expires_at = now() - interval '1 second' WHERE id = $1").bind(&id2).execute(&pool).await.unwrap();
    assert!(account::take_profile_use(&mut c, &token2, "byod", 5).await.unwrap().is_none(), "the token ran out");
    assert_eq!(account::get(&mut c, &id2).await.unwrap().unwrap().state, GrantState::Expired);
    // Both are pruned once they are well past.
    sqlx::query("UPDATE account_grants SET expires_at = now() - interval '3 days', token_expires_at = now() - interval '3 days' WHERE id = ANY($1)").bind(vec![id.clone(), id2.clone()]).execute(&pool).await.unwrap();
    account::prune(&mut c, 86_400.0, 1000).await.unwrap();
    assert!(account::get(&mut c, &id).await.unwrap().is_none() && account::get(&mut c, &id2).await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn origins_read_how_each_enrollment_came_in_from_its_newest_certificate() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let dev = uniq("DEV");
    seed(&pool, &[id(&dev)]).await;
    let none = certs::get_origin(&mut c, &id(&dev)).await.unwrap().unwrap();
    assert!(none.certificate.is_none(), "an enrollment with no certificate on record has no origin to show");
    assert!(certs::get_origin(&mut c, &id("no-such-enrollment")).await.unwrap().is_none());

    let attested = json!({"serial_number": "C02ABC", "udid": dev});
    let origin = json!({"source": "ade", "token_id": "t1"});
    let (sha, serial) = (uuid::Uuid::new_v4().as_bytes().to_vec(), uniq("S").to_uppercase());
    certs::insert(
        &mut c,
        &NewCert { sha256: &sha, serial: &serial, subject: "CN=x", common_name: "x", not_after: OffsetDateTime::now_utc() + time::Duration::days(1), link_id: None, enrollment_id: Some(&id(&dev)), renewed_from: None, issued_via: "acme", attested: Some(&attested), origin: &origin },
    )
    .await
    .unwrap();
    let o = certs::get_origin(&mut c, &id(&dev)).await.unwrap().unwrap();
    let cert = o.certificate.unwrap();
    assert_eq!((cert.issued_via.as_str(), cert.serial.as_str(), cert.origin["source"].as_str()), ("acme", serial.as_str(), Some("ade")));
    assert_eq!(cert.attested.unwrap()["serial_number"], "C02ABC");

    // The listing filters by how the enrollment came in and by SCEP or ACME.
    let by_source = certs::list_origins(&mut c, 1000, None, Some("ade"), Some("acme")).await.unwrap();
    assert!(by_source.iter().any(|x| x.enrollment_id.0 == dev));
    let other = certs::list_origins(&mut c, 1000, None, Some("account"), None).await.unwrap();
    assert!(other.iter().all(|x| x.enrollment_id.0 != dev));
    let scep_only = certs::list_origins(&mut c, 1000, None, None, Some("scep")).await.unwrap();
    assert!(scep_only.iter().all(|x| x.enrollment_id.0 != dev));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_user_enrollments_are_reported_as_restricted() {
    let pool = pool().await;
    let (dev, ue, ue_user) = (uniq("DEV"), uniq("UE"), uniq("UEU"));
    sqlx::query("INSERT INTO enrollments (id, kind, enabled) VALUES ($1, 'device', true), ($2, 'user_enrollment_device', true), ($3, 'user_enrollment', true)")
        .bind(&dev)
        .bind(&ue)
        .bind(&ue_user)
        .execute(&pool)
        .await
        .unwrap();
    let mut c = pool.acquire().await.unwrap();
    let got = fc_store::enrollments::restricted_kinds(&mut c, &[id(&dev), id(&ue), id(&ue_user), id("missing")]).await.unwrap();
    let ids: Vec<&str> = got.iter().map(|(i, _)| i.as_str()).collect();
    assert!(ids.contains(&ue.as_str()) && ids.contains(&ue_user.as_str()) && !ids.contains(&dev.as_str()) && !ids.contains(&"missing"), "{ids:?}");
}
