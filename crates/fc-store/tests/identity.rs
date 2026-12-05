//! The authority, enrollment links, SCEP challenges and issued certificates, against Postgres. The races are real:
//! many tasks on many connections.

mod common;

use common::*;
use fc_domain::link::{LinkState, Params};
use fc_domain::EnrollmentMode;
use fc_store::certs::{self, CertState, NewCert, Target};
use fc_store::links::{self, NewLink};
use fc_store::{authority, cert_auth, enrollments};
use std::time::Duration;
use time::OffsetDateTime;

const EMPTY_ORIGIN: serde_json::Value = serde_json::Value::Null;

/// Pruning and rolling up act on every link and every use row in the database, whoever made them: the tests that call
/// them, or count what they act on, run one at a time.
static LINK_MAINTENANCE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The authority table has one row for the whole database: tests that touch it run one at a time.
static AUTHORITY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn new_link<'a>(id: &'a str, code: &'a str, mode: &'a EnrollmentMode, params: &'a Params, max_uses: i32, secs: f64) -> NewLink<'a> {
    NewLink { id, code, mode, params, max_uses, expires_in_secs: secs, created_by: "test", note: "", identity_source: None }
}

async fn mint(pool: &fc_store::PgPool, max_uses: i32, secs: f64) -> (String, String) {
    let (id, code) = (uniq("link"), uniq("code"));
    let mut c = pool.acquire().await.unwrap();
    links::create(&mut c, &new_link(&id, &code, &EnrollmentMode::Device, &Params::new(), max_uses, secs)).await.unwrap();
    (id, code)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_one_of_many_concurrent_creators_stores_the_authority() {
    let _g = AUTHORITY.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM authority").execute(&pool).await.unwrap();
    let mut tasks = Vec::new();
    for i in 0..12u8 {
        let pool = pool.clone();
        tasks.push(tokio::spawn(async move {
            let mut c = pool.acquire().await.unwrap();
            authority::create(&mut c, &[i; 8], &[i; 16], "test").await.unwrap()
        }));
    }
    let mut won = 0;
    for t in tasks {
        won += usize::from(t.await.unwrap());
    }
    assert_eq!(won, 1, "exactly one insert wins");
    let mut c = pool.acquire().await.unwrap();
    let stored = authority::get(&mut c).await.unwrap().unwrap();
    assert_eq!(stored.cert_der.len(), 8);
    assert_eq!(stored.created_by, "test");
    // Replacing keeps one row and changes it.
    authority::replace(&mut c, b"newcert", b"newkey", "test2").await.unwrap();
    let again = authority::get(&mut c).await.unwrap().unwrap();
    assert_eq!((again.cert_der.as_slice(), again.created_by.as_str()), (b"newcert".as_slice(), "test2"));
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM authority").fetch_one(&pool).await.unwrap(), 1);
    sqlx::query("DELETE FROM authority").execute(&pool).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_creation_lock_makes_late_callers_wait_and_then_see_the_authority() {
    let _g = AUTHORITY.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM authority").execute(&pool).await.unwrap();
    let mut first = pool.begin().await.unwrap();
    authority::lock_for_creation(&mut first, 30).await.unwrap();
    let second = {
        let pool = pool.clone();
        tokio::spawn(async move {
            let mut tx = pool.begin().await.unwrap();
            authority::lock_for_creation(&mut tx, 30).await.unwrap();
            let seen = authority::get(&mut tx).await.unwrap().is_some();
            tx.commit().await.unwrap();
            seen
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!second.is_finished(), "the second creator waits for the first");
    assert!(authority::create(&mut first, b"c", b"k", "first").await.unwrap());
    first.commit().await.unwrap();
    assert!(second.await.unwrap(), "after the wait it finds the authority and creates none");
    sqlx::query("DELETE FROM authority").execute(&pool).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_code_is_found_by_its_hash_and_spent_use_by_use() {
    let pool = pool().await;
    let (id, code) = mint(&pool, 2, 600.0).await;
    let mut c = pool.acquire().await.unwrap();
    let l = links::get(&mut c, &id).await.unwrap().unwrap();
    assert_eq!((l.state, l.uses, l.max_uses), (LinkState::Active, 0, 2));
    let stored: Vec<u8> = sqlx::query_scalar("SELECT code_hash FROM enrollment_links WHERE id = $1").bind(&id).fetch_one(&pool).await.unwrap();
    assert_eq!(stored.len(), 32, "only a hash is stored");
    assert!(!stored.windows(code.len()).any(|w| w == code.as_bytes()));

    assert!(links::take_use(&mut c, "no-such-code", "ch", 60.0, fc_domain::IdentityKind::Scep).await.unwrap().is_none());
    let one = links::take_use(&mut c, &code, &uniq("ch"), 60.0, fc_domain::IdentityKind::Scep).await.unwrap().unwrap();
    assert_eq!(one.link_id, id);
    links::take_use(&mut c, &code, &uniq("ch"), 60.0, fc_domain::IdentityKind::Scep).await.unwrap().unwrap();
    assert!(links::take_use(&mut c, &code, &uniq("ch"), 60.0, fc_domain::IdentityKind::Scep).await.unwrap().is_none(), "used up");
    let l = links::get(&mut c, &id).await.unwrap().unwrap();
    assert_eq!((l.state, l.uses), (LinkState::UsedUp, 2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_requests_cannot_both_take_the_last_use() {
    let pool = pool().await;
    for _ in 0..5 {
        let (id, code) = mint(&pool, 1, 600.0).await;
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let (pool, code) = (pool.clone(), code.clone());
            tasks.push(tokio::spawn(async move {
                let mut tx = pool.begin().await.unwrap();
                let got = links::take_use(&mut tx, &code, &uniq("ch"), 60.0, fc_domain::IdentityKind::Scep).await.unwrap();
                tx.commit().await.unwrap();
                got.is_some()
            }));
        }
        let mut won = 0;
        for t in tasks {
            won += usize::from(t.await.unwrap());
        }
        assert_eq!(won, 1, "exactly one of eight concurrent requests gets the last use");
        let mut c = pool.acquire().await.unwrap();
        assert_eq!(links::get(&mut c, &id).await.unwrap().unwrap().uses, 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_challenge_works_once_even_when_two_devices_race_for_it() {
    let pool = pool().await;
    for _ in 0..5 {
        let (id, code) = mint(&pool, 1, 600.0).await;
        let challenge = uniq("challenge");
        {
            let mut c = pool.acquire().await.unwrap();
            links::take_use(&mut c, &code, &challenge, 600.0, fc_domain::IdentityKind::Scep).await.unwrap().unwrap();
        }
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let (pool, challenge) = (pool.clone(), challenge.clone());
            tasks.push(tokio::spawn(async move {
                let mut tx = pool.begin().await.unwrap();
                let got = links::consume_challenge(&mut tx, &challenge).await.unwrap();
                // The issuing work happens while the row is held.
                tokio::time::sleep(Duration::from_millis(20)).await;
                tx.commit().await.unwrap();
                got
            }));
        }
        let mut winners = Vec::new();
        for t in tasks {
            if let Some(w) = t.await.unwrap() {
                winners.push(w);
            }
        }
        assert_eq!(winners.len(), 1);
        assert_eq!(winners[0].link_id.as_deref(), Some(id.as_str()));
        let mut c = pool.acquire().await.unwrap();
        assert!(links::consume_challenge(&mut c, &challenge).await.unwrap().is_none(), "and it stays used");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_challenge_consumed_in_a_transaction_that_rolls_back_is_still_there() {
    let pool = pool().await;
    let (_, code) = mint(&pool, 1, 600.0).await;
    let challenge = uniq("challenge");
    let mut c = pool.acquire().await.unwrap();
    links::take_use(&mut c, &code, &challenge, 600.0, fc_domain::IdentityKind::Scep).await.unwrap().unwrap();
    {
        let mut tx = pool.begin().await.unwrap();
        assert!(links::consume_challenge(&mut tx, &challenge).await.unwrap().is_some());
        tx.rollback().await.unwrap();
    }
    assert!(links::consume_challenge(&mut c, &challenge).await.unwrap().is_some(), "a certificate that could not be made does not burn the challenge");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn codes_and_challenges_expire() {
    let pool = pool().await;
    let (id, code) = mint(&pool, 3, 0.4).await;
    let mut c = pool.acquire().await.unwrap();
    let challenge = uniq("challenge");
    links::take_use(&mut c, &code, &challenge, 600.0, fc_domain::IdentityKind::Scep).await.unwrap().unwrap();
    let expiry: OffsetDateTime = sqlx::query_scalar("SELECT expires_at FROM scep_challenges WHERE link_id = $1").bind(&id).fetch_one(&pool).await.unwrap();
    let link_expiry = links::get(&mut c, &id).await.unwrap().unwrap().expires_at;
    assert_eq!(expiry, link_expiry, "a challenge never outlives its code");
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(links::take_use(&mut c, &code, &uniq("ch"), 60.0, fc_domain::IdentityKind::Scep).await.unwrap().is_none(), "expired code");
    assert!(links::consume_challenge(&mut c, &challenge).await.unwrap().is_none(), "expired challenge");
    assert_eq!(links::get(&mut c, &id).await.unwrap().unwrap().state, LinkState::Expired);

    // A challenge of its own, short.
    let open = uniq("open");
    links::put_open_challenge(&mut c, &open, 0.3).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(links::consume_challenge(&mut c, &open).await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_challenge_belongs_to_no_link() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let open = uniq("open");
    links::put_open_challenge(&mut c, &open, 60.0).await.unwrap();
    let got = links::consume_challenge(&mut c, &open).await.unwrap().unwrap();
    assert_eq!(got.link_id, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoking_a_code_stops_it_and_its_unused_challenges() {
    let pool = pool().await;
    let (id, code) = mint(&pool, 5, 600.0).await;
    let mut c = pool.acquire().await.unwrap();
    let challenge = uniq("challenge");
    links::take_use(&mut c, &code, &challenge, 600.0, fc_domain::IdentityKind::Scep).await.unwrap().unwrap();
    assert_eq!(links::revoke(&mut c, &id, "alice").await.unwrap(), Some(true));
    assert_eq!(links::revoke(&mut c, &id, "alice").await.unwrap(), Some(false), "repeatable");
    assert_eq!(links::revoke(&mut c, "no-such-link", "alice").await.unwrap(), None);
    assert!(links::consume_challenge(&mut c, &challenge).await.unwrap().is_none(), "the unused challenge went with the code");
    assert!(links::take_use(&mut c, &code, &uniq("ch"), 60.0, fc_domain::IdentityKind::Scep).await.unwrap().is_none());
    let l = links::get(&mut c, &id).await.unwrap().unwrap();
    assert_eq!((l.state, l.revoked_by.as_str()), (LinkState::Revoked, "alice"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn links_list_by_state_and_page() {
    let pool = pool().await;
    // Ids are UUIDs version 7 in production, which sort by creation; here they are named to sort the same way.
    let run = uniq("page");
    let mut ids = Vec::new();
    for i in 0..3 {
        let (id, code) = (format!("{run}-{i}"), uniq("code"));
        let mut c = pool.acquire().await.unwrap();
        links::create(&mut c, &new_link(&id, &code, &EnrollmentMode::Device, &Params::new(), 1, 600.0)).await.unwrap();
        ids.push(id);
    }
    let mut c = pool.acquire().await.unwrap();
    links::revoke(&mut c, &ids[1], "t").await.unwrap();
    let revoked = links::list(&mut c, Some(LinkState::Revoked), 1000, None).await.unwrap();
    assert!(revoked.iter().any(|l| l.id == ids[1]) && revoked.iter().all(|l| l.state == LinkState::Revoked));
    let active = links::list(&mut c, Some(LinkState::Active), 1000, None).await.unwrap();
    assert!(active.iter().any(|l| l.id == ids[0]) && !active.iter().any(|l| l.id == ids[1]));
    let page = links::list(&mut c, None, 2, Some(&ids[0])).await.unwrap();
    assert_eq!(page.first().map(|l| l.id.as_str()), Some(ids[1].as_str()), "keyset paging after an id");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn params_and_mode_round_trip() {
    let pool = pool().await;
    let mut params = Params::new();
    params.insert("team".into(), "ops".into());
    let mode = EnrollmentMode::UserEnrollment { managed_apple_id: "a@example.com".into() };
    let (id, code) = (uniq("link"), uniq("code"));
    let mut c = pool.acquire().await.unwrap();
    links::create(&mut c, &new_link(&id, &code, &mode, &params, 1, 60.0)).await.unwrap();
    let handed = links::take_use(&mut c, &code, &uniq("ch"), 60.0, fc_domain::IdentityKind::Scep).await.unwrap().unwrap();
    assert_eq!((handed.mode, handed.params), (mode, params));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pruning_deletes_expired_challenges_and_old_codes_only() {
    let _g = LINK_MAINTENANCE.lock().await;
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let (old, _) = mint(&pool, 1, 600.0).await;
    sqlx::query("UPDATE enrollment_links SET expires_at = now() - interval '3 days' WHERE id = $1").bind(&old).execute(&pool).await.unwrap();
    let (recent, _) = mint(&pool, 1, 600.0).await;
    sqlx::query("UPDATE enrollment_links SET expires_at = now() - interval '1 minute' WHERE id = $1").bind(&recent).execute(&pool).await.unwrap();
    let (live, live_code) = mint(&pool, 1, 600.0).await;
    let (dead, dead_code) = mint(&pool, 1, 600.0).await;
    links::take_use(&mut c, &dead_code, &uniq("ch"), 60.0, fc_domain::IdentityKind::Scep).await.unwrap().unwrap();
    sqlx::query("UPDATE scep_challenges SET expires_at = now() - interval '1 second' WHERE link_id = $1").bind(&dead).execute(&pool).await.unwrap();
    links::take_use(&mut c, &live_code, &uniq("ch"), 600.0, fc_domain::IdentityKind::Scep).await.unwrap().unwrap();

    let (challenges, link_rows) = links::prune(&mut c, 86_400.0).await.unwrap();
    assert!(challenges >= 1 && link_rows >= 1);
    assert!(links::get(&mut c, &old).await.unwrap().is_none(), "expired three days ago: gone");
    assert!(links::get(&mut c, &recent).await.unwrap().is_some(), "expired a minute ago: still listed");
    assert!(links::get(&mut c, &live).await.unwrap().is_some());
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM scep_challenges WHERE link_id = $1").bind(&dead).fetch_one(&pool).await.unwrap();
    assert_eq!(left, 0);
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM scep_challenges WHERE link_id = $1").bind(&live).fetch_one(&pool).await.unwrap();
    assert_eq!(kept, 1);
}

fn cert<'a>(sha: &'a [u8], serial: &'a str, cn: &'a str, link: Option<&'a str>) -> NewCert<'a> {
    NewCert { sha256: sha, serial, subject: "CN=x", common_name: cn, not_after: OffsetDateTime::now_utc() + time::Duration::days(365), link_id: link, enrollment_id: None, renewed_from: None, issued_via: "scep", attested: None, origin: &EMPTY_ORIGIN }
}

fn sha(_tag: &str) -> Vec<u8> {
    [uuid::Uuid::new_v4().as_bytes().as_slice(), uuid::Uuid::new_v4().as_bytes().as_slice()].concat()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn issued_certificates_are_recorded_bound_listed_and_revoked() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let run = uniq("r");
    let (s1, s2, s3) = (sha(&format!("{run}1")), sha(&format!("{run}2")), sha(&format!("{run}3")));
    let (n1, n2, n3) = (format!("{run}1"), format!("{run}2"), format!("{run}3"));
    let link = uniq("link");
    certs::insert(&mut c, &cert(&s1, &n1, "dev1", Some(&link))).await.unwrap();
    certs::insert(&mut c, &cert(&s2, &n2, "dev2", Some(&link))).await.unwrap();
    certs::insert(&mut c, &cert(&s3, &n3, "dev3", None)).await.unwrap();
    assert!(certs::insert(&mut c, &cert(&s1, &n1, "dev1", None)).await.is_err(), "a certificate is recorded once");

    let dev = id(&uniq("device"));
    seed(&pool, std::slice::from_ref(&dev)).await;
    assert!(certs::bind(&mut c, &s1, &dev).await.unwrap());
    cert_auth::associate(&mut c, &dev, &s1).await.unwrap();
    let got = certs::get_by_sha(&mut c, &s1).await.unwrap().unwrap();
    assert_eq!((got.state, got.enrollment_id.as_ref(), got.link_id.as_deref(), got.common_name.as_str()), (CertState::Active, Some(&dev), Some(link.as_str()), "dev1"));
    assert_eq!(certs::get_by_serial(&mut c, &n2).await.unwrap().unwrap().sha256, s2);

    let filter = certs::Filter { link_id: Some(&link), ..Default::default() };
    assert_eq!(certs::list(&mut c, &filter, 100, None).await.unwrap().len(), 2);
    let filter = certs::Filter { enrollment_id: Some(dev.as_str()), ..Default::default() };
    assert_eq!(certs::list(&mut c, &filter, 100, None).await.unwrap().len(), 1);
    let page = certs::list(&mut c, &certs::Filter { link_id: Some(&link), ..Default::default() }, 1, None).await.unwrap();
    let next = certs::list(&mut c, &certs::Filter { link_id: Some(&link), ..Default::default() }, 1, Some(page[0].seq)).await.unwrap();
    assert_eq!((page.len(), next.len(), next[0].serial.as_str()), (1, 1, n2.as_str()));

    // Revoking by serial takes the certificate off the device's record and says who to tell.
    let r = certs::revoke(&mut c, Target::Serial(&n1), "lost", "alice").await.unwrap();
    assert_eq!((r.serials.as_slice(), r.devices.as_slice()), (std::slice::from_ref(&n1), std::slice::from_ref(&dev.0)));
    assert!(!cert_auth::is_associated(&mut c, &dev, &s1).await.unwrap());
    let got = certs::get_by_sha(&mut c, &s1).await.unwrap().unwrap();
    assert_eq!((got.state, got.revoked_by.as_str(), got.revoke_note.as_str()), (CertState::Revoked, "alice", "lost"));
    assert!(cert_auth::facts(&mut c, &dev, &s1).await.unwrap().revoked);
    assert!(!cert_auth::facts(&mut c, &dev, &s2).await.unwrap().revoked);
    assert!(certs::revoke(&mut c, Target::Serial(&n1), "", "alice").await.unwrap().serials.is_empty(), "repeatable");

    // By link: the remaining active one of the link. By enrollment: nothing active is left for the device.
    let r = certs::revoke(&mut c, Target::Link(&link), "", "bob").await.unwrap();
    assert_eq!(r.serials, std::slice::from_ref(&n2));
    assert!(certs::revoke(&mut c, Target::Enrollment(dev.as_str()), "", "bob").await.unwrap().serials.is_empty());
    let revoked = certs::list(&mut c, &certs::Filter { state: Some(CertState::Revoked), link_id: Some(&link), ..Default::default() }, 100, None).await.unwrap();
    assert_eq!(revoked.len(), 2);

    // By enrollment, on a fresh binding.
    certs::bind(&mut c, &s3, &dev).await.unwrap();
    let r = certs::revoke(&mut c, Target::Enrollment(dev.as_str()), "", "bob").await.unwrap();
    assert_eq!(r.serials, std::slice::from_ref(&n3));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_certificates_are_listed_as_expired_and_forgetting_unbinds() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let run = uniq("r");
    let s = sha(&run);
    let mut n = cert(&s, &run, "cn", None);
    n.not_after = OffsetDateTime::now_utc() - time::Duration::days(1);
    certs::insert(&mut c, &n).await.unwrap();
    assert_eq!(certs::get_by_sha(&mut c, &s).await.unwrap().unwrap().state, CertState::Expired);

    let s2 = sha(&format!("{run}b"));
    certs::insert(&mut c, &cert(&s2, &format!("{run}b"), "cn", None)).await.unwrap();
    let dev = id(&uniq("device"));
    seed(&pool, std::slice::from_ref(&dev)).await;
    certs::bind(&mut c, &s2, &dev).await.unwrap();
    assert!(enrollments::forget(&mut c, &dev).await.unwrap());
    assert_eq!(certs::get_by_sha(&mut c, &s2).await.unwrap().unwrap().enrollment_id, None, "a forgotten device no longer holds the certificate");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewal_is_put_on_record_only_for_an_enrollment_that_exists() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let dev = id(&uniq("device"));
    seed(&pool, std::slice::from_ref(&dev)).await;
    let s = sha(&uniq("renewed"));
    assert!(certs::associate_renewal(&mut c, &dev, &s).await.unwrap());
    assert!(cert_auth::is_associated(&mut c, &dev, &s).await.unwrap());
    let gone = id(&uniq("gone"));
    assert!(!certs::associate_renewal(&mut c, &gone, &s).await.unwrap(), "no enrollment, no record, no error");
}

// ---------------------------------------------------------------------------------------------------------------
// Counting the uses of a link without a row that every enrollment waits for
// ---------------------------------------------------------------------------------------------------------------

async fn pending_rows(pool: &fc_store::PgPool, link: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM enrollment_link_uses WHERE link_id = $1").bind(link).fetch_one(pool).await.unwrap()
}

async fn stored_counter(pool: &fc_store::PgPool, link: &str) -> i32 {
    sqlx::query_scalar("SELECT uses FROM enrollment_links WHERE id = $1").bind(link).fetch_one(pool).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_with_a_large_limit_counts_in_rows_and_a_roll_up_folds_them_into_its_counter() {
    let _g = LINK_MAINTENANCE.lock().await;
    let pool = pool().await;
    let limit = links::EXACT_BELOW + 2;
    let (id, code) = mint(&pool, limit, 600.0).await;
    let mut c = pool.acquire().await.unwrap();
    for _ in 0..3 {
        assert!(links::take_use(&mut c, &code, &uniq("ch"), 60.0, fc_domain::IdentityKind::Scep).await.unwrap().is_some());
    }
    // The use is counted in a row, not on the link's row; reading the link adds the two.
    assert_eq!((stored_counter(&pool, &id).await, pending_rows(&pool, &id).await), (0, 3));
    assert_eq!(links::get(&mut c, &id).await.unwrap().unwrap().uses, 3);

    links::roll_up_uses(&mut c).await.unwrap();
    assert_eq!((stored_counter(&pool, &id).await, pending_rows(&pool, &id).await), (3, 0), "folded, once");
    assert_eq!(links::get(&mut c, &id).await.unwrap().unwrap().uses, 3, "the count a reader sees does not change when it is folded");

    // Up to the limit, across a roll-up, and not past it when the uses come one after another.
    for _ in 3..limit - 1 {
        assert!(links::take_use(&mut c, &code, &uniq("ch"), 60.0, fc_domain::IdentityKind::Scep).await.unwrap().is_some());
    }
    links::roll_up_uses(&mut c).await.unwrap();
    assert!(links::take_use(&mut c, &code, &uniq("ch"), 60.0, fc_domain::IdentityKind::Scep).await.unwrap().is_some(), "the last one");
    assert!(links::take_use(&mut c, &code, &uniq("ch"), 60.0, fc_domain::IdentityKind::Scep).await.unwrap().is_none(), "used up");
    let l = links::get(&mut c, &id).await.unwrap().unwrap();
    assert_eq!((l.state, l.uses), (LinkState::UsedUp, limit));
    // A request that rolls back leaves no use.
    let (id2, code2) = mint(&pool, links::EXACT_BELOW, 600.0).await;
    let mut tx = pool.begin().await.unwrap();
    assert!(links::take_use(&mut tx, &code2, &uniq("ch"), 60.0, fc_domain::IdentityKind::Scep).await.unwrap().is_some());
    tx.rollback().await.unwrap();
    assert_eq!(links::get(&mut c, &id2).await.unwrap().unwrap().uses, 0);
    // Pruning a link takes its rows (and its challenges) with it. (A grace of an hour: only links that expired more than an
    // hour ago go, not another test's link that has just expired.)
    sqlx::query("UPDATE enrollment_links SET expires_at = now() - interval '2 hours' WHERE id = $1").bind(&id).execute(&pool).await.unwrap();
    links::take_use(&mut c, &code2, &uniq("ch"), 60.0, fc_domain::IdentityKind::Scep).await.unwrap();
    links::prune(&mut c, 3600.0).await.unwrap();
    assert!(links::get(&mut c, &id).await.unwrap().is_none());
    assert_eq!(pending_rows(&pool, &id).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_small_limit_is_exact_and_a_large_one_is_exceeded_by_less_than_the_requests_in_flight() {
    let _g = LINK_MAINTENANCE.lock().await;
    let pool = pool().await; // 30 connections: at most 30 requests are in flight at once
    let run = |max_uses: i32| {
        let pool = pool.clone();
        async move {
            let (id, code) = mint(&pool, max_uses, 600.0).await;
            let mut tasks = Vec::new();
            for _ in 0..300 {
                let (pool, code) = (pool.clone(), code.clone());
                tasks.push(tokio::spawn(async move {
                    let mut tx = pool.begin().await.unwrap();
                    let got = links::take_use(&mut tx, &code, &uniq("ch"), 60.0, fc_domain::IdentityKind::Scep).await.unwrap();
                    // Hold the transaction open a moment, as a slow commit does, so requests really overlap.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    tx.commit().await.unwrap();
                    got.is_some()
                }));
            }
            let mut admitted = 0;
            for t in tasks {
                admitted += i32::from(t.await.unwrap());
            }
            (id, admitted)
        }
    };
    let (_, admitted) = run(links::EXACT_BELOW - 1).await;
    assert_eq!(admitted, links::EXACT_BELOW - 1, "below the threshold the limit is exact");
    let (id, admitted) = run(links::EXACT_BELOW).await;
    assert!((links::EXACT_BELOW..=links::EXACT_BELOW + 29).contains(&admitted), "admitted {admitted} of a limit of {}: more than the 29 others in flight", links::EXACT_BELOW);
    let mut c = pool.acquire().await.unwrap();
    assert_eq!(links::get(&mut c, &id).await.unwrap().unwrap().uses, admitted, "every admitted use is counted, once");
    // Two roll-ups at once fold each use once.
    let (a, b) = (pool.clone(), pool.clone());
    tokio::join!(
        async move { links::roll_up_uses(&mut a.acquire().await.unwrap()).await.unwrap() },
        async move { links::roll_up_uses(&mut b.acquire().await.unwrap()).await.unwrap() }
    );
    links::roll_up_uses(&mut c).await.unwrap();
    assert_eq!((stored_counter(&pool, &id).await, pending_rows(&pool, &id).await), (admitted, 0));
}

/// One test at a time may own the slow-commit table.
static SLOW_COMMIT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// What a commit that waits for a replica looks like to the rest of the system: the transaction holds everything it has
/// locked for this long before it is over. A deferred constraint trigger runs at commit, after the statements and before
/// the locks are released.
async fn make_commits_slow(pool: &fc_store::PgPool, seconds: f64) {
    sqlx::query("CREATE TABLE IF NOT EXISTS test_slow_commit (n int)").execute(pool).await.unwrap();
    sqlx::query(&format!("CREATE OR REPLACE FUNCTION test_slow_commit_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep({seconds}); RETURN NULL; END $$")).execute(pool).await.unwrap();
    sqlx::query("DROP TRIGGER IF EXISTS test_slow_commit_trg ON test_slow_commit").execute(pool).await.unwrap();
    sqlx::query("CREATE CONSTRAINT TRIGGER test_slow_commit_trg AFTER INSERT ON test_slow_commit DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION test_slow_commit_fn()")
        .execute(pool)
        .await
        .unwrap();
}

/// What a device that enrolls through a link does in the store: spends a use, records its enrollment and certificate, and
/// commits (slowly).
async fn enroll_through(pool: &fc_store::PgPool, code: &str) -> bool {
    let mut tx = pool.begin().await.unwrap();
    let Some(_) = links::take_use(&mut tx, code, &uniq("ch"), 60.0, fc_domain::IdentityKind::Scep).await.unwrap() else { return false };
    let d = id(&uniq("slow-dev"));
    let info = enrollments::AuthenticateInfo { topic: "com.apple.mgmt.test", serial_number: None, model: None, os_version: None, device_name: None };
    enrollments::authenticate(&mut tx, &fc_domain::Resolved { id: d.clone(), kind: fc_domain::EnrollmentKind::Device, parent: None }, &info).await.unwrap();
    cert_auth::replace(&mut tx, &d, uniq("cert").as_bytes()).await.unwrap();
    sqlx::query("INSERT INTO test_slow_commit VALUES (1)").execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    true
}

async fn enroll_many(pool: &fc_store::PgPool, code: &str, n: usize) -> (usize, Duration) {
    let started = std::time::Instant::now();
    let tasks: Vec<_> = (0..n)
        .map(|_| {
            let (pool, code) = (pool.clone(), code.to_owned());
            tokio::spawn(async move { enroll_through(&pool, &code).await })
        })
        .collect();
    let mut done = 0;
    for t in tasks {
        done += usize::from(t.await.unwrap());
    }
    (done, started.elapsed())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrollments_through_one_link_do_not_queue_behind_each_other_when_every_commit_is_slow() {
    let _g = SLOW_COMMIT.lock().await;
    let pool = pool().await;
    const COMMIT: f64 = 0.25;
    make_commits_slow(&pool, COMMIT).await;

    // The control: a link whose limit is exact counts on its row, and its enrollments do queue (the harness shows the
    // problem it is meant to show). 12 enrollments, each holding the row for one commit.
    let (_, small_code) = mint(&pool, links::EXACT_BELOW - 1, 600.0).await;
    let (done, took) = enroll_many(&pool, &small_code, 12).await;
    assert_eq!(done, 12);
    assert!(took >= Duration::from_secs_f64(12.0 * COMMIT * 0.9), "the control should serialize on the row: {took:?}");

    // 200 enrollments through one link with a large limit: the 30 connections are the only limit, so about seven rounds
    // of one commit each, not 200.
    let (_, code) = mint(&pool, 100_000, 600.0).await;
    let (done, took) = enroll_many(&pool, &code, 200).await;
    assert_eq!(done, 200, "all of them are admitted");
    assert!(took < Duration::from_secs_f64(200.0 * COMMIT / 5.0), "200 enrollments took {took:?}: they queued behind each other (one after another would be {:.0}s)", 200.0 * COMMIT);
    sqlx::query("DROP TABLE test_slow_commit").execute(&pool).await.unwrap();
}
