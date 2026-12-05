mod common;
use common::*;
use fc_domain::EnrollmentKind;
use fc_store::enrollments::{self as e, AuthenticateInfo, TokenInfo};
use fc_store::{cert_auth, commands};
use time::OffsetDateTime;

fn info() -> AuthenticateInfo<'static> {
    AuthenticateInfo { topic: "com.apple.mgmt.test", serial_number: Some("C02X"), model: Some("Mac14,2"), os_version: Some("15.1"), device_name: Some("Mac") }
}

fn tok(t: &[u8]) -> TokenInfo<'_> {
    TokenInfo { topic: "com.apple.mgmt.test", token: t, push_magic: "MAGIC", unlock_token: None }
}

#[tokio::test(flavor = "multi_thread")]
async fn authenticate_token_update_checkout_lifecycle() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let d = uniq("dev");
    let dev = device(&d);

    e::authenticate(&mut c, &dev, &info()).await.unwrap();
    let got = e::get(&mut c, &dev.id).await.unwrap().unwrap();
    assert!(!got.enabled);
    assert_eq!(got.kind, EnrollmentKind::Device);
    assert_eq!(got.serial_number.as_deref(), Some("C02X"));
    assert!(got.authenticate_at.is_some());
    assert_eq!(got.token_update_tally, 0);

    let t = TokenInfo { unlock_token: Some(b"sealed-unlock"), ..tok(b"tok1") };
    assert_eq!(e::token_update(&mut c, &dev, &t).await.unwrap(), 1);
    let got = e::get(&mut c, &dev.id).await.unwrap().unwrap();
    assert!(got.enabled && !got.push_invalid);
    assert_eq!(got.push_token.as_deref(), Some(&b"tok1"[..]));
    assert_eq!(got.push_magic.as_deref(), Some("MAGIC"));
    assert_eq!(e::get_unlock_token(&mut c, &dev.id).await.unwrap().as_deref(), Some(&b"sealed-unlock"[..]));

    // A second TokenUpdate without an unlock token keeps the old one and raises the tally.
    assert_eq!(e::token_update(&mut c, &dev, &tok(b"tok2")).await.unwrap(), 2);
    assert_eq!(e::get_unlock_token(&mut c, &dev.id).await.unwrap().as_deref(), Some(&b"sealed-unlock"[..]));

    assert!(e::checkout(&mut c, &dev.id).await.unwrap());
    let got = e::get(&mut c, &dev.id).await.unwrap().unwrap();
    assert!(!got.enabled);
    assert_eq!(got.token_update_tally, 0);
    assert!(!e::checkout(&mut c, &id("nobody-here")).await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn authenticate_resets_the_device_its_users_and_its_queue() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let d = uniq("dev");
    let dev = device(&d);
    let usr = user(&d, "alice");
    e::authenticate(&mut c, &dev, &info()).await.unwrap();
    e::token_update(&mut c, &dev, &TokenInfo { unlock_token: Some(b"u"), ..tok(b"t") }).await.unwrap();
    // The user channel arrives with no Authenticate of its own.
    assert_eq!(e::token_update(&mut c, &usr, &tok(b"ut")).await.unwrap(), 1);
    let u = e::get(&mut c, &usr.id).await.unwrap().unwrap();
    assert_eq!((u.kind, u.parent.as_ref()), (EnrollmentKind::User, Some(&dev.id)));
    e::set_bootstrap_token(&mut c, &dev.id, b"bs").await.unwrap();

    commands::enqueue(&mut c, &command(&uniq("c1")), &[dev.id.clone(), usr.id.clone()]).await.unwrap();
    // One answered command stays as history.
    let done = command(&uniq("c2"));
    commands::enqueue(&mut c, &done, std::slice::from_ref(&dev.id)).await.unwrap();
    commands::finish(&mut c, &dev.id, &done.uuid, fc_domain::QueueState::Acknowledged, b"r").await.unwrap();

    e::authenticate(&mut c, &dev, &info()).await.unwrap();
    for id in [&dev.id, &usr.id] {
        let g = e::get(&mut c, id).await.unwrap().unwrap();
        assert!(!g.enabled && g.push_token.is_none() && g.push_magic.is_none() && g.token_update_tally == 0, "{id}");
        let pending = commands::list(&mut c, id, 10, None, false).await.unwrap().into_iter().filter(|q| q.state.is_pending()).count();
        assert_eq!(pending, 0);
    }
    assert!(e::get_unlock_token(&mut c, &dev.id).await.unwrap().is_none());
    assert!(e::get_bootstrap_token(&mut c, &dev.id).await.unwrap().is_none());
    assert_eq!(commands::list(&mut c, &dev.id, 10, None, false).await.unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn checkout_disables_user_channels_and_clears_pending() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let d = uniq("dev");
    let (dev, usr) = (device(&d), user(&d, "bob"));
    e::token_update(&mut c, &dev, &tok(b"t")).await.unwrap();
    e::token_update(&mut c, &usr, &tok(b"u")).await.unwrap();
    commands::enqueue(&mut c, &command(&uniq("c")), &[dev.id.clone(), usr.id.clone()]).await.unwrap();
    assert!(e::checkout(&mut c, &dev.id).await.unwrap());
    assert!(!e::get(&mut c, &usr.id).await.unwrap().unwrap().enabled);
    assert!(commands::list(&mut c, &usr.id, 10, None, false).await.unwrap().is_empty());
    assert!(commands::list(&mut c, &dev.id, 10, None, false).await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn list_pages_by_id_and_filters() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let p = uniq("lst");
    let ids: Vec<_> = (0..7).map(|i| format!("{p}-{i}")).collect();
    for (i, d) in ids.iter().enumerate() {
        let dev = device(d);
        e::token_update(&mut c, &dev, &tok(b"t")).await.unwrap();
        if i == 3 {
            e::token_update(&mut c, &user(d, "u"), &tok(b"u")).await.unwrap();
            e::checkout(&mut c, &dev.id).await.unwrap();
        }
    }
    // Page through everything with this prefix, 3 at a time.
    let mut seen = Vec::new();
    let mut after = Some(id(&format!("{p}-")));
    loop {
        let page = e::list(&mut c, 3, after.as_ref(), false, false).await.unwrap();
        let mine: Vec<_> = page.iter().filter(|x| x.id.as_str().starts_with(&p)).map(|x| x.id.0.clone()).collect();
        if page.is_empty() || mine.is_empty() {
            break;
        }
        after = page.last().map(|x| x.id.clone());
        seen.extend(mine);
    }
    assert_eq!(seen.len(), 8); // 7 devices and one user channel
    assert!(seen.windows(2).all(|w| w[0] < w[1]));

    let all = e::list(&mut c, 1000, Some(&id(&format!("{p}-"))), false, true).await.unwrap();
    let mine: Vec<_> = all.iter().filter(|x| x.id.as_str().starts_with(&p)).collect();
    assert_eq!(mine.len(), 7);
    let enabled = e::list(&mut c, 1000, Some(&id(&format!("{p}-"))), true, false).await.unwrap();
    assert_eq!(enabled.iter().filter(|x| x.id.as_str().starts_with(&p)).count(), 6); // device 3 is checked out; its user channel is disabled with it
}

#[tokio::test(flavor = "multi_thread")]
async fn forget_removes_everything_of_the_device() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let d = uniq("dev");
    let (dev, usr) = (device(&d), user(&d, "u"));
    e::token_update(&mut c, &dev, &tok(b"t")).await.unwrap();
    e::token_update(&mut c, &usr, &tok(b"u")).await.unwrap();
    cert_auth::associate(&mut c, &dev.id, b"hash").await.unwrap();
    commands::enqueue(&mut c, &command(&uniq("c")), &[dev.id.clone(), usr.id.clone()]).await.unwrap();
    fc_store::push::enqueue_push(&mut c, std::slice::from_ref(&dev.id), OffsetDateTime::now_utc()).await.unwrap();

    assert!(e::forget(&mut c, &dev.id).await.unwrap());
    assert!(e::get(&mut c, &dev.id).await.unwrap().is_none());
    assert!(e::get(&mut c, &usr.id).await.unwrap().is_none());
    assert!(!cert_auth::has_any(&mut c, &dev.id).await.unwrap());
    for i in [&dev.id, &usr.id] {
        assert!(commands::list(&mut c, i, 10, None, false).await.unwrap().is_empty());
    }
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM push_queue WHERE enrollment_id = $1").bind(dev.id.as_str()).fetch_one(&mut *c).await.unwrap();
    assert_eq!(left, 0);
    assert!(!e::forget(&mut c, &dev.id).await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn bootstrap_token_and_touch_last_seen() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let d = uniq("dev");
    let dev = device(&d);
    assert!(!e::set_bootstrap_token(&mut c, &dev.id, b"x").await.unwrap());
    e::token_update(&mut c, &dev, &tok(b"t")).await.unwrap();
    assert!(e::get_bootstrap_token(&mut c, &dev.id).await.unwrap().is_none());
    assert!(e::set_bootstrap_token(&mut c, &dev.id, b"sealed").await.unwrap());
    assert_eq!(e::get_bootstrap_token(&mut c, &dev.id).await.unwrap().as_deref(), Some(&b"sealed"[..]));

    let ids = vec![dev.id.clone(), id("not-there")];
    let at = OffsetDateTime::now_utc() + time::Duration::hours(1);
    assert_eq!(e::touch_last_seen(&mut c, &ids, at).await.unwrap(), 1);
    let g = e::get(&mut c, &dev.id).await.unwrap().unwrap();
    assert_eq!(g.last_seen_at.unwrap().unix_timestamp(), at.unix_timestamp());
    // An older timestamp does not move it back.
    assert_eq!(e::touch_last_seen(&mut c, &ids, OffsetDateTime::now_utc()).await.unwrap(), 0);
    assert_eq!(e::touch_last_seen(&mut c, &[], at).await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn cert_auth_records() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let (a, b) = (device(&uniq("a")), device(&uniq("b")));
    e::token_update(&mut c, &a, &tok(b"t")).await.unwrap();
    e::token_update(&mut c, &b, &tok(b"t")).await.unwrap();
    let h1 = uniq("h1").into_bytes();
    let h2 = uniq("h2").into_bytes();
    assert!(!cert_auth::has_any(&mut c, &a.id).await.unwrap());
    cert_auth::associate(&mut c, &a.id, &h1).await.unwrap();
    cert_auth::associate(&mut c, &a.id, &h1).await.unwrap(); // duplicate is ignored
    cert_auth::associate(&mut c, &b.id, &h1).await.unwrap();
    assert!(cert_auth::has_any(&mut c, &a.id).await.unwrap());
    assert!(cert_auth::is_associated(&mut c, &a.id, &h1).await.unwrap());
    assert!(!cert_auth::is_associated(&mut c, &a.id, &h2).await.unwrap());
    let mut want = vec![a.id.clone(), b.id.clone()];
    want.sort();
    assert_eq!(cert_auth::enrollments_for_hash(&mut c, &h1).await.unwrap(), want);
    assert!(cert_auth::enrollments_for_hash(&mut c, &h2).await.unwrap().is_empty());
}
