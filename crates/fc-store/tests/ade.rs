//! Apple Business tables against Postgres: the page write, its change detection and ordering rules, the sweep after a
//! full fetch, assignments, profiles, tokens and the events written in bulk.

mod common;

use common::*;
use fc_domain::ade::{AdeDevice, AdeOp, AdeProfileSettings, DefineState, SyncState};
use fc_domain::link::Params;
use fc_store::ade::{self, Change, DeviceFilter};
use fc_store::{events, links, PgPool};
use std::time::Duration;
use time::OffsetDateTime;

async fn token(pool: &PgPool) -> String {
    let id = uniq("tok");
    let mut c = pool.acquire().await.unwrap();
    ade::create_token(&mut c, &id, &uniq("name"), b"cert", b"sealed-key", "test").await.unwrap();
    id
}

fn at(secs: i64) -> Option<OffsetDateTime> {
    Some(OffsetDateTime::from_unix_timestamp(1_800_000_000 + secs).unwrap())
}

fn dev(serial: &str, op: Option<AdeOp>, secs: Option<i64>) -> AdeDevice {
    AdeDevice { serial: serial.into(), model: Some("Mac14,2".into()), op, op_date: secs.and_then(at), ..Default::default() }
}

async fn page(pool: &PgPool, token: &str, epoch: i64, devices: &[AdeDevice]) -> Vec<(String, Change)> {
    let mut c = pool.acquire().await.unwrap();
    let mut out: Vec<(String, Change)> = ade::apply_page(&mut c, token, epoch, devices).await.unwrap().into_iter().map(|c| (c.serial, c.change)).collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_is_added_then_modified_then_deleted_and_an_identical_delivery_is_silent() {
    let pool = pool().await;
    let t = token(&pool).await;
    let added = page(&pool, &t, 0, &[dev("A1", Some(AdeOp::Added), Some(1)), dev("A2", Some(AdeOp::Added), Some(1))]).await;
    assert_eq!(added, [("A1".into(), Change::Added), ("A2".into(), Change::Added)]);
    // The same records again (Apple may repeat a device): nothing changed, nothing to say.
    assert!(page(&pool, &t, 0, &[dev("A1", Some(AdeOp::Added), Some(1))]).await.is_empty());
    // A change of a field.
    let mut changed = dev("A1", Some(AdeOp::Modified), Some(2));
    changed.color = Some("silver".into());
    assert_eq!(page(&pool, &t, 0, &[changed]).await, [("A1".into(), Change::Modified)]);
    // A record older than what is stored is dropped, whatever it says.
    assert!(page(&pool, &t, 0, &[dev("A1", Some(AdeOp::Deleted), Some(0))]).await.is_empty());
    let mut c = pool.acquire().await.unwrap();
    let row = ade::get_device(&mut c, Some(&t), "A1").await.unwrap().remove(0);
    assert_eq!(row.device.color.as_deref(), Some("silver"));
    assert_eq!(row.device.op, Some(AdeOp::Modified));
    drop(c);
    // Deleted, twice: the second says nothing.
    assert_eq!(page(&pool, &t, 0, &[dev("A1", Some(AdeOp::Deleted), Some(3))]).await, [("A1".into(), Change::Deleted)]);
    assert!(page(&pool, &t, 0, &[dev("A1", Some(AdeOp::Deleted), Some(4))]).await.is_empty());
    let mut c = pool.acquire().await.unwrap();
    assert!(!ade::is_known(&mut c, &t, "A1").await.unwrap());
    assert!(ade::is_known(&mut c, &t, "A2").await.unwrap());
    // Assigned to this server again later: it is added again.
    assert_eq!(page(&pool, &t, 0, &[dev("A1", Some(AdeOp::Added), Some(5))]).await, [("A1".into(), Change::Added)]);
    assert!(ade::is_known(&mut c, &t, "A1").await.unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fetched_record_has_no_date_and_replaces_what_is_stored() {
    let pool = pool().await;
    let t = token(&pool).await;
    page(&pool, &t, 0, &[dev("F1", Some(AdeOp::Added), Some(100))]).await;
    let mut fetched = dev("F1", None, None);
    fetched.description = Some("from a fetch".into());
    assert_eq!(page(&pool, &t, 1, &[fetched]).await, [("F1".into(), Change::Modified)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_fetch_after_a_restart_removes_what_it_did_not_list() {
    let pool = pool().await;
    let t = token(&pool).await;
    page(&pool, &t, 0, &[dev("S1", None, None), dev("S2", None, None), dev("S3", None, None)]).await;
    let mut c = pool.acquire().await.unwrap();
    let epoch = ade::restart_fetch(&mut c, &t).await.unwrap();
    assert_eq!(epoch, 1);
    let tok = ade::get_token(&mut c, &t).await.unwrap().unwrap();
    assert!(tok.sweep_pending && tok.cursor.is_none());
    drop(c);
    // The new fetch lists S1 and S3 only.
    page(&pool, &t, epoch, &[dev("S1", None, None), dev("S3", None, None)]).await;
    let mut c = pool.acquire().await.unwrap();
    assert_eq!(ade::sweep_unseen(&mut c, &t, epoch).await.unwrap(), ["S2"]);
    assert!(!ade::is_known(&mut c, &t, "S2").await.unwrap());
    assert!(ade::is_known(&mut c, &t, "S1").await.unwrap());
    assert!(!ade::get_token(&mut c, &t).await.unwrap().unwrap().sweep_pending);
    // Nothing is left to sweep.
    assert!(ade::sweep_unseen(&mut c, &t, epoch).await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_of_a_thousand_is_one_statement_with_a_set_based_result() {
    let pool = pool().await;
    let t = token(&pool).await;
    let devices: Vec<AdeDevice> = (0..1000).map(|i| dev(&format!("BULK{i:05}"), Some(AdeOp::Added), Some(i))).collect();
    let started = std::time::Instant::now();
    let added = page(&pool, &t, 0, &devices).await;
    assert_eq!(added.len(), 1000);
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    let mut c = pool.acquire().await.unwrap();
    assert_eq!(ade::count_devices(&mut c, &t).await.unwrap(), 1000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_list_by_token_status_and_serial_prefix_in_keyset_pages() {
    let pool = pool().await;
    let (t1, t2) = (token(&pool).await, token(&pool).await);
    let mut a: Vec<AdeDevice> = ["C02A1", "C02A2", "C02B1", "C02B2", "C02B3", "D01X"].iter().map(|s| dev(s, Some(AdeOp::Added), Some(1))).collect();
    a[1].profile_status = Some("assigned".into());
    a[1].profile_uuid = Some("P".into());
    a[4].profile_status = Some("assigned".into());
    page(&pool, &t1, 0, &a).await;
    page(&pool, &t2, 0, &[dev("C02B9", Some(AdeOp::Added), Some(1))]).await;
    let mut c = pool.acquire().await.unwrap();
    let serials = |rows: &[ade::DeviceRow]| rows.iter().map(|r| r.device.serial.clone()).collect::<Vec<_>>();

    let f = DeviceFilter { token_id: Some(&t1), serial_prefix: Some("C02B"), ..Default::default() };
    assert_eq!(serials(&ade::list_devices(&mut c, &f, 100, None).await.unwrap()), ["C02B1", "C02B2", "C02B3"]);
    let f = DeviceFilter { token_id: Some(&t1), profile_status: Some("assigned"), ..Default::default() };
    assert_eq!(serials(&ade::list_devices(&mut c, &f, 100, None).await.unwrap()), ["C02A2", "C02B3"]);
    // A prefix across tokens (the token's id orders first, then the serial).
    let f = DeviceFilter { serial_prefix: Some("C02B"), ..Default::default() };
    let all = ade::list_devices(&mut c, &f, 100, None).await.unwrap();
    assert_eq!(all.len(), 4);
    // Keyset pages of two walk the same rows once.
    let f = DeviceFilter { token_id: Some(&t1), ..Default::default() };
    let (mut seen, mut after): (Vec<String>, Option<(String, String)>) = (vec![], None);
    loop {
        let rows = ade::list_devices(&mut c, &f, 2, after.as_ref().map(|(a, b)| (a.as_str(), b.as_str()))).await.unwrap();
        if rows.is_empty() {
            break;
        }
        seen.extend(serials(&rows));
        let last = rows.last().unwrap();
        after = Some((last.token_id.clone(), last.device.serial.clone()));
    }
    assert_eq!(seen, ["C02A1", "C02A2", "C02B1", "C02B2", "C02B3", "D01X"]);
    // A deleted device is left out unless asked for.
    page(&pool, &t1, 0, &[dev("D01X", Some(AdeOp::Deleted), Some(9))]).await;
    assert_eq!(ade::list_devices(&mut c, &f, 100, None).await.unwrap().len(), 5);
    let f = DeviceFilter { token_id: Some(&t1), include_deleted: true, ..Default::default() };
    assert_eq!(ade::list_devices(&mut c, &f, 100, None).await.unwrap().len(), 6);
    // A prefix is not a pattern.
    let f = DeviceFilter { token_id: Some(&t1), serial_prefix: Some("C%"), ..Default::default() };
    assert!(ade::list_devices(&mut c, &f, 100, None).await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn assignments_are_marked_settled_in_sets_and_throttled_ones_wait() {
    let pool = pool().await;
    let t = token(&pool).await;
    let mut c = pool.acquire().await.unwrap();
    let profile = ade::create_profile(&mut c, &uniq("p"), &t, "Setup", &AdeProfileSettings::default(), "test").await.unwrap();
    drop(c);
    let mut with_profile = dev("G2", Some(AdeOp::Added), Some(1));
    with_profile.profile_uuid = Some("OLD".into());
    with_profile.profile_status = Some("assigned".into());
    page(&pool, &t, 0, &[dev("G1", Some(AdeOp::Added), Some(1)), with_profile, dev("G3", Some(AdeOp::Added), Some(1))]).await;
    let mut c = pool.acquire().await.unwrap();
    let all: Vec<String> = ["G1", "G2", "G3"].iter().map(|s| s.to_string()).collect();
    // The default profile marks only devices that have none.
    assert_eq!(ade::mark_pending_if_unassigned(&mut c, &t, &profile.id, &all).await.unwrap(), 2);
    let pending = ade::pending_assignments(&mut c, &t, 100).await.unwrap();
    assert_eq!(pending, [("G1".to_string(), profile.id.clone()), ("G3".to_string(), profile.id.clone())]);
    // Settling: success, throttled (back in a long time), failed.
    let serials = vec!["G1".to_string(), "G3".to_string()];
    ade::record_assign(&mut c, &t, &serials, &["success".into(), "throttled".into()], &[String::new(), "later".into()], 3600.0).await.unwrap();
    assert!(ade::pending_assignments(&mut c, &t, 100).await.unwrap().is_empty(), "a throttled device waits for its time");
    let g3 = ade::get_device(&mut c, Some(&t), "G3").await.unwrap().remove(0);
    assert_eq!((g3.assign_state.as_str(), g3.assign_message.as_str()), ("throttled", "later"));
    assert!(g3.assign_retry_at.is_some());
    // Due again once its time passed.
    sqlx::query("UPDATE ade_devices SET assign_retry_at = now() - interval '1 second' WHERE token_id = $1 AND serial = 'G3'").bind(&t).execute(&mut *c).await.unwrap();
    assert_eq!(ade::pending_assignments(&mut c, &t, 100).await.unwrap(), [("G3".to_string(), profile.id.clone())]);
    // A profile that devices want cannot be counted away.
    assert_eq!(ade::count_wanting(&mut c, &profile.id).await.unwrap(), 2);
    // Removing clears what is wanted.
    ade::record_removed(&mut c, &t, &["G1".to_string()], &["success".into()], &[String::new()]).await.unwrap();
    assert_eq!(ade::count_wanting(&mut c, &profile.id).await.unwrap(), 1);
    let g1 = ade::get_device(&mut c, Some(&t), "G1").await.unwrap().remove(0);
    assert_eq!((g1.assign_state.as_str(), g1.desired_profile_id), ("removed", None));
    // An explicit assignment marks only listed devices.
    let marked = ade::mark_pending(&mut c, &t, &profile.id, &["G1".into(), "NOPE".into()]).await.unwrap();
    assert_eq!(marked, ["G1"]);
    // A device Apple stops listing stops wanting a profile.
    drop(c);
    page(&pool, &t, 0, &[dev("G1", Some(AdeOp::Deleted), Some(9))]).await;
    let mut c = pool.acquire().await.unwrap();
    let g1 = ade::get_device(&mut c, Some(&t), "G1").await.unwrap().remove(0);
    assert_eq!((g1.assign_state.as_str(), g1.desired_profile_id), ("", None));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_profile_remembers_how_defining_it_went() {
    let pool = pool().await;
    let t = token(&pool).await;
    let mut c = pool.acquire().await.unwrap();
    let settings = AdeProfileSettings { is_supervised: Some(true), skip_setup_items: vec!["Passcode".into()], ..Default::default() };
    let p = ade::create_profile(&mut c, &uniq("p"), &t, "Lab", &settings, "alice").await.unwrap();
    assert_eq!((p.define_state, p.define_attempts, p.apple_uuid.clone()), (DefineState::Pending, 0, None));
    assert_eq!(p.settings, settings);
    let dup = ade::create_profile(&mut c, &uniq("p"), &t, "Lab", &settings, "alice").await;
    assert!(matches!(dup, Err(fc_store::StoreError::Ambiguous(_))), "a name is unique for its token");
    ade::record_define(&mut c, &p.id, DefineState::Defined, Some("UUID-1"), "").await.unwrap();
    let p1 = ade::get_profile(&mut c, &p.id).await.unwrap().unwrap();
    assert_eq!((p1.define_state, p1.apple_uuid.as_deref(), p1.define_attempts), (DefineState::Defined, Some("UUID-1"), 1));
    // New settings need defining again; the uuid of the old definition stays until a new one replaces it.
    let changed = AdeProfileSettings { is_supervised: Some(false), ..Default::default() };
    let p2 = ade::update_profile(&mut c, &p.id, &changed).await.unwrap().unwrap();
    assert_eq!((p2.define_state, p2.apple_uuid.as_deref()), (DefineState::Pending, Some("UUID-1")));
    // An unknown outcome keeps the old uuid and says so.
    ade::record_define(&mut c, &p.id, DefineState::Unknown, None, "timed out").await.unwrap();
    let p3 = ade::get_profile(&mut c, &p.id).await.unwrap().unwrap();
    assert_eq!((p3.define_state, p3.apple_uuid.as_deref(), p3.define_message.as_str(), p3.define_attempts), (DefineState::Unknown, Some("UUID-1"), "timed out", 2));
    ade::record_define(&mut c, &p.id, DefineState::Defined, Some("UUID-2"), "").await.unwrap();
    assert_eq!(ade::get_profile(&mut c, &p.id).await.unwrap().unwrap().apple_uuid.as_deref(), Some("UUID-2"));
    // Deleting a profile clears the token's default pointing at it, and the profiles of a deleted token go with it.
    ade::set_default_profile(&mut c, &t, Some(&p.id), true).await.unwrap();
    assert!(ade::delete_profile(&mut c, &p.id).await.unwrap());
    let tok = ade::get_token(&mut c, &t).await.unwrap().unwrap();
    assert_eq!((tok.default_profile_id, tok.auto_assign), (None, false));
    let q = ade::create_profile(&mut c, &uniq("p"), &t, "Other", &settings, "alice").await.unwrap();
    assert!(ade::delete_token(&mut c, &t).await.unwrap());
    assert!(ade::get_profile(&mut c, &q.id).await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_are_unique_by_name_store_secrets_and_track_their_sync() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let name = uniq("School");
    let id = uniq("tok");
    let t = ade::create_token(&mut c, &id, &name, b"cert", b"key", "alice").await.unwrap();
    assert_eq!((t.sync_state, t.token_sealed.is_some(), t.token_version), (SyncState::Never, false, 0));
    let again = ade::create_token(&mut c, &uniq("tok"), &name, b"c", b"k", "alice").await;
    assert!(matches!(again, Err(fc_store::StoreError::Ambiguous(_))));
    // No token yet: nothing to sync.
    assert!(!ade::due_tokens(&mut c, 900.0).await.unwrap().contains(&id));
    assert!(!ade::request_sync(&mut c, &id).await.unwrap(), "a token with no server token cannot be synced");

    let expires = OffsetDateTime::now_utc() + time::Duration::days(10);
    assert!(ade::store_token(&mut c, &id, b"sealed-token", Some(expires), None).await.unwrap());
    let t = ade::get_token(&mut c, &id).await.unwrap().unwrap();
    assert_eq!((t.token_sealed.as_deref(), t.token_version), (Some(b"sealed-token".as_slice()), 1));
    assert!(ade::due_tokens(&mut c, 900.0).await.unwrap().contains(&id), "a stored token is synced at once");
    ade::record_sync_start(&mut c, &id).await.unwrap();
    assert!(!ade::due_tokens(&mut c, 900.0).await.unwrap().contains(&id), "and then at its interval");
    assert!(ade::request_sync(&mut c, &id).await.unwrap());
    assert!(ade::due_tokens(&mut c, 900.0).await.unwrap().contains(&id), "unless asked sooner");

    // The state change is reported to the one who made it.
    assert_eq!(ade::record_sync_end(&mut c, &id, SyncState::TermsNotSigned, "terms", 0).await.unwrap(), Some(SyncState::Never));
    assert_eq!(ade::record_sync_end(&mut c, &id, SyncState::TermsNotSigned, "terms", 0).await.unwrap(), Some(SyncState::TermsNotSigned));
    assert_eq!(ade::record_sync_end(&mut c, &id, SyncState::Ok, "", 42).await.unwrap(), Some(SyncState::TermsNotSigned));
    let t = ade::get_token(&mut c, &id).await.unwrap().unwrap();
    assert_eq!((t.sync_state, t.last_sync_changes, t.last_sync_ok_at.is_some()), (SyncState::Ok, 42, true));

    // A replacement key pair becomes the token's key when a token encrypted to it is stored.
    assert!(ade::set_next_key(&mut c, &id, b"cert2", b"key2").await.unwrap());
    ade::store_token(&mut c, &id, b"sealed-2", Some(expires), Some((b"cert2", b"key2"))).await.unwrap();
    let t = ade::get_token(&mut c, &id).await.unwrap().unwrap();
    assert_eq!((t.cert_der.as_slice(), t.key_sealed.as_slice(), t.next_cert_der, t.token_version, t.sync_state), (b"cert2".as_slice(), b"key2".as_slice(), None, 2, SyncState::Never));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expiry_is_announced_once_a_day_and_measured() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    // Other tests' tokens are in the table too: look for ours.
    let (near, far) = (uniq("near"), uniq("far"));
    for (id, days) in [(&near, 3), (&far, 200)] {
        ade::create_token(&mut c, id, id, b"c", b"k", "t").await.unwrap();
        ade::store_token(&mut c, id, b"s", Some(OffsetDateTime::now_utc() + time::Duration::days(days)), None).await.unwrap();
    }
    let (soonest, tokens) = ade::expiry_stats(&mut c).await.unwrap();
    assert!(tokens >= 2 && soonest.unwrap() <= 3.0 * 86_400.0 + 5.0);
    let claimed: Vec<String> = ade::claim_expiring(&mut c, 30.0 * 86_400.0, 86_400.0).await.unwrap().into_iter().map(|e| e.id).collect();
    assert!(claimed.contains(&near) && !claimed.contains(&far));
    let again: Vec<String> = ade::claim_expiring(&mut c, 30.0 * 86_400.0, 86_400.0).await.unwrap().into_iter().map(|e| e.id).collect();
    assert!(!again.contains(&near), "announced already today");
    let after_a_day: Vec<String> = ade::claim_expiring(&mut c, 30.0 * 86_400.0, 0.0).await.unwrap().into_iter().map(|e| e.id).collect();
    assert!(after_a_day.contains(&near), "and again when the repeat time has passed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_challenge_carries_what_its_profile_carried() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let challenge = uniq("challenge");
    let mut params = Params::new();
    params.insert("ade_serial".into(), "C02X".into());
    links::put_challenge(&mut c, &challenge, 60.0, &params, &serde_json::json!({"source": "ade"})).await.unwrap();
    let consumed = links::consume_challenge(&mut c, &challenge).await.unwrap().unwrap();
    assert_eq!((consumed.link_id, consumed.params), (None, params));
    assert!(links::consume_challenge(&mut c, &challenge).await.unwrap().is_none(), "once");
    // An open enrollment's challenge carries nothing.
    let open = uniq("open");
    links::put_open_challenge(&mut c, &open, 60.0).await.unwrap();
    assert!(links::consume_challenge(&mut c, &open).await.unwrap().unwrap().params.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_events_are_one_statement_and_keep_their_order() {
    use fc_domain::{Event, EventKind};
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    events::ensure_partitions(&mut c, OffsetDateTime::now_utc(), 2).await.unwrap();
    let who = uniq("ev-device");
    let evs: Vec<Event> = (0..50).map(|n| Event { kind: EventKind::AdeDeviceAdded, enrollment_id: id(&who), payload: serde_json::json!({ "n": n }), raw: None }).collect();
    let shards = events::append_many_quiet(&mut c, &evs).await.unwrap();
    assert_eq!(shards.len(), 1, "one device, one shard");
    assert!(events::append_many_quiet(&mut c, &[]).await.unwrap().is_empty());
    drop(c);
    let shard = fc_domain::event::shard_of(&id(&who));
    let mut mine = Vec::new();
    for _ in 0..50 {
        let all = events::read(&mut pool.acquire().await.unwrap(), shard, None, 100_000, &[]).await.unwrap();
        mine = all.into_iter().filter(|e| e.enrollment_id.as_str() == who).collect();
        if mine.len() == 50 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(mine.len(), 50);
    let order: Vec<i64> = mine.iter().map(|e| e.payload["n"].as_i64().unwrap()).collect();
    assert_eq!(order, (0..50).collect::<Vec<i64>>(), "the order of the input is the order of the feed");
    assert!(mine.iter().all(|e| e.kind == EventKind::AdeDeviceAdded));
}
