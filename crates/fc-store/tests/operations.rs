//! The SQL of operations: one command for many enrollments, workflows, the vault, Apps and Books and the migration import.
//! Needs `DATABASE_URL`. Each test works on rows of its own (a prefix no other test uses) and removes what it made in tables it
//! shares with nothing else.

mod common;

use common::{command, id, pool, seed, uniq};
use fc_domain::vpp::{Asset, LicenseState, Want};
use fc_domain::EnrollmentId;
use fc_store::commands::{self, Applicability};
use fc_store::vault::{self, NewSecret};
use fc_store::vpp::{self, LicenseWant, NewToken};
use fc_store::workflows::{self, Update};
use fc_store::{import, PgPool};
use serde_json::json;
use std::time::Duration;
use time::OffsetDateTime;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn devices(pool: &PgPool, prefix: &str, n: usize) -> Vec<EnrollmentId> {
    let ids: Vec<EnrollmentId> = (0..n).map(|i| id(&format!("{prefix}-{i:04}"))).collect();
    seed(pool, &ids).await;
    ids
}

fn strs(ids: &[EnrollmentId]) -> Vec<String> {
    ids.iter().map(|i| i.0.clone()).collect()
}

async fn count(pool: &PgPool, sql: &str, arg: &str) -> i64 {
    sqlx::query_scalar(sql).bind(arg).fetch_one(pool).await.unwrap()
}

// ---------------------------------------------------------------------------------------------------------------
// One command, many enrollments
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn one_command_for_many_is_one_statement_that_filters_by_platform_and_supervision_and_wakes_what_it_queued() {
    let pool = pool().await;
    let p = uniq("bulk");
    let ids = devices(&pool, &p, 6).await;
    // 0: an iPhone, supervised; 1: an iPhone, not supervised; 2: a Mac; 3: platform and supervision unknown; 4: an iPad, supervised unknown; 5: gone.
    for (i, platform, supervised) in [(0, Some("iOS"), Some(true)), (1, Some("iOS"), Some(false)), (2, Some("macOS"), Some(false)), (3, None, None), (4, Some("iPadOS"), None)] {
        sqlx::query("UPDATE enrollments SET platform = $2, supervised = $3 WHERE id = $1").bind(&ids[i].0).bind(platform).bind(supervised).execute(&pool).await.unwrap();
    }
    let mut c = pool.acquire().await.unwrap();
    // A supervised-only iOS command (Lost Mode): the unsupervised phone and the Mac are left out, what is not known is not.
    let lost = command(&format!("{p}-lost"));
    let app = Applicability { platforms: vec!["iOS".into(), "iPadOS".into()], supervised_on: vec!["iOS".into(), "iPadOS".into()] };
    let mut ask = ids[..5].to_vec();
    ask.push(id(&format!("{p}-nobody")));
    ask.push(ids[0].clone());
    let out = commands::enqueue_bulk_ids(&mut c, &lost, &ask, &app, true).await.unwrap();
    assert_eq!((out.known, out.applicable, out.queued), (5, 3, 3), "{out:?}");
    assert_eq!((out.unknown.clone(), out.unknown_total), (vec![format!("{p}-nobody")], 1));
    assert_eq!(out.not_applicable_total, 2);
    assert_eq!(out.not_applicable, vec![ids[1].0.clone(), ids[2].0.clone()]);
    for (i, queued) in [(0, 1), (1, 0), (2, 0), (3, 1), (4, 1)] {
        assert_eq!(count(&pool, "SELECT count(*) FROM command_queue WHERE enrollment_id = $1", &ids[i].0).await, queued, "device {i}");
        assert_eq!(count(&pool, "SELECT count(*) FROM push_queue WHERE enrollment_id = $1", &ids[i].0).await, queued, "a wake-up for device {i}");
    }
    // Again: nothing is added, and the report says what the command may go to.
    let again = commands::enqueue_bulk_ids(&mut c, &lost, &ids[..5], &app, true).await.unwrap();
    assert_eq!((again.applicable, again.queued), (3, 0));
    // Without a wake-up, none is queued.
    let quiet = command(&format!("{p}-quiet"));
    sqlx::query("DELETE FROM push_queue WHERE enrollment_id = ANY($1)").bind(strs(&ids)).execute(&pool).await.unwrap();
    let q = commands::enqueue_bulk_ids(&mut c, &quiet, &ids[..2], &Applicability::default(), false).await.unwrap();
    assert_eq!(q.queued, 2);
    assert_eq!(count(&pool, "SELECT count(*) FROM push_queue WHERE enrollment_id LIKE $1", &format!("{p}-%")).await, 0);
    // A command is stored once however many it goes to.
    assert_eq!(count(&pool, "SELECT count(*) FROM commands WHERE uuid = $1", &lost.uuid).await, 1);
}

#[tokio::test]
async fn a_group_is_a_target_without_listing_its_members() {
    let pool = pool().await;
    let p = uniq("grp");
    let ids = devices(&pool, &p, 50).await;
    let gid = format!("{p}-g");
    sqlx::query("INSERT INTO groups (id, name) VALUES ($1, $1)").bind(&gid).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO group_members (group_id, enrollment_id) SELECT $1, x FROM unnest($2::text[]) x").bind(&gid).bind(strs(&ids)).execute(&pool).await.unwrap();
    sqlx::query("UPDATE enrollments SET kind = 'user_enrollment_device' WHERE id = $1").bind(&ids[7].0).execute(&pool).await.unwrap();
    let mut c = pool.acquire().await.unwrap();
    let (restricted, total) = commands::restricted_in_group(&mut c, &gid, 5).await.unwrap();
    assert_eq!((restricted.len(), total), (1, 1), "the group holds one person's own device");
    assert_eq!(restricted[0].0, ids[7]);
    let cmd = command(&format!("{p}-all"));
    let out = commands::enqueue_bulk_group(&mut c, &cmd, &gid, &Applicability::default(), true).await.unwrap();
    assert_eq!((out.known, out.queued), (50, 50));
    assert_eq!(count(&pool, "SELECT count(*) FROM command_queue WHERE command_uuid = $1", &cmd.uuid).await, 50);
    assert_eq!(count(&pool, "SELECT count(*) FROM push_queue WHERE enrollment_id LIKE $1", &format!("{p}-%")).await, 50);
    // A missing group is a group of nobody.
    let none = commands::enqueue_bulk_group(&mut c, &command(&format!("{p}-x")), "no-such-group", &Applicability::default(), true).await.unwrap();
    assert_eq!((none.known, none.queued), (0, 0));
    sqlx::query("DELETE FROM groups WHERE id = $1").bind(&gid).execute(&pool).await.unwrap();
}

#[tokio::test]
async fn pending_commands_are_withdrawn_and_answers_are_read_in_one_statement_each() {
    let pool = pool().await;
    let p = uniq("wd");
    let ids = devices(&pool, &p, 3).await;
    let mut c = pool.acquire().await.unwrap();
    let cmd = command(&format!("{p}-c"));
    commands::enqueue_bulk_ids(&mut c, &cmd, &ids, &Applicability::default(), false).await.unwrap();
    sqlx::query("UPDATE command_queue SET state = 'acknowledged', result = '\\x0102' WHERE enrollment_id = $1 AND command_uuid = $2").bind(&ids[0].0).bind(&cmd.uuid).execute(&pool).await.unwrap();
    let pairs: Vec<(String, String)> = ids.iter().map(|i| (i.0.clone(), cmd.uuid.clone())).collect();
    let got = commands::results_of(&mut c, &pairs).await.unwrap();
    assert_eq!(got.len(), 3);
    assert!(got.iter().any(|(e, _, s, r)| e == &ids[0].0 && *s == fc_domain::QueueState::Acknowledged && r.as_deref() == Some(&[1u8, 2][..])));
    // Only what still waits is taken back: the answered one stays.
    assert_eq!(commands::withdraw(&mut c, &pairs).await.unwrap(), 2);
    assert_eq!(count(&pool, "SELECT count(*) FROM command_queue WHERE command_uuid = $1", &cmd.uuid).await, 1);
    // A payload that held a secret is emptied once nobody waits for it, and not before.
    let secret = command(&format!("{p}-s"));
    commands::enqueue_bulk_ids(&mut c, &secret, &ids[..2], &Applicability::default(), false).await.unwrap();
    assert!(!commands::wipe_payload_if_unwaited(&mut c, &secret.uuid).await.unwrap(), "two enrollments still wait");
    sqlx::query("UPDATE command_queue SET state = 'acknowledged' WHERE command_uuid = $1").bind(&secret.uuid).execute(&pool).await.unwrap();
    assert!(commands::wipe_payload_if_unwaited(&mut c, &secret.uuid).await.unwrap());
    let payload: Vec<u8> = sqlx::query_scalar("SELECT payload FROM commands WHERE uuid = $1").bind(&secret.uuid).fetch_one(&pool).await.unwrap();
    assert_eq!(payload, vec![0u8]);
    assert!(!commands::wipe_payload_if_unwaited(&mut c, &secret.uuid).await.unwrap(), "emptied once");
}

// ---------------------------------------------------------------------------------------------------------------
// Workflows
// ---------------------------------------------------------------------------------------------------------------

fn update(w: &workflows::WorkflowRow, state: &str, step: i32, phase: &str, uuid: Option<&str>) -> Update {
    Update {
        id: w.id.clone(),
        rev: w.rev,
        state: state.into(),
        step,
        phase: phase.into(),
        step_uuid: uuid.map(str::to_owned),
        answer: None,
        deadline_at: None,
        due_at: OffsetDateTime::now_utc() + time::Duration::hours(1),
        outcomes: json!([]),
        sealed: None,
        error: String::new(),
    }
}

#[tokio::test]
async fn workflows_start_in_one_statement_one_of_a_kind_runs_per_device_and_workers_share_the_due_ones() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM workflows").execute(&pool).await.unwrap();
    let p = uniq("wf");
    let ids = devices(&pool, &p, 40).await;
    let mut c = pool.acquire().await.unwrap();
    let steps = json!([{"name": "a", "command": {"type": "security_info"}}]);
    let mut ask = strs(&ids);
    ask.push(format!("{p}-nobody"));
    let started = workflows::start(&mut c, "custom:probe", &steps, &ask, &[], None, "me").await.unwrap();
    assert_eq!(started.started.len(), 40, "an id that is no enrollment is left out");
    // Starting the same kind again for the same devices starts nothing; another kind does.
    assert!(workflows::start(&mut c, "custom:probe", &steps, &strs(&ids[..5]), &[], None, "me").await.unwrap().started.is_empty());
    assert_eq!(workflows::start(&mut c, "custom:other", &steps, &strs(&ids[..5]), &[], None, "me").await.unwrap().started.len(), 5);
    // A user channel is not a device.
    sqlx::query("INSERT INTO enrollments (id, kind, parent_id) VALUES ($1, 'user', $2)").bind(format!("{}:u", ids[0].0)).bind(&ids[0].0).execute(&pool).await.unwrap();
    assert!(workflows::start(&mut c, "custom:probe", &steps, &[format!("{}:u", ids[0].0)], &[], None, "me").await.unwrap().started.is_empty());

    // Two workers take disjoint sets, each row once, while due.
    let lease = Duration::from_secs(60);
    let (p1, p2) = (pool.clone(), pool.clone());
    let w1 = tokio::spawn(async move { workflows::claim_due(&mut p1.acquire().await.unwrap(), "A", lease, 30).await.unwrap() });
    let w2 = tokio::spawn(async move { workflows::claim_due(&mut p2.acquire().await.unwrap(), "B", lease, 30).await.unwrap() });
    let (a, b) = (w1.await.unwrap(), w2.await.unwrap());
    let mut all: Vec<&str> = a.iter().chain(b.iter()).map(|w| w.id.as_str()).collect();
    all.sort();
    all.dedup();
    assert_eq!((a.len() + b.len(), all.len()), (45, 45), "45 workflows, each taken once: {} + {}", a.len(), b.len());
    assert!(workflows::claim_due(&mut c, "C", lease, 10).await.unwrap().is_empty(), "held rows are not taken");
}

#[tokio::test]
async fn a_write_back_is_skipped_when_an_answer_came_in_meanwhile() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM workflows").execute(&pool).await.unwrap();
    let p = uniq("cas");
    let ids = devices(&pool, &p, 2).await;
    let mut c = pool.acquire().await.unwrap();
    let steps = json!([{"name": "a", "command": {"type": "security_info"}}, {"name": "b", "command": {"type": "profile_list"}}]);
    workflows::start(&mut c, "custom:cas", &steps, &strs(&ids), &[], None, "me").await.unwrap();
    let mut rows = workflows::claim_due(&mut c, "W", Duration::from_secs(60), 10).await.unwrap();
    rows.sort_by(|a, b| a.enrollment_id.cmp(&b.enrollment_id));
    // Both are sent (phase sent, a command uuid).
    let sent: Vec<Update> = rows.iter().map(|w| update(w, "running", 0, "sent", Some(&format!("FC0F10A0-{}", w.enrollment_id)))).collect();
    assert_eq!(workflows::apply(&mut c, "W", &sent).await.unwrap().len(), 2);
    // A worker reads them again; while it decides, the first device answers.
    sqlx::query("UPDATE workflows SET due_at = now()").execute(&pool).await.unwrap();
    let rows2 = workflows::claim_due(&mut c, "W", Duration::from_secs(60), 10).await.unwrap();
    assert_eq!(rows2.len(), 2);
    let first = rows2.iter().find(|w| w.enrollment_id == ids[0].0).unwrap();
    let answered = workflows::answered(&mut c, &ids[0].0, first.step_uuid.as_deref().unwrap(), true).await.unwrap().expect("a workflow waits for this command");
    assert_eq!((answered.step, answered.kind.as_str()), (0, "custom:cas"));
    assert!(workflows::answered(&mut c, &ids[0].0, first.step_uuid.as_deref().unwrap(), true).await.unwrap().is_none(), "an answer counts once");
    assert!(workflows::answered(&mut c, &ids[0].0, "FC0F10A0-other", true).await.unwrap().is_none(), "nor an answer to another command");
    // The worker's write for the answered one is skipped; the other goes through.
    let writes: Vec<Update> = rows2.iter().map(|w| update(w, "running", 1, "ready", None)).collect();
    let applied = workflows::apply(&mut c, "W", &writes).await.unwrap();
    assert_eq!(applied, vec![rows2.iter().find(|w| w.enrollment_id == ids[1].0).unwrap().id.clone()]);
    let after = workflows::get(&mut c, &first.id).await.unwrap().unwrap();
    assert_eq!((after.phase.as_str(), after.answer.as_deref(), after.step), ("answered", Some("acknowledged"), 0), "the answer was not overwritten");
    // The skipped row is handed back at once.
    assert_eq!(workflows::release(&mut c, "W", std::slice::from_ref(&first.id)).await.unwrap(), 1);
    assert!(workflows::claim_due(&mut c, "X", Duration::from_secs(60), 10).await.unwrap().iter().any(|w| w.id == first.id), "due again");
    // Another holder's rows cannot be written.
    assert!(workflows::apply(&mut c, "not-the-holder", &[update(&after, "failed", 0, "ready", None)]).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_canceled_workflow_keeps_its_secrets_for_the_caller_and_loses_them_in_the_table() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM workflows").execute(&pool).await.unwrap();
    let p = uniq("cx");
    let ids = devices(&pool, &p, 1).await;
    let mut c = pool.acquire().await.unwrap();
    let steps = json!([{"name": "a", "command": {"type": "security_info"}}]);
    let s = workflows::start(&mut c, "custom:cx", &steps, &strs(&ids), &[Some(vec![9, 9, 9])], None, "me").await.unwrap();
    let wf = &s.started[0].0;
    let old = workflows::cancel(&mut c, wf, "alice").await.unwrap().unwrap();
    assert_eq!((old.state.as_str(), old.sealed.clone()), ("running", Some(vec![9, 9, 9])), "the caller gets the row as it was");
    let now = workflows::get(&mut c, wf).await.unwrap().unwrap();
    assert_eq!((now.state.as_str(), now.sealed, now.error.as_str()), ("canceled", None, "canceled by alice"));
    assert!(workflows::cancel(&mut c, wf, "alice").await.unwrap().is_none(), "once");
    // A new workflow of that kind can start, and old ones are pruned.
    assert_eq!(workflows::start(&mut c, "custom:cx", &steps, &strs(&ids), &[], None, "me").await.unwrap().started.len(), 1);
    sqlx::query("UPDATE workflows SET finished_at = now() - interval '2 days' WHERE id = $1").bind(wf).execute(&pool).await.unwrap();
    assert_eq!(workflows::prune(&mut c, Duration::from_secs(86_400), 100).await.unwrap(), 1);
    let (running, _, _) = workflows::stats(&mut c).await.unwrap();
    assert_eq!(running, 1);
}

// ---------------------------------------------------------------------------------------------------------------
// The vault
// ---------------------------------------------------------------------------------------------------------------

fn secret(device: &str, kind: &str, value: &[u8], state: &str) -> NewSecret {
    NewSecret { device: device.into(), kind: kind.into(), sealed: value.to_vec(), state: state.into(), created_by: "tester".into(), source: "test".into() }
}

#[tokio::test]
async fn versions_count_up_the_current_one_moves_and_an_unconfirmed_one_is_not_current() {
    let pool = pool().await;
    let d = uniq("vault");
    let mut c = pool.acquire().await.unwrap();
    let v = vault::put_many(&mut c, &[secret(&d, "recovery_lock_password", b"one", "current")]).await.unwrap();
    assert_eq!(v, vec![(d.clone(), "recovery_lock_password".to_owned(), 1)]);
    // A batch with two of one pair and one of another: consecutive versions, the later current one wins.
    let v = vault::put_many(&mut c, &[secret(&d, "recovery_lock_password", b"two", "current"), secret(&d, "filevault_recovery_key", b"fv", "current"), secret(&d, "recovery_lock_password", b"three", "current")]).await.unwrap();
    assert_eq!(v.iter().map(|x| x.2).collect::<Vec<_>>(), vec![2, 1, 3]);
    let list = vault::list(&mut c, &d).await.unwrap();
    let states: Vec<(String, i32, String)> = list.iter().map(|m| (m.kind.clone(), m.version, m.state.clone())).collect();
    assert!(states.contains(&("recovery_lock_password".into(), 3, "current".into())) && states.contains(&("recovery_lock_password".into(), 2, "superseded".into())) && states.contains(&("recovery_lock_password".into(), 1, "superseded".into())), "{states:?}");
    assert_eq!(vault::peek_current(&mut c, &d, "recovery_lock_password").await.unwrap(), Some(b"three".to_vec()));
    // An unconfirmed value is kept but the current one stays current.
    vault::put_many(&mut c, &[secret(&d, "recovery_lock_password", b"maybe", "unconfirmed")]).await.unwrap();
    assert_eq!(vault::peek_current(&mut c, &d, "recovery_lock_password").await.unwrap(), Some(b"three".to_vec()));
    let found = vault::peek_current_many(&mut c, &[d.clone(), "nobody".into()], "recovery_lock_password").await.unwrap();
    assert_eq!(found, vec![(d.clone(), b"three".to_vec())]);
    let (n, devices, unconfirmed) = vault::stats(&mut c).await.unwrap();
    assert!(n >= 5 && devices >= 1 && unconfirmed >= 1);
}

#[tokio::test]
async fn concurrent_writers_of_one_secret_take_turns_and_each_gets_its_own_version() {
    let pool = pool().await;
    let d = uniq("race");
    let mut tasks = Vec::new();
    for i in 0..8 {
        let pool = pool.clone();
        let d = d.clone();
        tasks.push(tokio::spawn(async move {
            let mut tx = pool.begin().await.unwrap();
            let v = vault::put_many(&mut tx, &[secret(&d, "firmware_password", format!("v{i}").as_bytes(), "current")]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            tx.commit().await.unwrap();
            v[0].2
        }));
    }
    let mut versions = Vec::new();
    for t in tasks {
        versions.push(t.await.unwrap());
    }
    versions.sort();
    assert_eq!(versions, (1..=8).collect::<Vec<_>>(), "no version twice, none skipped");
    let current: i64 = sqlx::query_scalar("SELECT count(*) FROM vault_secrets WHERE device = $1 AND state = 'current'").bind(&d).fetch_one(&pool).await.unwrap();
    assert_eq!(current, 1, "one current version");
}

#[tokio::test]
async fn a_reveal_cannot_happen_without_its_record() {
    let pool = pool().await;
    let d = uniq("reveal");
    let mut c = pool.acquire().await.unwrap();
    vault::put_many(&mut c, &[secret(&d, "activation_lock_bypass_code", b"AAAA-BBBB", "current")]).await.unwrap();
    let r = vault::reveal(&mut c, &d, "activation_lock_bypass_code", None, "alice", "ticket 4411, owner locked out").await.unwrap().unwrap();
    assert_eq!((r.sealed, r.meta.version, r.meta.state.as_str()), (b"AAAA-BBBB".to_vec(), 1, "current"));
    // The record is there, with who and why, and the filing is recorded too.
    let trail = vault::audit(&mut c, Some(&d), None, None, 10).await.unwrap();
    let actions: Vec<(&str, &str, &str)> = trail.iter().map(|a| (a.action.as_str(), a.who.as_str(), a.reason.as_str())).collect();
    assert_eq!(actions, vec![("revealed", "alice", "ticket 4411, owner locked out"), ("stored", "tester", "")]);
    // Nothing found: nothing is returned, and no reveal is recorded.
    assert!(vault::reveal(&mut c, &d, "firmware_password", None, "alice", "why not").await.unwrap().is_none());
    assert!(vault::reveal(&mut c, &d, "activation_lock_bypass_code", Some(7), "alice", "why not").await.unwrap().is_none());
    assert_eq!(vault::audit(&mut c, Some(&d), None, None, 10).await.unwrap().len(), 2);
    vault::record(&mut c, &d, "firmware_password", None, "not_found", "alice", "why not").await.unwrap();
    // The trail is filtered and paged by sequence.
    let by_alice = vault::audit(&mut c, None, Some("alice"), None, 100).await.unwrap();
    assert!(by_alice.iter().all(|a| a.who == "alice") && by_alice.iter().any(|a| a.device == d));
    let page = vault::audit(&mut c, Some(&d), None, None, 2).await.unwrap();
    let rest = vault::audit(&mut c, Some(&d), None, Some(page[1].seq), 10).await.unwrap();
    assert_eq!((page.len(), rest.len()), (2, 1));
    // A bootstrap token is revealed from the enrollment, with the same record.
    seed(&pool, &[id(&d)]).await;
    assert!(!vault::has_bootstrap_token(&mut c, &d).await.unwrap());
    sqlx::query("UPDATE enrollments SET bootstrap_token = '\\x0a0b' WHERE id = $1").bind(&d).execute(&pool).await.unwrap();
    assert!(vault::has_bootstrap_token(&mut c, &d).await.unwrap());
    let (sealed, _) = vault::reveal_bootstrap_token(&mut c, &d, "bob", "re-escrow after a repair").await.unwrap().unwrap();
    assert_eq!(sealed, vec![0x0a, 0x0b]);
    assert!(vault::audit(&mut c, Some(&d), Some("bob"), None, 5).await.unwrap().iter().any(|a| a.kind == "bootstrap_token" && a.action == "revealed"));
    // The secret outlives the enrollment.
    sqlx::query("DELETE FROM enrollments WHERE id = $1").bind(&d).execute(&pool).await.unwrap();
    assert!(vault::reveal(&mut c, &d, "activation_lock_bypass_code", None, "alice", "after the device was forgotten").await.unwrap().is_some());
}

// ---------------------------------------------------------------------------------------------------------------
// Apps and Books
// ---------------------------------------------------------------------------------------------------------------

fn asset(adam: &str, available: i64) -> Asset {
    Asset { adam_id: adam.into(), pricing_param: "STDQ".into(), product_type: "App".into(), device_assignable: true, revocable: true, supported_platforms: vec!["iOS".into()], total: 10, assigned: 10 - available, retired: 0, available }
}

async fn token(pool: &PgPool, name: &str) -> vpp::TokenRow {
    let mut c = pool.acquire().await.unwrap();
    vpp::put_token(&mut c, &NewToken { id: &uuid::Uuid::new_v4().to_string(), name, sealed: b"sealed", org_name: "Acme", location_name: "HQ", country: "US", expires_at: None, max_batch: 1000 }).await.unwrap()
}

#[tokio::test]
async fn a_token_is_replaced_by_name_assets_follow_apple_and_licenses_are_asked_for_once() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM vpp_tokens").execute(&pool).await.unwrap();
    let name = uniq("tok");
    let t1 = token(&pool, &name).await;
    let t2 = token(&pool, &name).await;
    assert_eq!(t1.id, t2.id, "the same name is the same token: its licenses stay");
    let mut c = pool.acquire().await.unwrap();
    assert_eq!(vpp::token_secret(&mut c, &t1.id).await.unwrap(), Some(b"sealed".to_vec()));
    assert_eq!(vpp::get_token(&mut c, &name).await.unwrap().unwrap().id, t1.id);

    // Assets: replaced by what Apple lists, and what it stopped listing goes.
    let start = OffsetDateTime::now_utc();
    vpp::upsert_assets(&mut c, &t1.id, &[asset("111", 3), asset("222", 0)], start).await.unwrap();
    vpp::upsert_assets(&mut c, &t1.id, &[asset("111", 2)], start + time::Duration::seconds(5)).await.unwrap();
    assert_eq!(vpp::drop_unseen_assets(&mut c, &t1.id, start + time::Duration::seconds(5)).await.unwrap(), 1);
    let listed = vpp::list_assets(&mut c, &t1.id, "", 10).await.unwrap();
    assert_eq!((listed.len(), listed[0].adam_id.as_str(), listed[0].available, listed[0].supported_platforms.clone()), (1, "111", 2, vec!["iOS".to_string()]));

    // Licenses: wanted by token name (empty means the only one), not twice, and an unknown token matches nothing.
    let wants = vec![LicenseWant { token: String::new(), adam_id: "111".into(), serial: "SER1".into() }, LicenseWant { token: String::new(), adam_id: "111".into(), serial: "SER2".into() }];
    let r = vpp::request(&mut c, &wants, Want::Assigned, "me").await.unwrap();
    assert_eq!((r.written, r.unmatched), (2, 0));
    assert_eq!(vpp::request(&mut c, &wants, Want::Assigned, "me").await.unwrap().written, 0, "already wanted");
    let lost = vpp::request(&mut c, &[LicenseWant { token: "no such token".into(), adam_id: "111".into(), serial: "SER9".into() }], Want::Assigned, "me").await.unwrap();
    assert_eq!((lost.written, lost.unmatched), (0, 1));
    let work = vpp::claim_work(&mut c, 10, Duration::from_secs(60), 8).await.unwrap();
    assert_eq!(work.len(), 2);
    assert!(vpp::claim_work(&mut c, 10, Duration::from_secs(60), 8).await.unwrap().is_empty(), "claimed rows are not taken twice");
    // Apple accepts: the rows wait for the event; they are not work any more.
    let serials: Vec<String> = work.iter().map(|w| w.serial.clone()).collect();
    assert_eq!(vpp::mark_sent(&mut c, &t1.id, "111", Want::Assigned, &serials, "EV1", Duration::ZERO).await.unwrap(), 2);
    assert!(vpp::claim_work(&mut c, 10, Duration::from_secs(60), 8).await.unwrap().is_empty());
    let events = vpp::claim_events(&mut c, 100, Duration::from_secs(60)).await.unwrap();
    assert_eq!(events, vec![(t1.id.clone(), "EV1".to_owned())]);
    assert!(vpp::claim_events(&mut c, 100, Duration::from_secs(60)).await.unwrap().is_empty());
    let settled = vpp::settle_event(&mut c, &t1.id, "EV1", true, "").await.unwrap();
    assert_eq!(settled.len(), 2);
    let rows = vpp::list_licenses(&mut c, &t1.id, Some("111"), None, None, None, 10).await.unwrap();
    assert!(rows.iter().all(|r| r.state == LicenseState::Assigned && r.desired == Want::Assigned));
    // Turned round: the row is out of step and work again, and a failure backs off.
    vpp::request(&mut c, &wants[..1], Want::Revoked, "me").await.unwrap();
    let w = vpp::claim_work(&mut c, 10, Duration::from_secs(60), 8).await.unwrap();
    assert_eq!((w.len(), w[0].desired), (1, Want::Revoked));
    vpp::mark_failed(&mut c, &t1.id, "111", Want::Revoked, &[w[0].serial.clone()], "Apple said no", true).await.unwrap();
    let failed = vpp::list_licenses(&mut c, &t1.id, None, Some(&w[0].serial), None, None, 10).await.unwrap();
    assert_eq!((failed[0].state, failed[0].attempts, failed[0].error.as_str()), (LicenseState::Failed, 1, "Apple said no"));
    assert!(vpp::claim_work(&mut c, 10, Duration::from_secs(60), 8).await.unwrap().is_empty(), "not before its backoff");
    // A failed event.
    vpp::request(&mut c, &[LicenseWant { token: name.clone(), adam_id: "111".into(), serial: "SER3".into() }], Want::Assigned, "me").await.unwrap();
    let w3 = vpp::claim_work(&mut c, 10, Duration::from_secs(60), 8).await.unwrap();
    vpp::mark_sent(&mut c, &t1.id, "111", Want::Assigned, &[w3[0].serial.clone()], "EV2", Duration::ZERO).await.unwrap();
    vpp::settle_event(&mut c, &t1.id, "EV2", false, "Apple could not do it").await.unwrap();
    assert_eq!(vpp::license_counts(&mut c).await.unwrap().iter().find(|(s, _)| s == "failed").map(|x| x.1), Some(2));
    // Deleting the token takes its rows.
    assert!(vpp::delete_token(&mut c, &t1.id).await.unwrap());
    assert_eq!(count(&pool, "SELECT count(*) FROM vpp_assignments WHERE token_id = $1", &t1.id).await, 0);
}

#[tokio::test]
async fn a_sync_of_assignments_writes_only_what_changed() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM vpp_tokens").execute(&pool).await.unwrap();
    let t = token(&pool, &uniq("sync")).await;
    let mut c = pool.acquire().await.unwrap();
    let held: Vec<(String, String)> = (0..100).map(|i| ("111".to_owned(), format!("SYNC{i:03}"))).collect();
    let first = vpp::sync_assignments_page(&mut c, &t.id, &held).await.unwrap();
    assert_eq!(first.len(), 100, "new: all changed");
    let xmin_before: i64 = sqlx::query_scalar("SELECT count(*) FROM vpp_assignments WHERE token_id = $1 AND state = 'assigned' AND desired = 'assigned'").bind(&t.id).fetch_one(&pool).await.unwrap();
    assert_eq!(xmin_before, 100);
    assert!(vpp::sync_assignments_page(&mut c, &t.id, &held).await.unwrap().is_empty(), "the same listing writes nothing and changes nothing");
    // One we had asked for and Apple now lists is in step and marks its device.
    vpp::request(&mut c, &[LicenseWant { token: String::new(), adam_id: "222".into(), serial: "SYNC900".into() }], Want::Assigned, "me").await.unwrap();
    let changed = vpp::sync_assignments_page(&mut c, &t.id, &[("222".into(), "SYNC900".into())]).await.unwrap();
    assert_eq!(changed, vec!["SYNC900".to_owned()]);
    // A revoke in flight is not undone by a listing that still shows it.
    vpp::request(&mut c, &[LicenseWant { token: String::new(), adam_id: "111".into(), serial: "SYNC001".into() }], Want::Revoked, "me").await.unwrap();
    let w = vpp::claim_work(&mut c, 10, Duration::from_secs(60), 8).await.unwrap();
    vpp::mark_sent(&mut c, &t.id, "111", Want::Revoked, &[w[0].serial.clone()], "EV9", Duration::ZERO).await.unwrap();
    assert!(vpp::sync_assignments_page(&mut c, &t.id, &[("111".into(), "SYNC001".into())]).await.unwrap().is_empty());
    sqlx::query("DELETE FROM vpp_tokens").execute(&pool).await.unwrap();
}

// ---------------------------------------------------------------------------------------------------------------
// Loading an export
// ---------------------------------------------------------------------------------------------------------------

fn enrollment(id: &str, kind: &str, parent: Option<&str>) -> import::EnrollmentRow {
    import::EnrollmentRow {
        id: id.into(),
        kind: kind.into(),
        parent: parent.map(str::to_owned),
        enabled: true,
        serial_number: Some(format!("S-{id}")),
        model: Some("Mac14,3".into()),
        os_version: Some("15.1".into()),
        device_name: Some("name".into()),
        topic: Some("com.apple.mgmt.External.x".into()),
        push_token: Some(vec![1, 2, 3]),
        push_magic: Some("magic".into()),
        unlock_token_sealed: Some(vec![7]),
        bootstrap_token_sealed: None,
        authenticate_at: Some(OffsetDateTime::now_utc()),
        last_seen_at: None,
        platform: Some("macOS".into()),
        os_num: Some(15_001_000),
    }
}

#[tokio::test]
async fn an_export_is_loaded_in_sets_and_loading_it_again_changes_nothing() {
    let pool = pool().await;
    let p = uniq("imp");
    let mut c = pool.acquire().await.unwrap();
    let (dev, user, orphan) = (format!("{p}-dev"), format!("{p}-dev:user"), format!("{p}-x:user"));
    // The user channel comes first in the batch and still finds its device; an orphan is skipped.
    let rows = vec![enrollment(&user, "user", Some(&dev)), enrollment(&dev, "device", None), enrollment(&orphan, "user", Some(&format!("{p}-x")))];
    let l = import::enrollments(&mut c, &rows).await.unwrap();
    assert_eq!((l.inserted, l.skipped), (2, 1));
    let again = import::enrollments(&mut c, &rows).await.unwrap();
    assert_eq!(again.inserted, 0, "what is here is left alone");
    let e = fc_store::enrollments::get(&mut c, &id(&dev)).await.unwrap().unwrap();
    assert_eq!((e.push_token.clone(), e.push_magic.as_deref(), e.serial_number.as_deref(), e.token_update_tally), (Some(vec![1, 2, 3]), Some("magic"), Some(format!("S-{dev}").as_str()), 1));
    assert_eq!(fc_store::enrollments::get_unlock_token(&mut c, &id(&dev)).await.unwrap(), Some(vec![7]));
    let (platform, os): (Option<String>, Option<i64>) = sqlx::query_as("SELECT platform, os_num FROM enrollments WHERE id = $1").bind(&dev).fetch_one(&pool).await.unwrap();
    assert_eq!((platform.as_deref(), os), (Some("macOS"), Some(15_001_000)));

    // Certificates by hash, for enrollments that are here.
    let certs = vec![(dev.clone(), vec![0xAA; 32]), (format!("{p}-nobody"), vec![0xBB; 32])];
    assert_eq!(import::certificates(&mut c, &certs).await.unwrap().inserted, 1);
    assert_eq!(import::certificates(&mut c, &certs).await.unwrap().inserted, 0);
    assert_eq!(count(&pool, "SELECT count(*) FROM cert_auth WHERE enrollment_id = $1", &dev).await, 1);

    // Commands once; the queue keeps its order and wakes what got a row.
    let cmds = vec![(format!("{p}-c1"), "DeviceInformation".to_owned(), b"plist-1".to_vec()), (format!("{p}-c2"), "SecurityInfo".to_owned(), b"plist-2".to_vec())];
    assert_eq!(import::commands(&mut c, &cmds).await.unwrap().inserted, 2);
    let q = |cmd: &str, state: &str| import::QueueRow { enrollment_id: dev.clone(), command_uuid: format!("{p}-{cmd}"), state: state.into(), queued_at: Some(OffsetDateTime::now_utc() - time::Duration::hours(1)) };
    let rows = vec![q("c2", "queued"), q("c1", "not_now"), import::QueueRow { enrollment_id: dev.clone(), command_uuid: format!("{p}-missing"), state: "queued".into(), queued_at: None }];
    let l = import::queue(&mut c, &rows, true).await.unwrap();
    assert_eq!((l.inserted, l.skipped), (2, 1), "a row naming a command that was not loaded is skipped");
    assert_eq!(import::queue(&mut c, &rows, true).await.unwrap().inserted, 0);
    assert_eq!(count(&pool, "SELECT count(*) FROM push_queue WHERE enrollment_id = $1", &dev).await, 1);
    // The device is handed the queued one first and the NotNow one after, as before.
    let first = commands::peek_next(&mut c, &id(&dev), false).await.unwrap().unwrap();
    assert_eq!(first.uuid, format!("{p}-c2"));
    let later = commands::peek_next(&mut c, &id(&dev), true).await.unwrap().unwrap();
    assert_eq!(later.uuid, format!("{p}-c2"), "queued rows go before not_now ones");
}
