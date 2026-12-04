//! The SQL of desired state: groups, blueprints, the reconciler's tables and the device reads. Needs `DATABASE_URL`.

mod common;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

use common::{command, id, pool, seed, uniq};
use fc_domain::blueprint::{Blueprint, Item, ItemSpec};
use fc_domain::group::GroupKind;
use fc_store::desired::{self, BodyWrite, FactsUpdate, Progress, StateWrite, StatusWrite};
use fc_store::{blueprints, catalog, groups};
use serde_json::json;
use std::time::Duration;

async fn conn(pool: &fc_store::PgPool) -> sqlx::pool::PoolConnection<sqlx::Postgres> {
    pool.acquire().await.unwrap()
}

fn bp(name: &str) -> Blueprint {
    Blueprint {
        id: uuid::Uuid::now_v7().to_string(),
        name: name.to_owned(),
        description: String::new(),
        enabled: true,
        priority: 0,
        items: vec![Item { id: "a".into(), name: String::new(), spec: ItemSpec::Declaration { declaration_type: "t".into(), payload: json!({}), no_activation: false, predicate: None } }],
        status_items: vec![],
        keep_on_leave: false,
        revision: 1,
        rollout_at: 0,
    }
}

async fn enrollments(pool: &fc_store::PgPool, prefix: &str, n: usize) -> Vec<String> {
    let ids: Vec<fc_domain::EnrollmentId> = (0..n).map(|i| id(&format!("{prefix}{i:04}"))).collect();
    seed(pool, &ids).await;
    ids.into_iter().map(|i| i.0).collect()
}

#[tokio::test]
async fn group_membership_is_set_based_and_the_count_is_kept_by_the_database() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    let mut c = conn(&pool).await;
    let p = uniq("sg");
    let ids = enrollments(&pool, &format!("{p}-"), 6).await;
    let g = groups::create(&mut c, &uniq("g"), &uniq("name"), "d", GroupKind::Static, "", "me").await.unwrap();
    assert!(matches!(groups::create(&mut c, &uniq("g"), &g.name, "", GroupKind::Static, "", "me").await, Err(fc_store::StoreError::Conflict(_))));
    let mut ask = ids[..4].to_vec();
    ask.push(format!("{p}-nobody"));
    ask.push(ids[0].clone());
    let a = groups::add_members(&mut c, &g.id, &ask).await.unwrap();
    assert_eq!((a.added.len(), a.unknown.clone()), (4, vec![format!("{p}-nobody")]));
    assert_eq!(groups::get(&mut c, &g.id).await.unwrap().unwrap().member_count, 4);
    let again = groups::add_members(&mut c, &g.id, &ids[2..6]).await.unwrap();
    assert_eq!(again.added, ids[4..6].to_vec(), "only the new ones come back");
    assert_eq!(groups::get(&mut c, &g.id).await.unwrap().unwrap().member_count, 6);
    let gone = groups::remove_members(&mut c, &g.id, &ids[..2]).await.unwrap();
    assert_eq!(gone, ids[..2].to_vec());
    assert_eq!(groups::get(&mut c, &g.id).await.unwrap().unwrap().member_count, 4);
    // Removing an enrollment from the system removes it from its groups, and the count follows.
    sqlx::query("DELETE FROM enrollments WHERE id = $1").bind(&ids[2]).execute(&mut *c).await.unwrap();
    assert_eq!(groups::get(&mut c, &g.id).await.unwrap().unwrap().member_count, 3);
    let page = groups::list_members(&mut c, &g.id, None, 2).await.unwrap();
    let rest = groups::list_members(&mut c, &g.id, page.last().map(String::as_str), 10).await.unwrap();
    assert_eq!((page.len(), rest.len()), (2, 1));
    let of = groups::groups_of(&mut c, &ids[3]).await.unwrap();
    assert_eq!(of.len(), 1);
    assert!(groups::delete(&mut c, &g.id).await.unwrap());
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM group_members WHERE group_id = $1").bind(&g.id).fetch_one(&mut *c).await.unwrap(), 0);
}

#[tokio::test]
async fn blueprints_are_versioned_and_assigned_in_sets() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    let mut c = conn(&pool).await;
    let b = bp(&uniq("bp"));
    let row = blueprints::create(&mut c, &b, "me").await.unwrap();
    assert_eq!((row.blueprint.revision, row.created_by.as_str()), (1, "me"));
    assert!(matches!(blueprints::create(&mut c, &bp(&b.name), "me").await, Err(fc_store::StoreError::Conflict(_))));
    let mut changed = b.clone();
    changed.description = "words".into();
    let r2 = blueprints::update(&mut c, &changed, Some(1), "you").await.unwrap().unwrap();
    assert_eq!(r2.blueprint.revision, 2);
    assert_eq!(r2.blueprint.rollout_at, row.blueprint.rollout_at, "a description is not a rollout");
    let mut items = changed.clone();
    items.items.push(Item { id: "b".into(), name: String::new(), spec: ItemSpec::Command { request_type: "X".into(), params: json!(null) } });
    let r3 = blueprints::update(&mut c, &items, None, "you").await.unwrap().unwrap();
    assert_eq!(r3.blueprint.items.len(), 2);
    assert!(matches!(blueprints::update(&mut c, &items, Some(1), "you").await, Err(fc_store::StoreError::Conflict(_))), "a stale revision is refused");
    assert!(blueprints::update(&mut c, &bp("other"), Some(1), "x").await.unwrap().is_none());

    let p = uniq("as");
    let ids = enrollments(&pool, &format!("{p}-"), 3).await;
    let g = groups::create(&mut c, &uniq("g"), &uniq("n"), "", GroupKind::Static, "", "me").await.unwrap();
    let new = blueprints::assign(&mut c, &b.id, "group", std::slice::from_ref(&g.id), "me").await.unwrap();
    assert_eq!(new, vec![g.id.clone()]);
    assert!(blueprints::assign(&mut c, &b.id, "group", std::slice::from_ref(&g.id), "me").await.unwrap().is_empty(), "again adds nothing");
    assert_eq!(blueprints::assign(&mut c, &b.id, "enrollment", &ids, "me").await.unwrap().len(), 3);
    assert!(groups::is_assigned(&mut c, &g.id).await.unwrap());
    assert_eq!(blueprints::assigned_to_group(&mut c, &g.id).await.unwrap(), vec![b.id.clone()]);
    let page = blueprints::list_assignments(&mut c, &b.id, None, 2).await.unwrap();
    let after = page.last().map(|a| (a.target_kind.clone(), a.target_id.clone())).unwrap();
    let rest = blueprints::list_assignments(&mut c, &b.id, Some((&after.0, &after.1)), 10).await.unwrap();
    assert_eq!((page.len(), rest.len()), (2, 2));
    assert_eq!(blueprints::reach_upper_bound(&mut c, std::slice::from_ref(&g.id), 3).await.unwrap(), 3);
    assert_eq!(blueprints::unassign(&mut c, &b.id, "enrollment", &ids[..2]).await.unwrap().len(), 2);
    assert!(blueprints::delete(&mut c, &b.id).await.unwrap());
    assert!(!groups::is_assigned(&mut c, &g.id).await.unwrap(), "the assignments went with it");
}

#[tokio::test]
async fn the_inputs_of_a_device_are_its_facts_its_blueprints_and_its_state_in_one_read() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    let mut c = conn(&pool).await;
    let p = uniq("in");
    let ids = enrollments(&pool, &format!("{p}-"), 3).await;
    let user = format!("{p}-0000:user");
    sqlx::query("INSERT INTO enrollments (id, kind, parent_id) VALUES ($1, 'user', $2)").bind(&user).bind(&ids[0]).execute(&mut *c).await.unwrap();
    assert!(desired::set_facts(&mut c, &ids[0], &FactsUpdate { platform: Some("iOS".into()), os_version: Some("17.4".into()), os_num: Some(17_004_000), model: Some("iPhone15,2".into()), supervised: Some(true) }).await.unwrap());
    assert!(!desired::set_facts(&mut c, &ids[0], &FactsUpdate { platform: Some("iOS".into()), ..Default::default() }).await.unwrap(), "nothing changed");
    let (b1, b2, b3) = (bp(&uniq("b1")), bp(&uniq("b2")), bp(&uniq("b3")));
    for b in [&b1, &b2] {
        blueprints::create(&mut c, b, "me").await.unwrap();
    }
    let mut off = b3.clone();
    off.enabled = false;
    blueprints::create(&mut c, &off, "me").await.unwrap();
    let g = groups::create(&mut c, &uniq("g"), &uniq("n"), "", GroupKind::Static, "", "me").await.unwrap();
    groups::add_members(&mut c, &g.id, &[ids[0].clone(), ids[1].clone()]).await.unwrap();
    blueprints::assign(&mut c, &b1.id, "group", std::slice::from_ref(&g.id), "me").await.unwrap();
    blueprints::assign(&mut c, &b2.id, "enrollment", &[ids[0].clone()], "me").await.unwrap();
    blueprints::assign(&mut c, &b3.id, "group", std::slice::from_ref(&g.id), "me").await.unwrap();
    let input = desired::inputs(&mut c, &[ids[0].clone(), ids[1].clone(), ids[2].clone(), user.clone(), "no-such".into()]).await.unwrap();
    assert_eq!(input.devices.len(), 3, "a user channel and an unknown id are not device channels");
    let a = &input.devices[0];
    assert_eq!((a.facts.id.as_str(), a.facts.supervised, a.facts.os_version.as_deref(), a.facts.platform.map(|p| p.as_str())), (ids[0].as_str(), Some(true), Some("17.4"), Some("iOS")));
    let mut seen: Vec<&str> = a.blueprints.iter().map(|(i, _)| i.as_str()).collect();
    seen.sort();
    let mut want = vec![b1.id.as_str(), b2.id.as_str()];
    want.sort();
    assert_eq!(seen, want, "through the group and directly; a disabled blueprint is left out");
    assert_eq!(input.devices[1].blueprints.len(), 1);
    assert!(input.devices[2].blueprints.is_empty() && input.devices[2].state.is_none());
    assert!(input.label > 0);

    // The state, once written, comes back with it.
    let w = StateWrite { id: ids[0].clone(), token: "T".into(), manifest: json!([{"k": "configuration", "i": "x", "t": "tok"}]), items: json!([]), applied: json!({}), blueprints: json!([]) };
    assert_eq!(desired::write_states(&mut c, &[w], input.label).await.unwrap(), vec![ids[0].clone()]);
    let again = desired::inputs(&mut c, &[ids[0].clone()]).await.unwrap();
    assert_eq!(again.devices[0].state.as_ref().unwrap().token, "T");
}

#[tokio::test]
async fn the_device_endpoints_read_one_row_and_a_body_stored_once() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    let mut c = conn(&pool).await;
    let ids = enrollments(&pool, &format!("{}-", uniq("dv")), 2).await;
    assert!(desired::tokens(&mut c, &ids[0]).await.unwrap().is_none());
    let body = json!({"Type": "t", "Identifier": "fc.x", "ServerToken": "tok", "Payload": {"a": 1}});
    let bodies = vec![BodyWrite { token: "tok".into(), kind: "configuration".into(), ty: "t".into(), identifier: "fc.x".into(), body: body.clone() }];
    assert_eq!(desired::put_bodies(&mut c, &bodies).await.unwrap(), 1);
    assert_eq!(desired::put_bodies(&mut c, &bodies).await.unwrap(), 0, "a body is its content: stored once");
    let manifest = json!([{"k": "configuration", "i": "fc.x", "t": "tok"}, {"k": "activation", "i": "fc.x.act", "t": "missing"}]);
    let w = |id: &str, token: &str| StateWrite { id: id.into(), token: token.into(), manifest: manifest.clone(), items: json!([]), applied: json!({}), blueprints: json!([]) };
    desired::write_states(&mut c, &[w(&ids[0], "T1"), w(&ids[1], "T1")], 10).await.unwrap();
    let (t1, at1) = desired::tokens(&mut c, &ids[0]).await.unwrap().unwrap();
    assert_eq!(t1, "T1");
    // The timestamp moves when the token does, and only then.
    sqlx::query("UPDATE device_state SET token_at = now() - interval '1 hour' WHERE enrollment_id = $1").bind(&ids[0]).execute(&mut *c).await.unwrap();
    desired::write_states(&mut c, &[w(&ids[0], "T1")], 11).await.unwrap();
    let (_, same) = desired::tokens(&mut c, &ids[0]).await.unwrap().unwrap();
    assert!(same < at1, "an unchanged token keeps its time");
    desired::write_states(&mut c, &[w(&ids[0], "T2")], 12).await.unwrap();
    let (t2, moved) = desired::tokens(&mut c, &ids[0]).await.unwrap().unwrap();
    assert_eq!(t2, "T2");
    assert!(moved > same);
    assert_eq!(desired::declaration(&mut c, &ids[0], "configuration", "fc.x").await.unwrap(), Some(body));
    assert_eq!(desired::declaration(&mut c, &ids[0], "activation", "fc.x.act").await.unwrap(), None, "a manifest entry whose body is not there");
    assert_eq!(desired::declaration(&mut c, &ids[0], "asset", "fc.x").await.unwrap(), None, "the kind must match");
    assert_eq!(desired::declaration(&mut c, "nobody", "configuration", "fc.x").await.unwrap(), None);
    let (tok, m) = desired::manifest(&mut c, &ids[1]).await.unwrap().unwrap();
    assert_eq!((tok.as_str(), m.as_array().unwrap().len()), ("T1", 2));
    // A device that is forgotten takes its state with it.
    sqlx::query("DELETE FROM enrollments WHERE id = $1").bind(&ids[1]).execute(&mut *c).await.unwrap();
    assert!(desired::manifest(&mut c, &ids[1]).await.unwrap().is_none());
}

#[tokio::test]
async fn status_reports_merge_and_a_full_report_replaces() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    let mut c = conn(&pool).await;
    let ids = enrollments(&pool, &format!("{}-", uniq("st")), 1).await;
    let decl = |id: &str, valid: &str| (id.to_owned(), json!({"identifier": id, "t": "t", "a": true, "v": valid}));
    let w = |decls: Vec<(String, serde_json::Value)>, full: bool, os: Option<&str>| StatusWrite {
        declarations: decls.into_iter().collect(),
        full,
        items: [("device.x".to_owned(), json!(1))].into_iter().collect(),
        errors: json!([]),
        os_version: os.map(str::to_owned),
        ..Default::default()
    };
    desired::record_status(&mut c, &ids[0], &w(vec![decl("a", "valid"), decl("b", "valid")], true, Some("17.0"))).await.unwrap();
    desired::record_status(&mut c, &ids[0], &w(vec![decl("b", "invalid"), decl("c", "valid")], false, None)).await.unwrap();
    let rec = desired::device_record(&mut c, &ids[0]).await.unwrap().unwrap();
    let keys: Vec<&String> = rec.declarations.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["a", "b", "c"], "a partial report updates and adds");
    assert_eq!(rec.declarations["b"]["v"], json!("invalid"));
    assert_eq!(rec.os_version.as_deref(), Some("17.0"), "a report without it keeps what was known");
    desired::record_status(&mut c, &ids[0], &w(vec![decl("z", "valid")], true, None)).await.unwrap();
    let rec = desired::device_record(&mut c, &ids[0]).await.unwrap().unwrap();
    assert_eq!(rec.declarations.as_object().unwrap().keys().collect::<Vec<_>>(), ["z"], "a full report replaces");
    desired::record_profile_list(&mut c, &ids[0], &["com.a".to_owned()]).await.unwrap();
    let rec = desired::device_record(&mut c, &ids[0]).await.unwrap().unwrap();
    assert_eq!(rec.installed_profiles, Some(json!(["com.a"])));
    assert!(rec.reported_at.is_some());
}

#[tokio::test]
async fn commands_are_queued_for_many_in_one_statement_and_a_waiting_sync_is_not_doubled() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    let mut c = conn(&pool).await;
    let p = uniq("eq");
    let ids = enrollments(&pool, &format!("{p}-"), 5).await;
    let dm = |u: &str| fc_domain::Command { uuid: u.into(), request_type: "DeclarativeManagement".into(), payload: b"dm".to_vec(), queries: vec![] };
    let (u1, u2) = (format!("{p}-u1"), format!("{p}-u2"));
    let pairs: Vec<(String, String, bool)> = ids.iter().map(|i| (i.clone(), u1.clone(), true)).collect();
    let queued = desired::enqueue_many(&mut c, &[dm(&u1)], &pairs).await.unwrap();
    assert_eq!(queued.len(), 5);
    assert!(desired::enqueue_many(&mut c, &[dm(&u1)], &pairs).await.unwrap().is_empty(), "the same command again adds nothing");
    // A later sync is not queued while one waits; a command of another kind is.
    let later: Vec<(String, String, bool)> = ids[..2].iter().map(|i| (i.clone(), u2.clone(), true)).collect();
    assert!(desired::enqueue_many(&mut c, &[dm(&u2)], &later).await.unwrap().is_empty(), "one is already waiting");
    let other = command(&format!("{p}-other"));
    let q = desired::enqueue_many(&mut c, std::slice::from_ref(&other), &ids[..2].iter().map(|i| (i.clone(), other.uuid.clone(), false)).collect::<Vec<_>>()).await.unwrap();
    assert_eq!(q.len(), 2);
    // Answered, the waiting one no longer stops the next.
    sqlx::query("UPDATE command_queue SET state = 'acknowledged' WHERE enrollment_id = $1 AND command_uuid = $2").bind(&ids[0]).bind(&u1).execute(&mut *c).await.unwrap();
    let again = desired::enqueue_many(&mut c, &[dm(&u2)], &later).await.unwrap();
    assert_eq!(again, vec![fc_domain::EnrollmentId(ids[0].clone())]);
    // An id that is no enrollment is skipped.
    assert!(desired::enqueue_many(&mut c, &[dm(&u2)], &[("nobody".into(), u2.clone(), false)]).await.unwrap().is_empty());
}

#[tokio::test]
async fn dirty_enrollments_are_claimed_without_overlap_and_a_newer_mark_survives_the_finish() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    let p = uniq("dr");
    let ids = enrollments(&pool, &format!("{p}-"), 30).await;
    sqlx::query("DELETE FROM reconcile_dirty").execute(&pool).await.unwrap();
    {
        let mut c = conn(&pool).await;
        assert_eq!(desired::mark_dirty(&mut c, &ids).await.unwrap(), 30);
    }
    // Two claimers at once take different rows.
    let (a, b) = {
        let (p1, p2) = (pool.clone(), pool.clone());
        let t1 = tokio::spawn(async move { desired::claim_dirty(&mut p1.acquire().await.unwrap(), 20, Duration::from_secs(60)).await.unwrap() });
        let t2 = tokio::spawn(async move { desired::claim_dirty(&mut p2.acquire().await.unwrap(), 20, Duration::from_secs(60)).await.unwrap() });
        (t1.await.unwrap(), t2.await.unwrap())
    };
    let mut all: Vec<&String> = a.iter().chain(b.iter()).map(|(i, _)| i).collect();
    all.sort();
    all.dedup();
    assert_eq!((a.len() + b.len(), all.len()), (30, 30), "30 rows, each claimed once: {} + {}", a.len(), b.len());
    let mut c = conn(&pool).await;
    assert!(desired::claim_dirty(&mut c, 10, Duration::from_secs(60)).await.unwrap().is_empty(), "claimed rows are invisible until their lease ends");
    // A row marked again while claimed keeps its newer mark when the older one is finished.
    desired::mark_dirty(&mut c, &[ids[0].clone()]).await.unwrap();
    let done: Vec<(String, i64)> = a.iter().chain(b.iter()).cloned().collect();
    assert_eq!(desired::finish_dirty(&mut c, &done).await.unwrap(), 29);
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM reconcile_dirty WHERE enrollment_id LIKE $1").bind(format!("{p}-%")).fetch_one(&mut *c).await.unwrap(), 1);
    // Only enrollments something manages are marked by `mark_dirty_if_managed`.
    sqlx::query("DELETE FROM reconcile_dirty").execute(&mut *c).await.unwrap();
    assert_eq!(desired::mark_dirty_if_managed(&mut c, &ids[..3]).await.unwrap(), 0);
    let g = groups::create(&mut c, &uniq("g"), &uniq("n"), "", GroupKind::Static, "", "me").await.unwrap();
    groups::add_members(&mut c, &g.id, &[ids[1].clone()]).await.unwrap();
    assert_eq!(desired::mark_dirty_if_managed(&mut c, &ids[..3]).await.unwrap(), 1);
}

#[tokio::test]
async fn jobs_are_taken_one_at_a_time_resumed_after_their_lease_and_expanded_by_keyset() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    let mut c = conn(&pool).await;
    sqlx::query("DELETE FROM reconcile_jobs").execute(&mut *c).await.unwrap();
    let p = uniq("jb");
    let ids = enrollments(&pool, &format!("{p}-"), 25).await;
    let g = groups::create(&mut c, &uniq("g"), &uniq("n"), "", GroupKind::Static, "", "me").await.unwrap();
    groups::add_members(&mut c, &g.id, &ids).await.unwrap();
    let j1 = desired::create_job(&mut c, "first", "me", &json!([{"kind": "group", "id": g.id}]), false, Some(25)).await.unwrap();
    let j2 = desired::create_job(&mut c, "second", "me", &json!([{"kind": "all"}]), true, None).await.unwrap();
    assert!(j2.epoch > j1.epoch);
    let lease = Duration::from_secs(60);
    let got = desired::claim_job(&mut c, "A", lease).await.unwrap().unwrap();
    assert_eq!((got.id, got.state.as_str(), got.holder.as_deref()), (j1.id, "running", Some("A")));
    let second = desired::claim_job(&mut c, "B", lease).await.unwrap().unwrap();
    assert_eq!(second.id, j2.id, "a held job is skipped, not waited for");
    assert!(desired::claim_job(&mut c, "C", lease).await.unwrap().is_none());

    // Keyset expansion.
    let first = desired::expand(&mut c, "group", &g.id, "", 10).await.unwrap();
    let next = desired::expand(&mut c, "group", &g.id, first.last().unwrap(), 10).await.unwrap();
    let last = desired::expand(&mut c, "group", &g.id, next.last().unwrap(), 10).await.unwrap();
    assert_eq!((first.len(), next.len(), last.len()), (10, 10, 5));
    assert!(first.last().unwrap() < next.first().unwrap());
    assert!(desired::expand(&mut c, "nonsense", "", "", 1).await.is_err());
    let all = desired::expand(&mut c, "all", "", &format!("{p}-"), 5).await.unwrap();
    assert!(all.iter().all(|i| i.starts_with(&p)));

    // Progress is recorded by the holder only, and renews its lease.
    let prog = Progress { target_index: 0, cursor: first.last().unwrap().clone(), processed: 10, changed: 10, commands: 10 };
    assert!(!desired::job_progress(&mut c, j1.id, "B", lease, &prog).await.unwrap(), "not B's job");
    assert!(desired::job_progress(&mut c, j1.id, "A", lease, &prog).await.unwrap());
    // A holder that stops renewing loses the job to the next claimer, which resumes from the stored cursor.
    sqlx::query("UPDATE reconcile_jobs SET lease_until = now() - interval '1 second' WHERE id = $1").bind(j1.id).execute(&mut *c).await.unwrap();
    let resumed = desired::claim_job(&mut c, "C", lease).await.unwrap().unwrap();
    assert_eq!((resumed.id, resumed.cursor.as_str(), resumed.processed, resumed.holder.as_deref()), (j1.id, first.last().unwrap().as_str(), 10, Some("C")));
    assert!(!desired::job_progress(&mut c, j1.id, "A", lease, &prog).await.unwrap(), "A no longer holds it, and finds out");
    assert!(!desired::finish_job(&mut c, j1.id, "A", "done", "").await.unwrap());
    assert!(desired::release_job(&mut c, j1.id, "C").await.unwrap());
    assert_eq!(desired::get_job(&mut c, j1.id).await.unwrap().unwrap().state, "queued");
    assert!(desired::claim_job(&mut c, "D", lease).await.unwrap().is_some());
    assert!(desired::finish_job(&mut c, j1.id, "D", "done", "").await.unwrap());
    let done = desired::get_job(&mut c, j1.id).await.unwrap().unwrap();
    assert!(done.finished_at.is_some() && done.holder.is_none());
    let (queued, running, _) = desired::job_summary(&mut c).await.unwrap();
    assert_eq!((queued, running), (0, 1));
    let listed = desired::list_jobs(&mut c, 10, None, false).await.unwrap();
    assert_eq!(listed.iter().map(|j| j.id).collect::<Vec<_>>(), vec![j2.id, j1.id], "newest first");
    assert_eq!(desired::list_jobs(&mut c, 10, None, true).await.unwrap().len(), 1);
}

#[tokio::test]
async fn catalogs_are_stored_once_and_only_a_newer_set_replaces_one() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    let mut c = conn(&pool).await;
    sqlx::query("DELETE FROM schema_sets").execute(&mut *c).await.unwrap();
    sqlx::query("DELETE FROM os_releases").execute(&mut *c).await.unwrap();
    sqlx::query("DELETE FROM applicability_overrides").execute(&mut *c).await.unwrap();
    assert!(catalog::load_schemas(&mut c).await.unwrap().is_none());
    let t = |s: i64| time::OffsetDateTime::from_unix_timestamp(1_800_000_000 + s).unwrap();
    assert!(catalog::store_schemas(&mut c, "r1", t(0), &json!({"a": 1})).await.unwrap());
    assert!(!catalog::store_schemas(&mut c, "r0", t(-5), &json!({"a": 0})).await.unwrap(), "an older set does not replace");
    assert!(!catalog::store_schemas(&mut c, "r1b", t(0), &json!({"a": 2})).await.unwrap(), "nor an equal one: two instances that fetch at once keep one");
    assert!(catalog::store_schemas(&mut c, "r2", t(10), &json!({"a": 3})).await.unwrap());
    let (r, _, doc) = catalog::load_schemas(&mut c).await.unwrap().unwrap();
    assert_eq!((r.as_str(), doc), ("r2", json!({"a": 3})));
    assert_eq!(catalog::schemas_ref(&mut c).await.unwrap().as_deref(), Some("r2"));

    let rows = vec![("iOS".to_owned(), "18.1".to_owned(), json!({"v": 1})), ("macOS".to_owned(), "15.1".to_owned(), json!({"v": 1}))];
    assert_eq!(catalog::store_releases(&mut c, &rows).await.unwrap(), 2);
    assert_eq!(catalog::store_releases(&mut c, &rows).await.unwrap(), 0, "unchanged rows are not rewritten");
    assert_eq!(catalog::load_releases(&mut c).await.unwrap().len(), 2);
    catalog::set_meta(&mut c, "k", &json!({"x": 1})).await.unwrap();
    assert_eq!(catalog::get_meta(&mut c, "k").await.unwrap().unwrap().0, json!({"x": 1}));
    let o = catalog::OverrideRow { id: "o".into(), match_: "com.x.*".into(), platforms: json!(["macOS"]), note: "n".into(), updated_at: time::OffsetDateTime::UNIX_EPOCH, updated_by: String::new() };
    catalog::put_override(&mut c, &o, "me").await.unwrap();
    assert_eq!(catalog::list_overrides(&mut c).await.unwrap()[0].updated_by, "me");
    assert!(catalog::delete_override(&mut c, "o").await.unwrap());
    assert!(!catalog::delete_override(&mut c, "o").await.unwrap());
    // What this test stored is not a catalog anything should load.
    for sql in ["DELETE FROM schema_sets", "DELETE FROM os_releases", "DELETE FROM catalog_meta WHERE key = 'k'"] {
        sqlx::query(sql).execute(&mut *c).await.unwrap();
    }
}

#[tokio::test]
async fn the_rollup_walks_devices_by_keyset_and_publishes_its_counts_whole() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    let mut c = conn(&pool).await;
    sqlx::query("DELETE FROM device_state").execute(&mut *c).await.unwrap();
    sqlx::query("DELETE FROM compliance_counts").execute(&mut *c).await.unwrap();
    let ids = enrollments(&pool, &format!("{}-", uniq("ru")), 7).await;
    let rows: Vec<StateWrite> = ids.iter().map(|i| StateWrite { id: i.clone(), token: "t".into(), manifest: json!([]), items: json!([]), applied: json!({}), blueprints: json!([]) }).collect();
    desired::write_states(&mut c, &rows, 1).await.unwrap();
    let a = desired::rollup_slice(&mut c, "", 3).await.unwrap();
    let b = desired::rollup_slice(&mut c, &a.last().unwrap().id, 3).await.unwrap();
    let rest = desired::rollup_slice(&mut c, &b.last().unwrap().id, 3).await.unwrap();
    assert_eq!((a.len(), b.len(), rest.len()), (3, 3, 1));
    desired::rollup_begin(&mut c).await.unwrap();
    desired::rollup_progress(&mut c, "x", 6, &json!({"bp": {"compliant": 5}})).await.unwrap();
    let st = desired::rollup_state(&mut c).await.unwrap();
    assert_eq!((st.run_cursor.as_str(), st.run_scanned, st.run_counts["bp"]["compliant"].as_i64()), ("x", 6, Some(5)));
    desired::rollup_finish(&mut c, &[("bp".into(), "compliant".into(), 7), ("bp".into(), "failed".into(), 1)], 8, 12).await.unwrap();
    let st = desired::rollup_state(&mut c).await.unwrap();
    assert!(st.as_of.is_some() && st.run_started_at.is_none());
    assert_eq!((st.scanned, st.duration_ms), (8, 12));
    assert_eq!(desired::compliance_counts(&mut c, Some("bp")).await.unwrap().len(), 2);
    // A finished pass replaces the last one whole.
    desired::rollup_finish(&mut c, &[("other".into(), "pending".into(), 1)], 1, 1).await.unwrap();
    assert_eq!(desired::compliance_counts(&mut c, None).await.unwrap(), vec![("other".to_string(), "pending".to_string(), 1)]);
}
