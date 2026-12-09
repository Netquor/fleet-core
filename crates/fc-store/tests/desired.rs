//! The SQL of desired state: groups, blueprints, the reconciler's tables and the device reads. Needs `DATABASE_URL`.

mod common;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

use common::{command, id, pool, seed, uniq};
use fc_domain::blueprint::{Blueprint, Item, ItemSpec, Ring};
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
        scope: None,
        rings: vec![],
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
    let g = groups::create(&mut c, &uniq("g"), &uniq("name"), "d", GroupKind::Static, "", None, "me").await.unwrap();
    assert!(matches!(groups::create(&mut c, &uniq("g"), &g.name, "", GroupKind::Static, "", None, "me").await, Err(fc_store::StoreError::Conflict(_))));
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
    let g = groups::create(&mut c, &uniq("g"), &uniq("n"), "", GroupKind::Static, "", None, "me").await.unwrap();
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
    let g = groups::create(&mut c, &uniq("g"), &uniq("n"), "", GroupKind::Static, "", None, "me").await.unwrap();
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
    let dm = |u: &str| fc_domain::Command { uuid: u.into(), request_type: "DeclarativeManagement".into(), payload: b"dm".to_vec(), queries: vec![], correlation_id: String::new() };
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
    let g = groups::create(&mut c, &uniq("g"), &uniq("n"), "", GroupKind::Static, "", None, "me").await.unwrap();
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
    let g = groups::create(&mut c, &uniq("g"), &uniq("n"), "", GroupKind::Static, "", None, "me").await.unwrap();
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

// ---------------------------------------------------------------------------------------------------------------
// Two batches that touch one device, while a long transaction keeps the oldest running transaction id still
// ---------------------------------------------------------------------------------------------------------------

/// What a reconcile makes of a device's inputs, reduced to what the ordering test needs: a token that names the blueprints
/// and revisions it was computed from. Reads inputs with `desired::inputs` and writes with `desired::write_states`, the two
/// calls a real batch makes.
fn token_of(input: &desired::Inputs) -> String {
    let mut parts: Vec<String> = input.devices[0].blueprints.iter().map(|(id, rev)| format!("{id}@{rev}")).collect();
    parts.sort();
    parts.join(",")
}

fn write_of(id: &str, token: &str) -> StateWrite {
    StateWrite { id: id.to_owned(), token: token.to_owned(), manifest: json!([]), items: json!([]), applied: json!({}), blueprints: json!([]) }
}

async fn stored_token(pool: &fc_store::PgPool, id: &str) -> String {
    sqlx::query_scalar("SELECT token FROM device_state WHERE enrollment_id = $1").bind(id).fetch_one(pool).await.unwrap()
}

/// A blueprint assigned directly to one enrollment, and a way to change it (every change is a new revision).
async fn assigned_blueprint(pool: &fc_store::PgPool, enrollment: &str, name: &str) -> Blueprint {
    let mut c = conn(pool).await;
    let b = bp(name);
    blueprints::create(&mut c, &b, "me").await.unwrap();
    blueprints::assign(&mut c, &b.id, "enrollment", &[enrollment.to_owned()], "me").await.unwrap();
    b
}

async fn change(pool: &fc_store::PgPool, b: &Blueprint, description: &str) {
    let mut c = conn(pool).await;
    let mut changed = b.clone();
    changed.description = description.to_owned();
    blueprints::update(&mut c, &changed, None, "you").await.unwrap().unwrap();
}

#[tokio::test]
async fn a_stale_batch_cannot_overwrite_a_newer_one_even_when_a_long_transaction_freezes_the_snapshot() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    let p = uniq("fz");
    let ids = enrollments(&pool, &format!("{p}-"), 2).await;
    let (without_lock, with_lock) = (&ids[0], &ids[1]);
    let b_free = assigned_blueprint(&pool, without_lock, &uniq("bf")).await;
    let b_held = assigned_blueprint(&pool, with_lock, &uniq("bh")).await;

    // The long transaction: it has a transaction id and stays open (a pg_dump does exactly this). While it lives,
    // `pg_snapshot_xmin` of every new snapshot is its id, so every batch is labeled with the same number.
    let mut frozen = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_current_xact_id()").execute(&mut *frozen).await.unwrap();

    // 1. Without the lock the overlap is lost: A reads, the inputs change, B reads the new inputs and commits, A writes last.
    {
        let mut a = pool.begin().await.unwrap();
        let in_a = desired::inputs(&mut a, std::slice::from_ref(without_lock)).await.unwrap();
        change(&pool, &b_free, "newer").await;
        let mut b = pool.begin().await.unwrap();
        let in_b = desired::inputs(&mut b, std::slice::from_ref(without_lock)).await.unwrap();
        // The label is the oldest transaction of the whole server, other databases included. When this test's frozen
        // transaction is the oldest, both batches get its id; when something older elsewhere ended between the two reads,
        // the labels differ and the label alone does order them. Both are shown for what they are.
        let alike = in_a.label == in_b.label;
        assert_ne!(token_of(&in_a), token_of(&in_b));
        desired::write_states(&mut b, &[write_of(without_lock, &token_of(&in_b))], in_b.label).await.unwrap();
        b.commit().await.unwrap();
        let written = desired::write_states(&mut a, &[write_of(without_lock, &token_of(&in_a))], in_a.label).await.unwrap();
        a.commit().await.unwrap();
        if alike {
            assert_eq!(written.len(), 1, "the label let the stale write through");
            assert_eq!(stored_token(&pool, without_lock).await, token_of(&in_a), "this is the weakness: the older result won");
        } else {
            assert!(written.is_empty(), "labels that differ order the two batches");
            assert_eq!(stored_token(&pool, without_lock).await, token_of(&in_b));
        }
    }

    // 2. With the lock, B cannot read until A has committed, so it reads inputs at least as new as A's result and the
    //    last write is the newest, whatever the order of the commits.
    let mut a = pool.begin().await.unwrap();
    assert_eq!(desired::lock_devices(&mut a, std::slice::from_ref(with_lock)).await.unwrap(), 1);
    let in_a = desired::inputs(&mut a, std::slice::from_ref(with_lock)).await.unwrap();
    change(&pool, &b_held, "newer").await;
    let b_task = {
        let pool = pool.clone();
        let id = with_lock.clone();
        tokio::spawn(async move {
            let mut b = pool.begin().await.unwrap();
            desired::lock_devices(&mut b, std::slice::from_ref(&id)).await.unwrap();
            let in_b = desired::inputs(&mut b, std::slice::from_ref(&id)).await.unwrap();
            let token = token_of(&in_b);
            desired::write_states(&mut b, &[write_of(&id, &token)], in_b.label).await.unwrap();
            b.commit().await.unwrap();
            (in_b.label, token)
        })
    };
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!b_task.is_finished(), "B waits for A: it may not read the device while A holds it");
    // Not even an update of the enrollment's row waits: the lock is not a row lock, and a device's request does not wait for a batch.
    tokio::time::timeout(Duration::from_secs(5), sqlx::query("UPDATE enrollments SET device_name = 'during' WHERE id = $1").bind(with_lock).execute(&pool))
        .await
        .expect("an update of the enrollment does not wait for the batch")
        .unwrap();
    let stale = token_of(&in_a);
    desired::write_states(&mut a, &[write_of(with_lock, &stale)], in_a.label).await.unwrap();
    a.commit().await.unwrap();
    let (label_b, fresh) = b_task.await.unwrap();
    assert_eq!(in_a.label, label_b, "same frozen label again");
    assert_ne!(stale, fresh);
    assert_eq!(stored_token(&pool, with_lock).await, fresh, "the newest result is what is stored");
    frozen.rollback().await.unwrap();
}

#[tokio::test]
async fn batches_over_different_devices_do_not_wait_for_each_other_and_a_batch_takes_few_locks() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    let p = uniq("lk");
    // Two ids in different stripes (found by asking the database the way the lock does).
    let candidates = enrollments(&pool, &format!("{p}-"), 40).await;
    let stripe = |id: String| {
        let pool = pool.clone();
        async move { sqlx::query_scalar::<_, i64>("SELECT hashtextextended($1, 0) & ($2 - 1)").bind(id).bind(desired::LOCK_STRIPES).fetch_one(&pool).await.unwrap() }
    };
    let first = candidates[0].clone();
    let s0 = stripe(first.clone()).await;
    let mut other = None;
    for c in &candidates[1..] {
        if stripe(c.clone()).await != s0 {
            other = Some(c.clone());
            break;
        }
    }
    let other = other.expect("40 ids fall in more than one of 512 stripes");

    let mut a = pool.begin().await.unwrap();
    desired::lock_devices(&mut a, std::slice::from_ref(&first)).await.unwrap();
    let pool2 = pool.clone();
    let done = tokio::time::timeout(Duration::from_secs(5), async move {
        let mut b = pool2.begin().await.unwrap();
        desired::lock_devices(&mut b, std::slice::from_ref(&other)).await.unwrap();
        b.commit().await.unwrap();
    })
    .await;
    assert!(done.is_ok(), "a batch over other devices takes its locks at once");
    // The same device again in a transaction of its own waits; in the same transaction it does not (the lock is reentrant).
    assert_eq!(desired::lock_devices(&mut a, std::slice::from_ref(&first)).await.unwrap(), 1);
    a.commit().await.unwrap();

    // However many devices a batch holds, it takes at most one lock per stripe, in one statement.
    let many: Vec<String> = (0..5000).map(|i| format!("{p}-many-{i}")).collect();
    let mut t = pool.begin().await.unwrap();
    let took = desired::lock_devices(&mut t, &many).await.unwrap();
    assert!(took as i64 <= desired::LOCK_STRIPES && took > 100, "5,000 devices took {took} locks");
    let held: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()").fetch_one(&mut *t).await.unwrap();
    assert_eq!(held, took as i64);
    t.commit().await.unwrap();
    let mut c = conn(&pool).await;
    assert_eq!(desired::lock_devices(&mut c, &[]).await.unwrap(), 0);
}

#[tokio::test]
async fn a_blueprint_keeps_its_history_scope_and_rings_and_its_applications_are_listed() {
    let _serial = SERIAL.lock().await;
    let pool = pool().await;
    let mut c = conn(&pool).await;
    let p = uniq("ep");
    let ids = enrollments(&pool, &format!("{p}-"), 2).await;
    sqlx::query("UPDATE enrollments SET serial_number = 'C02EP0', device_name = 'Desk' WHERE id = $1").bind(&ids[0]).execute(&mut *c).await.unwrap();
    let id = format!("{p}-bp");
    let mut b = bp(&uniq("n"));
    b.id = id.clone();
    b.scope = Some(json!({"field": "serial", "op": "prefix", "value": "C0"}));
    b.rings = vec![Ring { name: "pilot".into(), percent: 50, after_seconds: 0 }, Ring { name: "rest".into(), percent: 100, after_seconds: 3600 }];

    let row = blueprints::create(&mut c, &b, "me").await.unwrap();
    assert_eq!((row.blueprint.id.as_str(), row.blueprint.revision), (id.as_str(), 1));
    assert_eq!(row.blueprint.scope, b.scope);
    assert_eq!(row.blueprint.rings, b.rings);
    assert!(matches!(blueprints::create(&mut c, &b, "me").await, Err(fc_store::StoreError::Conflict(_))), "the id is taken");

    b.description = "second".into();
    blueprints::update(&mut c, &b, None, "you").await.unwrap().unwrap();
    let revs = blueprints::list_revisions(&mut c, &id, 10).await.unwrap();
    assert_eq!(revs.iter().map(|r| r.revision).collect::<Vec<_>>(), vec![2, 1], "newest first");
    assert_eq!((revs[0].items, revs[0].created_by.as_str()), (1, "you"));
    let one = blueprints::get_revision(&mut c, &id, 1).await.unwrap().unwrap();
    assert_eq!((one.blueprint.description.as_str(), one.created_by.as_str()), ("", "me"));
    assert_eq!((one.blueprint.scope.clone(), one.blueprint.rings.clone()), (b.scope.clone(), b.rings.clone()));
    assert!(blueprints::get_revision(&mut c, &id, 99).await.unwrap().is_none());

    // The history outlives the blueprint, and an id used again continues its revision numbers.
    assert!(blueprints::delete(&mut c, &id).await.unwrap());
    assert!(blueprints::get_revision(&mut c, &id, 1).await.unwrap().is_some());
    let mut again = b.clone();
    again.name = uniq("again");
    let row2 = blueprints::create(&mut c, &again, "me").await.unwrap();
    assert_eq!(row2.blueprint.revision, 3);

    // A scope rule is read for every device; a group's rule is kept.
    let rule = json!({"field": "platform", "op": "eq", "value": "macOS"});
    let g = groups::create(&mut c, &uniq("g"), &uniq("gn"), "", GroupKind::Static, "", Some(&rule), "me").await.unwrap();
    assert_eq!(g.rule, Some(rule));
    groups::add_members(&mut c, &g.id, &[ids[0].clone()]).await.unwrap();
    let input = desired::inputs(&mut c, &[ids[0].clone()]).await.unwrap();
    assert_eq!(input.devices[0].groups, vec![g.id.clone()]);
    assert!(input.devices[0].scoped.iter().any(|(i, _)| i == &id), "a scoped blueprint is read whatever the device is");
    assert!(input.devices[0].blueprints.is_empty(), "and it is not an assignment");

    // A staged rollout becomes due once, and the marker moves to the next boundary.
    blueprints::set_ring_due(&mut c, &id, Some(1_000)).await.unwrap();
    let due = blueprints::due_rings(&mut c, 10).await.unwrap();
    assert_eq!(due.iter().map(|(i, _)| i.as_str()).collect::<Vec<_>>(), vec![id.as_str()]);
    assert!(due[0].1 > 1_000, "the claim says when the database thinks now is");
    assert!(blueprints::due_rings(&mut c, 10).await.unwrap().is_empty(), "claimed once");
    assert!(blueprints::set_ring_due(&mut c, &id, None).await.is_ok());

    // One item on one device, as the application listings read it.
    let declaration = format!("fc.{id}.a");
    let items = json!([
        {"b": id, "i": "a", "k": "declaration", "s": "applies", "n": "", "h": "h1", "d": declaration, "a": true},
        {"b": id, "i": "p", "k": "profile", "s": "applies", "n": "", "h": "h2", "d": "p:com.example.p", "a": false},
        {"b": id, "i": "x", "k": "command", "s": "not_applicable", "n": "not for this platform", "h": "h3", "d": ""},
    ]);
    let applied = json!({"p:com.example.p": {"h": "h2", "s": "failed", "u": "u", "n": 2, "t": 1, "c": "profile", "p": "com.example.p", "e": "payload rejected"}});
    let w = StateWrite { id: ids[0].clone(), token: "T".into(), manifest: json!([{"k": "configuration", "i": declaration, "t": "tok"}]), items: items.clone(), applied: applied.clone(), blueprints: json!([id]) };
    desired::write_states(&mut c, &[w], 1).await.unwrap();
    // What the device reported: the declaration invalid, a status item.
    let mut statuses = serde_json::Map::new();
    statuses.insert(declaration.clone(), json!({"identifier": declaration, "t": "tok", "a": true, "v": "invalid"}));
    sqlx::query("INSERT INTO device_status (enrollment_id, declarations, items, reported_at) VALUES ($1, $2, $3, now())")
        .bind(&ids[0])
        .bind(serde_json::Value::Object(statuses))
        .bind(json!({"device.model.identifier": "Mac14,3"}))
        .execute(&mut *c)
        .await
        .unwrap();

    let rows = desired::applications_of_blueprint(&mut c, &id, None, None, None, 10).await.unwrap();
    assert_eq!(rows.iter().map(|r| r.item.as_str()).collect::<Vec<_>>(), vec!["a", "p", "x"], "ordered by device, then item");
    assert_eq!((rows[0].state.as_str(), rows[0].identifier.as_str(), rows[0].delivery.as_str()), ("failed", "", "declarative"), "the device reported it invalid");
    assert_eq!((rows[1].state.as_str(), rows[1].identifier.as_str(), rows[1].error.as_str()), ("failed", "com.example.p", "payload rejected"));
    assert_eq!(rows[1].attempts, 2);
    assert_eq!((rows[2].state.as_str(), rows[2].note.as_str()), ("not_applicable", "not for this platform"));
    assert_eq!(rows[0].serial, "C02EP0", "the inventory's serial comes with the row");
    let page = desired::applications_of_blueprint(&mut c, &id, None, None, None, 2).await.unwrap();
    assert_eq!(page.len(), 2);
    let rest = desired::applications_of_blueprint(&mut c, &id, None, None, Some((&page[1].device, &page[1].item)), 10).await.unwrap();
    assert_eq!(rest.len(), 1, "a page never repeats or skips");
    let failed = desired::applications_of_blueprint(&mut c, &id, Some("failed"), None, None, 10).await.unwrap();
    assert_eq!(failed.len(), 2);
    let text = desired::applications_of_blueprint(&mut c, &id, None, Some("PAYLOAD"), None, 10).await.unwrap();
    assert_eq!(text.len(), 1, "text matches literally and without regard to case");
    assert!(desired::applications_of_blueprint(&mut c, &id, None, Some("%"), None, 10).await.unwrap().is_empty(), "not a pattern");
    let across = desired::applications_across(&mut c, "failed", Some(&id), Some("no space"), None, 10).await.unwrap();
    assert!(across.is_empty());
    let across = desired::applications_across(&mut c, "failed", Some(&id), None, None, 10).await.unwrap();
    assert_eq!(across.len(), 2);
    let by = desired::applications_by_delivery(&mut c).await.unwrap();
    assert!(by.iter().any(|(kind, delivery, state, n)| kind == "profile" && delivery == "profile" && state == "failed" && *n >= 1), "{by:?}");

    // DDM: the device's manifest and token, and what it last reported.
    let d = desired::ddm_device(&mut c, &ids[0]).await.unwrap().unwrap();
    assert_eq!((d.token.as_str(), d.manifest[0]["i"].as_str()), ("T", Some(declaration.as_str())));
    assert!(d.reported_at.is_some() && d.status_items["device.model.identifier"] == json!("Mac14,3"));

    // Unanswered commands per enrollment, in one read.
    sqlx::query("INSERT INTO command_queue (enrollment_id, command_uuid, state) VALUES ($1, 'c1', 'queued'), ($1, 'c2', 'not_now'), ($2, 'c3', 'queued'), ($2, 'c4', 'acknowledged')")
        .bind(&ids[0])
        .bind(&ids[1])
        .execute(&mut *c)
        .await
        .unwrap();
    let counts = desired::pending_counts(&mut c).await.unwrap();
    assert!(counts.contains(&(ids[0].clone(), 1)), "a NotNow answer is not pending: {counts:?}");
    assert!(counts.contains(&(ids[1].clone(), 1)), "{counts:?}");

    // Leave no scoped blueprint behind: the other tests in this file share the tables and would be looked at by it.
    blueprints::delete(&mut c, &id).await.unwrap();
    groups::delete(&mut c, &g.id).await.unwrap();
}
