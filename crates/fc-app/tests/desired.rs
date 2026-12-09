//! Desired state against Postgres: groups, blueprints, the reconciler, declarative management and compliance, with a fake
//! Apple behind the catalog port and devices that are rows. Needs `DATABASE_URL`.
//!
//! The tables are shared by the whole database, so every test holds `SERIAL`.

use async_trait::async_trait;
use fc_app::ports::{CatalogSource, Clock, PlistEncoder, PushOutcome, Pusher, SealError, Sealer, SystemClock};
use fc_app::{App, AppError, BlueprintDraft, Change, CheckInReply, Config, DeviceCert};
use fc_domain::blueprint::{Item, ItemSpec};
use fc_domain::compliance::Compliance;
use fc_domain::group::GroupKind;
use fc_domain::schema::SchemaSet;
use fc_domain::{CheckIn, EnrollmentId, Identity, PushInfo};
use fc_store::PgPool;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const PASS: &str = "com.apple.configuration.passcode.settings";

// Counting statements: sqlx reports each statement it runs as a `sqlx::query` event.
static STATEMENTS: AtomicU64 = AtomicU64::new(0);

struct CountStatements;

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CountStatements {
    fn on_event(&self, e: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if e.metadata().target() == "sqlx::query" {
            STATEMENTS.fetch_add(1, Ordering::SeqCst);
        }
    }
}

fn count_statements() {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = tracing_subscriber::registry().with(CountStatements).try_init();
    });
}

fn statements() -> u64 {
    STATEMENTS.load(Ordering::SeqCst)
}

struct NoPush;

#[async_trait]
impl Pusher for NoPush {
    async fn push(&self, t: &[(EnrollmentId, PushInfo)]) -> Vec<PushOutcome> {
        vec![PushOutcome::Sent; t.len()]
    }
}

struct PlainSealer;

impl Sealer for PlainSealer {
    fn seal(&self, plain: &[u8]) -> Vec<u8> {
        [b"sealed:".as_slice(), plain].concat()
    }
    fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, SealError> {
        sealed.strip_prefix(b"sealed:").map(<[u8]>::to_vec).ok_or(SealError)
    }
}

struct Xml;

impl PlistEncoder for Xml {
    fn encode(&self, v: &fc_domain::plist_value::Value) -> Result<Vec<u8>, String> {
        fc_apple::encode_xml(v)
    }
}

/// A fake Apple: what the catalog calls get back, and how often they were made.
#[derive(Default)]
struct FakeCatalog {
    commit: Mutex<String>,
    schemas: Mutex<Option<SchemaSet>>,
    feed: Mutex<Option<String>>,
    gdmf: Mutex<Option<String>>,
    calls: Mutex<HashMap<&'static str, u32>>,
}

impl FakeCatalog {
    fn called(&self, what: &'static str) -> u32 {
        *self.calls.lock().unwrap().get(what).unwrap_or(&0)
    }
    fn note(&self, what: &'static str) {
        *self.calls.lock().unwrap().entry(what).or_default() += 1;
    }
}

#[async_trait]
impl CatalogSource for FakeCatalog {
    async fn schemas_commit(&self, _: &str, _: &str) -> Result<String, String> {
        self.note("commit");
        let c = self.commit.lock().unwrap().clone();
        if c.is_empty() { Err("GitHub is down".into()) } else { Ok(c) }
    }
    async fn fetch_schemas(&self, _: &str, _: &str) -> Result<SchemaSet, String> {
        self.note("schemas");
        self.schemas.lock().unwrap().clone().ok_or_else(|| "no archive".to_owned())
    }
    async fn release_feed(&self, _: &str) -> Result<String, String> {
        self.note("feed");
        self.feed.lock().unwrap().clone().ok_or_else(|| "the feed is down".to_owned())
    }
    async fn gdmf(&self, _: &str) -> Result<String, String> {
        self.note("gdmf");
        self.gdmf.lock().unwrap().clone().ok_or_else(|| "GDMF is down".to_owned())
    }
}

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let pool = sqlx::postgres::PgPoolOptions::new().max_connections(40).test_before_acquire(false).connect(&url).await.unwrap();
    fc_store::migrate(&pool).await.unwrap();
    pool
}

fn app_on(pool: &PgPool) -> App {
    let app = App::new(pool.clone(), Arc::new(NoPush), Arc::new(SystemClock) as Arc<dyn Clock>, Arc::new(PlainSealer), Config::default());
    app.set_plist_encoder(Arc::new(Xml));
    app
}

struct Rig {
    app: App,
    pool: PgPool,
    catalog: Arc<FakeCatalog>,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

async fn rig() -> Rig {
    count_statements();
    let guard = SERIAL.lock().await;
    let pool = pool().await;
    for sql in [
        "DELETE FROM reconcile_jobs",
        "DELETE FROM reconcile_dirty",
        "DELETE FROM assignments",
        "DELETE FROM blueprints",
        "DELETE FROM blueprint_revisions",
        "DELETE FROM groups",
        "DELETE FROM device_state",
        "DELETE FROM device_status",
        "DELETE FROM declaration_bodies",
        "DELETE FROM compliance_counts",
        "DELETE FROM push_queue",
        "DELETE FROM command_queue",
        "DELETE FROM commands WHERE uuid LIKE 'FC0C0DE5-%'",
        "DELETE FROM enrollments WHERE id LIKE 'ds-%'",
        "DELETE FROM leases WHERE name IN ('compliance', 'catalog')",
        "DELETE FROM settings",
        "DELETE FROM schema_sets",
        "DELETE FROM os_releases",
        "DELETE FROM catalog_meta",
        "DELETE FROM applicability_overrides",
        "UPDATE compliance_rollup SET as_of = NULL, requested_at = NULL, run_started_at = NULL, run_cursor = '', run_scanned = 0, run_counts = '{}'",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    fc_store::events::ensure_partitions(&mut pool.acquire().await.unwrap(), time::OffsetDateTime::now_utc(), 2).await.unwrap();
    let app = app_on(&pool);
    app.reload_settings().await.unwrap();
    let catalog = Arc::new(FakeCatalog::default());
    app.set_catalog_source(catalog.clone());
    Rig { app, pool, catalog, _guard: guard }
}

fn eid(s: &str) -> EnrollmentId {
    EnrollmentId(s.to_owned())
}

fn cert_of(id: &str) -> [u8; 32] {
    Sha256::digest(id.as_bytes()).into()
}

fn ident(id: &str) -> Identity {
    Identity { udid: Some(id.to_owned()), ..Default::default() }
}

impl Rig {
    /// A device channel with a push token and a certificate on record.
    async fn device(&self, id: &str, model: &str, os: &str) {
        self.device_kind(id, model, os, "device").await;
    }

    async fn device_kind(&self, id: &str, model: &str, os: &str, kind: &str) {
        let platform = fc_domain::platform::Platform::of_model(model).map(|p| p.as_str());
        sqlx::query(
            "INSERT INTO enrollments (id, kind, enabled, topic, push_token, push_magic, model, os_version, os_num, platform)
             VALUES ($1, $2, true, 'com.apple.mgmt.test', '\\x0102', 'magic', $3, $4, $5, $6) ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(kind)
        .bind(model)
        .bind(os)
        .bind(fc_domain::platform::version_num(os))
        .bind(platform)
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO cert_auth (enrollment_id, cert_sha256) VALUES ($1, $2) ON CONFLICT DO NOTHING").bind(id).bind(cert_of(id).to_vec()).execute(&self.pool).await.unwrap();
    }

    async fn devices(&self, prefix: &str, n: usize) -> Vec<String> {
        let ids: Vec<String> = (0..n).map(|i| format!("{prefix}{i:05}")).collect();
        sqlx::query(
            "INSERT INTO enrollments (id, kind, enabled, topic, push_token, push_magic, model, os_version, os_num, platform)
             SELECT i, 'device', true, 'com.apple.mgmt.test', '\\x0102', 'magic', 'iPhone15,2', '17.0', 17000000, 'iOS' FROM unnest($1::text[]) i ON CONFLICT DO NOTHING",
        )
        .bind(&ids)
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO cert_auth (enrollment_id, cert_sha256) SELECT i, sha256(convert_to(i, 'UTF8')) FROM unnest($1::text[]) i ON CONFLICT DO NOTHING").bind(&ids).execute(&self.pool).await.unwrap();
        ids
    }

    async fn group_of(&self, name: &str, ids: &[String]) -> String {
        let g = self.app.create_group(name, "", GroupKind::Static, "", "test").await.unwrap();
        if !ids.is_empty() {
            self.app.change_group_members(&g.id, ids, &[], "test").await.unwrap();
        }
        g.id
    }

    async fn blueprint(&self, name: &str, items: Vec<Item>) -> String {
        self.app.create_blueprint(draft(name, items), "test").await.unwrap().blueprint.id
    }

    async fn settle(&self) -> fc_app::ReconcileRound {
        self.app.reconcile_until_idle().await.unwrap()
    }

    async fn state(&self, id: &str) -> Option<(String, Value, Value)> {
        sqlx::query_as::<_, (String, Value, Value)>("SELECT token, manifest, items FROM device_state WHERE enrollment_id = $1").bind(id).fetch_optional(&self.pool).await.unwrap()
    }

    /// The commands waiting for a device, as (request type, uuid), oldest first.
    async fn queue(&self, id: &str) -> Vec<(String, String)> {
        sqlx::query_as("SELECT c.request_type, c.uuid FROM command_queue q JOIN commands c ON c.uuid = q.command_uuid WHERE q.enrollment_id = $1 ORDER BY q.seq").bind(id).fetch_all(&self.pool).await.unwrap()
    }

    async fn count(&self, sql: &str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(&self.pool).await.unwrap()
    }

    async fn check_in(&self, id: &str, endpoint: &str, data: &[u8]) -> Result<CheckInReply, AppError> {
        let c = cert_of(id);
        self.app.check_in(&ident(id), CheckIn::DeclarativeManagement { endpoint: endpoint.into(), data: data.to_vec() }, b"", DeviceCert::sha(&c)).await
    }

    async fn json(&self, id: &str, endpoint: &str) -> Value {
        match self.check_in(id, endpoint, b"").await.unwrap() {
            CheckInReply::Json(b) => serde_json::from_slice(&b).unwrap(),
            other => panic!("{endpoint}: {other:?}"),
        }
    }
}

fn draft(name: &str, items: Vec<Item>) -> BlueprintDraft {
    BlueprintDraft { name: name.to_owned(), description: String::new(), enabled: true, priority: 0, items, status_items: vec![], keep_on_leave: false, scope: None, rings: vec![] }
}

fn decl(id: &str, payload: Value) -> Item {
    // A declaration needs its object (an empty one is refused at write time); a test that does not care what is in it
    // gets a harmless key.
    let payload = if payload.as_object().is_some_and(|m| m.is_empty()) { json!({"RequirePasscode": true}) } else { payload };
    Item { id: id.into(), name: String::new(), spec: ItemSpec::Declaration { declaration_type: PASS.into(), payload, no_activation: false, predicate: None } }
}

fn profile(item: &str, identifier: &str) -> Item {
    use fc_domain::plist_value::Value as P;
    let dict = |e: Vec<(&str, P)>| P::Dict(e.into_iter().map(|(k, v)| (k.to_owned(), v)).collect());
    let content = dict(vec![("PayloadType", P::String("com.apple.applicationaccess".into())), ("PayloadIdentifier", P::String(format!("{identifier}.inner"))), ("PayloadUUID", P::String("U".into())), ("PayloadVersion", P::Integer(1))]);
    let p = dict(vec![("PayloadIdentifier", P::String(identifier.into())), ("PayloadType", P::String("Configuration".into())), ("PayloadUUID", P::String("U2".into())), ("PayloadVersion", P::Integer(1)), ("PayloadContent", P::Array(vec![content]))]);
    Item { id: item.into(), name: String::new(), spec: ItemSpec::Profile { identifier: identifier.into(), profile: p } }
}

fn command_item(id: &str, request_type: &str) -> Item {
    Item { id: id.into(), name: String::new(), spec: ItemSpec::Command { request_type: request_type.into(), params: Value::Null } }
}

fn os_update(id: &str) -> Item {
    Item { id: id.into(), name: String::new(), spec: ItemSpec::OsUpdate { target: "latest".into(), deadline_days: 7, deadline_hour: 17, details_url: None } }
}

fn ids(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

// ---------------------------------------------------------------------------------------------------------------
// Groups
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn groups_change_membership_in_sets_and_their_counts_stay_exact() {
    let r = rig().await;
    let all = r.devices("ds-g-", 5).await;
    let g = r.app.create_group("  Engineering ", "everyone in it", GroupKind::Static, "", "alice").await.unwrap();
    assert_eq!(g.name, "Engineering");
    assert!(matches!(r.app.create_group("Engineering", "", GroupKind::Static, "", "x").await, Err(AppError::Conflict(_))));
    assert!(matches!(r.app.create_group("x", "", GroupKind::Static, "smart-1", "x").await, Err(AppError::Invalid(_))));
    let smart = r.app.create_group("Smart", "", GroupKind::Computed, "fleet:smart:7", "x").await.unwrap();
    assert_eq!(smart.external_ref, "fleet:smart:7");

    let o = r.app.change_group_members(&g.id, &[all[0].clone(), all[1].clone(), all[2].clone(), all[0].clone(), "ds-g-nobody".into()], &[], "alice").await.unwrap();
    assert_eq!((o.added, o.removed, o.unknown.clone(), o.unchanged), (3, 0, vec!["ds-g-nobody".to_string()], 0));
    let again = r.app.change_group_members(&g.id, &[all[0].clone(), all[3].clone()], &[all[1].clone(), "ds-g-not-a-member".into()], "alice").await.unwrap();
    assert_eq!((again.added, again.removed, again.unchanged), (1, 1, 2), "an id already in the group, and one that was never in it: {again:?}");
    assert_eq!(r.app.get_group(&g.id).await.unwrap().member_count, 3);
    assert!(matches!(r.app.change_group_members(&g.id, &ids(&["a"]), &ids(&["a"]), "x").await, Err(AppError::Invalid(_))));
    assert!(matches!(r.app.change_group_members("nope", &ids(&["a"]), &[], "x").await, Err(AppError::NotFound(_))));

    // Keyset paging by enrollment id.
    let first = r.app.list_group_members(&g.id, None, 2).await.unwrap();
    let second = r.app.list_group_members(&g.id, first.last().map(String::as_str), 2).await.unwrap();
    assert_eq!((first.len(), second.len()), (2, 1));
    assert!(first[1] < second[0]);
    let of = r.app.groups_of_enrollment(&eid(&all[0])).await.unwrap();
    assert_eq!(of.len(), 1);

    // An enrollment that is forgotten leaves its groups, and the count follows.
    r.app.forget_enrollment(&eid(&all[0])).await.unwrap();
    assert_eq!(r.app.get_group(&g.id).await.unwrap().member_count, 2);
    let listed = r.app.list_groups(10, None, Some("Eng")).await.unwrap();
    assert_eq!(listed.len(), 1);

    // A group with a blueprint assigned cannot be deleted from under it.
    let bp = r.blueprint("b", vec![decl("p", json!({}))]).await;
    r.app.assign_blueprint(&bp, std::slice::from_ref(&g.id), &[], "x").await.unwrap();
    assert!(matches!(r.app.delete_group(&g.id, "x").await, Err(AppError::Conflict(_))));
    r.app.unassign_blueprint(&bp, std::slice::from_ref(&g.id), &[], "x").await.unwrap();
    r.app.delete_group(&g.id, "x").await.unwrap();
    assert!(matches!(r.app.get_group(&g.id).await, Err(AppError::NotFound(_))));
}

// ---------------------------------------------------------------------------------------------------------------
// The reconciler
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_blueprint_assigned_to_a_group_reaches_exactly_its_members_and_converges() {
    let r = rig().await;
    let d = r.devices("ds-a-", 3).await;
    let g = r.group_of("ops", &d[..2]).await;
    let bp = r.blueprint("baseline", vec![decl("pass", json!({"MinimumLength": 8}))]).await;
    let out = r.app.assign_blueprint(&bp, std::slice::from_ref(&g), &[], "alice").await.unwrap();
    assert_eq!((out.groups, out.enrollments), (1, 0));
    assert!(out.job.is_some());
    let round = r.settle().await;
    assert_eq!((round.jobs_finished, round.devices, round.changed), (1, 2, 2));

    let (token, manifest, items) = r.state(&d[0]).await.unwrap();
    assert_ne!(token, fc_domain::ddm::empty_token());
    let ids_in: Vec<&str> = manifest.as_array().unwrap().iter().map(|m| m["i"].as_str().unwrap()).collect();
    assert!(ids_in.contains(&"fc.status") && ids_in.iter().any(|i| i.ends_with(".pass")) && ids_in.iter().any(|i| i.ends_with(".pass.act")), "{ids_in:?}");
    assert_eq!(items.as_array().unwrap().len(), 1);
    assert!(r.state(&d[2]).await.is_none(), "a device in no group has no state");

    // The members are told to sync, once, and woken; the device outside is not.
    for id in &d[..2] {
        let q = r.queue(id).await;
        assert_eq!(q.len(), 1, "{q:?}");
        assert_eq!(q[0].0, "DeclarativeManagement");
        let info = fc_apple::command_info(&sqlx::query_scalar::<_, Vec<u8>>("SELECT payload FROM commands WHERE uuid = $1").bind(&q[0].1).fetch_one(&r.pool).await.unwrap()).unwrap();
        assert_eq!((info.request_type.as_str(), info.uuid.as_str()), ("DeclarativeManagement", q[0].1.as_str()));
    }
    assert!(r.queue(&d[2]).await.is_empty());
    assert_eq!(r.count("SELECT count(*) FROM push_queue WHERE enrollment_id LIKE 'ds-a-%'").await, 2);
    assert_eq!(r.count("SELECT count(*) FROM events WHERE kind = 'desired_state_changed' AND enrollment_id LIKE 'ds-a-%'").await, 2);

    // What a device asks for is answered from that state.
    let tokens = r.json(&d[0], "tokens").await;
    assert_eq!(tokens["SyncTokens"]["DeclarationsToken"], json!(token));
    let items_wire = r.json(&d[0], "declaration-items").await;
    assert_eq!(items_wire["DeclarationsToken"], json!(token));
    let cfgs = items_wire["Declarations"]["Configurations"].as_array().unwrap();
    assert_eq!(cfgs.len(), 2, "the status subscription and the passcode configuration");
    let pass = cfgs.iter().find(|c| c["Identifier"].as_str().unwrap().ends_with(".pass")).unwrap();
    let body = r.json(&d[0], &format!("declaration/configuration/{}", pass["Identifier"].as_str().unwrap())).await;
    assert_eq!((body["Type"].as_str(), body["ServerToken"].as_str()), (Some(PASS), pass["ServerToken"].as_str()));
    assert_eq!(body["Payload"]["MinimumLength"], json!(8));
    assert!(matches!(r.check_in(&d[0], "declaration/configuration/fc.nope", b"").await, Err(AppError::NotFound(_))));
    assert!(matches!(r.check_in(&d[0], "declaration/asset/fc.status", b"").await, Err(AppError::NotFound(_))), "the kind must match");
    assert!(matches!(r.check_in(&d[0], "bogus", b"").await, Err(AppError::Invalid(_))));
    // A device with nothing assigned is told so.
    let none = r.json(&d[2], "tokens").await;
    assert_eq!(none["SyncTokens"]["DeclarationsToken"], json!(fc_domain::ddm::empty_token()));
    assert_eq!(r.json(&d[2], "declaration-items").await["Declarations"]["Configurations"], json!([]));

    // Converged: reconciling again changes, queues and announces nothing.
    let before = (r.count("SELECT count(*) FROM command_queue").await, r.count("SELECT count(*) FROM events WHERE kind = 'desired_state_changed'").await);
    r.app.reconcile_everything("test").await.unwrap();
    let again = r.settle().await;
    assert_eq!((again.devices >= 3, again.changed, again.commands), (true, 0, 0), "{again:?}");
    assert_eq!(before, (r.count("SELECT count(*) FROM command_queue").await, r.count("SELECT count(*) FROM events WHERE kind = 'desired_state_changed'").await));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_touches_only_the_devices_it_changes() {
    let r = rig().await;
    let d = r.devices("ds-c-", 4).await;
    let g = r.group_of("ops", &d[..3]).await;
    let bp = r.blueprint("b", vec![decl("pass", json!({"MinimumLength": 6}))]).await;
    r.app.assign_blueprint(&bp, std::slice::from_ref(&g), &[], "x").await.unwrap();
    r.settle().await;
    let tokens: Vec<String> = futures_tokens(&r, &d).await;
    let queued = |r: &Rig| {
        let pool = r.pool.clone();
        async move { sqlx::query_scalar::<_, i64>("SELECT count(*) FROM command_queue WHERE enrollment_id LIKE 'ds-c-%'").fetch_one(&pool).await.unwrap() }
    };
    assert_eq!(queued(&r).await, 3);
    sqlx::query("DELETE FROM command_queue").execute(&r.pool).await.unwrap();
    sqlx::query("DELETE FROM push_queue").execute(&r.pool).await.unwrap();

    // Editing the blueprint changes everyone in the group: three devices, three commands.
    let (_, job) = r.app.update_blueprint(&bp, draft("b", vec![decl("pass", json!({"MinimumLength": 10}))]), Some(1), "alice").await.unwrap();
    assert!(job.is_some());
    let round = r.settle().await;
    assert_eq!((round.changed, round.commands), (3, 3));
    let after = futures_tokens(&r, &d).await;
    assert!(tokens[..3].iter().zip(&after[..3]).all(|(a, b)| a != b));
    assert_eq!(tokens[3], after[3]);
    assert_eq!(r.count("SELECT count(*) FROM push_queue").await, 3);
    // A stale editor is told so.
    assert!(matches!(r.app.update_blueprint(&bp, draft("b", vec![]), Some(1), "bob").await, Err(AppError::Conflict(_))));
    // A rename changes nothing on any device, so queues nothing.
    let (row, job) = r.app.update_blueprint(&bp, draft("renamed", vec![decl("pass", json!({"MinimumLength": 10}))]), None, "alice").await.unwrap();
    assert_eq!((row.blueprint.name.as_str(), job), ("renamed", None));

    // One member leaves, one device joins: those two are looked at, nobody else.
    sqlx::query("DELETE FROM command_queue").execute(&r.pool).await.unwrap();
    sqlx::query("DELETE FROM push_queue").execute(&r.pool).await.unwrap();
    let o = r.app.change_group_members(&g, &[d[3].clone()], &[d[0].clone()], "alice").await.unwrap();
    assert_eq!((o.added, o.removed, o.reconciling), (1, 1, 2));
    let round = r.settle().await;
    assert_eq!((round.devices, round.changed), (2, 2));
    assert_eq!(r.queue(&d[0]).await.len(), 1, "told to drop what it had");
    assert_eq!(r.queue(&d[3]).await.len(), 1);
    assert!(r.queue(&d[1]).await.is_empty() && r.queue(&d[2]).await.is_empty());
    assert_eq!(r.state(&d[0]).await.unwrap().0, fc_domain::ddm::empty_token(), "its manifest is empty now");
    assert_ne!(r.state(&d[3]).await.unwrap().0, fc_domain::ddm::empty_token());

    // Deleting the blueprint empties the rest.
    sqlx::query("DELETE FROM command_queue").execute(&r.pool).await.unwrap();
    r.app.delete_blueprint(&bp, "alice").await.unwrap();
    let round = r.settle().await;
    assert_eq!(round.changed, 3);
    for id in &d[1..] {
        assert_eq!(r.state(id).await.unwrap().0, fc_domain::ddm::empty_token(), "{id}");
    }
}

async fn futures_tokens(r: &Rig, d: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for id in d {
        out.push(r.json(id, "tokens").await["SyncTokens"]["DeclarationsToken"].as_str().unwrap().to_owned());
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_enrollment_does_not_receive_what_it_may_not_have() {
    let r = rig().await;
    r.device_kind("ds-ue-person", "iPhone15,2", "17.0", "user_enrollment_device").await;
    r.device("ds-ue-owned", "iPhone15,2", "17.0").await;
    let g = r.group_of("all", &ids(&["ds-ue-person", "ds-ue-owned"])).await;
    let bp = r.blueprint("mixed", vec![decl("pass", json!({})), os_update("os"), command_item("restart", "RestartDevice"), command_item("info", "SecurityInfo")]).await;
    r.app.assign_blueprint(&bp, &[g], &[], "x").await.unwrap();
    // An update is only on offer once Apple's releases are known.
    *r.catalog.gdmf.lock().unwrap() = Some(r#"{"PublicAssetSets":{"iOS":[{"ProductVersion":"18.1","Build":"22B83","PostingDate":"2025-10-14","ExpirationDate":"2026-01-01","SupportedDevices":["iPhone15,2"]}]}}"#.into());
    *r.catalog.feed.lock().unwrap() = Some("<rss/>".into());
    r.app.catalog_round(false, true).await.unwrap();
    r.settle().await;

    let state_of = |id: &'static str| {
        let pool = r.pool.clone();
        async move { sqlx::query_scalar::<_, Value>("SELECT items FROM device_state WHERE enrollment_id = $1").bind(id).fetch_one(&pool).await.unwrap() }
    };
    let ue = state_of("ds-ue-person").await;
    let by = |v: &Value, item: &str| v.as_array().unwrap().iter().find(|o| o["i"] == json!(item)).cloned().unwrap();
    assert_eq!(by(&ue, "pass")["s"], json!("applies"));
    assert_eq!(by(&ue, "os")["s"], json!("not_applicable"));
    assert!(by(&ue, "os")["n"].as_str().unwrap().contains("user enrollment"), "{ue}");
    assert_eq!(by(&ue, "restart")["s"], json!("not_applicable"));
    assert!(by(&ue, "restart")["n"].as_str().unwrap().contains("RestartDevice"));
    assert_eq!(by(&ue, "info")["s"], json!("applies"));
    let owned = state_of("ds-ue-owned").await;
    assert_eq!(by(&owned, "os")["s"], json!("applies"));
    assert_eq!(by(&owned, "restart")["s"], json!("applies"));

    let types = |q: Vec<(String, String)>| q.into_iter().map(|(t, _)| t).collect::<Vec<_>>();
    let ue_q = types(r.queue("ds-ue-person").await);
    assert!(ue_q.contains(&"SecurityInfo".to_string()) && ue_q.contains(&"DeclarativeManagement".to_string()), "{ue_q:?}");
    assert!(!ue_q.contains(&"RestartDevice".to_string()), "{ue_q:?}");
    assert!(types(r.queue("ds-ue-owned").await).contains(&"RestartDevice".to_string()));
    // The declarations of the user enrollment leave the enforcement out.
    let m = r.json("ds-ue-person", "declaration-items").await;
    let all: String = m.to_string();
    assert!(!all.contains("enforcement"), "the manifest names declarations, not types");
    let mut found = false;
    for c in m["Declarations"]["Configurations"].as_array().unwrap() {
        let body = r.json("ds-ue-person", &format!("declaration/configuration/{}", c["Identifier"].as_str().unwrap())).await;
        found |= body["Type"] == json!("com.apple.configuration.softwareupdate.enforcement.specific");
    }
    assert!(!found);
    let mut owned_has = false;
    for c in r.json("ds-ue-owned", "declaration-items").await["Declarations"]["Configurations"].as_array().unwrap() {
        let body = r.json("ds-ue-owned", &format!("declaration/configuration/{}", c["Identifier"].as_str().unwrap())).await;
        owned_has |= body["Type"] == json!("com.apple.configuration.softwareupdate.enforcement.specific") && body["Payload"]["TargetOSVersion"] == json!("18.1");
    }
    assert!(owned_has, "the device that may have it gets the update");
}

#[tokio::test(flavor = "multi_thread")]
async fn profiles_are_installed_confirmed_checked_against_the_device_and_removed() {
    let r = rig().await;
    let d = r.devices("ds-p-", 2).await;
    let g = r.group_of("g", &d).await;
    let bp = r.blueprint("p", vec![profile("wifi", "com.example.wifi")]).await;
    r.app.assign_blueprint(&bp, std::slice::from_ref(&g), &[], "x").await.unwrap();
    r.settle().await;
    let q = r.queue(&d[0]).await;
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].0, "InstallProfile");
    assert!(q[0].1.starts_with("FC0C0DE5-"));
    let payload: Vec<u8> = sqlx::query_scalar("SELECT payload FROM commands WHERE uuid = $1").bind(&q[0].1).fetch_one(&r.pool).await.unwrap();
    let dict: plist::Dictionary = plist::from_bytes(&payload).unwrap();
    let cmd = dict.get("Command").unwrap().as_dictionary().unwrap();
    let body = cmd.get("Payload").unwrap().as_data().unwrap();
    let installed: plist::Dictionary = plist::from_bytes(body).unwrap();
    assert_eq!(installed.get("PayloadIdentifier").unwrap().as_string(), Some("com.example.wifi"));
    assert_eq!(r.queue(&d[0]).await[0].1, r.queue(&d[1]).await[0].1, "devices that need the same bytes share one stored command");
    assert_eq!(r.count("SELECT count(DISTINCT q.command_uuid) FROM command_queue q JOIN commands c ON c.uuid = q.command_uuid WHERE q.enrollment_id LIKE 'ds-p-%' AND c.request_type = 'InstallProfile'").await, 1);

    // Until it is answered the profile is pending.
    let status = |r: &Rig, id: String| {
        let app = r.app.clone();
        async move { app.enrollment_compliance(&eid(&id)).await.unwrap().blueprints[0].state }
    };
    assert_eq!(status(&r, d[0].clone()).await, Compliance::Pending);
    // The device takes the command and answers it.
    let c0 = cert_of(&d[0]);
    let got = r.app.command_report(&ident(&d[0]), idle(), DeviceCert::sha(&c0)).await.unwrap().unwrap();
    assert_eq!(got.request_type, "InstallProfile");
    let ack = fc_domain::CommandReport { status: fc_domain::ReportStatus::Acknowledged, command_uuid: Some(got.uuid.clone()), raw: b"plist".to_vec() };
    r.app.command_report(&ident(&d[0]), ack, DeviceCert::sha(&c0)).await.unwrap();
    assert_eq!(status(&r, d[0].clone()).await, Compliance::Compliant);
    // The other device refuses.
    let c1 = cert_of(&d[1]);
    let got1 = r.app.command_report(&ident(&d[1]), idle(), DeviceCert::sha(&c1)).await.unwrap().unwrap();
    let nack = fc_domain::CommandReport { status: fc_domain::ReportStatus::Error, command_uuid: Some(got1.uuid), raw: b"plist".to_vec() };
    r.app.command_report(&ident(&d[1]), nack, DeviceCert::sha(&c1)).await.unwrap();
    let c = r.app.enrollment_compliance(&eid(&d[1])).await.unwrap();
    assert_eq!(c.blueprints[0].state, Compliance::Failed);
    assert!(c.blueprints[0].items[0].detail.contains("Error"));
    // A failure is not retried by itself; a request to retry sends it again.
    r.settle().await;
    assert_eq!(r.queue(&d[1]).await.len(), 1);
    r.app.reconcile_blueprint(&bp, true, "x").await.unwrap();
    r.settle().await;
    assert_eq!(r.queue(&d[1]).await.len(), 2);

    // The device's own profile list is the judge once there is one.
    r.app.record_profile_inventory(&eid(&d[0]), &ids(&["com.apple.something.else"])).await.unwrap();
    assert_eq!(status(&r, d[0].clone()).await, Compliance::Drifted);
    r.app.record_profile_inventory(&eid(&d[0]), &ids(&["com.example.wifi"])).await.unwrap();
    assert_eq!(status(&r, d[0].clone()).await, Compliance::Compliant);

    // Taking the blueprint away takes the profile off; a blueprint that keeps profiles leaves them.
    r.app.unassign_blueprint(&bp, &[g], &[], "x").await.unwrap();
    r.settle().await;
    let q = r.queue(&d[0]).await;
    assert_eq!(q.last().unwrap().0, "RemoveProfile");
    let rm = q.last().unwrap().1.clone();
    let got = r.app.command_report(&ident(&d[0]), idle(), DeviceCert::sha(&c0)).await.unwrap().unwrap();
    assert_eq!(got.uuid, rm);
    r.app.command_report(&ident(&d[0]), fc_domain::CommandReport { status: fc_domain::ReportStatus::Acknowledged, command_uuid: Some(rm), raw: b"plist".to_vec() }, DeviceCert::sha(&c0)).await.unwrap();
    let applied: Value = sqlx::query_scalar("SELECT applied FROM device_state WHERE enrollment_id = $1").bind(&d[0]).fetch_one(&r.pool).await.unwrap();
    assert_eq!(applied, json!({}), "the record of a removed profile is gone");

    let keep = r.app.create_blueprint(BlueprintDraft { keep_on_leave: true, ..draft("keeper", vec![profile("vpn", "com.example.vpn")]) }, "x").await.unwrap().blueprint.id;
    r.app.assign_blueprint(&keep, &[], &[d[0].clone()], "x").await.unwrap();
    r.settle().await;
    let n = r.queue(&d[0]).await.len();
    r.app.unassign_blueprint(&keep, &[], &[d[0].clone()], "x").await.unwrap();
    r.settle().await;
    assert_eq!(r.queue(&d[0]).await.len(), n, "keep_on_leave: nothing is removed");
}

fn idle() -> fc_domain::CommandReport {
    fc_domain::CommandReport { status: fc_domain::ReportStatus::Idle, command_uuid: None, raw: b"plist".to_vec() }
}

#[tokio::test(flavor = "multi_thread")]
async fn status_reports_are_kept_and_decide_compliance_and_the_rollup_counts_it() {
    let r = rig().await;
    let d = r.devices("ds-s-", 3).await;
    let g = r.group_of("g", &d).await;
    let bp = r.blueprint("b", vec![decl("pass", json!({"MinimumLength": 6}))]).await;
    r.app.assign_blueprint(&bp, &[g], &[], "x").await.unwrap();
    r.settle().await;
    let cfg_id = format!("fc.{bp}.pass");
    let token_of = |id: String| {
        let pool = r.pool.clone();
        let cfg_id = cfg_id.clone();
        async move {
            let m: Value = sqlx::query_scalar("SELECT manifest FROM device_state WHERE enrollment_id = $1").bind(&id).fetch_one(&pool).await.unwrap();
            m.as_array().unwrap().iter().find(|e| e["i"] == json!(cfg_id)).unwrap()["t"].as_str().unwrap().to_owned()
        }
    };
    let report = |id: &str, token: &str, valid: &str, active: bool| {
        json!({"StatusItems": {
            "device.operating-system.version": "17.4", "device.model.identifier": "iPhone15,2", "softwareupdate.install-state": "none",
            "management.declarations": {"configurations": [{"identifier": id, "server-token": token, "active": active, "valid": valid, "reasons": if valid == "invalid" { json!([{"Code": "Error.Bad", "Description": "no"}]) } else { json!([]) }}]}
        }})
        .to_string()
    };
    // Nobody has reported: pending.
    for id in &d {
        assert_eq!(r.app.enrollment_compliance(&eid(id)).await.unwrap().blueprints[0].state, Compliance::Pending);
    }
    // d0 applied it; d1 says invalid; d2 reports an older token.
    r.check_in(&d[0], "status", report(&cfg_id, &token_of(d[0].clone()).await, "valid", true).as_bytes()).await.unwrap();
    r.check_in(&d[1], "status", report(&cfg_id, &token_of(d[1].clone()).await, "invalid", false).as_bytes()).await.unwrap();
    r.check_in(&d[2], "status", report(&cfg_id, "stale-token", "valid", true).as_bytes()).await.unwrap();
    let c0 = r.app.enrollment_compliance(&eid(&d[0])).await.unwrap();
    assert_eq!((c0.blueprints[0].state, c0.os_version.as_deref()), (Compliance::Compliant, Some("17.4")));
    let c1 = r.app.enrollment_compliance(&eid(&d[1])).await.unwrap();
    assert_eq!(c1.blueprints[0].state, Compliance::Failed);
    assert!(c1.blueprints[0].items[0].detail.contains("Error.Bad: no"));
    assert_eq!(r.app.enrollment_compliance(&eid(&d[2])).await.unwrap().blueprints[0].state, Compliance::Pending);
    // The report is stored whole, with the fields that are filtered on as columns, and written as an event.
    let (os, model, update): (Option<String>, Option<String>, Option<String>) = sqlx::query_as("SELECT os_version, model, update_state FROM device_status WHERE enrollment_id = $1").bind(&d[0]).fetch_one(&r.pool).await.unwrap();
    assert_eq!((os.as_deref(), model.as_deref(), update.as_deref()), (Some("17.4"), Some("iPhone15,2"), Some("none")));
    assert_eq!(r.count("SELECT count(*) FROM events WHERE kind = 'ddm_status' AND enrollment_id LIKE 'ds-s-%'").await, 3);
    assert_eq!(sqlx::query_scalar::<_, String>("SELECT os_version FROM enrollments WHERE id = $1").bind(&d[0]).fetch_one(&r.pool).await.unwrap(), "17.4", "what the device reports is what the rules judge by");
    assert!(matches!(r.check_in(&d[0], "status", b"nope").await, Err(AppError::Invalid(_))));

    // The counts come from a roll-up and say when they were made.
    assert_eq!(r.app.compliance_counts(Some(&bp)).await.unwrap().as_of, None);
    r.app.request_compliance_rollup().await.unwrap();
    let round = r.app.compliance_round(0).await.unwrap();
    assert!(round.finished && round.scanned >= 3, "{round:?}");
    let counts = r.app.compliance_counts(Some(&bp)).await.unwrap();
    assert!(counts.as_of.is_some());
    let m = &counts.blueprints[0].counts;
    assert_eq!((m.get(&Compliance::Compliant), m.get(&Compliance::Failed), m.get(&Compliance::Pending)), (Some(&1), Some(&1), Some(&1)), "{m:?}");
    // Not due again until the interval passes or one is asked for.
    assert_eq!(r.app.compliance_round(0).await.unwrap().batches, 0);
}

// ---------------------------------------------------------------------------------------------------------------
// Statement budgets
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn the_device_reads_are_one_statement_and_a_batch_costs_the_same_for_any_size() {
    let r = rig().await;
    let small = r.devices("ds-b1-", 10).await;
    let big = r.devices("ds-b2-", 600).await;
    let gs = r.group_of("small", &small).await;
    let gb = r.group_of("big", &big).await;
    let b1 = r.blueprint("one", vec![decl("pass", json!({"MinimumLength": 6})), profile("p", "com.example.p")]).await;
    let b2 = r.blueprint("two", vec![decl("pass", json!({"MinimumLength": 7})), profile("p", "com.example.p")]).await;
    r.app.assign_blueprint(&b1, &[gs], &[], "x").await.unwrap();
    r.app.assign_blueprint(&b2, &[gb], &[], "x").await.unwrap();

    // The catalogs are loaded by the first job a process runs; measure after that.
    r.app.schema_status().await.unwrap();
    // Both jobs fit in one batch, so everything but the size is the same.
    let measure = |job_no: usize| {
        let app = r.app.clone();
        async move {
            let before = statements();
            let _ = job_no;
            let round = app.reconcile_job_round(None).await.unwrap().unwrap();
            (statements() - before, round)
        }
    };
    let (n_small, round_small) = measure(1).await;
    let (n_big, round_big) = measure(2).await;
    assert_eq!((round_small.batches, round_small.devices, round_small.changed), (1, 10, 10));
    assert_eq!((round_big.batches, round_big.devices, round_big.changed), (1, 600, 600));
    println!("statements for a job of 10 devices: {n_small}; of 600 devices: {n_big}");
    assert_eq!(n_small, n_big, "the statements of a job do not grow with its devices");
    assert!(n_big <= 30, "a one-batch job is {n_big} statements: claim, a batch, its end");

    // One batch: BEGIN, expand, inputs, blueprints, bodies, states, queue, wake-ups, events, progress, COMMIT.
    let d = &big[0];
    let c = cert_of(d);
    let before = statements();
    let _ = r.app.ddm_tokens(&eid(d)).await.unwrap();
    assert_eq!(statements() - before, 1, "tokens");
    let before = statements();
    let _ = r.app.ddm_items(&eid(d)).await.unwrap();
    assert_eq!(statements() - before, 1, "declaration-items");
    let before = statements();
    let _ = r.app.ddm_declaration(&eid(d), fc_domain::ddm::DeclKind::Configuration, "fc.status").await.unwrap();
    assert_eq!(statements() - before, 1, "declaration");
    let _ = c;

    // Re-running a converged job reads and writes nothing it has no reason to.
    r.app.reconcile_blueprint(&b2, false, "x").await.unwrap();
    let before_q = r.count("SELECT count(*) FROM command_queue").await;
    let round = r.settle().await;
    assert_eq!((round.changed, round.commands), (0, 0));
    assert_eq!(before_q, r.count("SELECT count(*) FROM command_queue").await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_big_job_runs_in_bounded_batches_and_reports_its_progress() {
    let r = rig().await;
    r.app.update_settings(&[("desired.reconcile_batch".into(), json!(100))], "t").await.unwrap();
    let d = r.devices("ds-big-", 450).await;
    let g = r.group_of("big", &d).await;
    let b = r.blueprint("b", vec![decl("pass", json!({}))]).await;
    let probe = r.app.track_batch_writes();
    let out = r.app.assign_blueprint(&b, &[g], &[], "x").await.unwrap();
    let job_id = out.job.unwrap();
    let j = r.app.reconcile_job(job_id).await.unwrap();
    assert_eq!((j.state.as_str(), j.estimate), ("queued", Some(450)));
    let round = r.settle().await;
    assert_eq!((round.batches, round.devices, round.changed, round.commands), (5, 450, 450, 450), "{round:?}");
    let j = r.app.reconcile_job(job_id).await.unwrap();
    assert_eq!((j.state.as_str(), j.processed, j.changed, j.commands, j.batches), ("done", 450, 450, 450, 5));
    assert!(j.finished_at.is_some() && j.holder.is_none());
    // A batch of 100 devices writes about a state, a queue row, a wake-up and an event for each, and not more.
    let peak = probe.load(Ordering::Relaxed);
    println!("rows written by the largest batch: {peak}");
    assert!(peak > 100 && peak < 100 * 6, "{peak}");
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM events WHERE kind = 'reconcile_finished' AND (payload ->> 'job')::bigint = $1").bind(job_id).fetch_one(&r.pool).await.unwrap(), 1);
    let status = r.app.reconcile_status().await.unwrap();
    assert_eq!((status.jobs_queued, status.jobs_running, status.dirty), (0, 0, 0));
}

// ---------------------------------------------------------------------------------------------------------------
// Instances sharing the work, and crashes
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn two_instances_share_the_jobs_and_the_dirty_enrollments_without_doing_any_twice() {
    let r = rig().await;
    let other = app_on(&r.pool);
    other.reload_settings().await.unwrap();
    r.app.update_settings(&[("desired.reconcile_batch".into(), json!(20))], "t").await.unwrap();
    other.reload_settings().await.unwrap();
    let mut groups = Vec::new();
    for i in 0..4 {
        let d = r.devices(&format!("ds-t{i}-"), 60).await;
        groups.push(r.group_of(&format!("g{i}"), &d).await);
    }
    let b = r.blueprint("b", vec![decl("pass", json!({}))]).await;
    for g in &groups {
        r.app.assign_blueprint(&b, std::slice::from_ref(g), &[], "x").await.unwrap();
    }
    let work = |app: App| {
        tokio::spawn(async move {
            let mut total = fc_app::ReconcileRound::default();
            while let Some(round) = app.reconcile_job_round(None).await.unwrap() {
                total.batches += round.batches;
                total.devices += round.devices;
                total.changed += round.changed;
                total.jobs_finished += round.jobs_finished;
            }
            total
        })
    };
    let (a, b2) = (work(r.app.clone()), work(other.clone()));
    let (a, b2) = (a.await.unwrap(), b2.await.unwrap());
    assert_eq!(a.jobs_finished + b2.jobs_finished, 4, "{a:?} {b2:?}");
    assert_eq!(a.devices + b2.devices, 240, "every device was looked at once");
    assert_eq!(a.changed + b2.changed, 240);
    assert_eq!(r.count("SELECT count(*) FROM command_queue").await, 240);
    assert_eq!(r.count("SELECT count(*) FROM device_state WHERE enrollment_id LIKE 'ds-t%'").await, 240);

    // Dirty enrollments are claimed, not shared out: no id is looked at by both.
    sqlx::query("DELETE FROM command_queue").execute(&r.pool).await.unwrap();
    let ids: Vec<String> = (0..60).map(|i| format!("ds-t0-{i:05}")).collect();
    r.app.change_group_members(&groups[0], &[], &ids, "x").await.unwrap();
    assert_eq!(r.app.reconcile_status().await.unwrap().dirty, 60);
    let dirty = |app: App| {
        tokio::spawn(async move {
            let mut looked = 0;
            let mut changed = 0;
            while let Some(o) = app.reconcile_dirty_round().await.unwrap() {
                looked += o.looked_at;
                changed += o.changed;
            }
            (looked, changed)
        })
    };
    let (x, y) = (dirty(r.app.clone()), dirty(other.clone()));
    let ((l1, c1), (l2, c2)) = (x.await.unwrap(), y.await.unwrap());
    assert_eq!((l1 + l2, c1 + c2), (60, 60), "each id once: {l1}+{l2}");
    assert_eq!(r.app.reconcile_status().await.unwrap().dirty, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_job_whose_holder_died_is_resumed_from_its_cursor_by_another_instance() {
    let r = rig().await;
    r.app.update_settings(&[("desired.reconcile_batch".into(), json!(10))], "t").await.unwrap();
    let d = r.devices("ds-r-", 35).await;
    let g = r.group_of("g", &d).await;
    let b = r.blueprint("b", vec![decl("pass", json!({}))]).await;
    let job = r.app.assign_blueprint(&b, &[g], &[], "x").await.unwrap().job.unwrap();
    // The first instance does two batches and dies without giving the job back.
    let first = r.app.reconcile_job_batches(2).await.unwrap().unwrap();
    assert_eq!((first.batches, first.devices), (2, 20));
    let j = r.app.reconcile_job(job).await.unwrap();
    assert_eq!((j.state.as_str(), j.processed, j.cursor.as_str()), ("running", 20, "ds-r-00019"));
    // While its lease runs, nobody else takes it.
    let other = app_on(&r.pool);
    other.reload_settings().await.unwrap();
    assert!(other.reconcile_job_round(None).await.unwrap().is_none());
    sqlx::query("UPDATE reconcile_jobs SET lease_until = now() - interval '1 second'").execute(&r.pool).await.unwrap();
    let rest = other.reconcile_job_round(None).await.unwrap().unwrap();
    assert_eq!((rest.batches, rest.devices, rest.jobs_finished), (2, 15, 1), "it resumes where the cursor says");
    let j = r.app.reconcile_job(job).await.unwrap();
    assert_eq!((j.state.as_str(), j.processed, j.changed), ("done", 35, 35));
    assert_eq!(r.count("SELECT count(*) FROM command_queue").await, 35, "no device was told twice");
    assert_eq!(r.count("SELECT count(*) FROM device_state").await, 35);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reconcile_that_read_older_inputs_cannot_overwrite_a_newer_one() {
    let r = rig().await;
    let d = r.devices("ds-w-", 1).await;
    let mut c = r.pool.acquire().await.unwrap();
    let row = |token: &str| fc_store::desired::StateWrite { id: d[0].clone(), token: token.into(), manifest: json!([]), items: json!([]), applied: json!({}), blueprints: json!([]) };
    assert_eq!(fc_store::desired::write_states(&mut c, &[row("new")], 200).await.unwrap().len(), 1);
    assert!(fc_store::desired::write_states(&mut c, &[row("old")], 100).await.unwrap().is_empty(), "an older read is skipped");
    assert_eq!(fc_store::desired::write_states(&mut c, &[row("same-age")], 200).await.unwrap().len(), 1);
    assert_eq!(fc_store::desired::write_states(&mut c, &[row("newer")], 300).await.unwrap().len(), 1);
    let t: String = sqlx::query_scalar("SELECT token FROM device_state WHERE enrollment_id = $1").bind(&d[0]).fetch_one(&mut *c).await.unwrap();
    assert_eq!(t, "newer");
}

// ---------------------------------------------------------------------------------------------------------------
// Facts, dry runs, catalogs
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn what_a_product_tells_about_a_device_changes_what_applies_to_it() {
    let r = rig().await;
    r.device("ds-f-mac", "Mac14,3", "15.0").await;
    let g = r.group_of("g", &ids(&["ds-f-mac"])).await;
    let b = r.blueprint("b", vec![decl("pass", json!({}))]).await;
    r.app.assign_blueprint(&b, &[g], &[], "x").await.unwrap();
    r.settle().await;
    let outcome = |r: &Rig| {
        let pool = r.pool.clone();
        async move { sqlx::query_scalar::<_, Value>("SELECT items FROM device_state WHERE enrollment_id = 'ds-f-mac'").fetch_one(&pool).await.unwrap() }
    };
    assert_eq!(outcome(&r).await[0]["s"], json!("not_applicable"), "declarations need a supervised Mac, and nobody has said it is");
    assert!(r.app.set_enrollment_facts(&eid("ds-f-mac"), None, Some(true), None, None).await.unwrap());
    assert!(!r.app.set_enrollment_facts(&eid("ds-f-mac"), None, Some(true), None, None).await.unwrap(), "nothing changed");
    r.settle().await;
    assert_eq!(outcome(&r).await[0]["s"], json!("applies"));
    assert!(matches!(r.app.set_enrollment_facts(&eid("ds-f-nobody"), None, Some(true), None, None).await, Err(AppError::NotFound(_))));
    assert!(matches!(r.app.set_enrollment_facts(&eid("ds-f-mac"), Some("Windows"), None, None, None).await, Err(AppError::Invalid(_))));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dry_run_says_how_many_enrollments_a_change_would_touch_and_writes_nothing() {
    let r = rig().await;
    let d = r.devices("ds-y-", 12).await;
    let g1 = r.group_of("one", &d[..8]).await;
    let g2 = r.group_of("two", &d[4..]).await;
    let b = r.blueprint("b", vec![decl("pass", json!({}))]).await;
    let jobs_before = r.count("SELECT count(*) FROM reconcile_jobs").await;
    let dr = r.app.dry_run(&Change::Assign { blueprint: b.clone(), groups: vec![g1.clone(), g2.clone()], enrollments: vec![d[0].clone(), "ds-y-extra".into()] }).await.unwrap();
    assert_eq!((dr.upper_bound, dr.exact), (8 + 8 + 2, Some(12)), "an enrollment in two groups is counted once in the exact number, and an id that is no device is not counted at all");
    r.app.assign_blueprint(&b, std::slice::from_ref(&g1), &[d[11].clone()], "x").await.unwrap();
    let edit = r.app.dry_run(&Change::Edit { blueprint: b.clone() }).await.unwrap();
    assert_eq!((edit.upper_bound, edit.exact), (8 + 1, Some(9)));
    let members = r.app.dry_run(&Change::Members { group: g1.clone(), changing: 5 }).await.unwrap();
    assert_eq!(members.upper_bound, 5, "the group has a blueprint, so its members' changes are looked at");
    assert_eq!(r.app.dry_run(&Change::Members { group: g2, changing: 5 }).await.unwrap().upper_bound, 0, "a group nothing is assigned to changes nothing");
    assert!(matches!(r.app.dry_run(&Change::Edit { blueprint: "nope".into() }).await, Err(AppError::NotFound(_))));
    // Only the one real assign made a job.
    assert_eq!(r.count("SELECT count(*) FROM reconcile_jobs").await, jobs_before + 1);
}

fn small_schemas(reference: &str, declarations: usize) -> SchemaSet {
    let mut s = SchemaSet::builtin();
    s.reference = reference.to_owned();
    s.fetched_at = "2099-01-01T00:00:00Z".to_owned();
    s.declarations.truncate(declarations);
    s.index();
    s
}

#[tokio::test(flavor = "multi_thread")]
async fn catalogs_are_fetched_behind_a_port_stored_shared_and_a_failure_changes_nothing() {
    let r = rig().await;
    // Nothing is fetched until a round runs, and a round with a source that fails leaves the snapshot in use.
    assert_eq!(r.catalog.called("commit"), 0);
    let s = r.app.schema_status().await.unwrap();
    assert_eq!(s.source, "builtin");
    assert!(s.reference.starts_with("builtin-"));
    let failed = r.app.catalog_round(true, true).await.unwrap();
    assert_eq!((failed.schemas.as_str(), failed.releases.as_str()), ("failed", "failed"));
    let s = r.app.schema_status().await.unwrap();
    assert!(s.last_error.contains("GitHub is down"), "{}", s.last_error);
    assert_eq!(s.source, "builtin");
    assert!(r.app.release_status().await.unwrap().last_error.contains("GDMF"));

    // A set that lost most of the old one is refused.
    *r.catalog.commit.lock().unwrap() = "deadbeef".into();
    *r.catalog.schemas.lock().unwrap() = Some(small_schemas("deadbeef", 3));
    assert_eq!(r.app.catalog_round(true, false).await.unwrap().schemas, "failed");
    assert!(r.app.schema_status().await.unwrap().last_error.contains("not using it"));

    // A good one replaces it, is stored, and queues a reconcile for the blueprints it can change.
    let d = r.devices("ds-k-", 2).await;
    let g = r.group_of("g", &d).await;
    let b = r.blueprint("b", vec![decl("pass", json!({}))]).await;
    r.app.assign_blueprint(&b, &[g], &[], "x").await.unwrap();
    r.settle().await;
    *r.catalog.schemas.lock().unwrap() = Some(small_schemas("deadbeef", 1000));
    let ok = r.app.catalog_round(true, false).await.unwrap();
    assert_eq!((ok.schemas.as_str(), ok.jobs), ("updated", 1));
    let s = r.app.schema_status().await.unwrap();
    assert_eq!((s.reference.as_str(), s.source, s.last_error.as_str()), ("deadbeef", "stored", ""));
    assert_eq!(r.app.catalog_view().schemas.reference, "deadbeef");
    assert_eq!(r.count("SELECT count(*) FROM events WHERE kind = 'catalog_updated' AND payload ->> 'ref' = 'deadbeef'").await, 1);
    assert_eq!(r.app.catalog_round(true, false).await.unwrap().schemas, "unchanged", "the commit is what is in use");
    let jobs = r.app.list_reconcile_jobs(5, None, true).await.unwrap();
    assert_eq!(jobs.len(), 1);
    assert!(jobs[0].reason.contains("schemas were updated"));
    // Another instance finds the stored set without fetching.
    let other = app_on(&r.pool);
    other.reload_settings().await.unwrap();
    other.set_catalog_source(r.catalog.clone());
    let calls = r.catalog.called("schemas");
    other.catalog_round(false, false).await.unwrap();
    assert_eq!(other.catalog_view().schemas.reference, "deadbeef");
    assert_eq!(r.catalog.called("schemas"), calls);
    // And a restarted instance starts from it, not from the binary.
    let restarted = app_on(&r.pool);
    restarted.reload_settings().await.unwrap();
    assert_eq!(restarted.schema_status().await.unwrap().source, "stored");
}

#[tokio::test(flavor = "multi_thread")]
async fn releases_come_from_the_feed_and_gdmf_and_a_new_release_moves_only_the_devices_behind() {
    let r = rig().await;
    r.device("ds-o-old", "iPhone15,2", "17.0").await;
    r.device("ds-o-new", "iPhone15,2", "18.1").await;
    let g = r.group_of("g", &ids(&["ds-o-old", "ds-o-new"])).await;
    let b = r.blueprint("b", vec![os_update("os")]).await;
    r.app.assign_blueprint(&b, &[g], &[], "x").await.unwrap();
    *r.catalog.feed.lock().unwrap() = Some("<rss><channel><item><title>iOS 18.1 (22B83)</title><pubDate>Tue, 14 Oct 2025 10:00:00 PDT</pubDate></item><item><title>iOS 19.0 beta (23A5)</title></item></channel></rss>".into());
    // GDMF is down: the feed alone is used.
    let first = r.app.catalog_round(false, true).await.unwrap();
    assert_eq!(first.releases, "updated");
    assert_eq!(first.jobs, 1, "a blueprint with an update item is looked at again");
    let rel = r.app.list_releases(None).await.unwrap();
    assert_eq!(rel.iter().map(|x| x.version.as_str()).collect::<Vec<_>>(), ["18.1"], "betas are not releases");
    r.settle().await;
    let has_update = |id: &str| {
        let pool = r.pool.clone();
        let id = id.to_owned();
        async move { sqlx::query_scalar::<_, Value>("SELECT manifest FROM device_state WHERE enrollment_id = $1").bind(id).fetch_one(&pool).await.unwrap().as_array().unwrap().len() }
    };
    assert!(has_update("ds-o-old").await > has_update("ds-o-new").await, "only the device behind gets an enforcement");
    let before = r.app.reconcile_status().await.unwrap();
    assert_eq!(before.jobs_queued, 0);
    // Nothing new: nothing is queued.
    assert_eq!(r.app.catalog_round(false, true).await.unwrap().jobs, 0);
    // GDMF says 18.2 is out and 18.1 is no longer offered: the device behind is moved to 18.2, and the one on 18.1 too.
    *r.catalog.gdmf.lock().unwrap() = Some(r#"{"PublicAssetSets":{"iOS":[{"ProductVersion":"18.2","Build":"22C1","PostingDate":"2025-12-01","ExpirationDate":"2026-03-01","SupportedDevices":["iPhone15,2"]}]}}"#.into());
    let second = r.app.catalog_round(false, true).await.unwrap();
    assert_eq!((second.releases.as_str(), second.jobs), ("updated", 1));
    r.settle().await;
    let targets: Vec<Value> = sqlx::query_scalar("SELECT body FROM declaration_bodies WHERE ty = 'com.apple.configuration.softwareupdate.enforcement.specific' ORDER BY created_at").fetch_all(&r.pool).await.unwrap();
    assert!(targets.iter().any(|b| b["Payload"]["TargetOSVersion"] == json!("18.2")), "{targets:?}");
    assert!(has_update("ds-o-new").await > 0 && r.app.release_status().await.unwrap().offered_known);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_applicability_override_changes_what_a_profile_leaves_out_and_reconciles_for_it() {
    let r = rig().await;
    r.device("ds-v-ios", "iPhone15,2", "17.0").await;
    let g = r.group_of("g", &ids(&["ds-v-ios"])).await;
    use fc_domain::plist_value::Value as P;
    let dict = |e: Vec<(&str, P)>| P::Dict(e.into_iter().map(|(k, v)| (k.to_owned(), v)).collect());
    let prefs = dict(vec![("PayloadType", P::String("com.example.vendor.thing".into())), ("PayloadIdentifier", P::String("x".into())), ("PayloadUUID", P::String("u".into())), ("PayloadVersion", P::Integer(1))]);
    let p = dict(vec![("PayloadIdentifier", P::String("com.example.prefs".into())), ("PayloadType", P::String("Configuration".into())), ("PayloadUUID", P::String("u2".into())), ("PayloadVersion", P::Integer(1)), ("PayloadContent", P::Array(vec![prefs]))]);
    let b = r.blueprint("b", vec![Item { id: "prefs".into(), name: String::new(), spec: ItemSpec::Profile { identifier: "com.example.prefs".into(), profile: p } }]).await;
    r.app.assign_blueprint(&b, &[g], &[], "x").await.unwrap();
    r.settle().await;
    assert_eq!(r.queue("ds-v-ios").await.len(), 1, "no override: the profile goes to the iPhone");
    let overrides = r.app.list_overrides().await.unwrap();
    assert!(overrides.iter().any(|o| o.id == "chrome"), "the defaults are seeded once");
    r.app.put_override(fc_domain::applicability::Override { id: "only-mac".into(), match_: "com.example.vendor.*".into(), platforms: vec![fc_domain::platform::Platform::MacOs], note: "x".into() }, "alice").await.unwrap();
    assert!(r.app.put_override(fc_domain::applicability::Override { id: "bad".into(), match_: "*".into(), platforms: vec![], note: String::new() }, "alice").await.is_err());
    r.settle().await;
    let applied: Value = sqlx::query_scalar("SELECT applied FROM device_state WHERE enrollment_id = 'ds-v-ios'").fetch_one(&r.pool).await.unwrap();
    assert_eq!(applied.as_object().unwrap().values().next().unwrap()["s"], json!("removing"), "the profile no longer applies, so it is taken off: {applied}");
    r.app.delete_override("only-mac", "alice").await.unwrap();
    assert!(matches!(r.app.delete_override("only-mac", "alice").await, Err(AppError::NotFound(_))));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stored_schema_set_that_cannot_be_read_does_not_stop_desired_state() {
    let r = rig().await;
    sqlx::query("INSERT INTO schema_sets (id, ref, fetched_at, doc) VALUES (1, 'junk', now(), '{\"a\": 1}')").execute(&r.pool).await.unwrap();
    let fresh = app_on(&r.pool);
    fresh.reload_settings().await.unwrap();
    let s = fresh.schema_status().await.unwrap();
    assert_eq!(s.source, "builtin", "the snapshot built into the binary is used");
    assert!(fresh.create_blueprint(draft("still works", vec![decl("p", json!({}))]), "x").await.is_ok());
    sqlx::query("DELETE FROM schema_sets").execute(&r.pool).await.unwrap();
}

// ---------------------------------------------------------------------------------------------------------------
// Scope, rings, revisions and the application listings
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_scope_rule_and_its_rings_decide_who_a_blueprint_reaches_and_when() {
    let r = rig().await;
    let all = r.devices("ds-scope-", 3).await;
    for (i, id) in all.iter().enumerate() {
        sqlx::query("UPDATE enrollments SET serial_number = $2, device_name = $3 WHERE id = $1")
            .bind(id)
            .bind(format!("SC{i}"))
            .bind(format!("Desk {i}"))
            .execute(&r.pool)
            .await
            .unwrap();
    }
    let id = "bp-scope-1".to_string();
    let scope = json!({"any": [{"field": "serial", "op": "in", "value": ["SC0", "SC1"]}, {"field": "group", "op": "in", "value": ["nobody"]}]});
    let rings = vec![
        fc_domain::blueprint::Ring { name: "pilot".into(), percent: 50, after_seconds: 0 },
        fc_domain::blueprint::Ring { name: "rest".into(), percent: 100, after_seconds: 3600 },
    ];
    let draft = |scope: Value, rings: Vec<fc_domain::blueprint::Ring>| BlueprintDraft {
        name: "scope".into(),
        description: String::new(),
        enabled: true,
        priority: 0,
        items: vec![decl("pass", json!({"RequirePasscode": true})), command_item("info", "DeviceInformation")],
        status_items: vec![],
        keep_on_leave: false,
        scope: Some(scope),
        rings,
    };
    let made = r.app.create_blueprint_with_id(Some(&id), draft(scope.clone(), rings.clone()), "test").await.unwrap();
    assert_eq!((made.blueprint.id.as_str(), made.blueprint.revision), (id.as_str(), 1));
    assert!(matches!(r.app.create_blueprint_with_id(Some(&id), draft(scope.clone(), vec![]), "test").await, Err(AppError::Conflict(_))), "the id is taken");
    // A rule that cannot be understood, a rollout that cannot exist, and a route name are refused at write time.
    for (bad_scope, bad_rings) in [
        (Some(json!({"field": "no_such_field", "op": "eq", "value": "x"})), vec![]),
        (Some(scope.clone()), vec![fc_domain::blueprint::Ring { name: String::new(), percent: 0, after_seconds: 0 }]),
        (Some(scope.clone()), vec![fc_domain::blueprint::Ring { name: String::new(), percent: 50, after_seconds: 0 }, fc_domain::blueprint::Ring { name: String::new(), percent: 50, after_seconds: 60 }]),
    ] {
        assert!(matches!(r.app.create_blueprint_with_id(Some("bp-bad"), draft(bad_scope.unwrap(), bad_rings), "test").await, Err(AppError::Unprocessable(_))));
    }
    assert!(matches!(r.app.create_blueprint_with_id(Some("presets"), draft(scope.clone(), vec![]), "test").await, Err(AppError::Unprocessable(_))));
    assert!(matches!(r.app.create_blueprint_with_id(Some("preview"), draft(scope.clone(), vec![]), "test").await, Err(AppError::Unprocessable(_))));

    // Who the saved blueprint reaches, and when.
    let p = r.app.preview_blueprint(&id).await.unwrap();
    assert_eq!(p.devices_in_scope, 2);
    assert_eq!(p.sample.len(), 2);
    assert!(p.sample.iter().all(|d| ["SC0", "SC1"].contains(&d.serial.as_str())), "{:?}", p.sample);
    assert_eq!(p.rollout.values().sum::<i64>(), 2);
    assert!(p.rollout.keys().all(|k| k == "immediately" || k.starts_with("after ") || k == "not reached"), "{:?}", p.rollout);
    // A draft is judged the same way and writes nothing.
    let d = r.app.preview_draft(Some(&id), Some(scope.clone()), rings.clone()).await.unwrap();
    assert_eq!((d.devices_in_scope, d.rollout.clone()), (p.devices_in_scope, p.rollout.clone()), "the id seeds the buckets");
    assert!(matches!(r.app.preview_draft(None, Some(json!({"field": "platform", "op": "gte", "value": "1"})), vec![]).await, Err(AppError::Unprocessable(_))));
    assert!(matches!(r.app.preview_draft(None, Some(scope.clone()), vec![fc_domain::blueprint::Ring { name: String::new(), percent: 101, after_seconds: 0 }]).await, Err(AppError::Unprocessable(_))));
    assert!(r.app.get_blueprint("bp-never-saved").await.is_err());

    // The reconciler applies the first ring now and holds the second back.
    r.app.reconcile_blueprint(&id, false, "test").await.unwrap();
    r.settle().await;
    for id2 in &all[..2] {
        let due = made.blueprint.ring_of(id2).is_some_and(|ring| ring.after_seconds == 0);
        assert_eq!(r.state(id2).await.is_some(), due, "{id2} in ring {:?}", made.blueprint.ring_of(id2));
    }
    assert!(r.state(&all[2]).await.is_none(), "outside the scope");
    assert!(r.app.reconcile_ring_round().await.unwrap() == 0, "no boundary is due yet");

    // When the boundary passes, the sweep looks again and the second ring is reached too.
    sqlx::query("UPDATE blueprints SET rollout_at = now() - interval '2 hours' WHERE id = $1").bind(&id).execute(&r.pool).await.unwrap();
    sqlx::query("UPDATE blueprints SET ring_due_at = now() - interval '1 second' WHERE id = $1").bind(&id).execute(&r.pool).await.unwrap();
    assert_eq!(r.app.reconcile_ring_round().await.unwrap(), 1);
    r.settle().await;
    assert!(r.state(&all[0]).await.is_some() && r.state(&all[1]).await.is_some(), "both rings are reached");
    assert_eq!(r.app.reconcile_ring_round().await.unwrap(), 0, "the boundary is claimed once");

    // The history: one past revision whole, newest first, and a rollback that is a new revision.
    let before = r.app.list_blueprint_revisions(&id, 10).await.unwrap();
    assert_eq!(before.iter().map(|r| r.revision).collect::<Vec<_>>(), vec![1]);
    let mut renamed = draft(scope.clone(), rings.clone());
    renamed.name = "scope renamed".into();
    r.app.update_blueprint(&id, renamed, None, "you").await.unwrap();
    let revs = r.app.list_blueprint_revisions(&id, 10).await.unwrap();
    assert_eq!(revs.iter().map(|r| r.revision).collect::<Vec<_>>(), vec![2, 1]);
    let one = r.app.blueprint_revision(&id, 1).await.unwrap();
    assert_eq!((one.name.as_str(), one.revision, one.rings.clone()), ("scope", 1, rings.clone()));
    assert!(matches!(r.app.blueprint_revision(&id, 0).await, Err(AppError::Invalid(_))));
    assert!(matches!(r.app.blueprint_revision(&id, 99).await, Err(AppError::NotFound(_))));
    let rolled = r.app.rollback_blueprint(&id, 1, "you").await.unwrap();
    assert_eq!((rolled.blueprint.name.as_str(), rolled.blueprint.revision), ("scope", 3));
    // The history outlives the blueprint.
    r.app.delete_blueprint(&id, "test").await.unwrap();
    assert_eq!(r.app.blueprint_revision(&id, 1).await.unwrap().name, "scope");
    r.settle().await;
    assert_eq!(r.state(&all[0]).await.unwrap().0, fc_domain::ddm::empty_token(), "deleting it takes it off the devices it reached");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_application_listings_page_filter_and_span_blueprints() {
    let r = rig().await;
    let all = r.devices("ds-apps-", 3).await;
    let bp = r.blueprint("apps", vec![decl("pass", json!({"RequirePasscode": true})), command_item("info", "DeviceInformation")]).await;
    r.app.assign_blueprint(&bp, &[], &all, "test").await.unwrap();
    r.settle().await;

    let (first, more) = r.app.list_blueprint_applications(&bp, None, None, None, 4).await.unwrap();
    assert_eq!((first.len(), more), (4, true));
    let after = (first[3].device.clone(), first[3].item.clone());
    let (second, more) = r.app.list_blueprint_applications(&bp, None, None, Some((&after.0, &after.1)), 4).await.unwrap();
    assert_eq!((second.len(), more), (2, false));
    let all_rows: Vec<_> = first.iter().chain(&second).collect();
    assert_eq!(all_rows.iter().map(|a| format!("{}{}", a.device, a.item)).collect::<Vec<_>>(), {
        let mut v: Vec<String> = all_rows.iter().map(|a| format!("{}{}", a.device, a.item)).collect();
        v.sort();
        v
    }, "ordered by device, then item");
    assert!(all_rows.iter().all(|a| a.blueprint == bp));
    assert!(all_rows.iter().all(|a| ["pending", "applied", "not_applicable", "failed"].contains(&a.state.as_str())));
    let text = r.app.list_blueprint_applications(&bp, None, Some(&all[1].to_lowercase()), None, 10).await.unwrap().0;
    assert_eq!(text.iter().map(|a| a.device.clone()).collect::<Vec<_>>(), vec![all[1].clone(), all[1].clone()]);
    let by_item = r.app.list_blueprint_applications(&bp, None, Some("INFO"), None, 10).await.unwrap().0;
    assert_eq!(by_item.iter().map(|a| a.item.clone()).collect::<Vec<_>>(), vec!["info", "info", "info"]);
    assert!(r.app.list_blueprint_applications(&bp, None, Some("%"), None, 10).await.unwrap().0.is_empty(), "text is not a pattern");
    assert!(matches!(r.app.list_blueprint_applications("nobody", None, None, None, 10).await, Err(AppError::NotFound(_))));
    assert!(matches!(r.app.list_blueprint_applications(&bp, Some("nonsense"), None, None, 10).await, Err(AppError::Unprocessable(_))));
    assert!(matches!(r.app.find_blueprint_applications("nonsense", None, None, None, 10).await, Err(AppError::Unprocessable(_))));
    let across = r.app.find_blueprint_applications("pending", Some(&bp), None, None, 100).await.unwrap().0;
    assert_eq!(across.len(), 6);
    assert!(r.app.find_blueprint_applications("applied", Some("nobody"), None, None, 10).await.unwrap().0.is_empty());

    // The presets are a catalog with a schema, by name.
    let presets = r.app.blueprint_presets();
    assert!(presets.len() >= 2);
    let names: Vec<&str> = presets.iter().map(|p| p.name).collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(names, sorted);
    for p in presets {
        let schema = p.schema();
        let props = schema["properties"].as_object().unwrap();
        let required: Vec<&str> = schema["required"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        let mut keys: Vec<&str> = props.keys().map(String::as_str).collect();
        let mut req = required.clone();
        keys.sort();
        req.sort();
        assert_eq!(keys, req);
        assert!(props.values().all(|v| v["type"] == "string"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dynamic_groups_members_follow_its_rule_and_the_facts() {
    let r = rig().await;
    let mac = "ds-dyn-mac";
    let phone = "ds-dyn-phone";
    r.device(mac, "Mac14,3", "15.1").await;
    r.device(phone, "iPhone15,2", "17.0").await;
    // Only these two carry this serial prefix, so the rule sees no device another test left behind.
    for (id, serial) in [(mac, "DYN-MAC"), (phone, "DYN-PHONE")] {
        sqlx::query("UPDATE enrollments SET serial_number = $2 WHERE id = $1").bind(id).bind(serial).execute(&r.pool).await.unwrap();
    }
    let g = r
        .app
        .create_group_with_id(
            None,
            "Macs",
            "",
            GroupKind::Dynamic,
            "",
            Some(json!({"all": [{"field": "platform", "op": "eq", "value": "macOS"}, {"field": "serial", "op": "prefix", "value": "DYN-"}]})),
            "test",
        )
        .await
        .unwrap();
    // The rule is worked out for every device when the group is created.
    r.app.reconcile_until_idle().await.unwrap();
    assert_eq!(r.app.list_group_members(&g.id, None, 100).await.unwrap(), vec![mac.to_owned()]);

    // The engine owns a dynamic group's membership.
    assert!(matches!(r.app.change_group_members(&g.id, &[phone.to_owned()], &[], "test").await, Err(AppError::Conflict(_))));
    // A dynamic group needs a rule and no external_ref.
    assert!(matches!(r.app.create_group("No rule", "", GroupKind::Dynamic, "", "test").await, Err(AppError::Invalid(_))));
    assert!(matches!(r.app.create_group("With ref", "", GroupKind::Dynamic, "fleet:x", "test").await, Err(AppError::Invalid(_))));

    // The phone becomes a Mac in the engine's facts: it joins on the next recompute.
    r.app.set_enrollment_facts(&eid(phone), Some("macOS"), None, Some("17.0"), Some("Mac14,3")).await.unwrap();
    r.app.groups_until_idle().await.unwrap();
    let mut members = r.app.list_group_members(&g.id, None, 100).await.unwrap();
    members.sort();
    let mut want = vec![mac.to_owned(), phone.to_owned()];
    want.sort();
    assert_eq!(members, want);

    // Changing the rule moves membership too.
    r.app
        .update_group_with_rule(&g.id, "Macs", "", "", Some(json!({"all": [{"field": "serial", "op": "prefix", "value": "DYN-"}, {"field": "os_version", "op": "gte", "value": "17.0"}]})), "test")
        .await
        .unwrap();
    r.app.reconcile_until_idle().await.unwrap();
    assert_eq!(r.app.list_group_members(&g.id, None, 100).await.unwrap(), vec![phone.to_owned()]);
}
