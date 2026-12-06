//! The scale check of the reconciler: one blueprint assigned to a group of 100,000 enrollments that are rows made in SQL.
//! It reports how long the change took, how long the reconcile took, how many statements it ran, and how many rows its
//! largest batch wrote. Not run by default:
//! `cargo test -p fc-app --release --test desired_scale -- --ignored --nocapture` (`SCALE_DEVICES` and `SCALE_BATCH` change
//! the size). Everything shares the one machine: PostgreSQL, this process and its pool.

use async_trait::async_trait;
use fc_app::ports::{Clock, PlistEncoder, PushOutcome, Pusher, SealError, Sealer, SystemClock};
use fc_app::{App, BlueprintDraft, Config};
use fc_domain::blueprint::{Item, ItemSpec};
use fc_domain::group::GroupKind;
use fc_domain::{EnrollmentId, PushInfo};
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

static STATEMENTS: AtomicU64 = AtomicU64::new(0);

struct CountStatements;

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CountStatements {
    fn on_event(&self, e: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if e.metadata().target() == "sqlx::query" {
            STATEMENTS.fetch_add(1, Ordering::SeqCst);
        }
    }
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
        plain.to_vec()
    }
    fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, SealError> {
        Ok(sealed.to_vec())
    }
}

struct Xml;

impl PlistEncoder for Xml {
    fn encode(&self, v: &fc_domain::plist_value::Value) -> Result<Vec<u8>, String> {
        fc_apple::encode_xml(v)
    }
}

fn env_number(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "scale check: cargo test -p fc-app --release --test desired_scale -- --ignored --nocapture"]
async fn one_blueprint_to_a_group_of_a_hundred_thousand_enrollments() {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    let _ = tracing_subscriber::registry().with(CountStatements).try_init();
    let (devices, batch) = (env_number("SCALE_DEVICES", 100_000), env_number("SCALE_BATCH", 2000));
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let pool = sqlx::postgres::PgPoolOptions::new().max_connections(20).test_before_acquire(false).connect(&url).await.unwrap();
    fc_store::migrate(&pool).await.unwrap();
    for sql in ["DELETE FROM reconcile_jobs", "DELETE FROM reconcile_dirty", "DELETE FROM assignments", "DELETE FROM blueprints", "DELETE FROM groups", "DELETE FROM device_state", "DELETE FROM command_queue", "DELETE FROM push_queue", "DELETE FROM enrollments WHERE id LIKE 'scale-%'"] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    let app = App::new(pool.clone(), Arc::new(NoPush), Arc::new(SystemClock) as Arc<dyn Clock>, Arc::new(PlainSealer), Config::default());
    app.set_plist_encoder(Arc::new(Xml));
    app.reload_settings().await.unwrap();
    app.update_settings(&[("desired.reconcile_batch".into(), json!(batch))], "scale").await.unwrap();

    let started = Instant::now();
    sqlx::query(
        "INSERT INTO enrollments (id, kind, enabled, topic, push_token, push_magic, model, os_version, os_num, platform)
         SELECT 'scale-' || lpad(i::text, 8, '0'), 'device', true, 'com.apple.mgmt.test', '\\x0102', 'magic', 'iPhone15,2', '17.0', 17000000, 'iOS' FROM generate_series(1, $1) i",
    )
    .bind(devices as i64)
    .execute(&pool)
    .await
    .unwrap();
    let g = app.create_group("scale", "", GroupKind::Static, "", "scale").await.unwrap();
    sqlx::query("INSERT INTO group_members (group_id, enrollment_id) SELECT $1, id FROM enrollments WHERE id LIKE 'scale-%'").bind(&g.id).execute(&pool).await.unwrap();
    println!("setup: {devices} enrollments and a group of {} in {:.1} s", app.get_group(&g.id).await.unwrap().member_count, started.elapsed().as_secs_f64());

    use fc_domain::plist_value::Value as P;
    let dict = |e: Vec<(&str, P)>| P::Dict(e.into_iter().map(|(k, v)| (k.to_owned(), v)).collect());
    let profile = dict(vec![("PayloadIdentifier", P::String("com.example.scale".into())), ("PayloadType", P::String("Configuration".into())), ("PayloadUUID", P::String("U".into())), ("PayloadVersion", P::Integer(1)), ("PayloadContent", P::Array(vec![]))]);
    let items = vec![
        Item { id: "pass".into(), name: String::new(), spec: ItemSpec::Declaration { declaration_type: "com.apple.configuration.passcode.settings".into(), payload: json!({"MinimumLength": 8}), no_activation: false, predicate: None } },
        Item { id: "wifi".into(), name: String::new(), spec: ItemSpec::Profile { identifier: "com.example.scale".into(), profile } },
        Item { id: "info".into(), name: String::new(), spec: ItemSpec::Command { request_type: "SecurityInfo".into(), params: serde_json::Value::Null } },
    ];
    let bp = app.create_blueprint(BlueprintDraft { name: "scale".into(), description: String::new(), enabled: true, priority: 0, items, status_items: vec![], keep_on_leave: false, scope: None, rings: vec![] }, "scale").await.unwrap().blueprint.id;
    let probe = app.track_batch_writes();

    let s0 = STATEMENTS.load(Ordering::SeqCst);
    let t = Instant::now();
    let assigned = app.assign_blueprint(&bp, std::slice::from_ref(&g.id), &[], "scale").await.unwrap();
    let change = t.elapsed();
    let change_statements = STATEMENTS.load(Ordering::SeqCst) - s0;
    println!("the change (assign to the group): {:.0} ms, {change_statements} statements, job {:?}", change.as_secs_f64() * 1000.0, assigned.job);

    let s1 = STATEMENTS.load(Ordering::SeqCst);
    let t = Instant::now();
    let round = app.reconcile_until_idle().await.unwrap();
    let took = t.elapsed();
    let statements = STATEMENTS.load(Ordering::SeqCst) - s1;
    let job = app.reconcile_job(assigned.job.unwrap()).await.unwrap();
    println!(
        "reconcile: {:.1} s for {} devices ({:.0} devices/s), {} batches of up to {batch}, {} commands queued; {} statements ({:.1} a batch); the largest batch wrote {} rows",
        took.as_secs_f64(),
        round.devices,
        round.devices as f64 / took.as_secs_f64(),
        round.batches,
        round.commands,
        statements,
        statements as f64 / round.batches.max(1) as f64,
        probe.load(Ordering::Relaxed),
    );
    assert_eq!((job.state.as_str(), job.processed as usize, job.changed as usize), ("done", devices, devices));
    let size: i64 = sqlx::query_scalar("SELECT pg_total_relation_size('device_state')").fetch_one(&pool).await.unwrap();
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM command_queue WHERE enrollment_id LIKE 'scale-%'").fetch_one(&pool).await.unwrap();
    println!("device_state: {:.1} MB for {devices} rows ({:.0} bytes a device); command_queue rows: {rows}", size as f64 / 1e6, size as f64 / devices as f64);

    // Converged: the same job again looks at everything and changes nothing.
    let s2 = STATEMENTS.load(Ordering::SeqCst);
    let t = Instant::now();
    app.reconcile_blueprint(&bp, false, "scale").await.unwrap();
    let again = app.reconcile_until_idle().await.unwrap();
    println!("a second pass over the converged fleet: {:.1} s, {} devices, {} changed, {} commands, {} statements", t.elapsed().as_secs_f64(), again.devices, again.changed, again.commands, STATEMENTS.load(Ordering::SeqCst) - s2);
    assert_eq!((again.changed, again.commands), (0, 0));

    // The hot read, on a warm connection.
    let t = Instant::now();
    for i in 0..2000 {
        app.ddm_tokens(&EnrollmentId(format!("scale-{:08}", 1 + i * (devices / 2000)))).await.unwrap();
    }
    println!("tokens: {:.2} ms a request, sequentially, one connection", t.elapsed().as_secs_f64() * 1000.0 / 2000.0);

    // The compliance roll-up over the whole fleet.
    let t = Instant::now();
    app.request_compliance_rollup().await.unwrap();
    let r = app.compliance_round(0).await.unwrap();
    println!("compliance roll-up: {:.1} s for {} devices in {} batches", t.elapsed().as_secs_f64(), r.scanned, r.batches);
    let counts = app.compliance_counts(Some(&bp)).await.unwrap();
    println!("counts as of the roll-up: {:?}", counts.blueprints[0].counts);
}
