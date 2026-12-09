//! The scale checks of operations: one command queued for 100,000 enrollments (by a list of ids and by a group), and 10,000
//! workflows advancing through three steps. Not run by default:
//! `cargo test -p fc-app --release --test operations_scale -- --ignored --nocapture` (`SCALE_ENROLLMENTS` and `SCALE_WORKFLOWS`
//! change the sizes). Everything shares the one machine: PostgreSQL, this process and its pool.

use async_trait::async_trait;
use fc_app::ports::{Clock, PlistEncoder, PushOutcome, Pusher, SealError, Sealer, SystemClock};
use fc_app::{App, CommandTarget, Config, DeviceCert, StartParams, StartRequest, TypedRequest};
use fc_domain::group::GroupKind;
use fc_domain::typed::TypedCommand;
use fc_domain::workflow::StepSpec;
use fc_domain::{CommandReport, EnrollmentId, Identity, PushInfo, ReportStatus};
use sha2::{Digest, Sha256};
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
    fn decode(&self, bytes: &[u8]) -> Result<fc_domain::plist_value::Value, String> {
        fc_apple::decode_tree(bytes).map_err(|e| e.to_string())
    }
}

fn env_number(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn app_on(pool: &sqlx::PgPool) -> App {
    let app = App::new(pool.clone(), Arc::new(NoPush), Arc::new(SystemClock) as Arc<dyn Clock>, Arc::new(PlainSealer), Config::default());
    app.set_plist_encoder(Arc::new(Xml));
    app
}

fn statements() -> u64 {
    STATEMENTS.load(Ordering::SeqCst)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "scale check: cargo test -p fc-app --release --test operations_scale -- --ignored --nocapture"]
async fn one_command_for_a_hundred_thousand_enrollments_and_ten_thousand_workflows_advancing() {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    let _ = tracing_subscriber::registry().with(CountStatements).try_init();
    let (n, w) = (env_number("SCALE_ENROLLMENTS", 100_000), env_number("SCALE_WORKFLOWS", 10_000));
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let pool = sqlx::postgres::PgPoolOptions::new().max_connections(40).test_before_acquire(false).connect(&url).await.unwrap();
    fc_store::migrate(&pool).await.unwrap();
    for sql in ["DELETE FROM workflows", "DELETE FROM groups", "DELETE FROM push_queue", "DELETE FROM command_queue", "DELETE FROM enrollments WHERE id LIKE 'scale-%'", "DELETE FROM settings"] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    let app = app_on(&pool);
    app.reload_settings().await.unwrap();

    // The enrollments are rows made in SQL: a push token and a certificate on record each.
    let started = Instant::now();
    sqlx::query(
        "INSERT INTO enrollments (id, kind, enabled, topic, push_token, push_magic, model, os_version, os_num, platform, serial_number)
         SELECT 'scale-' || lpad(i::text, 7, '0'), 'device', true, 'com.apple.mgmt.test', '\\x0102', 'magic', 'iPhone15,2', '18.0', 18000000, 'iOS', 'SCALE' || lpad(i::text, 7, '0') FROM generate_series(1, $1) i",
    )
    .bind(n as i64)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO cert_auth (enrollment_id, cert_sha256) SELECT id, sha256(convert_to(id, 'UTF8')) FROM enrollments WHERE id LIKE 'scale-%'").execute(&pool).await.unwrap();
    let g = app.create_group("scale", "", GroupKind::Static, "", "scale").await.unwrap();
    sqlx::query("INSERT INTO group_members (group_id, enrollment_id) SELECT $1, id FROM enrollments WHERE id LIKE 'scale-%'").bind(&g.id).execute(&pool).await.unwrap();
    println!("seeded {n} enrollments and a group of them in {:.1} s", started.elapsed().as_secs_f64());

    // One command, every enrollment, by a list of ids.
    let ids: Vec<EnrollmentId> = sqlx::query_scalar::<_, String>("SELECT id FROM enrollments WHERE id LIKE 'scale-%' ORDER BY id").fetch_all(&pool).await.unwrap().into_iter().map(EnrollmentId).collect();
    let t = Instant::now();
    let before = statements();
    let out = app.enqueue_typed(TypedRequest { command: TypedCommand::SecurityInfo, target: CommandTarget::Enrollments(ids), no_push: false, idempotency_key: None, correlation_id: String::new(), actor: "scale".into() }).await.unwrap();
    let by_ids = t.elapsed().as_secs_f64();
    println!("queued SecurityInfo for {} enrollments by a list of ids: {by_ids:.2} s ({:.0} a second), {} statements, queued {}", n, n as f64 / by_ids, statements() - before, out.queued);
    assert_eq!(out.queued as usize, n);

    // Another, by group: no list crosses the wire.
    let t = Instant::now();
    let before = statements();
    let out = app.enqueue_typed(TypedRequest { command: TypedCommand::ProfileList { managed_only: false }, target: CommandTarget::Group(g.id.clone()), no_push: false, idempotency_key: None, correlation_id: String::new(), actor: "scale".into() }).await.unwrap();
    let by_group = t.elapsed().as_secs_f64();
    println!("queued ProfileList for a group of {} enrollments: {by_group:.2} s ({:.0} a second), {} statements, queued {}", n, n as f64 / by_group, statements() - before, out.queued);
    assert_eq!(out.queued as usize, n);
    let queued_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM command_queue WHERE enrollment_id LIKE 'scale-%'").fetch_one(&pool).await.unwrap();
    let commands_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM commands WHERE uuid = $1 OR uuid = $2").bind(&out.command_uuid).bind("x").fetch_one(&pool).await.unwrap();
    println!("{queued_rows} queue rows, the group's command stored {commands_rows} time(s)");
    sqlx::query("DELETE FROM command_queue WHERE enrollment_id LIKE 'scale-%'").execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM push_queue").execute(&pool).await.unwrap();

    // Workflows: three steps for w devices, two instances working them, the devices answering through the device path.
    let wf_ids: Vec<EnrollmentId> = (1..=w).map(|i| EnrollmentId(format!("scale-{i:07}"))).collect();
    let steps = vec![
        StepSpec::new("facts", TypedCommand::DeviceInformation { queries: vec!["OSVersion".into()] }),
        StepSpec::new("apps", TypedCommand::InstalledApplicationList { identifiers: vec![], managed_apps_only: false }),
        StepSpec::new("profiles", TypedCommand::ProfileList { managed_only: false }),
    ];
    let t = Instant::now();
    let started_out = app.start_workflows(StartRequest { kind: "custom".into(), name: "scale".into(), steps, params: StartParams::default(), target: CommandTarget::Enrollments(wf_ids.clone()), actor: "scale".into() }).await.unwrap();
    println!("started {} workflows in {:.2} s", started_out.started, t.elapsed().as_secs_f64());
    let other = app_on(&pool);
    other.reload_settings().await.unwrap();
    let work = |a: App| async move {
        let (mut rounds, mut claimed) = (0usize, 0usize);
        while let Some(r) = a.workflow_round().await.unwrap() {
            rounds += 1;
            claimed += r.claimed;
        }
        (rounds, claimed)
    };
    let answer_all = |a: App, ids: Vec<EnrollmentId>| async move {
        let mut tasks = tokio::task::JoinSet::new();
        let semaphore = Arc::new(tokio::sync::Semaphore::new(48));
        for id in ids {
            let (a, permit) = (a.clone(), semaphore.clone().acquire_owned().await.unwrap());
            tasks.spawn(async move {
                let ident = Identity { udid: Some(id.0.clone()), ..Default::default() };
                let cert: [u8; 32] = Sha256::digest(id.0.as_bytes()).into();
                let cmd = a.command_report(&ident, CommandReport { status: ReportStatus::Idle, command_uuid: None, raw: b"idle".to_vec() }, DeviceCert::sha(&cert)).await.unwrap().expect("a step was queued");
                a.command_report(&ident, CommandReport { status: ReportStatus::Acknowledged, command_uuid: Some(cmd.uuid.clone()), raw: format!("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CommandUUID</key><string>{}</string><key>Status</key><string>Acknowledged</string></dict></plist>", cmd.uuid).into_bytes() }, DeviceCert::sha(&cert))
                    .await
                    .unwrap();
                drop(permit);
            });
        }
        while let Some(r) = tasks.join_next().await {
            r.unwrap();
        }
    };
    let (mut total_rounds, mut total_work_s) = (0usize, 0.0f64);
    for step in 1..=3 {
        let t = Instant::now();
        let before = statements();
        let (a, b) = tokio::join!(tokio::spawn(work(app.clone())), tokio::spawn(work(other.clone())));
        let ((r1, c1), (r2, c2)) = (a.unwrap(), b.unwrap());
        let took = t.elapsed().as_secs_f64();
        let stmts = statements() - before;
        total_rounds += r1 + r2;
        total_work_s += took;
        println!(
            "step {step}: {} workflows advanced by two instances in {took:.2} s ({:.0} a second), {} rounds ({r1} + {r2}), {stmts} statements ({:.1} a round)",
            c1 + c2,
            (c1 + c2) as f64 / took,
            r1 + r2,
            stmts as f64 / (r1 + r2).max(1) as f64
        );
        let t = Instant::now();
        answer_all(app.clone(), wf_ids.clone()).await;
        println!("        {w} devices answered through the device path in {:.2} s ({:.0} a second)", t.elapsed().as_secs_f64(), w as f64 / t.elapsed().as_secs_f64());
    }
    // The last answers end the workflows.
    let t = Instant::now();
    let (a, b) = tokio::join!(tokio::spawn(work(app.clone())), tokio::spawn(work(other.clone())));
    let ((r1, c1), (r2, c2)) = (a.unwrap(), b.unwrap());
    total_rounds += r1 + r2;
    total_work_s += t.elapsed().as_secs_f64();
    println!("ending: {} workflows finished in {:.2} s", c1 + c2, t.elapsed().as_secs_f64());
    let done: i64 = sqlx::query_scalar("SELECT count(*) FROM workflows WHERE kind = 'custom:scale' AND state = 'succeeded'").fetch_one(&pool).await.unwrap();
    println!("{done} of {w} workflows succeeded; worker time {total_work_s:.1} s in {total_rounds} rounds ({:.0} workflow-steps a second)", (w * 4) as f64 / total_work_s);
    assert_eq!(done as usize, w);
    sqlx::query("DELETE FROM workflows").execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM group_members WHERE group_id = $1").bind(&g.id).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM groups WHERE id = $1").bind(&g.id).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM command_queue WHERE enrollment_id LIKE 'scale-%'").execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM push_queue").execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM enrollments WHERE id LIKE 'scale-%'").execute(&pool).await.unwrap();
}
