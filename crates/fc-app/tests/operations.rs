//! Operations against Postgres: typed commands to many enrollments, workflows, the vault and Apps and Books, with a fake Apple
//! behind the port and devices that are rows. No test makes a network request. Needs `DATABASE_URL`.
//!
//! The tables are shared by the whole database, so every test holds `SERIAL`.

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use fc_app::ports::{AppsAndBooks, AppsAndBooksFactory, Clock, EscrowCrypto, PlistEncoder, PushOutcome, Pusher, ReplyKey, SealError, Sealer, SystemClock, VppError, VppEvent, VppEventStatus, VppHeld, VppLocation, VppPage};
use fc_app::{App, AppError, BlueprintDraft, CommandTarget, Config, DeviceCert, LicenseTarget, StartParams, StartRequest, TypedRequest};
use fc_domain::blueprint::{Item, ItemSpec};
use fc_domain::group::GroupKind;
use fc_domain::typed::{Setting, TypedCommand};
use fc_domain::vault::SecretKind;
use fc_domain::vpp::{Asset, Want};
use fc_domain::workflow::{OnFailure, StepSpec};
use fc_domain::{Command, CommandReport, EnrollmentId, Identity, PushInfo, ReportStatus};
use fc_store::PgPool;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ---------------------------------------------------------------------------------------------------------------
// Counting statements: sqlx reports each statement it runs as a `sqlx::query` event.
// ---------------------------------------------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------------------------------------------
// Fakes
// ---------------------------------------------------------------------------------------------------------------

#[derive(Default)]
struct FakePush {
    sent: Mutex<Vec<String>>,
}

#[async_trait]
impl Pusher for FakePush {
    async fn push(&self, t: &[(EnrollmentId, PushInfo)]) -> Vec<PushOutcome> {
        self.sent.lock().unwrap().extend(t.iter().map(|(i, _)| i.0.clone()));
        vec![PushOutcome::Sent; t.len()]
    }
}

/// A sealer that hides what it holds from a substring search, so a test can tell sealed from plain.
struct XorSealer;

impl Sealer for XorSealer {
    fn seal(&self, plain: &[u8]) -> Vec<u8> {
        let mut out = b"S1".to_vec();
        out.extend(plain.iter().map(|b| b ^ 0x5A));
        out
    }
    fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, SealError> {
        sealed.strip_prefix(b"S1").map(|s| s.iter().map(|b| b ^ 0x5A).collect()).ok_or(SealError)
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

/// One-time keys that are only names, and a "CMS message" that is the text with `enc:` in front.
struct FakeEscrow {
    made: Mutex<u32>,
}

impl EscrowCrypto for FakeEscrow {
    fn new_reply_key(&self, _now: time::OffsetDateTime) -> Result<ReplyKey, String> {
        *self.made.lock().unwrap() += 1;
        let id = uuid::Uuid::new_v4().simple().to_string();
        Ok(ReplyKey { cert_der: format!("CERT:{id}").into_bytes(), key_der: Zeroizing::new(format!("KEY:{id}").into_bytes()) })
    }
    fn open_reply(&self, cert_der: &[u8], key_der: &[u8], message: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let (c, k) = (String::from_utf8_lossy(cert_der).into_owned(), String::from_utf8_lossy(key_der).into_owned());
        if c.strip_prefix("CERT:") != k.strip_prefix("KEY:") || c.is_empty() {
            return Err("the key is not the certificate's".into());
        }
        message.strip_prefix(b"enc:").map(|m| Zeroizing::new(m.to_vec())).ok_or_else(|| "not a message for this key".to_owned())
    }
}

#[derive(Default)]
struct VppState {
    assets: Vec<Asset>,
    held: Vec<VppHeld>,
    /// What each event the fake handed out ended as; an unknown one is complete.
    events: HashMap<String, (VppEventStatus, String)>,
    calls: Vec<String>,
    reject: bool,
    unavailable: bool,
    next_event: u32,
    max_batch: i64,
    /// Events stay `Processing` until this is turned off.
    hold_events: bool,
}

#[derive(Clone, Default)]
struct FakeApple(Arc<Mutex<VppState>>);

impl FakeApple {
    fn calls(&self) -> Vec<String> {
        self.0.lock().unwrap().calls.clone()
    }
}

fn check_state(s: &VppState) -> Result<(), VppError> {
    if s.reject {
        return Err(VppError::Rejected("the token was revoked".into()));
    }
    if s.unavailable {
        return Err(VppError::Unavailable("Apple is down".into()));
    }
    Ok(())
}

#[async_trait]
impl AppsAndBooks for FakeApple {
    async fn location(&self) -> Result<VppLocation, VppError> {
        let s = self.0.lock().unwrap();
        check_state(&s)?;
        Ok(VppLocation { location_name: "HQ".into(), country: "US".into(), max_batch: s.max_batch })
    }
    async fn assets(&self, _page: &str) -> Result<VppPage<Asset>, VppError> {
        let s = self.0.lock().unwrap();
        check_state(&s)?;
        Ok(VppPage { items: s.assets.clone(), next: String::new() })
    }
    async fn assignments(&self, _page: &str) -> Result<VppPage<VppHeld>, VppError> {
        let s = self.0.lock().unwrap();
        check_state(&s)?;
        Ok(VppPage { items: s.held.clone(), next: String::new() })
    }
    async fn associate(&self, adam_id: &str, _pricing: &str, serials: &[String]) -> Result<VppEvent, VppError> {
        let mut s = self.0.lock().unwrap();
        check_state(&s)?;
        s.next_event += 1;
        let id = format!("EV-{}", s.next_event);
        s.calls.push(format!("associate:{adam_id}:{}", serials.join(",")));
        let status = if s.hold_events { VppEventStatus::Processing } else { VppEventStatus::Complete };
        s.events.insert(id.clone(), (status, String::new()));
        for serial in serials {
            s.held.push((adam_id.to_owned(), serial.clone()));
        }
        Ok(VppEvent { event_id: id })
    }
    async fn disassociate(&self, adam_id: &str, _pricing: &str, serials: &[String]) -> Result<VppEvent, VppError> {
        let mut s = self.0.lock().unwrap();
        check_state(&s)?;
        s.next_event += 1;
        let id = format!("EV-{}", s.next_event);
        s.calls.push(format!("disassociate:{adam_id}:{}", serials.join(",")));
        s.events.insert(id.clone(), (VppEventStatus::Complete, String::new()));
        s.held.retain(|(a, serial)| !(a == adam_id && serials.contains(serial)));
        Ok(VppEvent { event_id: id })
    }
    async fn event_status(&self, event_id: &str) -> Result<(VppEventStatus, String), VppError> {
        let s = self.0.lock().unwrap();
        check_state(&s)?;
        Ok(s.events.get(event_id).cloned().unwrap_or((VppEventStatus::Complete, String::new())))
    }
}

impl AppsAndBooksFactory for FakeApple {
    fn open(&self, service_token: &str, _base: &str, _rps: u32) -> Result<Arc<dyn AppsAndBooks>, VppError> {
        fc_domain::vpp::parse_token(service_token).map_err(VppError::Rejected)?;
        Ok(Arc::new(self.clone()))
    }
}

fn service_token(secret: &str) -> String {
    STANDARD.encode(json!({"token": secret, "orgName": "Acme", "expDate": "2099-01-01T00:00:00Z"}).to_string())
}

fn asset(adam: &str, available: i64) -> Asset {
    Asset { adam_id: adam.into(), pricing_param: "STDQ".into(), product_type: "App".into(), device_assignable: true, revocable: true, supported_platforms: vec!["iOS".into()], total: 10, assigned: 10 - available, retired: 0, available }
}

// ---------------------------------------------------------------------------------------------------------------
// The rig
// ---------------------------------------------------------------------------------------------------------------

struct Rig {
    app: App,
    pool: PgPool,
    push: Arc<FakePush>,
    apple: FakeApple,
    escrow: Arc<FakeEscrow>,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let pool = sqlx::postgres::PgPoolOptions::new().max_connections(40).test_before_acquire(false).connect(&url).await.unwrap();
    fc_store::migrate(&pool).await.unwrap();
    pool
}

fn make_app(pool: &PgPool, push: Arc<FakePush>, apple: &FakeApple, escrow: &Arc<FakeEscrow>) -> App {
    let app = App::new(pool.clone(), push, Arc::new(SystemClock) as Arc<dyn Clock>, Arc::new(XorSealer), Config::default());
    app.set_plist_encoder(Arc::new(Xml));
    app.set_escrow_crypto(escrow.clone());
    app.set_apps_and_books(Arc::new(apple.clone()));
    app
}

async fn rig() -> Rig {
    count_statements();
    let guard = SERIAL.lock().await;
    let pool = pool().await;
    for sql in [
        "DELETE FROM workflows",
        "DELETE FROM vpp_tokens",
        "DELETE FROM vault_secrets WHERE device LIKE 'op-%'",
        "DELETE FROM vault_heads WHERE device LIKE 'op-%'",
        "DELETE FROM vault_audit WHERE device LIKE 'op-%'",
        "DELETE FROM reconcile_jobs",
        "DELETE FROM reconcile_dirty",
        "DELETE FROM assignments",
        "DELETE FROM blueprints",
        "DELETE FROM groups",
        "DELETE FROM device_state",
        "DELETE FROM device_status",
        "DELETE FROM push_queue",
        "DELETE FROM command_queue",
        "DELETE FROM commands WHERE uuid LIKE 'FC%' OR uuid LIKE 'OP-%' OR uuid ~ '^[0-9A-F]{8}-[0-9A-F]{4}-4'",
        "DELETE FROM enrollments WHERE id LIKE 'op-%'",
        "DELETE FROM enrollments WHERE id LIKE '0inv-%'",
        "DELETE FROM leases WHERE name LIKE 'apps-sync:%'",
        "DELETE FROM settings",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    fc_store::events::ensure_partitions(&mut pool.acquire().await.unwrap(), time::OffsetDateTime::now_utc(), 2).await.unwrap();
    let push = Arc::new(FakePush::default());
    let apple = FakeApple::default();
    apple.0.lock().unwrap().max_batch = 2;
    let escrow = Arc::new(FakeEscrow { made: Mutex::new(0) });
    let app = make_app(&pool, push.clone(), &apple, &escrow);
    app.reload_settings().await.unwrap();
    Rig { app, pool, push, apple, escrow, _guard: guard }
}

fn cert_of(id: &str) -> [u8; 32] {
    Sha256::digest(id.as_bytes()).into()
}

fn ident(id: &str) -> Identity {
    Identity { udid: Some(id.to_owned()), ..Default::default() }
}

fn eid(s: &str) -> EnrollmentId {
    EnrollmentId(s.to_owned())
}

fn report_xml(status: &str, uuid: &str, extra: &str) -> Vec<u8> {
    format!(r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CommandUUID</key><string>{uuid}</string><key>Status</key><string>{status}</string>{extra}</dict></plist>"#).into_bytes()
}

fn status_of(s: &str) -> ReportStatus {
    ReportStatus::parse(s).unwrap()
}

impl Rig {
    /// A device channel with a push token, a serial number and a certificate on record.
    async fn device(&self, id: &str, model: &str, supervised: Option<bool>) {
        let platform = fc_domain::platform::Platform::of_model(model).map(|p| p.as_str());
        sqlx::query(
            "INSERT INTO enrollments (id, kind, enabled, topic, push_token, push_magic, model, os_version, os_num, platform, supervised, serial_number)
             VALUES ($1, 'device', true, 'com.apple.mgmt.test', '\\x0102', 'magic', $2, '18.0', 18000000, $3, $4, upper($1)) ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(model)
        .bind(platform)
        .bind(supervised)
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO cert_auth (enrollment_id, cert_sha256) VALUES ($1, $2) ON CONFLICT DO NOTHING").bind(id).bind(cert_of(id).to_vec()).execute(&self.pool).await.unwrap();
    }

    async fn devices(&self, prefix: &str, n: usize, model: &str) -> Vec<String> {
        let ids: Vec<String> = (0..n).map(|i| format!("{prefix}{i:05}")).collect();
        let platform = fc_domain::platform::Platform::of_model(model).map(|p| p.as_str());
        sqlx::query(
            "INSERT INTO enrollments (id, kind, enabled, topic, push_token, push_magic, model, os_version, os_num, platform, serial_number)
             SELECT i, 'device', true, 'com.apple.mgmt.test', '\\x0102', 'magic', $2, '18.0', 18000000, $3, upper(i) FROM unnest($1::text[]) i ON CONFLICT DO NOTHING",
        )
        .bind(&ids)
        .bind(model)
        .bind(platform)
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO cert_auth (enrollment_id, cert_sha256) SELECT i, sha256(convert_to(i, 'UTF8')) FROM unnest($1::text[]) i ON CONFLICT DO NOTHING").bind(&ids).execute(&self.pool).await.unwrap();
        ids
    }

    /// What a device is handed when it asks for work.
    async fn idle(&self, id: &str) -> Option<Command> {
        let c = cert_of(id);
        self.app.command_report(&ident(id), CommandReport { status: ReportStatus::Idle, command_uuid: None, raw: b"idle".to_vec() }, DeviceCert::sha(&c)).await.unwrap()
    }

    /// A device answers a command and is handed the next, if any.
    async fn answer(&self, id: &str, uuid: &str, status: &str, extra: &str) -> Option<Command> {
        let c = cert_of(id);
        self.app.command_report(&ident(id), CommandReport { status: status_of(status), command_uuid: Some(uuid.to_owned()), raw: report_xml(status, uuid, extra) }, DeviceCert::sha(&c)).await.unwrap()
    }

    async fn queue(&self, id: &str) -> Vec<(String, String, String)> {
        sqlx::query_as("SELECT c.request_type, c.uuid, q.state FROM command_queue q JOIN commands c ON c.uuid = q.command_uuid WHERE q.enrollment_id = $1 ORDER BY q.seq").bind(id).fetch_all(&self.pool).await.unwrap()
    }

    async fn count(&self, sql: &str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(&self.pool).await.unwrap()
    }

    /// Time passes for Apple's events: the ones in flight are due to be asked about.
    async fn due_events(&self) {
        sqlx::query("UPDATE vpp_assignments SET next_attempt_at = now() WHERE state = 'pending'").execute(&self.pool).await.unwrap();
    }

    async fn events(&self, kind: &str, device: &str) -> Vec<(Value, Option<Vec<u8>>)> {
        sqlx::query_as("SELECT payload, raw FROM events WHERE kind = $1 AND enrollment_id = $2 ORDER BY seq").bind(kind).bind(device).fetch_all(&self.pool).await.unwrap()
    }

    async fn workflow(&self, id: &str) -> fc_app::WorkflowRow {
        self.app.get_workflow(id).await.unwrap()
    }

    /// The command a device would be handed, as its `Command` dictionary.
    fn command_dict(c: &Command) -> std::collections::BTreeMap<String, fc_domain::plist_value::Value> {
        let tree = fc_apple::decode_tree(&c.payload).unwrap();
        tree.as_dict().unwrap()["Command"].as_dict().unwrap().clone()
    }
}

fn ids(v: &[String]) -> Vec<EnrollmentId> {
    v.iter().map(|s| eid(s)).collect()
}

fn typed(command: TypedCommand, target: CommandTarget) -> TypedRequest {
    TypedRequest { command, target, no_push: false, idempotency_key: None, correlation_id: String::new(), actor: "tester".into() }
}

fn custom(name: &str, steps: Vec<StepSpec>, target: CommandTarget) -> StartRequest {
    StartRequest { kind: "custom".into(), name: name.into(), steps, params: StartParams::default(), target, actor: "tester".into() }
}

fn builtin(kind: &str, params: StartParams, target: CommandTarget) -> StartRequest {
    StartRequest { kind: kind.into(), name: String::new(), steps: Vec::new(), params, target, actor: "tester".into() }
}

fn step(name: &str, command: TypedCommand) -> StepSpec {
    StepSpec::new(name, command)
}

// ---------------------------------------------------------------------------------------------------------------
// Typed commands
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_typed_command_reaches_many_enrollments_and_a_group_in_one_call_and_says_who_it_could_not() {
    let r = rig().await;
    let phones = r.devices("op-t-p", 4, "iPhone15,2").await;
    r.device("op-t-mac", "Mac14,3", Some(true)).await;
    r.device("op-t-sup", "iPhone15,2", Some(true)).await;
    r.device("op-t-unsup", "iPhone15,2", Some(false)).await;

    // A command that exists everywhere goes to every enrollment that exists; unknown ids are named.
    let mut all: Vec<String> = phones.clone();
    all.push("op-t-mac".into());
    all.push("op-t-nobody".into());
    let out = r.app.enqueue_typed(typed(TypedCommand::DeviceInformation { queries: vec!["OSVersion".into(), "Model".into()] }, CommandTarget::Enrollments(ids(&all)))).await.unwrap();
    assert_eq!((out.targets, out.queued, out.unknown.clone(), out.not_applicable_total), (5, 5, vec!["op-t-nobody".to_string()], 0));
    assert_eq!(out.request_type, "DeviceInformation");
    let plist = r.idle(&phones[0]).await.expect("the device is handed it");
    assert_eq!(plist.uuid, out.command_uuid);
    assert_eq!(Rig::command_dict(&plist)["RequestType"], fc_domain::plist_value::Value::String("DeviceInformation".into()));
    assert!(r.push.sent.lock().unwrap().is_empty(), "wake-ups wait for the push worker");
    assert_eq!(r.count("SELECT count(*) FROM push_queue WHERE enrollment_id LIKE 'op-t-%'").await, 5);

    // A repeat adds nothing; a retry with a key answers what the first did.
    let again = r.app.enqueue_typed(TypedRequest { idempotency_key: Some("k1".into()), ..typed(TypedCommand::SecurityInfo, CommandTarget::Enrollments(ids(&phones))) }).await.unwrap();
    let retry = r.app.enqueue_typed(TypedRequest { idempotency_key: Some("k1".into()), ..typed(TypedCommand::SecurityInfo, CommandTarget::Enrollments(ids(&phones))) }).await.unwrap();
    assert_eq!((again.queued, again.command_uuid.clone()), (4, retry.command_uuid.clone()));
    assert_eq!(retry, again, "the same answer, nothing queued twice");
    assert_eq!(r.queue(&phones[0]).await.iter().filter(|c| c.0 == "SecurityInfo").count(), 1);

    // Where a command may go is Apple's table: Lost Mode needs a supervised iPhone.
    let lost = TypedCommand::EnableLostMode { message: "found?".into(), phone_number: String::new(), footnote: String::new() };
    let out = r.app.enqueue_typed(typed(lost, CommandTarget::Enrollments(ids(&["op-t-mac".into(), "op-t-sup".into(), "op-t-unsup".into()])))).await.unwrap();
    assert_eq!((out.queued, out.not_applicable_total), (1, 2));
    assert_eq!(out.not_applicable, vec!["op-t-mac".to_string(), "op-t-unsup".to_string()]);
    assert_eq!(r.queue("op-t-sup").await.len(), 1);

    // A group is a target without listing its members; one command is stored once however many it goes to.
    let g = r.app.create_group("typed", "", GroupKind::Static, "", "t").await.unwrap();
    r.app.change_group_members(&g.id, &phones, &[], "t").await.unwrap();
    let settings = TypedCommand::Settings { settings: vec![Setting::DeviceName { name: "Front desk".into() }] };
    let out = r.app.enqueue_typed(typed(settings, CommandTarget::Group(g.id.clone()))).await.unwrap();
    assert_eq!((out.targets, out.queued), (4, 4));
    assert_eq!(r.count(&format!("SELECT count(*) FROM commands WHERE uuid = '{}'", out.command_uuid)).await, 1);
    assert!(matches!(r.app.enqueue_typed(typed(TypedCommand::SecurityInfo, CommandTarget::Group("no-such".into()))).await, Err(AppError::NotFound(_))));

    // The call is also an event: one, with the counts.
    let events: Vec<Value> = sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'commands_queued' AND payload ->> 'by' = 'tester' ORDER BY seq DESC LIMIT 1").fetch_all(&r.pool).await.unwrap();
    assert_eq!((events[0]["queued"].as_i64(), events[0]["target"].as_str()), (Some(4), Some("group")));

    // Mistakes are named, and nothing is queued for them.
    for (command, target, what) in [
        (TypedCommand::DeviceInformation { queries: vec![] }, CommandTarget::Enrollments(ids(&phones)), "queries"),
        (TypedCommand::DeviceLock { pin: Some("12".into()), message: String::new(), phone_number: String::new() }, CommandTarget::Enrollments(ids(&phones)), "pin"),
        (TypedCommand::ActivationLockBypassCode, CommandTarget::Enrollments(ids(&phones)), "workflow"),
        (TypedCommand::SecurityInfo, CommandTarget::Enrollments(vec![]), "at least one"),
    ] {
        let e = r.app.enqueue_typed(typed(command, target)).await.unwrap_err();
        assert!(matches!(&e, AppError::Invalid(m) if m.contains(what)), "{what}: {e}");
    }
    r.app.update_settings(&[("commands.bulk_max".into(), json!(100))], "t").await.unwrap();
    let many: Vec<EnrollmentId> = (0..101).map(|i| eid(&format!("op-t-x{i}"))).collect();
    assert!(matches!(r.app.enqueue_typed(typed(TypedCommand::SecurityInfo, CommandTarget::Enrollments(many))).await, Err(AppError::Invalid(m)) if m.contains("commands.bulk_max")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_owned_device_gets_only_what_apple_allows_it_and_the_whole_call_is_refused_otherwise() {
    let r = rig().await;
    r.device("op-u-mac", "Mac14,3", None).await;
    sqlx::query("INSERT INTO enrollments (id, kind, enabled, topic, push_token, push_magic) VALUES ('op-u-byod', 'user_enrollment_device', true, 't', '\\x01', 'm')").execute(&r.pool).await.unwrap();
    let both = CommandTarget::Enrollments(ids(&["op-u-mac".into(), "op-u-byod".into()]));
    let e = r.app.enqueue_typed(typed(TypedCommand::RestartDevice { rebuild_kernel_cache: false, notify_user: false }, both.clone())).await.unwrap_err();
    assert!(matches!(&e, AppError::Invalid(m) if m.contains("op-u-byod") && m.contains("User Enrollment")), "{e}");
    assert!(r.queue("op-u-mac").await.is_empty(), "nothing is queued, not even for the Mac");
    let e = r.app.enqueue_typed(typed(TypedCommand::DeviceInformation { queries: vec!["SerialNumber".into()] }, both.clone())).await.unwrap_err();
    assert!(matches!(&e, AppError::Invalid(m) if m.contains("SerialNumber")), "{e}");
    let ok = r.app.enqueue_typed(typed(TypedCommand::DeviceInformation { queries: vec!["OSVersion".into()] }, both)).await.unwrap();
    assert_eq!(ok.queued, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_command_with_a_pin_is_sealed_at_rest_handed_out_whole_and_emptied_once_answered() {
    let r = rig().await;
    let ds = r.devices("op-s-", 2, "iPhone15,2").await;
    let lock = TypedCommand::DeviceLock { pin: Some("246810".into()), message: "Call me".into(), phone_number: String::new() };
    let out = r.app.enqueue_typed(typed(lock, CommandTarget::Enrollments(ids(&ds)))).await.unwrap();
    assert_eq!(out.queued, 2);
    let stored: Vec<u8> = sqlx::query_scalar("SELECT payload FROM commands WHERE uuid = $1").bind(&out.command_uuid).fetch_one(&r.pool).await.unwrap();
    assert!(fc_domain::command::is_sealed_payload(&stored));
    assert!(!String::from_utf8_lossy(&stored).contains("246810") && !stored.windows(6).any(|w| w == b"246810"), "the PIN is not in the stored command");
    // The device gets the plist, PIN and all.
    let first = r.idle(&ds[0]).await.unwrap();
    assert_eq!(Rig::command_dict(&first)["PIN"], fc_domain::plist_value::Value::String("246810".into()));
    // Another still waits: the payload stays. Once both answered, it is emptied.
    r.answer(&ds[0], &out.command_uuid, "Acknowledged", "").await;
    let still: Vec<u8> = sqlx::query_scalar("SELECT payload FROM commands WHERE uuid = $1").bind(&out.command_uuid).fetch_one(&r.pool).await.unwrap();
    assert!(fc_domain::command::is_sealed_payload(&still));
    let second = r.idle(&ds[1]).await.unwrap();
    assert_eq!(Rig::command_dict(&second)["PIN"], fc_domain::plist_value::Value::String("246810".into()));
    r.answer(&ds[1], &out.command_uuid, "Acknowledged", "").await;
    let gone: Vec<u8> = sqlx::query_scalar("SELECT payload FROM commands WHERE uuid = $1").bind(&out.command_uuid).fetch_one(&r.pool).await.unwrap();
    assert_eq!(gone, vec![0u8]);
}

#[tokio::test(flavor = "multi_thread")]
async fn clear_passcode_carries_each_devices_own_unlock_token() {
    let r = rig().await;
    let ds = r.devices("op-c-", 3, "iPhone15,2").await;
    for (i, d) in ds[..2].iter().enumerate() {
        sqlx::query("UPDATE enrollments SET unlock_token = $2 WHERE id = $1").bind(d).bind(XorSealer.seal(format!("token-{i}").as_bytes())).execute(&r.pool).await.unwrap();
    }
    let out = r.app.enqueue_typed(typed(TypedCommand::ClearPasscode, CommandTarget::Enrollments(ids(&ds)))).await.unwrap();
    assert_eq!((out.queued, out.not_applicable.clone(), out.command_uuid.as_str()), (2, vec![ds[2].clone()], ""), "a device with no token is named");
    for (i, d) in ds[..2].iter().enumerate() {
        let c = r.idle(d).await.unwrap();
        let tok = &Rig::command_dict(&c)["UnlockToken"];
        assert_eq!(tok, &fc_domain::plist_value::Value::Data(STANDARD.encode(format!("token-{i}"))));
    }
    assert!(r.idle(&ds[2]).await.is_none());
    let g = r.app.create_group("cp", "", GroupKind::Static, "", "t").await.unwrap();
    assert!(matches!(r.app.enqueue_typed(typed(TypedCommand::ClearPasscode, CommandTarget::Group(g.id))).await, Err(AppError::Invalid(m)) if m.contains("own unlock token")));
}

#[tokio::test(flavor = "multi_thread")]
async fn answers_to_the_common_commands_are_read_into_typed_results_and_a_secret_is_never_stored() {
    let r = rig().await;
    let d = "op-r-1";
    r.device(d, "iPhone15,2", Some(true)).await;
    let out = r
        .app
        .enqueue_typed(TypedRequest { correlation_id: "deployment:42".into(), ..typed(TypedCommand::DeviceInformation { queries: vec!["OSVersion".into(), "IsSupervised".into()] }, CommandTarget::Enrollments(ids(&[d.into()]))) })
        .await
        .unwrap();
    let c = r.idle(d).await.unwrap();
    assert_eq!(c.uuid, out.command_uuid);
    r.answer(d, &c.uuid, "Acknowledged", "<key>QueryResponses</key><dict><key>OSVersion</key><string>18.2</string><key>IsSupervised</key><true/></dict>").await;
    let e = r.events("command_result", d).await;
    assert_eq!((e[0].0["result"]["type"].as_str(), e[0].0["result"]["responses"]["OSVersion"].as_str(), e[0].0["result"]["responses"]["IsSupervised"].as_bool()), (Some("device_information"), Some("18.2"), Some(true)));
    assert!(e[0].1.as_ref().is_some_and(|raw| String::from_utf8_lossy(raw).contains("QueryResponses")), "the raw answer is in the event too");
    // The answer says which command it was and why it was sent, and when the device was last seen.
    assert_eq!((e[0].0["request_type"].as_str(), e[0].0["correlation_id"].as_str()), (Some("DeviceInformation"), Some("deployment:42")));
    assert!(e[0].0["last_seen_at"].is_i64());

    // A list is renamed; a failure says why in a line.
    r.app.enqueue_typed(typed(TypedCommand::ProfileList { managed_only: false }, CommandTarget::Enrollments(ids(&[d.into()])))).await.unwrap();
    let c = r.idle(d).await.unwrap();
    r.answer(d, &c.uuid, "Acknowledged", "<key>ProfileList</key><array><dict><key>PayloadIdentifier</key><string>com.a</string><key>IsManaged</key><true/></dict></array>").await;
    let e = r.events("command_result", d).await;
    assert_eq!(e[1].0["result"]["profiles"][0]["identifier"], "com.a");
    r.app.enqueue_typed(typed(TypedCommand::SecurityInfo, CommandTarget::Enrollments(ids(&[d.into()])))).await.unwrap();
    let c = r.idle(d).await.unwrap();
    r.answer(d, &c.uuid, "Error", "<key>ErrorChain</key><array><dict><key>ErrorCode</key><integer>12021</integer><key>LocalizedDescription</key><string>Unable to find the item.</string></dict></array>").await;
    let e = r.events("command_result", d).await;
    assert_eq!((e[2].0["status"].as_str(), e[2].0["error"].as_str()), (Some("Error"), Some("Unable to find the item.")));
    assert!(e[2].0.get("result").is_none());

    // The setting turns the typed result off; the raw answer stays.
    r.app.update_settings(&[("commands.typed_results".into(), json!(false))], "t").await.unwrap();
    r.app.enqueue_typed(typed(TypedCommand::CertificateList { managed_only: false }, CommandTarget::Enrollments(ids(&[d.into()])))).await.unwrap();
    let c = r.idle(d).await.unwrap();
    r.answer(d, &c.uuid, "Acknowledged", "<key>CertificateList</key><array/>").await;
    assert!(r.events("command_result", d).await[3].0.get("result").is_none());

    // A command whose answer is a secret, sent by hand (a raw plist through the older call): the secret is not kept.
    let raw_cmd = fc_domain::typed::TypedCommand::ActivationLockBypassCode.build().unwrap().plist("OP-RAW-1");
    let payload = fc_apple::encode_xml(&raw_cmd).unwrap();
    r.app.enqueue(Command { uuid: "OP-RAW-1".into(), request_type: "ActivationLockBypassCode".into(), payload, queries: vec![], correlation_id: String::new() }, &[eid(d)], true, None).await.unwrap();
    let c = r.idle(d).await.unwrap();
    r.answer(d, &c.uuid, "Acknowledged", "<key>ActivationLockBypassCode</key><string>SECRET-CODE-1234</string>").await;
    let stored: Option<Vec<u8>> = sqlx::query_scalar("SELECT result FROM command_queue WHERE enrollment_id = $1 AND command_uuid = 'OP-RAW-1'").bind(d).fetch_one(&r.pool).await.unwrap();
    assert!(!String::from_utf8_lossy(&stored.unwrap()).contains("SECRET-CODE-1234"));
    let e = r.events("command_result", d).await;
    assert!(!e.iter().any(|(p, raw)| p.to_string().contains("SECRET-CODE") || raw.as_ref().is_some_and(|b| String::from_utf8_lossy(b).contains("SECRET-CODE"))));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_typed_enqueue_costs_the_same_statements_for_ten_enrollments_and_for_a_thousand() {
    let r = rig().await;
    let small = r.devices("op-n-s", 10, "iPhone15,2").await;
    let big = r.devices("op-n-b", 1000, "iPhone15,2").await;
    let cost = |ids_: Vec<String>, cmd: TypedCommand| {
        let app = r.app.clone();
        async move {
            let before = statements();
            let out = app.enqueue_typed(typed(cmd, CommandTarget::Enrollments(ids(&ids_)))).await.unwrap();
            (statements() - before, out.queued)
        }
    };
    let (n_small, q_small) = cost(small, TypedCommand::SecurityInfo).await;
    let (n_big, q_big) = cost(big, TypedCommand::ProfileList { managed_only: false }).await;
    println!("statements for 10 enrollments: {n_small}; for 1,000: {n_big}");
    assert_eq!((q_small, q_big), (10, 1000));
    assert_eq!(n_small, n_big, "the statements of a call do not grow with its targets");
    assert!(n_big <= 10, "a call is {n_big} statements");
}

// ---------------------------------------------------------------------------------------------------------------
// Workflows
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_workflow_sends_each_step_when_the_one_before_is_answered_and_ends_when_the_last_is() {
    let r = rig().await;
    let d = "op-w-1";
    r.device(d, "iPhone15,2", Some(true)).await;
    let steps = vec![step("facts", TypedCommand::DeviceInformation { queries: vec!["OSVersion".into()] }), step("apps", TypedCommand::InstalledApplicationList { identifiers: vec![], managed_apps_only: false })];
    let out = r.app.start_workflows(custom("probe", steps, CommandTarget::Enrollments(ids(&[d.into(), "op-w-nobody".into()])))).await.unwrap();
    assert_eq!((out.started, out.unknown.clone()), (1, vec!["op-w-nobody".to_string()]));
    let wf = out.sample[0].0.clone();
    assert_eq!(r.workflow(&wf).await.phase, "ready");
    assert!(r.idle(d).await.is_none(), "nothing is sent before a worker looks");

    // Round 1: the first step is queued, with a command UUID the answer will find the workflow by.
    let round = r.app.workflow_round().await.unwrap().unwrap();
    assert_eq!((round.claimed, round.sent), (1, 1));
    let w = r.workflow(&wf).await;
    assert_eq!((w.step, w.phase.as_str(), w.state.as_str()), (0, "sent", "running"));
    assert!(w.step_uuid.as_deref().unwrap().starts_with(fc_domain::workflow::WORKFLOW_UUID_PREFIX));
    assert!(w.deadline_at.is_some());
    assert!(r.app.workflow_round().await.unwrap().is_none(), "nothing is due until it is answered or late");
    let c1 = r.idle(d).await.unwrap();
    assert_eq!(Some(c1.uuid.as_str()), w.step_uuid.as_deref());
    assert_eq!(c1.request_type, "DeviceInformation");

    // The answer makes it due; round 2 reads the result and sends the second step.
    r.answer(d, &c1.uuid, "Acknowledged", "<key>QueryResponses</key><dict><key>OSVersion</key><string>18.2</string></dict>").await;
    assert_eq!(r.workflow(&wf).await.phase, "answered");
    let round = r.app.workflow_round().await.unwrap().unwrap();
    assert_eq!((round.steps_ended, round.sent, round.finished), (1, 1, 0));
    let w = r.workflow(&wf).await;
    assert_eq!((w.step, w.phase.as_str()), (1, "sent"));
    assert_eq!(w.outcomes[0]["result"], "ok");
    assert_eq!(w.outcomes[0]["result_json"]["responses"]["OSVersion"], "18.2", "the step's outcome keeps the typed result");
    let c2 = r.idle(d).await.unwrap();
    assert_eq!(c2.request_type, "InstalledApplicationList");

    // The last answer ends it.
    r.answer(d, &c2.uuid, "Acknowledged", "<key>InstalledApplicationList</key><array/>").await;
    let round = r.app.workflow_round().await.unwrap().unwrap();
    assert_eq!((round.steps_ended, round.finished), (1, 1));
    let w = r.workflow(&wf).await;
    assert_eq!((w.state.as_str(), w.step, w.error.as_str()), ("succeeded", 2, ""));
    assert!(w.finished_at.is_some() && w.sealed.is_none());
    assert_eq!(r.events("workflow_started", d).await.len(), 1);
    assert_eq!(r.events("workflow_step_finished", d).await.len(), 2);
    assert_eq!(r.events("workflow_finished", d).await[0].0["state"], "succeeded");
    // One workflow of a kind runs at a time, and a new one may start once it ended.
    let again = r.app.start_workflows(custom("probe", vec![step("a", TypedCommand::SecurityInfo)], CommandTarget::Enrollments(ids(&[d.into()])))).await.unwrap();
    assert_eq!(again.started, 1);
    let twice = r.app.start_workflows(custom("probe", vec![step("a", TypedCommand::SecurityInfo)], CommandTarget::Enrollments(ids(&[d.into()])))).await.unwrap();
    assert_eq!((twice.started, twice.already_running), (0, vec![d.to_string()]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_step_that_fails_or_runs_out_of_time_ends_the_workflow_or_is_passed_over_as_the_step_says() {
    let r = rig().await;
    let (a, b, c) = ("op-f-a", "op-f-b", "op-f-c");
    for d in [a, b, c] {
        r.device(d, "iPhone15,2", Some(true)).await;
    }
    let mut lenient = step("lenient", TypedCommand::SecurityInfo);
    lenient.on_failure = OnFailure::Continue;
    // a: an error answer aborts; b: a step that is never answered times out and, being lenient, goes on; c: a strict one that times out ends it.
    let wa = r.app.start_workflows(custom("fail", vec![step("first", TypedCommand::SecurityInfo), step("second", TypedCommand::ProfileList { managed_only: false })], CommandTarget::Enrollments(ids(&[a.into()])))).await.unwrap().sample[0].0.clone();
    let wb = r.app.start_workflows(custom("late-b", vec![lenient.clone(), step("second", TypedCommand::ProfileList { managed_only: false })], CommandTarget::Enrollments(ids(&[b.into()])))).await.unwrap().sample[0].0.clone();
    let wc = r.app.start_workflows(custom("late-c", vec![step("strict", TypedCommand::SecurityInfo)], CommandTarget::Enrollments(ids(&[c.into()])))).await.unwrap().sample[0].0.clone();
    r.app.workflow_round().await.unwrap().unwrap();
    let ca = r.idle(a).await.unwrap();
    r.answer(a, &ca.uuid, "Error", "<key>ErrorChain</key><array><dict><key>LocalizedDescription</key><string>Not supervised.</string></dict></array>").await;
    r.app.workflow_round().await.unwrap().unwrap();
    let w = r.workflow(&wa).await;
    assert_eq!((w.state.as_str(), w.error.as_str()), ("failed", "step 1 (first) failed: Not supervised."));
    assert!(r.queue(a).await.iter().all(|q| q.0 != "ProfileList"), "the second step was never sent");
    assert_eq!(w.outcomes[0]["result"], "failed");

    // Time is up for b and c (the deadline is the DB's to judge: move it into the past).
    sqlx::query("UPDATE workflows SET deadline_at = now() - interval '1 second', due_at = now() - interval '1 second' WHERE id = ANY($1)").bind(vec![wb.clone(), wc.clone()]).execute(&r.pool).await.unwrap();
    let round = r.app.workflow_round().await.unwrap().unwrap();
    assert_eq!(round.steps_ended, 2);
    let (w_b, w_c) = (r.workflow(&wb).await, r.workflow(&wc).await);
    assert_eq!((w_b.state.as_str(), w_b.step, w_b.phase.as_str()), ("running", 1, "sent"), "a lenient step that timed out is passed over");
    assert_eq!(w_b.outcomes[0]["result"], "timed_out");
    assert_eq!((w_c.state.as_str(), w_c.error.contains("was not answered")), ("timed_out", true));
    // The command nobody took is taken back, so a late device is not handed an old one.
    assert!(r.queue(c).await.is_empty());
    assert_eq!(r.queue(b).await.iter().map(|q| q.0.as_str()).collect::<Vec<_>>(), vec!["ProfileList"]);
    // An answer that comes after the workflow ended changes nothing.
    assert!(r.app.workflow_round().await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn two_instances_working_the_same_workflows_never_send_a_step_twice() {
    let r = rig().await;
    let ds = r.devices("op-x-", 300, "iPhone15,2").await;
    let steps = vec![step("one", TypedCommand::SecurityInfo), step("two", TypedCommand::ProfileList { managed_only: false })];
    let out = r.app.start_workflows(custom("shared", steps, CommandTarget::Enrollments(ids(&ds)))).await.unwrap();
    assert_eq!(out.started, 300);
    r.app.update_settings(&[("workflows.batch".into(), json!(25))], "t").await.unwrap();
    let other = make_app(&r.pool, r.push.clone(), &r.apple, &r.escrow);
    other.reload_settings().await.unwrap();
    let work = |app: App| async move {
        let mut rounds = 0;
        while app.workflow_round().await.unwrap().is_some() {
            rounds += 1;
        }
        rounds
    };
    let (n1, n2) = tokio::join!(tokio::spawn(work(r.app.clone())), tokio::spawn(work(other.clone())));
    let (n1, n2) = (n1.unwrap(), n2.unwrap());
    assert!(n1 > 0 && n2 > 0 && n1 + n2 >= 12, "300 workflows in batches of 25 are shared: {n1} + {n2}");
    assert_eq!(r.count("SELECT count(*) FROM command_queue WHERE enrollment_id LIKE 'op-x-%'").await, 300, "every workflow's first step is queued once");
    assert_eq!(r.count("SELECT count(*) FROM workflows WHERE phase = 'sent' AND step = 0").await, 300);
    // Every device answers; the step after is queued once each, whichever instance takes it.
    for d in &ds {
        let c = r.idle(d).await.unwrap();
        r.answer(d, &c.uuid, "Acknowledged", "<key>SecurityInfo</key><dict/>").await;
    }
    let (m1, m2) = tokio::join!(tokio::spawn(work(r.app.clone())), tokio::spawn(work(other.clone())));
    assert!(m1.unwrap() + m2.unwrap() >= 12);
    assert_eq!(r.count("SELECT count(*) FROM command_queue q JOIN commands c ON c.uuid = q.command_uuid WHERE q.enrollment_id LIKE 'op-x-%' AND c.request_type = 'ProfileList'").await, 300);
    assert_eq!(r.count("SELECT count(*) FROM workflows WHERE state = 'running' AND step = 1 AND phase = 'sent'").await, 300);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_workflow_round_costs_the_same_statements_for_ten_workflows_and_for_three_hundred() {
    let r = rig().await;
    let small = r.devices("op-q-s", 10, "iPhone15,2").await;
    let big = r.devices("op-q-b", 300, "iPhone15,2").await;
    let steps = || vec![step("one", TypedCommand::SecurityInfo), step("two", TypedCommand::ProfileList { managed_only: false })];
    let measure = |name: &'static str, ds: Vec<String>| {
        let (app, pool) = (r.app.clone(), r.pool.clone());
        let s = steps();
        async move {
            app.start_workflows(custom(name, s, CommandTarget::Enrollments(ids(&ds)))).await.unwrap();
            let before = statements();
            let round = app.workflow_round().await.unwrap().unwrap();
            let sent_round = statements() - before;
            // Everyone answers (a set-based update here: the device path is measured elsewhere).
            sqlx::query("UPDATE workflows SET phase = 'answered', answer = 'acknowledged', rev = rev + 1, due_at = now() WHERE kind = $1").bind(format!("custom:{name}")).execute(&pool).await.unwrap();
            let before = statements();
            let round2 = app.workflow_round().await.unwrap().unwrap();
            (sent_round, statements() - before, round.claimed, round2.sent)
        }
    };
    let (a1, a2, claimed_a, sent_a) = measure("measure-a", small).await;
    let (b1, b2, claimed_b, sent_b) = measure("measure-b", big).await;
    println!("statements for a round that sends: {a1} (10) and {b1} (300); for one that advances: {a2} (10) and {b2} (300)");
    assert_eq!((claimed_a, sent_a, claimed_b, sent_b), (10, 10, 300, 300));
    assert_eq!((a1, a2), (b1, b2), "the statements of a round do not grow with its workflows");
    assert!(b1 <= 14 && b2 <= 14);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_recovery_lock_password_the_server_makes_is_filed_when_acknowledged_and_kept_unconfirmed_when_nobody_answers() {
    let r = rig().await;
    let (ok, silent) = ("op-l-ok", "op-l-silent");
    r.device(ok, "Mac14,3", None).await;
    r.device(silent, "Mac14,3", None).await;
    let out = r.app.start_workflows(builtin("recovery_lock", StartParams::default(), CommandTarget::Enrollments(ids(&[ok.into(), silent.into()])))).await.unwrap();
    assert_eq!(out.started, 2);
    let steps_json: String = sqlx::query_scalar("SELECT steps::text FROM workflows WHERE enrollment_id = $1").bind(ok).fetch_one(&r.pool).await.unwrap();
    assert!(steps_json.contains("{{secret:new}}") && !steps_json.contains("NewPassword"), "the stored steps hold a placeholder, not the password");
    r.app.workflow_round().await.unwrap().unwrap();
    let stored: Vec<u8> = sqlx::query_scalar("SELECT payload FROM commands c JOIN command_queue q ON q.command_uuid = c.uuid WHERE q.enrollment_id = $1").bind(ok).fetch_one(&r.pool).await.unwrap();
    assert!(fc_domain::command::is_sealed_payload(&stored), "a command with a password is sealed at rest");
    let c = r.idle(ok).await.unwrap();
    let password = match &Rig::command_dict(&c)["NewPassword"] {
        fc_domain::plist_value::Value::String(p) => p.clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!(password.len(), 16);
    // Nothing is in the vault until the device says yes.
    assert!(r.app.vault_list(ok).await.unwrap().secrets.is_empty());
    r.answer(ok, &c.uuid, "Acknowledged", "").await;
    r.app.workflow_round().await.unwrap().unwrap();
    assert_eq!(r.workflow(&r.app.list_workflows(Some(ok), None, None, None, 5).await.unwrap()[0].id).await.state, "succeeded");
    let revealed = r.app.vault_reveal(ok, SecretKind::RecoveryLockPassword, None, "alice", "ticket 17: the Mac is locked out").await.unwrap();
    assert_eq!((revealed.value.as_str(), revealed.version, revealed.state.as_str()), (password.as_str(), 1, "current"));
    assert!(r.app.list_workflows(Some(ok), None, None, None, 5).await.unwrap()[0].sealed.is_none(), "the workflow's copy is gone with the workflow");

    // The other device never answers: the password may be set, so it is kept, but not as the current one.
    let list = r.app.list_workflows(Some(silent), None, None, None, 5).await.unwrap();
    sqlx::query("UPDATE workflows SET deadline_at = now() - interval '1 second', due_at = now() - interval '1 second' WHERE id = $1").bind(&list[0].id).execute(&r.pool).await.unwrap();
    r.app.workflow_round().await.unwrap().unwrap();
    let l = r.app.vault_list(silent).await.unwrap();
    assert_eq!((l.secrets.len(), l.secrets[0].state.as_str()), (1, "unconfirmed"));
    assert!(matches!(r.app.vault_reveal(silent, SecretKind::RecoveryLockPassword, None, "alice", "ticket 18: asking for the current one").await, Err(AppError::NotFound(_))), "there is no current one");
    let u = r.app.vault_reveal(silent, SecretKind::RecoveryLockPassword, Some(1), "alice", "ticket 18: the one that may be set").await.unwrap();
    assert_eq!((u.value.len(), u.state.as_str()), (16, "unconfirmed"));
    assert_eq!(r.workflow(&list[0].id).await.state, "timed_out");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_filevault_rotation_files_the_new_key_unlocks_with_the_old_one_and_stores_the_answer_without_it() {
    let r = rig().await;
    let d = "op-v-1";
    r.device(d, "Mac14,3", None).await;
    // No key in the vault and no password given: the Mac is left out and the call says why.
    let none = r.app.start_workflows(builtin("filevault_rotate", StartParams::default(), CommandTarget::Enrollments(ids(&[d.into()])))).await.unwrap();
    assert_eq!((none.started, none.missing_secret.clone()), (0, vec![d.to_string()]));
    assert!(matches!(r.app.vault_rotate(d, SecretKind::FileVaultRecoveryKey, StartParams::default(), "alice").await, Err(AppError::Invalid(m)) if m.contains("no recovery key")));

    // With a password: a one-time key is made, its certificate goes in the command, and its private key waits sealed.
    let out = r.app.start_workflows(builtin("filevault_rotate", StartParams { password: Some("the-user-password".into()), ..Default::default() }, CommandTarget::Enrollments(ids(&[d.into()])))).await.unwrap();
    assert_eq!(out.started, 1);
    let first_wf = out.sample[0].0.clone();
    r.app.workflow_round().await.unwrap().unwrap();
    assert_eq!(*r.escrow.made.lock().unwrap(), 1);
    let c = r.idle(d).await.unwrap();
    let dict = Rig::command_dict(&c);
    assert_eq!(dict["KeyType"], fc_domain::plist_value::Value::String("personal".into()));
    assert_eq!(dict["FileVaultUnlock"].get_str("Password"), Some("the-user-password"));
    let cert = match &dict["ReplyEncryptionCertificate"] {
        fc_domain::plist_value::Value::Data(b) => String::from_utf8(STANDARD.decode(b).unwrap()).unwrap(),
        other => panic!("{other:?}"),
    };
    assert!(cert.starts_with("CERT:"));
    let sealed: Option<Vec<u8>> = sqlx::query_scalar("SELECT sealed FROM workflows WHERE id = $1").bind(&first_wf).fetch_one(&r.pool).await.unwrap();
    assert!(!String::from_utf8_lossy(&sealed.unwrap()).contains("KEY:"), "the private key is sealed in the workflow");

    // The Mac answers with the new key encrypted to that certificate.
    let encrypted = STANDARD.encode("enc:AAAA-BBBB-CCCC-DDDD-EEEE-FFFF");
    r.answer(d, &c.uuid, "Acknowledged", &format!("<key>RotateResult</key><string>ok</string><key>EncryptedNewRecoveryKey</key><data>{encrypted}</data>")).await;
    let secret = r.app.vault_reveal(d, SecretKind::FileVaultRecoveryKey, None, "alice", "ticket 19: the owner forgot their password").await.unwrap();
    assert_eq!(secret.value.as_str(), "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF");
    // Neither the stored answer nor the event holds the key, encrypted or not.
    let result: Option<Vec<u8>> = sqlx::query_scalar("SELECT result FROM command_queue WHERE enrollment_id = $1 AND command_uuid = $2").bind(d).bind(&c.uuid).fetch_one(&r.pool).await.unwrap();
    assert!(!String::from_utf8_lossy(&result.unwrap()).contains("EncryptedNewRecoveryKey"));
    let events = r.events("command_result", d).await;
    assert!(events.iter().all(|(p, raw)| !p.to_string().contains("AAAA-BBBB") && raw.as_ref().is_none_or(|b| !String::from_utf8_lossy(b).contains("EncryptedNewRecoveryKey"))));
    let stored_event = r.events("vault_secret_stored", d).await;
    assert_eq!((stored_event[0].0["kind"].as_str(), stored_event[0].0["version"].as_i64()), (Some("filevault_recovery_key"), Some(1)));
    assert!(!stored_event[0].0.to_string().contains("AAAA"));
    r.app.workflow_round().await.unwrap().unwrap();
    assert_eq!(r.workflow(&first_wf).await.state, "succeeded");

    // The next rotation needs no password: the key in the vault unlocks, and the new key is the next version.
    let wf = r.app.vault_rotate(d, SecretKind::FileVaultRecoveryKey, StartParams::default(), "alice").await.unwrap();
    r.app.workflow_round().await.unwrap().unwrap();
    let c2 = r.idle(d).await.unwrap();
    assert_eq!(Rig::command_dict(&c2)["FileVaultUnlock"].get_str("Password"), Some("AAAA-BBBB-CCCC-DDDD-EEEE-FFFF"));
    let key2 = STANDARD.encode("enc:ZZZZ-1111");
    r.answer(d, &c2.uuid, "Acknowledged", &format!("<key>EncryptedNewRecoveryKey</key><data>{key2}</data>")).await;
    r.app.workflow_round().await.unwrap().unwrap();
    assert_eq!(r.workflow(&wf).await.state, "succeeded");
    let now = r.app.vault_reveal(d, SecretKind::FileVaultRecoveryKey, None, "alice", "ticket 19: the new one").await.unwrap();
    let before = r.app.vault_reveal(d, SecretKind::FileVaultRecoveryKey, Some(1), "alice", "ticket 19: the one before").await.unwrap();
    assert_eq!((now.value.as_str(), now.version, before.value.as_str(), before.state.as_str()), ("ZZZZ-1111", 2, "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF", "superseded"));
    // A Mac that sends garbage instead of a key fails the step and files nothing.
    let wf3 = r.app.vault_rotate(d, SecretKind::FileVaultRecoveryKey, StartParams::default(), "alice").await.unwrap();
    r.app.workflow_round().await.unwrap().unwrap();
    let c3 = r.idle(d).await.unwrap();
    let junk = STANDARD.encode("not for this key");
    r.answer(d, &c3.uuid, "Acknowledged", &format!("<key>EncryptedNewRecoveryKey</key><data>{junk}</data>")).await;
    r.app.workflow_round().await.unwrap().unwrap();
    let w3 = r.workflow(&wf3).await;
    assert_eq!(w3.state, "failed", "{}", w3.error);
    assert_eq!(r.app.vault_list(d).await.unwrap().secrets.iter().filter(|s| s.kind == "filevault_recovery_key").count(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bypass_code_is_filed_and_a_canceled_lock_keeps_the_pin_it_may_have_set() {
    let r = rig().await;
    let (a, b) = ("op-b-1", "op-b-2");
    r.device(a, "iPhone15,2", Some(true)).await;
    r.device(b, "iPhone15,2", Some(true)).await;
    r.app.start_workflows(builtin("activation_lock_bypass", StartParams::default(), CommandTarget::Enrollments(ids(&[a.into()])))).await.unwrap();
    r.app.workflow_round().await.unwrap().unwrap();
    let c = r.idle(a).await.unwrap();
    r.answer(a, &c.uuid, "Acknowledged", "<key>ActivationLockBypassCode</key><string>WXYZ-1234</string>").await;
    assert_eq!(r.app.vault_reveal(a, SecretKind::ActivationLockBypassCode, None, "bob", "ticket 20: the phone was resold").await.unwrap().value.as_str(), "WXYZ-1234");
    let q: Option<Vec<u8>> = sqlx::query_scalar("SELECT result FROM command_queue WHERE command_uuid = $1").bind(&c.uuid).fetch_one(&r.pool).await.unwrap();
    assert!(!String::from_utf8_lossy(&q.unwrap()).contains("WXYZ"));

    // A lock with a PIN the server made: canceled while the command is out, it is taken back; a device that already has it is not asked again, and the PIN is kept as unconfirmed.
    let out = r.app.start_workflows(builtin("device_lock", StartParams { message: "lost".into(), ..Default::default() }, CommandTarget::Enrollments(ids(&[b.into()])))).await.unwrap();
    r.app.workflow_round().await.unwrap().unwrap();
    assert_eq!(r.queue(b).await.len(), 1);
    let wf = out.sample[0].0.clone();
    let done = r.app.cancel_workflow(&wf, "alice").await.unwrap();
    assert_eq!((done.state.as_str(), done.error.as_str()), ("canceled", "canceled by alice"));
    assert!(r.queue(b).await.is_empty(), "the command nobody took is taken back");
    let l = r.app.vault_list(b).await.unwrap();
    assert_eq!((l.secrets[0].kind.as_str(), l.secrets[0].state.as_str()), ("device_lock_pin", "unconfirmed"));
    assert!(matches!(r.app.cancel_workflow(&wf, "alice").await, Err(AppError::Conflict(_))));
    assert!(matches!(r.app.cancel_workflow("nope", "alice").await, Err(AppError::NotFound(_))));
}

// ---------------------------------------------------------------------------------------------------------------
// The vault
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_reveal_names_who_and_why_leaves_a_record_and_never_puts_the_value_in_an_event() {
    let r = rig().await;
    let d = "op-q-vault";
    r.device(d, "Mac14,3", None).await;
    assert_eq!(r.app.vault_store(d, SecretKind::FirmwarePassword, "fw-pass-77", "alice").await.unwrap(), 1);
    assert_eq!(r.app.vault_store(d, SecretKind::FirmwarePassword, "fw-pass-78", "alice").await.unwrap(), 2);
    let sealed: Vec<u8> = sqlx::query_scalar("SELECT sealed FROM vault_secrets WHERE device = $1 AND version = 2").bind(d).fetch_one(&r.pool).await.unwrap();
    assert!(!String::from_utf8_lossy(&sealed).contains("fw-pass"), "sealed at rest");
    let l = r.app.vault_list(d).await.unwrap();
    assert_eq!(l.secrets.len(), 2);
    assert!(!l.bootstrap_token);

    for (actor, reason, what) in [("", "a good enough reason", "who is asking"), ("unknown", "a good enough reason", "who is asking"), ("alice", "", "why"), ("alice", "short", "at least 8")] {
        let e = r.app.vault_reveal(d, SecretKind::FirmwarePassword, None, actor, reason).await.unwrap_err();
        assert!(matches!(&e, AppError::Invalid(m) if m.contains(what)), "{actor:?} {reason:?}: {e}");
    }
    assert_eq!(r.count(&format!("SELECT count(*) FROM vault_audit WHERE device = '{d}' AND action = 'revealed'")).await, 0, "a refused request reveals nothing and records no reveal");
    let v = r.app.vault_reveal(d, SecretKind::FirmwarePassword, None, "alice", "ticket 21: the Mac asks for the firmware password").await.unwrap();
    assert_eq!((v.value.as_str(), v.version), ("fw-pass-78", 2));
    assert!(format!("{v:?}").contains("<hidden>") && !format!("{v:?}").contains("fw-pass"));
    let audit = r.app.vault_audit(Some(d), None, None, 10).await.unwrap();
    assert_eq!((audit[0].action.as_str(), audit[0].who.as_str(), audit[0].reason.as_str(), audit[0].version), ("revealed", "alice", "ticket 21: the Mac asks for the firmware password", Some(2)));
    let events = r.events("vault_secret_revealed", d).await;
    assert_eq!((events[0].0["by"].as_str(), events[0].0["version"].as_i64()), (Some("alice"), Some(2)));
    assert!(!events[0].0.to_string().contains("fw-pass"));
    // Something that is not there is refused, and the attempt is recorded.
    assert!(matches!(r.app.vault_reveal(d, SecretKind::FileVaultRecoveryKey, None, "mallory", "trying a key that is not held").await, Err(AppError::NotFound(_))));
    assert_eq!(r.app.vault_audit(None, Some("mallory"), None, 10).await.unwrap()[0].action, "not_found");

    // A bootstrap token is revealed from the enrollment, as base64, with the same record.
    sqlx::query("UPDATE enrollments SET bootstrap_token = $2 WHERE id = $1").bind(d).bind(XorSealer.seal(&[1, 2, 3, 255])).execute(&r.pool).await.unwrap();
    assert!(r.app.vault_list(d).await.unwrap().bootstrap_token);
    let t = r.app.vault_reveal(d, SecretKind::BootstrapToken, None, "alice", "ticket 22: re-escrow after a repair").await.unwrap();
    assert_eq!(t.value.as_str(), STANDARD.encode([1, 2, 3, 255]));
    assert!(r.app.vault_audit(Some(d), None, None, 10).await.unwrap().iter().any(|a| a.kind == "bootstrap_token" && a.action == "revealed"));
    assert!(matches!(r.app.vault_store(d, SecretKind::BootstrapToken, "x", "alice").await, Err(AppError::Invalid(_))));
    assert!(matches!(r.app.vault_rotate(d, SecretKind::DeviceLockPin, StartParams::default(), "alice").await, Err(AppError::Invalid(m)) if m.contains("no command")));
    // The secret outlives the enrollment.
    r.app.forget_enrollment(&eid(d)).await.unwrap();
    assert_eq!(r.app.vault_reveal(d, SecretKind::FirmwarePassword, None, "alice", "ticket 23: the Mac was forgotten").await.unwrap().value.as_str(), "fw-pass-78");
}

// ---------------------------------------------------------------------------------------------------------------
// Apps and Books
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_token_is_checked_with_apple_stored_sealed_and_synced_and_licenses_are_asked_for_in_batches() {
    let r = rig().await;
    {
        let mut s = r.apple.0.lock().unwrap();
        s.assets = vec![asset("111", 5), asset("222", 1)];
        s.held = vec![("111".into(), "OUTSIDE1".into())];
    }
    // Apple says no: nothing is stored.
    r.apple.0.lock().unwrap().reject = true;
    assert!(matches!(r.app.put_apps_token("main", &service_token("s3cret"), "alice").await, Err(AppError::Invalid(m)) if m.contains("did not accept")));
    r.apple.0.lock().unwrap().reject = false;
    assert!(matches!(r.app.put_apps_token("main", "garbage", "alice").await, Err(AppError::Invalid(_))));
    let expired = STANDARD.encode(json!({"token": "x", "expDate": "2001-01-01T00:00:00Z"}).to_string());
    assert!(matches!(r.app.put_apps_token("main", &expired, "alice").await, Err(AppError::Invalid(m)) if m.contains("expired")));
    let t = r.app.put_apps_token("main", &service_token("s3cret"), "alice").await.unwrap();
    assert_eq!((t.name.as_str(), t.location_name.as_str(), t.max_batch, t.sync_state.as_str()), ("main", "HQ", 2, "never"));
    let sealed: Vec<u8> = sqlx::query_scalar("SELECT token_sealed FROM vpp_tokens WHERE id = $1").bind(&t.id).fetch_one(&r.pool).await.unwrap();
    assert!(!sealed.windows(6).any(|w| w == b"s3cret") && !String::from_utf8_lossy(&sealed).contains("Acme"), "the token is sealed");
    let events = r.events("apps_token_changed", "").await;
    assert!(!events.iter().any(|e| e.0.to_string().contains("s3cret")));

    // The sync reads assets and the licenses assigned outside fleetcore.
    let synced = r.app.apps_sync_round().await.unwrap();
    assert_eq!(synced.len(), 1);
    assert_eq!((synced[0].1.assets, synced[0].1.assignments), (2, 1));
    assert_eq!(r.app.get_apps_token("main").await.unwrap().sync_state, "ok");
    assert_eq!(r.app.list_apps_assets("main", "", 10).await.unwrap().len(), 2);
    let outside = r.app.list_apps_licenses("main", Some("111"), None, None, None, 10).await.unwrap();
    assert_eq!((outside[0].serial_number.as_str(), outside[0].state.as_str()), ("OUTSIDE1", "assigned"));
    assert!(r.app.apps_sync_round().await.unwrap().is_empty(), "not due again");
    r.app.request_apps_sync("main").await.unwrap();
    assert_eq!(r.app.apps_sync_round().await.unwrap().len(), 1, "asked for");

    // Five licenses of an app, batches of two: three calls to Apple, one event each, all in step after the events are read.
    let serials: Vec<String> = (1..=5).map(|i| format!("SER{i}")).collect();
    let out = r.app.request_licenses("", &["111".into()], &LicenseTarget { serials: serials.clone(), ..Default::default() }, Want::Assigned, "alice").await.unwrap();
    assert_eq!(out.written, 5);
    let round = r.app.apps_license_round().await.unwrap().unwrap();
    assert_eq!((round.claimed, round.requested), (5, 5));
    assert_eq!(r.apple.calls(), vec!["associate:111:SER1,SER2", "associate:111:SER3,SER4", "associate:111:SER5"]);
    assert!(r.app.apps_license_round().await.unwrap().is_none(), "asked once");
    assert_eq!(r.app.list_apps_licenses("main", None, None, Some("pending"), None, 10).await.unwrap().len(), 5);
    assert!(r.app.apps_event_round().await.unwrap().is_none(), "Apple is asked how an event went only when it is time to ask again");
    r.due_events().await;
    let ev = r.app.apps_event_round().await.unwrap().unwrap();
    assert_eq!((ev.events, ev.assigned), (3, 5));
    assert_eq!(r.app.list_apps_licenses("main", None, None, Some("assigned"), None, 10).await.unwrap().len(), 6);
    assert!(r.events("apps_licenses_changed", "").await.len() >= 3);

    // The app with one license left covers one device; the other is told why.
    r.app.request_licenses("main", &["222".into()], &LicenseTarget { serials: vec!["ONE".into(), "TWO".into()], ..Default::default() }, Want::Assigned, "alice").await.unwrap();
    let round = r.app.apps_license_round().await.unwrap().unwrap();
    assert_eq!((round.requested, round.failed), (1, 1));
    let failed = r.app.list_apps_licenses("main", Some("222"), None, Some("failed"), None, 10).await.unwrap();
    assert!(failed[0].error.contains("no licenses of app 222 are left"), "{}", failed[0].error);
    // An app the organization does not own is refused before Apple is asked.
    r.app.request_licenses("main", &["333".into()], &LicenseTarget { serials: vec!["NONE".into()], ..Default::default() }, Want::Assigned, "alice").await.unwrap();
    let calls_before = r.apple.calls().len();
    r.app.apps_license_round().await.unwrap();
    assert_eq!(r.apple.calls().len(), calls_before, "Apple is not asked for what is not owned");

    // Taking one back, an event that is not finished yet, and one Apple reports failed.
    r.apple.0.lock().unwrap().hold_events = true;
    r.app.request_licenses("main", &["111".into()], &LicenseTarget { serials: vec!["SER1".into()], ..Default::default() }, Want::Revoked, "alice").await.unwrap();
    r.app.apps_license_round().await.unwrap().unwrap();
    assert!(r.apple.calls().last().unwrap().starts_with("disassociate:111:SER1"));
    r.apple.0.lock().unwrap().events.insert("EV-100".into(), (VppEventStatus::Failed, String::new()));
    sqlx::query("UPDATE vpp_assignments SET event_id = 'EV-100', next_attempt_at = now() WHERE serial_number = 'SER1' AND state = 'pending'").execute(&r.pool).await.unwrap();
    r.app.apps_event_round().await.unwrap();
    assert_eq!(r.app.list_apps_licenses("main", None, Some("SER1"), None, None, 10).await.unwrap()[0].state.as_str(), "failed");

    // A token Apple stops accepting is recorded as rejected, and the licenses are not retried against it.
    r.apple.0.lock().unwrap().reject = true;
    r.app.request_apps_sync("main").await.unwrap();
    assert!(r.app.apps_sync_round().await.unwrap().is_empty());
    let t = r.app.get_apps_token("main").await.unwrap();
    assert_eq!((t.sync_state.as_str(), t.sync_message.contains("revoked")), ("token_rejected", true));
    assert_eq!(r.events("apps_sync_state", "").await.last().unwrap().0["to"], "token_rejected");
    r.app.delete_apps_token("main", "alice").await.unwrap();
    assert_eq!(r.count("SELECT count(*) FROM vpp_assignments").await, 0);
}

fn app_item(id: &str, adam: &str, bundle: &str) -> Item {
    Item { id: id.into(), name: String::new(), spec: ItemSpec::App { adam_id: adam.into(), token: String::new(), bundle_id: bundle.into(), configuration: json!({"server": "https://example.com"}), attributes: Value::Null, remove_on_unenroll: true, prevent_backup: false } }
}

fn draft(name: &str, items: Vec<Item>) -> BlueprintDraft {
    BlueprintDraft { name: name.to_owned(), description: String::new(), enabled: true, priority: 0, items, status_items: vec![], keep_on_leave: false, scope: None, rings: vec![] }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_app_item_assigns_the_license_then_sends_the_install_and_takes_both_back_with_the_item() {
    let r = rig().await;
    r.apple.0.lock().unwrap().assets = vec![asset("361309726", 4)];
    r.app.put_apps_token("main", &service_token("tok"), "alice").await.unwrap();
    let ds = r.devices("op-a-", 3, "iPhone15,2").await;
    let g = r.app.create_group("apps", "", GroupKind::Static, "", "t").await.unwrap();
    r.app.change_group_members(&g.id, &ds, &[], "t").await.unwrap();
    let bp = r.app.create_blueprint(draft("with-app", vec![app_item("pages", "361309726", "com.example.app")]), "t").await.unwrap().blueprint.id;
    r.app.assign_blueprint(&bp, std::slice::from_ref(&g.id), &[], "t").await.unwrap();
    r.app.reconcile_until_idle().await.unwrap();

    // The licenses are wanted, and nothing is installed before they are held.
    assert_eq!(r.count("SELECT count(*) FROM vpp_assignments WHERE desired = 'assigned' AND state = 'requested'").await, 3);
    for d in &ds {
        assert!(r.queue(d).await.iter().all(|c| c.0 != "InstallApplication"), "no install before the license");
    }
    let note: String = sqlx::query_scalar("SELECT items -> 0 ->> 'n' FROM device_state WHERE enrollment_id = $1").bind(&ds[0]).fetch_one(&r.pool).await.unwrap();
    assert_eq!(note, "waiting for Apple to assign the license");

    // Apple assigns them; the devices are looked at again and now get the install, with the license as the way it is paid for.
    r.app.apps_license_round().await.unwrap().unwrap();
    r.due_events().await;
    r.app.apps_event_round().await.unwrap().unwrap();
    r.app.reconcile_until_idle().await.unwrap();
    for d in &ds {
        let q = r.queue(d).await;
        assert_eq!(q.iter().filter(|c| c.0 == "InstallApplication").count(), 1, "{d}: {q:?}");
        let c = r.idle(d).await.unwrap();
        let dict = Rig::command_dict(&c);
        assert_eq!(dict["iTunesStoreID"], fc_domain::plist_value::Value::Integer(361309726));
        assert_eq!(dict["Options"].as_dict().unwrap()["PurchaseMethod"], fc_domain::plist_value::Value::Integer(1));
        assert_eq!(dict["ManagementFlags"], fc_domain::plist_value::Value::Integer(1));
        assert_eq!(dict["Configuration"].get_str("server"), Some("https://example.com"));
        r.answer(d, &c.uuid, "Acknowledged", "").await;
    }
    // Reconciling again changes nothing: no second install, no new license request.
    let calls = r.apple.calls().len();
    r.app.reconcile_until_idle().await.unwrap();
    assert_eq!(r.count("SELECT count(*) FROM command_queue q JOIN commands c ON c.uuid = q.command_uuid WHERE c.request_type = 'InstallApplication' AND q.enrollment_id LIKE 'op-a-%'").await, 3);
    assert!(r.app.apps_license_round().await.unwrap().is_none());
    assert_eq!(r.apple.calls().len(), calls);

    // A device that leaves the group: the app is removed and its license taken back.
    r.app.change_group_members(&g.id, &[], &ds[..1], "t").await.unwrap();
    r.app.reconcile_until_idle().await.unwrap();
    let q = r.queue(&ds[0]).await;
    assert!(q.iter().any(|c| c.0 == "RemoveApplication" && c.2 == "queued"), "{q:?}");
    let c = r.idle(&ds[0]).await.unwrap();
    assert_eq!(Rig::command_dict(&c)["Identifier"], fc_domain::plist_value::Value::String("com.example.app".into()));
    assert_eq!(r.count(&format!("SELECT count(*) FROM vpp_assignments WHERE serial_number = upper('{}') AND desired = 'revoked'", ds[0])).await, 1);
    r.app.apps_license_round().await.unwrap().unwrap();
    assert!(r.apple.calls().last().unwrap().starts_with("disassociate:361309726:"));
    r.due_events().await;
    r.app.apps_event_round().await.unwrap();
    assert_eq!(r.count("SELECT count(*) FROM vpp_assignments WHERE state = 'revoked'").await, 1);
    // The others keep theirs.
    assert_eq!(r.count("SELECT count(*) FROM vpp_assignments WHERE state = 'assigned'").await, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_license_assigned_outside_fleetcore_is_found_by_the_sync_and_the_install_follows() {
    let r = rig().await;
    {
        let mut s = r.apple.0.lock().unwrap();
        s.assets = vec![asset("42", 3)];
        s.held = vec![("42".into(), "OP-O-00000".into())];
    }
    r.app.put_apps_token("main", &service_token("tok"), "alice").await.unwrap();
    let ds = r.devices("op-o-", 1, "iPhone15,2").await;
    assert_eq!(ds[0].to_uppercase(), "OP-O-00000");
    let bp = r.app.create_blueprint(draft("outside", vec![app_item("x", "42", "com.example.x")]), "t").await.unwrap().blueprint.id;
    r.app.assign_blueprint(&bp, &[], &ds, "t").await.unwrap();
    r.app.reconcile_until_idle().await.unwrap();
    assert!(r.queue(&ds[0]).await.iter().all(|c| c.0 != "InstallApplication"));
    // The sync learns Apple already holds it; no call to assign is made.
    r.app.apps_sync_round().await.unwrap();
    r.app.reconcile_until_idle().await.unwrap();
    assert_eq!(r.queue(&ds[0]).await.iter().filter(|c| c.0 == "InstallApplication").count(), 1);
    assert!(r.app.apps_license_round().await.unwrap().is_none(), "the license is in step: no one asks Apple for it");
    assert!(r.apple.calls().is_empty(), "nothing was asked of Apple for a license it already gave");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_engine_queues_inventory_for_a_due_device_once_and_records_the_answer() {
    let r = rig().await;
    // Sorts before every other test's ids, so the batch the worker takes first holds it.
    let d = "0inv-1";
    r.device(d, "iPhone15,2", Some(true)).await;
    // A device that has never answered is due; one round queues the five commands, all under the inventory correlation.
    // The round is asked for directly, so the test does not turn the worker on for the other test binaries' devices.
    r.app.inventory_round_now().await.unwrap();
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT c.request_type, c.correlation_id FROM command_queue q JOIN commands c ON c.uuid = q.command_uuid
         WHERE q.enrollment_id = $1 AND q.state = 'queued' ORDER BY c.request_type",
    )
    .bind(d)
    .fetch_all(&r.pool)
    .await
    .unwrap();
    let types: Vec<&str> = rows.iter().map(|(t, _)| t.as_str()).collect();
    assert_eq!(types, ["CertificateList", "DeviceInformation", "InstalledApplicationList", "ProfileList", "SecurityInfo"]);
    assert!(rows.iter().all(|(_, c)| c == "inventory"));

    // It is not due again while those wait, so a second round adds nothing for it.
    r.app.inventory_round_now().await.unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM command_queue q JOIN commands c ON c.uuid = q.command_uuid WHERE q.enrollment_id = $1 AND c.correlation_id = 'inventory'").bind(d).fetch_one(&r.pool).await.unwrap();
    assert_eq!(n, 5);

    // An answer moves the next refresh on.
    let uuid: String = sqlx::query_scalar("SELECT q.command_uuid FROM command_queue q JOIN commands c ON c.uuid = q.command_uuid WHERE q.enrollment_id = $1 AND c.request_type = 'DeviceInformation'").bind(d).fetch_one(&r.pool).await.unwrap();
    r.answer(d, &uuid, "Acknowledged", "<key>QueryResponses</key><dict><key>OSVersion</key><string>18.2</string></dict>").await;
    let answered: Option<time::OffsetDateTime> = sqlx::query_scalar("SELECT last_answered_at FROM inventory_state WHERE enrollment_id = $1").bind(d).fetch_one(&r.pool).await.unwrap();
    assert!(answered.is_some(), "the answer was recorded");
}
