use async_trait::async_trait;
use fc_app::ports::{Clock, PushOutcome, Pusher, Sealer, SealError, PushCertSource};
use fc_app::{App, AppError, CertExceptionState, CheckInReply, Config, DecideTarget, DeviceCert, ExceptionDecision, StoredPushCertSource};
use fc_domain::{CheckIn, Command, CommandReport, EnrollmentId, EventKind, Identity, PushInfo, ReportStatus, TokenUpdate};
use fc_store::PgPool;
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use time::OffsetDateTime;

/// Every test that writes wake-ups or runs a push round holds this: `claim_pushes` takes any due row in the
/// database, so rounds of different tests would otherwise push (and settle) each other's rows.
static PUSH_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Settings are shared by every test (one database), so a test that changes them runs alone: every other test holds
/// the read side for as long as its rig lives, and a test that writes settings takes the write side.
static SETTINGS: LazyLock<Arc<tokio::sync::RwLock<()>>> = LazyLock::new(|| Arc::new(tokio::sync::RwLock::new(())));

type Hook = Arc<dyn Fn(EnrollmentId) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

#[derive(Default)]
struct FakePusher {
    calls: Mutex<Vec<EnrollmentId>>,
    tokens: Mutex<Vec<(EnrollmentId, Vec<u8>)>>,
    script: Mutex<HashMap<String, VecDeque<PushOutcome>>>,
    /// Runs after each target is "sent" and before the outcomes are returned: something that happens while APNs is
    /// being talked to.
    during: Mutex<Option<Hook>>,
}

impl FakePusher {
    fn script(&self, id: &EnrollmentId, outcomes: Vec<PushOutcome>) {
        self.script.lock().unwrap().insert(id.0.clone(), outcomes.into());
    }
    fn calls(&self) -> Vec<EnrollmentId> {
        self.calls.lock().unwrap().clone()
    }
    fn tokens_of(&self, id: &EnrollmentId) -> Vec<Vec<u8>> {
        self.tokens.lock().unwrap().iter().filter(|(i, _)| i == id).map(|(_, t)| t.clone()).collect()
    }
}

#[async_trait]
impl Pusher for FakePusher {
    async fn push(&self, targets: &[(EnrollmentId, PushInfo)]) -> Vec<PushOutcome> {
        let outcomes = {
            let mut script = self.script.lock().unwrap();
            let mut calls = self.calls.lock().unwrap();
            let mut tokens = self.tokens.lock().unwrap();
            targets
                .iter()
                .map(|(id, info)| {
                    calls.push(id.clone());
                    tokens.push((id.clone(), info.token.clone()));
                    script.get_mut(&id.0).and_then(|q| q.pop_front()).unwrap_or(PushOutcome::Sent)
                })
                .collect()
        };
        let hook = self.during.lock().unwrap().clone();
        if let Some(h) = hook {
            for (id, _) in targets {
                h(id.clone()).await;
            }
        }
        outcomes
    }
}

struct FakeClock(Mutex<OffsetDateTime>);

impl FakeClock {
    fn set(&self, t: OffsetDateTime) {
        *self.0.lock().unwrap() = t;
    }
}

impl Clock for FakeClock {
    fn now(&self) -> OffsetDateTime {
        *self.0.lock().unwrap()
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

/// These tests use hand-made certificates, which the default `auth.require_own_certificates` would refuse; the
/// own-certificate rules have their own tests (tests/identity.rs).
fn test_config() -> Config {
    Config { require_own_certificates: false, ..Default::default() }
}

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let pool = sqlx::postgres::PgPoolOptions::new().max_connections(30).connect(&url).await.unwrap();
    fc_store::migrate(&pool).await.unwrap();
    pool
}

struct Rig {
    app: App,
    pool: PgPool,
    pusher: Arc<FakePusher>,
    clock: Arc<FakeClock>,
    _settings: Box<dyn std::any::Any + Send>,
}

async fn build(f: impl FnOnce(&mut Config), guard: Box<dyn std::any::Any + Send>) -> Rig {
    let pool = pool().await;
    let mut cfg = test_config();
    f(&mut cfg);
    let pusher = Arc::new(FakePusher::default());
    let clock = Arc::new(FakeClock(Mutex::new(OffsetDateTime::now_utc())));
    let app = App::new(pool.clone(), pusher.clone(), clock.clone(), Arc::new(PlainSealer), cfg);
    Rig { app, pool, pusher, clock, _settings: guard }
}

async fn rig_with(f: impl FnOnce(&mut Config)) -> Rig {
    let guard = Box::new(SETTINGS.clone().read_owned().await);
    build(f, guard).await
}

/// For a test that changes settings: nothing else runs meanwhile, and every setting starts at its default.
async fn exclusive() -> Rig {
    let guard = Box::new(SETTINGS.clone().write_owned().await);
    let r = build(|_| {}, guard).await;
    sqlx::query("DELETE FROM settings").execute(&r.pool).await.unwrap();
    r.app.reload_settings().await.unwrap();
    r
}

/// A second instance on the same database.
fn instance(r: &Rig, cfg: Config) -> App {
    App::new(r.pool.clone(), r.pusher.clone(), r.clock.clone(), Arc::new(PlainSealer), cfg)
}

async fn rig() -> Rig {
    rig_with(|_| {}).await
}

fn uniq(tag: &str) -> String {
    format!("{tag}-{}", uuid::Uuid::new_v4().simple())
}

fn eid(s: &str) -> EnrollmentId {
    EnrollmentId(s.into())
}

fn dev(udid: &str) -> Identity {
    Identity { udid: Some(udid.into()), ..Default::default() }
}

fn user(udid: &str, u: &str) -> Identity {
    Identity { udid: Some(udid.into()), user_id: Some(u.into()), ..Default::default() }
}

fn cert(n: u8) -> [u8; 32] {
    [n; 32]
}

/// A certificate hash no other test uses.
fn fresh_cert() -> [u8; 32] {
    *uuid::Uuid::new_v4().as_bytes().repeat(2).first_chunk::<32>().unwrap()
}

fn auth_msg() -> CheckIn {
    CheckIn::Authenticate { topic: "com.apple.mgmt.test".into(), serial_number: Some("C02".into()), model: Some("Mac".into()), os_version: None, device_name: None }
}

fn token_msg(token: &[u8], unlock: Option<&[u8]>) -> CheckIn {
    CheckIn::TokenUpdate(TokenUpdate {
        topic: "com.apple.mgmt.test".into(),
        token: token.to_vec(),
        push_magic: "MAGIC".into(),
        unlock_token: unlock.map(<[u8]>::to_vec),
        ..Default::default()
    })
}

fn cmd(uuid: &str) -> Command {
    Command { uuid: uuid.into(), request_type: "DeviceInformation".into(), payload: format!("plist-{uuid}").into_bytes(), queries: Vec::new(), correlation_id: String::new() }
}

fn report(status: ReportStatus, uuid: Option<&str>) -> CommandReport {
    CommandReport { status, command_uuid: uuid.map(String::from), raw: format!("report-{status:?}-{}", uuid.unwrap_or("")).into_bytes() }
}

/// Enrolls a device completely and returns its certificate.
async fn enroll(r: &Rig, udid: &str) -> [u8; 32] {
    let c = fresh_cert();
    r.app.check_in(&dev(udid), auth_msg(), b"auth", DeviceCert::sha(&c)).await.unwrap();
    r.app.check_in(&dev(udid), token_msg(b"tok", None), b"tu", DeviceCert::sha(&c)).await.unwrap();
    c
}

async fn events_of(pool: &PgPool, id: &str) -> Vec<(String, serde_json::Value, Option<Vec<u8>>)> {
    sqlx::query_as("SELECT kind, payload, raw FROM events WHERE enrollment_id = $1 ORDER BY seq").bind(id).fetch_all(pool).await.unwrap()
}

async fn count(pool: &PgPool, sql: &str, id: &str) -> i64 {
    sqlx::query_scalar(sql).bind(id).fetch_one(pool).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_life_of_a_device() {
    let r = rig().await;
    let _g = PUSH_LOCK.lock().await;
    let d = uniq("life");
    let id = eid(&d);
    let c = fresh_cert();

    assert_eq!(r.app.check_in(&dev(&d), auth_msg(), b"auth", DeviceCert::sha(&c)).await.unwrap(), CheckInReply::Empty);
    let e = r.app.get_enrollment(&id).await.unwrap();
    assert!(!e.enabled);
    assert_eq!(e.serial_number.as_deref(), Some("C02"));

    r.app.check_in(&dev(&d), token_msg(b"tok1", Some(b"unlock")), b"tu1", DeviceCert::sha(&c)).await.unwrap();
    let e = r.app.get_enrollment(&id).await.unwrap();
    assert!(e.enabled);
    assert_eq!(e.token_update_tally, 1);
    let sealed: Vec<u8> = sqlx::query_scalar("SELECT unlock_token FROM enrollments WHERE id = $1").bind(&d).fetch_one(&r.pool).await.unwrap();
    assert_eq!(sealed, b"sealed:unlock");
    r.app.check_in(&dev(&d), token_msg(b"tok2", None), b"tu2", DeviceCert::sha(&c)).await.unwrap();

    let out = r.app.enqueue(cmd(&uniq("c1")), &[id.clone(), eid("nobody-xyz")], true, None).await.unwrap();
    assert_eq!((out.queued, out.unknown.clone()), (1, vec![eid("nobody-xyz")]));
    // Two commands, in order.
    let c1 = uniq("a");
    let c2 = uniq("b");
    r.app.enqueue(cmd(&c1), std::slice::from_ref(&id), true, None).await.unwrap();
    r.app.enqueue(cmd(&c2), std::slice::from_ref(&id), true, None).await.unwrap();
    // Drain the first one queued above so the test reads simply.
    let first = r.app.command_report(&dev(&d), report(ReportStatus::Idle, None), DeviceCert::sha(&c)).await.unwrap().unwrap();
    r.app.command_report(&dev(&d), report(ReportStatus::Acknowledged, Some(&first.uuid)), DeviceCert::sha(&c)).await.unwrap();

    let got = r.app.command_report(&dev(&d), report(ReportStatus::Idle, None), DeviceCert::sha(&c)).await.unwrap().unwrap();
    assert_eq!(got.uuid, c1);
    assert_eq!(got.payload, format!("plist-{c1}").into_bytes());
    let got = r.app.command_report(&dev(&d), report(ReportStatus::Acknowledged, Some(&c1)), DeviceCert::sha(&c)).await.unwrap().unwrap();
    assert_eq!(got.uuid, c2);
    // NotNow: not handed straight back.
    assert!(r.app.command_report(&dev(&d), report(ReportStatus::NotNow, Some(&c2)), DeviceCert::sha(&c)).await.unwrap().is_none());
    let state: String = sqlx::query_scalar("SELECT state FROM command_queue WHERE enrollment_id = $1 AND command_uuid = $2").bind(&d).bind(&c2).fetch_one(&r.pool).await.unwrap();
    assert_eq!(state, "not_now");
    // It comes back on the next Idle (throttled idle event: none this time).
    let got = r.app.command_report(&dev(&d), report(ReportStatus::Idle, None), DeviceCert::sha(&c)).await.unwrap().unwrap();
    assert_eq!(got.uuid, c2);
    assert!(r.app.command_report(&dev(&d), report(ReportStatus::Error, Some(&c2)), DeviceCert::sha(&c)).await.unwrap().is_none());
    // A repeated report changes nothing and writes no event.
    assert!(r.app.command_report(&dev(&d), report(ReportStatus::Acknowledged, Some(&c2)), DeviceCert::sha(&c)).await.unwrap().is_none());
    assert!(r.app.command_report(&dev(&d), report(ReportStatus::Acknowledged, Some("never-queued")), DeviceCert::sha(&c)).await.unwrap().is_none());
    let q = r.app.list_queue(&id, 10, None, true).await.unwrap();
    assert_eq!(q[0].command_uuid, c2);
    assert_eq!(q[0].state, fc_domain::QueueState::Error);
    assert_eq!(q[0].result.as_deref(), Some(&b"report-Error-"[..].iter().chain(c2.as_bytes()).copied().collect::<Vec<u8>>()[..]));

    r.app.check_in(&dev(&d), CheckIn::CheckOut, b"co", DeviceCert::sha(&c)).await.unwrap();
    assert!(!r.app.get_enrollment(&id).await.unwrap().enabled);
    let list = r.app.list_enrollments(10, Some(&id), false, true).await.unwrap();
    assert!(list.iter().all(|e| e.id > id));
    assert!(matches!(r.app.get_enrollment(&eid("nobody-xyz")).await, Err(AppError::NotFound(_))));

    let evs = events_of(&r.pool, &d).await;
    let kinds: Vec<&str> = evs.iter().map(|e| e.0.as_str()).collect();
    assert_eq!(
        kinds,
        ["authenticate", "token_update", "token_update", "idle", "command_result", "command_result", "command_result", "command_result", "checkout"]
    );
    assert_eq!(evs[0].2.as_deref(), Some(&b"auth"[..]));
    assert_eq!(evs[1].1["first"], true);
    assert!(evs[1].1["last_seen_at"].is_i64());
    assert_eq!(evs[1].2, None, "a TokenUpdate with an unlock token carries no raw plist");
    assert_eq!(evs[2].1["first"], false);
    assert!(evs[2].1["last_seen_at"].is_i64());
    assert_eq!(evs[2].2.as_deref(), Some(&b"tu2"[..]));
    assert_eq!(evs[3].2.as_deref(), Some(&b"report-Idle-"[..]));
    assert_eq!((evs[5].1["command_uuid"].as_str(), evs[5].1["status"].as_str(), evs[5].1["request_type"].as_str(), evs[5].1["correlation_id"].as_str()), (Some(c1.as_str()), Some("Acknowledged"), Some("DeviceInformation"), Some("")));
    assert!(evs[5].1["last_seen_at"].is_i64());
    assert_eq!(evs[6].1["status"], "NotNow");
    assert_eq!(evs[7].1["status"], "Error");
    assert_eq!(evs[7].2.as_deref(), q[0].result.as_deref());
}

#[tokio::test(flavor = "multi_thread")]
async fn certificate_rules() {
    let r = rig().await;
    let (a, b) = (uniq("ca"), uniq("cb"));
    let ca = enroll(&r, &a).await;

    // A different certificate is refused everywhere.
    let other = fresh_cert();
    for res in [
        r.app.check_in(&dev(&a), token_msg(b"x", None), b"", DeviceCert::sha(&other)).await.map(|_| ()),
        r.app.command_report(&dev(&a), report(ReportStatus::Idle, None), DeviceCert::sha(&other)).await.map(|_| ()),
    ] {
        assert!(matches!(res, Err(AppError::Unauthorized(_))), "{res:?}");
    }
    // A user channel is accepted with its device's certificate; that is one more enrollment, not another certificate.
    let ue = r.app.check_in(&user(&a, "U1"), token_msg(b"ut", None), b"", DeviceCert::sha(&ca)).await;
    assert_eq!(ue.unwrap(), CheckInReply::Empty);
    assert!(r.app.command_report(&user(&a, "U1"), report(ReportStatus::Idle, None), DeviceCert::sha(&ca)).await.is_ok());
    assert!(r.app.get_enrollment(&eid(&format!("{a}:U1"))).await.unwrap().enabled);
    // Someone who never authenticated has no certificate on record.
    let r2 = r.app.command_report(&dev(&uniq("ghost")), report(ReportStatus::Idle, None), DeviceCert::sha(&ca)).await;
    assert!(matches!(r2, Err(AppError::Unauthorized(_))));

    // Another device may not use a certificate that is on record, and is not created by trying.
    let res = r.app.check_in(&dev(&b), auth_msg(), b"", DeviceCert::sha(&ca)).await;
    assert!(matches!(res, Err(AppError::Unauthorized(_))), "{res:?}");
    assert!(matches!(r.app.get_enrollment(&eid(&b)).await, Err(AppError::NotFound(_))));
    let res = r.app.authorize(&fc_domain::Resolved { id: eid(&b), kind: fc_domain::EnrollmentKind::Device, parent: None }, DeviceCert::sha(&ca), true).await;
    assert!(matches!(res, Err(AppError::Unauthorized(_))));

    // Re-Authenticate with the same certificate keeps it. With a new one, the new one replaces it: a new
    // Authenticate starts the enrollment afresh, so the old certificate is no longer accepted.
    r.app.check_in(&dev(&a), auth_msg(), b"", DeviceCert::sha(&ca)).await.unwrap();
    r.app.check_in(&dev(&a), token_msg(b"t", None), b"", DeviceCert::sha(&ca)).await.unwrap();
    let new = fresh_cert();
    r.app.check_in(&dev(&a), auth_msg(), b"", DeviceCert::sha(&new)).await.unwrap();
    r.app.check_in(&dev(&a), token_msg(b"t", None), b"", DeviceCert::sha(&new)).await.unwrap();
    let old = r.app.check_in(&dev(&a), token_msg(b"t", None), b"", DeviceCert::sha(&ca)).await;
    assert!(matches!(old, Err(AppError::Unauthorized(_))), "{old:?}");
    // The old certificate is free again, and being refused for a device that has certificates is no exception.
    assert_eq!(count(&r.pool, "SELECT count(*) FROM cert_exceptions WHERE enrollment_id = $1", &a).await, 0);
    r.app.check_in(&dev(&uniq("takes-the-old-one")), auth_msg(), b"", DeviceCert::sha(&ca)).await.unwrap();
    // The authenticate-time check also works as a standalone call once the enrollment exists.
    let who = fc_domain::Resolved { id: eid(&a), kind: fc_domain::EnrollmentKind::Device, parent: None };
    r.app.authorize(&who, DeviceCert::sha(&new), true).await.unwrap();
    r.app.authorize(&who, DeviceCert::sha(&new), false).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn enqueue_is_idempotent_and_reports_unknown_ids() {
    let r = rig().await;
    let _g = PUSH_LOCK.lock().await;
    sqlx::query("DELETE FROM push_queue").execute(&r.pool).await.unwrap();
    let d = uniq("idem");
    let c = enroll(&r, &d).await;
    let key = uniq("key");
    let ids = [eid(&d), eid("nobody-1")];
    let first = r.app.enqueue(cmd(&uniq("x")), &ids, false, Some(&key)).await.unwrap();
    assert_eq!((first.queued, first.unknown.clone()), (1, vec![eid("nobody-1")]));
    // The retry names a different command uuid, as a client generating uuids would; nothing happens.
    let again = r.app.enqueue(cmd(&uniq("y")), &ids, false, Some(&key)).await.unwrap();
    assert_eq!(again, first);
    assert_eq!(count(&r.pool, "SELECT count(*) FROM command_queue WHERE enrollment_id = $1", &d).await, 1);
    // Only the known enrollment got a wake-up.
    assert_eq!(count(&r.pool, "SELECT count(*) FROM push_queue WHERE enrollment_id = $1", &d).await, 1);
    assert_eq!(count(&r.pool, "SELECT count(*) FROM push_queue WHERE enrollment_id = $1", "nobody-1").await, 0);
    // A new key queues again; no_push adds no wake-up.
    sqlx::query("DELETE FROM push_queue WHERE enrollment_id = $1").bind(&d).execute(&r.pool).await.unwrap();
    let second = r.app.enqueue(cmd(&uniq("z")), &ids, true, Some(&uniq("key2"))).await.unwrap();
    assert_eq!(second.queued, 1);
    assert_eq!(count(&r.pool, "SELECT count(*) FROM push_queue WHERE enrollment_id = $1", &d).await, 0);
    // Concurrent calls with one key: one effect.
    let key = uniq("race");
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let (app, ids, key) = (r.app.clone(), ids.clone(), key.clone());
        tasks.push(tokio::spawn(async move { app.enqueue(cmd(&uuid::Uuid::new_v4().to_string()), &ids, true, Some(&key)).await.unwrap() }));
    }
    let mut outs = Vec::new();
    for t in tasks {
        outs.push(t.await.unwrap());
    }
    assert!(outs.iter().all(|o| *o == outs[0]));
    assert_eq!(count(&r.pool, "SELECT count(*) FROM command_queue WHERE enrollment_id = $1", &d).await, 3);
    assert!(matches!(r.app.enqueue(Command { uuid: String::new(), ..cmd("a") }, &ids, true, None).await, Err(AppError::Invalid(_))));
    // push(): the enrolled device is accepted, the unknown id is not.
    let p = r.app.push(&[eid(&d), eid("nobody-2")]).await.unwrap();
    assert_eq!((p.accepted, p.unknown), (1, vec![eid("nobody-2")]));
    sqlx::query("DELETE FROM push_queue WHERE enrollment_id = $1").bind(&d).execute(&r.pool).await.unwrap();
    let _ = c;
}

#[tokio::test(flavor = "multi_thread")]
async fn push_outcomes_are_settled() {
    let r = rig().await;
    let _g = PUSH_LOCK.lock().await;
    sqlx::query("DELETE FROM push_queue").execute(&r.pool).await.unwrap();
    let (ok, bad, flaky, bare) = (uniq("ok"), uniq("bad"), uniq("flaky"), uniq("bare"));
    for d in [&ok, &bad, &flaky] {
        enroll(&r, d).await;
    }
    r.app.check_in(&dev(&bare), auth_msg(), b"", DeviceCert::sha(&fresh_cert())).await.unwrap();
    r.pusher.script(&eid(&bad), vec![PushOutcome::TokenInvalid]);
    r.pusher.script(&eid(&flaky), vec![PushOutcome::Failed("503".into())]);
    // `bare` has no token: push() leaves it out, and a wake-up queued by hand is completed without a push.
    let ids = [eid(&ok), eid(&bad), eid(&flaky), eid(&bare)];
    let acc = r.app.push(&ids).await.unwrap();
    assert_eq!((acc.accepted, acc.unknown), (3, vec![eid(&bare)]));
    fc_store::push::enqueue_push(&mut r.pool.acquire().await.unwrap(), &[eid(&bare)], OffsetDateTime::now_utc()).await.unwrap();

    let round = r.app.push_round().await.unwrap();
    assert_eq!((round.claimed, round.sent, round.invalid, round.retrying, round.dropped), (4, 1, 1, 1, 1));
    let queued = |id: String| {
        let pool = r.pool.clone();
        async move { count(&pool, "SELECT count(*) FROM push_queue WHERE enrollment_id = $1", &id).await }
    };
    assert_eq!(queued(ok.clone()).await, 0);
    assert_eq!(queued(bad.clone()).await, 0);
    assert_eq!(queued(bare.clone()).await, 0);
    assert_eq!(queued(flaky.clone()).await, 1, "a failed push stays queued");
    assert!(r.app.get_enrollment(&eid(&bad)).await.unwrap().push_invalid);
    assert!(!r.app.get_enrollment(&eid(&ok)).await.unwrap().push_invalid);
    // It is put back with a backoff (30 s, give or take 20%), not left to the 60 s claim lease.
    let wait: f64 = sqlx::query_scalar("SELECT extract(epoch FROM not_before - now())::float8 FROM push_queue WHERE enrollment_id = $1").bind(&flaky).fetch_one(&r.pool).await.unwrap();
    assert!((20.0..=36.0).contains(&wait), "first backoff is about 30 s, was {wait}");
    assert_eq!(r.app.push_round().await.unwrap().claimed, 0, "not due until the backoff ends");
    sqlx::query("UPDATE push_queue SET not_before = now() WHERE enrollment_id = $1").bind(&flaky).execute(&r.pool).await.unwrap();
    let round = r.app.push_round().await.unwrap();
    assert_eq!((round.claimed, round.sent), (1, 1));
    assert_eq!(queued(flaky.clone()).await, 0);
    assert_eq!(r.pusher.calls().iter().filter(|c| c.0 == flaky).count(), 2);
    // push() skips the invalid token.
    assert_eq!(r.app.push(&[eid(&bad)]).await.unwrap().accepted, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_push_that_keeps_failing_is_dropped() {
    let r = rig_with(|c| c.push_max_attempts = 2).await;
    let _g = PUSH_LOCK.lock().await;
    sqlx::query("DELETE FROM push_queue").execute(&r.pool).await.unwrap();
    let d = uniq("doomed");
    enroll(&r, &d).await;
    r.pusher.script(&eid(&d), vec![PushOutcome::Failed("a".into()), PushOutcome::Failed("b".into()), PushOutcome::Failed("c".into())]);
    r.app.push(&[eid(&d)]).await.unwrap();
    assert_eq!(r.app.push_round().await.unwrap().retrying, 1);
    sqlx::query("UPDATE push_queue SET not_before = now() WHERE enrollment_id = $1").bind(&d).execute(&r.pool).await.unwrap();
    assert_eq!(r.app.push_round().await.unwrap().dropped, 1);
    assert_eq!(count(&r.pool, "SELECT count(*) FROM push_queue WHERE enrollment_id = $1", &d).await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn two_workers_never_push_the_same_enrollment_twice() {
    let r = rig_with(|c| c.push_batch = 40).await;
    let _g = PUSH_LOCK.lock().await;
    sqlx::query("DELETE FROM push_queue").execute(&r.pool).await.unwrap();
    let prefix = uniq("many");
    let ids: Vec<EnrollmentId> = (0..200).map(|i| eid(&format!("{prefix}-{i:03}"))).collect();
    let mut tasks = Vec::new();
    for chunk in ids.chunks(20) {
        let (app, chunk) = (r.app.clone(), chunk.to_vec());
        tasks.push(tokio::spawn(async move {
            for id in &chunk {
                let c = fresh_cert();
                app.check_in(&dev(id.as_str()), auth_msg(), b"", DeviceCert::sha(&c)).await.unwrap();
                app.check_in(&dev(id.as_str()), token_msg(b"t", None), b"", DeviceCert::sha(&c)).await.unwrap();
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert_eq!(r.app.push(&ids).await.unwrap().accepted, 200);
    // A second instance sharing the pool and the pusher.
    let other = App::new(r.pool.clone(), r.pusher.clone(), r.clock.clone(), Arc::new(PlainSealer), Config { push_batch: 40, ..test_config() });
    let drain = |app: App| async move {
        let mut total = 0;
        loop {
            let n = app.push_round().await.unwrap().claimed;
            if n == 0 {
                return total;
            }
            total += n;
        }
    };
    let (x, y) = tokio::join!(tokio::spawn(drain(r.app.clone())), tokio::spawn(drain(other)));
    assert_eq!(x.unwrap() + y.unwrap(), 200);
    let mut calls: Vec<String> = r.pusher.calls().into_iter().map(|c| c.0).collect();
    calls.sort();
    let n = calls.len();
    calls.dedup();
    assert_eq!((n, calls.len()), (200, 200));
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_events_are_throttled() {
    let r = rig_with(|c| c.idle_event_interval = Duration::from_millis(500)).await;
    let d = uniq("idle");
    let c = enroll(&r, &d).await;
    let idles = || events_of(&r.pool, &d);
    for _ in 0..5 {
        r.app.command_report(&dev(&d), report(ReportStatus::Idle, None), DeviceCert::sha(&c)).await.unwrap();
    }
    assert_eq!(idles().await.iter().filter(|e| e.0 == "idle").count(), 1);
    tokio::time::sleep(Duration::from_millis(700)).await;
    r.app.command_report(&dev(&d), report(ReportStatus::Idle, None), DeviceCert::sha(&c)).await.unwrap();
    assert_eq!(idles().await.iter().filter(|e| e.0 == "idle").count(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn last_seen_is_flushed_in_batches() {
    let r = rig().await;
    let (d1, d2) = (uniq("seen"), uniq("seen"));
    let (c1, c2) = (enroll(&r, &d1).await, enroll(&r, &d2).await);
    let later = OffsetDateTime::now_utc() + time::Duration::hours(1);
    r.clock.set(later);
    r.app.command_report(&dev(&d1), report(ReportStatus::Idle, None), DeviceCert::sha(&c1)).await.unwrap();
    r.app.check_in(&dev(&d2), CheckIn::GetBootstrapToken, b"", DeviceCert::sha(&c2)).await.unwrap();
    let seen = |d: String| {
        let pool = r.pool.clone();
        async move { sqlx::query_scalar::<_, OffsetDateTime>("SELECT last_seen_at FROM enrollments WHERE id = $1").bind(d).fetch_one(&pool).await.unwrap() }
    };
    assert!(seen(d1.clone()).await < later - time::Duration::minutes(30), "nothing is written per request");
    assert!(r.app.flush_last_seen().await.unwrap() >= 2);
    assert!((seen(d1.clone()).await - later).abs() < time::Duration::seconds(1));
    assert!((seen(d2.clone()).await - later).abs() < time::Duration::seconds(1));
    assert_eq!(r.app.flush_last_seen().await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn background_workers_flush_on_shutdown() {
    let r = rig_with(|c| {
        c.last_seen_interval = Duration::from_secs(3600);
        c.push_poll_interval = Duration::from_millis(50);
        c.holder_id = uniq("holder");
    })
    .await;
    let _g = PUSH_LOCK.lock().await;
    sqlx::query("DELETE FROM push_queue").execute(&r.pool).await.unwrap();
    let d = uniq("bg");
    let c = enroll(&r, &d).await;
    let bg = r.app.spawn_background();
    // The push worker drains a wake-up on its own.
    r.app.push(&[eid(&d)]).await.unwrap();
    let mut waited = 0;
    while count(&r.pool, "SELECT count(*) FROM push_queue WHERE enrollment_id = $1", &d).await > 0 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        waited += 1;
        assert!(waited < 100, "push worker did not run");
    }
    assert_eq!(r.pusher.calls().iter().filter(|c| c.0 == d).count(), 1);
    let later = OffsetDateTime::now_utc() + time::Duration::hours(2);
    r.clock.set(later);
    r.app.command_report(&dev(&d), report(ReportStatus::Idle, None), DeviceCert::sha(&c)).await.unwrap();
    bg.shutdown().await;
    let seen: OffsetDateTime = sqlx::query_scalar("SELECT last_seen_at FROM enrollments WHERE id = $1").bind(&d).fetch_one(&r.pool).await.unwrap();
    assert!((seen - later).abs() < time::Duration::seconds(1));
}

#[tokio::test(flavor = "multi_thread")]
async fn housekeeping_runs_under_a_lease() {
    // One guard per test: a second `rig_with` while a writer waits would wait for the first one's guard.
    let a = rig_with(|c| c.holder_id = uniq("a")).await;
    // The background worker of another test also takes this lease. (Always take the rig before this lock.)
    let _g = PUSH_LOCK.lock().await;
    let b = instance(&a, Config { holder_id: uniq("b"), ..test_config() });
    sqlx::query("DELETE FROM leases WHERE name = 'housekeeping'").execute(&a.pool).await.unwrap();
    // An old day partition that retention should drop.
    let old = OffsetDateTime::now_utc() - time::Duration::days(20);
    let made = fc_store::events::ensure_partitions(&mut a.pool.acquire().await.unwrap(), old, 0).await.unwrap();
    let rep = a.app.housekeeping_round().await.unwrap().expect("lease is free");
    for name in &made {
        assert!(rep.partitions_dropped.contains(name), "{name} should be dropped: {rep:?}");
    }
    assert!(b.housekeeping_round().await.unwrap().is_none(), "another holder has the lease");
    assert!(a.app.housekeeping_round().await.unwrap().is_some(), "the holder renews");
    sqlx::query("DELETE FROM leases WHERE name = 'housekeeping'").execute(&a.pool).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn forgetting_an_enrollment_removes_it_and_its_certificates() {
    let r = rig().await;
    let d = uniq("forget");
    let c = enroll(&r, &d).await;
    r.app.check_in(&user(&d, "U"), token_msg(b"u", None), b"", DeviceCert::sha(&c)).await.unwrap();
    r.app.command_report(&dev(&d), report(ReportStatus::Idle, None), DeviceCert::sha(&c)).await.unwrap(); // warms the cache
    r.app.forget_enrollment(&eid(&d)).await.unwrap();
    assert!(matches!(r.app.get_enrollment(&eid(&d)).await, Err(AppError::NotFound(_))));
    assert!(matches!(r.app.get_enrollment(&eid(&format!("{d}:U"))).await, Err(AppError::NotFound(_))));
    assert_eq!(count(&r.pool, "SELECT count(*) FROM cert_auth WHERE enrollment_id = $1", &d).await, 0);
    let res = r.app.command_report(&dev(&d), report(ReportStatus::Idle, None), DeviceCert::sha(&c)).await;
    assert!(matches!(res, Err(AppError::Unauthorized(_))), "{res:?}");
    assert!(matches!(r.app.forget_enrollment(&eid(&d)).await, Err(AppError::NotFound(_))));
    let forgotten: Vec<_> = events_of(&r.pool, &d).await.into_iter().filter(|e| e.0 == "enrollment_forgotten").collect();
    assert_eq!(forgotten.len(), 1, "once, and not for the forget that found nothing");
    // The certificate is free again.
    r.app.check_in(&dev(&uniq("again")), auth_msg(), b"", DeviceCert::sha(&c)).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn bootstrap_tokens_are_sealed_at_rest() {
    let r = rig().await;
    let d = uniq("bs");
    let c = enroll(&r, &d).await;
    assert_eq!(r.app.check_in(&dev(&d), CheckIn::GetBootstrapToken, b"", DeviceCert::sha(&c)).await.unwrap(), CheckInReply::Empty);
    r.app.check_in(&dev(&d), CheckIn::SetBootstrapToken { token: b"secret".to_vec() }, b"plist-with-secret", DeviceCert::sha(&c)).await.unwrap();
    let stored: Vec<u8> = sqlx::query_scalar("SELECT bootstrap_token FROM enrollments WHERE id = $1").bind(&d).fetch_one(&r.pool).await.unwrap();
    assert_eq!(stored, b"sealed:secret");
    assert_eq!(r.app.check_in(&dev(&d), CheckIn::GetBootstrapToken, b"", DeviceCert::sha(&c)).await.unwrap(), CheckInReply::BootstrapToken(b"secret".to_vec()));
    let evs = events_of(&r.pool, &d).await;
    let ev = evs.iter().find(|e| e.0 == "bootstrap_token").unwrap();
    assert_eq!(ev.2, None);
    // Declarative management is served now: a device with nothing assigned is told it has no declarations.
    match r.app.check_in(&dev(&d), CheckIn::DeclarativeManagement { endpoint: "tokens".into(), data: vec![] }, b"", DeviceCert::sha(&c)).await.unwrap() {
        CheckInReply::Json(b) => assert!(String::from_utf8_lossy(&b).contains("DeclarationsToken")),
        other => panic!("{other:?}"),
    }
    for m in [CheckIn::GetToken { service_type: "x".into(), parameters: vec![] }, CheckIn::UserAuthenticate { digest_response: None }] {
        assert_eq!(r.app.check_in(&dev(&d), m, b"", DeviceCert::sha(&c)).await.unwrap(), CheckInReply::NotImplemented);
    }
    // The enrollment must be authenticated even for those.
    let res = r.app.check_in(&dev(&d), CheckIn::UserAuthenticate { digest_response: None }, b"", DeviceCert::sha(&fresh_cert())).await;
    assert!(matches!(res, Err(AppError::Unauthorized(_))));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_push_certificate_is_sealed_and_readable_through_the_source() {
    let r = rig().await;
    let topic = uniq("com.apple.mgmt");
    let not_after = OffsetDateTime::now_utc() + time::Duration::days(300);
    r.app.put_push_cert(&topic, "CERT-PEM", "KEY-PEM", not_after).await.unwrap();
    let stored: Vec<u8> = sqlx::query_scalar("SELECT key_sealed FROM push_certs WHERE topic = $1").bind(&topic).fetch_one(&r.pool).await.unwrap();
    assert_eq!(stored, b"sealed:KEY-PEM");
    assert!(!String::from_utf8_lossy(&stored).eq("KEY-PEM"));
    let info = r.app.get_push_cert(Some(&topic)).await.unwrap();
    assert_eq!((info.cert_pem.as_str(), info.topic.as_str()), ("CERT-PEM", topic.as_str()));
    let source = StoredPushCertSource::new(r.pool.clone(), Arc::new(PlainSealer));
    let id = source.identity(&topic).await.unwrap();
    assert_eq!((id.cert_pem.as_str(), id.key_pem.as_str()), ("CERT-PEM", "KEY-PEM"));
    assert!(source.identity("no.such.topic").await.is_none());
    r.app.delete_push_cert(&topic).await.unwrap();
    assert!(matches!(r.app.delete_push_cert(&topic).await, Err(AppError::NotFound(_))));
    assert!(matches!(r.app.get_push_cert(Some(&topic)).await, Err(AppError::NotFound(_))));
    assert!(source.identity(&topic).await.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn events_can_be_read_back_in_order() {
    let r = rig().await;
    let d = uniq("feed");
    enroll(&r, &d).await;
    let shard = fc_domain::event::shard_of(&eid(&d));
    // The reader only sees transactions older than every running one, so wait for it to catch up.
    let mut mine = Vec::new();
    for _ in 0..50 {
        let mut after = None;
        mine.clear();
        loop {
            let page = r.app.read_events(shard, after, 500, &[EventKind::Authenticate, EventKind::TokenUpdate]).await.unwrap();
            let Some(last) = page.last() else { break };
            after = Some(last.cursor());
            mine.extend(page.into_iter().filter(|e| e.enrollment_id.0 == d));
        }
        if mine.len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(mine.iter().map(|e| e.kind).collect::<Vec<_>>(), [EventKind::Authenticate, EventKind::TokenUpdate]);
    assert!(matches!(r.app.read_events(64, None, 10, &[]).await, Err(AppError::Invalid(_))));
    let s = r.app.queue_summary(Some(Duration::from_secs(3600)), 5).await.unwrap();
    assert!(s.stale_ids.len() <= 5);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dead_database_is_unavailable() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_secs(2))
        .connect_lazy("postgres://nobody:nothing@127.0.0.1:1/none")
        .unwrap();
    let app = App::new(pool, Arc::new(FakePusher::default()), Arc::new(FakeClock(Mutex::new(OffsetDateTime::now_utc()))), Arc::new(PlainSealer), test_config());
    let c = cert(9);
    let a = app.check_in(&dev("x"), auth_msg(), b"", DeviceCert::sha(&c)).await;
    assert!(matches!(a, Err(AppError::Unavailable(_))), "{a:?}");
    let b = app.command_report(&dev("x"), report(ReportStatus::Idle, None), DeviceCert::sha(&c)).await;
    assert!(matches!(b, Err(AppError::Unavailable(_))), "{b:?}");
    let e = app.enqueue(cmd("q"), &[eid("x")], false, None).await;
    assert!(matches!(e, Err(AppError::Unavailable(_))), "{e:?}");
    assert!(matches!(app.get_enrollment(&eid("x")).await, Err(AppError::Unavailable(_))));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_report_without_a_command_is_invalid() {
    let r = rig().await;
    let d = uniq("inv");
    let c = enroll(&r, &d).await;
    let res = r.app.command_report(&dev(&d), report(ReportStatus::Acknowledged, None), DeviceCert::sha(&c)).await;
    assert!(matches!(res, Err(AppError::Invalid(_))));
    let res = r.app.check_in(&Identity::default(), CheckIn::CheckOut, b"", DeviceCert::sha(&c)).await;
    assert!(matches!(res, Err(AppError::Invalid(_))));
}

// ---------------------------------------------------------------------------------------------------------------
// Settings, notifications and certificate exceptions.
// ---------------------------------------------------------------------------------------------------------------

/// Polls `f` until it is true or `within` has passed.
async fn until<F, Fut>(within: Duration, mut f: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let end = Instant::now() + within;
    loop {
        if f().await {
            return true;
        }
        if Instant::now() > end {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn refused(app: &App, d: &str, c: &[u8; 32]) -> bool {
    matches!(app.command_report(&dev(d), report(ReportStatus::Idle, None), DeviceCert::sha(c)).await, Err(AppError::Unauthorized(_)))
}

async fn accepted(app: &App, d: &str, c: &[u8; 32]) -> bool {
    app.command_report(&dev(d), report(ReportStatus::Idle, None), DeviceCert::sha(c)).await.is_ok()
}

async fn listening(app: &App) {
    assert!(until(Duration::from_secs(10), || async { app.listener_status().connected }).await, "the listener did not connect: {:?}", app.listener_status());
}

const SOON: Duration = Duration::from_secs(2);

async fn set(app: &App, key: &str, value: serde_json::Value) {
    app.update_settings(&[(key.to_owned(), value)], "test").await.unwrap();
}

async fn exception_row(pool: &PgPool, d: &str, c: &[u8; 32]) -> Option<(i64, String, i32)> {
    sqlx::query_as("SELECT id, state, attempts FROM cert_exceptions WHERE enrollment_id = $1 AND cert_sha256 = $2")
        .bind(d)
        .bind(&c[..])
        .fetch_optional(pool)
        .await
        .unwrap()
}

async fn on_record(pool: &PgPool, d: &str, c: &[u8; 32]) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM cert_auth WHERE enrollment_id = $1 AND cert_sha256 = $2)").bind(d).bind(&c[..]).fetch_one(pool).await.unwrap()
}

/// An enrolled device that has no certificate on record, as one imported from another server would be.
async fn imported(r: &Rig, tag: &str) -> String {
    let d = uniq(tag);
    enroll(r, &d).await;
    sqlx::query("DELETE FROM cert_auth WHERE enrollment_id = $1").bind(&d).execute(&r.pool).await.unwrap();
    d
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_are_validated_stored_and_reset() {
    let r = exclusive().await;
    let all = r.app.list_settings("").await.unwrap();
    assert_eq!(all.len(), fc_app::settings::DEFINITIONS.len());
    assert!(all.iter().all(|s| s.is_default && s.updated_at.is_none() && s.value == s.default));
    let push = r.app.list_settings("push.").await.unwrap();
    assert!(!push.is_empty() && push.iter().all(|s| s.key.starts_with("push.")));
    let apns = push.iter().find(|s| s.key == "push.apns_url").unwrap();
    assert!(!apns.restart_required, "the APNs endpoint is live");
    assert!(r.app.list_settings("log.").await.unwrap()[0].restart_required);
    assert_eq!((apns.ty.as_str(), apns.value.clone()), ("string", json!("https://api.push.apple.com")));
    let dup = all.iter().find(|s| s.key == "auth.duplicate_certificates").unwrap();
    assert_eq!((dup.ty.as_str(), dup.allowed, dup.value.clone()), ("enum", &["refuse", "review", "allow"][..], json!("review")));

    let actor = uniq("alice");
    let after = r
        .app
        .update_settings(&[("push.batch".into(), json!(7)), ("auth.missing_certificate".into(), json!("allow"))], &actor)
        .await
        .unwrap();
    let batch = after.iter().find(|s| s.key == "push.batch").unwrap();
    assert_eq!((batch.value.clone(), batch.default.clone(), batch.is_default, batch.updated_by.as_str()), (json!(7), json!(500), false, actor.as_str()));
    assert!(batch.updated_at.is_some());
    assert_eq!(r.app.settings().push_batch, 7, "this instance uses it at once");
    assert_eq!(r.app.setting("push.batch"), Some(json!(7)));
    assert_eq!(r.app.setting("auth.missing_certificate"), Some(json!("allow")));
    assert_eq!(r.app.setting("no.such"), None);

    // An event says who changed which keys.
    let evs: Vec<serde_json::Value> =
        sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'settings_changed' AND payload->>'actor' = $1").bind(&actor).fetch_all(&r.pool).await.unwrap();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0]["keys"], json!(["push.batch", "auth.missing_certificate"]));
    let enrollment: String = sqlx::query_scalar("SELECT enrollment_id FROM events WHERE kind = 'settings_changed' AND payload->>'actor' = $1").bind(&actor).fetch_one(&r.pool).await.unwrap();
    assert_eq!(enrollment, "");

    // Unknown key, bad value, and all or nothing.
    let unknown = r.app.update_settings(&[("nope.nothing".into(), json!(1))], "t").await;
    assert!(matches!(&unknown, Err(AppError::Invalid(m)) if m.contains("nope.nothing")), "{unknown:?}");
    let bad = r.app.update_settings(&[("push.batch".into(), json!(0))], "t").await;
    assert!(matches!(&bad, Err(AppError::Invalid(m)) if m.contains("push.batch") && m.contains("1 to 5000")), "{bad:?}");
    let mixed = r.app.update_settings(&[("push.batch".into(), json!(9)), ("push.max_attempts".into(), json!(0))], "t").await;
    assert!(matches!(&mixed, Err(AppError::Invalid(m)) if m.contains("push.max_attempts")), "{mixed:?}");
    assert_eq!(r.app.setting("push.batch"), Some(json!(7)), "one bad value changes none");
    let stored: serde_json::Value = sqlx::query_scalar("SELECT value FROM settings WHERE key = 'push.batch'").fetch_one(&r.pool).await.unwrap();
    assert_eq!(stored, json!(7));
    let twice = r.app.update_settings(&[("push.batch".into(), json!(1)), ("push.batch".into(), json!(2))], "t").await;
    assert!(matches!(twice, Err(AppError::Invalid(_))));
    let wrong_type = r.app.update_settings(&[("auth.duplicate_certificates".into(), json!(true))], "t").await;
    assert!(matches!(&wrong_type, Err(AppError::Invalid(m)) if m.contains("refuse, review, allow")), "{wrong_type:?}");
    let events_now: i64 = sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = 'settings_changed'").fetch_one(&r.pool).await.unwrap();
    assert!(r.app.update_settings(&[], "t").await.is_ok());
    let events_after: i64 = sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = 'settings_changed'").fetch_one(&r.pool).await.unwrap();
    assert_eq!(events_now, events_after, "a refused or empty update writes no event");

    // Reset.
    let after = r.app.reset_settings(&["push.batch".into()], &actor).await.unwrap();
    let batch = after.iter().find(|s| s.key == "push.batch").unwrap();
    assert_eq!((batch.value.clone(), batch.is_default), (json!(500), true));
    assert_eq!(r.app.settings().push_batch, 500);
    assert_eq!(r.app.settings().missing_certificate, fc_app::rules::CertPolicy::Allow, "the other one is still set");
    assert!(matches!(r.app.reset_settings(&["nope".into()], "t").await, Err(AppError::Invalid(_))));
    assert!(matches!(r.app.reset_settings(&[], "t").await, Err(AppError::Invalid(_))));
    r.app.reset_settings(&["push.batch".into()], &actor).await.unwrap(); // nothing stored: fine, and no event
    let resets: i64 = sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = 'settings_changed' AND payload->>'actor' = $1 AND payload->>'action' = 'reset'").bind(&actor).fetch_one(&r.pool).await.unwrap();
    assert_eq!(resets, 1);

    // The sweeper is off at zero.
    set(&r.app, "push.repush_after_seconds", json!(0)).await;
    assert_eq!(r.app.repush_round().await.unwrap(), None);
    sqlx::query("DELETE FROM settings").execute(&r.pool).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_settings_change_reaches_the_other_instances() {
    let r = exclusive().await;
    let b = instance(&r, test_config());
    let (la, lb) = (r.app.spawn_listener(), b.spawn_listener());
    listening(&r.app).await;
    listening(&b).await;
    assert_eq!(b.settings().push_batch, 500);

    set(&r.app, "push.batch", json!(11)).await;
    assert!(until(SOON, || async { b.settings().push_batch == 11 }).await, "B did not see the change");
    assert_eq!(b.setting("push.batch"), Some(json!(11)));
    r.app.reset_settings(&["push.batch".into()], "t").await.unwrap();
    assert!(until(SOON, || async { b.settings().push_batch == 500 }).await, "B did not see the reset");

    // A change that took effect while an instance was not listening is picked up when it connects.
    lb.shutdown().await;
    assert!(!b.listener_status().connected);
    set(&r.app, "push.max_attempts", json!(9)).await;
    assert_eq!(b.settings().push_max_attempts, 5);
    let lb = b.spawn_listener();
    assert!(until(Duration::from_secs(10), || async { b.settings().push_max_attempts == 9 }).await);
    listening(&b).await;

    // A policy changed on A governs B's next request.
    let d = imported(&r, "policy").await;
    let c = fresh_cert();
    assert!(refused(&b, &d, &c).await, "review: refused");
    set(&r.app, "auth.missing_certificate", json!("allow")).await;
    assert!(until(SOON, || async { accepted(&b, &d, &c).await }).await, "allow should take effect on B");
    la.shutdown().await;
    lb.shutdown().await;
    sqlx::query("DELETE FROM settings").execute(&r.pool).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_on_one_instance_is_felt_by_the_other_at_once() {
    let r = rig().await;
    let b = instance(&r, test_config()); // its ttl is a minute: only the notification can explain a quick refusal
    let (la, lb) = (r.app.spawn_listener(), b.spawn_listener());
    listening(&r.app).await;
    listening(&b).await;
    assert_eq!(r.app.listener_status().reconnects, 0);
    assert!(r.app.listener_status().last_error.is_none());

    // Forget.
    let d = uniq("rev-forget");
    let c = enroll(&r, &d).await;
    assert!(accepted(&r.app, &d, &c).await && accepted(&b, &d, &c).await);
    let t = Instant::now();
    r.app.forget_enrollment(&eid(&d)).await.unwrap();
    assert!(refused(&r.app, &d, &c).await, "the instance that forgot it refuses at once");
    assert!(until(SOON, || refused(&b, &d, &c)).await, "B kept accepting a forgotten device");
    assert!(t.elapsed() < SOON);

    // Check out.
    let d = uniq("rev-checkout");
    let c = enroll(&r, &d).await;
    assert!(accepted(&r.app, &d, &c).await && accepted(&b, &d, &c).await);
    r.app.check_in(&dev(&d), CheckIn::CheckOut, b"co", DeviceCert::sha(&c)).await.unwrap();
    assert!(until(SOON, || refused(&b, &d, &c)).await, "B kept accepting a device that checked out");
    assert!(refused(&r.app, &d, &c).await);
    // Enrolling again brings it back, on both.
    r.app.check_in(&dev(&d), auth_msg(), b"auth", DeviceCert::sha(&c)).await.unwrap();
    assert!(accepted(&r.app, &d, &c).await && accepted(&b, &d, &c).await);

    // A re-Authenticate with a different certificate that a person approved.
    let (d, x) = (uniq("rev-reauth"), uniq("rev-holder"));
    let (c_old, c_shared) = (enroll(&r, &d).await, enroll(&r, &x).await);
    assert!(accepted(&r.app, &d, &c_old).await && accepted(&b, &d, &c_old).await);
    let first = r.app.check_in(&dev(&d), auth_msg(), b"auth", DeviceCert::sha(&c_shared)).await;
    assert!(matches!(first, Err(AppError::Unauthorized(_))), "{first:?}: the certificate serves another device");
    assert!(accepted(&b, &d, &c_old).await, "a refused Authenticate changes nothing");
    let (id, state, _) = exception_row(&r.pool, &d, &c_shared).await.expect("the refusal is kept for review");
    assert_eq!(state, "pending");
    let (decided, unknown) = r.app.decide_cert_exceptions(DecideTarget::Ids(vec![id]), ExceptionDecision::Approve, "fine", "root").await.unwrap();
    assert_eq!((decided, unknown), (1, vec![]));
    r.app.check_in(&dev(&d), auth_msg(), b"auth", DeviceCert::sha(&c_shared)).await.unwrap();
    assert!(until(SOON, || refused(&b, &d, &c_old)).await, "B kept accepting the certificate the device replaced");
    assert!(refused(&r.app, &d, &c_old).await);
    assert!(accepted(&b, &d, &c_shared).await && accepted(&r.app, &d, &c_shared).await);
    assert!(accepted(&r.app, &x, &c_shared).await, "the other device keeps its certificate");

    la.shutdown().await;
    lb.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cache_is_used_only_while_the_listener_is_connected() {
    // It sends the notification that drops every instance's whole cache, which would also drop the entries other
    // tests are counting on, so nothing else runs meanwhile.
    let r = exclusive().await;
    let b = instance(&r, test_config());
    let d = uniq("cache");
    let c = enroll(&r, &d).await;

    // Not listening yet: nothing is cached, so changes made behind its back are seen at once.
    assert!(!b.listener_status().connected);
    assert!(accepted(&b, &d, &c).await);
    sqlx::query("DELETE FROM cert_auth WHERE enrollment_id = $1").bind(&d).execute(&r.pool).await.unwrap();
    assert!(refused(&b, &d, &c).await, "without a listener every request asks the database");
    r.app.check_in(&dev(&d), auth_msg(), b"", DeviceCert::sha(&c)).await.unwrap();

    // Listening: it is cached (the row is deleted behind its back, and a notification is what it waits for).
    let lb = b.spawn_listener();
    listening(&b).await;
    assert!(accepted(&b, &d, &c).await);
    sqlx::query("DELETE FROM cert_auth WHERE enrollment_id = $1").bind(&d).execute(&r.pool).await.unwrap();
    assert!(accepted(&b, &d, &c).await, "served from memory while the listener is up");
    sqlx::query("SELECT pg_notify('fleetcore_invalidate', $1)").bind(&d).execute(&r.pool).await.unwrap();
    assert!(until(SOON, || refused(&b, &d, &c)).await, "the notification drops the entry");
    r.app.check_in(&dev(&d), auth_msg(), b"", DeviceCert::sha(&c)).await.unwrap();

    // An empty notification drops everything. The Authenticate above announced itself too, and that notification may
    // still be on its way to B; if it arrived after the entry below was cached, it would drop the entry and the
    // "served from memory" check would see the database. Let it arrive first.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(accepted(&b, &d, &c).await);
    sqlx::query("DELETE FROM cert_auth WHERE enrollment_id = $1").bind(&d).execute(&r.pool).await.unwrap();
    assert!(accepted(&b, &d, &c).await);
    sqlx::query("SELECT pg_notify('fleetcore_invalidate', '')").execute(&r.pool).await.unwrap();
    assert!(until(SOON, || refused(&b, &d, &c)).await);
    r.app.check_in(&dev(&d), auth_msg(), b"", DeviceCert::sha(&c)).await.unwrap();

    // Stop B's listener: it does not serve from memory any more, and a revocation elsewhere is seen with no wait.
    assert!(accepted(&b, &d, &c).await);
    lb.shutdown().await;
    assert!(!b.listener_status().connected);
    sqlx::query("DELETE FROM cert_auth WHERE enrollment_id = $1").bind(&d).execute(&r.pool).await.unwrap();
    assert!(refused(&b, &d, &c).await, "a stopped listener means no cache");
    r.app.check_in(&dev(&d), auth_msg(), b"", DeviceCert::sha(&c)).await.unwrap();
    assert!(accepted(&b, &d, &c).await);
    r.app.forget_enrollment(&eid(&d)).await.unwrap();
    assert!(refused(&b, &d, &c).await, "forgotten through A while B's listener is stopped");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_listener_that_loses_its_connection_comes_back_with_an_empty_cache() {
    let r = rig().await;
    let name = uniq("fc-listener-test");
    let url = std::env::var("DATABASE_URL").unwrap();
    let opts = <sqlx::postgres::PgConnectOptions as std::str::FromStr>::from_str(&url).unwrap().application_name(&name);
    let pool = sqlx::postgres::PgPoolOptions::new().max_connections(10).connect_with(opts).await.unwrap();
    let c_app = App::new(pool, r.pusher.clone(), r.clock.clone(), Arc::new(PlainSealer), test_config());
    let lc = c_app.spawn_listener();
    listening(&c_app).await;
    let d = uniq("reconnect");
    let c = enroll(&r, &d).await;
    assert!(accepted(&c_app, &d, &c).await);
    assert_eq!(c_app.listener_status().reconnects, 0);

    // The server drops every connection of that instance, the listener's included.
    sqlx::query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = $1 AND pid <> pg_backend_pid()").bind(&name).execute(&r.pool).await.unwrap();
    assert!(
        until(Duration::from_secs(15), || async { let s = c_app.listener_status(); s.connected && s.reconnects >= 1 }).await,
        "the listener did not reconnect: {:?}",
        c_app.listener_status()
    );
    assert!(c_app.listener_status().last_error.is_some(), "the error is kept for the readiness endpoint");

    // Whatever it had cached before is gone: a change made while it was away is seen.
    sqlx::query("DELETE FROM cert_auth WHERE enrollment_id = $1").bind(&d).execute(&r.pool).await.unwrap();
    assert!(refused(&c_app, &d, &c).await);
    lc.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_ttl_still_bounds_a_cached_certificate() {
    let r = rig_with(|c| c.auth_cache_ttl = Duration::from_secs(3)).await;
    let l = r.app.spawn_listener();
    listening(&r.app).await;
    let d = uniq("ttl");
    let c = enroll(&r, &d).await;
    // Enrolling announced itself by notification; let that arrive before the entry is cached, or it drops the entry.
    tokio::time::sleep(Duration::from_millis(750)).await;
    assert!(accepted(&r.app, &d, &c).await);
    sqlx::query("DELETE FROM cert_auth WHERE enrollment_id = $1").bind(&d).execute(&r.pool).await.unwrap();
    assert!(accepted(&r.app, &d, &c).await, "within the ttl");
    tokio::time::sleep(Duration::from_millis(3500)).await;
    assert!(refused(&r.app, &d, &c).await, "after it, the database is asked again");
    l.shutdown().await;
}

/// The nine combinations of policy and decision, for one reason, through the whole stack.
async fn matrix(r: &Rig, key: &str, duplicate: bool) {
    for policy in ["refuse", "review", "allow"] {
        for decision in [None, Some(ExceptionDecision::Approve), Some(ExceptionDecision::Deny)] {
            let what = format!("{key}={policy} decision={decision:?}");
            // The device and its certificate, and a way to ask.
            let (dev_id, cert, holder);
            if duplicate {
                holder = uniq("mx-holder");
                cert = enroll(r, &holder).await;
                dev_id = uniq("mx-new");
            } else {
                holder = String::new();
                dev_id = imported(r, "mx-imp").await;
                cert = fresh_cert();
            }
            let ask = || async {
                if duplicate {
                    r.app.check_in(&dev(&dev_id), auth_msg(), b"auth", DeviceCert::sha(&cert)).await.map(|_| ())
                } else {
                    r.app.command_report(&dev(&dev_id), report(ReportStatus::Idle, None), DeviceCert::sha(&cert)).await.map(|_| ())
                }
            };
            if let Some(dec) = decision {
                // A person decides first: the request has to have been recorded, which only `review` does.
                set(&r.app, key, json!("review")).await;
                assert!(matches!(ask().await, Err(AppError::Unauthorized(_))), "{what}");
                let (id, _, _) = exception_row(&r.pool, &dev_id, &cert).await.unwrap_or_else(|| panic!("{what}: nothing recorded"));
                let (n, _) = r.app.decide_cert_exceptions(DecideTarget::Ids(vec![id]), dec, "matrix", "tester").await.unwrap();
                assert_eq!(n, 1, "{what}");
            }
            set(&r.app, key, json!(policy)).await;
            let before = exception_row(&r.pool, &dev_id, &cert).await;
            let res = ask().await;
            let after = exception_row(&r.pool, &dev_id, &cert).await;
            let let_in = matches!((policy, decision), ("allow", _) | ("review", Some(ExceptionDecision::Approve)));
            if let_in {
                assert!(res.is_ok(), "{what}: {res:?}");
                assert!(on_record(&r.pool, &dev_id, &cert).await, "{what}: the certificate must be put on record");
                if duplicate {
                    assert!(on_record(&r.pool, &holder, &cert).await, "{what}: the other device keeps it");
                }
                // Never asked again: even if the policy were strict now, the certificate is on record.
                set(&r.app, key, json!("refuse")).await;
                let again = if duplicate {
                    r.app.command_report(&dev(&dev_id), report(ReportStatus::Idle, None), DeviceCert::sha(&cert)).await.map(|_| ())
                } else {
                    ask().await
                };
                assert!(again.is_ok(), "{what}: {again:?}");
                assert_eq!(exception_row(&r.pool, &dev_id, &cert).await.map(|e| e.1), after.map(|e| e.1), "{what}");
            } else {
                assert!(matches!(res, Err(AppError::Unauthorized(_))), "{what}: {res:?}");
                assert!(!on_record(&r.pool, &dev_id, &cert).await, "{what}");
                match (policy, decision) {
                    ("review", None) => {
                        let row = after.unwrap_or_else(|| panic!("{what}: a refused request under review must be kept"));
                        assert_eq!((row.1.as_str(), row.2), ("pending", 1), "{what}");
                    }
                    ("review", Some(_)) => assert_eq!(before, after, "{what}: a decided exception is not touched"),
                    ("refuse", None) => assert!(after.is_none(), "{what}: refuse records nothing"),
                    _ => assert_eq!(before, after, "{what}"),
                }
                if duplicate {
                    // The refused Authenticate rolled back: the device was not created by trying.
                    assert!(matches!(r.app.get_enrollment(&eid(&dev_id)).await, Err(AppError::NotFound(_))), "{what}");
                }
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shared_certificate_follows_the_policy_and_the_decision() {
    let r = exclusive().await;
    matrix(&r, "auth.duplicate_certificates", true).await;
    sqlx::query("DELETE FROM settings").execute(&r.pool).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_without_a_certificate_on_record_follows_the_policy_and_the_decision() {
    let r = exclusive().await;
    matrix(&r, "auth.missing_certificate", false).await;
    sqlx::query("DELETE FROM settings").execute(&r.pool).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn exceptions_are_listed_and_decided_in_batches() {
    let r = exclusive().await;
    let mut devices = Vec::new();
    for i in 0..4 {
        let d = imported(&r, &format!("batch{i}")).await;
        let c = fresh_cert();
        assert!(refused(&r.app, &d, &c).await);
        devices.push((d, c));
    }
    let mut ids = Vec::new();
    for (d, c) in &devices {
        ids.push(exception_row(&r.pool, d, c).await.unwrap().0);
    }
    // The first sight is an event a product can alert on.
    let evs = events_of(&r.pool, &devices[0].0).await;
    let rec = evs.iter().find(|e| e.0 == "cert_exception").expect("a cert_exception event");
    assert_eq!(rec.1["action"], "recorded");
    assert_eq!((rec.1["id"].as_i64(), rec.1["reason"].as_str(), rec.1["conflicts"].clone()), (Some(ids[0]), Some("no_certificate_on_record"), json!([])));

    let pending = r.app.list_cert_exceptions(Some(CertExceptionState::Pending), 0, None).await.unwrap();
    assert!(ids.iter().all(|i| pending.iter().any(|e| e.id == *i)));
    let page = r.app.list_cert_exceptions(None, 2, Some(ids[0] - 1)).await.unwrap();
    assert_eq!(page.len(), 2);
    assert!(page[0].id < page[1].id);

    let nowhere = ids.iter().max().unwrap() + 1_000_000;
    let (decided, unknown) = r.app.decide_cert_exceptions(DecideTarget::Ids(vec![ids[0], ids[1], nowhere]), ExceptionDecision::Approve, "migrated", "alice").await.unwrap();
    assert_eq!((decided, unknown), (2, vec![nowhere]));
    let approved = r.app.list_cert_exceptions(Some(CertExceptionState::Approved), 1000, None).await.unwrap();
    let e0 = approved.iter().find(|e| e.id == ids[0]).unwrap();
    assert_eq!((e0.decided_by.as_str(), e0.note.as_str(), e0.enrollment_id.as_str()), ("alice", "migrated", devices[0].0.as_str()));
    assert!(e0.decided_at.is_some());
    assert_eq!(r.app.decide_cert_exceptions(DecideTarget::Ids(vec![ids[0]]), ExceptionDecision::Deny, "", "bob").await.unwrap(), (0, vec![]), "decided once");
    assert!(matches!(r.app.decide_cert_exceptions(DecideTarget::Ids(vec![]), ExceptionDecision::Deny, "", "bob").await, Err(AppError::Invalid(_))));

    // The decision event.
    let decided_events: Vec<serde_json::Value> = sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'cert_exception' AND payload->>'action' = 'decided' AND payload->>'actor' = 'alice'").fetch_all(&r.pool).await.unwrap();
    assert!(decided_events.iter().any(|p| p["decided"] == 2 && p["decision"] == "approved" && p["note"] == "migrated"));

    // Approved: the next attempt is accepted and put on record, and is not asked again.
    assert!(accepted(&r.app, &devices[0].0, &devices[0].1).await);
    assert!(on_record(&r.pool, &devices[0].0, &devices[0].1).await);
    assert!(refused(&r.app, &devices[2].0, &devices[2].1).await);

    let (n, unknown) = r.app.decide_cert_exceptions(DecideTarget::AllPending, ExceptionDecision::Deny, "bulk", "carol").await.unwrap();
    assert!(n >= 2 && unknown.is_empty());
    assert!(r.app.list_cert_exceptions(Some(CertExceptionState::Pending), 1000, None).await.unwrap().is_empty());
    for i in [2, 3] {
        let e = r.app.list_cert_exceptions(Some(CertExceptionState::Denied), 1000, Some(ids[i] - 1)).await.unwrap();
        assert_eq!((e[0].id, e[0].decided_by.as_str()), (ids[i], "carol"));
        assert!(refused(&r.app, &devices[i].0, &devices[i].1).await, "denied stays refused");
    }
    assert_eq!(r.app.decide_cert_exceptions(DecideTarget::AllPending, ExceptionDecision::Approve, "", "x").await.unwrap().0, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_in_a_loop_costs_one_row_and_one_write() {
    let r = rig().await;
    let d = imported(&r, "loop").await;
    let c = fresh_cert();
    let writes_before = r.app.cert_exception_writes();
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let (app, d) = (r.app.clone(), d.clone());
        tasks.push(tokio::spawn(async move {
            for _ in 0..100 {
                assert!(refused(&app, &d, &c).await);
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let row = exception_row(&r.pool, &d, &c).await.expect("recorded");
    assert_eq!((row.1.as_str(), row.2), ("pending", 1));
    assert_eq!(count(&r.pool, "SELECT count(*) FROM cert_exceptions WHERE enrollment_id = $1", &d).await, 1);
    let events = events_of(&r.pool, &d).await.into_iter().filter(|e| e.0 == "cert_exception").count();
    assert_eq!(events, 1, "one alert, not one per attempt");
    assert_eq!(r.app.cert_exception_writes() - writes_before, 1, "1 000 refused requests, one write");
    // A second instance has its own throttle but the statement is guarded too: still one row, and attempts do not move.
    let b = instance(&r, test_config());
    assert!(refused(&b, &d, &c).await);
    let row = exception_row(&r.pool, &d, &c).await.unwrap();
    assert_eq!(row.2, 1, "written less than a minute ago: not touched");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_certificate_for_a_device_with_certificates_is_not_an_exception() {
    let r = exclusive().await;
    set(&r.app, "auth.missing_certificate", json!("allow")).await;
    set(&r.app, "auth.duplicate_certificates", json!("allow")).await;
    let d = uniq("wrong");
    enroll(&r, &d).await;
    let other = fresh_cert();
    assert!(refused(&r.app, &d, &other).await, "even with both policies on allow");
    assert!(exception_row(&r.pool, &d, &other).await.is_none());
    sqlx::query("DELETE FROM settings").execute(&r.pool).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_push_is_counted_on_its_row_across_instances() {
    let cfg = || Config { push_max_attempts: 3, ..test_config() };
    let r = rig_with(|c| *c = cfg()).await;
    let b = instance(&r, cfg());
    let _g = PUSH_LOCK.lock().await;
    sqlx::query("DELETE FROM push_queue").execute(&r.pool).await.unwrap();
    let d = uniq("count");
    enroll(&r, &d).await;
    r.pusher.script(&eid(&d), vec![PushOutcome::Failed("1".into()), PushOutcome::Failed("2".into()), PushOutcome::Failed("3".into()), PushOutcome::Failed("4".into())]);
    r.app.push(&[eid(&d)]).await.unwrap();
    let due = || sqlx::query("UPDATE push_queue SET not_before = now() WHERE enrollment_id = $1").bind(&d).execute(&r.pool);
    // Instance A, then B, then A: no instance sees more than one failure of its own, yet the third attempt is the last.
    assert_eq!(r.app.push_round().await.unwrap().retrying, 1);
    due().await.unwrap();
    assert_eq!(b.push_round().await.unwrap().retrying, 1);
    due().await.unwrap();
    let last = r.app.push_round().await.unwrap();
    assert_eq!((last.dropped, last.retrying), (1, 0));
    assert_eq!(count(&r.pool, "SELECT count(*) FROM push_queue WHERE enrollment_id = $1", &d).await, 0);
    assert_eq!(r.pusher.calls().iter().filter(|c| c.0 == d).count(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_update_during_the_push_keeps_the_new_token_usable() {
    let r = rig().await;
    let _g = PUSH_LOCK.lock().await;
    sqlx::query("DELETE FROM push_queue").execute(&r.pool).await.unwrap();
    let d = uniq("tokenrace");
    let c = enroll(&r, &d).await; // token b"tok"
    r.pusher.script(&eid(&d), vec![PushOutcome::TokenInvalid]);
    let (app, dd) = (r.app.clone(), d.clone());
    let hook: Hook = Arc::new(move |_id| {
        let (app, d) = (app.clone(), dd.clone());
        Box::pin(async move {
            // APNs has said no to b"tok"; before the answer is settled the device sends a new token.
            app.check_in(&dev(&d), token_msg(b"tok-new", None), b"tu", DeviceCert::sha(&c)).await.unwrap();
        })
    });
    *r.pusher.during.lock().unwrap() = Some(hook);
    r.app.push(&[eid(&d)]).await.unwrap();
    let round = r.app.push_round().await.unwrap();
    *r.pusher.during.lock().unwrap() = None;
    assert_eq!((round.invalid, round.retrying), (0, 1), "{round:?}");
    let e = r.app.get_enrollment(&eid(&d)).await.unwrap();
    assert!(!e.push_invalid, "the new token must not be marked");
    assert_eq!(e.push_token.as_deref(), Some(&b"tok-new"[..]));
    // The wake-up that went to the dead token is tried again at once, with the new one.
    let again = r.app.push_round().await.unwrap();
    assert_eq!((again.sent, again.retrying), (1, 0));
    assert_eq!(r.pusher.tokens_of(&eid(&d)), vec![b"tok".to_vec(), b"tok-new".to_vec()]);
    // And a refusal of the token that is current does mark it.
    r.pusher.script(&eid(&d), vec![PushOutcome::TokenInvalid]);
    r.app.push(&[eid(&d)]).await.unwrap();
    assert_eq!(r.app.push_round().await.unwrap().invalid, 1);
    assert!(r.app.get_enrollment(&eid(&d)).await.unwrap().push_invalid);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sweeper_wakes_devices_with_old_pending_commands_in_batches_under_a_lease() {
    let r = rig_with(|c| {
        c.push_batch = 3;
        c.holder_id = uniq("sweeper-a");
    })
    .await;
    let other = instance(&r, Config { holder_id: uniq("sweeper-b"), ..test_config() });
    let _g = PUSH_LOCK.lock().await;
    sqlx::query("DELETE FROM push_queue").execute(&r.pool).await.unwrap();
    sqlx::query("DELETE FROM leases WHERE name = 'repush'").execute(&r.pool).await.unwrap();

    let pre = uniq("sw");
    let mut stale = Vec::new();
    for i in 0..7 {
        let d = format!("{pre}-stale-{i}");
        enroll(&r, &d).await;
        r.app.enqueue(cmd(&uniq("c")), &[eid(&d)], true, None).await.unwrap();
        stale.push(d);
    }
    let (recent, invalid, queued, disabled) = (format!("{pre}-recent"), format!("{pre}-invalid"), format!("{pre}-queued"), format!("{pre}-disabled"));
    for d in [&recent, &invalid, &queued, &disabled] {
        enroll(&r, d).await;
        r.app.enqueue(cmd(&uniq("c")), &[eid(d)], true, None).await.unwrap();
    }
    let old: Vec<&str> = stale.iter().map(String::as_str).chain([invalid.as_str(), queued.as_str(), disabled.as_str()]).collect();
    sqlx::query("UPDATE command_queue SET queued_at = now() - interval '2 hours' WHERE enrollment_id = ANY($1)").bind(old).execute(&r.pool).await.unwrap();
    sqlx::query("UPDATE enrollments SET push_invalid = true WHERE id = $1").bind(&invalid).execute(&r.pool).await.unwrap();
    sqlx::query("UPDATE enrollments SET enabled = false WHERE id = $1").bind(&disabled).execute(&r.pool).await.unwrap();
    let later = OffsetDateTime::now_utc() + time::Duration::hours(1);
    fc_store::push::enqueue_push(&mut r.pool.acquire().await.unwrap(), &[eid(&queued)], later).await.unwrap();

    let rep = r.app.repush_round().await.unwrap().expect("this instance takes the lease");
    assert_eq!(rep.queued, 7, "{rep:?}");
    assert!(rep.batches >= 3, "batches of 3: {rep:?}");
    for d in &stale {
        assert_eq!(count(&r.pool, "SELECT count(*) FROM push_queue WHERE enrollment_id = $1", d).await, 1, "{d}");
    }
    for d in [&recent, &invalid, &disabled] {
        assert_eq!(count(&r.pool, "SELECT count(*) FROM push_queue WHERE enrollment_id = $1", d).await, 0, "{d}");
    }
    let spread: f64 = sqlx::query_scalar("SELECT max(extract(epoch FROM not_before - now()))::float8 FROM push_queue WHERE enrollment_id LIKE $1 AND enrollment_id <> $2")
        .bind(format!("{pre}-stale-%"))
        .bind(&queued)
        .fetch_one(&r.pool)
        .await
        .unwrap();
    assert!(spread < 7.0, "wake-ups are spread over a few seconds, not over minutes: {spread}");
    let kept: f64 = sqlx::query_scalar("SELECT extract(epoch FROM not_before - now())::float8 FROM push_queue WHERE enrollment_id = $1").bind(&queued).fetch_one(&r.pool).await.unwrap();
    assert!(kept > 3000.0, "a wake-up already queued is left as it is");

    // One instance sweeps at a time.
    assert_eq!(other.repush_round().await.unwrap(), None, "another instance holds the lease");
    assert_eq!(r.app.repush_round().await.unwrap().map(|r| r.queued), Some(0), "nothing new to queue");

    // The push worker then sends them.
    sqlx::query("UPDATE push_queue SET not_before = now() WHERE enrollment_id LIKE $1").bind(format!("{pre}-%")).execute(&r.pool).await.unwrap();
    let mut sent = 0;
    for _ in 0..5 {
        sent += r.app.push_round().await.unwrap().sent;
    }
    assert!(sent >= 8, "{sent}");
    let called: Vec<String> = r.pusher.calls().into_iter().map(|c| c.0).collect();
    assert!(stale.iter().all(|d| called.contains(d)));
    assert!(!called.contains(&recent) && !called.contains(&invalid) && !called.contains(&disabled));
    sqlx::query("DELETE FROM leases WHERE name = 'repush'").execute(&r.pool).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_request_keeps_the_certificate_subject() {
    let r = rig().await;
    let (first, second) = (uniq("subject-a"), uniq("subject-b"));
    let c = enroll(&r, &first).await;
    let res = r.app.check_in(&dev(&second), auth_msg(), b"", DeviceCert::with_subject(&c, "CN=shared identity")).await;
    assert!(matches!(res, Err(AppError::Unauthorized(_))), "{res:?}");
    let subject: String = sqlx::query_scalar("SELECT cert_subject FROM cert_exceptions WHERE enrollment_id = $1").bind(&second).fetch_one(&r.pool).await.unwrap();
    assert_eq!(subject, "CN=shared identity");
    // Without a subject the exception is still recorded, with an empty one.
    let third = uniq("subject-c");
    let _ = r.app.check_in(&dev(&third), auth_msg(), b"", DeviceCert::sha(&c)).await;
    let subject: String = sqlx::query_scalar("SELECT cert_subject FROM cert_exceptions WHERE enrollment_id = $1").bind(&third).fetch_one(&r.pool).await.unwrap();
    assert_eq!(subject, fc_app::CERT_SUBJECT_NOT_PROVIDED);
}

#[tokio::test(flavor = "multi_thread")]
async fn with_push_turned_off_wake_ups_stay_queued_until_it_is_turned_on() {
    let r = exclusive().await;
    let _g = PUSH_LOCK.lock().await;
    sqlx::query("DELETE FROM push_queue").execute(&r.pool).await.unwrap();
    let d = uniq("quiet");
    enroll(&r, &d).await;
    r.app.update_settings(&[("push.enabled".into(), json!(false))], "test").await.unwrap();
    assert!(!r.app.settings().push_enabled());
    assert_eq!(r.app.push(&[eid(&d)]).await.unwrap().accepted, 1);
    assert_eq!(r.app.push_round().await.unwrap().claimed, 0);
    assert!(r.pusher.calls().iter().all(|c| c.0 != d), "nothing was sent");
    assert_eq!(count(&r.pool, "SELECT count(*) FROM push_queue WHERE enrollment_id = $1", &d).await, 1, "the wake-up is still queued");
    r.app.reset_settings(&["push.enabled".into()], "test").await.unwrap();
    assert!(r.app.settings().push_enabled());
    let round = r.app.push_round().await.unwrap();
    assert_eq!((round.claimed, round.sent), (1, 1));
    assert_eq!(count(&r.pool, "SELECT count(*) FROM push_queue WHERE enrollment_id = $1", &d).await, 0);
}
