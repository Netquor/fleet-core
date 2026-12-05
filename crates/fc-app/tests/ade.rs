//! Apple Business use cases against Postgres with a fake Apple behind the port: the device sync (pages, cursor expiry,
//! the lease), profiles (unknown outcomes, default profile, throttling), tokens (key pair, file, expiry) and the
//! enrollment profile handed to a device. Needs `DATABASE_URL`.
//!
//! The tables and the lease names are shared by the whole database, so every test holds `SERIAL`.

use async_trait::async_trait;
use fc_app::ports::{
    AbAccount, AbAssignOutcome, AbOptions, AbProfileDefinition, AppleBusiness, AppleBusinessFactory, Authority, AuthorityFactory, CaSubject, Clock, IssuedCertificate, NewAuthority, NewTokenKeys, PushOutcome, Pusher,
    ScepFail, ScepRefusal, ScepRequest, SealError, Sealer, SystemClock, TokenFacts,
};
use fc_app::{AdeDeviceFilter, App, AppError, Config, SyncOutcome};
use fc_domain::ade::{AbError, AdeDevice, AdeOp, AdePage, AdeProfileSettings, AssignResult, DefineState, SyncState};
use fc_domain::{AdeRequest, EnrollmentId, IdentitySource, PushInfo};
use fc_store::PgPool;
use serde_json::json;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;
use tokio::sync::Notify;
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

// ---------------------------------------------------------------------------------------------------------------
// The fake outside world
// ---------------------------------------------------------------------------------------------------------------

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

/// A moment before which a test is never in a hurry.
fn when(secs: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000 + secs).unwrap()
}

/// One Apple Business account as the fake keeps it: the list, the change log and what was asked of it.
#[derive(Default)]
struct World {
    list: Vec<AdeDevice>,
    log: Vec<AdeDevice>,
    clock: i64,
    fail: VecDeque<AbError>,
    /// Fails the n-th call to fetch or sync (counting from 1) once.
    fail_at: Option<(u32, AbError)>,
    calls: u32,
    expire_next_sync: bool,
    defines: Vec<(String, String)>,
    define_results: VecDeque<Result<String, AbError>>,
    assigns: Vec<(String, Vec<String>)>,
    /// Serials answered `THROTTLED` once.
    throttle: HashSet<String>,
    not_accessible: HashSet<String>,
    removes: Vec<Vec<String>>,
    fetches: u32,
    syncs: u32,
    account_calls: u32,
    gate: Option<Arc<Gate>>,
}

/// Holds a fetch until the test lets it go.
#[derive(Default)]
struct Gate {
    entered: Notify,
    release: Notify,
}

impl World {
    fn device(&mut self, serial: &str, op: AdeOp) -> AdeDevice {
        self.clock += 1;
        AdeDevice { serial: serial.into(), model: Some("Mac14,2".into()), op: Some(op), op_date: Some(when(self.clock)), ..Default::default() }
    }

    fn add(&mut self, serial: &str) {
        let d = self.device(serial, AdeOp::Added);
        self.log.push(d.clone());
        self.list.push(AdeDevice { op: None, op_date: None, ..d });
    }

    fn add_with_profile(&mut self, serial: &str, uuid: &str) {
        self.add(serial);
        for d in self.list.iter_mut().chain(self.log.iter_mut()).filter(|d| d.serial == serial) {
            d.profile_uuid = Some(uuid.into());
            d.profile_status = Some("assigned".into());
        }
    }

    fn modify(&mut self, serial: &str, color: &str) {
        let mut d = self.device(serial, AdeOp::Modified);
        d.color = Some(color.into());
        self.log.push(d.clone());
        if let Some(l) = self.list.iter_mut().find(|l| l.serial == serial) {
            l.color = Some(color.into());
        }
    }

    fn delete(&mut self, serial: &str) {
        let d = self.device(serial, AdeOp::Deleted);
        self.log.push(d);
        self.list.retain(|l| l.serial != serial);
    }

    /// What Apple does when a device list is too old to sync from: it forgets the log. The next fetch is the whole list.
    fn forget_history(&mut self) {
        self.expire_next_sync = true;
    }
}

struct FakeApple {
    world: Arc<Mutex<World>>,
}

#[async_trait]
impl AppleBusiness for FakeApple {
    async fn account(&self) -> Result<AbAccount, AbError> {
        let mut w = self.world.lock().unwrap();
        w.account_calls += 1;
        if let Some(e) = w.fail.pop_front() {
            return Err(e);
        }
        Ok(AbAccount { server_name: Some("Fake MDM".into()), org_name: Some("Example School".into()), org_type: Some("edu".into()), ..Default::default() })
    }

    async fn fetch(&self, cursor: Option<&str>, limit: u32) -> Result<AdePage, AbError> {
        let gate = {
            let mut w = self.world.lock().unwrap();
            w.fetches += 1;
            w.calls += 1;
            if let Some(e) = w.fail.pop_front() {
                return Err(e);
            }
            if w.fail_at.as_ref().is_some_and(|(n, _)| *n == w.calls) {
                return Err(w.fail_at.take().unwrap().1);
            }
            w.gate.clone()
        };
        if let Some(g) = gate {
            g.entered.notify_one();
            g.release.notified().await;
        }
        let w = self.world.lock().unwrap();
        let start = match cursor {
            None => 0,
            Some(c) if c.starts_with('s') => return Err(AbError::ExhaustedCursor),
            Some(c) => c.strip_prefix('f').and_then(|c| c.split(':').next()).and_then(|n| n.parse::<usize>().ok()).ok_or(AbError::InvalidCursor)?,
        };
        let end = (start + limit as usize).min(w.list.len());
        let more = end < w.list.len();
        let cursor = if more { format!("f{end}:{}", w.log.len()) } else { format!("s{}", w.log.len()) };
        Ok(AdePage { cursor, devices: w.list[start.min(end)..end].to_vec(), more_to_follow: more, ..Default::default() })
    }

    async fn sync(&self, cursor: &str, limit: u32) -> Result<AdePage, AbError> {
        let mut w = self.world.lock().unwrap();
        w.syncs += 1;
        if let Some(e) = w.fail.pop_front() {
            return Err(e);
        }
        if std::mem::take(&mut w.expire_next_sync) {
            return Err(AbError::ExpiredCursor);
        }
        let from = cursor.strip_prefix('s').and_then(|n| n.parse::<usize>().ok()).ok_or(AbError::InvalidCursor)?;
        let to = (from + limit as usize).min(w.log.len());
        Ok(AdePage { cursor: format!("s{to}"), devices: w.log[from.min(to)..to].to_vec(), more_to_follow: to < w.log.len(), ..Default::default() })
    }

    async fn define_profile(&self, p: &AbProfileDefinition<'_>) -> Result<String, AbError> {
        let mut w = self.world.lock().unwrap();
        w.defines.push((p.name.to_owned(), p.url.to_owned()));
        match w.define_results.pop_front() {
            Some(r) => r,
            None => Ok(format!("UUID-{}", w.defines.len())),
        }
    }

    async fn assign(&self, profile_uuid: &str, serials: &[String]) -> Result<AbAssignOutcome, AbError> {
        let mut w = self.world.lock().unwrap();
        if let Some(e) = w.fail.pop_front() {
            return Err(e);
        }
        assert!(serials.len() <= 1000, "Apple takes at most 1000 devices per call");
        w.assigns.push((profile_uuid.to_owned(), serials.to_vec()));
        let mut out = AbAssignOutcome::default();
        for s in serials {
            let r = if w.not_accessible.contains(s) {
                AssignResult::NotAccessible
            } else if w.throttle.remove(s) {
                out.retry_after_seconds = Some(1);
                AssignResult::Throttled
            } else {
                AssignResult::Success
            };
            out.results.push((s.clone(), r));
        }
        Ok(out)
    }

    async fn remove(&self, serials: &[String]) -> Result<AbAssignOutcome, AbError> {
        let mut w = self.world.lock().unwrap();
        w.removes.push(serials.to_vec());
        Ok(AbAssignOutcome { results: serials.iter().map(|s| (s.clone(), AssignResult::Success)).collect(), retry_after_seconds: None })
    }
}

/// The accounts by name, and the key pairs and token files the fake makes. A "token file" is `p7m|<hex cert>|<json>`; it
/// opens with the key pair whose certificate it names, and the JSON is the token (which account it is for, when it ends).
#[derive(Default)]
struct FakeFactory {
    worlds: Mutex<HashMap<String, Arc<Mutex<World>>>>,
    keys: AtomicUsize,
    opens: AtomicUsize,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl FakeFactory {
    fn world(&self, name: &str) -> Arc<Mutex<World>> {
        self.worlds.lock().unwrap().entry(name.to_owned()).or_default().clone()
    }

    fn file(cert_der: &[u8], account: &str, expires: OffsetDateTime) -> Vec<u8> {
        format!("p7m|{}|{}", hex(cert_der), json!({ "account": account, "expires": expires.unix_timestamp() })).into_bytes()
    }
}

impl AppleBusinessFactory for FakeFactory {
    fn generate_keys(&self, _cn: &str, _now: OffsetDateTime) -> Result<NewTokenKeys, String> {
        let n = self.keys.fetch_add(1, Ordering::SeqCst);
        Ok(NewTokenKeys { cert_der: format!("cert-{n}").into_bytes(), key_der: Zeroizing::new(format!("key-{n}").into_bytes()) })
    }

    fn decrypt_token(&self, cert_der: &[u8], key_der: &[u8], file: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let text = std::str::from_utf8(file).map_err(|_| "not text")?;
        let mut parts = text.splitn(3, '|');
        let (tag, cert, json) = (parts.next(), parts.next(), parts.next());
        if tag != Some("p7m") || cert != Some(hex(cert_der).as_str()) || !key_der.starts_with(b"key-") {
            return Err("not encrypted to this key".into());
        }
        Ok(Zeroizing::new(json.unwrap_or_default().as_bytes().to_vec()))
    }

    fn inspect_token(&self, decrypted: &[u8]) -> Result<TokenFacts, String> {
        let v: serde_json::Value = serde_json::from_slice(decrypted).map_err(|e| e.to_string())?;
        v["account"].as_str().ok_or("no account")?;
        Ok(TokenFacts { expires_at: v["expires"].as_i64().map(|t| OffsetDateTime::from_unix_timestamp(t).unwrap()) })
    }

    fn open(&self, decrypted: &[u8], _opts: &AbOptions) -> Result<Arc<dyn AppleBusiness>, AbError> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        let v: serde_json::Value = serde_json::from_slice(decrypted).map_err(|e| AbError::Other(e.to_string()))?;
        Ok(Arc::new(FakeApple { world: self.world(v["account"].as_str().unwrap_or_default()) }))
    }
}

// A minimal authority: enrolling needs its fingerprint and nothing else (SCEP is exercised end to end elsewhere).
struct FakeAuthorityFactory;

impl AuthorityFactory for FakeAuthorityFactory {
    fn generate(&self, _s: &CaSubject, _now: OffsetDateTime) -> Result<NewAuthority, String> {
        Ok(NewAuthority { cert_der: b"ca-cert".to_vec(), key_der: Zeroizing::new(b"ca-key".to_vec()) })
    }
    fn open(&self, cert_der: &[u8], _key: &[u8]) -> Result<Arc<dyn Authority>, String> {
        Ok(Arc::new(FakeAuthority(cert_der.to_vec())))
    }
}

struct FakeAuthority(Vec<u8>);

impl Authority for FakeAuthority {
    fn certificate_der(&self) -> &[u8] {
        &self.0
    }
    fn subject(&self) -> String {
        "CN=Fake CA".into()
    }
    fn not_after(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc() + time::Duration::days(3650)
    }
    fn fingerprint_sha256(&self) -> [u8; 32] {
        [7; 32]
    }
    fn fingerprint_sha1(&self) -> Vec<u8> {
        vec![0xAB; 20]
    }
    fn scep_capabilities(&self) -> &'static str {
        ""
    }
    fn open_request(&self, _m: &[u8]) -> Result<ScepRequest, ScepRefusal> {
        Err(ScepRefusal { fail: ScepFail::BadRequest, reason: "not used here".into() })
    }
    fn refusal_reply(&self, _m: &[u8], _r: &ScepRefusal) -> Result<Vec<u8>, String> {
        Err("not used here".into())
    }
    fn failure_reply(&self, _r: &ScepRequest, _f: ScepFail) -> Result<Vec<u8>, String> {
        Err("not used here".into())
    }
    fn success_reply(&self, _r: &ScepRequest, _c: &IssuedCertificate) -> Result<Vec<u8>, String> {
        Err("not used here".into())
    }
    fn issue_for_csr(&self, _csr: &[u8], _d: u32, _n: OffsetDateTime) -> Result<IssuedCertificate, String> {
        Err("not used here".into())
    }
    fn issue(&self, _r: &ScepRequest, _d: u32, _n: OffsetDateTime) -> Result<IssuedCertificate, String> {
        Err("not used here".into())
    }
    fn issued_by_us(&self, _c: &[u8], _n: OffsetDateTime) -> Result<(), String> {
        Ok(())
    }
    fn sign(&self, content: &[u8]) -> Result<Vec<u8>, String> {
        Ok(content.to_vec())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The rig
// ---------------------------------------------------------------------------------------------------------------

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let pool = sqlx::postgres::PgPoolOptions::new().max_connections(40).connect(&url).await.unwrap();
    fc_store::migrate(&pool).await.unwrap();
    pool
}

fn app_on(pool: &PgPool, factory: &Arc<FakeFactory>, clock: Arc<dyn Clock>) -> App {
    let app = App::new(pool.clone(), Arc::new(NoPush), clock, Arc::new(PlainSealer), Config::default());
    app.set_apple_business(factory.clone());
    app.set_authority_factory(Arc::new(FakeAuthorityFactory));
    app
}

struct Rig {
    app: App,
    pool: PgPool,
    factory: Arc<FakeFactory>,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

async fn rig() -> Rig {
    count_statements();
    let guard = SERIAL.lock().await;
    let pool = pool().await;
    for sql in ["DELETE FROM ade_tokens", "DELETE FROM settings", "DELETE FROM leases WHERE name LIKE 'ade-%'", "DELETE FROM push_certs", "DELETE FROM authority"] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    fc_store::events::ensure_partitions(&mut pool.acquire().await.unwrap(), OffsetDateTime::now_utc(), 2).await.unwrap();
    let factory = Arc::new(FakeFactory::default());
    let app = app_on(&pool, &factory, Arc::new(SystemClock));
    app.reload_settings().await.unwrap();
    app.update_settings(&[("server.public_url".into(), json!("https://mdm.example.com")), ("ade.rate_limit_per_second".into(), json!(100))], "test").await.unwrap();
    Rig { app, pool, factory, _guard: guard }
}

impl Rig {
    async fn set(&self, key: &str, value: serde_json::Value) {
        self.app.update_settings(&[(key.to_owned(), value)], "test").await.unwrap();
    }

    /// A token with a server token stored for the fake account `account`, a year from expiring.
    async fn token(&self, name: &str, account: &str) -> (String, Arc<Mutex<World>>) {
        self.token_expiring(name, account, OffsetDateTime::now_utc() + time::Duration::days(365)).await
    }

    async fn token_expiring(&self, name: &str, account: &str, expires: OffsetDateTime) -> (String, Arc<Mutex<World>>) {
        let t = self.app.ade_create_token(name, "alice").await.unwrap();
        let file = FakeFactory::file(&t_cert(&self.app, &t.id).await, account, expires);
        self.app.ade_put_token(&t.id, &file, "alice").await.unwrap();
        (t.id, self.factory.world(account))
    }

    async fn sync(&self, id: &str) -> fc_app::SyncReport {
        match self.app.ade_sync_token(id, None).await.unwrap() {
            SyncOutcome::Ran(r) => r,
            SyncOutcome::Busy => panic!("the token is busy"),
        }
    }

    async fn count(&self, sql: &str, bind: &str) -> i64 {
        sqlx::query_scalar(sql).bind(bind).fetch_one(&self.pool).await.unwrap()
    }

    async fn events(&self, kind: &str, like: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = $1 AND enrollment_id LIKE $2").bind(kind).bind(format!("{like}%")).fetch_one(&self.pool).await.unwrap()
    }

    async fn profile(&self, token_id: &str, name: &str) -> fc_app::AdeProfile {
        self.app.ade_create_profile(token_id, name, AdeProfileSettings { is_supervised: Some(true), ..Default::default() }, "alice").await.unwrap()
    }

    async fn device(&self, token_id: &str, serial: &str) -> fc_app::AdeDeviceRow {
        self.app.ade_get_device(Some(token_id), serial).await.unwrap()
    }
}

async fn t_cert(app: &App, id: &str) -> Vec<u8> {
    app.ade_token_certificate(id, false).await.unwrap()
}

fn serials(prefix: &str, n: usize) -> Vec<String> {
    (0..n).map(|i| format!("{prefix}{i:05}")).collect()
}

// ---------------------------------------------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_is_a_key_pair_then_a_sealed_server_token() {
    let r = rig().await;
    let t = r.app.ade_create_token("  School district  ", "alice").await.unwrap();
    assert_eq!((t.name.as_str(), t.has_token, t.sync_state), ("School district", false, SyncState::Never));
    assert!(t.cert_der.starts_with(b"cert-"));
    // The key is stored sealed; the certificate is what Apple Business is given.
    let key: Vec<u8> = sqlx::query_scalar("SELECT key_sealed FROM ade_tokens WHERE id = $1").bind(&t.id).fetch_one(&r.pool).await.unwrap();
    assert!(key.starts_with(b"sealed:key-"));
    assert!(matches!(r.app.ade_create_token("School district", "alice").await, Err(AppError::Invalid(_))), "a name is unique");
    assert!(matches!(r.app.ade_create_token("  ", "alice").await, Err(AppError::Invalid(_))));
    // Nothing to sync before the file arrives.
    assert!(matches!(r.app.ade_sync_now(&t.id).await, Err(AppError::NotConfigured(_))));

    // A file for another key, or not a file, is refused with what to do.
    let other = FakeFactory::file(b"cert-other", "acct", OffsetDateTime::now_utc() + time::Duration::days(300));
    for bad in [other.as_slice(), b"garbage".as_slice()] {
        match r.app.ade_put_token(&t.id, bad, "alice").await {
            Err(AppError::Invalid(m)) => assert!(m.contains("encrypted to this token's certificate"), "{m}"),
            e => panic!("{e:?}"),
        }
    }
    // An expired token is not stored.
    let expired = FakeFactory::file(&t.cert_der, "acct", OffsetDateTime::now_utc() - time::Duration::days(1));
    assert!(matches!(r.app.ade_put_token(&t.id, &expired, "alice").await, Err(AppError::Invalid(m)) if m.contains("expired")));

    let expires = OffsetDateTime::now_utc() + time::Duration::days(300);
    let file = FakeFactory::file(&t.cert_der, "acct", expires);
    let t2 = r.app.ade_put_token(&t.id, &file, "alice").await.unwrap();
    assert!(t2.has_token);
    assert_eq!(t2.expires_at.unwrap().unix_timestamp(), expires.unix_timestamp());
    assert_eq!(t2.account.org_name.as_deref(), Some("Example School"), "the organization comes from Apple's account call");
    let sealed: Vec<u8> = sqlx::query_scalar("SELECT token_sealed FROM ade_tokens WHERE id = $1").bind(&t.id).fetch_one(&r.pool).await.unwrap();
    assert!(sealed.starts_with(b"sealed:"), "stored sealed");
    assert_eq!(r.events("ade_token_created", &t.id).await, 1);
    assert_eq!(r.events("ade_token_stored", &t.id).await, 1);
    // The event says who and when, never the token.
    let payload: serde_json::Value = sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'ade_token_stored' AND enrollment_id = $1").bind(&t.id).fetch_one(&r.pool).await.unwrap();
    assert_eq!(payload["actor"], "alice");
    assert!(!payload.to_string().contains("acct"));
    // It is due for a sync at once.
    assert!(r.app.ade_sync_now(&t.id).await.is_ok());

    // A second token of its own name.
    let second = r.app.ade_create_token("Other district", "alice").await.unwrap();
    let names: Vec<String> = r.app.ade_list_tokens().await.unwrap().into_iter().map(|t| t.name).collect();
    assert_eq!(names, ["Other district", "School district"]);

    // Rotation: a replacement key pair; a token encrypted to it makes it the token's key.
    let rotated = r.app.ade_rotate_token(&t.id, "alice").await.unwrap();
    let next = rotated.next_cert_der.clone().expect("a replacement certificate");
    assert_ne!(next, rotated.cert_der);
    assert_eq!(r.app.ade_token_certificate(&t.id, true).await.unwrap(), next);
    // A file for the old key still opens (the old key keeps working until the new token arrives).
    r.app.ade_put_token(&t.id, &file, "alice").await.unwrap();
    assert!(r.app.ade_get_token(&t.id).await.unwrap().next_cert_der.is_some(), "storing a token for the old key keeps the replacement waiting");
    let for_new = FakeFactory::file(&next, "acct", expires);
    let t3 = r.app.ade_put_token(&t.id, &for_new, "alice").await.unwrap();
    assert_eq!((t3.cert_der, t3.next_cert_der), (next, None));
    assert_eq!(second.sync_state, SyncState::Never);

    // Deleting takes the token with its profiles and devices.
    r.app.ade_delete_token(&second.id, "alice").await.unwrap();
    assert!(matches!(r.app.ade_get_token(&second.id).await, Err(AppError::NotFound(_))));
    assert_eq!(r.events("ade_token_deleted", &second.id).await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_near_its_expiry_is_announced_once_a_day_and_measured() {
    let r = rig().await;
    let (near, _) = r.token_expiring("Near", "near", OffsetDateTime::now_utc() + time::Duration::days(5)).await;
    let (far, _) = r.token_expiring("Far", "far", OffsetDateTime::now_utc() + time::Duration::days(300)).await;
    assert_eq!(r.app.ade_get_token(&near).await.unwrap().expiry, fc_domain::ade::Expiry::Expiring { days_left: 4 });
    assert_eq!(r.app.ade_expiry_round().await.unwrap(), ["Near"]);
    assert!(r.app.ade_expiry_round().await.unwrap().is_empty(), "once a day");
    assert_eq!(r.events("ade_token_expiring", &near).await, 1);
    assert_eq!(r.events("ade_token_expiring", &far).await, 0);
    let payload: serde_json::Value = sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'ade_token_expiring' AND enrollment_id = $1").bind(&near).fetch_one(&r.pool).await.unwrap();
    assert_eq!((payload["name"].as_str(), payload["days_left"].as_i64(), payload["expired"].as_bool()), (Some("Near"), Some(4), Some(false)));
    // The setting moves the window.
    r.set("ade.expiry_warning_days", json!(365)).await;
    sqlx::query("UPDATE ade_tokens SET expiry_notified_at = NULL").execute(&r.pool).await.unwrap();
    let mut names = r.app.ade_expiry_round().await.unwrap();
    names.sort();
    assert_eq!(names, ["Far", "Near"]);
    // The soonest expiry is a metric, read from the database.
    r.app.sample_metrics().await.unwrap();
    let text = r.app.render_metrics();
    let line = text.lines().find(|l| l.starts_with("fleetcore_ade_token_expiry_seconds ")).expect("the gauge");
    let secs: f64 = line.split(' ').nth(1).unwrap().parse().unwrap();
    assert!((4.0 * 86_400.0..5.0 * 86_400.0).contains(&secs), "{line}");
    assert!(text.contains("fleetcore_ade_tokens 2"), "{text}");
    assert!(text.contains("fleetcore_events_appended_total{kind=\"ade_token_expiring\"}"));
    // A token past its date is announced as expired.
    sqlx::query("UPDATE ade_tokens SET token_expires_at = now() - interval '1 hour', expiry_notified_at = NULL WHERE id = $1").bind(&near).execute(&r.pool).await.unwrap();
    assert!(r.app.ade_expiry_round().await.unwrap().contains(&"Near".to_owned()));
    let expired: serde_json::Value = sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'ade_token_expiring' AND enrollment_id = $1 ORDER BY seq DESC LIMIT 1").bind(&near).fetch_one(&r.pool).await.unwrap();
    assert_eq!(expired["expired"], true);
}

// ---------------------------------------------------------------------------------------------------------------
// The device sync
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_sync_fetches_every_page_and_later_ones_bring_the_changes() {
    let r = rig().await;
    r.set("ade.page_size", json!(1000)).await;
    let (id, world) = r.token("First", "first").await;
    let all = serials("FIRST", 2500);
    {
        let mut w = world.lock().unwrap();
        for s in &all {
            w.add(s);
        }
    }
    let report = r.sync(&id).await;
    assert_eq!((report.state, report.added, report.modified, report.deleted), (SyncState::Ok, 2500, 0, 0));
    assert_eq!(report.pages, 4, "three fetch pages and the sync that follows a finished fetch");
    assert_eq!(world.lock().unwrap().fetches, 3);
    assert_eq!(r.count("SELECT count(*) FROM ade_devices WHERE token_id = $1", &id).await, 2500);
    assert_eq!(r.events("ade_device_added", "FIRST").await, 2500);
    // Pages of the size the setting says.
    r.set("ade.page_size", json!(7)).await;
    {
        let mut w = world.lock().unwrap();
        w.modify("FIRST00001", "silver");
        w.delete("FIRST00002");
        w.add("FIRST90000");
    }
    let report = r.sync(&id).await;
    assert_eq!((report.added, report.modified, report.deleted), (1, 1, 1));
    assert_eq!(world.lock().unwrap().fetches, 4, "a run always begins by asking the fetch to continue; Apple says it is complete");
    assert_eq!(r.events("ade_device_modified", "FIRST").await, 1);
    assert_eq!(r.events("ade_device_deleted", "FIRST").await, 1);
    let row = r.device(&id, "FIRST00001").await;
    assert_eq!(row.device.color.as_deref(), Some("silver"));
    assert!(matches!(r.app.ade_get_device(Some(&id), "FIRST00002").await.map(|d| d.device.op), Ok(Some(AdeOp::Deleted))));
    let token = r.app.ade_get_token(&id).await.unwrap();
    assert_eq!((token.sync_state, token.last_sync_changes), (SyncState::Ok, 3));
    // Nothing new: nothing written, nothing said.
    let before = r.events("ade_device_modified", "FIRST").await;
    let quiet = r.sync(&id).await;
    assert_eq!((quiet.added, quiet.modified, quiet.deleted), (0, 0, 0));
    assert_eq!(r.events("ade_device_modified", "FIRST").await, before);
    // Case and spaces in a serial number do not make a second device.
    {
        let mut w = world.lock().unwrap();
        w.add(" first90000 ");
    }
    let again = r.sync(&id).await;
    assert_eq!(again.added, 0);
    assert_eq!(r.count("SELECT count(*) FROM ade_devices WHERE token_id = $1", &id).await, 2501);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expired_cursor_starts_over_and_forgets_what_apple_no_longer_lists() {
    let r = rig().await;
    let (id, world) = r.token("Expiry", "cursor").await;
    {
        let mut w = world.lock().unwrap();
        for s in serials("CUR", 30) {
            w.add(&s);
        }
    }
    r.sync(&id).await;
    let cursor_before: Option<String> = sqlx::query_scalar("SELECT cursor FROM ade_tokens WHERE id = $1").bind(&id).fetch_one(&r.pool).await.unwrap();
    assert!(cursor_before.as_deref().is_some_and(|c| c.starts_with('s')));
    // While nobody was syncing, a device left and Apple threw its history away.
    {
        let mut w = world.lock().unwrap();
        w.list.retain(|d| d.serial != "CUR00003");
        w.forget_history();
    }
    let report = r.sync(&id).await;
    assert_eq!(report.state, SyncState::Ok);
    assert_eq!(report.restarts, 1);
    assert_eq!((report.added, report.modified, report.deleted), (0, 0, 1), "everything came again, one device was missing from it and is gone");
    assert_eq!(r.events("ade_device_deleted", "CUR00003").await, 1);
    assert!(r.app.ade_get_device(Some(&id), "CUR00003").await.unwrap().device.op == Some(AdeOp::Deleted));
    let kept = r.app.ade_get_device(Some(&id), "CUR00004").await.unwrap();
    assert_eq!(kept.device.op, None, "a device delivered by a full fetch carries no operation");
    assert_eq!(r.events("ade_device_added", "CUR00004").await, 1, "and is not announced again");
    assert_eq!(r.events("ade_device_modified", "CUR00004").await, 0);
    assert_eq!(r.count("SELECT epoch FROM ade_tokens WHERE id = $1", &id).await, 1);
    assert_eq!(r.count("SELECT sweep_pending::int::int8 FROM ade_tokens WHERE id = $1", &id).await, 0);
    assert!(r.app.render_metrics().contains("fleetcore_ade_cursor_restarts_total 1"));
    // It goes on from where the new fetch ended.
    world.lock().unwrap().add("CUR99999");
    assert_eq!(r.sync(&id).await.added, 1);
    // An invalid cursor is given up on the same way.
    sqlx::query("UPDATE ade_tokens SET cursor = 'junk' WHERE id = $1").bind(&id).execute(&r.pool).await.unwrap();
    let report = r.sync(&id).await;
    assert_eq!((report.state, report.restarts), (SyncState::Ok, 1));
    assert_eq!(report.deleted, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sync_that_failed_part_way_resumes_from_the_cursor_of_its_last_page() {
    let r = rig().await;
    r.set("ade.page_size", json!(10)).await;
    let (id, world) = r.token("Resume", "resume").await;
    {
        let mut w = world.lock().unwrap();
        for s in serials("RES", 35) {
            w.add(&s);
        }
        // The third call to Apple fails: two pages are stored by then.
        w.fail_at = Some((3, AbError::Transient("the network went".into())));
    }
    let report = r.sync(&id).await;
    assert_eq!((report.state, report.pages, report.added), (SyncState::Unavailable, 2, 20), "{report:?}");
    assert_eq!(r.count("SELECT count(*) FROM ade_devices WHERE token_id = $1", &id).await, 20, "what was stored stays");
    let cursor: String = sqlx::query_scalar("SELECT cursor FROM ade_tokens WHERE id = $1").bind(&id).fetch_one(&r.pool).await.unwrap();
    assert_eq!(cursor, "f20:35", "the cursor of the last page that was stored");
    let t = r.app.ade_get_token(&id).await.unwrap();
    assert_eq!(t.sync_state, SyncState::Unavailable);
    assert!(t.sync_advice.contains("tried again"));
    // The next run goes on from there: no device is fetched twice, none is announced twice.
    let report = r.sync(&id).await;
    assert_eq!((report.state, report.added), (SyncState::Ok, 15));
    assert_eq!(r.count("SELECT count(*) FROM ade_devices WHERE token_id = $1", &id).await, 35);
    assert_eq!(r.events("ade_device_added", "RES").await, 35);
    // A stop asked for between pages ends the run cleanly, with what it has.
    let (id2, world2) = r.token("Stop", "stop").await;
    {
        let mut w = world2.lock().unwrap();
        for s in serials("STOP", 35) {
            w.add(&s);
        }
    }
    let (tx, rx) = tokio::sync::watch::channel(true);
    let SyncOutcome::Ran(report) = r.app.ade_sync_token(&id2, Some(&rx)).await.unwrap() else { panic!("busy") };
    drop(tx);
    assert!(report.stopped);
    assert_eq!(report.pages, 0);
    // It did not finish, so it neither succeeded nor failed; it is due again at once.
    assert_eq!(r.app.ade_get_token(&id2).await.unwrap().sync_state, SyncState::Never);
    let done = r.app.ade_round(None).await.unwrap();
    let (_, outcome) = done.iter().find(|(t, _)| *t == id2).expect("the stopped token is synced by the next round");
    assert!(matches!(outcome, SyncOutcome::Ran(rep) if rep.added == 35 && rep.state == SyncState::Ok));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_round_syncs_the_tokens_that_are_due_and_only_those() {
    let r = rig().await;
    let (a, wa) = r.token("Round A", "round-a").await;
    let (b, _) = r.token("Round B", "round-b").await;
    {
        let mut w = wa.lock().unwrap();
        for s in serials("ROUND", 3) {
            w.add(&s);
        }
    }
    let done = r.app.ade_round(None).await.unwrap();
    let mut ids: Vec<&String> = done.iter().map(|(i, _)| i).collect();
    ids.sort();
    let mut want = vec![&a, &b];
    want.sort();
    assert_eq!(ids, want, "a token with a new server token is due at once");
    let (_, first) = done.iter().find(|(i, _)| *i == a).unwrap();
    assert!(matches!(first, SyncOutcome::Ran(rep) if rep.added == 3 && rep.state == SyncState::Ok));
    assert!(r.app.ade_round(None).await.unwrap().is_empty(), "and not again before its interval");
    r.app.ade_sync_now(&a).await.unwrap();
    let again = r.app.ade_round(None).await.unwrap();
    assert_eq!(again.iter().map(|(i, _)| i.as_str()).collect::<Vec<_>>(), [a.as_str()], "unless asked to");
    // A shorter interval makes them due sooner.
    sqlx::query("UPDATE ade_tokens SET last_sync_started_at = now() - interval '20 minutes'").execute(&r.pool).await.unwrap();
    assert_eq!(r.app.ade_round(None).await.unwrap().len(), 2, "the default interval is 15 minutes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_state_of_a_refused_sync_says_what_to_do() {
    let r = rig().await;
    let (id, world) = r.token("Terms", "terms").await;
    world.lock().unwrap().add("TERMS1");
    world.lock().unwrap().fail.push_back(AbError::TermsNotSigned);
    let report = r.sync(&id).await;
    assert_eq!(report.state, SyncState::TermsNotSigned);
    let t = r.app.ade_get_token(&id).await.unwrap();
    assert_eq!(t.sync_state, SyncState::TermsNotSigned);
    assert!(t.sync_advice.contains("terms and conditions"), "{}", t.sync_advice);
    assert!(t.sync_message.contains("terms"), "{}", t.sync_message);
    assert!(!t.sync_message.to_lowercase().contains("unauthorized"));
    assert_eq!(r.events("ade_sync_state", &id).await, 1);
    let payload: serde_json::Value = sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'ade_sync_state' AND enrollment_id = $1").bind(&id).fetch_one(&r.pool).await.unwrap();
    assert_eq!((payload["state"].as_str(), payload["previous"].as_str()), (Some("terms_not_signed"), Some("never")));
    // The same refusal again is not news.
    world.lock().unwrap().fail.push_back(AbError::TermsNotSigned);
    r.sync(&id).await;
    assert_eq!(r.events("ade_sync_state", &id).await, 1);
    // A rejected token is told apart from the terms.
    world.lock().unwrap().fail.push_back(AbError::TokenRejected);
    assert_eq!(r.sync(&id).await.state, SyncState::TokenRejected);
    assert!(r.app.ade_get_token(&id).await.unwrap().sync_advice.contains("rejected the server token"));
    world.lock().unwrap().fail.push_back(AbError::AccessDenied);
    assert_eq!(r.sync(&id).await.state, SyncState::AccessDenied);
    // Apple down is not the operator's to fix.
    world.lock().unwrap().fail.push_back(AbError::Transient("503".into()));
    assert_eq!(r.sync(&id).await.state, SyncState::Unavailable);
    // And it recovers by itself.
    let report = r.sync(&id).await;
    assert_eq!((report.state, report.added), (SyncState::Ok, 1));
    assert_eq!(r.app.ade_get_token(&id).await.unwrap().sync_state, SyncState::Ok);
    let text = r.app.render_metrics();
    for outcome in ["terms_not_signed", "token_rejected", "access_denied", "unavailable", "ok"] {
        assert!(text.contains(&format!("fleetcore_ade_sync_runs_total{{outcome=\"{outcome}\"}}")), "{outcome}");
    }
    // Replacing the token starts the state over.
    let file = FakeFactory::file(&r.app.ade_token_certificate(&id, false).await.unwrap(), "terms", OffsetDateTime::now_utc() + time::Duration::days(300));
    assert_eq!(r.app.ade_put_token(&id, &file, "alice").await.unwrap().sync_state, SyncState::Never);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_one_instance_syncs_a_token_at_a_time() {
    let r = rig().await;
    let (id, world) = r.token("Lease", "lease").await;
    {
        let mut w = world.lock().unwrap();
        for s in serials("LEASE", 50) {
            w.add(&s);
        }
        w.gate = Some(Arc::new(Gate::default()));
    }
    let gate = world.lock().unwrap().gate.clone().unwrap();
    let other = app_on(&r.pool, &r.factory, Arc::new(SystemClock));
    other.reload_settings().await.unwrap();
    let first = {
        let (app, id) = (r.app.clone(), id.clone());
        tokio::spawn(async move { app.ade_sync_token(&id, None).await.unwrap() })
    };
    // The first instance is inside its first call to Apple, holding the lease.
    gate.entered.notified().await;
    assert_eq!(other.ade_sync_token(&id, None).await.unwrap(), SyncOutcome::Busy, "another instance leaves it alone");
    assert_eq!(r.app.ade_sync_token(&id, None).await.unwrap(), SyncOutcome::Busy, "so does a second sync in the same process");
    let holder: String = sqlx::query_scalar("SELECT holder FROM leases WHERE name = $1").bind(format!("ade-sync:{id}")).fetch_one(&r.pool).await.unwrap();
    assert_eq!(holder, r.app.config().holder_id);
    gate.release.notify_one();
    let SyncOutcome::Ran(report) = first.await.unwrap() else { panic!("the first sync ran") };
    assert_eq!(report.added, 50);
    // The lease is given back, so the other instance may sync it now.
    world.lock().unwrap().gate = None;
    assert!(matches!(other.ade_sync_token(&id, None).await.unwrap(), SyncOutcome::Ran(_)));
    assert_eq!(r.events("ade_device_added", "LEASE").await, 50, "each device was announced once");
    // A lease that was never given back (an instance that died) is taken over when it runs out.
    sqlx::query("INSERT INTO leases (name, holder, expires_at) VALUES ($1, 'dead', now() - interval '1 second') ON CONFLICT (name) DO UPDATE SET holder = 'dead', expires_at = now() - interval '1 second'")
        .bind(format!("ade-sync:{id}"))
        .execute(&r.pool)
        .await
        .unwrap();
    assert!(matches!(other.ade_sync_token(&id, None).await.unwrap(), SyncOutcome::Ran(_)));
    sqlx::query("INSERT INTO leases (name, holder, expires_at) VALUES ($1, 'alive', now() + interval '100 seconds') ON CONFLICT (name) DO UPDATE SET holder = 'alive', expires_at = now() + interval '100 seconds'")
        .bind(format!("ade-sync:{id}"))
        .execute(&r.pool)
        .await
        .unwrap();
    // (A lease further out than its ttl plus a minute is taken for a clock mistake; see `leases::try_acquire`.)
    assert_eq!(other.ade_sync_token(&id, None).await.unwrap(), SyncOutcome::Busy, "a lease someone holds is respected");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_instances_asking_at_once_write_each_device_once() {
    let r = rig().await;
    let (id, world) = r.token("Crowd", "crowd").await;
    {
        let mut w = world.lock().unwrap();
        for s in serials("CROWD", 300) {
            w.add(&s);
        }
    }
    let apps: Vec<App> = (0..6)
        .map(|_| app_on(&r.pool, &r.factory, Arc::new(SystemClock)))
        .collect();
    for a in &apps {
        a.reload_settings().await.unwrap();
    }
    let mut tasks = Vec::new();
    for a in apps {
        let id = id.clone();
        tasks.push(tokio::spawn(async move { a.ade_sync_token(&id, None).await.unwrap() }));
    }
    let mut ran = 0;
    for t in tasks {
        ran += usize::from(matches!(t.await.unwrap(), SyncOutcome::Ran(_)));
    }
    assert!(ran >= 1);
    assert_eq!(r.count("SELECT count(*) FROM ade_devices WHERE token_id = $1", &id).await, 300);
    assert_eq!(r.events("ade_device_added", "CROWD").await, 300, "an instance that ran after another found nothing new to say");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_costs_the_same_statements_whatever_its_size() {
    let r = rig().await;
    r.set("ade.page_size", json!(1000)).await;
    let (small, w_small) = r.token("Small", "small").await;
    let (big, w_big) = r.token("Big", "big").await;
    {
        let mut w = w_small.lock().unwrap();
        for s in serials("SMALL", 10) {
            w.add(&s);
        }
        let mut w = w_big.lock().unwrap();
        for s in serials("BIG", 1000) {
            w.add(&s);
        }
    }
    // Warm the pool so neither measurement pays for opening a connection.
    r.app.ade_list_tokens().await.unwrap();
    let before = STATEMENTS.load(Ordering::SeqCst);
    let a = r.sync(&small).await;
    let mid = STATEMENTS.load(Ordering::SeqCst);
    let b = r.sync(&big).await;
    let after = STATEMENTS.load(Ordering::SeqCst);
    assert_eq!((a.added, b.added), (10, 1000));
    let (cost_small, cost_big) = (mid - before, after - mid);
    assert_eq!(cost_small, cost_big, "ten devices and a thousand cost the same number of statements");
    assert!(cost_big <= 40, "a whole sync run of two pages is {cost_big} statements");
    assert_eq!(r.events("ade_device_added", "BIG").await, 1000);
    assert_eq!(r.count("SELECT count(*) FROM ade_devices WHERE token_id = $1", &big).await, 1000);
    // And the page itself, from the first call to Apple to the commit, is a handful.
    println!("statements for a sync run of a 1000-device page: {cost_big}");
}

// ---------------------------------------------------------------------------------------------------------------
// Profiles and assignment
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_profile_is_defined_with_the_address_devices_come_to_and_assigned_in_batches() {
    let r = rig().await;
    let (id, world) = r.token("Assign", "assign").await;
    {
        let mut w = world.lock().unwrap();
        for s in serials("ASG", 2300) {
            w.add(&s);
        }
    }
    r.sync(&id).await;
    let p = r.profile(&id, "Lab Macs").await;
    assert_eq!((p.define_state, p.apple_uuid.as_deref()), (DefineState::Defined, Some("UUID-1")));
    {
        let w = world.lock().unwrap();
        assert_eq!(w.defines, [("Lab Macs".to_owned(), format!("https://mdm.example.com/enroll/ade/{}", p.id))], "the device is sent to this server, to this profile");
    }
    assert_eq!(r.events("ade_profile_defined", &id).await, 1);
    // Several thousand serials go in calls of at most 1000, with a result for each; one Apple does not know is told so.
    let mut asked = serials("ASG", 2300);
    asked.push("NOSUCH1".into());
    asked.push("asg00000".into());
    let rows = r.app.ade_assign_profile(&p.id, &asked, "alice").await.unwrap();
    assert_eq!(rows.len(), 2301);
    assert_eq!(rows.iter().filter(|r| r.result == "success").count(), 2300);
    assert_eq!(rows.iter().find(|r| r.serial == "NOSUCH1").unwrap().result, "not_found");
    {
        let w = world.lock().unwrap();
        let sizes: Vec<usize> = w.assigns.iter().map(|(_, s)| s.len()).collect();
        assert_eq!(sizes, [1000, 1000, 300]);
        assert!(w.assigns.iter().all(|(uuid, _)| uuid == "UUID-1"));
        assert_eq!(w.defines.len(), 1, "defined once");
    }
    let d = r.device(&id, "ASG00042").await;
    assert_eq!((d.assign_state.as_str(), d.desired_profile_id.as_deref()), ("success", Some(p.id.as_str())));
    assert_eq!(r.events("ade_profiles_assigned", &id).await, 1);
    let payload: serde_json::Value = sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'ade_profiles_assigned' AND enrollment_id = $1").bind(&id).fetch_one(&r.pool).await.unwrap();
    assert_eq!((payload["results"]["success"].as_i64(), payload["results"]["not_found"].as_i64()), (Some(2300), Some(1)));
    // Not accessible is recorded as that.
    world.lock().unwrap().not_accessible.insert("ASG00001".into());
    let rows = r.app.ade_assign_profile(&p.id, &["ASG00001".into()], "alice").await.unwrap();
    assert_eq!(rows[0].result, "not_accessible");
    assert_eq!(r.device(&id, "ASG00001").await.assign_state, "not_accessible");
    // Removing clears what is wanted.
    let rows = r.app.ade_remove_profile(&id, &["ASG00002".into(), "ASG00003".into(), "NOSUCH1".into()], "alice").await.unwrap();
    assert_eq!(rows.iter().filter(|r| r.result == "removed").count(), 2);
    assert_eq!(r.device(&id, "ASG00002").await.desired_profile_id, None);
    assert_eq!(world.lock().unwrap().removes, [vec!["ASG00002".to_owned(), "ASG00003".into()]]);
    // A profile devices still want cannot be deleted.
    assert!(matches!(r.app.ade_delete_profile(&p.id).await, Err(AppError::Invalid(m)) if m.contains("still have this profile")));
    let all: Vec<String> = serials("ASG", 2300);
    r.app.ade_remove_profile(&id, &all, "alice").await.unwrap();
    r.app.ade_delete_profile(&p.id).await.unwrap();
    let text = r.app.render_metrics();
    assert!(text.contains("fleetcore_ade_assignments_total{outcome=\"success\"}") && text.contains("fleetcore_ade_assignments_total{outcome=\"removed\"}"));
    // Bounds on a request.
    assert!(matches!(r.app.ade_assign_profile(&p.id, &[], "a").await, Err(AppError::NotFound(_) | AppError::Invalid(_))));
    let q = r.profile(&id, "Again").await;
    assert!(matches!(r.app.ade_assign_profile(&q.id, &[], "a").await, Err(AppError::Invalid(_))));
    assert!(matches!(r.app.ade_assign_profile(&q.id, &["not a serial!".into()], "a").await, Err(AppError::Invalid(_))));
    let too_many: Vec<String> = (0..fc_app::MAX_SERIALS_PER_REQUEST + 1).map(|i| format!("X{i}")).collect();
    assert!(matches!(r.app.ade_assign_profile(&q.id, &too_many, "a").await, Err(AppError::Invalid(_))));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_default_profile_is_assigned_to_new_devices_that_have_none() {
    let r = rig().await;
    let (id, world) = r.token("Default", "default").await;
    let p = r.profile(&id, "Everyone").await;
    {
        let mut w = world.lock().unwrap();
        w.add("DEF00001");
        w.add("DEF00002");
        w.add_with_profile("DEF00003", "SOMEONE-ELSES");
    }
    // Off until the token asks for it.
    r.sync(&id).await;
    assert!(world.lock().unwrap().assigns.is_empty());
    r.app.ade_set_default_profile(&id, Some(&p.id), true).await.unwrap();
    world.lock().unwrap().add("DEF00004");
    r.sync(&id).await;
    {
        let w = world.lock().unwrap();
        assert_eq!(w.assigns.len(), 1);
        assert_eq!(w.assigns[0].1, ["DEF00004"], "only a device that is new to us and has no profile");
    }
    let d = r.device(&id, "DEF00004").await;
    assert_eq!((d.assign_state.as_str(), d.desired_profile_id.as_deref()), ("success", Some(p.id.as_str())));
    assert_eq!(r.device(&id, "DEF00001").await.desired_profile_id, None, "devices that were there before are not touched");
    // The master setting switches every token off.
    r.set("ade.auto_assign", json!(false)).await;
    world.lock().unwrap().add("DEF00005");
    r.sync(&id).await;
    assert_eq!(world.lock().unwrap().assigns.len(), 1);
    assert_eq!(r.device(&id, "DEF00005").await.desired_profile_id, None);
    r.set("ade.auto_assign", json!(true)).await;
    // A default of another token's profile is refused, and so is auto-assign without one.
    let (other, _) = r.token("Other", "default-other").await;
    assert!(matches!(r.app.ade_set_default_profile(&other, Some(&p.id), true).await, Err(AppError::Invalid(_))));
    assert!(matches!(r.app.ade_set_default_profile(&other, None, true).await, Err(AppError::Invalid(_))));
    // A profile that fails to define at Apple leaves its devices pending (not lost) until it can be.
    let (id2, world2) = r.token("Default 2", "default2").await;
    let p2 = r.profile(&id2, "Later").await;
    r.app.ade_set_default_profile(&id2, Some(&p2.id), true).await.unwrap();
    sqlx::query("UPDATE ade_profiles SET define_state = 'pending', apple_uuid = NULL WHERE id = $1").bind(&p2.id).execute(&r.pool).await.unwrap();
    world2.lock().unwrap().define_results.push_back(Err(AbError::Transient("down".into())));
    world2.lock().unwrap().add("DEFB0001");
    r.sync(&id2).await;
    assert_eq!(r.device(&id2, "DEFB0001").await.assign_state, "pending");
    assert!(world2.lock().unwrap().assigns.is_empty());
    r.sync(&id2).await;
    assert_eq!(r.device(&id2, "DEFB0001").await.assign_state, "success", "the next sync defines the profile and assigns");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_throttled_device_is_offered_again_when_apple_said_to() {
    let r = rig().await;
    let (id, world) = r.token("Throttle", "throttle").await;
    let p = r.profile(&id, "Throttled").await;
    {
        let mut w = world.lock().unwrap();
        w.add("THR00001");
        w.add("THR00002");
        w.throttle.insert("THR00002".into());
    }
    r.sync(&id).await;
    let rows = r.app.ade_assign_profile(&p.id, &["THR00001".into(), "THR00002".into()], "alice").await.unwrap();
    assert_eq!(rows.iter().find(|r| r.serial == "THR00002").unwrap().result, "throttled");
    let d = r.device(&id, "THR00002").await;
    assert_eq!(d.assign_state, "throttled");
    assert!(d.assign_retry_at.is_some(), "Apple's wait is recorded");
    // Not before its time.
    r.set("ade.sync_interval_seconds", json!(30)).await;
    r.sync(&id).await;
    assert_eq!(world.lock().unwrap().assigns.len(), 1);
    sqlx::query("UPDATE ade_devices SET assign_retry_at = now() - interval '1 second' WHERE token_id = $1").bind(&id).execute(&r.pool).await.unwrap();
    r.sync(&id).await;
    assert_eq!(world.lock().unwrap().assigns.len(), 2);
    assert_eq!(world.lock().unwrap().assigns[1].1, ["THR00002"], "only the throttled one");
    assert_eq!(r.device(&id, "THR00002").await.assign_state, "success");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_definition_of_unknown_outcome_is_recorded_and_reconciled_by_the_next_attempt() {
    let r = rig().await;
    let (id, world) = r.token("Unknown", "unknown").await;
    world.lock().unwrap().add("UNK00001");
    r.sync(&id).await;
    // The call timed out: Apple may or may not have made the profile.
    world.lock().unwrap().define_results.push_back(Err(AbError::OutcomeUnknown("the request timed out".into())));
    let p = r.profile(&id, "Maybe").await;
    assert_eq!(p.define_state, DefineState::Unknown, "recorded, not guessed");
    assert_eq!((p.apple_uuid.as_deref(), p.define_message.as_str()), (None, "the request timed out"));
    assert_eq!(world.lock().unwrap().defines.len(), 1);
    let payload: serde_json::Value = sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'ade_profile_defined' AND enrollment_id = $1").bind(&id).fetch_one(&r.pool).await.unwrap();
    assert_eq!((payload["outcome"].as_str(), payload["apple_uuid"].is_null()), (Some("unknown"), true));
    // Nothing is assigned with a profile that may not exist: the assignment says why.
    world.lock().unwrap().define_results.push_back(Err(AbError::OutcomeUnknown("timed out again".into())));
    match r.app.ade_assign_profile(&p.id, &["UNK00001".into()], "alice").await {
        Err(AppError::NotConfigured(m)) => assert!(m.contains("outcome of defining it with Apple is unknown"), "{m}"),
        e => panic!("{e:?}"),
    }
    assert!(world.lock().unwrap().assigns.is_empty());
    assert_eq!(world.lock().unwrap().defines.len(), 2, "each attempt defines again: nothing in Apple's API says whether the earlier one made a profile");
    // The attempt that gets through settles it, and the devices are assigned the uuid it returned.
    let rows = r.app.ade_assign_profile(&p.id, &["UNK00001".into()], "alice").await.unwrap();
    assert_eq!(rows[0].result, "success");
    let p = r.app.ade_get_profile(&p.id).await.unwrap();
    assert_eq!((p.define_state, p.apple_uuid.as_deref(), p.define_attempts), (DefineState::Defined, Some("UUID-3"), 3));
    assert_eq!(world.lock().unwrap().assigns[0].0, "UUID-3");
    let last: serde_json::Value = sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'ade_profile_defined' AND enrollment_id = $1 ORDER BY seq DESC LIMIT 1").bind(&id).fetch_one(&r.pool).await.unwrap();
    assert_eq!((last["previous_state"].as_str(), last["outcome"].as_str()), (Some("unknown"), Some("defined")));
    assert!(r.app.render_metrics().contains("fleetcore_ade_profile_defines_total{outcome=\"unknown\"} 2"));
    // Redefining on request does it again (with new settings: a new profile on Apple's side).
    world.lock().unwrap().define_results.clear();
    let again = r.app.ade_redefine_profile(&p.id, Some(AdeProfileSettings { is_supervised: Some(false), ..Default::default() }), "alice").await.unwrap();
    assert_eq!((again.define_state, again.apple_uuid.as_deref()), (DefineState::Defined, Some("UUID-4")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_profile_apple_refuses_is_not_kept() {
    let r = rig().await;
    let (id, world) = r.token("Refuse", "refuse").await;
    world.lock().unwrap().define_results.push_back(Err(AbError::Refused { code: Some("CONFIG_NAME_INVALID".into()), message: "HTTP 400".into() }));
    match r.app.ade_create_profile(&id, "Bad name", AdeProfileSettings::default(), "alice").await {
        Err(AppError::Invalid(m)) => assert!(m.contains("CONFIG_NAME_INVALID"), "{m}"),
        e => panic!("{e:?}"),
    }
    assert!(r.app.ade_list_profiles(Some(&id), 10, None).await.unwrap().is_empty(), "so the name can be used again");
    // A refusal that may pass keeps the profile, pending.
    world.lock().unwrap().define_results.push_back(Err(AbError::Transient("down".into())));
    let p = r.profile(&id, "Kept").await;
    assert_eq!(p.define_state, DefineState::Pending);
    let p = r.app.ade_redefine_profile(&p.id, None, "alice").await.unwrap();
    assert_eq!(p.define_state, DefineState::Defined);
    // Limits Apple states are checked before it is asked.
    assert!(matches!(r.app.ade_create_profile(&id, &"n".repeat(126), AdeProfileSettings::default(), "a").await, Err(AppError::Invalid(_))));
    r.app.ade_create_profile(&id, "Dup", AdeProfileSettings::default(), "a").await.unwrap();
    assert!(matches!(r.app.ade_create_profile(&id, "Dup", AdeProfileSettings::default(), "a").await, Err(AppError::Invalid(_))));
    // Without an address for devices a profile cannot be defined.
    r.set("server.public_url", json!("")).await;
    assert!(matches!(r.app.ade_create_profile(&id, "No address", AdeProfileSettings::default(), "a").await, Err(AppError::NotConfigured(_))));
}

// ---------------------------------------------------------------------------------------------------------------
// Reading devices
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_are_listed_by_token_status_and_serial_prefix() {
    let r = rig().await;
    let (a, wa) = r.token("A", "list-a").await;
    let (b, wb) = r.token("B", "list-b").await;
    {
        let mut w = wa.lock().unwrap();
        for s in ["LST1", "LST2", "LST3", "OTHER1"] {
            w.add(s);
        }
        w.add_with_profile("LST4", "P");
        wb.lock().unwrap().add("LST9");
    }
    r.sync(&a).await;
    r.sync(&b).await;
    let list = |token: Option<&'static str>, status: Option<&'static str>, prefix: Option<&'static str>| {
        let (app, a, b) = (r.app.clone(), a.clone(), b.clone());
        async move {
            let t = token.map(|t| if t == "a" { a } else { b });
            let f = AdeDeviceFilter { token_id: t.as_deref(), profile_status: status, serial_prefix: prefix, include_deleted: false };
            app.ade_list_devices(&f, 100, None).await.unwrap().into_iter().map(|d| d.device.serial).collect::<Vec<_>>()
        }
    };
    assert_eq!(list(Some("a"), None, Some("lst")).await, ["LST1", "LST2", "LST3", "LST4"], "a prefix does not care about case");
    assert_eq!(list(None, None, Some("LST")).await.len(), 5);
    assert_eq!(list(Some("a"), Some("assigned"), None).await, ["LST4"]);
    assert_eq!(list(Some("a"), Some("assigned"), Some("LST9")).await.len(), 0);
    assert_eq!(list(Some("b"), None, None).await, ["LST9"]);
    // One serial in two tokens needs the token named.
    wb.lock().unwrap().add("LST1");
    r.sync(&b).await;
    assert!(matches!(r.app.ade_get_device(None, "lst1").await, Err(AppError::Invalid(_))));
    assert_eq!(r.app.ade_get_device(Some(&b), "lst1").await.unwrap().device.serial, "LST1");
    assert!(matches!(r.app.ade_get_device(None, "NOPE").await, Err(AppError::NotFound(_))));
    // Pages.
    let f = AdeDeviceFilter { token_id: Some(&a), ..Default::default() };
    let page1 = r.app.ade_list_devices(&f, 2, None).await.unwrap();
    let last = page1.last().unwrap();
    let page2 = r.app.ade_list_devices(&f, 2, Some((&last.token_id, &last.device.serial))).await.unwrap();
    assert_eq!(page1.iter().chain(&page2).map(|d| d.device.serial.as_str()).collect::<Vec<_>>(), ["LST1", "LST2", "LST3", "LST4"]);
}

// ---------------------------------------------------------------------------------------------------------------
// The device in Setup Assistant
// ---------------------------------------------------------------------------------------------------------------

fn request(serial: &str) -> AdeRequest {
    AdeRequest { serial: serial.into(), udid: Some("UDID-1".into()), product: Some("Mac14,2".into()), version: Some("24A".into()), ..Default::default() }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_device_the_token_lists_is_handed_the_enrollment_profile() {
    let r = rig().await;
    r.app.ensure_authority().await.unwrap();
    r.app.put_push_cert("com.apple.mgmt.External.fake", "CERT", "KEY", OffsetDateTime::now_utc() + time::Duration::days(300)).await.unwrap();
    let (id, world) = r.token("Enroll", "enroll").await;
    world.lock().unwrap().add("ENR00001");
    r.sync(&id).await;
    let p = r.profile(&id, "Enroll profile").await;

    let h = r.app.ade_handout(&p.id, &request("enr00001")).await.unwrap();
    let IdentitySource::Scep(scep) = &h.profile.identity else { panic!("scep") };
    assert!(!scep.challenge.is_empty());
    assert!(h.profile.server_url.starts_with("https://mdm.example.com/mdm?"), "{}", h.profile.server_url);
    for url in [&h.profile.server_url, h.profile.check_in_url.as_ref().unwrap()] {
        for (k, v) in [("ade_token", id.as_str()), ("ade_profile", p.id.as_str()), ("ade_serial", "ENR00001")] {
            assert!(url.contains(&format!("{k}={v}")), "{url} lacks {k}");
        }
    }
    assert!(h.profile.sign_message && h.sign && h.link_id.is_none());
    assert_eq!(r.events("ade_enrollment_started", "ENR00001").await, 1);
    // The challenge is the device's alone and carries where it came from.
    let params: serde_json::Value = sqlx::query_scalar("SELECT params FROM scep_challenges WHERE link_id IS NULL AND params->>'ade_serial' = 'ENR00001'").fetch_one(&r.pool).await.unwrap();
    assert_eq!((params["ade_token"].as_str(), params["ade_profile"].as_str()), (Some(id.as_str()), Some(p.id.as_str())));
    // Two requests, two challenges.
    let h2 = r.app.ade_handout(&p.id, &request("ENR00001")).await.unwrap();
    let IdentitySource::Scep(scep2) = &h2.profile.identity else { panic!() };
    assert_ne!(scep.challenge, scep2.challenge);

    // A serial the token does not list is refused, and nothing is spent on it.
    let challenges = r.count("SELECT count(*) FROM scep_challenges WHERE params->>'ade_serial' = $1", "STRANGER1").await;
    assert!(matches!(r.app.ade_handout(&p.id, &request("STRANGER1")).await, Err(AppError::Unauthorized(_))));
    assert_eq!(r.count("SELECT count(*) FROM scep_challenges WHERE params->>'ade_serial' = $1", "STRANGER1").await, challenges);
    assert_eq!(r.events("ade_enrollment_started", "STRANGER1").await, 0);
    // A device Apple took away is not listed.
    world.lock().unwrap().delete("ENR00001");
    r.sync(&id).await;
    assert!(matches!(r.app.ade_handout(&p.id, &request("ENR00001")).await, Err(AppError::Unauthorized(_))));
    // The setting lets unknown serials through (the sync may be behind Apple).
    r.set("ade.unknown_serials", json!("allow")).await;
    let h3 = r.app.ade_handout(&p.id, &request("STRANGER1")).await.unwrap();
    assert!(h3.profile.server_url.contains("ade_serial=STRANGER1"));
    let payload: serde_json::Value = sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'ade_enrollment_started' AND enrollment_id = 'STRANGER1'").fetch_one(&r.pool).await.unwrap();
    assert_eq!(payload["listed"], false, "the event says the sync had not listed it");
    // Nonsense is refused whatever the setting says.
    assert!(matches!(r.app.ade_handout(&p.id, &request("")).await, Err(AppError::Invalid(_))));
    assert!(matches!(r.app.ade_handout(&p.id, &request("a/b")).await, Err(AppError::Invalid(_))));
    assert!(matches!(r.app.ade_handout("no-such-profile", &request("ENR00001")).await, Err(AppError::NotFound(_))));
    let text = r.app.render_metrics();
    assert!(text.contains("fleetcore_ade_enrollments_total{outcome=\"issued\"}") && text.contains("fleetcore_ade_enrollments_total{outcome=\"unknown_serial\"}"));
    // A server that cannot enroll anyone says so, and spends nothing.
    r.set("server.public_url", json!("")).await;
    assert!(matches!(r.app.ade_handout(&p.id, &request("ENR00001")).await, Err(AppError::NotConfigured(_))));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_apple_business_profile_can_choose_acme_and_the_grant_says_which_device_it_is_for() {
    let r = rig().await;
    r.app.ensure_authority().await.unwrap();
    r.app.put_push_cert("com.apple.mgmt.External.fake", "CERT", "KEY", OffsetDateTime::now_utc() + time::Duration::days(300)).await.unwrap();
    let (id, world) = r.token("Acme", "acme").await;
    world.lock().unwrap().add("ACM00001");
    r.sync(&id).await;
    let p = r.profile(&id, "Acme profile").await;
    assert_eq!(p.identity_source, None, "the setting decides until the profile says");
    // The profile chooses ACME.
    let p = r.app.ade_set_profile_identity(&p.id, Some(fc_domain::IdentityKind::Acme)).await.unwrap();
    assert_eq!(p.identity_source, Some(fc_domain::IdentityKind::Acme));
    let h = r.app.ade_handout(&p.id, &request("acm00001")).await.unwrap();
    let IdentitySource::Acme(a) = &h.profile.identity else { panic!("acme") };
    let grant = a.client_identifier.clone().expect("the grant rides as the ClientIdentifier");
    assert!(grant.len() >= 32 && a.directory_url == "https://mdm.example.com/acme/directory");
    assert!(a.hardware_bound && a.attest, "acme.attestation defaults to require");
    assert!(h.profile.server_url.contains("ade_serial=ACM00001"), "the parameters ride in the URLs as for SCEP: {}", h.profile.server_url);
    // No SCEP challenge was made for it; the grant is the device's alone and names the serial number the device must attest.
    assert_eq!(r.count("SELECT count(*) FROM scep_challenges WHERE params->>'ade_serial' = $1", "ACM00001").await, 0);
    let mut c = r.pool.acquire().await.unwrap();
    let g = fc_store::acme::take_grant(&mut c, &grant).await.unwrap().expect("the grant exists");
    assert_eq!(g.expected.serial.as_deref(), Some("ACM00001"));
    assert_eq!(g.expected.udid.as_deref(), Some("UDID-1"), "and the UDID Setup Assistant sent");
    assert_eq!((g.origin["source"].as_str(), g.origin["serial"].as_str(), g.origin["token_id"].as_str()), (Some("ade"), Some("ACM00001"), Some(id.as_str())));
    assert_eq!(g.params.get("ade_serial").map(String::as_str), Some("ACM00001"));
    assert!(fc_store::acme::take_grant(&mut c, &grant).await.unwrap().is_none(), "once");
    drop(c);

    // The setting is ACME and the profile says SCEP: the profile wins.
    r.set("enroll.identity_source", json!("acme")).await;
    let scep_profile = r.profile(&id, "Scep profile").await;
    let by_setting = r.app.ade_handout(&scep_profile.id, &request("ACM00001")).await.unwrap();
    assert!(matches!(by_setting.profile.identity, IdentitySource::Acme(_)), "no choice of its own: the setting");
    r.app.ade_set_profile_identity(&scep_profile.id, Some(fc_domain::IdentityKind::Scep)).await.unwrap();
    let by_profile = r.app.ade_handout(&scep_profile.id, &request("ACM00001")).await.unwrap();
    assert!(matches!(by_profile.profile.identity, IdentitySource::Scep(_)), "the profile's choice");
    r.app.ade_set_profile_identity(&scep_profile.id, None).await.unwrap();
    assert!(matches!(r.app.ade_handout(&scep_profile.id, &request("ACM00001")).await.unwrap().profile.identity, IdentitySource::Acme(_)), "back to the setting");
    assert!(matches!(r.app.ade_set_profile_identity("nope", None).await, Err(AppError::NotFound(_))));
    // acme.attestation off: the profile does not ask for attestation (the key stays hardware bound).
    r.set("acme.attestation", json!("off")).await;
    let off = r.app.ade_handout(&scep_profile.id, &request("ACM00001")).await.unwrap();
    let IdentitySource::Acme(a) = &off.profile.identity else { panic!() };
    assert!(a.hardware_bound && !a.attest);
}
