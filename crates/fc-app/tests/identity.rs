//! Enrollment links, the profile, SCEP decisions and the own-certificate rules, with a fake authority behind the
//! port: no cryptography here, so what is under test is what the use cases decide and spend. The real cryptography is
//! exercised end to end in the fleetcore crate. Needs `DATABASE_URL`.
//!
//! The authority is one row for the whole database, so every test holds `SERIAL`.

use async_trait::async_trait;
use fc_app::ports::{Authority, AuthorityFactory, CaSubject, Clock, IssuedCertificate, NewAuthority, PushOutcome, Pusher, ScepFail, ScepKind, ScepRefusal, ScepRequest, SealError, Sealer, SystemClock};
use fc_app::{App, AppError, CertFilter, Config, DeviceCert, LinkState, NewLink, RevokeTarget};
use fc_domain::{CheckIn, EnrollmentId, EnrollmentMode, Identity, IdentitySource, PushInfo, TokenUpdate};
use fc_store::PgPool;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use zeroize::Zeroizing;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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

// ---------------------------------------------------------------------------------------------------------------
// A fake authority. A "SCEP message" is JSON: {"kind": "enroll"|"renew", "tid", "challenge", "cn", "signer"}.
// A certificate is the text `cert-<n>-<cn>`; anything else (a self-signed one) is not ours.
// ---------------------------------------------------------------------------------------------------------------

#[derive(Default)]
struct Shared {
    generated: AtomicUsize,
    issued: AtomicUsize,
}

struct FakeFactory(Arc<Shared>);

impl AuthorityFactory for FakeFactory {
    fn generate(&self, _s: &CaSubject, _now: OffsetDateTime) -> Result<NewAuthority, String> {
        self.0.generated.fetch_add(1, Ordering::SeqCst);
        // Key generation is slow; the others must wait for it, not make their own.
        std::thread::sleep(Duration::from_millis(400));
        let n = uuid::Uuid::new_v4().to_string();
        Ok(NewAuthority { cert_der: format!("ca-cert-{n}").into_bytes(), key_der: Zeroizing::new(format!("ca-key-{n}").into_bytes()) })
    }

    fn open(&self, cert_der: &[u8], key_der: &[u8]) -> Result<Arc<dyn Authority>, String> {
        if !key_der.starts_with(b"ca-key-") {
            return Err("not a key".into());
        }
        Ok(Arc::new(FakeAuthority { cert: cert_der.to_vec(), shared: self.0.clone() }))
    }
}

struct FakeAuthority {
    cert: Vec<u8>,
    shared: Arc<Shared>,
}

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

impl Authority for FakeAuthority {
    fn certificate_der(&self) -> &[u8] {
        &self.cert
    }
    fn subject(&self) -> String {
        "CN=Fake CA".into()
    }
    fn not_after(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc() + time::Duration::days(3650)
    }
    fn fingerprint_sha256(&self) -> [u8; 32] {
        sha(&self.cert)
    }
    fn fingerprint_sha1(&self) -> Vec<u8> {
        vec![0xAB; 20]
    }
    fn scep_capabilities(&self) -> &'static str {
        "POSTPKIOperation\nRenewal"
    }
    fn open_request(&self, message: &[u8]) -> Result<ScepRequest, ScepRefusal> {
        let v: serde_json::Value = serde_json::from_slice(message).map_err(|e| ScepRefusal { fail: ScepFail::BadRequest, reason: e.to_string() })?;
        let s = |k: &str| v[k].as_str().map(str::to_owned);
        let signer = s("signer").unwrap_or_else(|| "selfsigned".into());
        Ok(ScepRequest {
            kind: if v["kind"] == "renew" { ScepKind::Renewal } else { ScepKind::Enrollment },
            transaction_id: s("tid").unwrap_or_else(|| "tid".into()),
            challenge: s("challenge"),
            common_name: s("cn"),
            subject: format!("CN={}", s("cn").unwrap_or_default()),
            csr_der: s("cn").unwrap_or_default().into_bytes(),
            signer_sha256: sha(signer.as_bytes()),
            signer_cert_der: signer.into_bytes(),
            opaque: Arc::new(()),
        })
    }
    fn refusal_reply(&self, _m: &[u8], _r: &ScepRefusal) -> Result<Vec<u8>, String> {
        Ok(b"REFUSED".to_vec())
    }
    fn failure_reply(&self, _req: &ScepRequest, fail: ScepFail) -> Result<Vec<u8>, String> {
        Ok(format!("FAIL:{fail:?}").into_bytes())
    }
    fn success_reply(&self, _req: &ScepRequest, cert: &IssuedCertificate) -> Result<Vec<u8>, String> {
        Ok([b"OK:".as_slice(), &cert.cert_der].concat())
    }
    fn issue(&self, req: &ScepRequest, valid_days: u32, now: OffsetDateTime) -> Result<IssuedCertificate, String> {
        let cn = String::from_utf8_lossy(&req.csr_der).into_owned();
        if cn == "cannot-issue" {
            return Err("this one never works".into());
        }
        let n = self.shared.issued.fetch_add(1, Ordering::SeqCst);
        let der = format!("cert-{}-{n}-{cn}", uuid::Uuid::new_v4().simple()).into_bytes();
        Ok(IssuedCertificate { sha256: sha(&der), serial_hex: format!("{:X}{}", n + 1, uuid::Uuid::new_v4().simple()).to_ascii_uppercase(), subject: format!("CN={cn}"), not_after: now + time::Duration::days(i64::from(valid_days)), cert_der: der })
    }
    fn issue_for_csr(&self, _csr: &[u8], _d: u32, _n: OffsetDateTime) -> Result<IssuedCertificate, String> {
        Err("not used here".into())
    }
    fn issued_by_us(&self, cert_der: &[u8], _now: OffsetDateTime) -> Result<(), String> {
        if cert_der.starts_with(b"cert-") {
            Ok(())
        } else {
            Err("not ours".into())
        }
    }
    fn sign(&self, content: &[u8]) -> Result<Vec<u8>, String> {
        Ok([b"SIGNED:".as_slice(), content].concat())
    }
}

// ---------------------------------------------------------------------------------------------------------------

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let pool = sqlx::postgres::PgPoolOptions::new().max_connections(40).connect(&url).await.unwrap();
    fc_store::migrate(&pool).await.unwrap();
    pool
}

fn app_on(pool: &PgPool, shared: &Arc<Shared>, clock: Arc<dyn Clock>) -> App {
    let app = App::new(pool.clone(), Arc::new(NoPush), clock, Arc::new(PlainSealer), Config::default());
    app.set_authority_factory(Arc::new(FakeFactory(shared.clone())));
    app
}

struct Rig {
    app: App,
    pool: PgPool,
    shared: Arc<Shared>,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

/// A clean slate: no authority, default settings, one push certificate, and an app with the authority created.
async fn rig() -> Rig {
    let guard = SERIAL.lock().await;
    let pool = pool().await;
    for sql in ["DELETE FROM authority", "DELETE FROM settings", "DELETE FROM push_certs", "DELETE FROM cert_exceptions"] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    let shared = Arc::new(Shared::default());
    let app = app_on(&pool, &shared, Arc::new(SystemClock));
    app.reload_settings().await.unwrap();
    app.ensure_authority().await.unwrap();
    app.put_push_cert("com.apple.mgmt.External.fake", "CERT", "KEY", OffsetDateTime::now_utc() + time::Duration::days(300)).await.unwrap();
    Rig { app, pool, shared, _guard: guard }
}

impl Rig {
    async fn set(&self, key: &str, value: serde_json::Value) {
        self.app.update_settings(&[(key.to_owned(), value)], "test").await.unwrap();
    }

    async fn public(&self) {
        self.set("server.public_url", json!("https://mdm.example.com")).await;
    }

    async fn mint(&self, max_uses: u32, params: &[(&str, &str)]) -> (fc_app::EnrollmentLink, String) {
        let n = NewLink {
            mode: EnrollmentMode::Device,
            params: params.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect(),
            expires_in: None,
            max_uses: Some(max_uses),
            note: String::new(),
            identity_source: None,
        };
        let m = self.app.mint_link(n, "alice").await.unwrap();
        (m.link, m.code)
    }

    /// The challenge of the profile a code hands out.
    async fn challenge_for(&self, code: &str) -> String {
        let h = self.app.handout_profile(Some(code)).await.unwrap();
        let IdentitySource::Scep(s) = h.profile.identity else { panic!("scep") };
        s.challenge
    }

    async fn scep(&self, msg: serde_json::Value) -> String {
        String::from_utf8_lossy(&self.app.scep_pki_operation(msg.to_string().into_bytes()).await.unwrap()).into_owned()
    }

    /// Enrolls through the code and returns the issued certificate's bytes.
    async fn enroll_cert(&self, code: &str, cn: &str) -> Vec<u8> {
        let challenge = self.challenge_for(code).await;
        let reply = self.scep(json!({"kind": "enroll", "tid": "t", "challenge": challenge, "cn": cn})).await;
        reply.strip_prefix("OK:").unwrap_or_else(|| panic!("{reply}")).as_bytes().to_vec()
    }

    async fn count(&self, sql: &str, bind: &str) -> i64 {
        sqlx::query_scalar(sql).bind(bind).fetch_one(&self.pool).await.unwrap()
    }
}

fn ident(udid: &str) -> Identity {
    Identity { udid: Some(udid.into()), ..Default::default() }
}

fn auth_msg() -> CheckIn {
    CheckIn::Authenticate { topic: "com.apple.mgmt.External.fake".into(), serial_number: None, model: None, os_version: None, device_name: None }
}

fn token_msg() -> CheckIn {
    CheckIn::TokenUpdate(TokenUpdate { topic: "com.apple.mgmt.External.fake".into(), token: vec![1; 32], push_magic: "m".into(), ..Default::default() })
}

async fn check_in(app: &App, udid: &str, msg: CheckIn, cert_der: &[u8], params: Option<&BTreeMap<String, String>>) -> Result<(), AppError> {
    let hash = sha(cert_der);
    let mut c = DeviceCert::sha(&hash).with_der(cert_der);
    if let Some(p) = params {
        c = c.with_params(p);
    }
    app.check_in(&ident(udid), msg, b"<plist/>", c).await.map(|_| ())
}

fn is_unauthorized(r: &Result<(), AppError>) -> bool {
    matches!(r, Err(AppError::Unauthorized(_)))
}

// ---------------------------------------------------------------------------------------------------------------
// The authority
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn instances_starting_together_create_exactly_one_authority() {
    let _g = SERIAL.lock().await;
    let pool = pool().await;
    for sql in ["DELETE FROM authority", "DELETE FROM settings"] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    let events_before: i64 = sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = 'authority_created'").fetch_one(&pool).await.unwrap();
    let shared = Arc::new(Shared::default());
    let apps: Vec<App> = (0..6).map(|_| app_on(&pool, &shared, Arc::new(SystemClock))).collect();
    let mut tasks = Vec::new();
    for a in &apps {
        let a = a.clone();
        tasks.push(tokio::spawn(async move {
            a.reload_settings().await.unwrap();
            assert!(!a.authority_ready());
            a.ensure_authority().await.unwrap();
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert_eq!(shared.generated.load(Ordering::SeqCst), 1, "one instance generated; the others waited and loaded");
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM authority").fetch_one(&pool).await.unwrap(), 1);
    let certs: Vec<Vec<u8>> = apps.iter().map(|a| a.authority_info().unwrap().cert_der).collect();
    assert!(certs.windows(2).all(|w| w[0] == w[1]), "every instance holds the same authority");
    let events_after: i64 = sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = 'authority_created'").fetch_one(&pool).await.unwrap();
    assert_eq!(events_after - events_before, 1, "one event");
    // The key is stored sealed.
    let sealed: Vec<u8> = sqlx::query_scalar("SELECT key_sealed FROM authority").fetch_one(&pool).await.unwrap();
    assert!(sealed.starts_with(b"sealed:ca-key-"));
    // A later start loads it and generates nothing.
    let later = app_on(&pool, &shared, Arc::new(SystemClock));
    later.reload_settings().await.unwrap();
    later.ensure_authority().await.unwrap();
    assert_eq!(shared.generated.load(Ordering::SeqCst), 1);
    sqlx::query("DELETE FROM authority").execute(&pool).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_authority_has_no_key_size_setting() {
    let _g = SERIAL.lock().await;
    let pool = pool().await;
    sqlx::query("DELETE FROM settings").execute(&pool).await.unwrap();
    let app = app_on(&pool, &Arc::new(Shared::default()), Arc::new(SystemClock));
    app.reload_settings().await.unwrap();
    let ca: Vec<String> = app.list_settings("ca.").await.unwrap().into_iter().map(|s| s.key.to_owned()).collect();
    assert_eq!(ca, ["ca.common_name", "ca.organization", "ca.device_cert_days"], "the names are settings; the key size is not");
    assert!(matches!(app.update_settings(&[("ca.key_bits".into(), json!(2048))], "t").await, Err(AppError::Invalid(_))));
}


#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_authority_is_reloaded_by_notification() {
    let r = rig().await;
    let other = app_on(&r.pool, &r.shared, Arc::new(SystemClock));
    other.reload_settings().await.unwrap();
    let bg = other.spawn_listener();
    let started = std::time::Instant::now();
    while !other.listener_status().connected {
        assert!(started.elapsed() < Duration::from_secs(10));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(other.authority_info().unwrap().cert_der, r.app.authority_info().unwrap().cert_der);
    let mut c = r.pool.acquire().await.unwrap();
    fc_store::authority::replace(&mut c, b"ca-cert-replacement", b"sealed:ca-key-replacement", "test").await.unwrap();
    drop(c);
    let started = std::time::Instant::now();
    while other.authority_info().unwrap().cert_der != b"ca-cert-replacement" {
        assert!(started.elapsed() < Duration::from_secs(5), "the instance did not reload the replaced authority");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    bg.shutdown().await;
    sqlx::query("DELETE FROM authority").execute(&r.pool).await.unwrap();
}

// ---------------------------------------------------------------------------------------------------------------
// Links and the profile
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_minted_code_is_shown_once_and_stored_as_a_hash() {
    let r = rig().await;
    r.public().await;
    let (link, code) = r.mint(1, &[("team", "ops")]).await;
    assert_eq!(code.len(), 64);
    assert_eq!((link.state, link.max_uses, link.uses, link.created_by.as_str()), (LinkState::Active, 1, 0, "alice"));
    let row: String = sqlx::query_scalar("SELECT to_jsonb(l)::text FROM enrollment_links l WHERE id = $1").bind(&link.id).fetch_one(&r.pool).await.unwrap();
    assert!(!row.contains(&code), "the table never holds the code");
    let events: i64 = r.count("SELECT count(*) FROM events WHERE kind = 'enrollment_link_minted' AND payload::text LIKE '%' || $1 || '%'", &link.id).await;
    assert_eq!(events, 1, "a mint writes an event naming the link");
    let leaked: i64 = r.count("SELECT count(*) FROM events WHERE payload::text LIKE '%' || $1 || '%'", &code).await;
    assert_eq!(leaked, 0, "no event ever holds the code");
    let m = r.app.mint_link(NewLink { mode: EnrollmentMode::Device, params: Default::default(), expires_in: None, max_uses: None, note: String::new(), identity_source: None }, "alice").await.unwrap();
    assert_eq!(m.enroll_url, Some(format!("https://mdm.example.com/enroll?code={}", m.code)));
    assert_eq!((m.link.max_uses, (m.link.expires_at - m.link.created_at).whole_seconds()), (1, 3600), "one use and one hour by default");
    // Bounds.
    for bad in [
        NewLink { mode: EnrollmentMode::Device, params: Default::default(), expires_in: Some(Duration::ZERO), max_uses: None, note: String::new(), identity_source: None },
        NewLink { mode: EnrollmentMode::Device, params: Default::default(), expires_in: Some(Duration::from_secs(31 * 86_400)), max_uses: None, note: String::new(), identity_source: None },
        NewLink { mode: EnrollmentMode::Device, params: Default::default(), expires_in: None, max_uses: Some(0), note: String::new(), identity_source: None },
        NewLink { mode: EnrollmentMode::UserEnrollment { managed_apple_id: " ".into() }, params: Default::default(), expires_in: None, max_uses: None, note: String::new(), identity_source: None },
    ] {
        assert!(matches!(r.app.mint_link(bad, "alice").await, Err(AppError::Invalid(_))));
    }
    let listed = r.app.list_links(Some(LinkState::Active), 1000, None).await.unwrap();
    assert!(listed.iter().any(|l| l.id == link.id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_profile_names_the_server_the_topic_the_authority_and_carries_the_parameters() {
    let r = rig().await;
    let (link, code) = r.mint(2, &[("team", "ops"), ("batch", "7 &x")]).await;
    // Not set up yet: a clear error, and the code is not spent.
    let e = r.app.handout_profile(Some(&code)).await.unwrap_err();
    assert!(matches!(&e, AppError::NotConfigured(m) if m.contains("server.public_url")), "{e:?}");
    r.public().await;
    r.set("enroll.organization", json!("Example Inc")).await;
    sqlx::query("DELETE FROM push_certs").execute(&r.pool).await.unwrap();
    let e = r.app.handout_profile(Some(&code)).await.unwrap_err();
    assert!(matches!(&e, AppError::NotConfigured(m) if m.contains("push certificate")), "{e:?}");
    assert_eq!(r.app.list_links(None, 1000, None).await.unwrap().iter().find(|l| l.id == link.id).unwrap().uses, 0, "a misconfigured server does not burn the code");
    r.app.put_push_cert("com.apple.mgmt.External.fake", "CERT", "KEY", OffsetDateTime::now_utc() + time::Duration::days(300)).await.unwrap();

    let h = r.app.handout_profile(Some(&code)).await.unwrap();
    let p = &h.profile;
    assert_eq!(h.link_id.as_deref(), Some(link.id.as_str()));
    assert!(h.sign, "profiles are signed by default");
    assert_eq!(p.topic, "com.apple.mgmt.External.fake");
    assert_eq!(p.server_url, "https://mdm.example.com/mdm?batch=7%20%26x&team=ops");
    assert_eq!(p.check_in_url.as_deref(), Some("https://mdm.example.com/checkin?batch=7%20%26x&team=ops"));
    assert_eq!(p.identifier, "com.example.mdm.enroll");
    assert_eq!(p.organization(), "Example Inc");
    assert!(p.sign_message, "the default certificate source is the signature");
    let IdentitySource::Scep(s) = &p.identity else { panic!("scep") };
    assert_eq!(s.url, "https://mdm.example.com/scep");
    assert_eq!(s.ca_fingerprint.as_deref(), Some([0xAB; 20].as_slice()));
    assert_eq!(s.subject_common_name, "%HardwareUUID%");
    assert_eq!(s.challenge.len(), 64);
    let second = r.app.handout_profile(Some(&code)).await.unwrap();
    let IdentitySource::Scep(s2) = &second.profile.identity else { panic!("scep") };
    assert_ne!(s.challenge, s2.challenge, "every copy has a challenge of its own");
    // Used up: the same answer as unknown.
    assert!(matches!(r.app.handout_profile(Some(&code)).await, Err(AppError::NotFound(_))));
    assert!(matches!(r.app.handout_profile(Some("never-minted")).await, Err(AppError::NotFound(_))));

    // Settings change the profile.
    r.set("enroll.profile_identifier", json!("com.corp.enroll")).await;
    r.set("enroll.sign_profiles", json!(false)).await;
    r.set("device.cert_source", json!("header")).await;
    let (_, code2) = r.mint(1, &[]).await;
    let h = r.app.handout_profile(Some(&code2)).await.unwrap();
    assert_eq!((h.profile.identifier.as_str(), h.sign, h.profile.sign_message), ("com.corp.enroll", false, false));
    assert_eq!(h.profile.server_url, "https://mdm.example.com/mdm", "no parameters, no query");
    assert_eq!(r.app.sign_profile(b"abc".to_vec()).await.unwrap(), b"SIGNED:abc");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expired_revoked_and_open_codes() {
    let r = rig().await;
    r.public().await;
    let short = r.app.mint_link(NewLink { mode: EnrollmentMode::Device, params: Default::default(), expires_in: Some(Duration::from_secs(1)), max_uses: None, note: String::new(), identity_source: None }, "a").await.unwrap();
    let (link, code) = r.mint(5, &[]).await;
    assert!(r.app.revoke_link(&link.id, "bob").await.unwrap());
    assert!(!r.app.revoke_link(&link.id, "bob").await.unwrap(), "repeatable");
    assert!(matches!(r.app.revoke_link("no-such", "bob").await, Err(AppError::NotFound(_))));
    assert!(matches!(r.app.handout_profile(Some(&code)).await, Err(AppError::NotFound(_))));
    assert_eq!(r.count("SELECT count(*) FROM events WHERE kind = 'enrollment_link_revoked' AND payload->>'link_id' = $1", &link.id).await, 1);
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert!(matches!(r.app.handout_profile(Some(&short.code)).await, Err(AppError::NotFound(_))), "expired");
    let states: Vec<LinkState> = r.app.list_links(None, 1000, None).await.unwrap().into_iter().filter(|l| l.id == link.id || l.id == short.link.id).map(|l| l.state).collect();
    assert!(states.contains(&LinkState::Revoked) && states.contains(&LinkState::Expired));

    // Open enrollment: only when the setting says so.
    assert!(matches!(r.app.handout_profile(None).await, Err(AppError::NotFound(_))));
    r.set("enroll.open", json!(true)).await;
    let h = r.app.handout_profile(None).await.unwrap();
    assert_eq!(h.link_id, None);
    // A challenge from an open enrollment works through SCEP like any other.
    let IdentitySource::Scep(s) = h.profile.identity else { panic!("scep") };
    assert!(r.scep(json!({"kind":"enroll","challenge": s.challenge,"cn":"open-device"})).await.starts_with("OK:"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_requests_for_the_last_use_of_a_code_do_not_both_get_a_profile() {
    let r = rig().await;
    r.public().await;
    let (link, code) = r.mint(1, &[]).await;
    let mut tasks = Vec::new();
    for _ in 0..12 {
        let (app, code) = (r.app.clone(), code.clone());
        tasks.push(tokio::spawn(async move { app.handout_profile(Some(&code)).await.is_ok() }));
    }
    let mut ok = 0;
    for t in tasks {
        ok += usize::from(t.await.unwrap());
    }
    assert_eq!(ok, 1);
    let l = r.app.list_links(None, 1000, None).await.unwrap().into_iter().find(|l| l.id == link.id).unwrap();
    assert_eq!((l.uses, l.state), (1, LinkState::UsedUp));
    assert_eq!(r.count("SELECT count(*) FROM scep_challenges WHERE link_id = $1", &link.id).await, 1, "one profile, one challenge");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mode_that_is_not_ready_gives_the_use_back() {
    let r = rig().await;
    r.public().await;
    let m = r
        .app
        .mint_link(NewLink { mode: EnrollmentMode::UserEnrollment { managed_apple_id: "a@example.com".into() }, params: Default::default(), expires_in: None, max_uses: Some(1), note: String::new(), identity_source: None }, "a")
        .await
        .unwrap();
    assert!(matches!(r.app.handout_profile(Some(&m.code)).await, Err(AppError::NotConfigured(_))));
    let l = r.app.list_links(None, 1000, None).await.unwrap().into_iter().find(|l| l.id == m.link.id).unwrap();
    assert_eq!(l.uses, 0);
}

// ---------------------------------------------------------------------------------------------------------------
// SCEP
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scep_issues_for_a_challenge_once_and_records_the_certificate() {
    let r = rig().await;
    r.public().await;
    let (link, code) = r.mint(1, &[("team", "ops")]).await;
    let challenge = r.challenge_for(&code).await;
    let reply = r.scep(json!({"kind":"enroll","tid":"t1","challenge": challenge,"cn":"DEV-1"})).await;
    let cert = reply.strip_prefix("OK:").expect(&reply).to_owned();
    let rec = r.app.list_certificates(&CertFilter { link_id: Some(&link.id), ..Default::default() }, 10, None).await.unwrap();
    assert_eq!(rec.len(), 1);
    assert_eq!((rec[0].common_name.as_str(), rec[0].sha256.as_slice()), ("DEV-1", sha(cert.as_bytes()).as_slice()));
    assert_eq!(rec[0].link_id.as_deref(), Some(link.id.as_str()));
    let issued_event: serde_json::Value =
        sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'certificate_issued' AND payload->>'serial' = $1").bind(&rec[0].serial).fetch_one(&r.pool).await.unwrap();
    assert_eq!(issued_event["params"]["team"], "ops", "the parameters given at mint ride on the issue event");
    assert!(!issued_event.to_string().contains(&challenge));
    // The challenge is spent.
    assert_eq!(r.scep(json!({"kind":"enroll","challenge": challenge,"cn":"DEV-1"})).await, "FAIL:BadRequest");
    // Refusals are failure replies, never errors.
    assert_eq!(r.scep(json!({"kind":"enroll","cn":"DEV-2"})).await, "FAIL:BadRequest", "no challenge");
    assert_eq!(r.scep(json!({"kind":"enroll","challenge":"nope","cn":"DEV-2"})).await, "FAIL:BadRequest");
    assert_eq!(r.app.scep_pki_operation(b"not json".to_vec()).await.unwrap(), b"REFUSED");
    assert_eq!(r.app.scep_capabilities().unwrap(), "POSTPKIOperation\nRenewal");
    assert_eq!(r.app.scep_ca_certificate().unwrap(), r.app.authority_info().unwrap().cert_der);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_devices_racing_for_one_challenge_one_wins() {
    let r = rig().await;
    r.public().await;
    for round in 0..3 {
        let (link, code) = r.mint(1, &[]).await;
        let challenge = r.challenge_for(&code).await;
        let mut tasks = Vec::new();
        for i in 0..10 {
            let (app, challenge) = (r.app.clone(), challenge.clone());
            tasks.push(tokio::spawn(async move {
                let m = json!({"kind":"enroll","challenge": challenge,"cn": format!("RACE-{round}-{i}")});
                String::from_utf8_lossy(&app.scep_pki_operation(m.to_string().into_bytes()).await.unwrap()).starts_with("OK:")
            }));
        }
        let mut won = 0;
        for t in tasks {
            won += usize::from(t.await.unwrap());
        }
        assert_eq!(won, 1, "round {round}");
        let n = r.app.list_certificates(&CertFilter { link_id: Some(&link.id), ..Default::default() }, 10, None).await.unwrap().len();
        assert_eq!(n, 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_certificate_that_cannot_be_made_does_not_spend_the_challenge() {
    let r = rig().await;
    r.public().await;
    let (_, code) = r.mint(1, &[]).await;
    let challenge = r.challenge_for(&code).await;
    assert_eq!(r.scep(json!({"kind":"enroll","challenge": challenge,"cn":"cannot-issue"})).await, "FAIL:BadRequest");
    assert!(r.scep(json!({"kind":"enroll","challenge": challenge,"cn":"fine"})).await.starts_with("OK:"), "the device may try again with the same challenge");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_code_takes_its_unused_challenges_with_it() {
    let r = rig().await;
    r.public().await;
    let (link, code) = r.mint(3, &[]).await;
    let challenge = r.challenge_for(&code).await;
    r.app.revoke_link(&link.id, "alice").await.unwrap();
    assert_eq!(r.scep(json!({"kind":"enroll","challenge": challenge,"cn":"late"})).await, "FAIL:BadRequest");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renewal_needs_no_challenge_but_a_certificate_of_ours_that_is_still_good() {
    let r = rig().await;
    r.public().await;
    let (link, code) = r.mint(1, &[]).await;
    let old = r.enroll_cert(&code, "REN-1").await;
    let old_s = String::from_utf8(old.clone()).unwrap();
    let renew = |signer: &str, cn: &str| json!({"kind":"renew","signer": signer,"cn": cn});

    let reply = r.scep(renew(&old_s, "REN-1")).await;
    let new_s = reply.strip_prefix("OK:").expect(&reply).to_owned();
    assert_ne!(new_s, old_s);
    let rec = r.app.list_certificates(&CertFilter { link_id: Some(&link.id), ..Default::default() }, 10, None).await.unwrap();
    assert_eq!(rec.len(), 2, "the renewal belongs to the same code");
    let renewed = rec.iter().find(|c| c.sha256 == sha(new_s.as_bytes())).unwrap();
    assert!(renewed.renewed_from.is_some());

    // Refusals.
    assert_eq!(r.scep(renew("selfsigned", "REN-1")).await, "FAIL:BadCertId", "a signer that is not on record");
    assert_eq!(r.scep(renew("cert-forged", "REN-1")).await, "FAIL:BadCertId", "ours by shape, not on record");
    assert_eq!(r.scep(renew(&old_s, "someone-else")).await, "FAIL:BadRequest", "a renewal keeps its name");
    r.app.revoke_certificates(RevokeTarget::Serial(&rec.iter().find(|c| c.sha256 == sha(old.as_slice())).unwrap().serial), "", "alice").await.unwrap();
    assert_eq!(r.scep(renew(&old_s, "REN-1")).await, "FAIL:BadCertId", "a revoked signer cannot renew");
    sqlx::query("UPDATE issued_certs SET not_after = now() - interval '1 day' WHERE sha256 = $1").bind(sha(new_s.as_bytes()).as_slice()).execute(&r.pool).await.unwrap();
    assert_eq!(r.scep(renew(&new_s, "REN-1")).await, "FAIL:BadTime", "an expired signer cannot renew");
}

// ---------------------------------------------------------------------------------------------------------------
// Only this authority's certificates
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authenticate_accepts_only_certificates_the_authority_issued() {
    let r = rig().await;
    r.public().await;
    let (link, code) = r.mint(2, &[("team", "ops")]).await;
    let run = uuid::Uuid::new_v4().simple().to_string();
    let udid = format!("OWN-{run}");

    // A self-signed certificate: refused, and nothing is recorded.
    let selfsigned = b"self-signed certificate".to_vec();
    assert!(is_unauthorized(&check_in(&r.app, &udid, auth_msg(), &selfsigned, None).await));
    assert_eq!(r.count("SELECT count(*) FROM enrollments WHERE id = $1", &udid).await, 0);
    assert_eq!(r.count("SELECT count(*) FROM events WHERE enrollment_id = $1", &udid).await, 0);
    assert_eq!(r.count("SELECT count(*) FROM cert_exceptions WHERE enrollment_id = $1", &udid).await, 0, "not even an exception is kept for it");
    // The edge not passing the certificate's bytes is the same refusal.
    let hash = sha(b"x");
    assert!(is_unauthorized(&r.app.check_in(&ident(&udid), auth_msg(), b"<plist/>", DeviceCert::sha(&hash)).await.map(|_| ())));
    // `authorize` (the other entry point) agrees.
    let who = ident(&udid).resolve().unwrap();
    assert!(r.app.authorize(&who, DeviceCert::sha(&sha(&selfsigned)).with_der(&selfsigned), true).await.is_err());

    // A certificate of ours that is not on record (made by hand) is refused too.
    let forged = b"cert-forged".to_vec();
    assert!(is_unauthorized(&check_in(&r.app, &udid, auth_msg(), &forged, None).await));

    // The real one: accepted, bound to the device, and the event says which code it came from.
    let cert = r.enroll_cert(&code, &udid).await;
    let mut params = BTreeMap::new();
    params.insert("team".to_owned(), "ops".to_owned());
    check_in(&r.app, &udid, auth_msg(), &cert, Some(&params)).await.unwrap();
    check_in(&r.app, &udid, token_msg(), &cert, Some(&params)).await.unwrap();
    let rec = r.app.list_certificates(&CertFilter { enrollment_id: Some(&udid), ..Default::default() }, 10, None).await.unwrap();
    assert_eq!(rec.len(), 1, "the certificate is bound to the device that authenticated with it");
    let p: serde_json::Value = sqlx::query_scalar("SELECT payload FROM events WHERE enrollment_id = $1 AND kind = 'authenticate'").bind(&udid).fetch_one(&r.pool).await.unwrap();
    assert_eq!((p["link_id"].as_str(), p["url_params"]["team"].as_str()), (Some(link.id.as_str()), Some("ops")));
    let t: serde_json::Value = sqlx::query_scalar("SELECT payload FROM events WHERE enrollment_id = $1 AND kind = 'token_update'").bind(&udid).fetch_one(&r.pool).await.unwrap();
    assert_eq!((t["first"].as_bool(), t["url_params"]["team"].as_str()), (Some(true), Some("ops")), "the parameters come back on the first token_update");

    // Another device cannot use the same certificate (the duplicate rules decide, and review keeps it).
    assert!(is_unauthorized(&check_in(&r.app, &format!("{udid}-clone"), auth_msg(), &cert, None).await));
    // It also holds after the device checked out: the certificate stays bound to the device it first served.
    check_in(&r.app, &udid, CheckIn::CheckOut, &cert, None).await.unwrap();
    assert!(is_unauthorized(&check_in(&r.app, &format!("{udid}-clone2"), auth_msg(), &cert, None).await), "bound to the first device even with no record in cert_auth");
    check_in(&r.app, &udid, auth_msg(), &cert, None).await.unwrap();

    // With the setting off, a self-signed certificate is the old story.
    r.set("auth.require_own_certificates", json!(false)).await;
    check_in(&r.app, &format!("{udid}-hand"), auth_msg(), &selfsigned, None).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_certificate_is_refused_from_then_on_whatever_the_policies_say() {
    let r = rig().await;
    r.public().await;
    let (_, code) = r.mint(1, &[]).await;
    let udid = format!("REV-{}", uuid::Uuid::new_v4().simple());
    let cert = r.enroll_cert(&code, &udid).await;
    check_in(&r.app, &udid, auth_msg(), &cert, None).await.unwrap();
    check_in(&r.app, &udid, token_msg(), &cert, None).await.unwrap();

    let serial = r.app.list_certificates(&CertFilter { enrollment_id: Some(&udid), ..Default::default() }, 10, None).await.unwrap()[0].serial.clone();
    assert!(matches!(r.app.revoke_certificates(RevokeTarget::Serial("00UNKNOWN"), "", "alice").await, Err(AppError::NotFound(_))));
    let revoked = r.app.revoke_certificates(RevokeTarget::Serial(&serial.to_ascii_lowercase()), "stolen", "alice").await.unwrap();
    assert_eq!(revoked, std::slice::from_ref(&serial));
    assert!(r.app.revoke_certificates(RevokeTarget::Serial(&serial), "", "alice").await.unwrap().is_empty(), "repeatable");
    assert_eq!(r.count("SELECT count(*) FROM events WHERE kind = 'certificate_revoked' AND payload->>'actor' = 'alice' AND enrollment_id = $1", &udid).await, 1);

    assert!(is_unauthorized(&check_in(&r.app, &udid, token_msg(), &cert, None).await), "not on record any more");
    assert!(is_unauthorized(&check_in(&r.app, &udid, auth_msg(), &cert, None).await));
    // Not even the lenient policies bring it back.
    r.set("auth.missing_certificate", json!("allow")).await;
    r.set("auth.duplicate_certificates", json!("allow")).await;
    assert!(is_unauthorized(&check_in(&r.app, &udid, token_msg(), &cert, None).await));
    r.set("auth.require_own_certificates", json!(false)).await;
    assert!(is_unauthorized(&check_in(&r.app, &udid, token_msg(), &cert, None).await), "and not with the own-certificate rule off either");
    assert!(is_unauthorized(&check_in(&r.app, &udid, auth_msg(), &cert, None).await));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoking_by_enrollment_or_by_code_and_a_renewed_certificate_keeps_the_device_going() {
    let r = rig().await;
    r.public().await;
    let (link, code) = r.mint(1, &[]).await;
    let udid = format!("REN-{}", uuid::Uuid::new_v4().simple());
    let old = r.enroll_cert(&code, &udid).await;
    check_in(&r.app, &udid, auth_msg(), &old, None).await.unwrap();
    check_in(&r.app, &udid, token_msg(), &old, None).await.unwrap();

    // Renewal: the new certificate is accepted at once, with no new Authenticate, and nothing was asked for.
    let reply = r.scep(json!({"kind":"renew","signer": String::from_utf8_lossy(&old),"cn": udid})).await;
    let new = reply.strip_prefix("OK:").unwrap().as_bytes().to_vec();
    check_in(&r.app, &udid, token_msg(), &new, None).await.unwrap();
    check_in(&r.app, &udid, token_msg(), &old, None).await.unwrap();

    // By enrollment: both go.
    let serials = r.app.revoke_certificates(RevokeTarget::Enrollment(&udid), "", "alice").await.unwrap();
    assert_eq!(serials.len(), 2);
    assert!(is_unauthorized(&check_in(&r.app, &udid, token_msg(), &new, None).await));
    assert!(is_unauthorized(&check_in(&r.app, &udid, token_msg(), &old, None).await));
    let revoked = r.app.list_certificates(&CertFilter { link_id: Some(&link.id), state: Some(fc_app::CertState::Revoked), ..Default::default() }, 10, None).await.unwrap();
    assert_eq!(revoked.len(), 2);
    assert!(r.app.revoke_certificates(RevokeTarget::Link(&link.id), "", "alice").await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_an_authority_nothing_enrolls_and_the_instance_says_so() {
    let _g = SERIAL.lock().await;
    let pool = pool().await;
    // Default settings and no authority, whatever the test before this one left behind.
    for sql in ["DELETE FROM authority", "DELETE FROM settings"] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    let app = App::new(pool.clone(), Arc::new(NoPush), Arc::new(SystemClock), Arc::new(PlainSealer), Config::default());
    app.reload_settings().await.unwrap();
    assert!(!app.authority_expected() && !app.authority_ready());
    app.ensure_authority().await.unwrap();
    assert!(matches!(app.scep_capabilities(), Err(AppError::NotConfigured(_))));
    assert!(matches!(app.handout_profile(Some("x")).await, Err(AppError::NotConfigured(_))));
    let hash = sha(b"x");
    let r = app.check_in(&ident("NOAUTH"), auth_msg(), b"<plist/>", DeviceCert::sha(&hash).with_der(b"x")).await;
    assert!(matches!(r, Err(AppError::Unauthorized(_))), "with the rule on and no authority, nobody is let in");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn housekeeping_prunes_expired_challenges_and_codes() {
    let r = rig().await;
    r.public().await;
    let (link, code) = r.mint(1, &[]).await;
    r.challenge_for(&code).await;
    sqlx::query("UPDATE scep_challenges SET expires_at = now() - interval '1 minute' WHERE link_id = $1").bind(&link.id).execute(&r.pool).await.unwrap();
    sqlx::query("UPDATE enrollment_links SET expires_at = now() - interval '5 days' WHERE id = $1").bind(&link.id).execute(&r.pool).await.unwrap();
    let (_, live) = r.mint(1, &[]).await;
    r.challenge_for(&live).await;
    let report = r.app.housekeeping_round().await.unwrap();
    // Another instance (another test binary) may hold the lease; then there is nothing to check here.
    if let Some(rep) = report {
        assert!(rep.challenges_pruned >= 1 && rep.links_pruned >= 1, "{rep:?}");
        assert_eq!(r.count("SELECT count(*) FROM enrollment_links WHERE id = $1", &link.id).await, 0);
    }
}
