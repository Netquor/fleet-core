//! Operations end to end: two fleetcore instances in this process on one PostgreSQL database, simulated devices that sign
//! everything the way a real one does, the management API over HTTP, and the real `fleetcore migrate-from` binary. Typed
//! commands, workflows, the vault, Apps and Books and the migration. No test makes a request outside this machine: Apple's
//! Apps and Books is a fake behind its port. Needs `DATABASE_URL`.

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{CertificateSet, DigestAlgorithmIdentifiers, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos};
use der::asn1::{ObjectIdentifier as Oid, OctetString, SetOfVec};
use der::{Any, Decode, Encode};
use fc_api::connectrpc::client::{ClientConfig, HttpClient};
use fc_api::v1::*;
use fc_app::ports::{AppsAndBooks, AppsAndBooksFactory, PushOutcome, Pusher, VppError, VppEvent, VppEventStatus, VppHeld, VppLocation, VppPage};
use fc_domain::vpp::Asset;
use fc_domain::{EnrollmentId, PushInfo};
use fleetcore::{DbSettings, Options, PgPool, Running, Settings};
use rcgen::{CertificateParams, DnType, KeyPair, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spki::AlgorithmIdentifierOwned;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use x509_cert::attr::Attribute;
use x509_cert::Certificate;

const API_KEY: &str = "e2e-api-key-0123456789abcdef0123456789";
const MASTER_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const DEVICE_KEY: &str = include_str!("fixtures/device_key.pem");
const PUSH_KEY: &str = include_str!("fixtures/push_key.pem");
const TOPIC: &str = "com.apple.mgmt.External.e2e0a1b2";

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ---------------------------------------------------------------------------------------------------------------
// Instances
// ---------------------------------------------------------------------------------------------------------------

#[derive(Default)]
struct FakePusher {
    sent: Mutex<Vec<String>>,
}

impl FakePusher {
    fn count(&self, id: &str) -> usize {
        self.sent.lock().unwrap().iter().filter(|s| *s == id).count()
    }
}

#[async_trait]
impl Pusher for FakePusher {
    async fn push(&self, targets: &[(EnrollmentId, PushInfo)]) -> Vec<PushOutcome> {
        self.sent.lock().unwrap().extend(targets.iter().map(|(id, _)| id.0.clone()));
        vec![PushOutcome::Sent; targets.len()]
    }
}

/// Apple's Apps and Books, as far as the tests need it: assets, the licenses held, and events that complete at once.
#[derive(Default)]
struct AppleState {
    assets: Vec<Asset>,
    held: Vec<VppHeld>,
    calls: Vec<String>,
}

#[derive(Clone, Default)]
struct FakeApple(Arc<Mutex<AppleState>>);

#[async_trait]
impl AppsAndBooks for FakeApple {
    async fn location(&self) -> Result<VppLocation, VppError> {
        Ok(VppLocation { location_name: "HQ".into(), country: "US".into(), max_batch: 1000 })
    }
    async fn assets(&self, _page: &str) -> Result<VppPage<Asset>, VppError> {
        Ok(VppPage { items: self.0.lock().unwrap().assets.clone(), next: String::new() })
    }
    async fn assignments(&self, _page: &str) -> Result<VppPage<VppHeld>, VppError> {
        Ok(VppPage { items: self.0.lock().unwrap().held.clone(), next: String::new() })
    }
    async fn associate(&self, adam_id: &str, _pricing: &str, serials: &[String]) -> Result<VppEvent, VppError> {
        let mut s = self.0.lock().unwrap();
        s.calls.push(format!("associate:{adam_id}:{}", serials.join(",")));
        s.held.extend(serials.iter().map(|x| (adam_id.to_owned(), x.clone())));
        Ok(VppEvent { event_id: format!("EV-{}", s.calls.len()) })
    }
    async fn disassociate(&self, adam_id: &str, _pricing: &str, serials: &[String]) -> Result<VppEvent, VppError> {
        let mut s = self.0.lock().unwrap();
        s.calls.push(format!("disassociate:{adam_id}:{}", serials.join(",")));
        s.held.retain(|(a, x)| !(a == adam_id && serials.contains(x)));
        Ok(VppEvent { event_id: format!("EV-{}", s.calls.len()) })
    }
    async fn event_status(&self, _event_id: &str) -> Result<(VppEventStatus, String), VppError> {
        Ok((VppEventStatus::Complete, String::new()))
    }
}

impl AppsAndBooksFactory for FakeApple {
    fn open(&self, _token: &str, _base: &str, _rps: u32) -> Result<Arc<dyn AppsAndBooks>, VppError> {
        Ok(Arc::new(self.clone()))
    }
}

struct Node {
    base: String,
    pusher: Arc<FakePusher>,
    running: Running,
    stop: oneshot::Sender<()>,
    server: JoinHandle<()>,
}

fn database_url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL must name a scratch PostgreSQL database")
}

fn settings() -> Settings {
    let url = database_url();
    Settings::from_lookup(&|k| match k {
        "DATABASE_URL" => Some(url.clone()),
        "FLEETCORE_API_KEY" => Some(API_KEY.to_owned()),
        "FLEETCORE_MASTER_KEY" => Some(MASTER_KEY.to_owned()),
        _ => None,
    })
    .expect("test settings are valid")
}

async fn start_node(apple: &FakeApple) -> Node {
    let pool = fleetcore::connect(&DbSettings { database_url: database_url(), max_connections: 30 }).await.unwrap();
    let pusher = Arc::new(FakePusher::default());
    let opts = Options {
        pusher: Some(pusher.clone()),
        app: Some(fc_app::Config { push_poll_interval: Duration::from_millis(100), last_seen_interval: Duration::from_millis(500), ..Default::default() }),
        http: Some(Box::new(|c| c.event_poll_interval = Duration::from_millis(300))),
        authority: Some(Arc::new(fleetcore::authority::SmallKeyFactory { bits: 2048 })),
        apple_business: Some(Arc::new(fleetcore::apple_business::DepFactory::with_key_bits(2048))),
        apps_and_books: Some(Arc::new(apple.clone())),
        ..Default::default()
    };
    let running = fleetcore::assemble(pool, &settings(), opts).await.unwrap();
    eventually(Duration::from_secs(10), "the listener connecting", || async { running.app.listener_status().connected }).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stop_rx) = oneshot::channel::<()>();
    let router = running.router.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, router).with_graceful_shutdown(async { let _ = stop_rx.await; }).await.unwrap();
    });
    Node { base, pusher, running, stop, server }
}

impl Node {
    async fn stop(self) {
        self.running.close_streams();
        let _ = self.stop.send(());
        tokio::time::timeout(Duration::from_secs(10), self.server).await.expect("the server drains within 10 s").unwrap();
        self.running.shutdown().await;
    }
}

async fn eventually<F, Fut>(within: Duration, what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let started = Instant::now();
    loop {
        if f().await {
            return;
        }
        assert!(started.elapsed() < within, "{what} did not happen within {within:?}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn migrated_pool() -> PgPool {
    let pool = fleetcore::connect(&DbSettings { database_url: database_url(), max_connections: 30 }).await.unwrap();
    fleetcore::migrate(&pool).await.unwrap();
    pool
}

async fn fresh_state(pool: &PgPool) {
    for sql in [
        "DELETE FROM settings",
        "DELETE FROM cert_exceptions",
        "DELETE FROM push_queue",
        "DELETE FROM push_certs",
        "DELETE FROM reconcile_jobs",
        "DELETE FROM reconcile_dirty",
        "DELETE FROM assignments",
        "DELETE FROM blueprints",
        "DELETE FROM groups",
        "DELETE FROM device_state",
        "DELETE FROM device_status",
        "DELETE FROM command_queue",
        "DELETE FROM workflows",
        "DELETE FROM vpp_tokens",
        "DELETE FROM vault_secrets WHERE device LIKE 'ope-%'",
        "DELETE FROM vault_heads WHERE device LIKE 'ope-%'",
        "DELETE FROM vault_audit WHERE device LIKE 'ope-%'",
        "DELETE FROM enrollments WHERE id LIKE 'ope-%'",
    ] {
        sqlx::query(sql).execute(pool).await.unwrap();
    }
    use fc_app::ports::Sealer;
    let master: [u8; 32] = STANDARD.decode(MASTER_KEY).unwrap().try_into().unwrap();
    let sealed = fleetcore::sealer::AesGcmSealer::new(&master).seal(PUSH_KEY.as_bytes());
    let key = rsa_key(PUSH_KEY);
    let cert = self_signed(&key, |p| {
        p.distinguished_name.push(DnType::CustomDnType(vec![0, 9, 2342, 19_200_300, 100, 1, 1]), TOPIC);
        p.distinguished_name.push(DnType::CommonName, "APSP:e2e");
    });
    let row = fc_store::push_certs::PushCert { topic: TOPIC.to_owned(), cert_pem: cert.pem(), key_sealed: sealed, not_after: time::OffsetDateTime::now_utc() + time::Duration::days(300) };
    fc_store::push_certs::put(&mut pool.acquire().await.unwrap(), &row).await.unwrap();
}

// ---------------------------------------------------------------------------------------------------------------
// The management API
// ---------------------------------------------------------------------------------------------------------------

struct Api {
    settings: SettingsServiceClient<HttpClient>,
    groups: GroupServiceClient<HttpClient>,
    blueprints: BlueprintServiceClient<HttpClient>,
    commands: CommandServiceClient<HttpClient>,
    workflows: WorkflowServiceClient<HttpClient>,
    vault: VaultServiceClient<HttpClient>,
    apps: AppsAndBooksServiceClient<HttpClient>,
    /// The vault without a name to record: no `X-Actor`.
    anonymous_vault: VaultServiceClient<HttpClient>,
}

impl Api {
    fn new(base: &str) -> Self {
        let cfg = || ClientConfig::new(base.parse().unwrap()).with_default_header("authorization", format!("Bearer {API_KEY}")).with_default_header("x-actor", "e2e".to_owned());
        let anonymous = ClientConfig::new(base.parse().unwrap()).with_default_header("authorization", format!("Bearer {API_KEY}"));
        Self {
            settings: SettingsServiceClient::new(HttpClient::plaintext(), cfg()),
            groups: GroupServiceClient::new(HttpClient::plaintext(), cfg()),
            blueprints: BlueprintServiceClient::new(HttpClient::plaintext(), cfg()),
            commands: CommandServiceClient::new(HttpClient::plaintext(), cfg()),
            workflows: WorkflowServiceClient::new(HttpClient::plaintext(), cfg()),
            vault: VaultServiceClient::new(HttpClient::plaintext(), cfg()),
            apps: AppsAndBooksServiceClient::new(HttpClient::plaintext(), cfg()),
            anonymous_vault: VaultServiceClient::new(HttpClient::plaintext(), anonymous),
        }
    }

    async fn set(&self, key: &str, value_json: &str) {
        self.settings.update(UpdateSettingsRequest { changes: vec![SettingChange { key: key.to_owned(), value_json: value_json.to_owned(), ..Default::default() }], ..Default::default() }).await.unwrap();
    }

    async fn workflow(&self, id: &str) -> Workflow {
        self.workflows.get(GetWorkflowRequest { id: id.to_owned(), ..Default::default() }).await.unwrap().into_owned()
    }

    async fn reveal(&self, device: &str, kind: &str, reason: &str) -> RevealSecretResponse {
        self.vault.reveal(RevealSecretRequest { device: device.into(), kind: kind.into(), reason: reason.into(), ..Default::default() }).await.unwrap().into_owned()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The simulated device
// ---------------------------------------------------------------------------------------------------------------

const ID_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.1");
const SIGNED_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.2");
const CONTENT_TYPE: Oid = Oid::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: Oid = Oid::new_unwrap("1.2.840.113549.1.9.4");
const SHA256: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.1");
const RSA_ENCRYPTION: Oid = Oid::new_unwrap("1.2.840.113549.1.1.1");

fn rsa_key(pem: &str) -> Arc<KeyPair> {
    Arc::new(KeyPair::from_pkcs8_pem_and_sign_algo(pem, &rcgen::PKCS_RSA_SHA256).unwrap())
}

fn self_signed(key: &KeyPair, configure: impl FnOnce(&mut CertificateParams)) -> rcgen::Certificate {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    let now = time::OffsetDateTime::now_utc();
    p.not_before = now - time::Duration::days(1);
    p.not_after = now + time::Duration::days(365);
    configure(&mut p);
    p.self_signed(key).unwrap()
}

fn alg(oid: Oid) -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned { oid, parameters: None }
}

fn attr(oid: Oid, value: Any) -> Attribute {
    Attribute { oid, values: SetOfVec::try_from(vec![value]).unwrap() }
}

fn mdm_signature(key: &KeyPair, cert: &Certificate, body: &[u8]) -> String {
    let attrs = SetOfVec::try_from(vec![
        attr(CONTENT_TYPE, Any::encode_from(&ID_DATA).unwrap()),
        attr(MESSAGE_DIGEST, Any::encode_from(&OctetString::new(Sha256::digest(body).to_vec()).unwrap()).unwrap()),
    ])
    .unwrap();
    let signature = key.sign(&attrs.to_der().unwrap()).unwrap();
    let si = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber { issuer: cert.tbs_certificate.issuer.clone(), serial_number: cert.tbs_certificate.serial_number.clone() }),
        digest_alg: alg(SHA256),
        signed_attrs: Some(attrs),
        signature_algorithm: alg(RSA_ENCRYPTION),
        signature: OctetString::new(signature).unwrap(),
        unsigned_attrs: None,
    };
    let sd = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: DigestAlgorithmIdentifiers::try_from(vec![alg(SHA256)]).unwrap(),
        encap_content_info: EncapsulatedContentInfo { econtent_type: ID_DATA, econtent: None },
        certificates: Some(CertificateSet(SetOfVec::try_from(vec![CertificateChoices::Certificate(cert.clone())]).unwrap())),
        crls: None,
        signer_infos: SignerInfos(SetOfVec::try_from(vec![si]).unwrap()),
    };
    let ci = ContentInfo { content_type: SIGNED_DATA, content: Any::encode_from(&sd).unwrap() };
    STANDARD.encode(ci.to_der().unwrap())
}

fn plist(entries: &str) -> Vec<u8> {
    format!(r#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>{entries}</dict></plist>"#).into_bytes()
}

/// A device that signs everything the way a real one does.
struct Sim {
    id: String,
    key: Arc<KeyPair>,
    cert: Certificate,
    http: reqwest::Client,
}

struct Prepared {
    sig: String,
    body: Vec<u8>,
    checkin: bool,
}

impl Sim {
    fn new(id: &str) -> Self {
        let key = rsa_key(DEVICE_KEY);
        let der = self_signed(&key, |p| p.distinguished_name.push(DnType::CommonName, id)).der().to_vec();
        Self { id: id.to_owned(), key, cert: Certificate::from_der(&der).unwrap(), http: reqwest::Client::builder().no_proxy().build().unwrap() }
    }

    fn serial(&self) -> String {
        format!("C02{:.8}", self.id.replace('-', "")).to_uppercase()
    }

    fn sign(&self, body: Vec<u8>, checkin: bool) -> Prepared {
        Prepared { sig: mdm_signature(&self.key, &self.cert, &body), body, checkin }
    }

    async fn send(&self, base: &str, p: &Prepared) -> (u16, Vec<u8>) {
        let ct = if p.checkin { "application/x-apple-aspen-mdm-checkin" } else { "application/x-apple-aspen-mdm" };
        let r = self.http.put(format!("{base}/mdm")).header("Content-Type", ct).header("Mdm-Signature", &p.sig).body(p.body.clone()).send().await.unwrap();
        (r.status().as_u16(), r.bytes().await.unwrap().to_vec())
    }

    async fn enroll(&self, base: &str, model: &str) {
        let id = &self.id;
        let auth = plist(&format!("<key>MessageType</key><string>Authenticate</string><key>Topic</key><string>{TOPIC}</string><key>UDID</key><string>{id}</string><key>SerialNumber</key><string>{}</string><key>Model</key><string>{model}</string><key>OSVersion</key><string>18.0</string><key>DeviceName</key><string>sim</string>", self.serial()));
        assert_eq!(self.send(base, &self.sign(auth, true)).await.0, 200, "Authenticate");
        let t = STANDARD.encode([0xAB; 32]);
        let tu = plist(&format!("<key>MessageType</key><string>TokenUpdate</string><key>Topic</key><string>{TOPIC}</string><key>UDID</key><string>{id}</string><key>Token</key><data>{t}</data><key>PushMagic</key><string>magic-{id}</string>"));
        assert_eq!(self.send(base, &self.sign(tu, true)).await.0, 200, "TokenUpdate");
    }

    fn report(&self, status: &str, uuid: Option<&str>, extra: &str) -> Prepared {
        let u = uuid.map(|u| format!("<key>CommandUUID</key><string>{u}</string>")).unwrap_or_default();
        self.sign(plist(&format!("<key>Status</key><string>{status}</string><key>UDID</key><string>{}</string>{u}{extra}", self.id)), false)
    }

    /// Asks for work: the command handed out, if any.
    async fn idle(&self, base: &str) -> Option<Cmd> {
        let (status, body) = self.send(base, &self.report("Idle", None, "")).await;
        assert_eq!(status, 200);
        Cmd::of(body)
    }

    /// Answers a command and returns the next one.
    async fn answer(&self, base: &str, uuid: &str, status: &str, extra: &str) -> Option<Cmd> {
        let (code, body) = self.send(base, &self.report(status, Some(uuid), extra)).await;
        assert_eq!(code, 200);
        Cmd::of(body)
    }

    /// Takes every command until there are none, answering each Acknowledged with `extra(request_type)`; returns the commands.
    async fn drain(&self, base: &str, extra: impl Fn(&Cmd) -> String) -> Vec<Cmd> {
        let mut seen = Vec::new();
        let mut next = self.idle(base).await;
        while let Some(c) = next {
            let e = extra(&c);
            next = self.answer(base, &c.uuid, "Acknowledged", &e).await;
            seen.push(c);
            assert!(seen.len() < 40, "a device was handed more than 40 commands");
        }
        seen
    }
}

/// A command a device was handed.
struct Cmd {
    uuid: String,
    request_type: String,
    dict: std::collections::BTreeMap<String, fc_domain::plist_value::Value>,
}

impl Cmd {
    fn of(body: Vec<u8>) -> Option<Cmd> {
        if body.is_empty() {
            return None;
        }
        let info = fc_apple::command_info(&body).unwrap();
        let tree = fc_apple::decode_tree(&body).unwrap();
        Some(Cmd { uuid: info.uuid, request_type: info.request_type, dict: tree.as_dict().unwrap()["Command"].as_dict().unwrap().clone() })
    }

    fn text(&self, key: &str) -> Option<&str> {
        self.dict.get(key).and_then(|v| v.as_str())
    }
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

fn tag() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..8].to_owned()
}

// ---------------------------------------------------------------------------------------------------------------
// Typed commands and workflows
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typed_commands_go_to_enrollments_and_groups_and_a_workflow_runs_to_its_end_over_two_instances() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let apple = FakeApple::default();
    let (a, b) = (start_node(&apple).await, start_node(&apple).await);
    let (api_a, api_b) = (Api::new(&a.base), Api::new(&b.base));
    api_a.set("auth.require_own_certificates", "false").await;
    api_a.set("workflows.poll_interval_ms", "50").await;
    let t = tag();
    let (d1, d2) = (Sim::new(&format!("ope-{t}-1")), Sim::new(&format!("ope-{t}-2")));
    for d in [&d1, &d2] {
        d.enroll(&a.base, "iPhone15,2").await;
    }

    // The catalog of typed commands names each, where it may go, and says which answer holds a secret.
    let listed = api_b.commands.list_typed_commands(ListTypedCommandsRequest::default()).await.unwrap().into_owned();
    assert!(listed.commands.len() >= 30);
    let find = |name: &str| listed.commands.iter().find(|c| c.r#type == name).unwrap_or_else(|| panic!("{name}"));
    assert_eq!((find("enable_lost_mode").request_type.as_str(), find("enable_lost_mode").supervised_on.clone()), ("EnableLostMode", vec!["iOS".to_string(), "iPadOS".to_string()]));
    assert!(find("activation_lock_bypass_code").answer_is_secret && find("rotate_file_vault_key").answer_is_secret && !find("security_info").answer_is_secret);
    for c in &listed.commands {
        let v: Value = serde_json::from_str(&c.example_json).unwrap();
        assert_eq!(v["type"], json!(c.r#type), "an example names its own type");
    }

    // Queue one for two enrollments and a name that is none; the device is woken and handed it; the answer is typed.
    let out = api_b
        .commands
        .enqueue_typed(EnqueueTypedRequest { command_json: json!({"type": "device_information", "queries": ["OSVersion", "Model"]}).to_string(), enrollment_ids: vec![d1.id.clone(), d2.id.clone(), "ope-nobody".into()], ..Default::default() })
        .await
        .unwrap()
        .into_owned();
    assert_eq!((out.queued, out.targets, out.unknown_ids.clone()), (2, 2, vec!["ope-nobody".to_string()]));
    eventually(Duration::from_secs(10), "both devices being woken", || async { a.pusher.count(&d1.id) + b.pusher.count(&d1.id) > 0 && a.pusher.count(&d2.id) + b.pusher.count(&d2.id) > 0 }).await;
    let got = d1.drain(&a.base, |_| "<key>QueryResponses</key><dict><key>OSVersion</key><string>18.2</string><key>Model</key><string>iPhone15,2</string></dict>".into()).await;
    assert_eq!(got.iter().map(|c| c.request_type.as_str()).collect::<Vec<_>>(), vec!["DeviceInformation"]);
    assert_eq!(got[0].uuid, out.command_uuid);
    let typed: Value = sqlx::query_scalar("SELECT payload -> 'result' FROM events WHERE kind = 'command_result' AND enrollment_id = $1").bind(&d1.id).fetch_one(&pool).await.unwrap();
    assert_eq!((typed["type"].as_str(), typed["responses"]["OSVersion"].as_str()), (Some("device_information"), Some("18.2")));
    // Mistakes come back as what is wrong, not as a queued command.
    for (json_text, what) in [("{\"type\":\"device_information\",\"queries\":[]}", "queries"), ("{\"type\":\"nonsense\"}", "typed command"), ("not json", "typed command"), ("{\"type\":\"activation_lock_bypass_code\"}", "workflow")] {
        let e = api_b.commands.enqueue_typed(EnqueueTypedRequest { command_json: json_text.into(), enrollment_ids: vec![d1.id.clone()], ..Default::default() }).await.unwrap_err();
        assert!(e.to_string().contains(what), "{json_text}: {e}");
    }
    let e = api_b.commands.enqueue_typed(EnqueueTypedRequest { command_json: json!({"type": "security_info"}).to_string(), ..Default::default() }).await.unwrap_err();
    assert!(e.to_string().contains("enrollment_ids"), "{e}");

    // A group is a target.
    let g = api_b.groups.create(CreateGroupRequest { name: format!("typed-{t}"), ..Default::default() }).await.unwrap().into_owned();
    api_b.groups.change_members(ChangeGroupMembersRequest { id: g.id.clone(), add_enrollment_ids: vec![d1.id.clone(), d2.id.clone()], ..Default::default() }).await.unwrap();
    let out = api_b
        .commands
        .enqueue_typed(EnqueueTypedRequest { command_json: json!({"type": "settings", "settings": [{"item": "device_name", "name": "Front desk"}]}).to_string(), group_id: g.id.clone(), idempotency_key: "settings-1".into(), ..Default::default() })
        .await
        .unwrap()
        .into_owned();
    assert_eq!((out.targets, out.queued), (2, 2));
    let again = api_a
        .commands
        .enqueue_typed(EnqueueTypedRequest { command_json: json!({"type": "settings", "settings": [{"item": "device_name", "name": "Front desk"}]}).to_string(), group_id: g.id.clone(), idempotency_key: "settings-1".into(), ..Default::default() })
        .await
        .unwrap()
        .into_owned();
    assert_eq!((again.command_uuid.clone(), again.queued), (out.command_uuid.clone(), 2), "a retry on another instance gets the first answer");
    assert_eq!(d2.drain(&a.base, |_| String::new()).await.iter().filter(|c| c.request_type == "Settings").count(), 1, "queued once");
    d1.drain(&a.base, |_| String::new()).await;

    // A workflow, started on one instance, worked by whichever instance takes it, driven by the device's answers.
    let steps = json!([
        {"name": "facts", "command": {"type": "device_information", "queries": ["OSVersion"]}},
        {"name": "apps", "command": {"type": "installed_application_list"}, "timeout_secs": 600, "on_failure": "continue"},
        {"name": "profiles", "command": {"type": "profile_list"}}
    ]);
    let started = api_b.workflows.start(StartWorkflowRequest { kind: "custom".into(), name: "survey".into(), steps_json: steps.to_string(), enrollment_ids: vec![d1.id.clone()], ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(started.started, 1);
    let wf = started.sample[0].id.clone();
    let handed = Mutex::new(Vec::<String>::new());
    eventually(Duration::from_secs(20), "the workflow ending", || async {
        for c in d1.drain(&a.base, |c| match c.request_type.as_str() {
            "InstalledApplicationList" => "<key>InstalledApplicationList</key><array/>".into(),
            "ProfileList" => "<key>ProfileList</key><array/>".into(),
            _ => "<key>QueryResponses</key><dict><key>OSVersion</key><string>18.2</string></dict>".into(),
        })
        .await
        {
            handed.lock().unwrap().push(c.request_type);
        }
        api_b.workflow(&wf).await.state == "succeeded"
    })
    .await;
    assert_eq!(*handed.lock().unwrap(), vec!["DeviceInformation", "InstalledApplicationList", "ProfileList"], "in order, one after the answer to the one before");
    let w = api_b.workflow(&wf).await;
    let outcomes: Value = serde_json::from_str(&w.outcomes_json).unwrap();
    assert_eq!(outcomes.as_array().unwrap().iter().map(|o| o["result"].as_str().unwrap()).collect::<Vec<_>>(), vec!["ok", "ok", "ok"]);
    assert_eq!(outcomes[0]["result_json"]["responses"]["OSVersion"], "18.2", "the step's typed result is kept");
    let listed = api_b.workflows.list(ListWorkflowsRequest { enrollment_id: d1.id.clone(), state: "succeeded".into(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(listed.workflows.len(), 1);

    // A running workflow can be canceled, and what it had out is taken back.
    let again = api_b.workflows.start(StartWorkflowRequest { kind: "custom".into(), name: "survey".into(), steps_json: steps.to_string(), enrollment_ids: vec![d2.id.clone()], ..Default::default() }).await.unwrap().into_owned();
    let wf2 = again.sample[0].id.clone();
    eventually(Duration::from_secs(10), "its first step being sent", || async { api_a.workflow(&wf2).await.phase == "sent" }).await;
    let canceled = api_b.workflows.cancel(CancelWorkflowRequest { id: wf2.clone(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!((canceled.state.as_str(), canceled.error.as_str()), ("canceled", "canceled by e2e"));
    assert!(d2.idle(&a.base).await.is_none(), "the device is not handed what was taken back");
    let e = api_b.workflows.cancel(CancelWorkflowRequest { id: wf2, ..Default::default() }).await.unwrap_err();
    assert!(e.to_string().contains("not running"), "{e}");
    a.stop().await;
    b.stop().await;
}

// ---------------------------------------------------------------------------------------------------------------
// The vault
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_vault_keeps_what_a_device_sends_back_and_shows_it_only_to_a_named_person_with_a_reason() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let apple = FakeApple::default();
    let (a, b) = (start_node(&apple).await, start_node(&apple).await);
    let (api_a, api_b) = (Api::new(&a.base), Api::new(&b.base));
    api_a.set("auth.require_own_certificates", "false").await;
    api_a.set("workflows.poll_interval_ms", "50").await;
    let t = tag();
    let mac = Sim::new(&format!("ope-{t}-mac"));
    mac.enroll(&a.base, "Mac14,3").await;

    // A recovery lock the server makes: filed when the Mac says yes, and revealed with who and why.
    let rotated = api_b.vault.rotate(RotateSecretRequest { device: mac.id.clone(), kind: "recovery_lock_password".into(), ..Default::default() }).await.unwrap().into_owned();
    let password = Mutex::new(String::new());
    eventually(Duration::from_secs(20), "the recovery lock workflow ending", || async {
        for c in mac.drain(&a.base, |_| String::new()).await {
            if c.request_type == "SetRecoveryLock" {
                *password.lock().unwrap() = c.text("NewPassword").unwrap().to_owned();
            }
        }
        api_b.workflow(&rotated.workflow_id).await.state == "succeeded"
    })
    .await;
    let password = password.into_inner().unwrap();
    assert_eq!(password.len(), 16);
    let listed = api_b.vault.list(ListVaultRequest { device: mac.id.clone(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!((listed.secrets.len(), listed.secrets[0].kind.as_str(), listed.secrets[0].state.as_str()), (1, "recovery_lock_password", "current"));
    let revealed = api_a.reveal(&mac.id, "recovery_lock_password", "ticket 1: the user is locked out of recovery").await;
    assert_eq!((revealed.value.as_str(), revealed.version), (password.as_str(), 1));
    // Without a reason, or without a name to record, there is no secret.
    let e = api_b.vault.reveal(RevealSecretRequest { device: mac.id.clone(), kind: "recovery_lock_password".into(), reason: "x".into(), ..Default::default() }).await.unwrap_err();
    assert!(e.to_string().contains("why"), "{e}");
    let e = api_b.anonymous_vault.reveal(RevealSecretRequest { device: mac.id.clone(), kind: "recovery_lock_password".into(), reason: "ticket 2: a good enough reason".into(), ..Default::default() }).await.unwrap_err();
    assert!(e.to_string().contains("who is asking"), "{e}");
    let trail = api_b.vault.audit(VaultAuditRequest { device: mac.id.clone(), ..Default::default() }).await.unwrap().into_owned();
    let revealed_rows: Vec<&VaultAccess> = trail.entries.iter().filter(|e| e.action == "revealed").collect();
    assert_eq!((revealed_rows.len(), revealed_rows[0].who.as_str(), revealed_rows[0].reason.as_str()), (1, "e2e", "ticket 1: the user is locked out of recovery"));
    assert!(trail.entries.iter().any(|e| e.action == "stored"));

    // FileVault, with the real cryptography: the Mac encrypts the new key to the one-time certificate in the command.
    let started = api_b.workflows.start(StartWorkflowRequest { kind: "filevault_rotate".into(), password: "the-users-password".into(), enrollment_ids: vec![mac.id.clone()], ..Default::default() }).await.unwrap().into_owned();
    let wf = started.sample[0].id.clone();
    let new_key = "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF";
    let asked = Mutex::new(None);
    eventually(Duration::from_secs(30), "the rotation ending", || async {
        for c in mac.drain(&a.base, |c| match c.dict.get("ReplyEncryptionCertificate") {
            Some(fc_domain::plist_value::Value::Data(der)) => {
                let encrypted = fc_pki::cms_encrypt(&STANDARD.decode(der).unwrap(), new_key.as_bytes(), fc_pki::ContentCipher::Aes256).unwrap();
                format!("<key>RotateResult</key><string>ok</string><key>EncryptedNewRecoveryKey</key><data>{}</data>", STANDARD.encode(encrypted))
            }
            _ => String::new(),
        })
        .await
        {
            if c.request_type == "RotateFileVaultKey" {
                *asked.lock().unwrap() = Some(c.dict.clone());
            }
        }
        api_b.workflow(&wf).await.state == "succeeded"
    })
    .await;
    let asked = asked.into_inner().unwrap().expect("the Mac was asked to rotate");
    assert_eq!(asked["FileVaultUnlock"].get_str("Password"), Some("the-users-password"));
    assert_eq!(api_a.reveal(&mac.id, "filevault_recovery_key", "ticket 3: the owner forgot the password").await.value, new_key);
    // The key is in the vault and in no other place: not the stored answer, not the event feed, not the workflow.
    let leaks = count(&pool, "SELECT count(*) FROM command_queue WHERE result IS NOT NULL AND position('EncryptedNewRecoveryKey'::bytea in result) > 0").await
        + count(&pool, "SELECT count(*) FROM events WHERE raw IS NOT NULL AND position('EncryptedNewRecoveryKey'::bytea in raw) > 0").await
        + count(&pool, &format!("SELECT count(*) FROM events WHERE payload::text LIKE '%{new_key}%'")).await
        + count(&pool, "SELECT count(*) FROM workflows WHERE sealed IS NOT NULL AND state <> 'running'").await;
    assert_eq!(leaks, 0);
    // A bypass code from a supervised iPhone.
    let phone = Sim::new(&format!("ope-{t}-phone"));
    phone.enroll(&a.base, "iPhone15,2").await;
    let wf = api_b.workflows.start(StartWorkflowRequest { kind: "activation_lock_bypass".into(), enrollment_ids: vec![phone.id.clone()], ..Default::default() }).await.unwrap().into_owned().sample[0].id.clone();
    eventually(Duration::from_secs(20), "the bypass workflow ending", || async {
        phone.drain(&a.base, |_| "<key>ActivationLockBypassCode</key><string>WXYZ-5678</string>".into()).await;
        api_b.workflow(&wf).await.state == "succeeded"
    })
    .await;
    assert_eq!(api_a.reveal(&phone.id, "activation_lock_bypass_code", "ticket 4: the phone was resold").await.value, "WXYZ-5678");
    a.stop().await;
    b.stop().await;
}

// ---------------------------------------------------------------------------------------------------------------
// Apps and Books
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_in_a_blueprint_gets_its_license_from_apps_and_books_and_then_its_install() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let apple = FakeApple::default();
    apple.0.lock().unwrap().assets = vec![Asset { adam_id: "361309726".into(), pricing_param: "STDQ".into(), product_type: "App".into(), device_assignable: true, revocable: true, supported_platforms: vec!["iOS".into()], total: 10, assigned: 0, retired: 0, available: 10 }];
    let (a, b) = (start_node(&apple).await, start_node(&apple).await);
    let (api_a, api_b) = (Api::new(&a.base), Api::new(&b.base));
    for (k, v) in [("auth.require_own_certificates", "false"), ("apps.poll_interval_ms", "50"), ("apps.event_poll_seconds", "1"), ("desired.poll_interval_ms", "50")] {
        api_a.set(k, v).await;
    }
    let t = tag();
    let phone = Sim::new(&format!("ope-{t}-phone"));
    phone.enroll(&a.base, "iPhone15,2").await;

    // The token is checked with Apple, stored sealed, and never shown again.
    let token = api_b.apps.put_token(PutAppsTokenRequest { name: "main".into(), service_token: STANDARD.encode(json!({"token": "super-secret-token", "orgName": "Acme", "expDate": "2099-01-01T00:00:00Z"}).to_string()), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!((token.name.as_str(), token.location.as_str(), token.organization.as_str()), ("main", "HQ", "Acme"));
    assert!(!format!("{token:?}").contains("super-secret"));
    assert_eq!(count(&pool, "SELECT count(*) FROM vpp_tokens WHERE position('super-secret-token'::bytea in token_sealed) > 0").await, 0);
    eventually(Duration::from_secs(20), "the first sync", || async { api_a.apps.get_token(GetAppsTokenRequest { token: "main".into(), ..Default::default() }).await.unwrap().into_owned().sync_state == "ok" }).await;
    let assets = api_b.apps.list_assets(ListAppsAssetsRequest { token: "main".into(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!((assets.assets.len(), assets.assets[0].available), (1, 10));

    // A blueprint with an app item, assigned to a group.
    let g = api_b.groups.create(CreateGroupRequest { name: format!("apps-{t}"), ..Default::default() }).await.unwrap().into_owned();
    api_b.groups.change_members(ChangeGroupMembersRequest { id: g.id.clone(), add_enrollment_ids: vec![phone.id.clone()], ..Default::default() }).await.unwrap();
    let app_item = BlueprintItem { id: "pages".into(), kind: BlueprintItemKind::BLUEPRINT_ITEM_KIND_APP.into(), adam_id: "361309726".into(), bundle_id: "com.example.pages".into(), configuration_json: json!({"server": "https://example.com"}).to_string(), ..Default::default() };
    let bp = api_b.blueprints.create(CreateBlueprintRequest { name: format!("apps-{t}"), enabled: true, items: vec![app_item], ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(bp.items[0].adam_id, "361309726");
    api_b.blueprints.assign(AssignBlueprintRequest { blueprint_id: bp.id.clone(), group_ids: vec![g.id.clone()], ..Default::default() }).await.unwrap();

    // The install is sent once Apple has assigned the license (it is asked, accepted, and checked on).
    let install = Mutex::new(None);
    eventually(Duration::from_secs(30), "the install", || async {
        for c in phone.drain(&a.base, |_| String::new()).await {
            if c.request_type == "InstallApplication" {
                *install.lock().unwrap() = Some(c.dict.clone());
            }
        }
        install.lock().unwrap().is_some()
    })
    .await;
    let install = install.into_inner().unwrap().unwrap();
    assert_eq!(install["iTunesStoreID"], fc_domain::plist_value::Value::Integer(361_309_726));
    assert_eq!(install["Options"].as_dict().unwrap()["PurchaseMethod"], fc_domain::plist_value::Value::Integer(1));
    assert_eq!(apple.0.lock().unwrap().calls, vec![format!("associate:361309726:{}", phone.serial())]);
    let licenses = api_a.apps.list_licenses(ListLicensesRequest { token: "main".into(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!((licenses.licenses[0].state.as_str(), licenses.licenses[0].serial_number.as_str()), ("assigned", phone.serial().as_str()));

    // Taking the device out of the group removes the app and takes the license back.
    api_b.groups.change_members(ChangeGroupMembersRequest { id: g.id.clone(), remove_enrollment_ids: vec![phone.id.clone()], ..Default::default() }).await.unwrap();
    let removed = std::sync::atomic::AtomicBool::new(false);
    eventually(Duration::from_secs(30), "the removal", || async {
        if phone.drain(&a.base, |_| String::new()).await.iter().any(|c| c.request_type == "RemoveApplication" && c.text("Identifier") == Some("com.example.pages")) {
            removed.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        removed.load(std::sync::atomic::Ordering::SeqCst) && apple.0.lock().unwrap().calls.len() == 2
    })
    .await;
    assert!(apple.0.lock().unwrap().calls[1].starts_with("disassociate:361309726:"));
    eventually(Duration::from_secs(20), "the license being taken back", || async {
        api_a.apps.list_licenses(ListLicensesRequest { token: "main".into(), state: "revoked".into(), ..Default::default() }).await.unwrap().into_owned().licenses.len() == 1
    })
    .await;

    // Licenses can also be asked for by hand.
    let out = api_a.apps.request_licenses(RequestLicensesRequest { adam_ids: vec!["361309726".into()], serial_numbers: vec!["manual-1".into()], ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(out.written, 1);
    eventually(Duration::from_secs(20), "the manual license", || async {
        api_a.apps.list_licenses(ListLicensesRequest { token: "main".into(), serial_number: "MANUAL-1".into(), state: "assigned".into(), ..Default::default() }).await.unwrap().into_owned().licenses.len() == 1
    })
    .await;
    api_b.apps.delete_token(DeleteAppsTokenRequest { token: "main".into(), ..Default::default() }).await.unwrap();
    assert_eq!(count(&pool, "SELECT count(*) FROM vpp_assignments").await, 0);
    a.stop().await;
    b.stop().await;
}

// ---------------------------------------------------------------------------------------------------------------
// The migration
// ---------------------------------------------------------------------------------------------------------------

fn run_binary(args: &[&str], file: &std::path::Path) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_fleetcore"))
        .arg("migrate-from")
        .arg(file)
        .args(args)
        .env("DATABASE_URL", database_url())
        .env("FLEETCORE_MASTER_KEY", MASTER_KEY)
        .env_remove("FLEETCORE_API_KEY")
        .output()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exported_device_keeps_working_after_the_migration_without_enrolling_again() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let t = tag();
    let old = Sim::new(&format!("ope-{t}-old"));
    let hash: String = Sha256::digest(old.cert.to_der().unwrap()).iter().map(|b| format!("{b:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("fleetcore-migrate-{t}"));
    std::fs::create_dir_all(&dir).unwrap();
    let command_plist = fc_apple::encode_xml(&fc_domain::typed::TypedCommand::SecurityInfo.build().unwrap().plist(&format!("OPE-MIG-{t}"))).unwrap();
    let lines = [
        json!({"type": "header", "format": "fleetcore-migration/1", "source": "fleetcore-go", "exported_at": "2026-12-04T10:00:00Z"}),
        json!({"type": "enrollment", "id": old.id, "kind": "device", "serial_number": old.serial(), "model": "iPhone15,2", "os_version": "17.4", "device_name": "old phone", "topic": TOPIC,
               "push_token": STANDARD.encode([7u8; 32]), "push_magic": "old-magic", "unlock_token": STANDARD.encode(b"old-unlock-token"), "bootstrap_token": STANDARD.encode([1u8, 2, 3]), "enabled": true, "authenticate_at": "2025-01-01T00:00:00Z"}),
        json!({"type": "certificate", "enrollment_id": old.id, "sha256": hash}),
        json!({"type": "command", "uuid": format!("OPE-MIG-{t}"), "request_type": "SecurityInfo", "payload": STANDARD.encode(&command_plist)}),
        json!({"type": "queue", "enrollment_id": old.id, "command_uuid": format!("OPE-MIG-{t}"), "state": "queued", "queued_at": "2026-12-03T10:00:00Z"}),
        json!({"type": "trailer", "counts": {"enrollment": 1, "certificate": 1, "command": 1, "queue": 1}}),
    ];
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    let file = dir.join("export.jsonl");
    std::fs::write(&file, &text).unwrap();

    // A file that is wrong is refused whole, and nothing is written.
    let broken = dir.join("broken.jsonl");
    std::fs::write(&broken, text.replace("\"queued\"", "\"acknowledged\"")).unwrap();
    let out = run_binary(&[], &broken);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("line 5") && String::from_utf8_lossy(&out.stderr).contains("pending"), "{}", String::from_utf8_lossy(&out.stderr));
    let truncated = dir.join("truncated.jsonl");
    std::fs::write(&truncated, lines[..5].iter().map(|l| format!("{l}\n")).collect::<String>()).unwrap();
    let out = run_binary(&[], &truncated);
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("no trailer"), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(count(&pool, &format!("SELECT count(*) FROM enrollments WHERE id = '{}'", old.id)).await, 0);

    // A dry run says what is in the file and writes nothing; the real run writes it; a second run adds nothing.
    let out = run_binary(&["--dry-run"], &file);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success() && stdout.contains("checked (nothing was written)") && stdout.contains("enrollment   1 read"), "{stdout} {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(count(&pool, &format!("SELECT count(*) FROM enrollments WHERE id = '{}'", old.id)).await, 0);
    let out = run_binary(&[], &file);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success() && stdout.contains("loaded from fleetcore-go") && stdout.contains("enrollment   1 read, 1 written"), "{stdout} {}", String::from_utf8_lossy(&out.stderr));
    let out = run_binary(&[], &file);
    assert!(String::from_utf8_lossy(&out.stdout).contains("enrollment   1 read, 0 written"), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(count(&pool, "SELECT count(*) FROM events WHERE kind = 'migration_imported'").await >= 2);

    // The secrets were sealed on the way in.
    let (token, unlock): (Vec<u8>, Vec<u8>) = sqlx::query_as("SELECT push_token, unlock_token FROM enrollments WHERE id = $1").bind(&old.id).fetch_one(&pool).await.unwrap();
    assert_eq!(token, vec![7u8; 32]);
    assert!(!unlock.windows(16).any(|w| w == b"old-unlock-token"));

    // The device never enrolls here. It asks for work with the certificate it already has, and is given what was pending.
    let apple = FakeApple::default();
    let node = start_node(&apple).await;
    let api = Api::new(&node.base);
    api.set("auth.require_own_certificates", "true").await;
    eventually(Duration::from_secs(15), "the pending command's wake-up", || async { node.pusher.count(&old.id) >= 1 }).await;
    let cmd = old.idle(&node.base).await.expect("the migrated command is handed out");
    assert_eq!((cmd.request_type.as_str(), cmd.uuid.as_str()), ("SecurityInfo", format!("OPE-MIG-{t}").as_str()));
    old.answer(&node.base, &cmd.uuid, "Acknowledged", "<key>SecurityInfo</key><dict/>").await;
    // A certificate that was never on record is refused, as before.
    let stranger = Sim { id: old.id.clone(), ..Sim::new(&format!("ope-{t}-other-cert")) };
    let (status, _) = stranger.send(&node.base, &stranger.report("Idle", None, "")).await;
    assert_eq!(status, 400, "a certificate that is not on record is refused");

    // What was exported works the way an enrollment made here does: a command by API reaches it, its push token wakes it, and its unlock token is used.
    let before = node.pusher.count(&old.id);
    let queued = api.commands.enqueue_typed(EnqueueTypedRequest { command_json: json!({"type": "clear_passcode"}).to_string(), enrollment_ids: vec![old.id.clone()], ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(queued.queued, 1);
    eventually(Duration::from_secs(10), "a wake-up for the migrated device", || async { node.pusher.count(&old.id) > before }).await;
    let cmd = old.idle(&node.base).await.unwrap();
    assert_eq!(cmd.request_type, "ClearPasscode");
    assert_eq!(cmd.dict["UnlockToken"], fc_domain::plist_value::Value::Data(STANDARD.encode(b"old-unlock-token")));
    let revealed = api.vault.reveal(RevealSecretRequest { device: old.id.clone(), kind: "bootstrap_token".into(), reason: "ticket 5: check the migrated escrow".into(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(revealed.value, STANDARD.encode([1u8, 2, 3]));
    node.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
}
