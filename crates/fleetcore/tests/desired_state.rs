//! Desired state end to end: two fleetcore instances in this process on one PostgreSQL database, and simulated devices that
//! enroll, are given a blueprint through a group, fetch tokens, declaration items and declarations over the declarative
//! management check-in, report status, and see only the changes that concern them. Needs `DATABASE_URL`.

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
use fc_app::ports::{PushOutcome, Pusher};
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
const PASS: &str = "com.apple.configuration.passcode.settings";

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

async fn start_node() -> Node {
    let pool = fleetcore::connect(&DbSettings { database_url: database_url(), max_connections: 30 }).await.unwrap();
    let pusher = Arc::new(FakePusher::default());
    let opts = Options {
        pusher: Some(pusher.clone()),
        app: Some(fc_app::Config { push_poll_interval: Duration::from_millis(100), last_seen_interval: Duration::from_millis(500), ..Default::default() }),
        http: Some(Box::new(|c| c.event_poll_interval = Duration::from_millis(300))),
        authority: Some(Arc::new(fleetcore::authority::SmallKeyFactory { bits: 2048 })),
        apple_business: Some(Arc::new(fleetcore::apple_business::DepFactory::with_key_bits(2048))),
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
        "DELETE FROM blueprint_revisions",
        "DELETE FROM groups",
        "DELETE FROM device_state",
        "DELETE FROM device_status",
        "DELETE FROM command_queue",
        "DELETE FROM enrollments",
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
    reconcile: ReconcileServiceClient<HttpClient>,
    compliance: ComplianceServiceClient<HttpClient>,
    commands: CommandServiceClient<HttpClient>,
    ddm: DdmServiceClient<HttpClient>,
}

impl Api {
    fn new(base: &str) -> Self {
        let cfg = || ClientConfig::new(base.parse().unwrap()).with_default_header("authorization", format!("Bearer {API_KEY}")).with_default_header("x-actor", "e2e".to_owned());
        Self {
            settings: SettingsServiceClient::new(HttpClient::plaintext(), cfg()),
            groups: GroupServiceClient::new(HttpClient::plaintext(), cfg()),
            blueprints: BlueprintServiceClient::new(HttpClient::plaintext(), cfg()),
            reconcile: ReconcileServiceClient::new(HttpClient::plaintext(), cfg()),
            compliance: ComplianceServiceClient::new(HttpClient::plaintext(), cfg()),
            commands: CommandServiceClient::new(HttpClient::plaintext(), cfg()),
            ddm: DdmServiceClient::new(HttpClient::plaintext(), cfg()),
        }
    }

    async fn set(&self, key: &str, value_json: &str) {
        self.settings.update(UpdateSettingsRequest { changes: vec![SettingChange { key: key.to_owned(), value_json: value_json.to_owned(), ..Default::default() }], ..Default::default() }).await.unwrap();
    }

    async fn job_done(&self, id: i64) {
        assert!(id > 0, "a job was expected");
        let started = Instant::now();
        loop {
            let j = self.reconcile.get_job(GetReconcileJobRequest { id, ..Default::default() }).await.unwrap().into_owned();
            if j.state == "done" {
                return;
            }
            assert!(j.state != "failed", "job {id} failed: {}", j.error);
            assert!(started.elapsed() < Duration::from_secs(20), "job {id} is still {} ({} of {})", j.state, j.processed, j.estimate);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn no_work_left(&self) {
        let started = Instant::now();
        loop {
            let s = self.reconcile.status(ReconcileStatusRequest::default()).await.unwrap().into_owned();
            if s.jobs_queued + s.jobs_running + s.dirty == 0 {
                return;
            }
            assert!(started.elapsed() < Duration::from_secs(20), "the reconciler still has work: {s:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

fn item(id: &str, kind: BlueprintItemKind) -> BlueprintItem {
    BlueprintItem { id: id.into(), kind: kind.into(), ..Default::default() }
}

fn pass_item(min_len: u32) -> BlueprintItem {
    BlueprintItem { declaration_type: PASS.into(), payload_json: json!({ "MinimumLength": min_len }).to_string(), ..item("pass", BlueprintItemKind::BLUEPRINT_ITEM_KIND_DECLARATION) }
}

fn command_item(id: &str, request_type: &str) -> BlueprintItem {
    BlueprintItem { request_type: request_type.into(), ..item(id, BlueprintItemKind::BLUEPRINT_ITEM_KIND_COMMAND) }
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

/// A device that signs everything the way a real one does. A person's own device (User Enrollment) is known by its
/// enrollment id, any other by its UDID.
struct Sim {
    id: String,
    user_enrollment: bool,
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
    fn new(id: &str, user_enrollment: bool) -> Self {
        let key = rsa_key(DEVICE_KEY);
        let der = self_signed(&key, |p| p.distinguished_name.push(DnType::CommonName, id)).der().to_vec();
        Self { id: id.to_owned(), user_enrollment, key, cert: Certificate::from_der(&der).unwrap(), http: reqwest::Client::builder().no_proxy().build().unwrap() }
    }

    fn who(&self) -> String {
        let k = if self.user_enrollment { "EnrollmentID" } else { "UDID" };
        format!("<key>{k}</key><string>{}</string>", self.id)
    }

    fn sign(&self, body: Vec<u8>, checkin: bool) -> Prepared {
        Prepared { sig: mdm_signature(&self.key, &self.cert, &body), body, checkin }
    }

    async fn send(&self, base: &str, p: &Prepared) -> (u16, Vec<u8>) {
        let ct = if p.checkin { "application/x-apple-aspen-mdm-checkin" } else { "application/x-apple-aspen-mdm" };
        let r = self.http.put(format!("{base}/mdm")).header("Content-Type", ct).header("Mdm-Signature", &p.sig).body(p.body.clone()).send().await.unwrap();
        (r.status().as_u16(), r.bytes().await.unwrap().to_vec())
    }

    async fn enroll(&self, base: &str) {
        let who = self.who();
        let serial = format!("C02{:.8}", self.id.replace('-', ""));
        let auth = plist(&format!("<key>MessageType</key><string>Authenticate</string><key>Topic</key><string>{TOPIC}</string>{who}<key>SerialNumber</key><string>{serial}</string><key>Model</key><string>iPhone15,2</string><key>OSVersion</key><string>17.0</string><key>DeviceName</key><string>sim</string>"));
        assert_eq!(self.send(base, &self.sign(auth, true)).await.0, 200, "Authenticate");
        let t = STANDARD.encode([0xAB; 32]);
        let tu = plist(&format!("<key>MessageType</key><string>TokenUpdate</string><key>Topic</key><string>{TOPIC}</string>{who}<key>Token</key><data>{t}</data><key>PushMagic</key><string>magic-{}</string>", self.id));
        assert_eq!(self.send(base, &self.sign(tu, true)).await.0, 200, "TokenUpdate");
    }

    /// `DeclarativeManagement` with an endpoint: the status and the body.
    async fn ddm(&self, base: &str, endpoint: &str, data: &[u8]) -> (u16, Vec<u8>) {
        let who = self.who();
        let d = if data.is_empty() { String::new() } else { format!("<key>Data</key><data>{}</data>", STANDARD.encode(data)) };
        let body = plist(&format!("<key>MessageType</key><string>DeclarativeManagement</string><key>Endpoint</key><string>{endpoint}</string>{who}{d}"));
        self.send(base, &self.sign(body, true)).await
    }

    async fn ddm_json(&self, base: &str, endpoint: &str) -> Value {
        let (status, body) = self.ddm(base, endpoint, b"").await;
        assert_eq!(status, 200, "{endpoint}");
        serde_json::from_slice(&body).unwrap_or_else(|e| panic!("{endpoint}: {e}: {}", String::from_utf8_lossy(&body)))
    }

    async fn tokens(&self, base: &str) -> String {
        self.ddm_json(base, "tokens").await["SyncTokens"]["DeclarationsToken"].as_str().unwrap().to_owned()
    }

    fn report(&self, status: &str, uuid: Option<&str>) -> Prepared {
        let who = self.who();
        let u = uuid.map(|u| format!("<key>CommandUUID</key><string>{u}</string>")).unwrap_or_default();
        self.sign(plist(&format!("<key>Status</key><string>{status}</string>{who}{u}")), false)
    }

    /// Asks for commands and answers each Acknowledged until there are none: the request types handed out.
    async fn drain(&self, base: &str) -> Vec<String> {
        let mut seen = Vec::new();
        let mut report = self.report("Idle", None);
        for _ in 0..30 {
            let (status, body) = self.send(base, &report).await;
            assert_eq!(status, 200);
            if body.is_empty() {
                return seen;
            }
            let info = fc_apple::command_info(&body).unwrap();
            seen.push(info.request_type.clone());
            report = self.report("Acknowledged", Some(&info.uuid));
        }
        panic!("a device was handed more than 30 commands");
    }

    /// What a device does when it is woken to sync: tokens, then the items, then every declaration it lacks. Returns the
    /// tokens and the declarations (type, identifier, server token) it holds.
    async fn sync(&self, base: &str) -> (String, Vec<(String, String, String)>) {
        let tok = self.tokens(base).await;
        let items = self.ddm_json(base, "declaration-items").await;
        assert_eq!(items["DeclarationsToken"], json!(tok), "tokens and items agree");
        let mut held = Vec::new();
        for (list, kind) in [("Configurations", "configuration"), ("Activations", "activation"), ("Assets", "asset"), ("Management", "management")] {
            for i in items["Declarations"][list].as_array().unwrap() {
                let (identifier, server_token) = (i["Identifier"].as_str().unwrap(), i["ServerToken"].as_str().unwrap());
                let d = self.ddm_json(base, &format!("declaration/{kind}/{identifier}")).await;
                assert_eq!((d["Identifier"].as_str(), d["ServerToken"].as_str()), (Some(identifier), Some(server_token)), "the declaration is the one the items named");
                held.push((d["Type"].as_str().unwrap().to_owned(), identifier.to_owned(), server_token.to_owned()));
            }
        }
        (tok, held)
    }

    /// The status report of a device that has applied what it holds.
    fn status_of(held: &[(String, String, String)], valid: &str) -> Vec<u8> {
        let entry = |id: &str, tok: &str| json!({"identifier": id, "server-token": tok, "active": true, "valid": valid});
        let (mut configurations, mut activations, mut management) = (Vec::new(), Vec::new(), Vec::new());
        for (_, id, tok) in held {
            match id.as_str() {
                i if i.ends_with(".act") => activations.push(entry(i, tok)),
                "fc.capabilities" | "fc.org" => management.push(entry(id, tok)),
                i => configurations.push(entry(i, tok)),
            }
        }
        json!({"StatusItems": {"device.operating-system.version": "17.4", "management.declarations": {
            "configurations": configurations, "activations": activations, "assets": [], "management": management}}})
        .to_string()
        .into_bytes()
    }
}

fn woken(nodes: &[&Node], id: &str) -> usize {
    nodes.iter().map(|n| n.pusher.count(id)).sum()
}

// ---------------------------------------------------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blueprint_reaches_devices_through_a_group_and_a_change_wakes_only_the_devices_it_changes() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let (a, b) = (start_node().await, start_node().await);
    let (api_a, api_b) = (Api::new(&a.base), Api::new(&b.base));
    api_a.set("auth.require_own_certificates", "false").await;
    api_a.set("desired.poll_interval_ms", "50").await;
    let both = [&a, &b];

    let run = uuid::Uuid::new_v4().simple().to_string();
    let tag = &run[..8];
    let (d1, d2, d3) = (Sim::new(&format!("dse-{tag}-1"), false), Sim::new(&format!("dse-{tag}-2"), false), Sim::new(&format!("dse-{tag}-3"), false));
    let person = Sim::new(&format!("dse-{tag}-ue"), true);
    for d in [&d1, &d2, &d3, &person] {
        d.enroll(&a.base).await;
    }
    // Enrolling made no state and queued nothing: nothing is assigned to anyone.
    assert_eq!(d1.tokens(&a.base).await, fc_domain::ddm::empty_token());
    assert!(d1.drain(&a.base).await.is_empty());

    // A group, a blueprint, an assignment: all through instance B.
    let g = api_b.groups.create(CreateGroupRequest { name: format!("ops-{tag}"), ..Default::default() }).await.unwrap().into_owned();
    let changed = api_b.groups.change_members(ChangeGroupMembersRequest { id: g.id.clone(), add_enrollment_ids: vec![d1.id.clone(), d2.id.clone(), person.id.clone()], ..Default::default() }).await.unwrap().into_owned();
    assert_eq!((changed.added, changed.reconciling), (3, 0), "nothing is assigned to the group yet");
    let bp = api_b
        .blueprints
        .create(CreateBlueprintRequest { name: format!("baseline-{tag}"), enabled: true, items: vec![pass_item(8), command_item("restart", "RestartDevice"), command_item("info", "SecurityInfo")], ..Default::default() })
        .await
        .unwrap()
        .into_owned();
    let dry = api_b.blueprints.dry_run(DryRunRequest { kind: DryRunKind::DRY_RUN_KIND_ASSIGN.into(), blueprint_id: bp.id.clone(), group_ids: vec![g.id.clone()], ..Default::default() }).await.unwrap().into_owned();
    assert_eq!((dry.upper_bound, dry.exact_known, dry.exact), (3, true, 3), "the dry run says how many it would touch");
    let assigned = api_b.blueprints.assign(AssignBlueprintRequest { blueprint_id: bp.id.clone(), group_ids: vec![g.id.clone()], ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(assigned.groups, 1);
    api_a.job_done(assigned.reconcile_job_id).await;
    api_a.no_work_left().await;

    // The devices that are members are told; the other is not.
    eventually(Duration::from_secs(10), "the members to be woken", || async { [&d1, &d2, &person].iter().all(|d| woken(&both, &d.id) >= 1) }).await;
    assert_eq!(woken(&both, &d3.id), 0);
    let handed = d1.drain(&a.base).await;
    assert!(handed.contains(&"DeclarativeManagement".to_string()) && handed.contains(&"RestartDevice".to_string()) && handed.contains(&"SecurityInfo".to_string()), "{handed:?}");
    let handed_d2 = d2.drain(&b.base).await;
    assert!(handed_d2.contains(&"DeclarativeManagement".to_string()), "any instance answers any device: {handed_d2:?}");
    let handed_ue = person.drain(&a.base).await;
    assert!(handed_ue.contains(&"DeclarativeManagement".to_string()) && handed_ue.contains(&"SecurityInfo".to_string()), "{handed_ue:?}");
    assert!(!handed_ue.contains(&"RestartDevice".to_string()), "a person's own device is not sent what Apple does not allow there: {handed_ue:?}");
    assert!(d3.drain(&a.base).await.is_empty());

    // The device syncs: tokens, items, each declaration. The same answers from either instance.
    let (t1, held1) = d1.sync(&a.base).await;
    let (t2, held2) = d2.sync(&b.base).await;
    assert_ne!(t1, fc_domain::ddm::empty_token());
    assert_eq!(t1, t2, "devices with the same declarations have the same token");
    assert_eq!(held1, held2);
    let types: Vec<&str> = held1.iter().map(|(t, _, _)| t.as_str()).collect();
    assert!(types.contains(&PASS) && types.contains(&"com.apple.configuration.management.status-subscriptions") && types.contains(&"com.apple.activation.simple"), "{types:?}");
    let pass_body = d1.ddm_json(&a.base, &format!("declaration/configuration/fc.{}.pass", bp.id)).await;
    assert_eq!(pass_body["Payload"]["MinimumLength"], json!(8));
    assert_eq!(d1.ddm(&a.base, "declaration/configuration/fc.nothing", b"").await.0, 404);
    assert_eq!(d3.tokens(&a.base).await, fc_domain::ddm::empty_token());
    let (ue_token, ue_held) = person.sync(&a.base).await;
    assert!(ue_held.iter().any(|(t, _, _)| t == PASS), "the person's device has the declarations it may have");
    assert_ne!(ue_token, t1, "its status subscription asks only for the status items a User Enrollment may report, so its set differs");

    // Status: the device reports what it applied; compliance follows, from whichever instance is asked.
    assert_eq!(d1.ddm(&a.base, "status", &Sim::status_of(&held1, "valid")).await.0, 200);
    let c1 = api_b.compliance.get_enrollment(GetEnrollmentComplianceRequest { enrollment_id: d1.id.clone(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(c1.declarations_token, t1);
    assert_eq!(c1.os_version, "17.4");
    assert_eq!(c1.blueprints[0].state, ComplianceState::COMPLIANCE_STATE_COMPLIANT, "{:?}", c1.blueprints[0].items.iter().map(|i| (&i.item_id, &i.state, &i.detail)).collect::<Vec<_>>());
    assert_eq!(d2.ddm(&b.base, "status", &Sim::status_of(&held2, "invalid")).await.0, 200);
    let c2 = api_a.compliance.get_enrollment(GetEnrollmentComplianceRequest { enrollment_id: d2.id.clone(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(c2.blueprints[0].state, ComplianceState::COMPLIANCE_STATE_FAILED);
    assert_eq!(person.ddm(&a.base, "status", &Sim::status_of(&ue_held, "valid")).await.0, 200);
    let cu = api_a.compliance.get_enrollment(GetEnrollmentComplianceRequest { enrollment_id: person.id.clone(), ..Default::default() }).await.unwrap().into_owned();
    let restart = cu.blueprints[0].items.iter().find(|i| i.item_id == "restart").unwrap();
    assert_eq!(restart.state, ComplianceState::COMPLIANCE_STATE_NOT_APPLICABLE);
    assert!(restart.detail.contains("RestartDevice"), "{}", restart.detail);
    assert_eq!(cu.blueprints[0].state, ComplianceState::COMPLIANCE_STATE_COMPLIANT, "what does not apply does not count against the device");
    // The events a product reads say what happened.
    let kinds: Vec<String> = sqlx::query_scalar("SELECT DISTINCT kind FROM events WHERE enrollment_id = $1 OR enrollment_id = ''").bind(&d1.id).fetch_all(&pool).await.unwrap();
    for k in ["desired_state_changed", "ddm_status", "reconcile_finished", "blueprint_changed", "assignment_changed", "group_changed"] {
        assert!(kinds.contains(&k.to_owned()), "no {k} event in {kinds:?}");
    }

    // The blueprint changes: every member's declarations change, and only the members are woken.
    let before: Vec<usize> = [&d1, &d2, &person, &d3].iter().map(|d| woken(&both, &d.id)).collect();
    let updated = api_b
        .blueprints
        .update(UpdateBlueprintRequest { id: bp.id.clone(), name: bp.name.clone(), enabled: true, items: vec![pass_item(12), command_item("restart", "RestartDevice"), command_item("info", "SecurityInfo")], expected_revision: bp.revision, ..Default::default() })
        .await
        .unwrap()
        .into_owned();
    api_a.job_done(updated.reconcile_job_id).await;
    api_a.no_work_left().await;
    eventually(Duration::from_secs(10), "the members to be woken again", || async { [&d1, &d2, &person].iter().zip(&before).all(|(d, n)| woken(&both, &d.id) > *n) }).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(woken(&both, &d3.id), before[3], "a device outside the group is not woken");
    let (t1b, held1b) = d1.sync(&b.base).await;
    assert_ne!(t1b, t1, "the token follows the content");
    assert_eq!(d1.ddm_json(&a.base, &format!("declaration/configuration/fc.{}.pass", bp.id)).await["Payload"]["MinimumLength"], json!(12));
    let changed_ids: Vec<&str> = held1.iter().zip(&held1b).filter(|(x, y)| x.2 != y.2).map(|(x, _)| x.1.as_str()).collect();
    assert_eq!(changed_ids, [format!("fc.{}.pass", bp.id).as_str()], "only the configuration that changed has a new server token: the device fetches that one");
    // A stale editor is refused.
    let stale = api_b.blueprints.update(UpdateBlueprintRequest { id: bp.id.clone(), name: bp.name.clone(), enabled: true, expected_revision: bp.revision, ..Default::default() }).await;
    assert!(stale.is_err());
    // Drain what was queued, so what follows is only the next change.
    for (d, base) in [(&d1, &a.base), (&d2, &b.base), (&person, &a.base)] {
        d.drain(base).await;
    }

    // One member leaves the group: that device alone is looked at, told, and its declarations are taken away.
    let before: Vec<usize> = [&d1, &d2, &person, &d3].iter().map(|d| woken(&both, &d.id)).collect();
    let left = api_a.groups.change_members(ChangeGroupMembersRequest { id: g.id.clone(), remove_enrollment_ids: vec![d2.id.clone()], ..Default::default() }).await.unwrap().into_owned();
    assert_eq!((left.removed, left.reconciling), (1, 1));
    api_b.no_work_left().await;
    eventually(Duration::from_secs(10), "the device that left to be woken", || async { woken(&both, &d2.id) > before[1] }).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!([woken(&both, &d1.id), woken(&both, &person.id), woken(&both, &d3.id)], [before[0], before[2], before[3]], "nobody else is woken");
    assert_eq!(d2.tokens(&a.base).await, fc_domain::ddm::empty_token());
    assert_eq!(d1.tokens(&a.base).await, t1b, "the others' tokens did not move");
    assert!(d2.drain(&a.base).await.contains(&"DeclarativeManagement".to_string()));

    // Deleting the blueprint takes the rest away.
    let deleted = api_a.blueprints.delete(DeleteBlueprintRequest { id: bp.id.clone(), ..Default::default() }).await.unwrap().into_owned();
    api_a.job_done(deleted.reconcile_job_id).await;
    assert_eq!(d1.tokens(&a.base).await, fc_domain::ddm::empty_token());
    // A group with nothing assigned may be deleted.
    api_a.groups.delete(DeleteGroupRequest { id: g.id.clone(), ..Default::default() }).await.unwrap();
    let _ = &api_a.commands;
    a.stop().await;
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_instances_share_a_reconcile_and_each_device_is_looked_at_once() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let (a, b) = (start_node().await, start_node().await);
    let api = Api::new(&a.base);
    api.set("auth.require_own_certificates", "false").await;
    api.set("desired.poll_interval_ms", "50").await;
    api.set("desired.reconcile_batch", "25").await;
    let http = reqwest::Client::new();
    let (before_a, before_b) = (changed_total(&http, &a.base).await, changed_total(&http, &b.base).await);

    // 200 devices that are rows, in four groups, and a blueprint assigned to all four at once.
    let tag = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let ids: Vec<String> = (0..200).map(|i| format!("dse-{tag}-{i:04}")).collect();
    sqlx::query(
        "INSERT INTO enrollments (id, kind, enabled, topic, push_token, push_magic, model, os_version, os_num, platform)
         SELECT i, 'device', true, $2, '\\x0102', 'm', 'iPhone15,2', '17.0', 17000000, 'iOS' FROM unnest($1::text[]) i",
    )
    .bind(&ids)
    .bind(TOPIC)
    .execute(&pool)
    .await
    .unwrap();
    let mut groups = Vec::new();
    for (n, chunk) in ids.chunks(50).enumerate() {
        let g = api.groups.create(CreateGroupRequest { name: format!("share-{tag}-{n}"), ..Default::default() }).await.unwrap().into_owned();
        api.groups.change_members(ChangeGroupMembersRequest { id: g.id.clone(), add_enrollment_ids: chunk.to_vec(), ..Default::default() }).await.unwrap();
        groups.push(g.id);
    }
    let bp = api.blueprints.create(CreateBlueprintRequest { name: format!("share-{tag}"), enabled: true, items: vec![pass_item(6)], ..Default::default() }).await.unwrap().into_owned();
    let assigned = Api::new(&b.base).blueprints.assign(AssignBlueprintRequest { blueprint_id: bp.id.clone(), group_ids: groups.clone(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(assigned.groups, 4);
    api.job_done(assigned.reconcile_job_id).await;
    api.no_work_left().await;

    // Every device has its state and its one command; the two instances together looked at each device once.
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM device_state WHERE enrollment_id LIKE $1").bind(format!("dse-{tag}-%")).fetch_one(&pool).await.unwrap(), 200);
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM command_queue WHERE enrollment_id LIKE $1").bind(format!("dse-{tag}-%")).fetch_one(&pool).await.unwrap(), 200);
    let looked = (changed_total(&http, &a.base).await - before_a) + (changed_total(&http, &b.base).await - before_b);
    assert_eq!(looked, 200.0, "two instances, one reconcile: each device was rewritten once, not twice");
    let job = api.reconcile.get_job(GetReconcileJobRequest { id: assigned.reconcile_job_id, ..Default::default() }).await.unwrap().into_owned();
    assert_eq!((job.processed, job.changed, job.commands, job.state.as_str()), (200, 200, 200, "done"));
    assert!(job.batches >= 8, "a job of 200 devices in batches of 25 is at least 8 batches: {}", job.batches);

    // Doing it again changes nothing.
    let again = api.reconcile.reconcile_blueprint(ReconcileBlueprintRequest { blueprint_id: bp.id.clone(), ..Default::default() }).await.unwrap().into_owned();
    api.job_done(again.id).await;
    let done = api.reconcile.get_job(GetReconcileJobRequest { id: again.id, ..Default::default() }).await.unwrap().into_owned();
    assert_eq!((done.processed, done.changed, done.commands), (200, 0, 0));
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM command_queue WHERE enrollment_id LIKE $1").bind(format!("dse-{tag}-%")).fetch_one(&pool).await.unwrap(), 200);
    a.stop().await;
    b.stop().await;
}

/// How many devices this instance's reconciler has rewritten.
async fn changed_total(http: &reqwest::Client, base: &str) -> f64 {
    let text = http.get(format!("{base}/metrics")).header("Authorization", format!("Bearer {API_KEY}")).send().await.unwrap().text().await.unwrap();
    text.lines().find_map(|l| l.strip_prefix("fleetcore_reconcile_devices_total{outcome=\"changed\"} ").and_then(|v| v.trim().parse().ok())).unwrap_or(0.0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_management_api_takes_a_caller_id_scope_rings_history_previews_presets_and_listings() {
    use fc_api::connectrpc::error::ErrorCode;
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let a = start_node().await;
    let api = Api::new(&a.base);
    let scope = r#"{"field":"platform","op":"in","value":["iOS","iPadOS"]}"#.to_owned();
    let rings = r#"[{"name":"all","percent":100,"after_seconds":0}]"#.to_owned();

    let created = api
        .blueprints
        .create(CreateBlueprintRequest { id: "parity-bp".into(), name: "parity".into(), enabled: true, items: vec![pass_item(6)], scope_json: scope.clone(), rings_json: rings.clone(), ..Default::default() })
        .await
        .unwrap()
        .into_owned();
    assert_eq!((created.id.as_str(), created.revision), ("parity-bp", 1));
    assert_eq!((created.scope_json.as_str(), created.rings_json.as_str()), (scope.as_str(), rings.as_str()));

    let duplicate = api.blueprints.create(CreateBlueprintRequest { id: "parity-bp".into(), name: "dup".into(), enabled: true, ..Default::default() }).await.unwrap_err();
    assert_eq!(duplicate.code, ErrorCode::AlreadyExists);
    let bad = api
        .blueprints
        .create(CreateBlueprintRequest { id: "parity-bad".into(), name: "bad".into(), enabled: true, scope_json: r#"{"field":"no_such_field","op":"eq","value":"x"}"#.into(), ..Default::default() })
        .await
        .unwrap_err();
    assert_eq!(bad.code, ErrorCode::InvalidArgument);
    assert!(bad.message.as_deref().unwrap_or_default().contains("unprocessable"), "{bad:?}");
    assert!(api.blueprints.get(GetBlueprintRequest { id: "parity-bad".into(), ..Default::default() }).await.is_err(), "nothing was stored");

    // The listing leaves a profile's bytes out; a read of one has them (here a declaration, so both carry its JSON).
    let listed = api.blueprints.list(ListBlueprintsRequest { limit: 10, ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(listed.blueprints.iter().map(|b| b.id.as_str()).collect::<Vec<_>>(), vec!["parity-bp"]);

    let updated = api
        .blueprints
        .update(UpdateBlueprintRequest { id: "parity-bp".into(), name: "parity two".into(), enabled: true, items: vec![pass_item(8)], scope_json: scope.clone(), rings_json: rings.clone(), ..Default::default() })
        .await
        .unwrap()
        .into_owned();
    assert_eq!(updated.blueprint.as_option().unwrap().revision, 2);
    let revs = api.blueprints.list_revisions(ListBlueprintRevisionsRequest { id: "parity-bp".into(), limit: 10, ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(revs.revisions.iter().map(|r| r.revision).collect::<Vec<_>>(), vec![2, 1]);
    let one = api.blueprints.get_revision(GetBlueprintRevisionRequest { id: "parity-bp".into(), revision: 1, ..Default::default() }).await.unwrap().into_owned();
    assert_eq!((one.name.as_str(), one.revision), ("parity", 1));
    assert_eq!(one.items[0].payload_json, json!({"MinimumLength": 6}).to_string());
    assert!(api.blueprints.get_revision(GetBlueprintRevisionRequest { id: "parity-bp".into(), revision: 0, ..Default::default() }).await.is_err());

    // A preview and a draft preview: no device is enrolled in this test, so both are empty and the draft wrote nothing.
    let p = api.blueprints.preview(PreviewBlueprintRequest { id: "parity-bp".into(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(p.devices_in_scope, 0);
    let d = api.blueprints.preview_draft(PreviewBlueprintDraftRequest { id: "parity-bp".into(), scope_json: scope.clone(), rings_json: rings.clone(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!((d.devices_in_scope, d.rollout.clone()), (0, p.rollout.clone()));

    let presets = api.blueprints.presets(PresetsRequest::default()).await.unwrap().into_owned();
    assert!(!presets.presets.is_empty());
    assert!(presets.presets.iter().all(|p| !p.name.is_empty() && p.parameters_json.contains("\"required\"")));

    let missing = api.blueprints.list_applications(ListBlueprintApplicationsRequest { id: "nobody".into(), ..Default::default() }).await.unwrap_err();
    assert_eq!(missing.code, ErrorCode::NotFound);
    let none = api.blueprints.list_applications(ListBlueprintApplicationsRequest { id: "parity-bp".into(), ..Default::default() }).await.unwrap().into_owned();
    assert!(none.applications.is_empty() && none.next_page_token.is_empty());
    let bad_state = api
        .blueprints
        .list_applications(ListBlueprintApplicationsRequest { id: "parity-bp".into(), query: ApplicationQuery { state: "nonsense".into(), ..Default::default() }.into(), ..Default::default() })
        .await
        .unwrap_err();
    assert_eq!(bad_state.code, ErrorCode::InvalidArgument);
    assert!(bad_state.message.as_deref().unwrap_or_default().contains("unprocessable"));

    let cov = api.ddm.coverage(DdmCoverageRequest::default()).await.unwrap().into_owned();
    assert!(cov.items.iter().any(|i| i.blueprint == "parity-bp" && i.kind == "declaration" && i.delivery == "declarative"), "{:?}", cov.items);
    let ghost = api.ddm.device_state(DdmDeviceStateRequest { enrollment_id: "ghost".into(), ..Default::default() }).await.unwrap_err();
    assert_eq!(ghost.code, ErrorCode::NotFound);

    let back = api.blueprints.rollback(RollbackBlueprintRequest { id: "parity-bp".into(), revision: 1, ..Default::default() }).await.unwrap().into_owned();
    assert_eq!((back.name.as_str(), back.revision), ("parity", 3));

    let summary = api.commands.queue_summary(QueueSummaryRequest { stale_after_seconds: 60, ..Default::default() }).await.unwrap().into_owned();
    assert!(summary.pending_by_enrollment.is_empty(), "no commands are queued");

    a.stop().await;
}
