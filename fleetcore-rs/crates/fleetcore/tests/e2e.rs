//! Two fleetcore instances in this process, one PostgreSQL database, and a simulated device that signs every
//! request the way a real one does (a detached CMS signature in `Mdm-Signature`). Needs `DATABASE_URL`.
//!
//! `cargo test -p fleetcore` runs the end-to-end tests. They share one database and change settings that every
//! instance on it reads, so they run one at a time (`SERIAL`). The load check is `#[ignore]`d:
//! `cargo test -p fleetcore --release -- --ignored --nocapture`.

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{CertificateSet, DigestAlgorithmIdentifiers, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos};
use der::asn1::{ObjectIdentifier as Oid, OctetString, SetOfVec};
use der::{Any, Decode, Encode};
use fc_api::connectrpc::client::{ClientConfig, HttpClient};
use fc_api::connectrpc::error::{ConnectError, ErrorCode};
use fc_api::v1::*;
use fc_app::ports::{PushOutcome, Pusher};
use fc_domain::{EnrollmentId, PushInfo};
use fleetcore::{DbSettings, Options, PgPool, Running, Settings};
use futures::StreamExt;
use rcgen::{CertificateParams, DnType, KeyPair, SigningKey};
use sha2::{Digest, Sha256};
use spki::AlgorithmIdentifierOwned;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use x509_cert::attr::Attribute;
use x509_cert::Certificate;

// The SCEP client fc-pki's own tests use, written from the RFC and independent of fc-pki's builders: included here as
// test code, so a device in these tests enrolls the way a real one does.
#[path = "../../fc-pki/tests/common/mod.rs"]
mod scep_client;
use fc_pki::ContentCipher;
use scep_client::{CsrOpts, Digest1, ReqOpts};
use std::sync::OnceLock;

const API_KEY: &str = "e2e-api-key-0123456789abcdef0123456789";
const MASTER_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const DEVICE_KEY: &str = include_str!("fixtures/device_key.pem");
const OTHER_KEY: &str = include_str!("fixtures/other_key.pem");
const PUSH_KEY: &str = include_str!("fixtures/push_key.pem");
const TOPIC: &str = "com.apple.mgmt.External.e2e0a1b2";

/// Every test that touches settings, exceptions or the wake-up queue holds this for its whole run.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ---------------------------------------------------------------------------------------------------------------
// Instances
// ---------------------------------------------------------------------------------------------------------------

/// Records the wake-ups an instance sends.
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
        let mut sent = self.sent.lock().unwrap();
        for (id, _) in targets {
            sent.push(id.0.clone());
        }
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

/// The code of a failed call.
fn code<T>(r: Result<T, ConnectError>) -> ErrorCode {
    match r {
        Ok(_) => panic!("the call was expected to fail"),
        Err(e) => e.code,
    }
}

fn database_url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL must name a scratch PostgreSQL database")
}

fn db() -> DbSettings {
    DbSettings { database_url: database_url(), max_connections: 30 }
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

/// Starts one instance on its own pool and port. `event_poll` is how often its open event streams re-read when
/// no notification comes.
async fn start_node(event_poll: Duration) -> Node {
    start_node_with(event_poll, false).await
}

/// `real_authority`: the production authority (RSA 4096, a few seconds to make the first time). Otherwise the
/// authority is made with a 2048-bit key (`SmallKeyFactory`, which exists only in test builds), so tests do not wait.
async fn start_node_with(event_poll: Duration, real_authority: bool) -> Node {
    let pool = fleetcore::connect(&db()).await.unwrap();
    let pusher = Arc::new(FakePusher::default());
    let app_cfg = fc_app::Config {
        push_poll_interval: Duration::from_millis(100),
        last_seen_interval: Duration::from_millis(500),
        ..Default::default()
    };
    let opts = Options {
        pusher: Some(pusher.clone()),
        app: Some(app_cfg),
        http: Some(Box::new(move |c| c.event_poll_interval = event_poll)),
        authority: (!real_authority).then(|| Arc::new(fleetcore::authority::SmallKeyFactory { bits: 2048 }) as Arc<dyn fc_app::ports::AuthorityFactory>),
    };
    let running = fleetcore::assemble(pool, &settings(), opts).await.unwrap();
    // Until the listener is connected the instance would not cache certificates or hear about changes.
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

async fn migrated_pool() -> PgPool {
    let pool = fleetcore::connect(&db()).await.unwrap();
    fleetcore::migrate(&pool).await.unwrap();
    pool
}

// ---------------------------------------------------------------------------------------------------------------
// The management API, through the generated client
// ---------------------------------------------------------------------------------------------------------------

fn client_config(base: &str, key: Option<&str>) -> ClientConfig {
    client_config_as(base, key, None)
}

/// `actor` is sent as `X-Actor`, as a console would to say who is asking.
fn client_config_as(base: &str, key: Option<&str>, actor: Option<&str>) -> ClientConfig {
    let mut c = ClientConfig::new(base.parse().unwrap());
    if let Some(k) = key {
        c = c.with_default_header("authorization", format!("Bearer {k}"));
    }
    if let Some(a) = actor {
        c = c.with_default_header("x-actor", a.to_owned());
    }
    c
}

struct Api {
    commands: CommandServiceClient<HttpClient>,
    enrollments: EnrollmentServiceClient<HttpClient>,
    push_certs: PushCertServiceClient<HttpClient>,
    events: EventServiceClient<HttpClient>,
    system: SystemServiceClient<HttpClient>,
    settings: SettingsServiceClient<HttpClient>,
    exceptions: CertExceptionServiceClient<HttpClient>,
    links: EnrollmentLinkServiceClient<HttpClient>,
    authority: AuthorityServiceClient<HttpClient>,
}

impl Api {
    fn new(base: &str, key: Option<&str>) -> Self {
        Self::build(base, key, None)
    }

    /// The management API with the API key, calling as `actor`.
    fn as_actor(base: &str, actor: &str) -> Self {
        Self::build(base, Some(API_KEY), Some(actor))
    }

    fn build(base: &str, key: Option<&str>, actor: Option<&str>) -> Self {
        let cfg = || client_config_as(base, key, actor);
        Self {
            settings: SettingsServiceClient::new(HttpClient::plaintext(), cfg()),
            exceptions: CertExceptionServiceClient::new(HttpClient::plaintext(), cfg()),
            links: EnrollmentLinkServiceClient::new(HttpClient::plaintext(), cfg()),
            authority: AuthorityServiceClient::new(HttpClient::plaintext(), cfg()),
            commands: CommandServiceClient::new(HttpClient::plaintext(), cfg()),
            enrollments: EnrollmentServiceClient::new(HttpClient::plaintext(), cfg()),
            push_certs: PushCertServiceClient::new(HttpClient::plaintext(), cfg()),
            events: EventServiceClient::new(HttpClient::plaintext(), cfg()),
            system: SystemServiceClient::new(HttpClient::plaintext(), cfg()),
        }
    }
}

#[derive(Debug, Clone)]
struct Seen {
    kind: String,
    enrollment: String,
    payload: serde_json::Value,
    cursor: (u64, u64),
}

#[derive(Debug)]
enum Msg {
    /// One batch (empty for a heartbeat).
    Batch(Vec<Seen>),
    Failed(ErrorCode),
    Ended,
}

/// Opens an event stream in a task and forwards what it reads. The task owns the stream, so its type never has
/// to be named; aborting the task closes the stream.
fn open_stream(base: &str, shard: u32, after: Option<(u64, u64)>, kinds: &[&str]) -> (mpsc::Receiver<Msg>, JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(256);
    let client = EventServiceClient::new(HttpClient::plaintext(), client_config(base, Some(API_KEY)));
    let req = StreamEventsRequest {
        shard,
        after: after.map(|(txid, seq)| EventCursor { txid, seq, ..Default::default() }).into(),
        kinds: kinds.iter().map(|k| (*k).to_owned()).collect(),
        ..Default::default()
    };
    let task = tokio::spawn(async move {
        let mut stream = match client.stream(req).await {
            Ok(s) => s,
            Err(e) => {
                let _ = tx.send(Msg::Failed(e.code)).await;
                return;
            }
        };
        loop {
            match stream.message().await {
                Ok(Some(view)) => {
                    let batch = view.to_owned_message();
                    let events = batch
                        .events
                        .iter()
                        .map(|e| Seen {
                            kind: e.kind.clone(),
                            enrollment: e.enrollment_id.clone(),
                            payload: serde_json::from_str(&e.payload_json).unwrap(),
                            cursor: (e.cursor.txid, e.cursor.seq),
                        })
                        .collect();
                    if tx.send(Msg::Batch(events)).await.is_err() {
                        return;
                    }
                }
                Ok(None) => {
                    let _ = tx.send(Msg::Ended).await;
                    return;
                }
                Err(e) => {
                    let _ = tx.send(Msg::Failed(e.code)).await;
                    return;
                }
            }
        }
    });
    (rx, task)
}

/// The next `n` events of `udid` from the stream, in order.
async fn gather(rx: &mut mpsc::Receiver<Msg>, udid: &str, n: usize, within: Duration) -> Vec<Seen> {
    let mut got = Vec::new();
    let deadline = tokio::time::Instant::now() + within;
    while got.len() < n {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some(Msg::Batch(events))) => got.extend(events.into_iter().filter(|e| e.enrollment == udid)),
            Ok(Some(other)) => panic!("the stream broke: {other:?}"),
            Ok(None) => panic!("the stream task ended"),
            Err(_) => panic!("only {} of {n} events arrived within {within:?}: {got:?}", got.len()),
        }
    }
    got
}

/// Asserts that no event of `udid` arrives for `quiet`.
async fn expect_nothing(rx: &mut mpsc::Receiver<Msg>, udid: &str, quiet: Duration) {
    let deadline = tokio::time::Instant::now() + quiet;
    while let Ok(m) = tokio::time::timeout_at(deadline, rx.recv()).await {
        match m {
            Some(Msg::Batch(events)) => assert!(events.iter().all(|e| e.enrollment != udid), "unexpected events: {events:?}"),
            other => panic!("the stream broke: {other:?}"),
        }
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

/// A detached CMS SignedData over `body`, signed with `key`, carrying `cert`, as Apple's devices send it:
/// signed attributes (content type and message digest), SHA-256, RSA.
fn mdm_signature(key: &KeyPair, cert: &Certificate, body: &[u8]) -> String {
    let attrs = SetOfVec::try_from(vec![
        attr(CONTENT_TYPE, Any::encode_from(&ID_DATA).unwrap()),
        attr(MESSAGE_DIGEST, Any::encode_from(&OctetString::new(Sha256::digest(body).to_vec()).unwrap()).unwrap()),
    ])
    .unwrap();
    // The signature covers the attributes encoded as a SET (RFC 5652, 5.4); the key hashes them with SHA-256.
    let signature = key.sign(&attrs.to_der().unwrap()).unwrap();
    let si = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: cert.tbs_certificate.issuer.clone(),
            serial_number: cert.tbs_certificate.serial_number.clone(),
        }),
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

/// A request ready to send: body and signature.
#[derive(Clone)]
struct Prepared {
    sig: String,
    body: Vec<u8>,
    checkin: bool,
    /// The query of the URL the profile gave the device (an enrollment link's parameters), without the `?`.
    query: String,
}

struct Sim {
    udid: String,
    key: Arc<KeyPair>,
    cert: Certificate,
    query: String,
}

impl Sim {
    fn new(key: Arc<KeyPair>, udid: &str, cn: &str) -> Self {
        let der = self_signed(&key, |p| p.distinguished_name.push(DnType::CommonName, cn)).der().to_vec();
        Self { udid: udid.to_owned(), key, cert: Certificate::from_der(&der).unwrap(), query: String::new() }
    }

    /// A device whose identity is the certificate the authority issued for `key`, the way a real device has it.
    fn issued(key: &rsa::RsaPrivateKey, udid: &str, cert_der: &[u8], query: &str) -> Self {
        use rsa::pkcs8::EncodePrivateKey;
        let pem = key.to_pkcs8_pem(Default::default()).unwrap();
        Self::with_cert(rsa_key(&pem), udid, cert_der, query)
    }

    fn with_cert(key: Arc<KeyPair>, udid: &str, cert_der: &[u8], query: &str) -> Self {
        Self { udid: udid.to_owned(), key, cert: Certificate::from_der(cert_der).unwrap(), query: query.to_owned() }
    }

    /// The same certificate, speaking for another device.
    fn as_device(&self, udid: &str) -> Self {
        Self { udid: udid.to_owned(), key: self.key.clone(), cert: self.cert.clone(), query: self.query.clone() }
    }

    fn sign(&self, body: Vec<u8>, checkin: bool) -> Prepared {
        Prepared { sig: mdm_signature(&self.key, &self.cert, &body), body, checkin, query: self.query.clone() }
    }

    fn authenticate(&self) -> Prepared {
        let u = &self.udid;
        self.sign(
            plist(&format!(
                "<key>MessageType</key><string>Authenticate</string><key>Topic</key><string>{TOPIC}</string><key>UDID</key><string>{u}</string>\
                 <key>SerialNumber</key><string>C02SIM{u:.6}</string><key>Model</key><string>Mac14,3</string><key>OSVersion</key><string>15.0</string>\
                 <key>DeviceName</key><string>simulated</string>"
            )),
            true,
        )
    }

    fn token_update(&self, token: &[u8]) -> Prepared {
        let u = &self.udid;
        let t = STANDARD.encode(token);
        self.sign(
            plist(&format!(
                "<key>MessageType</key><string>TokenUpdate</string><key>Topic</key><string>{TOPIC}</string><key>UDID</key><string>{u}</string>\
                 <key>Token</key><data>{t}</data><key>PushMagic</key><string>magic-{u}</string>"
            )),
            true,
        )
    }

    fn check_out(&self) -> Prepared {
        let u = &self.udid;
        self.sign(plist(&format!("<key>MessageType</key><string>CheckOut</string><key>Topic</key><string>{TOPIC}</string><key>UDID</key><string>{u}</string>")), true)
    }

    /// The certificate as a proxy passes it in a header: URL-escaped PEM.
    fn cert_header(&self) -> String {
        let b64 = STANDARD.encode(self.cert.to_der().unwrap());
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        pem.bytes().map(|b| if b.is_ascii_alphanumeric() { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
    }

    fn cert_sha256_hex(&self) -> String {
        Sha256::digest(self.cert.to_der().unwrap()).iter().map(|b| format!("{b:02x}")).collect()
    }

    fn user_authenticate(&self) -> Prepared {
        let u = &self.udid;
        self.sign(plist(&format!("<key>MessageType</key><string>UserAuthenticate</string><key>UDID</key><string>{u}</string>")), true)
    }

    fn idle(&self) -> Prepared {
        let u = &self.udid;
        self.sign(plist(&format!("<key>Status</key><string>Idle</string><key>UDID</key><string>{u}</string>")), false)
    }

    fn acknowledged(&self, command_uuid: &str) -> Prepared {
        let u = &self.udid;
        self.sign(
            plist(&format!(
                "<key>Status</key><string>Acknowledged</string><key>UDID</key><string>{u}</string><key>CommandUUID</key><string>{command_uuid}</string>"
            )),
            false,
        )
    }
}

fn plist(entries: &str) -> Vec<u8> {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>{entries}</dict></plist>"#
    )
    .into_bytes()
}

fn command_plist(uuid: &str) -> Vec<u8> {
    plist(&format!("<key>CommandUUID</key><string>{uuid}</string><key>Command</key><dict><key>RequestType</key><string>DeviceInformation</string></dict>"))
}

fn http_client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().unwrap()
}

fn url_of(base: &str, path: &str, query: &str) -> String {
    if query.is_empty() {
        format!("{base}/{path}")
    } else {
        format!("{base}/{path}?{query}")
    }
}

/// Sends a prepared request to `base` (PUT /mdm, as devices do) and returns the status and body.
async fn send(http: &reqwest::Client, base: &str, p: &Prepared) -> (u16, Vec<u8>) {
    let content_type = if p.checkin { "application/x-apple-aspen-mdm-checkin" } else { "application/x-apple-aspen-mdm" };
    let r = http
        .put(url_of(base, "mdm", &p.query))
        .header("Content-Type", content_type)
        .header("Mdm-Signature", &p.sig)
        .body(p.body.clone())
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.bytes().await.unwrap().to_vec())
}

/// Sends a request the way a proxy that ended TLS would pass it: no signature, the certificate in `header`.
async fn send_with_header(http: &reqwest::Client, base: &str, p: &Prepared, header: &str, value: &str) -> u16 {
    http.put(url_of(base, "mdm", &p.query))
        .header("Content-Type", if p.checkin { "application/x-apple-aspen-mdm-checkin" } else { "application/x-apple-aspen-mdm" })
        .header(header, value)
        .body(p.body.clone())
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

async fn ok_empty(http: &reqwest::Client, base: &str, p: &Prepared, what: &str) {
    let (status, body) = send(http, base, p).await;
    assert_eq!((status, body.len()), (200, 0), "{what}");
}

// ---------------------------------------------------------------------------------------------------------------
// Enrolling the real way: a code minted through the management API, the profile fetched from /enroll, a SCEP exchange
// with a key the device generated, and the issued certificate as the device's identity.
// ---------------------------------------------------------------------------------------------------------------

/// A few 2048-bit device keys, generated once per test binary (a real device generates its own).
fn device_key(i: usize) -> &'static rsa::RsaPrivateKey {
    static KEYS: OnceLock<Vec<rsa::RsaPrivateKey>> = OnceLock::new();
    &KEYS.get_or_init(|| (0..8).map(|_| rsa::RsaPrivateKey::new(&mut rand_core::OsRng, 2048).unwrap()).collect())[i % 8]
}

/// What a test needs to enroll devices: it mints on node B, fetches the profile and speaks SCEP to node A.
struct Ctx {
    http: reqwest::Client,
    a: String,
    api_b: Api,
    ca_der: Vec<u8>,
}

fn pem_to_der(pem: &str) -> Vec<u8> {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    STANDARD.decode(body).unwrap()
}

impl Ctx {
    async fn new(a: &Node, b: &Node) -> Ctx {
        let api_a = Api::as_actor(&a.base, "e2e");
        // Enrollment refuses until the server knows the address devices use; the profile carries it, and a device
        // here reaches the nodes by their own addresses regardless.
        api_a.settings.update(UpdateSettingsRequest { changes: vec![change("server.public_url", "\"https://mdm.e2e.example\"")], ..Default::default() }).await.unwrap();
        let ca_der = pem_to_der(&api_a.authority.get(GetAuthorityRequest::default()).await.unwrap().into_owned().cert_pem);
        Ctx { http: http_client(), a: a.base.clone(), api_b: Api::as_actor(&b.base, "e2e-mint"), ca_der }
    }
}

struct Minted {
    id: String,
    code: String,
}

async fn mint(api: &Api, params_json: &str, max_uses: u32, expires_in_seconds: u32) -> Minted {
    let m = api
        .links
        .mint(MintEnrollmentLinkRequest { params_json: params_json.to_owned(), max_uses, expires_in_seconds, ..Default::default() })
        .await
        .unwrap()
        .into_owned();
    assert_eq!(m.link.state, EnrollmentLinkState::ENROLLMENT_LINK_STATE_ACTIVE);
    Minted { id: m.link.id.clone(), code: m.code }
}

/// `GET /enroll?code=...`: the status and body.
async fn get_profile(http: &reqwest::Client, base: &str, code: Option<&str>) -> (u16, Vec<u8>) {
    let url = match code {
        Some(c) => format!("{base}/enroll?code={c}"),
        None => format!("{base}/enroll"),
    };
    let r = http.get(url).send().await.unwrap();
    let status = r.status().as_u16();
    if status == 200 {
        assert_eq!(r.headers()["content-type"], "application/x-apple-aspen-config");
    }
    (status, r.bytes().await.unwrap().to_vec())
}

struct ParsedProfile {
    challenge: String,
    scep_url: String,
    server_url: String,
    check_in_url: String,
    topic: String,
    ca_fingerprint: Vec<u8>,
    identifier: String,
}

/// Checks the profile is signed by the authority (when `signed`) and reads what a device reads from it.
fn parse_profile(bytes: &[u8], ca_der: &[u8], signed: bool) -> ParsedProfile {
    let plain = if signed {
        let v = fc_pki::cms_verify(bytes, None).expect("the profile is a CMS signature that verifies");
        assert_eq!(v.signer_cert_der, ca_der, "the profile is signed by the authority");
        v.content.expect("the profile is attached to its signature")
    } else {
        bytes.to_vec()
    };
    let root = plist::Value::from_reader_xml(plain.as_slice()).expect("the profile is an XML property list");
    let root = root.as_dictionary().unwrap();
    assert_eq!(root.get("PayloadType").and_then(|v| v.as_string()), Some("Configuration"));
    let payloads = root.get("PayloadContent").unwrap().as_array().unwrap();
    let of_type = |t: &str| payloads.iter().filter_map(|p| p.as_dictionary()).find(|d| d.get("PayloadType").and_then(|v| v.as_string()) == Some(t)).unwrap_or_else(|| panic!("no {t} payload"));
    let scep = of_type("com.apple.security.scep");
    let content = scep.get("PayloadContent").unwrap().as_dictionary().unwrap();
    let mdm = of_type("com.apple.mdm");
    assert_eq!(mdm.get("IdentityCertificateUUID"), scep.get("PayloadUUID"), "the MDM payload names the SCEP identity");
    let text = |d: &plist::Dictionary, k: &str| d.get(k).and_then(|v| v.as_string()).unwrap_or_else(|| panic!("no {k}")).to_owned();
    ParsedProfile {
        challenge: text(content, "Challenge"),
        scep_url: text(content, "URL"),
        server_url: text(mdm, "ServerURL"),
        check_in_url: text(mdm, "CheckInURL"),
        topic: text(mdm, "Topic"),
        ca_fingerprint: content.get("CAFingerprint").and_then(|v| v.as_data()).expect("a CA fingerprint").to_vec(),
        identifier: text(root, "PayloadIdentifier"),
    }
}

/// What the SCEP server answered.
#[derive(Debug)]
struct ScepAnswer {
    status: String,
    fail_info: Option<String>,
    /// The issued certificate, for a success.
    cert: Option<Vec<u8>>,
}

impl ScepAnswer {
    /// The issued certificate; the test fails, saying why, when the authority refused.
    fn granted(self) -> Vec<u8> {
        match self.cert {
            Some(c) => c,
            None => panic!("the authority refused: status {}, failInfo {:?}", self.status, self.fail_info),
        }
    }
}

/// What a device puts in a SCEP message: a CSR for `csr_key`, signed by `signer` (a throwaway self-signed certificate
/// for an enrollment, the certificate being renewed for a renewal).
struct ScepReq<'a> {
    signer_cert: &'a [u8],
    signer_key: &'a rsa::RsaPrivateKey,
    csr_key: &'a rsa::RsaPrivateKey,
    cn: &'a str,
    challenge: Option<&'a str>,
    /// "19" (PKCSReq) or "17" (RenewalReq).
    message_type: &'a str,
}

fn scep_message(ca_der: &[u8], r: &ScepReq) -> scep_client::Sent {
    let csr = scep_client::build_csr(r.csr_key, &CsrOpts { cn: r.cn, challenge: r.challenge, with_extensions: false });
    scep_client::pkcs_req(&ReqOpts {
        ca_cert_der: ca_der,
        signer_cert_der: r.signer_cert,
        signer_key: r.signer_key,
        csr_der: &csr,
        message_type: r.message_type,
        cipher: ContentCipher::Aes256,
        digest: Digest1::Sha256,
        transaction_id: &uuid::Uuid::new_v4().simple().to_string(),
    })
}

fn scep_answer(reply: &[u8], ca_der: &[u8], sent: &scep_client::Sent, r: &ScepReq) -> ScepAnswer {
    let rep = scep_client::parse_certrep(reply, ca_der);
    assert_eq!(rep.recipient_nonce, sent.sender_nonce, "the reply answers this request");
    let cert = (rep.status == "0").then(|| scep_client::extract_certificate(&rep, r.signer_cert, r.signer_key));
    ScepAnswer { status: rep.status, fail_info: rep.fail_info, cert }
}

/// One SCEP exchange: POST to `{base}/scep`. A refusal is an HTTP 200 with a failure CertRep, so the status is
/// asserted here.
async fn scep_exchange(http: &reqwest::Client, base: &str, ca_der: &[u8], r: &ScepReq<'_>) -> ScepAnswer {
    let sent = scep_message(ca_der, r);
    let resp = http.post(format!("{base}/scep?operation=PKIOperation")).header("Content-Type", "application/x-pki-message").body(sent.message.clone()).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 200, "SCEP answers a refusal as a failure CertRep, not as an HTTP error");
    assert_eq!(resp.headers()["content-type"], "application/x-pki-message");
    let reply = resp.bytes().await.unwrap();
    scep_answer(&reply, ca_der, &sent, r)
}

/// Enrolls a device with `challenge`: a first SCEP exchange with a throwaway self-signed certificate.
async fn scep_enroll(ctx: &Ctx, base: &str, key: &rsa::RsaPrivateKey, cn: &str, challenge: &str) -> ScepAnswer {
    let throwaway = scep_client::self_signed(key, cn);
    scep_exchange(&ctx.http, base, &ctx.ca_der, &ScepReq { signer_cert: &throwaway, signer_key: key, csr_key: key, cn, challenge: Some(challenge), message_type: "19" }).await
}

/// Renews with the certificate being renewed: no challenge.
async fn scep_renew(ctx: &Ctx, base: &str, key: &rsa::RsaPrivateKey, cn: &str, cert: &[u8]) -> ScepAnswer {
    scep_exchange(&ctx.http, base, &ctx.ca_der, &ScepReq { signer_cert: cert, signer_key: key, csr_key: key, cn, challenge: None, message_type: "17" }).await
}

/// A device with the certificate the authority issued it: code minted on B (with `params_json`), profile from A,
/// SCEP with A. Not yet authenticated.
async fn new_device_with(ctx: &Ctx, udid: &str, params_json: &str, key_index: usize) -> Sim {
    let m = mint(&ctx.api_b, params_json, 1, 0).await;
    let (status, bytes) = get_profile(&ctx.http, &ctx.a, Some(&m.code)).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&bytes));
    let profile = parse_profile(&bytes, &ctx.ca_der, true);
    let key = device_key(key_index);
    let answer = scep_enroll(ctx, &ctx.a, key, udid, &profile.challenge).await;
    let cert = answer.granted();
    Sim::issued(key, udid, &cert, profile.server_url.split_once('?').map_or("", |(_, q)| q))
}

async fn new_device(ctx: &Ctx, udid: &str) -> Sim {
    new_device_with(ctx, udid, "", 0).await
}

// ---------------------------------------------------------------------------------------------------------------
// The end-to-end test
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_instances_one_database_one_device() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    // A re-reads quickly; B only when notified, so what B's streams receive in time came through LISTEN/NOTIFY.
    let a = start_node(Duration::from_millis(300)).await;
    let b = start_node(Duration::from_secs(30)).await;
    let http = http_client();
    let api_a = Api::new(&a.base, Some(API_KEY));
    let api_b = Api::new(&b.base, Some(API_KEY));

    let run = uuid::Uuid::new_v4().simple().to_string();
    let udid = format!("E2E-{run}");
    // The device enrolls the real way: a code minted through B, the profile from A, SCEP with A, and the issued
    // certificate as its identity. `auth.require_own_certificates` is at its default (true) throughout.
    let ctx = Ctx::new(&a, &b).await;
    let device = new_device_with(&ctx, &udid, r#"{"team":"ops","batch":7}"#, 0).await;
    assert_eq!(device.query, "batch=7&team=ops", "the parameters given at mint ride in the profile's URLs");
    let shard = fc_domain::event::shard_of(&EnrollmentId(udid.clone()));

    // 8. Health first: both instances are up and ready.
    for n in [&a, &b] {
        for path in ["healthz", "readyz"] {
            let r = http.get(format!("{}/{path}", n.base)).send().await.unwrap();
            assert_eq!(r.status().as_u16(), 200, "{path}");
        }
    }

    // 1. The device enrolls through A.
    ok_empty(&http, &a.base, &device.authenticate(), "Authenticate").await;
    ok_empty(&http, &a.base, &device.token_update(&[0xAB; 32]), "TokenUpdate").await;
    let e = api_b.enrollments.get(GetEnrollmentRequest { id: udid.clone(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!((e.id.as_str(), e.enabled, e.topic.as_str()), (udid.as_str(), true, TOPIC));
    assert_eq!(e.kind, EnrollmentKind::ENROLLMENT_KIND_DEVICE);

    // 2. A push certificate and a command, through B.
    let push_key = rsa_key(PUSH_KEY);
    let push_cert = self_signed(&push_key, |p| {
        p.distinguished_name.push(DnType::CustomDnType(vec![0, 9, 2342, 19_200_300, 100, 1, 1]), TOPIC);
        p.distinguished_name.push(DnType::CommonName, "APSP:e2e");
    });
    let put = api_b
        .push_certs
        .put(PutPushCertRequest { cert_pem: push_cert.pem(), key_pem: PUSH_KEY.to_owned(), ..Default::default() })
        .await
        .unwrap()
        .into_owned();
    assert_eq!(put.topic, TOPIC);
    assert_eq!(api_a.push_certs.get(GetPushCertRequest::default()).await.unwrap().into_owned().topic, TOPIC);
    // A key that does not belong to the certificate is refused, for a person to read.
    let mismatch = api_b.push_certs.put(PutPushCertRequest { cert_pem: push_cert.pem(), key_pem: OTHER_KEY.to_owned(), ..Default::default() }).await;
    assert_eq!(code(mismatch), ErrorCode::InvalidArgument);

    let command_uuid = format!("CMD-{run}");
    let enqueue = || EnqueueRequest {
        command: command_plist(&command_uuid),
        enrollment_ids: vec![udid.clone()],
        idempotency_key: format!("key-{run}"),
        ..Default::default()
    };
    let first = api_b.commands.enqueue(enqueue()).await.unwrap().into_owned();
    assert_eq!((first.command_uuid.as_str(), first.request_type.as_str(), first.queued), (command_uuid.as_str(), "DeviceInformation", 1));
    let again = api_b.commands.enqueue(enqueue()).await.unwrap().into_owned();
    assert_eq!(again.queued, first.queued, "a repeat answers what the first call answered");
    let queue = api_a.commands.list_queue(ListQueueRequest { enrollment_id: udid.clone(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(queue.commands.len(), 1, "the repeat queued nothing more");
    assert_eq!(queue.commands[0].state, QueueState::QUEUE_STATE_QUEUED);
    // A command that is not a command is refused with words.
    let bad = api_b.commands.enqueue(EnqueueRequest { command: b"nope".to_vec(), enrollment_ids: vec![udid.clone()], ..Default::default() }).await;
    assert_eq!(code(bad), ErrorCode::InvalidArgument);

    // 3. Exactly one wake-up for the device, from one of the two instances.
    let wakes = || a.pusher.count(&udid) + b.pusher.count(&udid);
    let deadline = Instant::now() + Duration::from_secs(10);
    while wakes() == 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(wakes(), 1, "A sent {}, B sent {}", a.pusher.count(&udid), b.pusher.count(&udid));

    // 4. The device asks B and gets the command; it answers A and gets nothing back.
    let (status, body) = send(&http, &b.base, &device.idle()).await;
    assert_eq!(status, 200);
    let text = String::from_utf8(body).unwrap();
    assert!(text.contains(&command_uuid) && text.contains("DeviceInformation"), "{text}");
    ok_empty(&http, &a.base, &device.acknowledged(&command_uuid), "Acknowledged").await;
    let (status, body) = send(&http, &b.base, &device.idle()).await;
    assert_eq!((status, body.len()), (200, 0), "nothing is left to hand out");

    // 5. The event stream on B, from the start of the shard.
    let (mut rx, task_b) = open_stream(&b.base, u32::from(shard), None, &[]);
    let first_events = gather(&mut rx, &udid, 5, Duration::from_secs(10)).await;
    let kinds: Vec<_> = first_events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["certificate_issued", "authenticate", "token_update", "idle", "command_result"]);
    assert_eq!(first_events[2].payload["first"], true);
    assert_eq!(first_events[2].payload["url_params"], serde_json::json!({"team": "ops", "batch": "7"}), "the parameters given at mint come back on the first token_update");
    assert_eq!(first_events[0].payload["params"]["team"], "ops", "and on the event that says the certificate was issued");
    assert_eq!(first_events[1].payload["link_id"], first_events[0].payload["link_id"], "the authenticate names the code the certificate came from");
    assert_eq!(first_events[4].payload["command_uuid"], command_uuid.as_str());
    assert_eq!(first_events[4].payload["status"], "Acknowledged");
    let stored_cursor = first_events[4].cursor;

    // While the stream stays open, a new event produced through A reaches it. B re-reads only when notified.
    let at = Instant::now();
    let p = device.token_update(&[0xCD; 32]);
    let r = http
        .put(url_of(&a.base, "checkin", &p.query))
        .header("Content-Type", "application/x-apple-aspen-mdm-checkin")
        .header("Mdm-Signature", &p.sig)
        .body(p.body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    // The Idle sent to B above is normally throttled, but anything that empties B's caches (another test's
    // invalidation landing in the same bucket) lets it write a second idle event, so skip idle events here.
    let mut live = gather(&mut rx, &udid, 1, Duration::from_secs(5)).await;
    while live[0].kind == "idle" {
        live = gather(&mut rx, &udid, 1, Duration::from_secs(5)).await;
    }
    println!("event produced on A reached the stream on B in {:?}", at.elapsed());
    assert_eq!((live[0].kind.as_str(), &live[0].payload["first"]), ("token_update", &serde_json::json!(false)));

    // Resuming from the stored cursor returns only what came later.
    let (mut rx_a, task_a) = open_stream(&a.base, u32::from(shard), Some(stored_cursor), &[]);
    let mut later = gather(&mut rx_a, &udid, 1, Duration::from_secs(10)).await;
    while later[0].kind == "idle" {
        later = gather(&mut rx_a, &udid, 1, Duration::from_secs(10)).await;
    }
    assert_eq!(later[0].kind, "token_update");
    expect_nothing(&mut rx_a, &udid, Duration::from_millis(800)).await;
    // A missed notification costs a delay, not the event: a row written without NOTIFY is found by the poll.
    sqlx::query("INSERT INTO events (shard, kind, enrollment_id) VALUES ($1, 'idle', $2)")
        .bind(i16::try_from(shard).unwrap())
        .bind(&udid)
        .execute(&pool)
        .await
        .unwrap();
    let polled = gather(&mut rx_a, &udid, 1, Duration::from_secs(5)).await;
    assert_eq!(polled[0].kind, "idle");
    // A filter and a bad shard.
    let (mut rx_f, task_f) = open_stream(&a.base, u32::from(shard), None, &["authenticate"]);
    let only = gather(&mut rx_f, &udid, 1, Duration::from_secs(10)).await;
    assert_eq!(only[0].kind, "authenticate");
    expect_nothing(&mut rx_f, &udid, Duration::from_millis(500)).await;
    let (mut rx_bad, task_bad) = open_stream(&a.base, 64, None, &[]);
    assert!(matches!(rx_bad.recv().await, Some(Msg::Failed(ErrorCode::InvalidArgument))));
    assert_eq!(api_a.events.describe(DescribeEventsRequest::default()).await.unwrap().into_owned().shards, 64);
    for t in [task_a, task_f, task_bad] {
        t.abort();
    }

    // 6. A request signed by another certificate is refused, and changes nothing.
    let events_before = count_events(&pool, &udid).await;
    let stranger = Sim::new(rsa_key(OTHER_KEY), &udid, "someone else");
    for node in [&a, &b] {
        // 400, not 401: a 401 may make a real device unenroll itself.
        assert_eq!(send(&http, &node.base, &stranger.idle()).await.0, 400);
        assert_eq!(send(&http, &node.base, &stranger.token_update(&[1; 32])).await.0, 400);
        assert_eq!(send(&http, &node.base, &stranger.acknowledged(&command_uuid)).await.0, 400);
    }
    // The device's own certificate cannot speak for a second device either.
    let clone = device.as_device(&format!("CLONE-{run}"));
    assert_eq!(send(&http, &a.base, &clone.authenticate()).await.0, 400);
    assert_eq!(count_events(&pool, &udid).await, events_before);
    // Nothing of the clone's Authenticate took effect; the one thing kept is the request itself, for review.
    let clone_id = format!("CLONE-{run}");
    assert_eq!(count_events(&pool, &clone_id).await, 1);
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM events WHERE enrollment_id = $1 AND kind = 'cert_exception'").bind(&clone_id).fetch_one(&pool).await.unwrap(), 1);
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM enrollments WHERE id = $1").bind(&clone_id).fetch_one(&pool).await.unwrap(), 0);
    // The real device is unaffected.
    assert_eq!(send(&http, &b.base, &device.idle()).await.0, 200);

    // Other answers a device can get.
    let garbage = device.sign(b"this is not a plist".to_vec(), true);
    assert_eq!(send(&http, &a.base, &garbage).await.0, 400);
    assert_eq!(send(&http, &a.base, &device.user_authenticate()).await.0, 410);
    // A body over `device.max_body_bytes` is answered 413: see `settings_are_shared_validated_and_live`, which changes the
    // limit while the instances run (a 10 MiB body sent here would have the server answer before the client finishes writing).
    let unsigned = http.put(format!("{}/mdm", a.base)).body(device.idle().body).send().await.unwrap();
    assert_eq!(unsigned.status().as_u16(), 400);

    // 7. The management API needs its key; the queue shows the result; Forget removes the enrollment.
    let anon = Api::new(&a.base, None);
    assert_eq!(code(anon.system.version(VersionRequest::default()).await), ErrorCode::Unauthenticated);
    let wrong = Api::new(&a.base, Some("not-the-key"));
    assert_eq!(code(wrong.commands.queue_summary(QueueSummaryRequest::default()).await), ErrorCode::Unauthenticated);
    let basic = http
        .post(format!("{}/fleetcore.v1.SystemService/Version", a.base))
        .basic_auth("fleetcore", Some(API_KEY))
        .header("Content-Type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(basic.status().as_u16(), 200);
    assert!(!api_a.system.version(VersionRequest::default()).await.unwrap().into_owned().version.is_empty());

    let queue = api_a
        .commands
        .list_queue(ListQueueRequest { enrollment_id: udid.clone(), include_results: true, ..Default::default() })
        .await
        .unwrap()
        .into_owned();
    assert_eq!(queue.commands.len(), 1);
    let entry = &queue.commands[0];
    assert_eq!(entry.command_uuid, command_uuid);
    assert_eq!(entry.state, QueueState::QUEUE_STATE_ACKNOWLEDGED);
    assert!(entry.queued_at.is_set() && entry.answered_at.is_set());
    let result = String::from_utf8(entry.result.clone()).unwrap();
    assert!(result.contains("Acknowledged") && result.contains(&command_uuid), "{result}");

    let forgot = api_b.enrollments.forget(ForgetEnrollmentRequest { id: udid.clone(), ..Default::default() }).await.unwrap().into_owned();
    assert!(forgot.existed);
    assert!(!api_a.enrollments.forget(ForgetEnrollmentRequest { id: udid.clone(), ..Default::default() }).await.unwrap().into_owned().existed);
    let gone = api_a.enrollments.get(GetEnrollmentRequest { id: udid.clone(), ..Default::default() }).await;
    assert_eq!(code(gone), ErrorCode::NotFound);
    // The instance that handled Forget refuses the device at once.
    assert_eq!(send(&http, &b.base, &device.idle()).await.0, 400);

    task_b.abort();
    a.stop().await;
    b.stop().await;
}

/// Puts the shared database back to a known state (other test binaries share it): default settings, no exceptions, no
/// queued wake-ups, no push certificates. Run it
/// before the instances start, so they load the defaults.
async fn fresh_state(pool: &PgPool) {
    for sql in ["DELETE FROM settings", "DELETE FROM cert_exceptions", "DELETE FROM push_queue", "DELETE FROM push_certs"] {
        sqlx::query(sql).execute(pool).await.unwrap();
    }
    store_push_cert(pool).await;
}

/// The push certificate an enrollment profile needs for its topic, stored the way the management API stores it.
async fn store_push_cert(pool: &PgPool) {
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

/// Polls `f` until it is true; fails after `within`. Returns how long it took.
async fn eventually<F, Fut>(within: Duration, what: &str, mut f: F) -> Duration
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let started = Instant::now();
    loop {
        if f().await {
            return started.elapsed();
        }
        assert!(started.elapsed() < within, "{what} did not happen within {within:?}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// The error of a failed call, whole.
fn failure<T>(r: Result<T, ConnectError>) -> ConnectError {
    match r {
        Ok(_) => panic!("the call was expected to fail"),
        Err(e) => e,
    }
}

async fn count_events(pool: &PgPool, enrollment: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM events WHERE enrollment_id = $1").bind(enrollment).fetch_one(pool).await.unwrap()
}

// ---------------------------------------------------------------------------------------------------------------
// Revocation, settings, certificate exceptions, push switch, shutdown
// ---------------------------------------------------------------------------------------------------------------

/// Enrolls `sim` through `base`: Authenticate and TokenUpdate.
async fn enroll(http: &reqwest::Client, base: &str, sim: &Sim) {
    ok_empty(http, base, &sim.authenticate(), "Authenticate").await;
    ok_empty(http, base, &sim.token_update(&[0xAB; 32]), "TokenUpdate").await;
}

fn change(key: &str, value_json: &str) -> SettingChange {
    SettingChange { key: key.to_owned(), value_json: value_json.to_owned(), ..Default::default() }
}

async fn list_settings(api: &Api) -> Vec<Setting> {
    api.settings.list(ListSettingsRequest::default()).await.unwrap().into_owned().settings
}

async fn setting(api: &Api, key: &str) -> Setting {
    list_settings(api).await.into_iter().find(|s| s.key == key).unwrap_or_else(|| panic!("no setting {key}"))
}

async fn update(api: &Api, changes: Vec<SettingChange>) {
    api.settings.update(UpdateSettingsRequest { changes, ..Default::default() }).await.unwrap();
}

async fn pending_exceptions(api: &Api) -> Vec<CertException> {
    api.exceptions
        .list(ListCertExceptionsRequest { state: CertExceptionState::CERT_EXCEPTION_STATE_PENDING.into(), ..Default::default() })
        .await
        .unwrap()
        .into_owned()
        .exceptions
}

async fn exceptions_of(api: &Api, udid: &str) -> Vec<CertException> {
    api.exceptions
        .list(ListCertExceptionsRequest { limit: 1000, ..Default::default() })
        .await
        .unwrap()
        .into_owned()
        .exceptions
        .into_iter()
        .filter(|e| e.enrollment_id == udid)
        .collect()
}

async fn decide(api: &Api, ids: Vec<u64>, all_pending: bool, decision: CertExceptionState, note: &str) -> DecideCertExceptionsResponse {
    api.exceptions
        .decide(DecideCertExceptionsRequest { ids, all_pending, decision: decision.into(), note: note.to_owned(), ..Default::default() })
        .await
        .unwrap()
        .into_owned()
}

/// After Forget through one instance, or a check-out sent to it, the device's next request to the other instance is
/// refused: the revocation travels by notification, not by waiting for a cache to expire.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_device_is_refused_by_the_other_instance_within_moments() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let a = start_node(Duration::from_secs(30)).await;
    let b = start_node(Duration::from_secs(30)).await;
    let http = http_client();
    let api_a = Api::as_actor(&a.base, "e2e");
    let run = uuid::Uuid::new_v4().simple().to_string();
    let ctx = Ctx::new(&a, &b).await;

    // Forget through A.
    let forgotten = new_device(&ctx, &format!("REVOKE-{run}-forget")).await;
    enroll(&http, &a.base, &forgotten).await;
    // Both instances accept the device, so B has the certificate in its cache.
    for n in [&a, &b] {
        assert_eq!(send(&http, &n.base, &forgotten.idle()).await.0, 200);
    }
    assert!(api_a.enrollments.forget(ForgetEnrollmentRequest { id: forgotten.udid.clone(), ..Default::default() }).await.unwrap().into_owned().existed);
    let took = eventually(Duration::from_secs(2), "B refusing a forgotten device", || async { send(&http, &b.base, &forgotten.idle()).await.0 == 400 }).await;
    println!("Forget on A refused the device on B after {took:?}");
    assert_eq!(send(&http, &a.base, &forgotten.idle()).await.0, 400, "the instance that forgot it refuses it at once");

    // A check-out sent to A.
    let left = new_device_with(&ctx, &format!("REVOKE-{run}-checkout"), "", 1).await;
    enroll(&http, &a.base, &left).await;
    for n in [&a, &b] {
        assert_eq!(send(&http, &n.base, &left.idle()).await.0, 200);
    }
    ok_empty(&http, &a.base, &left.check_out(), "CheckOut").await;
    let took = eventually(Duration::from_secs(2), "B refusing a device that checked out", || async { send(&http, &b.base, &left.idle()).await.0 == 400 }).await;
    println!("CheckOut on A refused the device on B after {took:?}");

    a.stop().await;
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn settings_are_shared_validated_and_live() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let a = start_node(Duration::from_secs(30)).await;
    let b = start_node(Duration::from_secs(30)).await;
    let http = http_client();
    let api_a = Api::as_actor(&a.base, "alice");
    let api_b = Api::as_actor(&b.base, "bob");
    let anon = Api::new(&a.base, None);
    assert_eq!(code(anon.settings.list(ListSettingsRequest::default()).await), ErrorCode::Unauthenticated, "the settings need the API key too");

    // List shows the defaults, the way a console needs to render them.
    let all = list_settings(&api_a).await;
    assert!(all.iter().all(|s| s.is_default && s.updated_by.is_empty() && !s.updated_at.is_set() && s.value_json == s.default_json), "{all:?}");
    let get = |key: &str| all.iter().find(|s| s.key == key).unwrap_or_else(|| panic!("no setting {key}"));
    assert_eq!((get("device.cert_source").value_json.as_str(), get("device.cert_source").r#type.as_str()), ("\"signature\"", "enum"));
    assert_eq!(get("device.cert_source").allowed, ["signature", "header"], "mtls is not offered");
    assert_eq!(get("device.cert_header").value_json, "\"X-Client-Cert\"");
    assert_eq!(get("push.enabled").value_json, "true");
    assert_eq!(get("auth.duplicate_certificates").value_json, "\"review\"");
    assert!(!get("push.apns_url").restart_required, "the APNs endpoint changes live");
    assert!(get("log.format").restart_required);
    assert_eq!(api_b.settings.list(ListSettingsRequest { prefix: "push.".into(), ..Default::default() }).await.unwrap().into_owned().settings.len(), all.iter().filter(|s| s.key.starts_with("push.")).count());

    // An invalid change changes nothing, valid companions included, and names the key.
    let bad = failure(api_a.settings.update(UpdateSettingsRequest { changes: vec![change("push.batch", "7"), change("push.max_attempts", "0")], ..Default::default() }).await);
    assert_eq!(bad.code, ErrorCode::InvalidArgument);
    assert!(bad.message.as_deref().unwrap_or_default().contains("push.max_attempts"), "{bad:?}");
    let not_json = failure(api_a.settings.update(UpdateSettingsRequest { changes: vec![change("push.batch", "{nope")], ..Default::default() }).await);
    assert_eq!(not_json.code, ErrorCode::InvalidArgument);
    assert!(not_json.message.as_deref().unwrap_or_default().contains("push.batch"), "{not_json:?}");
    let mtls = failure(api_a.settings.update(UpdateSettingsRequest { changes: vec![change("device.cert_source", "\"mtls\"")], ..Default::default() }).await);
    assert_eq!(mtls.code, ErrorCode::InvalidArgument);
    assert!(mtls.message.as_deref().unwrap_or_default().contains("not available yet"), "{mtls:?}");
    let unknown = failure(api_a.settings.update(UpdateSettingsRequest { changes: vec![change("no.such_setting", "1")], ..Default::default() }).await);
    assert!(unknown.message.as_deref().unwrap_or_default().contains("no.such_setting"), "{unknown:?}");
    assert!(list_settings(&api_a).await.iter().all(|s| s.is_default), "nothing changed");

    // A valid change through A is visible through B, with the actor that made it.
    update(&api_a, vec![change("push.batch", "7")]).await;
    let took = eventually(Duration::from_secs(2), "B listing the new value", || async {
        let s = setting(&api_b, "push.batch").await;
        s.value_json == "7" && !s.is_default && s.updated_by == "alice" && s.updated_at.is_set()
    })
    .await;
    println!("a setting changed on A showed on B after {took:?}");
    // Reset through B restores the default on A.
    let reset = api_b.settings.reset(ResetSettingsRequest { keys: vec!["push.batch".into()], ..Default::default() }).await.unwrap().into_owned();
    let s = reset.settings.iter().find(|s| s.key == "push.batch").unwrap();
    assert_eq!((s.value_json.as_str(), s.is_default), ("500", true));
    eventually(Duration::from_secs(2), "A listing the default again", || async { setting(&api_a, "push.batch").await.is_default }).await;

    // Live: a small body limit set through A makes B answer 413 within 2 s, with no restart.
    let big = vec![b'x'; 2048];
    let status = |body: Vec<u8>| {
        let (http, base) = (http.clone(), b.base.clone());
        async move { http.put(format!("{base}/mdm")).body(body).send().await.unwrap().status().as_u16() }
    };
    assert_eq!(status(big.clone()).await, 400, "within the default limit, it gets as far as the certificate");
    update(&api_a, vec![change("device.max_body_bytes", "1024")]).await;
    let took = eventually(Duration::from_secs(2), "B refusing a large body", || async { status(big.clone()).await == 413 }).await;
    println!("device.max_body_bytes set on A applied on B after {took:?}");
    api_a.settings.reset(ResetSettingsRequest { keys: vec!["device.max_body_bytes".into()], ..Default::default() }).await.unwrap();
    eventually(Duration::from_secs(2), "B accepting a large body again", || async { status(big.clone()).await == 400 }).await;

    // Live: the certificate can come from a header, under the name the setting gives.
    let ctx = Ctx::new(&a, &b).await;
    let device = new_device(&ctx, &format!("HDR-{}", uuid::Uuid::new_v4().simple())).await;
    enroll(&http, &a.base, &device).await;
    let idle = device.idle();
    let by_header = |name: &'static str| {
        let (http, base, idle, value) = (http.clone(), b.base.clone(), idle.clone(), device.cert_header());
        async move { send_with_header(&http, &base, &idle, name, &value).await }
    };
    assert_eq!(by_header("X-Forwarded-Client-Cert").await, 400, "the signature is what counts while the source is `signature`");
    update(&api_a, vec![change("device.cert_source", "\"header\""), change("device.cert_header", "\"X-Forwarded-Client-Cert\"")]).await;
    eventually(Duration::from_secs(2), "B reading the certificate from the header", || async { by_header("X-Forwarded-Client-Cert").await == 200 }).await;
    assert_eq!(by_header("X-Client-Cert").await, 400, "only the named header is read");
    assert_eq!(send(&http, &b.base, &idle).await.0, 400, "and the signature no longer counts");
    api_a.settings.reset(ResetSettingsRequest { keys: vec!["device.cert_source".into(), "device.cert_header".into()], ..Default::default() }).await.unwrap();
    eventually(Duration::from_secs(2), "B reading the signature again", || async { send(&http, &b.base, &idle).await.0 == 200 }).await;

    a.stop().await;
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn certificate_exceptions_are_reviewed_and_the_policy_is_a_setting() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let a = start_node(Duration::from_secs(30)).await;
    let b = start_node(Duration::from_secs(30)).await;
    let http = http_client();
    let api_a = Api::as_actor(&a.base, "alice");
    let api_b = Api::as_actor(&b.base, "carol");
    let run = uuid::Uuid::new_v4().simple().to_string();
    let ctx = Ctx::new(&a, &b).await;
    let cn = format!("EXC-{run}-first");

    // One device enrolls. A second device that authenticates with the first one's certificate is refused with 400.
    // (The certificate is one the authority issued, so `auth.require_own_certificates` lets it through to the
    // duplicate rule, which is what is under test here.)
    let first = new_device(&ctx, &cn).await;
    enroll(&http, &a.base, &first).await;
    let second = first.as_device(&format!("EXC-{run}-second"));
    for _ in 0..3 {
        assert_eq!(send(&http, &a.base, &second.authenticate()).await.0, 400);
    }
    assert_eq!(send(&http, &b.base, &second.authenticate()).await.0, 400, "the other instance refuses it too");

    // It appears once, pending, with what a person needs to decide.
    let found = exceptions_of(&api_b, &second.udid).await;
    assert_eq!(found.len(), 1, "{found:?}");
    let e = &found[0];
    assert_eq!(e.state, CertExceptionState::CERT_EXCEPTION_STATE_PENDING);
    assert_eq!(e.reason, CertExceptionReason::CERT_EXCEPTION_REASON_CERTIFICATE_IN_USE);
    assert_eq!(e.conflicting_enrollment_ids, std::slice::from_ref(&first.udid));
    assert!(e.cert_subject.contains(&cn), "the subject is filled from the certificate: {:?}", e.cert_subject);
    assert_eq!(e.cert_sha256, first.cert_sha256_hex());
    assert_eq!(e.attempts, 1, "retries within a minute are one attempt: recording is throttled");
    assert!(e.first_seen_at.is_set() && e.last_seen_at.is_set() && !e.decided_at.is_set());

    // Approving through B lets the next Authenticate through A succeed.
    let done = decide(&api_b, vec![e.id], false, CertExceptionState::CERT_EXCEPTION_STATE_APPROVED, "a restored backup").await;
    assert_eq!((done.decided, done.unknown_ids.len()), (1, 0));
    eventually(Duration::from_secs(2), "the approved device authenticating on A", || async { send(&http, &a.base, &second.authenticate()).await.0 == 200 }).await;
    let found = exceptions_of(&api_a, &second.udid).await;
    assert_eq!(
        (found[0].state.as_known(), found[0].decided_by.as_str(), found[0].note.as_str()),
        (Some(CertExceptionState::CERT_EXCEPTION_STATE_APPROVED), "carol", "a restored backup")
    );
    assert!(found[0].decided_at.is_set());

    // A denied one stays refused, and stays denied.
    let third = first.as_device(&format!("EXC-{run}-third"));
    assert_eq!(send(&http, &a.base, &third.authenticate()).await.0, 400);
    let id = exceptions_of(&api_a, &third.udid).await[0].id;
    decide(&api_a, vec![id], false, CertExceptionState::CERT_EXCEPTION_STATE_DENIED, "not ours").await;
    for n in [&a, &b] {
        assert_eq!(send(&http, &n.base, &third.authenticate()).await.0, 400, "denied stays refused");
    }
    let found = exceptions_of(&api_b, &third.udid).await;
    assert_eq!((found.len(), found[0].state.as_known(), found[0].decided_by.as_str()), (1, Some(CertExceptionState::CERT_EXCEPTION_STATE_DENIED), "alice"));

    // Decisions are checked: PENDING and UNSPECIFIED are not decisions, an id that is not there is reported.
    for bad in [CertExceptionState::CERT_EXCEPTION_STATE_UNSPECIFIED, CertExceptionState::CERT_EXCEPTION_STATE_PENDING] {
        let r = api_a.exceptions.decide(DecideCertExceptionsRequest { ids: vec![id], decision: bad.into(), ..Default::default() }).await;
        assert_eq!(code(r), ErrorCode::InvalidArgument, "{bad:?}");
    }
    let nowhere = decide(&api_a, vec![u64::from(u32::MAX) * 1000], false, CertExceptionState::CERT_EXCEPTION_STATE_DENIED, "").await;
    assert_eq!((nowhere.decided, nowhere.unknown_ids), (0, vec![u64::from(u32::MAX) * 1000]));
    assert_eq!(code(api_a.exceptions.decide(DecideCertExceptionsRequest { decision: CertExceptionState::CERT_EXCEPTION_STATE_DENIED.into(), ..Default::default() }).await), ErrorCode::InvalidArgument);

    // Paging: the last page carries no token, even when it is full.
    let many: Vec<Sim> = (0..3).map(|i| first.as_device(&format!("EXC-{run}-many-{i}"))).collect();
    for m in &many {
        assert_eq!(send(&http, &b.base, &m.authenticate()).await.0, 400);
    }
    let pending = pending_exceptions(&api_a).await;
    assert_eq!(pending.len(), 3, "{pending:?}");
    let page = |limit: u32, token: String| {
        let api = &api_a;
        async move {
            api.exceptions
                .list(ListCertExceptionsRequest { state: CertExceptionState::CERT_EXCEPTION_STATE_PENDING.into(), limit, page_token: token, ..Default::default() })
                .await
                .unwrap()
                .into_owned()
        }
    };
    let full = page(3, String::new()).await;
    assert_eq!((full.exceptions.len(), full.next_page_token.as_str()), (3, ""), "a full last page has no next page");
    let p1 = page(2, String::new()).await;
    assert_eq!((p1.exceptions.len(), p1.next_page_token.is_empty()), (2, false));
    let p2 = page(2, p1.next_page_token.clone()).await;
    assert_eq!((p2.exceptions.len(), p2.next_page_token.as_str()), (1, ""));
    assert_eq!(code(api_a.exceptions.list(ListCertExceptionsRequest { page_token: "***".into(), ..Default::default() }).await), ErrorCode::InvalidArgument);

    // all_pending decides many at once.
    let done = decide(&api_b, vec![], true, CertExceptionState::CERT_EXCEPTION_STATE_APPROVED, "bulk").await;
    assert_eq!(done.decided, 3);
    assert!(pending_exceptions(&api_a).await.is_empty());
    for m in &many {
        eventually(Duration::from_secs(2), "a bulk-approved device authenticating", || async { send(&http, &a.base, &m.authenticate()).await.0 == 200 }).await;
    }

    // The policy is a setting. `allow` accepts a duplicate without review.
    update(&api_a, vec![change("auth.duplicate_certificates", "\"allow\"")]).await;
    let allowed = first.as_device(&format!("EXC-{run}-allowed"));
    eventually(Duration::from_secs(2), "B accepting a duplicate under `allow`", || async { send(&http, &b.base, &allowed.authenticate()).await.0 == 200 }).await;
    assert!(exceptions_of(&api_a, &allowed.udid).await.is_empty(), "nothing to review under `allow`");
    // `refuse` refuses and records nothing.
    update(&api_b, vec![change("auth.duplicate_certificates", "\"refuse\"")]).await;
    let refused = first.as_device(&format!("EXC-{run}-refused"));
    eventually(Duration::from_secs(2), "A refusing a duplicate under `refuse`", || async { send(&http, &a.base, &refused.authenticate()).await.0 == 400 }).await;
    assert!(exceptions_of(&api_a, &refused.udid).await.is_empty(), "`refuse` records nothing");
    api_a.settings.reset(ResetSettingsRequest { keys: vec!["auth.duplicate_certificates".into()], ..Default::default() }).await.unwrap();

    // The review flow also covers devices whose identity did not come from this authority, once
    // `auth.require_own_certificates` is false: a hand-made (self-signed) certificate is what these cases need, and
    // it is refused outright while the setting is on.
    let hand_made = Sim::new(rsa_key(OTHER_KEY), &format!("EXC-{run}-hand"), "hand made");
    assert_eq!(send(&http, &a.base, &hand_made.authenticate()).await.0, 400, "a self-signed certificate is refused while the default holds");
    assert!(exceptions_of(&api_a, &hand_made.udid).await.is_empty(), "and nothing is kept for review");
    update(&api_a, vec![change("auth.require_own_certificates", "false")]).await;
    eventually(Duration::from_secs(2), "B accepting a self-signed Authenticate with the rule off", || async { send(&http, &b.base, &hand_made.authenticate()).await.0 == 200 }).await;
    let shared = hand_made.as_device(&format!("EXC-{run}-hand-twin"));
    assert_eq!(send(&http, &a.base, &shared.authenticate()).await.0, 400, "the duplicate rule still applies to it");
    assert_eq!(exceptions_of(&api_a, &shared.udid).await.len(), 1, "and keeps the request for review");
    api_a.settings.reset(ResetSettingsRequest { keys: vec!["auth.require_own_certificates".into()], ..Default::default() }).await.unwrap();

    a.stop().await;
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_push_turned_off_wake_ups_wait_and_go_out_when_it_is_turned_on() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let a = start_node(Duration::from_secs(30)).await;
    let b = start_node(Duration::from_secs(30)).await;
    let http = http_client();
    let api_a = Api::as_actor(&a.base, "alice");
    let api_b = Api::as_actor(&b.base, "bob");
    let ctx = Ctx::new(&a, &b).await;
    let device = new_device(&ctx, &format!("PUSH-{}", uuid::Uuid::new_v4().simple())).await;
    enroll(&http, &a.base, &device).await;
    let wakes = || a.pusher.count(&device.udid) + b.pusher.count(&device.udid);
    let queued = || sqlx::query_scalar::<_, i64>("SELECT count(*) FROM push_queue WHERE enrollment_id = $1").bind(&device.udid).fetch_one(&pool);

    update(&api_a, vec![change("push.enabled", "false")]).await;
    assert_eq!(setting(&api_b, "push.enabled").await.value_json, "false");
    // The notification reaches both instances well within this.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let r = api_b.commands.push(PushRequest { enrollment_ids: vec![device.udid.clone()], ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(r.accepted, 1);
    tokio::time::sleep(Duration::from_millis(2000)).await;
    assert_eq!(wakes(), 0, "nothing is sent while push is off");
    assert_eq!(queued().await.unwrap(), 1, "the wake-up waits in the queue");

    api_b.settings.reset(ResetSettingsRequest { keys: vec!["push.enabled".into()], ..Default::default() }).await.unwrap();
    let took = eventually(Duration::from_secs(5), "the queued wake-up being sent", || async { wakes() == 1 }).await;
    println!("push turned on, the queued wake-up was sent after {took:?}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(wakes(), 1, "sent once, by one of the instances");
    assert_eq!(queued().await.unwrap(), 0);

    a.stop().await;
    b.stop().await;
}

/// The real binary: SIGTERM ends it with status 0 inside the grace period, and an open event stream ends instead of
/// holding the shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_binary_shuts_down_gracefully_on_sigterm() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    // No authority yet: the binary makes the real one, RSA 4096, before it serves anything.
    sqlx::query("DELETE FROM authority").execute(&pool).await.unwrap();
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let base = format!("http://127.0.0.1:{port}");
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_fleetcore"))
        .env_clear()
        .env("DATABASE_URL", database_url())
        .env("FLEETCORE_API_KEY", API_KEY)
        .env("FLEETCORE_MASTER_KEY", MASTER_KEY)
        .env("FLEETCORE_LISTEN", format!("127.0.0.1:{port}"))
        .env("RUST_LOG", "warn")
        .kill_on_drop(true)
        .spawn()
        .expect("the fleetcore binary starts");
    let http = http_client();
    let started = Instant::now();

    // It is not ready while the authority is being generated: /readyz never answers 200 before the authority exists.
    eventually(Duration::from_secs(180), "the binary becoming ready", || {
        let exited = child.try_wait().ok().flatten();
        let (http, url, pool) = (http.clone(), format!("{base}/readyz"), pool.clone());
        async move {
            if let Some(status) = exited {
                panic!("the binary exited early: {status}");
            }
            match http.get(url).send().await {
                Ok(r) if r.status().as_u16() == 200 => {
                    let exists: i64 = sqlx::query_scalar("SELECT count(*) FROM authority").fetch_one(&pool).await.unwrap();
                    assert_eq!(exists, 1, "ready only once the authority exists");
                    true
                }
                _ => false,
            }
        }
    })
    .await;
    println!("the binary was ready, with a new RSA 4096 authority, {:?} after it started", started.elapsed());

    // The authority really is 4096 bits, whatever the settings say: there is no setting for it.
    let authority = http
        .post(format!("{base}/fleetcore.v1.AuthorityService/Get"))
        .bearer_auth(API_KEY)
        .header("Content-Type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let authority: serde_json::Value = serde_json::from_slice(&authority).unwrap();
    assert_eq!(rsa_bits_of(&pem_to_der(authority["certPem"].as_str().unwrap())), 4096);
    let settings_list = http.post(format!("{base}/fleetcore.v1.SettingsService/List")).bearer_auth(API_KEY).header("Content-Type", "application/json").body(r#"{"prefix":"ca."}"#).send().await.unwrap().text().await.unwrap();
    assert!(!settings_list.contains("key_bits"), "{settings_list}");
    // A device with a self-signed certificate needs the own-certificate rule off (it is on by default).
    let off = http
        .post(format!("{base}/fleetcore.v1.SettingsService/Update"))
        .bearer_auth(API_KEY)
        .header("Content-Type", "application/json")
        .body(r#"{"changes":[{"key":"auth.require_own_certificates","valueJson":"false"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(off.status().as_u16(), 200);
    eventually(Duration::from_secs(5), "the rule being off on the binary", || {
        let (http, url) = (http.clone(), format!("{base}/fleetcore.v1.SettingsService/List"));
        async move { http.post(url).bearer_auth(API_KEY).header("Content-Type", "application/json").body(r#"{"prefix":"auth.require"}"#).send().await.unwrap().text().await.unwrap().contains("\"valueJson\":\"false\"") }
    })
    .await;

    // The README's curl examples are plain JSON over HTTP: the same call from here.
    let listed = http
        .post(format!("{base}/fleetcore.v1.SettingsService/List"))
        .bearer_auth(API_KEY)
        .header("Content-Type", "application/json")
        .body(r#"{"prefix":"device."}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(listed.status().as_u16(), 200);
    let listed = listed.text().await.unwrap();
    assert!(listed.contains("device.cert_header") && listed.contains("valueJson"), "{listed}");

    // A device enrolls, and an event stream on its shard is open and flowing.
    let device = Sim::new(rsa_key(DEVICE_KEY), &format!("TERM-{}", uuid::Uuid::new_v4().simple()), "shutdown");
    ok_empty(&http, &base, &device.authenticate(), "Authenticate").await;
    let shard = fc_domain::event::shard_of(&EnrollmentId(device.udid.clone()));
    let (mut rx, task) = open_stream(&base, u32::from(shard), None, &[]);
    let seen = gather(&mut rx, &device.udid, 1, Duration::from_secs(10)).await;
    assert_eq!(seen[0].kind, "authenticate");

    let pid = child.id().expect("the child is running");
    let at = Instant::now();
    let kill = std::process::Command::new("kill").arg("-TERM").arg(pid.to_string()).status().unwrap();
    assert!(kill.success());
    let status = tokio::time::timeout(fleetcore::SHUTDOWN_GRACE, child.wait()).await.expect("the process exits within the grace period").unwrap();
    println!("SIGTERM to exit: {:?}", at.elapsed());
    assert!(status.success(), "exit status {status}");
    // The stream ended: cleanly, or by the connection closing; it did not hang.
    let ended = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match rx.recv().await {
                Some(Msg::Batch(_)) => continue,
                other => break other,
            }
        }
    })
    .await
    .expect("the event stream ends");
    assert!(matches!(ended, Some(Msg::Ended | Msg::Failed(_)) | None), "{ended:?}");
    task.abort();
    // Leave no 4096-bit authority behind: the other tests make a small one for speed.
    sqlx::query("DELETE FROM authority").execute(&pool).await.unwrap();
}

fn rsa_bits_of(cert_der: &[u8]) -> usize {
    use rsa::pkcs1::DecodeRsaPublicKey;
    use rsa::traits::PublicKeyParts;
    let cert = Certificate::from_der(cert_der).unwrap();
    rsa::RsaPublicKey::from_pkcs1_der(cert.tbs_certificate.subject_public_key_info.subject_public_key.raw_bytes()).unwrap().n().bits()
}

/// A weaker authority than 4096 bits cannot be slipped in through the database: the server refuses to start with it,
/// and says why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stored_authority_under_4096_bits_is_refused() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    sqlx::query("DELETE FROM authority").execute(&pool).await.unwrap();
    let weak = fc_pki::generate_ca_with_bits("Weak CA", "Example", 1, time::OffsetDateTime::now_utc(), 3072).unwrap();
    use fc_app::ports::Sealer;
    let master: [u8; 32] = STANDARD.decode(MASTER_KEY).unwrap().try_into().unwrap();
    let sealed = fleetcore::sealer::AesGcmSealer::new(&master).seal(&weak.key_pkcs8_der);
    assert!(fc_store::authority::create(&mut pool.acquire().await.unwrap(), &weak.cert_der, &sealed, "test").await.unwrap());

    // The production authority code (no small-key factory injected).
    let app_pool = fleetcore::connect(&db()).await.unwrap();
    let outcome = fleetcore::assemble(app_pool.clone(), &settings(), Options { pusher: Some(Arc::new(FakePusher::default())), ..Default::default() }).await;
    let Err(e) = outcome else { panic!("an instance started with a 3072-bit authority") };
    let text = format!("{e:#}");
    assert!(text.contains("3072 bits") && text.contains("at least 4096"), "{text}");
    app_pool.close().await;
    sqlx::query("DELETE FROM authority").execute(&pool).await.unwrap();
}

// ---------------------------------------------------------------------------------------------------------------
// Enrollment: codes, profiles, SCEP, the authority and its certificates
// ---------------------------------------------------------------------------------------------------------------

async fn authority_of(api: &Api) -> Authority {
    api.authority.get(GetAuthorityRequest::default()).await.unwrap().into_owned()
}

async fn two_nodes() -> (Node, Node) {
    (start_node(Duration::from_secs(30)).await, start_node(Duration::from_secs(30)).await)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_self_signed_certificate_cannot_authenticate_with_the_default_setting() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let (a, b) = two_nodes().await;
    let http = http_client();
    let api_a = Api::as_actor(&a.base, "e2e");
    assert_eq!(setting(&api_a, "auth.require_own_certificates").await.value_json, "true", "the default");
    let udid = format!("SELF-{}", uuid::Uuid::new_v4().simple());
    let hand_made = Sim::new(rsa_key(OTHER_KEY), &udid, "hand made");
    for n in [&a, &b] {
        assert_eq!(send(&http, &n.base, &hand_made.authenticate()).await.0, 400);
    }
    assert_eq!(count_events(&pool, &udid).await, 0, "nothing is recorded");
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM enrollments WHERE id = $1").bind(&udid).fetch_one(&pool).await.unwrap(), 0);
    assert!(exceptions_of(&api_a, &udid).await.is_empty(), "not even a certificate exception is kept for it");
    // A certificate that looks like ours (same subject as a real one) but was made by someone else is refused too.
    let ctx = Ctx::new(&a, &b).await;
    let real = new_device(&ctx, &format!("{udid}-real")).await;
    let imposter = Sim::new(rsa_key(DEVICE_KEY), &format!("{udid}-imposter"), &format!("{udid}-real"));
    assert_eq!(send(&http, &b.base, &imposter.authenticate()).await.0, 400);
    // The real one works on both.
    ok_empty(&http, &b.base, &real.authenticate(), "Authenticate with the issued certificate").await;
    ok_empty(&http, &a.base, &real.token_update(&[3; 32]), "TokenUpdate on the other instance").await;
    a.stop().await;
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn codes_are_spent_expire_and_are_revoked_and_challenges_work_once() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let (a, b) = two_nodes().await;
    let ctx = Ctx::new(&a, &b).await;
    let http = &ctx.http;
    let udid = format!("CODE-{}", uuid::Uuid::new_v4().simple());

    // One use, then 404 on either instance; unknown codes and no code get the same answer, with no detail.
    let one = mint(&ctx.api_b, "", 1, 0).await;
    let (status, bytes) = get_profile(http, &a.base, Some(&one.code)).await;
    assert_eq!(status, 200);
    let profile = parse_profile(&bytes, &ctx.ca_der, true);
    assert_eq!(profile.scep_url, "https://mdm.e2e.example/scep");
    assert_eq!(profile.server_url, "https://mdm.e2e.example/mdm");
    assert_eq!(profile.check_in_url, "https://mdm.e2e.example/checkin");
    assert_eq!(profile.topic, TOPIC);
    assert_eq!(profile.identifier, "example.e2e.mdm.enroll", "derived from the public host");
    assert_eq!(profile.ca_fingerprint.len(), 20);
    let ca_fp = {
        use sha1::Digest;
        sha1::Sha1::digest(&ctx.ca_der).to_vec()
    };
    assert_eq!(profile.ca_fingerprint, ca_fp, "the profile pins the authority");
    for base in [&a.base, &b.base] {
        let (status, body) = get_profile(http, base, Some(&one.code)).await;
        assert_eq!((status, body.len()), (404, 0), "used up");
    }
    let unknown = get_profile(http, &b.base, Some("not-a-code")).await;
    let none = get_profile(http, &b.base, None).await;
    assert_eq!((unknown.0, unknown.1.len(), none.0, none.1.len()), (404, 0, 404, 0));

    // Expiry.
    let short = mint(&ctx.api_b, "", 5, 1).await;
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert_eq!(get_profile(http, &a.base, Some(&short.code)).await.0, 404, "expired");
    // Revocation, seen by the other instance.
    let revoked = mint(&ctx.api_b, "", 5, 0).await;
    assert!(ctx.api_b.links.revoke(RevokeEnrollmentLinkRequest { id: revoked.id.clone(), ..Default::default() }).await.unwrap().into_owned().revoked);
    assert!(!ctx.api_b.links.revoke(RevokeEnrollmentLinkRequest { id: revoked.id.clone(), ..Default::default() }).await.unwrap().into_owned().revoked, "repeatable");
    assert_eq!(get_profile(http, &a.base, Some(&revoked.code)).await.0, 404, "revoked");
    assert_eq!(code(ctx.api_b.links.revoke(RevokeEnrollmentLinkRequest { id: "no-such-link".into(), ..Default::default() }).await), ErrorCode::NotFound);
    // The list shows the states.
    let listed = ctx.api_b.links.list(ListEnrollmentLinksRequest { limit: 1000, ..Default::default() }).await.unwrap().into_owned().links;
    let state_of = |id: &str| listed.iter().find(|l| l.id == id).and_then(|l| l.state.as_known());
    assert_eq!(state_of(&one.id), Some(EnrollmentLinkState::ENROLLMENT_LINK_STATE_USED_UP));
    assert_eq!(state_of(&short.id), Some(EnrollmentLinkState::ENROLLMENT_LINK_STATE_EXPIRED));
    assert_eq!(state_of(&revoked.id), Some(EnrollmentLinkState::ENROLLMENT_LINK_STATE_REVOKED));

    // A challenge works once. The second use is a failure CertRep (badRequest), over HTTP 200.
    let key = device_key(2);
    let first = scep_enroll(&ctx, &a.base, key, &udid, &profile.challenge).await;
    assert!(first.cert.is_some(), "{first:?}");
    let again = scep_enroll(&ctx, &b.base, key, &udid, &profile.challenge).await;
    assert_eq!((again.status.as_str(), again.fail_info.as_deref()), ("2", Some("2")), "{again:?}");
    assert!(again.cert.is_none());
    let wrong = scep_enroll(&ctx, &a.base, key, &udid, "not-the-challenge").await;
    assert_eq!((wrong.status.as_str(), wrong.fail_info.as_deref()), ("2", Some("2")));
    // A challenge of a revoked code is gone with it.
    let m = mint(&ctx.api_b, "", 3, 0).await;
    let p = parse_profile(&get_profile(http, &a.base, Some(&m.code)).await.1, &ctx.ca_der, true);
    ctx.api_b.links.revoke(RevokeEnrollmentLinkRequest { id: m.id.clone(), ..Default::default() }).await.unwrap();
    assert_eq!(scep_enroll(&ctx, &b.base, key, &udid, &p.challenge).await.status, "2");

    // Two devices racing for one challenge, one on each instance: one wins.
    let m = mint(&ctx.api_b, "", 1, 0).await;
    let p = parse_profile(&get_profile(http, &a.base, Some(&m.code)).await.1, &ctx.ca_der, true);
    let (ra, rb) = tokio::join!(
        scep_enroll(&ctx, &a.base, device_key(3), "RACE-A", &p.challenge),
        scep_enroll(&ctx, &b.base, device_key(4), "RACE-B", &p.challenge)
    );
    assert_eq!([ra.cert.is_some(), rb.cert.is_some()].iter().filter(|w| **w).count(), 1, "{ra:?} {rb:?}");

    // Two requests for the last use of a code, one on each instance: one profile.
    let m = mint(&ctx.api_b, "", 1, 0).await;
    let (ga, gb) = tokio::join!(get_profile(http, &a.base, Some(&m.code)), get_profile(http, &b.base, Some(&m.code)));
    let mut statuses = [ga.0, gb.0];
    statuses.sort();
    assert_eq!(statuses, [200, 404]);

    // The management API serves the same profile for a code, and counts the use.
    let m = mint(&ctx.api_b, "", 1, 0).await;
    let served = ctx.api_b.links.profile(EnrollmentLinkProfileRequest { code: m.code.clone(), ..Default::default() }).await.unwrap().into_owned();
    assert!(served.signed && served.content_type == "application/x-apple-aspen-config" && served.link_id == m.id);
    parse_profile(&served.profile, &ctx.ca_der, true);
    assert_eq!(get_profile(http, &a.base, Some(&m.code)).await.0, 404, "serving it was the one use");
    assert_eq!(code(ctx.api_b.links.profile(EnrollmentLinkProfileRequest { code: m.code, ..Default::default() }).await), ErrorCode::NotFound);

    // The profile is signed unless the setting says otherwise.
    update(&Api::as_actor(&a.base, "e2e"), vec![change("enroll.sign_profiles", "false")]).await;
    eventually(Duration::from_secs(2), "B reading enroll.sign_profiles", || async { setting(&ctx.api_b, "enroll.sign_profiles").await.value_json == "false" }).await;
    let m = mint(&ctx.api_b, "", 1, 0).await;
    let (status, plain) = get_profile(http, &b.base, Some(&m.code)).await;
    assert_eq!(status, 200);
    parse_profile(&plain, &ctx.ca_der, false);
    a.stop().await;
    b.stop().await;
}

/// Polls until the call answers 200; returns what it answered.
async fn eventually_ok<F, Fut>(within: Duration, mut f: F) -> (u16, Vec<u8>)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = (u16, Vec<u8>)>,
{
    let started = Instant::now();
    loop {
        let r = f().await;
        if r.0 == 200 || started.elapsed() > within {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrollment_says_what_is_missing_and_does_not_burn_the_code() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let (a, b) = two_nodes().await;
    let api_a = Api::as_actor(&a.base, "e2e");
    let api_b = Api::as_actor(&b.base, "e2e");
    let http = http_client();
    let m = mint(&api_b, "", 1, 0).await;
    // server.public_url is not set.
    let r = http.get(format!("{}/enroll?code={}", a.base, m.code)).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 503);
    let text = r.text().await.unwrap();
    assert!(text.contains("server.public_url"), "{text}");
    assert!(!text.contains(&m.code));
    let link = api_a.links.list(ListEnrollmentLinksRequest::default()).await.unwrap().into_owned().links.into_iter().find(|l| l.id == m.id).unwrap();
    assert_eq!(link.uses, 0, "the code was not spent");
    // The setting must look like an address.
    for bad in ["\"mdm.example.com\"", "\"https://mdm.example.com/path\"", "\"ftp://x\""] {
        assert_eq!(failure(api_a.settings.update(UpdateSettingsRequest { changes: vec![change("server.public_url", bad)], ..Default::default() }).await).code, ErrorCode::InvalidArgument, "{bad}");
    }
    update(&api_a, vec![change("server.public_url", "\"https://mdm.e2e.example\"")]).await;
    // No push certificate: the topic is unknown. (B hears about the address within moments.)
    sqlx::query("DELETE FROM push_certs").execute(&pool).await.unwrap();
    let url = format!("{}/enroll?code={}", b.base, m.code);
    eventually(Duration::from_secs(2), "B saying the push certificate is missing", || async {
        let r = http.get(&url).send().await.unwrap();
        r.status().as_u16() == 503 && r.text().await.unwrap().contains("push certificate")
    })
    .await;
    // The management call refuses the same way, in words.
    let e = failure(api_b.links.profile(EnrollmentLinkProfileRequest { code: m.code.clone(), ..Default::default() }).await);
    assert_eq!(e.code, ErrorCode::FailedPrecondition);
    assert!(e.message.as_deref().unwrap_or_default().contains("push certificate"), "{e:?}");
    store_push_cert(&pool).await;
    assert_eq!(get_profile(&http, &a.base, Some(&m.code)).await.0, 200, "set up at last: the same code works");
    a.stop().await;
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_enrollment_follows_its_setting() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let (a, b) = two_nodes().await;
    let ctx = Ctx::new(&a, &b).await;
    let api_a = Api::as_actor(&a.base, "e2e");
    assert_eq!(setting(&api_a, "enroll.open").await.value_json, "false", "off by default");
    assert_eq!(get_profile(&ctx.http, &b.base, None).await.0, 404);
    update(&api_a, vec![change("enroll.open", "true")]).await;
    let (status, bytes) = eventually_ok(Duration::from_secs(2), || async { get_profile(&ctx.http, &b.base, None).await }).await;
    assert_eq!(status, 200, "open enrollment works on the other instance within moments");
    let p = parse_profile(&bytes, &ctx.ca_der, true);
    let udid = format!("OPEN-{}", uuid::Uuid::new_v4().simple());
    let cert = scep_enroll(&ctx, &a.base, device_key(5), &udid, &p.challenge).await.cert.expect("an open enrollment's challenge works");
    let sim = Sim::issued(device_key(5), &udid, &cert, "");
    let http = http_client();
    ok_empty(&http, &a.base, &sim.authenticate(), "Authenticate").await;
    ok_empty(&http, &b.base, &sim.token_update(&[5; 32]), "TokenUpdate").await;
    // A code still works beside it, and the setting turns it off again.
    update(&api_a, vec![change("enroll.open", "false")]).await;
    eventually(Duration::from_secs(2), "open enrollment turning off on B", || async { get_profile(&ctx.http, &b.base, None).await.0 == 404 }).await;
    a.stop().await;
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_certificate_is_refused_by_the_other_instance_within_two_seconds() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let (a, b) = two_nodes().await;
    let ctx = Ctx::new(&a, &b).await;
    let http = &ctx.http;
    let api_a = Api::as_actor(&a.base, "alice");
    let api_b = Api::as_actor(&b.base, "bob");
    let udid = format!("CERTREV-{}", uuid::Uuid::new_v4().simple());
    let device = new_device(&ctx, &udid).await;
    enroll(http, &a.base, &device).await;
    for n in [&a, &b] {
        assert_eq!(send(http, &n.base, &device.idle()).await.0, 200, "accepted by both, so both cache the certificate");
    }
    let listed = api_a.authority.list_certificates(ListCertificatesRequest { enrollment_id: udid.clone(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(listed.certificates.len(), 1);
    let cert = &listed.certificates[0];
    assert_eq!(cert.state, CertificateState::CERTIFICATE_STATE_ACTIVE);
    assert_eq!(cert.enrollment_id, udid, "bound to the device by its Authenticate");
    assert!(!cert.link_id.is_empty());

    // Revoked through B, refused by A within 2 s (and by B at once).
    let r = api_b.authority.revoke_certificates(RevokeCertificatesRequest { serial: cert.serial.clone(), note: "stolen laptop".into(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(r.serials, std::slice::from_ref(&cert.serial));
    let took = eventually(Duration::from_secs(2), "A refusing the revoked certificate", || async { send(http, &a.base, &device.idle()).await.0 == 400 }).await;
    println!("a certificate revoked on B was refused on A after {took:?}");
    assert_eq!(send(http, &b.base, &device.idle()).await.0, 400);
    assert_eq!(send(http, &a.base, &device.token_update(&[9; 32])).await.0, 400);
    // It cannot authenticate again, and no policy brings it back.
    update(&api_a, vec![change("auth.missing_certificate", "\"allow\""), change("auth.duplicate_certificates", "\"allow\"")]).await;
    assert_eq!(send(http, &b.base, &device.authenticate()).await.0, 400);
    api_a.settings.reset(ResetSettingsRequest { keys: vec!["auth.missing_certificate".into(), "auth.duplicate_certificates".into()], ..Default::default() }).await.unwrap();
    // It is listed with its state.
    let revoked = api_b
        .authority
        .list_certificates(ListCertificatesRequest { state: CertificateState::CERTIFICATE_STATE_REVOKED.into(), enrollment_id: udid.clone(), ..Default::default() })
        .await
        .unwrap()
        .into_owned();
    assert_eq!(revoked.certificates.len(), 1);
    assert_eq!((revoked.certificates[0].revoked_by.as_str(), revoked.certificates[0].revoke_note.as_str()), ("bob", "stolen laptop"));
    assert!(revoked.certificates[0].revoked_at.is_set());
    // Revoking again is not an error and revokes nothing; an unknown serial is NotFound; the target must be exactly one.
    assert_eq!(api_a.authority.revoke_certificates(RevokeCertificatesRequest { serial: cert.serial.clone(), ..Default::default() }).await.unwrap().into_owned().revoked, 0);
    assert_eq!(code(api_a.authority.revoke_certificates(RevokeCertificatesRequest { serial: "FFFF".into(), ..Default::default() }).await), ErrorCode::NotFound);
    assert_eq!(code(api_a.authority.revoke_certificates(RevokeCertificatesRequest::default()).await), ErrorCode::InvalidArgument);
    assert_eq!(code(api_a.authority.revoke_certificates(RevokeCertificatesRequest { serial: "1".into(), link_id: "x".into(), ..Default::default() }).await), ErrorCode::InvalidArgument);
    assert_eq!(count_kind(&pool, &udid, "certificate_revoked").await, 1);

    // Revoking by enrollment, and by code, reach what they name.
    let other = format!("CERTREV-{}-b", uuid::Uuid::new_v4().simple());
    let device2 = new_device_with(&ctx, &other, "", 1).await;
    enroll(http, &a.base, &device2).await;
    assert_eq!(send(http, &b.base, &device2.idle()).await.0, 200);
    let r = api_a.authority.revoke_certificates(RevokeCertificatesRequest { enrollment_id: other.clone(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(r.revoked, 1);
    eventually(Duration::from_secs(2), "B refusing a certificate revoked by enrollment", || async { send(http, &b.base, &device2.idle()).await.0 == 400 }).await;
    a.stop().await;
    b.stop().await;
}

async fn count_kind(pool: &PgPool, enrollment: &str, kind: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM events WHERE enrollment_id = $1 AND kind = $2").bind(enrollment).bind(kind).fetch_one(pool).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renewal_over_scep_needs_no_challenge_and_the_new_certificate_works() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let (a, b) = two_nodes().await;
    let ctx = Ctx::new(&a, &b).await;
    let http = &ctx.http;
    let udid = format!("RENEW-{}", uuid::Uuid::new_v4().simple());
    let old = new_device(&ctx, &udid).await;
    enroll(http, &a.base, &old).await;
    let old_der = old.cert.to_der().unwrap();

    // Renewal with the issued certificate, no challenge, on the other instance.
    let key = device_key(0);
    let renewed = scep_renew(&ctx, &b.base, key, &udid, &old_der).await;
    let new_der = renewed.granted();
    assert_ne!(new_der, old_der);
    let new = Sim::issued(key, &udid, &new_der, &old.query);
    // The new certificate works at once, with no new Authenticate, on both instances, alternating.
    for n in [&a, &b, &a, &b] {
        assert_eq!(send(http, &n.base, &new.idle()).await.0, 200);
    }
    ok_empty(http, &b.base, &new.token_update(&[7; 32]), "TokenUpdate with the renewed certificate").await;
    // It can authenticate too, and the device may keep using either until the old one expires.
    ok_empty(http, &a.base, &new.authenticate(), "Authenticate with the renewed certificate").await;
    ok_empty(http, &b.base, &new.token_update(&[8; 32]), "TokenUpdate again").await;
    // The authority lists both, the second as a renewal of the first.
    let api = Api::as_actor(&a.base, "e2e");
    let all = api.authority.list_certificates(ListCertificatesRequest { enrollment_id: udid.clone(), ..Default::default() }).await.unwrap().into_owned().certificates;
    assert!(!all.is_empty() && all.iter().any(|c| !c.renewed_from.is_empty()), "{all:?}");

    // A renewal needs a certificate of this authority: a self-signed signer is refused with badCertId, over HTTP 200.
    let stranger = scep_client::self_signed(device_key(1), &udid);
    let refused = scep_exchange(http, &a.base, &ctx.ca_der, &ScepReq { signer_cert: &stranger, signer_key: device_key(1), csr_key: device_key(1), cn: &udid, challenge: None, message_type: "17" }).await;
    assert_eq!((refused.status.as_str(), refused.fail_info.as_deref()), ("2", Some("4")), "{refused:?}");
    // And it keeps its name: renewing under another name is refused.
    let other_name = scep_renew(&ctx, &a.base, key, "someone-else", &new_der).await;
    assert_eq!((other_name.status.as_str(), other_name.fail_info.as_deref()), ("2", Some("2")), "{other_name:?}");
    // A revoked certificate cannot renew.
    let serial = all.iter().find(|c| c.renewed_from.is_empty()).unwrap().serial.clone();
    api.authority.revoke_certificates(RevokeCertificatesRequest { serial, ..Default::default() }).await.unwrap();
    let revoked = scep_renew(&ctx, &a.base, key, &udid, &old_der).await;
    assert_eq!((revoked.status.as_str(), revoked.fail_info.as_deref()), ("2", Some("4")), "{revoked:?}");
    a.stop().await;
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_authority_is_shared_and_reloaded_on_every_instance_when_it_is_replaced() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let (a, b) = two_nodes().await;
    let api_a = Api::as_actor(&a.base, "e2e");
    let api_b = Api::as_actor(&b.base, "e2e");
    let (on_a, on_b) = (authority_of(&api_a).await, authority_of(&api_b).await);
    assert_eq!((on_a.cert_pem.as_str(), on_a.fingerprint_sha256.as_str()), (on_b.cert_pem.as_str(), on_b.fingerprint_sha256.as_str()), "one authority for every instance");
    assert_eq!(on_a.fingerprint_sha256.len(), 64);
    assert_eq!(on_a.fingerprint_sha1.len(), 40);
    assert!(on_a.subject.contains("fleetcore Device CA"), "the default name: {}", on_a.subject);
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM authority").fetch_one(&pool).await.unwrap(), 1);
    let created: i64 = sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = 'authority_created'").fetch_one(&pool).await.unwrap();
    assert!(created >= 1);
    // GetCACaps and GetCACert answer on both.
    let http = http_client();
    for n in [&a, &b] {
        let caps = http.get(format!("{}/scep?operation=GetCACaps", n.base)).send().await.unwrap().text().await.unwrap();
        assert!(caps.contains("POSTPKIOperation") && caps.contains("Renewal") && caps.contains("SHA-256"), "{caps}");
        let der = http.get(format!("{}/scep?operation=GetCACert", n.base)).send().await.unwrap().bytes().await.unwrap();
        assert_eq!(der.to_vec(), pem_to_der(&on_a.cert_pem));
    }
    assert_eq!(http.get(format!("{}/scep?operation=Nonsense", a.base)).send().await.unwrap().status().as_u16(), 400);
    assert_eq!(http.get(format!("{}/scep", a.base)).send().await.unwrap().status().as_u16(), 400);
    assert_eq!(http.get(format!("{}/scep?operation=PKIOperation&message=!!!", a.base)).send().await.unwrap().status().as_u16(), 400);
    // GET with the message in the query works too.
    let ctx = Ctx::new(&a, &b).await;
    let m = mint(&ctx.api_b, "", 1, 0).await;
    let p = parse_profile(&get_profile(&http, &a.base, Some(&m.code)).await.1, &ctx.ca_der, true);
    let key = device_key(6);
    let throwaway = scep_client::self_signed(key, "GET-DEVICE");
    let req = ScepReq { signer_cert: &throwaway, signer_key: key, csr_key: key, cn: "GET-DEVICE", challenge: Some(&p.challenge), message_type: "19" };
    let sent = scep_message(&ctx.ca_der, &req);
    let url = reqwest::Url::parse_with_params(&format!("{}/scep", b.base), [("operation", "PKIOperation"), ("message", &STANDARD.encode(&sent.message))]).unwrap();
    let reply = http.get(url).send().await.unwrap().bytes().await.unwrap();
    assert!(scep_answer(&reply, &ctx.ca_der, &sent, &req).cert.is_some(), "a SCEP message sent by GET is answered like one sent by POST");

    // Replace the authority in the database (a small one): both instances reload it within 2 s.
    use fc_app::ports::Sealer;
    let master: [u8; 32] = STANDARD.decode(MASTER_KEY).unwrap().try_into().unwrap();
    let new_ca = fc_pki::generate_ca_with_bits("Replacement CA", "Example", 1, time::OffsetDateTime::now_utc(), 2048).unwrap();
    let sealed = fleetcore::sealer::AesGcmSealer::new(&master).seal(&new_ca.key_pkcs8_der);
    fc_store::authority::replace(&mut pool.acquire().await.unwrap(), &new_ca.cert_der, &sealed, "test").await.unwrap();
    for (name, api) in [("A", &api_a), ("B", &api_b)] {
        let took = eventually(Duration::from_secs(2), &format!("{name} reloading the replaced authority"), || async { authority_of(api).await.subject.contains("Replacement CA") }).await;
        println!("the replaced authority was reloaded on {name} after {took:?}");
    }
    let der = http.get(format!("{}/scep?operation=GetCACert", b.base)).send().await.unwrap().bytes().await.unwrap();
    assert_eq!(der.to_vec(), new_ca.cert_der);
    // Leave a fresh one for the tests after this.
    sqlx::query("DELETE FROM authority").execute(&pool).await.unwrap();
    a.stop().await;
    b.stop().await;
}

// ---------------------------------------------------------------------------------------------------------------
// Load
// ---------------------------------------------------------------------------------------------------------------

fn env_number(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    sorted[(((sorted.len() - 1) as f64) * p).round() as usize]
}

struct Plan {
    udid: String,
    auth: Prepared,
    token: Prepared,
    idle: Prepared,
    ack: Prepared,
}

/// `LOAD_DEVICES` (default 2000) simulated devices enroll and each completes one command across two instances,
/// `LOAD_CONCURRENCY` (default 64) at a time. Every request is signed before the clock starts, so the numbers
/// are the servers', not the simulator's cryptography.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "load check: cargo test -p fleetcore --release -- --ignored --nocapture"]
async fn load_two_instances() {
    let devices = env_number("LOAD_DEVICES", 2000);
    let concurrency = env_number("LOAD_CONCURRENCY", 64);
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    // The production authority: RSA 4096, made through the real path by the first instance (the second waits for it).
    sqlx::query("DELETE FROM authority").execute(&pool).await.unwrap();
    let boot = Instant::now();
    let (a, b) = tokio::join!(start_node_with(Duration::from_secs(2), true), start_node_with(Duration::from_secs(2), true));
    println!("two instances started, and the RSA 4096 authority was made once, in {:?}", boot.elapsed());
    let nodes = [a.base.clone(), b.base.clone()];
    let ctx = Ctx::new(&a, &b).await;
    let http = http_client();
    let run = uuid::Uuid::new_v4().simple().to_string();
    let command_uuid = format!("LOAD-{run}");
    let key = device_key(0);

    // Enrollment, the real way: one code for every device, a profile and a SCEP exchange each, all against instance A
    // alone, so the rate is what one instance sustains. The device's own cryptography is done outside the timings.
    let m = mint(&ctx.api_b, "", u32::try_from(devices).unwrap(), 0).await;
    let started = Instant::now();
    let mut profiles: Vec<Vec<u8>> = Vec::with_capacity(devices);
    let mut out = futures::stream::iter(0..devices)
        .map(|_| {
            let (http, base, code) = (http.clone(), a.base.clone(), m.code.clone());
            async move {
                let (status, bytes) = get_profile(&http, &base, Some(&code)).await;
                assert_eq!(status, 200);
                bytes
            }
        })
        .buffer_unordered(concurrency);
    while let Some(p) = out.next().await {
        profiles.push(p);
    }
    drop(out);
    let secs = started.elapsed().as_secs_f64();
    println!("profiles: {devices} GET /enroll in {secs:.2} s = {:.0} per second on one instance (each signed with the 4096-bit authority)", devices as f64 / secs);

    let prep = Instant::now();
    let mut jobs = Vec::with_capacity(devices);
    for (i, bytes) in profiles.into_iter().enumerate() {
        let (ca_der, udid) = (ctx.ca_der.clone(), format!("LOAD-{run}-{i:05}"));
        jobs.push(tokio::task::spawn_blocking(move || {
            let challenge = parse_profile(&bytes, &ca_der, true).challenge;
            let throwaway = scep_client::self_signed(key, &udid);
            let sent = scep_message(&ca_der, &ScepReq { signer_cert: &throwaway, signer_key: key, csr_key: key, cn: &udid, challenge: Some(&challenge), message_type: "19" });
            (udid, throwaway, sent)
        }));
    }
    let mut messages = Vec::with_capacity(devices);
    for j in jobs {
        messages.push(j.await.unwrap());
    }
    println!("prepared {devices} SCEP requests in {:?}", prep.elapsed());

    let started = Instant::now();
    let mut replies: Vec<(usize, Vec<u8>, Duration)> = Vec::with_capacity(devices);
    let mut out = futures::stream::iter(messages.iter().enumerate())
        .map(|(i, (_, _, sent))| {
            let (http, url, body) = (http.clone(), format!("{}/scep?operation=PKIOperation", a.base), sent.message.clone());
            async move {
                let t = Instant::now();
                let r = http.post(url).header("Content-Type", "application/x-pki-message").body(body).send().await.unwrap();
                assert_eq!(r.status().as_u16(), 200);
                (i, r.bytes().await.unwrap().to_vec(), t.elapsed())
            }
        })
        .buffer_unordered(concurrency);
    while let Some(r) = out.next().await {
        replies.push(r);
    }
    drop(out);
    let secs = started.elapsed().as_secs_f64();
    let mut scep_lat: Vec<Duration> = replies.iter().map(|r| r.2).collect();
    scep_lat.sort();
    println!(
        "SCEP: {devices} enrollments in {secs:.2} s = {:.0} per second on one instance (RSA 4096 authority): p50 {:?}, p99 {:?}",
        devices as f64 / secs,
        percentile(&scep_lat, 0.50),
        percentile(&scep_lat, 0.99)
    );

    let prep = Instant::now();
    let mut jobs = Vec::with_capacity(devices);
    {
        use rsa::pkcs8::EncodePrivateKey;
        let pair = rsa_key(&key.to_pkcs8_pem(Default::default()).unwrap());
        let mut by_index: Vec<Option<Vec<u8>>> = vec![None; devices];
        for (i, reply, _) in replies {
            by_index[i] = Some(reply);
        }
        for ((udid, throwaway, sent), reply) in messages.into_iter().zip(by_index) {
            let (ca_der, command_uuid, pair, reply) = (ctx.ca_der.clone(), command_uuid.clone(), pair.clone(), reply.expect("every device was answered"));
            jobs.push(tokio::task::spawn_blocking(move || {
                let answer = scep_answer(&reply, &ca_der, &sent, &ScepReq { signer_cert: &throwaway, signer_key: key, csr_key: key, cn: &udid, challenge: None, message_type: "19" });
                let cert = answer.granted();
                let sim = Sim::with_cert(pair, &udid, &cert, "");
                Plan { auth: sim.authenticate(), token: sim.token_update(&[7; 32]), idle: sim.idle(), ack: sim.acknowledged(&command_uuid), udid }
            }));
        }
    }
    let mut plans = Vec::with_capacity(devices);
    for j in jobs {
        plans.push(j.await.unwrap());
    }
    println!("the devices read their certificates and signed {} requests in {:?}", devices * 4, prep.elapsed());

    let mut latencies: Vec<Duration> = Vec::with_capacity(devices * 4);
    let timed = |label: &str, started: Instant, requests: usize| {
        let secs = started.elapsed().as_secs_f64();
        println!("{label}: {requests} requests in {secs:.2} s = {:.0} requests/s", requests as f64 / secs);
    };

    // Phase 1: every device authenticates on one instance and sends its token to the other.
    let started = Instant::now();
    let mut out = futures::stream::iter(plans.iter().enumerate())
        .map(|(i, p)| {
            let http = http.clone();
            let (n0, n1) = (nodes[i % 2].clone(), nodes[(i + 1) % 2].clone());
            async move {
                let t = Instant::now();
                let (s, _) = send(&http, &n0, &p.auth).await;
                let d1 = t.elapsed();
                assert_eq!(s, 200, "Authenticate of {}", p.udid);
                let t = Instant::now();
                let (s, _) = send(&http, &n1, &p.token).await;
                assert_eq!(s, 200, "TokenUpdate of {}", p.udid);
                [d1, t.elapsed()]
            }
        })
        .buffer_unordered(concurrency);
    while let Some(d) = out.next().await {
        latencies.extend(d);
    }
    drop(out);
    timed("enroll (Authenticate + TokenUpdate)", started, devices * 2);

    // One command for everyone, in one call.
    let api = Api::new(&b.base, Some(API_KEY));
    let started = Instant::now();
    let r = api
        .commands
        .enqueue(EnqueueRequest {
            command: command_plist(&command_uuid),
            enrollment_ids: plans.iter().map(|p| p.udid.clone()).collect(),
            no_push: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_owned();
    assert_eq!((r.queued as usize, r.unknown_ids.len()), (devices, 0));
    println!("one Enqueue for {devices} enrollments took {:?}", started.elapsed());

    // Phase 3: Idle on one instance (receives the command), Acknowledged on the other (receives nothing).
    let started = Instant::now();
    let mut out = futures::stream::iter(plans.iter().enumerate())
        .map(|(i, p)| {
            let http = http.clone();
            let (n0, n1) = (nodes[i % 2].clone(), nodes[(i + 1) % 2].clone());
            let uuid = command_uuid.clone();
            async move {
                let t = Instant::now();
                let (s, body) = send(&http, &n0, &p.idle).await;
                let d1 = t.elapsed();
                assert_eq!(s, 200, "Idle of {}", p.udid);
                assert!(String::from_utf8_lossy(&body).contains(&uuid), "{} was not handed the command", p.udid);
                let t = Instant::now();
                let (s, body) = send(&http, &n1, &p.ack).await;
                assert_eq!((s, body.len()), (200, 0), "Acknowledged of {}", p.udid);
                [d1, t.elapsed()]
            }
        })
        .buffer_unordered(concurrency);
    while let Some(d) = out.next().await {
        latencies.extend(d);
    }
    drop(out);
    timed("command (Idle + Acknowledged)", started, devices * 2);

    let summary = api.commands.queue_summary(QueueSummaryRequest::default()).await.unwrap().into_owned();
    assert_eq!(summary.pending, 0, "every command was answered");

    latencies.sort();
    let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0);
    println!(
        "LOAD RESULT: {devices} devices, {} requests, concurrency {concurrency}, 2 instances in one process, {cores} cores: \
         p50 {:?}, p99 {:?}, max {:?}",
        latencies.len(),
        percentile(&latencies, 0.50),
        percentile(&latencies, 0.99),
        latencies.last().unwrap()
    );
    sqlx::query("DELETE FROM authority").execute(&pool).await.unwrap();
    a.stop().await;
    b.stop().await;
}
