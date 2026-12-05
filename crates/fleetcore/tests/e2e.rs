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

/// Records the wake-ups an instance sends, and passes them on to whoever plays the devices (the load test).
#[derive(Default)]
struct FakePusher {
    sent: Mutex<Vec<String>>,
    forward: Mutex<Option<mpsc::UnboundedSender<String>>>,
}

impl FakePusher {
    fn count(&self, id: &str) -> usize {
        self.sent.lock().unwrap().iter().filter(|s| *s == id).count()
    }
}

#[async_trait]
impl Pusher for FakePusher {
    async fn push(&self, targets: &[(EnrollmentId, PushInfo)]) -> Vec<PushOutcome> {
        if let Some(tx) = self.forward.lock().unwrap().as_ref() {
            for (id, _) in targets {
                let _ = tx.send(id.0.clone());
            }
        } else {
            let mut sent = self.sent.lock().unwrap();
            for (id, _) in targets {
                sent.push(id.0.clone());
            }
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
    start_node_opts(NodeOpts { event_poll, real_authority, ..Default::default() }).await
}

/// How a test wants an instance started.
struct NodeOpts {
    event_poll: Duration,
    real_authority: bool,
    /// Only the notification listener runs, not the workers: nothing but requests uses the database.
    listener_only: bool,
    /// The instance's pool (default: a new one of `db().max_connections`).
    pool: Option<PgPool>,
    /// Replaces the app's initial defaults (default: short push and last-seen intervals, so tests need not wait).
    app: Option<fc_app::Config>,
    /// Starts the instance on this runtime, so its threads are its own (the load test does this).
    runtime: Option<tokio::runtime::Handle>,
}

impl Default for NodeOpts {
    fn default() -> Self {
        Self { event_poll: Duration::from_secs(2), real_authority: false, listener_only: false, pool: None, app: None, runtime: None }
    }
}

async fn start_node_opts(o: NodeOpts) -> Node {
    match o.runtime.clone() {
        Some(rt) => rt.spawn(start_node_inner(o)).await.unwrap(),
        None => start_node_inner(o).await,
    }
}

async fn start_node_inner(o: NodeOpts) -> Node {
    let pool = match o.pool {
        Some(p) => p,
        None => fleetcore::connect(&db()).await.unwrap(),
    };
    let pusher = Arc::new(FakePusher::default());
    let app_cfg = o.app.unwrap_or_else(|| fc_app::Config {
        push_poll_interval: Duration::from_millis(100),
        last_seen_interval: Duration::from_millis(500),
        ..Default::default()
    });
    let event_poll = o.event_poll;
    let opts = Options {
        pusher: Some(pusher.clone()),
        app: Some(app_cfg),
        http: Some(Box::new(move |c| c.event_poll_interval = event_poll)),
        listener_only: o.listener_only,
        authority: (!o.real_authority).then(|| Arc::new(fleetcore::authority::SmallKeyFactory { bits: 2048 }) as Arc<dyn fc_app::ports::AuthorityFactory>),
        // The token's key pair is RSA like the authority's: small in tests, so they do not wait for it.
        apple_business: Some(Arc::new(fleetcore::apple_business::DepFactory::with_key_bits(2048))),
        acme: None,
        catalog: None,
        ..Default::default()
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
    apple: AppleBusinessServiceClient<HttpClient>,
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
            apple: AppleBusinessServiceClient::new(HttpClient::plaintext(), cfg()),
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
    open_stream_as(base, shard, after, kinds, "")
}

/// Like [`open_stream`], naming the consumer (what the lag metrics are labeled with).
fn open_stream_as(base: &str, shard: u32, after: Option<(u64, u64)>, kinds: &[&str], consumer: &str) -> (mpsc::Receiver<Msg>, JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(256);
    let client = EventServiceClient::new(HttpClient::plaintext(), client_config(base, Some(API_KEY)));
    let req = StreamEventsRequest {
        shard,
        after: after.map(|(txid, seq)| EventCursor { txid, seq, ..Default::default() }).into(),
        kinds: kinds.iter().map(|k| (*k).to_owned()).collect(),
        consumer: consumer.to_owned(),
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
                // A burst can outrun a cold instance's connections: the answer is 503, and a device tries again.
                for _ in 0..40 {
                    let (status, bytes) = get_profile(&http, &base, Some(&code)).await;
                    if status == 200 {
                        return bytes;
                    }
                    assert_eq!(status, 503);
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                panic!("no profile after 40 tries");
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

// ---------------------------------------------------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------------------------------------------------

/// `GET /metrics`, with the API key as a Bearer token when one is given.
async fn scrape(http: &reqwest::Client, base: &str, key: Option<&str>) -> (u16, String) {
    let mut r = http.get(format!("{base}/metrics"));
    if let Some(k) = key {
        r = r.header("Authorization", format!("Bearer {k}"));
    }
    let r = r.send().await.unwrap();
    (r.status().as_u16(), r.text().await.unwrap())
}

/// The value of one series of the text format, named with its labels exactly as the exposition writes them.
fn metric(text: &str, series: &str) -> Option<f64> {
    text.lines().find_map(|l| l.strip_prefix(series).and_then(|rest| rest.strip_prefix(' ')).and_then(|v| v.trim().parse().ok()))
}

/// The sum of a metric over every series whose line starts with `prefix` (a name, and optionally the start of the labels).
fn metric_sum(text: &str, prefix: &str) -> f64 {
    text.lines()
        .filter(|l| !l.starts_with('#') && l.starts_with(prefix))
        .filter_map(|l| l.rsplit_once(' ').and_then(|(_, v)| v.parse::<f64>().ok()))
        .sum()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_need_the_key_unless_public_and_say_what_happened() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let a = start_node(Duration::from_secs(2)).await;
    let http = http_client();
    let api = Api::as_actor(&a.base, "e2e-metrics");

    // The API key, Bearer or Basic, unless metrics.public says the network is the access control.
    assert_eq!(scrape(&http, &a.base, None).await.0, 401);
    assert_eq!(scrape(&http, &a.base, Some("not-the-key")).await.0, 401);
    let basic = http.get(format!("{}/metrics", a.base)).basic_auth("scraper", Some(API_KEY)).send().await.unwrap();
    assert_eq!(basic.status().as_u16(), 200);
    assert!(basic.headers()["content-type"].to_str().unwrap().starts_with("text/plain"));
    let (status, text) = scrape(&http, &a.base, Some(API_KEY)).await;
    assert_eq!(status, 200);
    assert_eq!(metric(&text, "fleetcore_listener_connected"), Some(1.0));
    update(&api, vec![change("metrics.public", "true"), change("metrics.sample_seconds", "1")]).await;
    assert_eq!(scrape(&http, &a.base, None).await.0, 200, "public: no key needed");
    update(&api, vec![change("metrics.public", "false")]).await;
    assert_eq!(scrape(&http, &a.base, None).await.0, 401);

    // A device enrolls, is sent a command and answers it; a consumer reads the shard.
    let ctx = Ctx::new(&a, &a).await;
    let udid = format!("MET-{}", uuid::Uuid::new_v4().simple());
    let device = new_device(&ctx, &udid).await;
    let shard = fc_domain::event::shard_of(&EnrollmentId(udid.clone()));
    let (_rx, _stream) = open_stream_as(&a.base, u32::from(shard), None, &[], "metrics-test");
    enroll(&http, &a.base, &device).await;
    let uuid = format!("MET-CMD-{}", uuid::Uuid::new_v4().simple());
    api.commands
        .enqueue(EnqueueRequest { command: command_plist(&uuid), enrollment_ids: vec![udid.clone()], no_push: true, ..Default::default() })
        .await
        .unwrap();
    // Read from the database by the sampler, not counted in memory: one pending command, and it has a age.
    eventually(Duration::from_secs(10), "the sampler seeing the pending command", || async {
        let t = scrape(&http, &a.base, Some(API_KEY)).await.1;
        metric(&t, "fleetcore_commands_pending").is_some_and(|v| v >= 1.0) && metric(&t, "fleetcore_commands_oldest_pending_age_seconds").is_some()
    })
    .await;
    let (s, body) = send(&http, &a.base, &device.idle()).await;
    assert_eq!(s, 200);
    assert!(String::from_utf8_lossy(&body).contains(&uuid));
    ok_empty(&http, &a.base, &device.acknowledged(&uuid), "Acknowledged").await;
    // Something the API refuses, and a call without the key.
    assert_eq!(code(api.enrollments.get(GetEnrollmentRequest { id: "no-such-device".into(), ..Default::default() }).await), ErrorCode::NotFound);
    assert_eq!(code(Api::new(&a.base, Some("wrong-key")).system.version(VersionRequest::default()).await), ErrorCode::Unauthenticated);
    let version = api.system.version(VersionRequest::default()).await.unwrap().into_owned();
    assert!(!version.version.is_empty() && !version.commit.is_empty() && !version.built.is_empty(), "{version:?}");

    // The consumer's lag is published for its open stream.
    eventually(Duration::from_secs(10), "the sampler publishing the consumer's lag", || async {
        let t = scrape(&http, &a.base, Some(API_KEY)).await.1;
        metric(&t, "fleetcore_event_lag_seconds{consumer=\"metrics-test\"}").is_some() && metric(&t, &format!("fleetcore_event_shard_lag_seconds{{shard=\"{shard}\",consumer=\"metrics-test\"}}")).is_some()
    })
    .await;
    // The command left the pending count (read again from the database).
    eventually(Duration::from_secs(10), "the sampler seeing the command answered", || async {
        let t = scrape(&http, &a.base, Some(API_KEY)).await.1;
        let pending = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM command_queue WHERE state IN ('queued', 'not_now')").fetch_one(&pool).await.unwrap();
        metric(&t, "fleetcore_commands_pending") == Some(pending as f64)
    })
    .await;

    let (_, t) = scrape(&http, &a.base, Some(API_KEY)).await;
    let want = [
        "fleetcore_device_requests_total{endpoint=\"checkin\",outcome=\"ok\"}",
        "fleetcore_device_requests_total{endpoint=\"command\",outcome=\"ok\"}",
        "fleetcore_device_requests_total{endpoint=\"scep\",outcome=\"ok\"}",
        "fleetcore_device_requests_total{endpoint=\"enroll\",outcome=\"ok\"}",
        "fleetcore_checkin_messages_total{message_type=\"Authenticate\",outcome=\"ok\"}",
        "fleetcore_checkin_messages_total{message_type=\"TokenUpdate\",outcome=\"ok\"}",
        "fleetcore_commands_queued_total{request_type=\"DeviceInformation\"}",
        "fleetcore_commands_handed_out_total{request_type=\"DeviceInformation\"}",
        "fleetcore_commands_answered_total{request_type=\"DeviceInformation\",status=\"Acknowledged\"}",
        "fleetcore_management_calls_total{service=\"CommandService\",method=\"Enqueue\",code=\"ok\"}",
        "fleetcore_management_calls_total{service=\"EnrollmentService\",method=\"Get\",code=\"not_found\"}",
        "fleetcore_management_auth_failures_total",
        "fleetcore_events_appended_total{kind=\"command_result\"}",
        "fleetcore_events_appended_total{kind=\"certificate_issued\"}",
        "fleetcore_events_sent_total{consumer=\"metrics-test\"}",
        "fleetcore_auth_cache_hits_total",
        "fleetcore_auth_cache_misses_total",
        "fleetcore_settings_reloads_total",
        "fleetcore_push_queue_depth",
        "fleetcore_push_oldest_due_age_seconds",
        "fleetcore_event_streams_open",
        "fleetcore_db_pool_connections",
        "fleetcore_db_pool_idle_connections",
        "fleetcore_db_pool_in_use_connections",
        "fleetcore_db_pool_max_connections",
        "fleetcore_uptime_seconds",
        "fleetcore_tokio_workers",
    ];
    for series in want {
        assert!(metric(&t, series).is_some_and(|v| v >= 0.0), "no {series} in:\n{t}");
    }
    assert!(t.contains(&format!("fleetcore_build_info{{version=\"{}\",commit=\"{}\",built=\"{}\"}} 1", version.version, version.commit, version.built)), "{t}");
    assert!(t.contains("fleetcore_device_request_duration_seconds_bucket{endpoint=\"command\",outcome=\"ok\",le=\"0.001\"}"));
    assert!(t.contains("fleetcore_db_acquire_wait_seconds_bucket{class=\"device\",le=\"0.0001\"}"));
    assert_eq!(metric(&t, "fleetcore_event_streams_open"), Some(1.0));
    assert!(metric_sum(&t, "fleetcore_device_requests_total{endpoint=\"command\"") >= 2.0);
    // No label names a device, a certificate or a connection: the device's id appears nowhere in the exposition.
    assert!(!t.contains(&udid), "a device id leaked into a label");
    a.stop().await;
}

// ---------------------------------------------------------------------------------------------------------------
// Overload: a saturated pool refuses fast, and service comes back
// ---------------------------------------------------------------------------------------------------------------

/// What a device sees of a request: the status, how long it took, and the `Retry-After` it was given.
async fn timed_send(http: &reqwest::Client, base: &str, p: &Prepared) -> (u16, Duration, Option<u64>) {
    let content_type = if p.checkin { "application/x-apple-aspen-mdm-checkin" } else { "application/x-apple-aspen-mdm" };
    let t = Instant::now();
    let r = http
        .put(url_of(base, "mdm", &p.query))
        .header("Content-Type", content_type)
        .header("Mdm-Signature", &p.sig)
        .body(p.body.clone())
        .send()
        .await
        .unwrap();
    let (status, retry) = (r.status().as_u16(), r.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok()));
    let _ = r.bytes().await;
    (status, t.elapsed(), retry)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_saturated_pool_refuses_device_requests_fast_and_service_returns() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    // A pool of two (plus the connection the listener holds), and two queries that hold both for a while.
    let small = fleetcore::connect(&DbSettings { database_url: database_url(), max_connections: 2 }).await.unwrap();
    let a = start_node_opts(NodeOpts { pool: Some(small), ..Default::default() }).await;
    let http = http_client();
    let api = Api::as_actor(&a.base, "e2e-overload");
    let ctx = Ctx::new(&a, &a).await;
    let udid = format!("OVL-{}", uuid::Uuid::new_v4().simple());
    let device = new_device(&ctx, &udid).await;
    enroll(&http, &a.base, &device).await;
    assert_eq!(setting(&api, "device.db_wait_ms").await.value_json, "1000");
    assert_eq!(setting(&api, "device.max_in_flight").await.value_json, "0");
    update(&api, vec![change("device.db_wait_ms", "250"), change("api.db_wait_ms", "400"), change("device.max_in_flight", "2")]).await;
    let idle = device.idle();
    assert_eq!(timed_send(&http, &a.base, &idle).await.0, 200, "healthy before");

    let app_pool = a.running.app.pool().clone();
    let holding = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let holders: Vec<JoinHandle<()>> = (0..2)
        .map(|_| {
            let (p, holding) = (app_pool.clone(), holding.clone());
            tokio::spawn(async move {
                let mut c = p.acquire().await.unwrap();
                holding.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                sqlx::query("SELECT pg_sleep(6)").execute(&mut *c).await.unwrap();
            })
        })
        .collect();
    eventually(Duration::from_secs(5), "both connections being held", || async { holding.load(std::sync::atomic::Ordering::SeqCst) == 2 }).await;

    // One device request: no connection comes free within device.db_wait_ms (250 ms), so it is refused 503 with a
    // Retry-After of 15 to 45 seconds. It waited for its budget and no longer.
    let (status, took, retry) = timed_send(&http, &a.base, &idle).await;
    assert_eq!(status, 503);
    assert!(took >= Duration::from_millis(200) && took < Duration::from_millis(1500), "refused after {took:?}");
    assert!(retry.is_some_and(|r| (15..=45).contains(&r)), "Retry-After {retry:?}");

    // A management call is refused `unavailable` after api.db_wait_ms (400 ms).
    let t = Instant::now();
    assert_eq!(code(api.enrollments.get(GetEnrollmentRequest { id: udid.clone(), ..Default::default() }).await), ErrorCode::Unavailable);
    let took = t.elapsed();
    assert!(took >= Duration::from_millis(300) && took < Duration::from_millis(2000), "{took:?}");

    // A storm: with device.max_in_flight at 2, eight at once; two wait for their budget, the rest are turned away at
    // once, before their bodies are read. Every one is a 503 with a Retry-After, and the retry times differ.
    let results = futures::future::join_all((0..8).map(|_| timed_send(&http, &a.base, &idle))).await;
    assert!(results.iter().all(|(s, _, r)| *s == 503 && r.is_some_and(|r| (15..=45).contains(&r))), "{results:?}");
    let quick = results.iter().filter(|(_, t, _)| *t < Duration::from_millis(150)).count();
    assert!(quick >= 5, "{quick} of 8 were turned away at once: {results:?}");
    let distinct: std::collections::HashSet<u64> = results.iter().filter_map(|r| r.2).collect();
    assert!(distinct.len() >= 2, "Retry-After carries jitter: {results:?}");

    // The refusals are counted, and the endpoint answers while the database cannot.
    let (status, t) = scrape(&http, &a.base, Some(API_KEY)).await;
    assert_eq!(status, 200);
    assert!(metric(&t, "fleetcore_db_acquire_timeouts_total{class=\"device\"}").is_some_and(|v| v >= 1.0), "{t}");
    assert!(metric(&t, "fleetcore_db_acquire_timeouts_total{class=\"api\"}").is_some_and(|v| v >= 1.0));
    assert!(metric(&t, "fleetcore_device_refusals_total{endpoint=\"command\",reason=\"in_flight\"}").is_some_and(|v| v >= 5.0), "{t}");
    assert!(metric(&t, "fleetcore_device_requests_total{endpoint=\"command\",outcome=\"unavailable\"}").is_some_and(|v| v >= 9.0));
    assert_eq!(metric(&t, "fleetcore_db_pool_idle_connections"), Some(0.0));

    // The queries finish; nothing was left holding a connection, and service is back at once.
    for h in holders {
        h.await.unwrap();
    }
    eventually(Duration::from_secs(5), "the device being served again", || async { timed_send(&http, &a.base, &idle).await.0 == 200 }).await;
    assert!(api.enrollments.get(GetEnrollmentRequest { id: udid.clone(), ..Default::default() }).await.is_ok());
    let (_, t) = scrape(&http, &a.base, Some(API_KEY)).await;
    assert_eq!(metric(&t, "fleetcore_device_requests_in_flight"), Some(0.0), "every refused request left the in-flight count");
    let app_pool = a.running.app.pool().clone();
    eventually(Duration::from_secs(5), "every refused request having given its connection back", || async { app_pool.num_idle() >= 2 }).await;
    a.stop().await;
}

// ---------------------------------------------------------------------------------------------------------------
// The hot-path budget: what the database is asked for, counted on the wire
// ---------------------------------------------------------------------------------------------------------------

/// What crossed a connection, counted from the PostgreSQL protocol messages the client sent.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Wire {
    /// Extended-protocol `Execute`s plus simple `Query`s that are not transaction control: statements run.
    statements: u64,
    /// `BEGIN`, `COMMIT`, `ROLLBACK`.
    control: u64,
    /// Round trips: a `Sync` ends each extended-protocol exchange, and each simple `Query` is one by itself.
    round_trips: u64,
    /// `Parse`s: a statement the connection had not prepared yet. Zero once the connection is warm.
    parses: u64,
}

impl std::ops::Sub for Wire {
    type Output = Wire;
    fn sub(self, o: Wire) -> Wire {
        Wire { statements: self.statements - o.statements, control: self.control - o.control, round_trips: self.round_trips - o.round_trips, parses: self.parses - o.parses }
    }
}

#[derive(Default)]
struct WireConn {
    /// This is the `LISTEN` session: it carries no requests and is left out.
    listener: std::sync::atomic::AtomicBool,
    executes: std::sync::atomic::AtomicU64,
    simple: std::sync::atomic::AtomicU64,
    control: std::sync::atomic::AtomicU64,
    syncs: std::sync::atomic::AtomicU64,
    parses: std::sync::atomic::AtomicU64,
}

/// A TCP proxy between the instance's pool and PostgreSQL that counts what the instance sends. It does not look at
/// anything but message types and the text of simple queries.
struct WireProxy {
    conns: Arc<Mutex<Vec<Arc<WireConn>>>>,
}

fn cstr(payload: &[u8]) -> String {
    let end = payload.iter().position(|b| *b == 0).unwrap_or(payload.len());
    String::from_utf8_lossy(&payload[..end]).into_owned()
}

impl WireProxy {
    /// Proxies to the server `database_url` names. Returns the proxy and the URL to give the pool.
    async fn start(database_url: &str) -> (WireProxy, String) {
        use tokio::io::AsyncWriteExt;
        use tokio::net::{TcpListener, TcpStream};
        let (head, rest) = database_url.split_once('@').expect("DATABASE_URL has credentials");
        let (hostport, tail) = rest.split_once('/').expect("DATABASE_URL names a database");
        let target = if hostport.contains(':') { hostport.to_owned() } else { format!("{hostport}:5432") };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let conns: Arc<Mutex<Vec<Arc<WireConn>>>> = Arc::default();
        let registry = conns.clone();
        tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else { return };
                let target = target.clone();
                let counts = Arc::new(WireConn::default());
                registry.lock().unwrap().push(counts.clone());
                tokio::spawn(async move {
                    let Ok(server) = TcpStream::connect(&target).await else { return };
                    let (mut cr, mut cw) = client.into_split();
                    let (mut sr, mut sw) = server.into_split();
                    let back = tokio::spawn(async move {
                        let _ = tokio::io::copy(&mut sr, &mut cw).await;
                        let _ = cw.shutdown().await;
                    });
                    let mut buf = vec![0u8; 64 * 1024];
                    let (mut pending, mut started): (Vec<u8>, bool) = (Vec::new(), false);
                    loop {
                        use tokio::io::AsyncReadExt;
                        let n = match cr.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        if sw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        pending.extend_from_slice(&buf[..n]);
                        loop {
                            use std::sync::atomic::Ordering::Relaxed;
                            if !started {
                                // The startup message has no type byte: a length (which counts itself), then the body.
                                if pending.len() < 4 {
                                    break;
                                }
                                let len = u32::from_be_bytes(pending[..4].try_into().unwrap()) as usize;
                                if pending.len() < len {
                                    break;
                                }
                                pending.drain(..len);
                                started = true;
                                continue;
                            }
                            if pending.len() < 5 {
                                break;
                            }
                            let len = u32::from_be_bytes(pending[1..5].try_into().unwrap()) as usize;
                            if pending.len() < 1 + len {
                                break;
                            }
                            let (kind, payload) = (pending[0], &pending[5..1 + len]);
                            match kind {
                                b'Q' => {
                                    let text = cstr(payload).trim_start().to_ascii_uppercase();
                                    if text.starts_with("LISTEN") {
                                        counts.listener.store(true, Relaxed);
                                    }
                                    counts.simple.fetch_add(1, Relaxed);
                                    if ["BEGIN", "COMMIT", "ROLLBACK"].iter().any(|c| text.starts_with(c)) {
                                        counts.control.fetch_add(1, Relaxed);
                                    }
                                }
                                b'P' => {
                                    // Parse: a statement name, then the text.
                                    let name_end = payload.iter().position(|b| *b == 0).unwrap_or(0);
                                    if cstr(&payload[name_end + 1..]).trim_start().to_ascii_uppercase().starts_with("LISTEN") {
                                        counts.listener.store(true, Relaxed);
                                    }
                                    counts.parses.fetch_add(1, Relaxed);
                                }
                                b'E' => {
                                    counts.executes.fetch_add(1, Relaxed);
                                }
                                b'S' => {
                                    counts.syncs.fetch_add(1, Relaxed);
                                }
                                _ => {}
                            }
                            pending.drain(..1 + len);
                        }
                    }
                    back.abort();
                });
            }
        });
        let sep = if tail.contains('?') { '&' } else { '?' };
        (WireProxy { conns }, format!("{head}@{addr}/{tail}{sep}sslmode=disable"))
    }

    /// Everything counted so far on the connections that carry requests.
    fn counts(&self) -> Wire {
        use std::sync::atomic::Ordering::Relaxed;
        let mut w = Wire::default();
        for c in self.conns.lock().unwrap().iter().filter(|c| !c.listener.load(Relaxed)) {
            let (e, q, ctl, s, p) = (c.executes.load(Relaxed), c.simple.load(Relaxed), c.control.load(Relaxed), c.syncs.load(Relaxed), c.parses.load(Relaxed));
            w.statements += e + q - ctl;
            w.control += ctl;
            w.round_trips += s + q;
            w.parses += p;
        }
        w
    }
}

/// Statements and round trips the three hottest device paths may cost. They are the measured numbers: the test fails
/// if a path grows. (They are in ARCHITECTURE.md, under "Sized for a million devices".)
///
/// A round trip is a `Sync` or a simple `Query` the instance sent. Every one of these paths pays one more than its
/// statements and transaction control: sqlx checks a connection with a `Sync` each time it goes back to the pool
/// (sqlx 0.8 has no switch for that one), and the pool no longer pings it again when it is handed out.
const IDLE_BUDGET: Wire = Wire { statements: 1, control: 0, round_trips: 2, parses: 0 };
const IDLE_WITH_COMMAND_BUDGET: Wire = Wire { statements: 1, control: 0, round_trips: 2, parses: 0 };
const ACK_WITH_NEXT_BUDGET: Wire = Wire { statements: 4, control: 2, round_trips: 7, parses: 0 };

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hot_paths_stay_within_their_statement_budget() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    // Instance P reaches the database through the counting proxy and runs only its listener, so the only statements
    // it sends are the ones its requests cause. Instance A is for setup: enrolling and queuing commands.
    let (proxy, url) = WireProxy::start(&database_url()).await;
    let counted = fleetcore::connect(&DbSettings { database_url: url, max_connections: 2 }).await.unwrap();
    let a = start_node(Duration::from_secs(30)).await;
    let p = start_node_opts(NodeOpts { pool: Some(counted), listener_only: true, ..Default::default() }).await;
    let http = http_client();
    let api = Api::as_actor(&a.base, "e2e-budget");
    let ctx = Ctx::new(&a, &a).await;
    let udid = format!("BUD-{}", uuid::Uuid::new_v4().simple());
    let device = new_device(&ctx, &udid).await;
    enroll(&http, &p.base, &device).await;
    let queue = |n: usize| {
        let (api, udid) = (&api, udid.clone());
        async move {
            let uuids: Vec<String> = (0..n).map(|_| format!("BUD-CMD-{}", uuid::Uuid::new_v4().simple())).collect();
            for u in &uuids {
                api.commands.enqueue(EnqueueRequest { command: command_plist(u), enrollment_ids: vec![udid.clone()], no_push: true, ..Default::default() }).await.unwrap();
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            uuids
        }
    };
    let handed_out = |body: &[u8], uuid: &str| assert!(String::from_utf8_lossy(body).contains(uuid), "expected {uuid} in {}", String::from_utf8_lossy(body));

    // Warm: both connections have prepared every statement, the certificate is cached, the idle event is written.
    for _ in 0..8 {
        let u = queue(2).await;
        assert_eq!(send(&http, &p.base, &device.idle()).await.0, 200);
        let (_, body) = send(&http, &p.base, &device.idle()).await;
        handed_out(&body, &u[0]);
        let (_, body) = send(&http, &p.base, &device.acknowledged(&u[0])).await;
        handed_out(&body, &u[1]);
        ok_empty(&http, &p.base, &device.acknowledged(&u[1]), "last ack").await;
    }

    // Measure each path seven times. The listener's heartbeat (a query every ten seconds) can land in a window and only
    // ever adds to it, so the cost of a path is the smallest window; a path that grows grows in every window.
    let (mut idle, mut idle_cmd, mut ack_next) = (Vec::new(), Vec::new(), Vec::new());
    // The announcement of new events (one statement, a few milliseconds after they were written) is not a device
    // request's cost, so each window opens after the last one's has gone out.
    let settle = || tokio::time::sleep(Duration::from_millis(150));
    for _ in 0..7 {
        settle().await;
        // 1. An authorized Idle with nothing queued and no event due.
        let before = proxy.counts();
        let (s, body) = send(&http, &p.base, &device.idle()).await;
        idle.push(proxy.counts() - before);
        assert_eq!((s, body.len()), (200, 0));
        // 2. An Idle that is handed a command, and 3. the Acknowledged that is handed the next one.
        let u = queue(2).await;
        settle().await;
        let before = proxy.counts();
        let (s, body) = send(&http, &p.base, &device.idle()).await;
        idle_cmd.push(proxy.counts() - before);
        assert_eq!(s, 200);
        handed_out(&body, &u[0]);
        settle().await;
        let before = proxy.counts();
        let (s, body) = send(&http, &p.base, &device.acknowledged(&u[0])).await;
        ack_next.push(proxy.counts() - before);
        assert_eq!(s, 200);
        handed_out(&body, &u[1]);
        ok_empty(&http, &p.base, &device.acknowledged(&u[1]), "last ack").await;
    }
    let cheapest = |v: &[Wire]| Wire {
        statements: v.iter().map(|w| w.statements).min().unwrap(),
        control: v.iter().map(|w| w.control).min().unwrap(),
        round_trips: v.iter().map(|w| w.round_trips).min().unwrap(),
        parses: v.iter().map(|w| w.parses).min().unwrap(),
    };
    let (i, ic, an) = (cheapest(&idle), cheapest(&idle_cmd), cheapest(&ack_next));
    println!("HOT PATH BUDGET (smallest of 7; statements / BEGIN+COMMIT / round trips / parses):");
    println!("  authorized Idle, nothing queued, no event due : {} / {} / {} / {}", i.statements, i.control, i.round_trips, i.parses);
    println!("  Idle that hands out a command                 : {} / {} / {} / {}", ic.statements, ic.control, ic.round_trips, ic.parses);
    println!("  Acknowledged that hands out the next command  : {} / {} / {} / {}", an.statements, an.control, an.round_trips, an.parses);
    for (name, got, budget) in [("an Idle with nothing to do", i, IDLE_BUDGET), ("an Idle that hands out a command", ic, IDLE_WITH_COMMAND_BUDGET), ("an Acknowledged that hands out the next", an, ACK_WITH_NEXT_BUDGET)] {
        assert!(
            got.statements <= budget.statements && got.control <= budget.control && got.round_trips <= budget.round_trips && got.parses <= budget.parses,
            "{name} costs {got:?}; the budget is {budget:?}"
        );
    }
    a.stop().await;
    p.stop().await;
}

// ---------------------------------------------------------------------------------------------------------------
// The 10,000-device run
//
// Two instances on their own runtimes, one PostgreSQL database, a fleet of simulated devices, and a consumer that plays
// the product: it reads all 64 shards of the event stream, pays a simulated cost per event and stores its cursor. The
// run is measured against the pass marks the previous system failed:
//   1. the oldest event the consumer has not handled is younger than 120 s,
//   2. a command's round trip (enqueue to the consumer having handled its command_result event) has a p95 under 30 s,
//   3. a device's Idle request has a p99 under 3 s,
//   4. the error rate is near zero.
// ---------------------------------------------------------------------------------------------------------------

const PRODUCT: &str = "load-product";
const SHARD_COUNT: u16 = 64;

const PHASE_NAMES: [&str; 6] = ["enrollment", "steady", "reconnect storm", "calm", "consumer stall", "recovery"];
const ENROLL: u8 = 0;
const STEADY: u8 = 1;
const STORM: u8 = 2;
const STALL: u8 = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Idle,
    Ack,
    CheckIn,
}

struct Sample {
    phase: u8,
    kind: Kind,
    micros: u32,
    /// 0: no answer (connection failure or timeout).
    status: u16,
}

#[derive(Default)]
struct Recorder {
    samples: Mutex<Vec<Sample>>,
    phase: std::sync::atomic::AtomicU8,
}

impl Recorder {
    fn phase(&self) -> u8 {
        self.phase.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn record(&self, kind: Kind, started: Instant, status: u16) {
        let micros = u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX);
        self.samples.lock().unwrap().push(Sample { phase: self.phase(), kind, micros, status });
    }
}

/// xorshift: all the randomness a simulation needs.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// Where each command is on its way, from the API call to the consumer having handled its result.
#[derive(Default)]
struct Tracker {
    enqueued: Mutex<std::collections::HashMap<String, (Instant, u8)>>,
    /// (phase of the enqueue, round trip).
    round_trips: Mutex<Vec<(u8, Duration)>>,
    /// (phase, how long the Enqueue call took).
    api_calls: Mutex<Vec<(u8, Duration)>>,
    api_errors: std::sync::atomic::AtomicU64,
    commands_sent: std::sync::atomic::AtomicU64,
}

/// The product's side: its cursors, what it has handled, and a switch to stall it.
struct Product {
    cursors: Mutex<Vec<Option<fc_store::events::Cursor>>>,
    handled_events: std::sync::atomic::AtomicU64,
    reconnects: std::sync::atomic::AtomicU64,
    pause: tokio::sync::watch::Sender<bool>,
}

impl Product {
    fn cursor(&self, shard: u16) -> Option<fc_store::events::Cursor> {
        self.cursors.lock().unwrap()[usize::from(shard)]
    }
}

/// The simulated devices: what they are, and the two HTTP clients they use (one keeps connections, one never does).
struct Fleet {
    nodes: Vec<String>,
    sims: Vec<Sim>,
    token: Vec<Prepared>,
    idle: Vec<Prepared>,
    index: std::collections::HashMap<String, usize>,
    pooled: reqwest::Client,
    fresh: reqwest::Client,
    rec: Recorder,
}

fn command_uuid_of(body: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    let rest = &text[text.find("<key>CommandUUID</key><string>")? + "<key>CommandUUID</key><string>".len()..];
    Some(rest[..rest.find("</string>")?].to_owned())
}

impl Fleet {
    async fn call(&self, client: &reqwest::Client, node: usize, p: &Prepared, kind: Kind) -> (u16, Vec<u8>) {
        let content_type = if p.checkin { "application/x-apple-aspen-mdm-checkin" } else { "application/x-apple-aspen-mdm" };
        let t = Instant::now();
        let sent = client
            .put(url_of(&self.nodes[node], "mdm", &p.query))
            .header("Content-Type", content_type)
            .header("Mdm-Signature", &p.sig)
            .body(p.body.clone())
            .send()
            .await;
        match sent {
            Ok(r) => {
                let status = r.status().as_u16();
                let body = r.bytes().await.map(|b| b.to_vec()).unwrap_or_default();
                self.rec.record(kind, t, status);
                (status, body)
            }
            Err(_) => {
                self.rec.record(kind, t, 0);
                (0, Vec::new())
            }
        }
    }

    /// A device coming in: an Idle, and for each command it is handed, the Acknowledged that fetches the next.
    async fn session(self: &Arc<Self>, client: &reqwest::Client, i: usize, rng: &mut Rng) {
        let node = rng.below(self.nodes.len() as u64) as usize;
        let (mut status, mut body) = self.call(client, node, &self.idle[i], Kind::Idle).await;
        let mut rounds = 0;
        while status == 200 && !body.is_empty() && rounds < 20 {
            rounds += 1;
            let Some(uuid) = command_uuid_of(&body) else { break };
            let fleet = self.clone();
            let ack = tokio::task::spawn_blocking(move || fleet.sims[i].acknowledged(&uuid)).await.unwrap();
            (status, body) = self.call(client, node, &ack, Kind::Ack).await;
        }
    }
}

/// A device that checks in every `every` (give or take a fifth), starting at a random point of the first interval.
async fn device_loop(fleet: Arc<Fleet>, i: usize, every: Duration) {
    let mut rng = Rng::new(i as u64 + 1);
    tokio::time::sleep(every.mul_f64(rng.unit())).await;
    loop {
        fleet.session(&fleet.pooled, i, &mut rng).await;
        tokio::time::sleep(every.mul_f64(0.8 + 0.4 * rng.unit())).await;
    }
}

/// A wake-up reaches a device: after a delay for APNs and the device, it checks in.
async fn push_dispatcher(fleet: Arc<Fleet>, mut woken: mpsc::UnboundedReceiver<String>) {
    let mut n = 0u64;
    while let Some(udid) = woken.recv().await {
        let Some(&i) = fleet.index.get(&udid) else { continue };
        n += 1;
        let fleet = fleet.clone();
        tokio::spawn(async move {
            let mut rng = Rng::new(n.wrapping_mul(7919) + i as u64);
            tokio::time::sleep(Duration::from_millis(40 + rng.below(250))).await;
            fleet.session(&fleet.pooled, i, &mut rng).await;
        });
    }
}

/// Commands, at `rate` a second, each for a random device, through the management API of a random instance.
async fn command_generator(fleet: Arc<Fleet>, apis: Arc<Vec<Api>>, tracker: Arc<Tracker>, run: String, rate: f64) {
    let mut rng = Rng::new(0xC0FFEE);
    let mut tick = tokio::time::interval(Duration::from_secs_f64(1.0 / rate));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
    let mut n = 0u64;
    loop {
        tick.tick().await;
        n += 1;
        let i = rng.below(fleet.sims.len() as u64) as usize;
        let node = rng.below(apis.len() as u64) as usize;
        let uuid = format!("LOAD-{run}-{n}");
        let (apis, tracker, fleet, udid) = (apis.clone(), tracker.clone(), fleet.clone(), fleet.sims[i].udid.clone());
        tokio::spawn(async move {
            let phase = fleet.rec.phase();
            let started = Instant::now();
            tracker.enqueued.lock().unwrap().insert(uuid.clone(), (started, phase));
            let sent = apis[node]
                .commands
                .enqueue(EnqueueRequest { command: command_plist(&uuid), enrollment_ids: vec![udid], no_push: false, ..Default::default() })
                .await;
            match sent {
                Ok(_) => {
                    tracker.api_calls.lock().unwrap().push((phase, started.elapsed()));
                    tracker.commands_sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                Err(_) => {
                    tracker.enqueued.lock().unwrap().remove(&uuid);
                    tracker.api_errors.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
        });
    }
}

/// One shard of the product: reads its stream, pays `cost` per event, stores its cursor, and reads on. A stall stops it
/// reading (so the server's stream is held back) and handling.
async fn consume_shard(shard: u16, base: String, cost: Duration, product: Arc<Product>, tracker: Arc<Tracker>, pool: PgPool, mut pause: tokio::sync::watch::Receiver<bool>) {
    use std::sync::atomic::Ordering::Relaxed;
    loop {
        let after = product.cursor(shard);
        let client = EventServiceClient::new(HttpClient::plaintext(), client_config(&base, Some(API_KEY)));
        let req = StreamEventsRequest {
            shard: u32::from(shard),
            after: after.map(|c| EventCursor { txid: c.txid, seq: c.seq as u64, timeline: c.timeline as u32, ..Default::default() }).into(),
            max_batch: 500,
            consumer: PRODUCT.to_owned(),
            ..Default::default()
        };
        let mut stream = match client.stream(req).await {
            Ok(s) => s,
            Err(_) => {
                product.reconnects.fetch_add(1, Relaxed);
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
        };
        loop {
            while *pause.borrow() {
                if pause.changed().await.is_err() {
                    return;
                }
            }
            let batch = match stream.message().await {
                Ok(Some(view)) => view.to_owned_message(),
                _ => break,
            };
            while *pause.borrow() {
                if pause.changed().await.is_err() {
                    return;
                }
            }
            let n = batch.events.len();
            if n == 0 {
                continue;
            }
            for e in &batch.events {
                if e.kind == "command_result" {
                    if let Some(uuid) = serde_json::from_str::<serde_json::Value>(&e.payload_json).ok().and_then(|v| v["command_uuid"].as_str().map(str::to_owned)) {
                        let mut enq = tracker.enqueued.lock().unwrap();
                        if let Some((at, phase)) = enq.remove(&uuid) {
                            drop(enq);
                            tracker.round_trips.lock().unwrap().push((phase, at.elapsed()));
                        }
                    }
                }
            }
            tokio::time::sleep(cost * n as u32).await;
            let cursor = fc_store::events::Cursor { timeline: batch.cursor.timeline as i32, txid: batch.cursor.txid, seq: batch.cursor.seq as i64 };
            // The product keeps its cursor in its own database and can always replay a batch (delivery is at least once), so
            // its commit does not wait for the disk. (Here it shares the machine's one disk with fleetcore, whose commits
            // do wait; a durable cursor commit per batch would be 150 to 250 more fsyncs a second competing with them.)
            if let Ok(mut tx) = pool.begin().await {
                let _ = sqlx::query("SET LOCAL synchronous_commit = off").execute(&mut *tx).await;
                let _ = fc_store::events::set_cursor(&mut tx, PRODUCT, shard, cursor).await;
                let _ = tx.commit().await;
            }
            product.cursors.lock().unwrap()[usize::from(shard)] = Some(cursor);
            product.handled_events.fetch_add(n as u64, Relaxed);
        }
        product.reconnects.fetch_add(1, Relaxed);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// What the machine spent, read from /proc: seconds of CPU of this process (all of it), of each instance's runtime
/// threads, and of every PostgreSQL process.
#[derive(Clone, Default, Debug)]
struct Cpu {
    process: f64,
    node_a: f64,
    node_b: f64,
    postgres: f64,
}

fn proc_ticks(stat: &str) -> Option<(String, f64)> {
    let (open, close) = (stat.find('(')?, stat.rfind(')')?);
    let rest: Vec<&str> = stat[close + 1..].split_whitespace().collect();
    // After the name: state, ppid, pgrp, session, tty, tpgid, flags, minflt, cminflt, majflt, cmajflt, utime, stime.
    let ticks = rest.get(11)?.parse::<f64>().ok()? + rest.get(12)?.parse::<f64>().ok()?;
    Some((stat[open + 1..close].to_owned(), ticks / 100.0))
}

fn cpu_now() -> Cpu {
    let mut c = Cpu::default();
    if let Ok(s) = std::fs::read_to_string("/proc/self/stat") {
        c.process = proc_ticks(&s).map_or(0.0, |t| t.1);
    }
    if let Ok(dir) = std::fs::read_dir("/proc/self/task") {
        for e in dir.flatten() {
            if let Some((name, secs)) = std::fs::read_to_string(e.path().join("stat")).ok().and_then(|s| proc_ticks(&s)) {
                if name.starts_with("node-a") {
                    c.node_a += secs;
                } else if name.starts_with("node-b") {
                    c.node_b += secs;
                }
            }
        }
    }
    if let Ok(dir) = std::fs::read_dir("/proc") {
        for e in dir.flatten() {
            if e.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
                if let Some((name, secs)) = std::fs::read_to_string(e.path().join("stat")).ok().and_then(|s| proc_ticks(&s)) {
                    if name == "postgres" {
                        c.postgres += secs;
                    }
                }
            }
        }
    }
    c
}

#[derive(Clone, Default, Debug)]
struct DbStats {
    commits: i64,
    inserted: i64,
    updated: i64,
    deleted: i64,
    blocks_read: i64,
    events: i64,
    wal_bytes: i64,
    wal_full_page_images: i64,
    wal_syncs: i64,
    checkpoints: i64,
}

async fn db_stats(pool: &PgPool) -> DbStats {
    let r = sqlx::query(
        "SELECT xact_commit, tup_inserted, tup_updated, tup_deleted, blks_read,
                (SELECT count(*) FROM events) AS events,
                (SELECT wal_bytes::bigint FROM pg_stat_wal) AS wal_bytes, (SELECT wal_fpi FROM pg_stat_wal) AS wal_fpi,
                (SELECT wal_sync FROM pg_stat_wal) AS wal_sync,
                (SELECT checkpoints_timed + checkpoints_req FROM pg_stat_bgwriter) AS checkpoints
         FROM pg_stat_database WHERE datname = current_database()",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    use sqlx::Row;
    DbStats {
        commits: r.get("xact_commit"),
        inserted: r.get("tup_inserted"),
        updated: r.get("tup_updated"),
        deleted: r.get("tup_deleted"),
        blocks_read: r.get("blks_read"),
        events: r.get("events"),
        wal_bytes: r.get("wal_bytes"),
        wal_full_page_images: r.get("wal_fpi"),
        wal_syncs: r.get("wal_sync"),
        checkpoints: r.get("checkpoints"),
    }
}

struct Mark {
    at: Instant,
    cpu: Cpu,
    db: DbStats,
}

/// One look at the backlog: events the product has not handled, and how old the oldest of them is.
#[derive(Clone, Copy)]
struct BacklogSample {
    at: Instant,
    phase: u8,
    backlog: u64,
    oldest_age: f64,
}

/// The server's own view, from the two instances' /metrics, at its highest during the run.
#[derive(Default, Debug)]
struct Peaks {
    pool_in_use: f64,
    in_flight: f64,
    sent_lag_seconds: f64,
    commands_pending: f64,
    oldest_pending_age: f64,
    push_depth: f64,
    push_oldest_due: f64,
    alive_tasks: f64,
    active_connections: i64,
}

fn histogram(texts: &[String], name: &str, labels: &str) -> Vec<(f64, f64)> {
    let prefix = format!("{name}_bucket{{{labels},le=\"");
    let mut acc: Vec<(f64, f64)> = Vec::new();
    for t in texts {
        for l in t.lines() {
            if let Some(rest) = l.strip_prefix(&prefix) {
                let (le, tail) = rest.split_once('"').unwrap();
                let le = if le == "+Inf" { f64::INFINITY } else { le.parse().unwrap() };
                let v: f64 = tail.rsplit_once(' ').unwrap().1.parse().unwrap();
                match acc.iter_mut().find(|(b, _)| *b == le) {
                    Some(e) => e.1 += v,
                    None => acc.push((le, v)),
                }
            }
        }
    }
    acc.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());
    acc
}

/// The quantile of a cumulative histogram, interpolated inside its bucket as Prometheus does.
fn quantile(buckets: &[(f64, f64)], q: f64) -> Option<f64> {
    let total = buckets.last()?.1;
    if total == 0.0 {
        return None;
    }
    let rank = q * total;
    let mut prev = (0.0, 0.0);
    for &(le, count) in buckets {
        if count >= rank {
            if le.is_infinite() {
                return Some(prev.0);
            }
            let span = count - prev.1;
            return Some(if span <= 0.0 { le } else { prev.0 + (le - prev.0) * (rank - prev.1) / span });
        }
        prev = (le, count);
    }
    None
}

fn pct(sorted: &[Duration], p: f64) -> Option<Duration> {
    (!sorted.is_empty()).then(|| percentile(sorted, p))
}

fn show(d: Option<Duration>) -> String {
    d.map_or_else(|| "-".to_owned(), |d| if d.as_secs() >= 1 { format!("{:.2} s", d.as_secs_f64()) } else { format!("{:.1} ms", d.as_secs_f64() * 1000.0) })
}

fn raise_open_files() {
    // SAFETY: plain system calls on a struct we own.
    unsafe {
        let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) == 0 {
            lim.rlim_cur = lim.rlim_max.min(200_000);
            if libc::setrlimit(libc::RLIMIT_NOFILE, &lim) != 0 {
                println!("could not raise the open-file limit; the run may fail on connections");
            }
        }
    }
}

fn runtime(name: &str, threads: usize) -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().worker_threads(threads).thread_name(name).enable_all().build().unwrap()
}

/// The run. Settings (environment variables, defaults in brackets): `LOAD_DEVICES` [10000], `LOAD_CHECKIN_SECONDS` [30]
/// (each device checks in this often), `LOAD_COMMAND_SECONDS` [60] (each device is sent a command this often, on
/// average), `LOAD_EVENT_COST_MS` [3] (what the product spends per event), `LOAD_STEADY_SECONDS` [300],
/// `LOAD_STORM_SECONDS` [60], `LOAD_CALM_SECONDS` [45], `LOAD_STALL_SECONDS` [60], `LOAD_RECOVERY_SECONDS` [90],
/// `LOAD_NODE_THREADS` [8], `LOAD_DEVICE_DB_WAIT_MS` [the setting's default, 250], `LOAD_NODE_CONNECTIONS` [30] (each instance's pool; PostgreSQL's limit is 100 connections for everything).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "10,000-device run: cargo test -p fleetcore --release -- --ignored --nocapture load_ten_thousand_devices"]
async fn load_ten_thousand_devices() {
    use std::sync::atomic::Ordering::Relaxed;
    let devices = env_number("LOAD_DEVICES", 10_000);
    let checkin_every = Duration::from_secs(env_number("LOAD_CHECKIN_SECONDS", 30) as u64);
    let command_every = env_number("LOAD_COMMAND_SECONDS", 60) as f64;
    let cost = Duration::from_millis(env_number("LOAD_EVENT_COST_MS", 3) as u64);
    let phases_secs = [
        0,
        env_number("LOAD_STEADY_SECONDS", 300),
        env_number("LOAD_STORM_SECONDS", 60),
        env_number("LOAD_CALM_SECONDS", 45),
        env_number("LOAD_STALL_SECONDS", 60),
        env_number("LOAD_RECOVERY_SECONDS", 90),
    ];
    let node_threads = env_number("LOAD_NODE_THREADS", 8);
    let node_conns = env_number("LOAD_NODE_CONNECTIONS", 30) as u32;
    raise_open_files();

    let _serial = SERIAL.lock().await;
    let pool = fleetcore::connect(&DbSettings { database_url: database_url(), max_connections: 6 }).await.unwrap();
    fleetcore::migrate(&pool).await.unwrap();
    fresh_state(&pool).await;
    sqlx::query("DELETE FROM events").execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM event_cursors").execute(&pool).await.unwrap();
    // The small authority (RSA 2048, test builds only) is made by the first instance and kept for the next run.
    sqlx::query("DELETE FROM authority").execute(&pool).await.unwrap();

    // ---- the instances: each on a runtime of its own, so its threads can be told apart ----
    let (rt_a, rt_b) = (runtime("node-a", node_threads), runtime("node-b", node_threads));
    let opts = |rt: &tokio::runtime::Runtime| NodeOpts { runtime: Some(rt.handle().clone()), app: Some(fc_app::Config::default()), ..Default::default() };
    let conns = DbSettings { database_url: database_url(), max_connections: node_conns };
    let (pool_a, pool_b) = (fleetcore::connect(&conns).await.unwrap(), fleetcore::connect(&conns).await.unwrap());
    let (a, b) = tokio::join!(
        start_node_opts(NodeOpts { pool: Some(pool_a), ..opts(&rt_a) }),
        start_node_opts(NodeOpts { pool: Some(pool_b), ..opts(&rt_b) })
    );
    let nodes = vec![a.base.clone(), b.base.clone()];
    let (woken_tx, woken_rx) = mpsc::unbounded_channel::<String>();
    for n in [&a, &b] {
        *n.pusher.forward.lock().unwrap() = Some(woken_tx.clone());
    }
    println!("LOAD: two instances up ({node_threads} threads and {node_conns} connections each); the machine has {} cores", std::thread::available_parallelism().map_or(0, |n| n.get()));

    let rec_phase = |fleet: &Fleet, p: u8| fleet.rec.phase.store(p, Relaxed);
    let tracker = Arc::new(Tracker::default());
    let (pause_tx, pause_rx) = tokio::sync::watch::channel(false);
    let product = Arc::new(Product {
        cursors: Mutex::new(vec![None; usize::from(SHARD_COUNT)]),
        handled_events: Default::default(),
        reconnects: Default::default(),
        pause: pause_tx,
    });
    let mut tasks: Vec<JoinHandle<()>> = Vec::new();
    let consumer_pool = fleetcore::connect(&DbSettings { database_url: database_url(), max_connections: 4 }).await.unwrap();
    for shard in 0..SHARD_COUNT {
        tasks.push(tokio::spawn(consume_shard(shard, nodes[usize::from(shard) % 2].clone(), cost, product.clone(), tracker.clone(), consumer_pool.clone(), pause_rx.clone())));
    }

    // ---- enrollment: the real way, through a small authority and pre-generated device keys ----
    // In the timings: GET /enroll, the SCEP exchange (the instance's work), Authenticate and TokenUpdate. Not in them:
    // the device's own cryptography (reading the profile, building and opening SCEP messages, signing requests), and
    // key generation (eight keys, made once, shared by the devices).
    let ctx = Ctx::new(&a, &b).await;
    if let Ok(ms) = std::env::var("LOAD_DEVICE_DB_WAIT_MS") {
        update(&Api::as_actor(&a.base, "load"), vec![change("device.db_wait_ms", &ms)]).await;
        println!("LOAD: device.db_wait_ms set to {ms}");
    }
    let run = uuid::Uuid::new_v4().simple().to_string();
    let http = http_client();
    // Under the pool's size on each instance: a burst that outruns it is refused with 503 (that is the point of
    // `device.db_wait_ms`), and enrollment is not what this run measures.
    let concurrency = 64;
    let keys: Vec<&'static rsa::RsaPrivateKey> = (0..8).map(device_key).collect();
    let pairs: Vec<Arc<KeyPair>> = {
        use rsa::pkcs8::EncodePrivateKey;
        keys.iter().map(|k| rsa_key(&k.to_pkcs8_pem(Default::default()).unwrap())).collect()
    };
    let m = mint(&ctx.api_b, "", u32::try_from(devices).unwrap(), 0).await;
    let started = Instant::now();
    let mut profiles: Vec<Vec<u8>> = Vec::with_capacity(devices);
    let mut out = futures::stream::iter(0..devices)
        .map(|i| {
            let (http, base, code) = (http.clone(), nodes[i % 2].clone(), m.code.clone());
            async move {
                // A burst can outrun a cold instance's connections: the answer is 503, and a device tries again.
                for _ in 0..40 {
                    let (status, bytes) = get_profile(&http, &base, Some(&code)).await;
                    if status == 200 {
                        return bytes;
                    }
                    assert_eq!(status, 503);
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                panic!("no profile after 40 tries");
            }
        })
        .buffer_unordered(concurrency);
    while let Some(p) = out.next().await {
        profiles.push(p);
    }
    drop(out);
    let profile_secs = started.elapsed().as_secs_f64();
    println!("LOAD: enrollment 1/4: {devices} profiles in {profile_secs:.1} s = {:.0}/s", devices as f64 / profile_secs);

    let mut jobs = Vec::with_capacity(devices);
    for (i, bytes) in profiles.into_iter().enumerate() {
        let (ca_der, udid, key) = (ctx.ca_der.clone(), format!("LOAD-{run}-{i:05}"), keys[i % 8]);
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
    let started = Instant::now();
    let mut replies: Vec<(usize, Vec<u8>)> = Vec::with_capacity(devices);
    let mut out = futures::stream::iter(messages.iter().enumerate())
        .map(|(i, (_, _, sent))| {
            let (http, url, body) = (http.clone(), format!("{}/scep?operation=PKIOperation", nodes[i % 2]), sent.message.clone());
            async move {
                for _ in 0..40 {
                    let r = http.post(&url).header("Content-Type", "application/x-pki-message").body(body.clone()).send().await.unwrap();
                    if r.status().as_u16() == 200 {
                        return (i, r.bytes().await.unwrap().to_vec());
                    }
                    assert_eq!(r.status().as_u16(), 503);
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                panic!("no SCEP answer after 40 tries");
            }
        })
        .buffer_unordered(concurrency);
    while let Some(r) = out.next().await {
        replies.push(r);
    }
    drop(out);
    let scep_secs = started.elapsed().as_secs_f64();
    println!("LOAD: enrollment 2/4: {devices} SCEP exchanges in {scep_secs:.1} s = {:.0}/s", devices as f64 / scep_secs);

    let mut by_index: Vec<Option<Vec<u8>>> = vec![None; devices];
    for (i, reply) in replies {
        by_index[i] = Some(reply);
    }
    let mut jobs = Vec::with_capacity(devices);
    for (i, ((udid, throwaway, sent), reply)) in messages.into_iter().zip(by_index).enumerate() {
        let (ca_der, pair, key, reply) = (ctx.ca_der.clone(), pairs[i % 8].clone(), keys[i % 8], reply.expect("every device was answered"));
        jobs.push(tokio::task::spawn_blocking(move || {
            let answer = scep_answer(&reply, &ca_der, &sent, &ScepReq { signer_cert: &throwaway, signer_key: key, csr_key: key, cn: &udid, challenge: None, message_type: "19" });
            let sim = Sim::with_cert(pair, &udid, &answer.granted(), "");
            let (auth, token, idle) = (sim.authenticate(), sim.token_update(&[7; 32]), sim.idle());
            (sim, auth, token, idle)
        }));
    }
    let (mut sims, mut auths, mut tokens, mut idles) = (Vec::with_capacity(devices), Vec::with_capacity(devices), Vec::with_capacity(devices), Vec::with_capacity(devices));
    for j in jobs {
        let (sim, auth, token, idle) = j.await.unwrap();
        sims.push(sim);
        auths.push(auth);
        tokens.push(token);
        idles.push(idle);
    }
    println!("LOAD: enrollment 3/4: the devices have their certificates and signed their requests");

    let pooled = reqwest::Client::builder().no_proxy().pool_max_idle_per_host(4096).pool_idle_timeout(Duration::from_secs(20)).timeout(Duration::from_secs(60)).build().unwrap();
    let fresh = reqwest::Client::builder().no_proxy().pool_max_idle_per_host(0).timeout(Duration::from_secs(60)).build().unwrap();
    let index = sims.iter().enumerate().map(|(i, s)| (s.udid.clone(), i)).collect();
    let fleet = Arc::new(Fleet { nodes: nodes.clone(), sims, token: tokens, idle: idles, index, pooled, fresh, rec: Recorder::default() });
    rec_phase(&fleet, ENROLL);
    let t_enroll = Instant::now();
    let mut out = futures::stream::iter(0..devices)
        .map(|i| {
            let fleet = fleet.clone();
            let auth = auths[i].clone();
            async move {
                for (node, p) in [(i % 2, &auth), ((i + 1) % 2, &fleet.token[i])] {
                    let mut tries = 0;
                    loop {
                        let (s, _) = fleet.call(&fleet.pooled, node, p, Kind::CheckIn).await;
                        tries += 1;
                        if s == 200 {
                            break;
                        }
                        assert!(s == 503 && tries < 30, "enrolling device {i}: status {s} after {tries} tries");
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                }
            }
        })
        .buffer_unordered(concurrency);
    while out.next().await.is_some() {}
    drop(out);
    let checkin_secs = t_enroll.elapsed().as_secs_f64();
    println!("LOAD: enrollment 4/4: {} Authenticate + TokenUpdate in {checkin_secs:.1} s = {:.0}/s", devices * 2, (devices * 2) as f64 / checkin_secs);
    drop(auths);
    let enrollment_secs = [profile_secs, scep_secs, checkin_secs];

    // ---- the steady state and what is thrown at it ----
    let apis = Arc::new(vec![Api::new(&nodes[0], Some(API_KEY)), Api::new(&nodes[1], Some(API_KEY))]);
    let marks: Arc<Mutex<Vec<Mark>>> = Arc::default();
    let mark = |marks: &Mutex<Vec<Mark>>, db: DbStats| {
        marks.lock().unwrap().push(Mark { at: Instant::now(), cpu: cpu_now(), db });
    };
    let backlog: Arc<Mutex<Vec<BacklogSample>>> = Arc::default();
    let peaks: Arc<Mutex<Peaks>> = Arc::default();
    {
        let (fleet, product, backlog, peaks, pool, nodes, http) = (fleet.clone(), product.clone(), backlog.clone(), peaks.clone(), pool.clone(), nodes.clone(), http.clone());
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let (mut total, mut oldest) = (0u64, 0f64);
                if let Ok(mut c) = pool.acquire().await {
                    for shard in 0..SHARD_COUNT {
                        if let Ok((age, behind)) = fc_store::events::lag(&mut c, shard, product.cursor(shard), 10_000_000).await {
                            total += behind;
                            oldest = oldest.max(age.unwrap_or(0.0));
                        }
                    }
                }
                backlog.lock().unwrap().push(BacklogSample { at: Instant::now(), phase: fleet.rec.phase(), backlog: total, oldest_age: oldest });
                let active: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND state = 'active' AND pid <> pg_backend_pid()")
                    .fetch_one(&pool)
                    .await
                    .unwrap_or(0);
                {
                    let mut p = peaks.lock().unwrap();
                    p.active_connections = p.active_connections.max(active);
                }
                for n in &nodes {
                    let (_, t) = scrape(&http, n, Some(API_KEY)).await;
                    let get = |series: &str| metric(&t, series).unwrap_or(0.0);
                    let mut p = peaks.lock().unwrap();
                    p.pool_in_use = p.pool_in_use.max(get("fleetcore_db_pool_in_use_connections"));
                    p.in_flight = p.in_flight.max(get("fleetcore_device_requests_in_flight"));
                    p.sent_lag_seconds = p.sent_lag_seconds.max(get(&format!("fleetcore_event_lag_seconds{{consumer=\"{PRODUCT}\"}}")));
                    p.commands_pending = p.commands_pending.max(get("fleetcore_commands_pending"));
                    p.oldest_pending_age = p.oldest_pending_age.max(get("fleetcore_commands_oldest_pending_age_seconds"));
                    p.push_depth = p.push_depth.max(get("fleetcore_push_queue_depth"));
                    p.push_oldest_due = p.push_oldest_due.max(get("fleetcore_push_oldest_due_age_seconds"));
                    p.alive_tasks = p.alive_tasks.max(get("fleetcore_tokio_alive_tasks"));
                }
            }
        }));
    }
    // What PostgreSQL's busy backends were waiting for, sampled five times a second: where the time goes when it does
    // not go to CPU.
    let waits: Arc<Mutex<(u64, std::collections::HashMap<String, u64>)>> = Arc::default();
    {
        let (pool, waits) = (pool.clone(), waits.clone());
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(200)).await;
                let rows: Vec<(String, i64)> = sqlx::query_as(
                    "SELECT coalesce(wait_event_type || ':' || wait_event, CASE state WHEN 'active' THEN 'running (on CPU)' ELSE state END), count(*)
                     FROM pg_stat_activity
                     WHERE datname = current_database() AND pid <> pg_backend_pid() AND state IN ('active', 'idle in transaction')
                     GROUP BY 1",
                )
                .fetch_all(&pool)
                .await
                .unwrap_or_default();
                let mut w = waits.lock().unwrap();
                w.0 += 1;
                for (k, n) in rows {
                    *w.1.entry(k).or_default() += n as u64;
                }
            }
        }));
    }
    // How long the machine's disk takes to make a small write durable, probed ten times a second on the same filesystem
    // as PostgreSQL's log: if it stalls, every commit of every database on the machine stalls with it.
    let fsyncs: Arc<Mutex<Vec<(u8, Duration)>>> = Arc::default();
    {
        let (fsyncs, fleet) = (fsyncs.clone(), fleet.clone());
        tasks.push(tokio::spawn(async move {
            let path = std::env::temp_dir().join(format!("fleetcore-fsync-probe-{}", std::process::id()));
            loop {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let (path, phase) = (path.clone(), fleet.rec.phase());
                let took = tokio::task::spawn_blocking(move || {
                    use std::io::Write;
                    let started = Instant::now();
                    let mut f = std::fs::OpenOptions::new().create(true).truncate(true).write(true).open(&path).ok()?;
                    f.write_all(&[7u8; 8192]).ok()?;
                    f.sync_data().ok()?;
                    Some(started.elapsed())
                })
                .await
                .ok()
                .flatten();
                if let Some(t) = took {
                    fsyncs.lock().unwrap().push((phase, t));
                }
            }
        }));
    }
    let run_tag = run.clone();
    tasks.push(tokio::spawn(push_dispatcher(fleet.clone(), woken_rx)));
    for i in 0..devices {
        tasks.push(tokio::spawn(device_loop(fleet.clone(), i, checkin_every)));
    }
    tasks.push(tokio::spawn(command_generator(fleet.clone(), apis.clone(), tracker.clone(), run_tag, devices as f64 / command_every)));

    mark(&marks, db_stats(&pool).await);
    let mut stall_started: Option<Instant> = None;
    let mut stall_ended: Option<Instant> = None;
    for phase in 1..=5u8 {
        rec_phase(&fleet, phase);
        println!("LOAD: phase {} begins ({} s)", PHASE_NAMES[usize::from(phase)], phases_secs[usize::from(phase)]);
        match phase {
            STORM => {
                // Every device drops its connection and comes back within the phase: a new connection, a TokenUpdate, an Idle.
                for i in 0..devices {
                    let fleet = fleet.clone();
                    let spread = phases_secs[usize::from(STORM)] as f64;
                    tasks.push(tokio::spawn(async move {
                        let mut rng = Rng::new(0xABCD + i as u64);
                        tokio::time::sleep(Duration::from_secs_f64(spread * 0.95 * rng.unit())).await;
                        let node = rng.below(2) as usize;
                        let _ = fleet.call(&fleet.fresh, node, &fleet.token[i], Kind::CheckIn).await;
                        fleet.session(&fleet.fresh, i, &mut rng).await;
                    }));
                }
            }
            STALL => {
                product.pause.send(true).unwrap();
                stall_started = Some(Instant::now());
            }
            _ => {}
        }
        tokio::time::sleep(Duration::from_secs(phases_secs[usize::from(phase)] as u64)).await;
        if phase == STALL {
            product.pause.send(false).unwrap();
            stall_ended = Some(Instant::now());
        }
        mark(&marks, db_stats(&pool).await);
    }
    // Let the last commands finish their trip.
    tokio::time::sleep(Duration::from_secs(5)).await;
    for t in &tasks {
        t.abort();
    }

    // ---- the report ----
    let texts = [scrape(&http, &nodes[0], Some(API_KEY)).await.1, scrape(&http, &nodes[1], Some(API_KEY)).await.1];
    let samples = std::mem::take(&mut *fleet.rec.samples.lock().unwrap());
    let marks: Vec<Mark> = std::mem::take(&mut *marks.lock().unwrap());
    let backlog = backlog.lock().unwrap().clone();
    let round_trips = tracker.round_trips.lock().unwrap().clone();
    let api_calls = tracker.api_calls.lock().unwrap().clone();
    let durations = |f: &dyn Fn(&Sample) -> bool| -> Vec<Duration> {
        let mut v: Vec<Duration> = samples.iter().filter(|s| f(s)).map(|s| Duration::from_micros(u64::from(s.micros))).collect();
        v.sort();
        v
    };
    println!();
    println!("================ LOAD REPORT: {devices} simulated devices, 2 instances, 1 PostgreSQL, one machine ================");
    println!("Everything shares {} cores: the load generator ({} threads), instance A and B ({node_threads} threads each) and PostgreSQL.", std::thread::available_parallelism().map_or(0, |n| n.get()), 8);
    println!("Latencies are what the simulated device saw (client side, on the same machine); the server's own view follows.");
    println!("Device: check-in every {checkin_every:?}; a command per device every {command_every} s on average (sent through the API, woken through push, answered, handled by the product); product cost {cost:?} per event.");
    println!();
    println!("ENROLLMENT: /enroll {:.0}/s, SCEP {:.0}/s (RSA 2048 test authority, device keys pre-generated, device-side cryptography not timed), Authenticate+TokenUpdate {:.0}/s",
        devices as f64 / enrollment_secs[0], devices as f64 / enrollment_secs[1], (devices * 2) as f64 / enrollment_secs[2]);
    println!();
    println!("{:<16} {:>6} {:>9} {:>8} {:>9} {:>9} {:>9} {:>9} {:>6} {:>6}", "phase", "secs", "requests", "req/s", "p50", "p95", "p99", "Idle p99", "503", "errors");
    let mut totals = (0usize, 0usize, 0usize);
    let mut post_idle: Vec<Duration> = Vec::new();
    for p in 1..=5u8 {
        let all = durations(&|s| s.phase == p);
        let idle = durations(&|s| s.phase == p && s.kind == Kind::Idle);
        let refused = samples.iter().filter(|s| s.phase == p && s.status == 503).count();
        let errors = samples.iter().filter(|s| s.phase == p && s.status != 200 && s.status != 503).count();
        let secs = marks[usize::from(p)].at.duration_since(marks[usize::from(p) - 1].at).as_secs_f64();
        println!(
            "{:<16} {:>6.0} {:>9} {:>8.0} {:>9} {:>9} {:>9} {:>9} {:>6} {:>6}",
            PHASE_NAMES[usize::from(p)], secs, all.len(), all.len() as f64 / secs, show(pct(&all, 0.5)), show(pct(&all, 0.95)), show(pct(&all, 0.99)), show(pct(&idle, 0.99)), refused, errors
        );
        totals = (totals.0 + all.len(), totals.1 + refused, totals.2 + errors);
        post_idle.extend(idle);
    }
    post_idle.sort();
    println!("{:<16} {:>6} {:>9} {:>8} {:>9} {:>9} {:>9} {:>9} {:>6} {:>6}", "all but enrollment", "", totals.0, "", "", "", "", show(pct(&post_idle, 0.99)), totals.1, totals.2);
    let enroll_requests = samples.iter().filter(|s| s.phase == ENROLL).count();
    println!("(enrollment phase: {enroll_requests} Authenticate/TokenUpdate requests at concurrency {concurrency})");
    println!();
    println!("COMMANDS (enqueue to the product having handled its command_result), by the phase the command was enqueued in:");
    println!("{:<16} {:>9} {:>9} {:>9} {:>9} {:>9}   {:>12}", "phase", "commands", "p50", "p95", "max", "API p99", "unfinished");
    let mut normal: Vec<Duration> = Vec::new();
    for p in 1..=5u8 {
        let mut v: Vec<Duration> = round_trips.iter().filter(|(ph, _)| *ph == p).map(|r| r.1).collect();
        v.sort();
        let mut api: Vec<Duration> = api_calls.iter().filter(|(ph, _)| *ph == p).map(|r| r.1).collect();
        api.sort();
        let unfinished = api.len() - v.len().min(api.len());
        println!("{:<16} {:>9} {:>9} {:>9} {:>9} {:>9}   {:>12}", PHASE_NAMES[usize::from(p)], api.len(), show(pct(&v, 0.5)), show(pct(&v, 0.95)), show(v.last().copied()), show(pct(&api, 0.99)), unfinished);
        if p == STEADY || p == STORM {
            normal.extend(v);
        }
    }
    normal.sort();
    println!("(commands enqueued while the product is stalled wait for it by construction, so they are shown but not judged)");
    println!();
    println!("EVENTS (the product: {} shards in parallel, {cost:?} per event, cursor stored per batch): oldest event not yet handled, and backlog", SHARD_COUNT);
    println!("{:<16} {:>12} {:>14} {:>16}", "phase", "max age", "peak backlog", "events appended");
    let mut worst_age = 0f64;
    for p in 0..=5u8 {
        let in_phase: Vec<&BacklogSample> = backlog.iter().filter(|s| s.phase == p).collect();
        let age = in_phase.iter().map(|s| s.oldest_age).fold(0.0, f64::max);
        let peak = in_phase.iter().map(|s| s.backlog).max().unwrap_or(0);
        let appended = if p == 0 { marks[0].db.events } else { marks[usize::from(p)].db.events - marks[usize::from(p) - 1].db.events };
        println!("{:<16} {:>10.1} s {:>14} {:>16}", PHASE_NAMES[usize::from(p)], age, peak, appended);
        if p >= STEADY {
            worst_age = worst_age.max(age);
        }
    }
    let peak_backlog = backlog.iter().map(|s| s.backlog).max().unwrap_or(0);
    let drain = match (stall_started, stall_ended) {
        (Some(_), Some(end)) => backlog.iter().find(|s| s.at > end && s.backlog <= 200 && s.oldest_age < 5.0).map(|s| s.at.duration_since(end)),
        _ => None,
    };
    println!("backlog peak {peak_backlog} events; after the {} s stall the product caught up (backlog under 200 and oldest under 5 s) in {}", phases_secs[usize::from(STALL)], drain.map_or_else(|| "more than the recovery phase".to_owned(), |d| format!("{:.0} s", d.as_secs_f64())));
    println!("the product handled {} events, reconnected its streams {} times", product.handled_events.load(Relaxed), product.reconnects.load(Relaxed));
    println!();
    println!("THE MACHINE (per phase: CPU seconds of the load generator + clients / instance A / instance B / PostgreSQL, and PostgreSQL's own counters):");
    println!("{:<16} {:>9} {:>9} {:>9} {:>9}   {:>10} {:>10} {:>10} {:>10} {:>9}", "phase", "loadgen", "inst A", "inst B", "postgres", "commits", "inserts", "updates", "deletes", "blk reads");
    for p in 1..=5usize {
        let (x, y) = (&marks[p], &marks[p - 1]);
        let gen = (x.cpu.process - y.cpu.process) - (x.cpu.node_a - y.cpu.node_a) - (x.cpu.node_b - y.cpu.node_b);
        println!(
            "{:<16} {:>9.0} {:>9.0} {:>9.0} {:>9.0}   {:>10} {:>10} {:>10} {:>10} {:>9}",
            PHASE_NAMES[p], gen, x.cpu.node_a - y.cpu.node_a, x.cpu.node_b - y.cpu.node_b, x.cpu.postgres - y.cpu.postgres,
            x.db.commits - y.db.commits, x.db.inserted - y.db.inserted, x.db.updated - y.db.updated, x.db.deleted - y.db.deleted, x.db.blocks_read - y.db.blocks_read
        );
    }
    {
        let f = fsyncs.lock().unwrap();
        let mut all: Vec<Duration> = f.iter().map(|x| x.1).collect();
        all.sort();
        println!(
            "DISK: a probe wrote 8 kB and fdatasync'ed it {} times (ten a second) on the filesystem PostgreSQL's log is on: p50 {}, p99 {}, max {}; {} took over 100 ms, {} over 500 ms",
            all.len(), show(pct(&all, 0.5)), show(pct(&all, 0.99)), show(all.last().copied()), all.iter().filter(|d| **d > Duration::from_millis(100)).count(), all.iter().filter(|d| **d > Duration::from_millis(500)).count()
        );
        for p in 1..=5u8 {
            let worst = f.iter().filter(|x| x.0 == p).map(|x| x.1).max();
            println!("  {:<16} worst fdatasync {}", PHASE_NAMES[usize::from(p)], show(worst));
        }
    }
    println!("PostgreSQL's write-ahead log per phase: MB written / full-page images / flushes (fsyncs) / checkpoints started:");
    for p in 1..=5usize {
        let (x, y) = (&marks[p].db, &marks[p - 1].db);
        println!("  {:<16} {:>8.1} MB {:>9} {:>9} {:>4}", PHASE_NAMES[p], (x.wal_bytes - y.wal_bytes) as f64 / 1e6, x.wal_full_page_images - y.wal_full_page_images, x.wal_syncs - y.wal_syncs, x.checkpoints - y.checkpoints);
    }
    {
        let p = peaks.lock().unwrap();
        println!("(CPU seconds are summed over threads; a runtime's blocking threads are not in an instance's column, so the load generator's includes them.)");
        println!();
        println!("THE SERVER'S OWN VIEW (/metrics of both instances):");
        println!("  pool in use, peak: {:.0} of {} (+1 for LISTEN); device requests in flight, peak: {:.0}; busiest PostgreSQL: {} active backends at once; async tasks alive, peak: {:.0} per instance", p.pool_in_use, node_conns, p.in_flight, p.active_connections, p.alive_tasks);
        println!("  sent-lag of the consumer (oldest event not yet sent to it), peak: {:.1} s; commands pending, peak: {:.0}, oldest pending, peak: {:.1} s; wake-ups queued, peak: {:.0}, oldest due, peak: {:.1} s", p.sent_lag_seconds, p.commands_pending, p.oldest_pending_age, p.push_depth, p.push_oldest_due);
    }
    {
        let w = waits.lock().unwrap();
        let mut v: Vec<(&String, &u64)> = w.1.iter().collect();
        v.sort_by(|a, b| b.1.cmp(a.1));
        let total: u64 = v.iter().map(|x| *x.1).sum();
        println!("  PostgreSQL's busy backends (active or idle in transaction), by what they were doing, sampled every 200 ms ({} samples, {:.1} busy backends on average):", w.0, total as f64 / w.0.max(1) as f64);
        for (k, n) in v.iter().take(10) {
            println!("    {:>5.1}%  {k}", **n as f64 * 100.0 / total.max(1) as f64);
        }
    }
    for (label, name, labels) in [
        ("command (ok)", "fleetcore_device_request_duration_seconds", "endpoint=\"command\",outcome=\"ok\""),
        ("check-in (ok)", "fleetcore_device_request_duration_seconds", "endpoint=\"checkin\",outcome=\"ok\""),
        ("wait for a connection (device)", "fleetcore_db_acquire_wait_seconds", "class=\"device\""),
        ("wait for a connection (background)", "fleetcore_db_acquire_wait_seconds", "class=\"background\""),
    ] {
        let h = histogram(&texts, name, labels);
        let q = |p: f64| quantile(&h, p).map_or_else(|| "-".to_owned(), |v| format!("{:.1} ms", v * 1000.0));
        println!("  {label:<36} p50 {:>9}  p95 {:>9}  p99 {:>9}  ({} observations, whole run, both instances)", q(0.5), q(0.95), q(0.99), h.last().map_or(0.0, |b| b.1));
    }
    let sum = |series: &str| texts.iter().map(|t| metric_sum(t, series)).sum::<f64>().max(0.0);
    println!("  acquire timeouts: device {:.0}, api {:.0}, background {:.0}; refused in flight: {:.0}; settings reloads: {:.0}; listener reconnects: {:.0}",
        sum("fleetcore_db_acquire_timeouts_total{class=\"device\"}"), sum("fleetcore_db_acquire_timeouts_total{class=\"api\"}"), sum("fleetcore_db_acquire_timeouts_total{class=\"background\"}"),
        sum("fleetcore_device_refusals_total"), sum("fleetcore_settings_reloads_total"), sum("fleetcore_listener_reconnects_total"));
    let (batches, sent) = (sum("fleetcore_event_batches_sent_total"), sum("fleetcore_events_sent_total"));
    println!("  events sent {sent:.0} in {batches:.0} batches (mean {:.1} per batch)", if batches > 0.0 { sent / batches } else { 0.0 });
    println!("  API: {} Enqueue calls failed", tracker.api_errors.load(Relaxed));
    println!();

    // ---- the pass marks ----
    let idle_p99 = pct(&post_idle, 0.99);
    let rtt_p95 = pct(&normal, 0.95);
    let error_rate = (totals.1 + totals.2) as f64 / totals.0.max(1) as f64;
    let verdicts = [
        ("oldest event the product has not handled is younger than 120 s", worst_age < 120.0, format!("{worst_age:.1} s at its worst (steady, storm, calm, stall, recovery)")),
        ("command round trip p95 under 30 s (steady state and storm)", rtt_p95.is_some_and(|d| d < Duration::from_secs(30)), format!("p95 {}", show(rtt_p95))),
        ("device Idle request p99 under 3 s", idle_p99.is_some_and(|d| d < Duration::from_secs(3)), format!("p99 {}", show(idle_p99))),
        ("error rate near zero (503 refusals count as errors; under 0.1%)", error_rate < 0.001 && totals.2 == 0, format!("{} errors and {} refusals in {} requests = {:.4}%", totals.2, totals.1, totals.0, error_rate * 100.0)),
    ];
    println!("PASS MARKS:");
    for (what, ok, detail) in &verdicts {
        println!("  [{}] {what}: {detail}", if *ok { "PASS" } else { "FAIL" });
    }
    println!("================================================================================================");

    for n in [&a, &b] {
        n.running.close_streams();
    }
    drop(consumer_pool);
    a.stop().await;
    b.stop().await;
    rt_a.shutdown_background();
    rt_b.shutdown_background();
    sqlx::query("DELETE FROM authority").execute(&pool).await.unwrap();
    assert!(verdicts.iter().all(|v| v.1), "a pass mark failed: see the report above");
}

// ---------------------------------------------------------------------------------------------------------------
// Apple Business: a fake Apple over HTTP, the token, the sync, profiles, and a device in Setup Assistant
// ---------------------------------------------------------------------------------------------------------------

use serde_json::{json, Value};

#[derive(Default)]
struct AppleState {
    /// The device list (what a fetch returns), and the log of changes (what a sync returns).
    devices: Vec<Value>,
    log: Vec<Value>,
    /// Every call: "METHOD /path" and its JSON body.
    calls: Vec<(String, Value)>,
    profiles: Vec<Value>,
    assigned: Vec<(String, Vec<String>)>,
    /// `/session` answers 403 `T_C_NOT_SIGNED`.
    terms_unsigned: bool,
}

/// Apple Business's Device Enrollment API as far as this test needs it, on a local port. It does not check the OAuth
/// signature (fc-dep's own tests do); it does require the session header it handed out.
struct FakeApple {
    base: String,
    state: Arc<Mutex<AppleState>>,
    _server: JoinHandle<()>,
}

const APPLE_SESSION: &str = "fake-session-token";

fn apple_now() -> String {
    time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap()
}

async fn fake_apple_handler(axum::extract::State(st): axum::extract::State<Arc<Mutex<AppleState>>>, req: axum::extract::Request) -> axum::response::Response {
    use axum::response::IntoResponse;
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let (method, path) = (parts.method.as_str().to_owned(), parts.uri.path().to_owned());
    let reply = |status: u16, v: Value| (axum::http::StatusCode::from_u16(status).unwrap(), [("content-type", "application/json;charset=UTF8")], v.to_string()).into_response();
    let mut s = st.lock().unwrap();
    s.calls.push((format!("{method} {path}"), body.clone()));
    if path == "/session" {
        if s.terms_unsigned {
            return (axum::http::StatusCode::FORBIDDEN, "T_C_NOT_SIGNED").into_response();
        }
        return reply(200, json!({ "auth_session_token": APPLE_SESSION }));
    }
    if parts.headers.get("x-adm-auth-session").and_then(|v| v.to_str().ok()) != Some(APPLE_SESSION) {
        return axum::http::StatusCode::UNAUTHORIZED.into_response();
    }
    match (method.as_str(), path.as_str()) {
        ("GET", "/account") => reply(200, json!({ "server_name": "E2E MDM", "server_uuid": "S-1", "org_name": "Example School District", "org_email": "it@example.edu", "org_id": "ORG1", "org_type": "edu", "admin_id": "admin@example.edu" })),
        ("POST", "/server/devices") => {
            if body["cursor"].as_str().is_some_and(|c| c.starts_with('c')) {
                return (axum::http::StatusCode::BAD_REQUEST, "EXHAUSTED_CURSOR").into_response();
            }
            let limit = body["limit"].as_u64().unwrap_or(100) as usize;
            let start = body["cursor"].as_str().and_then(|c| c.strip_prefix('f')).and_then(|c| c.parse::<usize>().ok()).unwrap_or(0);
            let end = (start + limit).min(s.devices.len());
            let more = end < s.devices.len();
            let cursor = if more { format!("f{end}") } else { format!("c{}", s.log.len()) };
            reply(200, json!({ "devices": s.devices[start..end].to_vec(), "cursor": cursor, "fetched_until": apple_now(), "more_to_follow": more }))
        }
        ("POST", "/devices/sync") => {
            let from = body["cursor"].as_str().and_then(|c| c.strip_prefix('c')).and_then(|c| c.parse::<usize>().ok());
            let Some(from) = from else { return (axum::http::StatusCode::BAD_REQUEST, "INVALID_CURSOR").into_response() };
            let limit = body["limit"].as_u64().unwrap_or(100) as usize;
            let to = (from + limit).min(s.log.len());
            reply(200, json!({ "devices": s.log[from.min(to)..to].to_vec(), "cursor": format!("c{to}"), "fetched_until": apple_now(), "more_to_follow": to < s.log.len() }))
        }
        ("POST", "/profile") => {
            s.profiles.push(body);
            let uuid = format!("ADE-PROFILE-{}", s.profiles.len());
            reply(200, json!({ "profile_uuid": uuid, "devices": {} }))
        }
        ("POST", "/profile/devices") => {
            let uuid = body["profile_uuid"].as_str().unwrap_or_default().to_owned();
            let serials: Vec<String> = body["devices"].as_array().cloned().unwrap_or_default().iter().filter_map(|v| v.as_str().map(str::to_owned)).collect();
            let results: serde_json::Map<String, Value> = serials.iter().map(|x| (x.clone(), json!("SUCCESS"))).collect();
            // Apple records it on the device and tells the next sync.
            for serial in &serials {
                for d in s.devices.iter_mut() {
                    if d["serial_number"] == json!(serial) {
                        d["profile_uuid"] = json!(uuid);
                        d["profile_status"] = json!("assigned");
                    }
                }
                let mut changed = s.devices.iter().find(|d| d["serial_number"] == json!(serial)).cloned().unwrap_or_default();
                changed["op_type"] = json!("modified");
                changed["op_date"] = json!(apple_now());
                s.log.push(changed);
            }
            s.assigned.push((uuid.clone(), serials));
            reply(200, json!({ "profile_uuid": uuid, "devices": results }))
        }
        _ => axum::http::StatusCode::NOT_FOUND.into_response(),
    }
}

impl FakeApple {
    async fn start() -> Self {
        let state = Arc::new(Mutex::new(AppleState::default()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = axum::Router::new().fallback(fake_apple_handler).with_state(state.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { base, state, _server: server }
    }

    /// Apple lists a new device: in the list and in the log.
    fn add_device(&self, serial: &str, model: &str) {
        let mut s = self.state.lock().unwrap();
        let d = json!({ "serial_number": serial, "model": model, "description": "a Mac", "color": "SILVER", "asset_tag": "A-1", "profile_status": "empty", "device_family": "Mac", "os": "OSX" });
        s.devices.push(d.clone());
        let mut logged = d;
        logged["op_type"] = json!("added");
        logged["op_date"] = json!(apple_now());
        s.log.push(logged);
    }

    fn calls(&self, what: &str) -> Vec<Value> {
        self.state.lock().unwrap().calls.iter().filter(|(c, _)| c == what).map(|(_, b)| b.clone()).collect()
    }
}

/// The `.p7m` Apple Business hands out: the token in Apple's wrapper, encrypted to the certificate that was uploaded,
/// in S/MIME text.
fn server_token_file(cert_der: &[u8], expires: time::OffsetDateTime) -> Vec<u8> {
    let json = json!({
        "consumer_key": "CK_e2e", "consumer_secret": "CS_e2e", "access_token": "AT_e2e", "access_secret": "AS_e2e",
        "access_token_expiry": expires.format(&time::format_description::well_known::Rfc3339).unwrap(),
    });
    let wrapped = format!("Content-Type: application/json;charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n-----BEGIN MESSAGE-----\r\n{json}\r\n-----END MESSAGE-----\r\n");
    let der = fc_pki::cms_encrypt(cert_der, wrapped.as_bytes(), ContentCipher::Aes256).unwrap();
    let b64 = STANDARD.encode(der);
    let lines: Vec<&str> = b64.as_bytes().chunks(76).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!(
        "Content-Disposition: attachment; filename=\"smime.p7m\"\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data; name=\"smime.p7m\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
        lines.join("\r\n")
    )
    .into_bytes()
}

/// A stand-in for Apple's device certificate authority: a root, and a device certificate signed by it.
struct AppleLikeCa {
    root_pem: String,
    leaf_key: Arc<KeyPair>,
    leaf: Certificate,
}

fn apple_like_ca(root_key_pem: &str, leaf_key_pem: &str, cn: &str) -> AppleLikeCa {
    let now = time::OffsetDateTime::now_utc();
    let root_key = KeyPair::from_pkcs8_pem_and_sign_algo(root_key_pem, &rcgen::PKCS_RSA_SHA256).unwrap();
    let mut rp = CertificateParams::new(Vec::<String>::new()).unwrap();
    rp.not_before = now - time::Duration::days(1);
    rp.not_after = now + time::Duration::days(3650);
    rp.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    rp.distinguished_name.push(DnType::CommonName, format!("{cn} Root"));
    let root_cert = rp.self_signed(&root_key).unwrap();
    let issuer = rcgen::Issuer::new(rp, root_key);
    let leaf_key = rsa_key(leaf_key_pem);
    let mut lp = CertificateParams::new(Vec::<String>::new()).unwrap();
    lp.not_before = now - time::Duration::days(1);
    lp.not_after = now + time::Duration::days(30);
    lp.distinguished_name.push(DnType::CommonName, format!("{cn} Device"));
    let leaf = lp.signed_by(&*leaf_key, &issuer).unwrap();
    AppleLikeCa { root_pem: root_cert.pem(), leaf: Certificate::from_der(leaf.der()).unwrap(), leaf_key }
}

/// What a device in Setup Assistant posts: its machine info in a CMS message that carries it, signed by the device's
/// certificate, with the certificate chain it came with (Apple, "Implementing the profile request").
fn ade_request_body(ca: &AppleLikeCa, plist_body: &[u8]) -> Vec<u8> {
    let attrs = SetOfVec::try_from(vec![
        attr(CONTENT_TYPE, Any::encode_from(&ID_DATA).unwrap()),
        attr(MESSAGE_DIGEST, Any::encode_from(&OctetString::new(Sha256::digest(plist_body).to_vec()).unwrap()).unwrap()),
    ])
    .unwrap();
    let signature = ca.leaf_key.sign(&attrs.to_der().unwrap()).unwrap();
    let si = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber { issuer: ca.leaf.tbs_certificate.issuer.clone(), serial_number: ca.leaf.tbs_certificate.serial_number.clone() }),
        digest_alg: alg(SHA256),
        signed_attrs: Some(attrs),
        signature_algorithm: alg(RSA_ENCRYPTION),
        signature: OctetString::new(signature).unwrap(),
        unsigned_attrs: None,
    };
    let sd = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: DigestAlgorithmIdentifiers::try_from(vec![alg(SHA256)]).unwrap(),
        encap_content_info: EncapsulatedContentInfo { econtent_type: ID_DATA, econtent: Some(Any::encode_from(&OctetString::new(plist_body.to_vec()).unwrap()).unwrap()) },
        certificates: Some(CertificateSet(SetOfVec::try_from(vec![CertificateChoices::Certificate(ca.leaf.clone())]).unwrap())),
        crls: None,
        signer_infos: SignerInfos(SetOfVec::try_from(vec![si]).unwrap()),
    };
    ContentInfo { content_type: SIGNED_DATA, content: Any::encode_from(&sd).unwrap() }.to_der().unwrap()
}

fn machine_info(serial: &str, udid: &str) -> Vec<u8> {
    plist(&format!(
        "<key>SERIAL</key><string>{serial}</string><key>UDID</key><string>{udid}</string><key>PRODUCT</key><string>Mac14,2</string><key>VERSION</key><string>24A5264n</string>\
         <key>LANGUAGE</key><string>en</string>"
    ))
}

async fn post_ade(http: &reqwest::Client, base: &str, profile_id: &str, body: Vec<u8>) -> (u16, Vec<u8>, Option<String>) {
    let r = http.post(format!("{base}/enroll/ade/{profile_id}")).header("Content-Type", "application/pkcs7-signature").body(body).send().await.unwrap();
    let status = r.status().as_u16();
    let ct = r.headers().get("content-type").and_then(|v| v.to_str().ok()).map(str::to_owned);
    (status, r.bytes().await.unwrap().to_vec(), ct)
}

async fn payloads(pool: &PgPool, kind: &str, enrollment: &str) -> Vec<Value> {
    sqlx::query_scalar("SELECT payload FROM events WHERE kind = $1 AND enrollment_id = $2 ORDER BY seq").bind(kind).bind(enrollment).fetch_all(pool).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_assigned_in_apple_business_enrolls_through_setup_assistant() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    sqlx::query("DELETE FROM ade_tokens").execute(&pool).await.unwrap();
    let apple = FakeApple::start().await;
    let a = start_node(Duration::from_millis(300)).await;
    let b = start_node(Duration::from_secs(30)).await;
    let api_a = Api::as_actor(&a.base, "e2e-a");
    let api_b = Api::as_actor(&b.base, "e2e-b");
    let http = http_client();
    let ctx = Ctx::new(&a, &b).await;
    let run = uuid::Uuid::new_v4().simple().to_string()[..8].to_ascii_uppercase();

    // Apple, a device chain that leads to a root of the test's own, and the settings that say so.
    let ca = apple_like_ca(DEVICE_KEY, OTHER_KEY, "Test Apple");
    assert!(ca.root_pem.len() <= 2048, "{}", ca.root_pem.len());
    update(
        &api_a,
        vec![
            change("ade.api_url", &serde_json::to_string(&apple.base).unwrap()),
            change("ade.rate_limit_per_second", "100"),
            change("ade.trust_roots_pem", &serde_json::to_string(&ca.root_pem).unwrap()),
            change("metrics.sample_seconds", "1"),
        ],
    )
    .await;
    let serials: Vec<String> = (1..=3).map(|i| format!("C02{run}{i}")).collect();
    for s in &serials {
        apple.add_device(s, "Mac14,2");
    }

    // 1. The key pair: its certificate is what Apple Business is given; the file it offers back is stored through the
    // other instance.
    let token = api_a.apple.create_token(CreateAdeTokenRequest { name: format!("District {run}"), ..Default::default() }).await.unwrap().into_owned();
    assert!(!token.has_token && token.certificate_pem.starts_with("-----BEGIN CERTIFICATE-----"));
    assert_eq!(token.sync_state, AdeSyncState::ADE_SYNC_STATE_NEVER);
    let cert_der = pem_to_der(&token.certificate_pem);
    let garbage = failure(api_b.apple.put_token(PutAdeTokenRequest { token_id: token.id.clone(), file: b"not a token".to_vec(), ..Default::default() }).await);
    assert_eq!(garbage.code, ErrorCode::InvalidArgument);
    let expires = time::OffsetDateTime::now_utc() + time::Duration::days(300);
    let stored = api_b.apple.put_token(PutAdeTokenRequest { token_id: token.id.clone(), file: server_token_file(&cert_der, expires), ..Default::default() }).await.unwrap().into_owned();
    assert!(stored.has_token);
    assert_eq!(stored.expires_at.as_option().unwrap().seconds, expires.unix_timestamp());
    assert_eq!(stored.expiry, AdeTokenExpiry::ADE_TOKEN_EXPIRY_VALID);
    let sealed: Vec<u8> = sqlx::query_scalar("SELECT token_sealed FROM ade_tokens WHERE id = $1").bind(&token.id).fetch_one(&pool).await.unwrap();
    assert!(!String::from_utf8_lossy(&sealed).contains("CK_e2e"), "the token is stored sealed");

    // 2. The sync runs on whichever instance gets to it first; the organization comes from Apple's account call.
    eventually(Duration::from_secs(30), "the first sync", || async {
        let t = api_a.apple.get_token(GetAdeTokenRequest { token_id: token.id.clone(), ..Default::default() }).await.unwrap().into_owned();
        t.sync_state == AdeSyncState::ADE_SYNC_STATE_OK && t.last_sync_changes == 3
    })
    .await;
    let t = api_b.apple.get_token(GetAdeTokenRequest { token_id: token.id.clone(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(t.account.org_name, "Example School District");
    let listed = api_a.apple.list_devices(ListAdeDevicesRequest { token_id: token.id.clone(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(listed.devices.iter().map(|d| d.serial.clone()).collect::<Vec<_>>(), serials);
    assert_eq!(listed.devices[0].model, "Mac14,2");
    let by_prefix = api_b.apple.list_devices(ListAdeDevicesRequest { serial_prefix: format!("c02{}", run.to_ascii_lowercase()), limit: 2, ..Default::default() }).await.unwrap().into_owned();
    assert_eq!((by_prefix.devices.len(), by_prefix.next_page_token.is_empty()), (2, false));
    for s in &serials {
        assert_eq!(count_kind(&pool, s, "ade_device_added").await, 1, "{s}: added once, written once by the instance that synced");
    }

    // 3. A profile, defined with Apple at the address devices enroll at, and assigned.
    let profile = api_b
        .apple
        .create_profile(CreateAdeProfileRequest { token_id: token.id.clone(), name: "Lab".into(), settings_json: r#"{"is_supervised": true, "await_device_configured": true, "skip_setup_items": ["Passcode"]}"#.into(), ..Default::default() })
        .await
        .unwrap()
        .into_owned();
    assert_eq!(profile.define_state, AdeDefineState::ADE_DEFINE_STATE_DEFINED);
    assert_eq!(profile.apple_uuid, "ADE-PROFILE-1");
    assert_eq!(profile.enrollment_url, format!("https://mdm.e2e.example/enroll/ade/{}", profile.id));
    let defined = apple.calls("POST /profile");
    assert_eq!((defined[0]["profile_name"].as_str(), defined[0]["url"].as_str()), (Some("Lab"), Some(profile.enrollment_url.as_str())));
    assert_eq!((defined[0]["is_supervised"].as_bool(), defined[0]["skip_setup_items"][0].as_str()), (Some(true), Some("Passcode")));
    let assigned = api_a.apple.assign_profile(AssignAdeProfileRequest { profile_id: profile.id.clone(), serials: vec![serials[0].clone(), serials[1].to_ascii_lowercase(), "NOSUCH".into()], ..Default::default() }).await.unwrap().into_owned();
    let results: Vec<(String, String)> = assigned.assignments.iter().map(|r| (r.serial.clone(), r.result.clone())).collect();
    assert!(results.contains(&(serials[0].clone(), "success".into())) && results.contains(&("NOSUCH".into(), "not_found".into())), "{results:?}");
    assert_eq!(apple.state.lock().unwrap().assigned[0].0, "ADE-PROFILE-1");
    // Apple's next sync says the devices have the profile: the sync sees it as a modification.
    api_b.apple.sync_now(SyncAdeNowRequest { token_id: token.id.clone(), ..Default::default() }).await.unwrap();
    eventually(Duration::from_secs(30), "the devices to show the profile", || async {
        let d = api_a.apple.get_device(GetAdeDeviceRequest { serial: serials[0].clone(), ..Default::default() }).await.unwrap().into_owned();
        d.profile_uuid == "ADE-PROFILE-1" && d.profile_status == "assigned"
    })
    .await;
    assert_eq!(count_kind(&pool, &serials[0], "ade_device_modified").await, 1);
    // A default profile goes to new devices.
    api_a.apple.set_default_profile(SetAdeDefaultProfileRequest { token_id: token.id.clone(), profile_id: profile.id.clone(), auto_assign: true, ..Default::default() }).await.unwrap();
    let late = format!("C02{run}9");
    apple.add_device(&late, "Mac15,3");
    api_b.apple.sync_now(SyncAdeNowRequest { token_id: token.id.clone(), ..Default::default() }).await.unwrap();
    eventually(Duration::from_secs(30), "the default profile to be assigned", || async { apple.state.lock().unwrap().assigned.iter().any(|(_, s)| s == std::slice::from_ref(&late)) }).await;

    // 4. A device in Setup Assistant posts its signed machine info to the profile's URL. Any instance answers.
    let udid = format!("ADE-{run}");
    let (status, bytes, ct) = post_ade(&http, &a.base, &profile.id, ade_request_body(&ca, &machine_info(&serials[0], &udid))).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&bytes));
    assert_eq!(ct.as_deref(), Some("application/x-apple-aspen-config"));
    let parsed = parse_profile(&bytes, &ctx.ca_der, true);
    for url in [&parsed.server_url, &parsed.check_in_url] {
        assert!(url.contains(&format!("ade_serial={}", serials[0])) && url.contains(&format!("ade_token={}", token.id)) && url.contains(&format!("ade_profile={}", profile.id)), "{url}");
    }
    // SCEP with the other instance, then the device speaks with its new certificate and checks in.
    let key = device_key(1);
    let issued = scep_enroll(&ctx, &b.base, key, &udid, &parsed.challenge).await.granted();
    let again = scep_enroll(&ctx, &a.base, key, &udid, &parsed.challenge).await;
    assert!(again.cert.is_none(), "a challenge is used once");
    let sim = Sim::issued(key, &udid, &issued, parsed.server_url.split_once('?').map_or("", |(_, q)| q));
    enroll(&http, &a.base, &sim).await;
    let e = api_b.enrollments.get(GetEnrollmentRequest { id: udid.clone(), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!((e.id.as_str(), e.enabled), (udid.as_str(), true));
    // The first events of the enrollment say where it came from.
    let started = payloads(&pool, "ade_enrollment_started", &serials[0]).await;
    assert_eq!((started[0]["token_id"].as_str(), started[0]["profile_id"].as_str(), started[0]["listed"].as_bool()), (Some(token.id.as_str()), Some(profile.id.as_str()), Some(true)));
    let issued_events = payloads(&pool, "certificate_issued", &udid).await;
    assert_eq!(issued_events[0]["params"]["ade_serial"], json!(serials[0]), "the certificate says which device it was bought for");
    assert_eq!(issued_events[0]["link_id"], Value::Null);
    let token_update = payloads(&pool, "token_update", &udid).await;
    assert_eq!(token_update[0]["first"], json!(true));
    assert_eq!((token_update[0]["url_params"]["ade_serial"].as_str(), token_update[0]["url_params"]["ade_token"].as_str(), token_update[0]["url_params"]["ade_profile"].as_str()), (Some(serials[0].as_str()), Some(token.id.as_str()), Some(profile.id.as_str())));
    let authenticate = payloads(&pool, "authenticate", &udid).await;
    assert_eq!(authenticate[0]["url_params"]["ade_serial"], json!(serials[0]));

    // 5. Who is refused, and how: 400 each time, never 401, and no challenge is made.
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM scep_challenges").fetch_one(&pool).await.unwrap();
    let stranger = ade_request_body(&ca, &machine_info(&format!("STRANGER{run}"), "ADE-STRANGER"));
    let outsider_ca = apple_like_ca(PUSH_KEY, DEVICE_KEY, "Someone Else");
    let forged = ade_request_body(&outsider_ca, &machine_info(&serials[1], "ADE-FORGED"));
    let mut tampered = ade_request_body(&ca, &machine_info(&serials[1], "ADE-TAMPERED"));
    let n = tampered.len();
    tampered[n - 40] ^= 0xFF;
    for (what, body, profile_id) in [
        ("a serial number Apple Business does not list", stranger, profile.id.as_str()),
        ("a certificate that does not lead to Apple's root", forged, profile.id.as_str()),
        ("a signature that does not verify", tampered, profile.id.as_str()),
        ("a body that is not a signed message", b"hello".to_vec(), profile.id.as_str()),
        ("an empty body", Vec::new(), profile.id.as_str()),
        ("a profile that does not exist", ade_request_body(&ca, &machine_info(&serials[1], "ADE-X")), "no-such-profile"),
    ] {
        let (status, _, _) = post_ade(&http, &b.base, profile_id, body).await;
        assert_eq!(status, 400, "{what}: a device is answered 400, never 401");
    }
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM scep_challenges").fetch_one(&pool).await.unwrap(), before, "nothing was handed out");
    // Unknown serials can be let through by a setting, and are then marked as such.
    update(&api_a, vec![change("ade.unknown_serials", "\"allow\"")]).await;
    let (status, _, _) = post_ade(&http, &b.base, &profile.id, ade_request_body(&ca, &machine_info(&format!("STRANGER{run}"), "ADE-STRANGER"))).await;
    assert_eq!(status, 200);
    assert_eq!(payloads(&pool, "ade_enrollment_started", &format!("STRANGER{run}")).await[0]["listed"], json!(false));
    update(&api_a, vec![change("ade.unknown_serials", "\"refuse\"")]).await;

    // 6. Apple wants its terms accepted: the token says so in those words, and recovers when they are.
    apple.state.lock().unwrap().terms_unsigned = true;
    sqlx::query("UPDATE ade_tokens SET account_checked_at = NULL").execute(&pool).await.unwrap();
    // The session is cached by the client; a new token makes it sign in again.
    let reissued = api_a.apple.put_token(PutAdeTokenRequest { token_id: token.id.clone(), file: server_token_file(&cert_der, expires), ..Default::default() }).await.unwrap().into_owned();
    assert_eq!(reissued.sync_state, AdeSyncState::ADE_SYNC_STATE_TERMS_NOT_SIGNED, "the upload itself tried the token and says what Apple said");
    assert!(reissued.sync_advice.contains("terms and conditions"), "{}", reissued.sync_advice);
    api_b.apple.sync_now(SyncAdeNowRequest { token_id: token.id.clone(), ..Default::default() }).await.unwrap();
    eventually(Duration::from_secs(30), "the terms state", || async {
        let t = api_b.apple.get_token(GetAdeTokenRequest { token_id: token.id.clone(), ..Default::default() }).await.unwrap().into_owned();
        t.sync_state == AdeSyncState::ADE_SYNC_STATE_TERMS_NOT_SIGNED && t.sync_message.contains("terms") && !t.sync_message.to_lowercase().contains("unauthorized")
    })
    .await;
    assert!(count_kind(&pool, &token.id, "ade_sync_state").await >= 1);
    apple.state.lock().unwrap().terms_unsigned = false;
    api_a.apple.sync_now(SyncAdeNowRequest { token_id: token.id.clone(), ..Default::default() }).await.unwrap();
    eventually(Duration::from_secs(30), "the sync to recover", || async {
        api_a.apple.get_token(GetAdeTokenRequest { token_id: token.id.clone(), ..Default::default() }).await.unwrap().into_owned().sync_state == AdeSyncState::ADE_SYNC_STATE_OK
    })
    .await;

    // 7. A second token with its own name, expiring soon: announced, and measured.
    let soon = api_b.apple.create_token(CreateAdeTokenRequest { name: format!("Branch {run}"), ..Default::default() }).await.unwrap().into_owned();
    let soon_cert = pem_to_der(&soon.certificate_pem);
    let soon_stored = api_a
        .apple
        .put_token(PutAdeTokenRequest { token_id: soon.id.clone(), file: server_token_file(&soon_cert, time::OffsetDateTime::now_utc() + time::Duration::days(5)), ..Default::default() })
        .await
        .unwrap()
        .into_owned();
    assert_eq!(soon_stored.expiry, AdeTokenExpiry::ADE_TOKEN_EXPIRY_EXPIRING);
    assert_eq!(api_a.apple.list_tokens(ListAdeTokensRequest::default()).await.unwrap().into_owned().tokens.len(), 2);
    eventually(Duration::from_secs(30), "the expiry announcement", || async { count_kind(&pool, &soon.id, "ade_token_expiring").await == 1 }).await;
    eventually(Duration::from_secs(30), "the expiry metric", || async {
        let (_, text) = scrape(&http, &a.base, Some(API_KEY)).await;
        metric(&text, "fleetcore_ade_token_expiry_seconds").is_some_and(|s| s > 0.0 && s < 6.0 * 86_400.0)
    })
    .await;
    let (_, text) = scrape(&http, &a.base, Some(API_KEY)).await;
    let (_, text_b) = scrape(&http, &b.base, Some(API_KEY)).await;
    assert!(metric_sum(&text, "fleetcore_ade_devices_written_total") + metric_sum(&text_b, "fleetcore_ade_devices_written_total") >= 4.0, "{text}");
    assert!(metric_sum(&text, "fleetcore_ade_enrollments_total{outcome=\"issued\"}") + metric_sum(&text_b, "fleetcore_ade_enrollments_total{outcome=\"issued\"}") >= 2.0);
    assert!(metric_sum(&text, "fleetcore_device_requests_total{endpoint=\"enroll_ade\"") + metric_sum(&text_b, "fleetcore_device_requests_total{endpoint=\"enroll_ade\"") >= 8.0, "the eight requests so far, whoever answered them");

    // 8. Deleting a token takes its devices and profiles; the profile's address then answers 400.
    api_a.apple.delete_token(DeleteAdeTokenRequest { token_id: token.id.clone(), ..Default::default() }).await.unwrap();
    assert_eq!(failure(api_b.apple.get_token(GetAdeTokenRequest { token_id: token.id.clone(), ..Default::default() }).await).code, ErrorCode::NotFound);
    let (status, _, _) = post_ade(&http, &a.base, &profile.id, ade_request_body(&ca, &machine_info(&serials[0], "ADE-AGAIN"))).await;
    assert_eq!(status, 400);
    api_a.apple.delete_token(DeleteAdeTokenRequest { token_id: soon.id.clone(), ..Default::default() }).await.unwrap();
    a.stop().await;
    b.stop().await;
}

async fn count_kind_any(pool: &PgPool, kind: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = $1").bind(kind).fetch_one(pool).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apple_business_management_needs_the_api_key() {
    let _serial = SERIAL.lock().await;
    let pool = migrated_pool().await;
    fresh_state(&pool).await;
    let a = start_node(Duration::from_millis(300)).await;
    let anonymous = Api::new(&a.base, None);
    assert_eq!(failure(anonymous.apple.list_tokens(ListAdeTokensRequest::default()).await).code, ErrorCode::Unauthenticated);
    let before = count_kind_any(&pool, "ade_token_created").await;
    assert_eq!(failure(anonymous.apple.create_token(CreateAdeTokenRequest { name: "x".into(), ..Default::default() }).await).code, ErrorCode::Unauthenticated);
    assert_eq!(count_kind_any(&pool, "ade_token_created").await, before);
    // The device endpoint takes no key (the device's signature is its proof), but it takes nothing else either.
    let http = http_client();
    let (status, _, _) = post_ade(&http, &a.base, "whatever", b"nothing".to_vec()).await;
    assert_eq!(status, 400);
    let r = http.get(format!("{}/enroll/ade/whatever", a.base)).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 405, "a GET is not what Apple sends");
    a.stop().await;
}
