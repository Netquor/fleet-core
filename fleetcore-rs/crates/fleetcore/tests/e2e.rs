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
}

struct Sim {
    udid: String,
    key: Arc<KeyPair>,
    cert: Certificate,
}

impl Sim {
    fn new(key: Arc<KeyPair>, udid: &str, cn: &str) -> Self {
        let der = self_signed(&key, |p| p.distinguished_name.push(DnType::CommonName, cn)).der().to_vec();
        Self { udid: udid.to_owned(), key, cert: Certificate::from_der(&der).unwrap() }
    }

    /// The same certificate, speaking for another device.
    fn as_device(&self, udid: &str) -> Self {
        Self { udid: udid.to_owned(), key: self.key.clone(), cert: self.cert.clone() }
    }

    fn sign(&self, body: Vec<u8>, checkin: bool) -> Prepared {
        Prepared { sig: mdm_signature(&self.key, &self.cert, &body), body, checkin }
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

/// Sends a prepared request to `base` (PUT /mdm, as devices do) and returns the status and body.
async fn send(http: &reqwest::Client, base: &str, p: &Prepared) -> (u16, Vec<u8>) {
    let content_type = if p.checkin { "application/x-apple-aspen-mdm-checkin" } else { "application/x-apple-aspen-mdm" };
    let r = http
        .put(format!("{base}/mdm"))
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
    http.put(format!("{base}/mdm"))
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
    let device = Sim::new(rsa_key(DEVICE_KEY), &udid, &format!("device {run}"));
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
    let first_events = gather(&mut rx, &udid, 4, Duration::from_secs(10)).await;
    let kinds: Vec<_> = first_events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["authenticate", "token_update", "idle", "command_result"]);
    assert_eq!(first_events[1].payload["first"], true);
    assert_eq!(first_events[3].payload["command_uuid"], command_uuid.as_str());
    assert_eq!(first_events[3].payload["status"], "Acknowledged");
    let stored_cursor = first_events[3].cursor;

    // While the stream stays open, a new event produced through A reaches it. B re-reads only when notified.
    let at = Instant::now();
    let p = device.token_update(&[0xCD; 32]);
    let r = http
        .put(format!("{}/checkin", a.base))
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

    // Forget through A.
    let forgotten = Sim::new(rsa_key(DEVICE_KEY), &format!("REVOKE-{run}-forget"), &format!("revoke forget {run}"));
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
    let left = Sim::new(rsa_key(DEVICE_KEY), &format!("REVOKE-{run}-checkout"), &format!("revoke checkout {run}"));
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
    let device = Sim::new(rsa_key(DEVICE_KEY), &format!("HDR-{}", uuid::Uuid::new_v4().simple()), "behind a proxy");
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
    let cn = format!("shared identity {run}");

    // One device enrolls. A second device that authenticates with the first one's certificate is refused with 400.
    let first = Sim::new(rsa_key(DEVICE_KEY), &format!("EXC-{run}-first"), &cn);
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
    let device = Sim::new(rsa_key(DEVICE_KEY), &format!("PUSH-{}", uuid::Uuid::new_v4().simple()), "push switch");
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

    eventually(Duration::from_secs(30), "the binary becoming ready", || {
        let exited = child.try_wait().ok().flatten();
        let (http, url) = (http.clone(), format!("{base}/readyz"));
        async move {
            if let Some(status) = exited {
                panic!("the binary exited early: {status}");
            }
            matches!(http.get(url).send().await, Ok(r) if r.status().as_u16() == 200)
        }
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
    migrated_pool().await;
    let a = start_node(Duration::from_secs(2)).await;
    let b = start_node(Duration::from_secs(2)).await;
    let nodes = [a.base.clone(), b.base.clone()];
    let http = http_client();
    let run = uuid::Uuid::new_v4().simple().to_string();
    let command_uuid = format!("LOAD-{run}");
    let key = rsa_key(DEVICE_KEY);

    let prep = Instant::now();
    let mut jobs = Vec::with_capacity(devices);
    for i in 0..devices {
        let (key, command_uuid, udid) = (key.clone(), command_uuid.clone(), format!("LOAD-{run}-{i:05}"));
        jobs.push(tokio::task::spawn_blocking(move || {
            // One key for everyone, one certificate each.
            let sim = Sim::new(key, &udid, &format!("load {udid}"));
            Plan { auth: sim.authenticate(), token: sim.token_update(&[7; 32]), idle: sim.idle(), ack: sim.acknowledged(&command_uuid), udid }
        }));
    }
    let mut plans = Vec::with_capacity(devices);
    for j in jobs {
        plans.push(j.await.unwrap());
    }
    println!("prepared and signed {} requests for {devices} devices in {:?}", devices * 4, prep.elapsed());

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
    a.stop().await;
    b.stop().await;
}
