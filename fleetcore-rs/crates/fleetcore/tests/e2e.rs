//! Two fleetcore instances in this process, one PostgreSQL database, and a simulated device that signs every
//! request the way a real one does (a detached CMS signature in `Mdm-Signature`). Needs `DATABASE_URL`.
//!
//! `cargo test -p fleetcore` runs the end-to-end test. The load check is `#[ignore]`d:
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
        "FLEETCORE_APNS_URL" => Some("disabled".to_owned()),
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
    let c = ClientConfig::new(base.parse().unwrap());
    match key {
        Some(k) => c.with_default_header("authorization", format!("Bearer {k}")),
        None => c,
    }
}

struct Api {
    commands: CommandServiceClient<HttpClient>,
    enrollments: EnrollmentServiceClient<HttpClient>,
    push_certs: PushCertServiceClient<HttpClient>,
    events: EventServiceClient<HttpClient>,
    system: SystemServiceClient<HttpClient>,
}

impl Api {
    fn new(base: &str, key: Option<&str>) -> Self {
        let cfg = || client_config(base, key);
        Self {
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

async fn ok_empty(http: &reqwest::Client, base: &str, p: &Prepared, what: &str) {
    let (status, body) = send(http, base, p).await;
    assert_eq!((status, body.len()), (200, 0), "{what}");
}

// ---------------------------------------------------------------------------------------------------------------
// The end-to-end test
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_instances_one_database_one_device() {
    let pool = migrated_pool().await;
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
    let live = gather(&mut rx, &udid, 1, Duration::from_secs(5)).await;
    println!("event produced on A reached the stream on B in {:?}", at.elapsed());
    assert_eq!((live[0].kind.as_str(), &live[0].payload["first"]), ("token_update", &serde_json::json!(false)));

    // Resuming from the stored cursor returns only what came later.
    let (mut rx_a, task_a) = open_stream(&a.base, u32::from(shard), Some(stored_cursor), &[]);
    let later = gather(&mut rx_a, &udid, 1, Duration::from_secs(10)).await;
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
        assert_eq!(send(&http, &node.base, &stranger.idle()).await.0, 401);
        assert_eq!(send(&http, &node.base, &stranger.token_update(&[1; 32])).await.0, 401);
        assert_eq!(send(&http, &node.base, &stranger.acknowledged(&command_uuid)).await.0, 401);
    }
    // The device's own certificate cannot speak for a second device either.
    let clone = device.as_device(&format!("CLONE-{run}"));
    assert_eq!(send(&http, &a.base, &clone.authenticate()).await.0, 401);
    assert_eq!(count_events(&pool, &udid).await, events_before);
    assert_eq!(count_events(&pool, &format!("CLONE-{run}")).await, 0);
    // The real device is unaffected.
    assert_eq!(send(&http, &b.base, &device.idle()).await.0, 200);

    // Other answers a device can get.
    let garbage = device.sign(b"this is not a plist".to_vec(), true);
    assert_eq!(send(&http, &a.base, &garbage).await.0, 400);
    assert_eq!(send(&http, &a.base, &device.user_authenticate()).await.0, 410);
    let too_big = device.sign(vec![b'x'; 4 * 1024 * 1024 + 1], false);
    assert_eq!(send(&http, &a.base, &too_big).await.0, 413);
    let unsigned = http.put(format!("{}/mdm", a.base)).body(device.idle().body).send().await.unwrap();
    assert_eq!(unsigned.status().as_u16(), 401);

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
    // The instance that handled Forget refuses the device at once (another may take up to the cache lifetime).
    assert_eq!(send(&http, &b.base, &device.idle()).await.0, 401);

    task_b.abort();
    a.stop().await;
    b.stop().await;
}

async fn count_events(pool: &PgPool, enrollment: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM events WHERE enrollment_id = $1").bind(enrollment).fetch_one(pool).await.unwrap()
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
