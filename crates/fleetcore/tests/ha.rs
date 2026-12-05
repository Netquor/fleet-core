//! Failover: what the engine does when its database is lost, goes read-only, or comes back as a different server.
//!
//! The tests without `#[ignore]` run against the scratch database in `DATABASE_URL`, with a TCP proxy between the
//! engine and PostgreSQL that can be cut and a pool whose new connections can be made read-only, which is what the
//! engine sees of a demoted primary. The `#[ignore]` test needs real throwaway clusters (a primary, a base backup of it,
//! promoted while stale) and is run by `scripts/ha-tests.sh`, which sets them up.
//!
//! They share one database and its settings, so they run one at a time (`SERIAL`).

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use fc_api::connectrpc::client::{ClientConfig, HttpClient};
use fc_api::connectrpc::error::ErrorCode;
use fc_api::v1::*;
use fc_app::ports::{PushOutcome, Pusher};
use fc_domain::event::shard_of;
use fc_domain::{Event, EventKind, PushInfo};
use fc_domain::EnrollmentId;
use fc_store::events as ev;
use fleetcore::{DbSettings, Options, PgPool, Running, Settings};
use rcgen::{CertificateParams, DnType, KeyPair};
use sqlx::{Connection, Executor, PgConnection};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

const API_KEY: &str = "ha-api-key-0123456789abcdef0123456789abc";
const MASTER_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const DEVICE_KEY: &str = include_str!("fixtures/device_key.pem");

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ---------------------------------------------------------------------------------------------------------------
// Plumbing
// ---------------------------------------------------------------------------------------------------------------

struct NoPush;

#[async_trait]
impl Pusher for NoPush {
    async fn push(&self, targets: &[(EnrollmentId, PushInfo)]) -> Vec<PushOutcome> {
        vec![PushOutcome::Sent; targets.len()]
    }
}

fn database_url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL must name a scratch PostgreSQL database")
}

fn db_for(url: &str) -> DbSettings {
    DbSettings { database_url: url.to_owned(), max_connections: 10 }
}

fn settings_for(url: &str) -> Settings {
    let url = url.to_owned();
    Settings::from_lookup(&|k| match k {
        "DATABASE_URL" => Some(url.clone()),
        "FLEETCORE_API_KEY" => Some(API_KEY.to_owned()),
        "FLEETCORE_MASTER_KEY" => Some(MASTER_KEY.to_owned()),
        _ => None,
    })
    .expect("test settings are valid")
}

struct Node {
    base: String,
    running: Running,
    stop: oneshot::Sender<()>,
    server: JoinHandle<()>,
}

impl Node {
    async fn stop(self) {
        self.running.close_streams();
        let _ = self.stop.send(());
        let _ = tokio::time::timeout(Duration::from_secs(10), self.server).await;
        self.running.shutdown().await;
    }
}

/// An instance on `pool`, with short worker intervals so the tests need not wait.
async fn start_node(pool: PgPool, url: &str) -> Node {
    start_node_as(pool, url, true).await
}

/// `wait_listener` false: an instance on a database that is read-only never gets its `LISTEN` session, and that is the point.
async fn start_node_as(pool: PgPool, url: &str, wait_listener: bool) -> Node {
    let app_cfg = fc_app::Config { push_poll_interval: Duration::from_millis(100), last_seen_interval: Duration::from_millis(500), ..Default::default() };
    let opts = Options {
        pusher: Some(Arc::new(NoPush)),
        app: Some(app_cfg),
        http: Some(Box::new(|c| c.event_poll_interval = Duration::from_millis(500))),
        authority: Some(Arc::new(fleetcore::authority::SmallKeyFactory { bits: 2048 })),
        apple_business: Some(Arc::new(fleetcore::apple_business::DepFactory::with_key_bits(2048))),
        ..Default::default()
    };
    let running = fleetcore::assemble(pool, &settings_for(url), opts).await.unwrap();
    if wait_listener {
        eventually(Duration::from_secs(10), "the listener connecting", || async { running.app.listener_status().connected }).await;
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stop_rx) = oneshot::channel::<()>();
    let router = running.router.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, router).with_graceful_shutdown(async { let _ = stop_rx.await; }).await.unwrap();
    });
    Node { base, running, stop, server }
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
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn http_client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(20)).build().unwrap()
}

async fn readyz(http: &reqwest::Client, base: &str) -> (u16, String) {
    match http.get(format!("{base}/readyz")).send().await {
        Ok(r) => (r.status().as_u16(), r.text().await.unwrap_or_default()),
        Err(e) => (0, e.to_string()),
    }
}

async fn scrape(http: &reqwest::Client, base: &str) -> String {
    http.get(format!("{base}/metrics")).header("Authorization", format!("Bearer {API_KEY}")).send().await.unwrap().text().await.unwrap()
}

fn metric(text: &str, series: &str) -> Option<f64> {
    text.lines().find_map(|l| l.strip_prefix(series).and_then(|rest| rest.strip_prefix(' ')).and_then(|v| v.trim().parse().ok()))
}

/// Ends every session of the scratch database but the caller's: what a failover does to the engine's connections.
async fn kill_backends(url: &str) {
    let mut c = PgConnection::connect(url).await.unwrap();
    sqlx::query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()")
        .execute(&mut c)
        .await
        .unwrap();
}

async fn admin_pool(url: &str) -> PgPool {
    sqlx::postgres::PgPoolOptions::new().max_connections(4).connect(url).await.unwrap()
}

// ---------------------------------------------------------------------------------------------------------------
// A TCP proxy that can be cut and pointed elsewhere: the HAProxy of a Patroni setup
// ---------------------------------------------------------------------------------------------------------------

#[derive(Default)]
struct ProxyState {
    target: Mutex<Option<String>>,
    conns: Mutex<Vec<tokio::task::AbortHandle>>,
}

struct Proxy {
    addr: SocketAddr,
    state: Arc<ProxyState>,
    accept: JoinHandle<()>,
}

impl Proxy {
    async fn start(target: &str) -> Proxy {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(ProxyState { target: Mutex::new(Some(target.to_owned())), ..Default::default() });
        let st = state.clone();
        let accept = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else { break };
                let target = st.target.lock().unwrap().clone();
                let Some(target) = target else {
                    drop(client);
                    continue;
                };
                let task = tokio::spawn(async move {
                    if let Ok(mut upstream) = TcpStream::connect(&target).await {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    }
                });
                let mut conns = st.conns.lock().unwrap();
                conns.retain(|h| !h.is_finished());
                conns.push(task.abort_handle());
            }
        });
        Proxy { addr, state, accept }
    }

    /// The database is unreachable: every open connection is closed and new ones are refused.
    fn cut(&self) {
        *self.state.target.lock().unwrap() = None;
        for h in self.state.conns.lock().unwrap().drain(..) {
            h.abort();
        }
    }

    /// The endpoint now leads to `target` (another server, perhaps).
    fn point_at(&self, target: &str) {
        *self.state.target.lock().unwrap() = Some(target.to_owned());
    }

    /// `url` with its host and port replaced by the proxy's.
    fn via(&self, url: &str) -> String {
        let at = url.find('@').map_or_else(|| url.find("://").expect("a URL") + 3, |i| i + 1);
        let rest = &url[at..];
        let end = rest.find('/').unwrap_or(rest.len());
        format!("{}{}{}", &url[..at], self.addr, &rest[end..])
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.cut();
        self.accept.abort();
    }
}

/// `host:port` of a database URL.
fn host_port(url: &str) -> String {
    let at = url.find('@').map_or_else(|| url.find("://").expect("a URL") + 3, |i| i + 1);
    let rest = &url[at..];
    let hp = &rest[..rest.find('/').unwrap_or(rest.len())];
    if hp.contains(':') { hp.to_owned() } else { format!("{hp}:5432") }
}

// ---------------------------------------------------------------------------------------------------------------
// A device
// ---------------------------------------------------------------------------------------------------------------

struct Identity {
    header: String,
    sha: [u8; 32],
}

/// A certificate a proxy would pass in `X-Client-Cert` (RFC 9440 form); the engine is set to read it from there.
fn identity() -> Identity {
    let key = KeyPair::from_pkcs8_pem_and_sign_algo(DEVICE_KEY, &rcgen::PKCS_RSA_SHA256).unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    let now = time::OffsetDateTime::now_utc();
    p.not_before = now - time::Duration::days(1);
    p.not_after = now + time::Duration::days(365);
    p.distinguished_name.push(DnType::CommonName, "ha-device");
    let der = p.self_signed(&key).unwrap().der().to_vec();
    Identity { header: format!(":{}:", STANDARD.encode(&der)), sha: fc_apple::cert_sha256(&der) }
}

/// Makes the engines of this database read the device certificate from a header (what the tests send).
async fn use_header_certificates(url: &str) {
    let mut c = PgConnection::connect(url).await.unwrap();
    fc_store::settings::upsert_many(&mut c, &[("device.cert_source".to_owned(), serde_json::json!("header"))], "ha-test").await.unwrap();
}

/// Enrolls devices directly, with the identity's certificate on record, so a request is accepted without a real enrollment.
async fn enroll(pool: &PgPool, id: &Identity, udids: &[String]) {
    let mut c = pool.acquire().await.unwrap();
    for u in udids {
        sqlx::query("INSERT INTO enrollments (id, kind, enabled) VALUES ($1, 'device', true) ON CONFLICT DO NOTHING").bind(u).execute(&mut *c).await.unwrap();
        fc_store::cert_auth::associate(&mut c, &EnrollmentId(u.clone()), &id.sha).await.unwrap();
    }
}

fn udids(tag: &str, n: usize) -> Vec<String> {
    let run = uuid::Uuid::new_v4().simple().to_string();
    (0..n).map(|i| format!("{tag}-{}-{i}", &run[..8])).collect()
}

/// An Idle report, as the device sends it. Returns the status and the `Retry-After`, if any.
async fn idle(http: &reqwest::Client, base: &str, id: &Identity, udid: &str) -> (u16, Option<u64>) {
    let body = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>Status</key><string>Idle</string><key>UDID</key><string>{udid}</string></dict></plist>"#
    );
    match http
        .put(format!("{base}/mdm"))
        .header("Content-Type", "application/x-apple-aspen-mdm")
        .header("X-Client-Cert", &id.header)
        .body(body)
        .send()
        .await
    {
        Ok(r) => (r.status().as_u16(), r.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok())),
        Err(_) => (0, None),
    }
}

fn retry_after_ok(r: Option<u64>) -> bool {
    r.is_some_and(|v| (15..=45).contains(&v))
}

// ---------------------------------------------------------------------------------------------------------------
// A consumer of the event feed
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Item {
    Event { who: String, txid: u64, seq: u64, timeline: u32 },
    Rewound { reason: String, from: (u64, u64, u32), resume: (u64, u64, u32) },
}

#[derive(Debug)]
enum Msg {
    Batch { items: Vec<Item>, cursor: Option<(u64, u64, u32)> },
    Failed(ErrorCode),
    Ended,
}

struct Consumer {
    rx: mpsc::Receiver<Msg>,
    task: JoinHandle<()>,
    /// The cursor of the last batch, heartbeats included: what a consumer would store.
    cursor: Option<(u64, u64, u32)>,
}

impl Drop for Consumer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Consumer {
    fn open(base: &str, shard: u32, after: Option<(u64, u64, u32)>) -> Consumer {
        let (tx, rx) = mpsc::channel(256);
        let client = EventServiceClient::new(
            HttpClient::plaintext(),
            ClientConfig::new(base.parse().unwrap()).with_default_header("authorization", format!("Bearer {API_KEY}")),
        );
        let req = StreamEventsRequest {
            shard,
            after: after.map(|(txid, seq, timeline)| EventCursor { txid, seq, timeline, ..Default::default() }).into(),
            consumer: "ha-test".to_owned(),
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
                        let b = view.to_owned_message();
                        let mut items: Vec<Item> = Vec::new();
                        if b.rewound {
                            items.push(Item::Rewound {
                                reason: b.rewound_reason.clone(),
                                from: (b.rewound_from.txid, b.rewound_from.seq, b.rewound_from.timeline),
                                resume: (b.cursor.txid, b.cursor.seq, b.cursor.timeline),
                            });
                        }
                        items.extend(b.events.iter().map(|e| Item::Event { who: e.enrollment_id.clone(), txid: e.cursor.txid, seq: e.cursor.seq, timeline: e.cursor.timeline }));
                        let cursor = b.cursor.as_option().map(|c| (c.txid, c.seq, c.timeline));
                        if tx.send(Msg::Batch { items, cursor }).await.is_err() {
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
        Consumer { rx, task, cursor: None }
    }

    /// Reads until `enough` says the items so far are what the test waits for.
    async fn collect(&mut self, within: Duration, enough: impl Fn(&[Item]) -> bool) -> Vec<Item> {
        let deadline = tokio::time::Instant::now() + within;
        let mut got: Vec<Item> = Vec::new();
        while !enough(&got) {
            match tokio::time::timeout_at(deadline, self.rx.recv()).await {
                Ok(Some(Msg::Batch { items, cursor })) => {
                    got.extend(items);
                    if cursor.is_some() {
                        self.cursor = cursor;
                    }
                }
                Ok(Some(Msg::Failed(code))) => panic!("the stream failed with {code:?}; got {got:?}"),
                Ok(Some(Msg::Ended)) => panic!("the stream ended; got {got:?}"),
                Ok(None) => panic!("the stream task ended"),
                Err(_) => panic!("what the test waited for did not arrive within {within:?}; got {got:?}"),
            }
        }
        got
    }
}

fn events_of<'a>(items: &'a [Item], prefix: &str) -> Vec<&'a Item> {
    items.iter().filter(|i| matches!(i, Item::Event { who, .. } if who.starts_with(prefix))).collect()
}

/// Ids that fall in one shard, so one stream sees all their events.
fn ids_in_one_shard(prefix: &str, n: usize) -> (u32, Vec<String>) {
    let shard = shard_of(&EnrollmentId(format!("{prefix}-0")));
    let mut ids = Vec::new();
    let mut i = 0;
    while ids.len() < n {
        let id = format!("{prefix}-{i}");
        if shard_of(&EnrollmentId(id.clone())) == shard {
            ids.push(id);
        }
        i += 1;
    }
    (u32::from(shard), ids)
}

async fn write_events(pool: &PgPool, ids: &[String], label: i64) -> Vec<(u64, i64)> {
    let mut out = Vec::new();
    for id in ids {
        let mut c = pool.acquire().await.unwrap();
        let e = Event { kind: EventKind::Idle, enrollment_id: EnrollmentId(id.clone()), payload: serde_json::json!({ "n": label }), raw: None };
        out.push(ev::append(&mut c, &e).await.unwrap());
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------------------------------------------------

static READ_ONLY: AtomicBool = AtomicBool::new(false);

/// A pool whose new connections are read-only while `READ_ONLY` is set: what the engine sees of an endpoint that
/// still points at a demoted primary.
async fn flaky_pool(url: &str) -> PgPool {
    fleetcore::pool_options(&db_for(url))
        .after_connect(|conn, _| {
            Box::pin(async move {
                if READ_ONLY.load(Ordering::SeqCst) {
                    conn.execute("SET default_transaction_read_only = on").await?;
                }
                Ok(())
            })
        })
        .connect(url)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_only_database_gets_a_device_503_and_readyz_not_ready_and_the_engine_recovers_without_a_restart() {
    let _serial = SERIAL.lock().await;
    let url = database_url();
    READ_ONLY.store(false, Ordering::SeqCst);
    let admin = admin_pool(&url).await;
    fleetcore::migrate(&admin).await.unwrap();
    use_header_certificates(&url).await;
    let id = identity();
    let devices = udids("ro", 12);
    enroll(&admin, &id, &devices).await;
    let node = start_node(flaky_pool(&url).await, &url).await;
    let http = http_client();

    // Healthy: ready, and a device is served.
    assert_eq!(readyz(&http, &node.base).await, (200, "ready".to_owned()));
    assert_eq!(idle(&http, &node.base, &id, &devices[0]).await.0, 200);

    // Every connection is cut (a failover). A second idle poll of the same device is a read: the dead connection is
    // found, a fresh one is taken in its place, and the device never knows.
    kill_backends(&url).await;
    let (status, _) = idle(&http, &node.base, &id, &devices[0]).await;
    // Whether this very request met the dead connection (and was retried) or a worker found it first and the pool was
    // already clean is a matter of timing; either way the device is served.
    assert_eq!(status, 200, "the idle poll is served on a fresh connection");

    // The endpoint now leads to a server that refuses writes, and the engine's connections end and are made again.
    READ_ONLY.store(true, Ordering::SeqCst);
    kill_backends(&url).await;
    eventually(Duration::from_secs(15), "readyz saying the database is read-only", || async { readyz(&http, &node.base).await == (503, "database is read-only".to_owned()) }).await;

    // A device that reports gets 503 with a Retry-After from 15 to 45 s: not 500, and not a 400 or 401 that could make
    // it unenroll. Several devices, several times, and the answers differ.
    let mut retry = std::collections::HashSet::new();
    for d in &devices[1..10] {
        let (status, r) = idle(&http, &node.base, &id, d).await;
        assert_eq!(status, 503, "{d}");
        assert!(retry_after_ok(r), "Retry-After {r:?}");
        retry.insert(r.unwrap());
    }
    assert!(retry.len() >= 2, "Retry-After is jittered: {retry:?}");
    let m = scrape(&http, &node.base).await;
    assert!(metric(&m, "fleetcore_db_faults_total{kind=\"read_only\"}").is_some_and(|v| v >= 1.0), "{m}");
    assert_eq!(metric(&m, "fleetcore_db_writable"), Some(0.0), "{m}");
    // The management API says unavailable too (a write: a settings change).
    let api = SettingsServiceClient::new(HttpClient::plaintext(), ClientConfig::new(node.base.parse().unwrap()).with_default_header("authorization", format!("Bearer {API_KEY}")));
    let err = api.update(UpdateSettingsRequest { changes: vec![SettingChange { key: "metrics.sample_seconds".into(), value_json: "20".into(), ..Default::default() }], ..Default::default() }).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Unavailable);

    // The endpoint leads to a writable primary again. Nothing is restarted and no connection is killed: the connections
    // that met the read-only server were retired when they did, and the new ones are writable.
    READ_ONLY.store(false, Ordering::SeqCst);
    eventually(Duration::from_secs(30), "readyz ready again", || async { readyz(&http, &node.base).await == (200, "ready".to_owned()) }).await;
    eventually(Duration::from_secs(30), "a device being served again", || async { idle(&http, &node.base, &id, &devices[10]).await.0 == 200 }).await;
    let m = scrape(&http, &node.base).await;
    assert_eq!(metric(&m, "fleetcore_db_writable"), Some(1.0), "{m}");
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_that_met_a_read_only_server_is_closed_and_never_returned_to_the_pool() {
    let _serial = SERIAL.lock().await;
    let url = database_url();
    READ_ONLY.store(false, Ordering::SeqCst);
    let pool = flaky_pool(&url).await;
    fleetcore::migrate(&pool).await.unwrap();

    // One connection of the pool becomes read-only, as if its server had been demoted under it.
    let mut c = pool.acquire().await.unwrap();
    let old_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *c).await.unwrap();
    c.execute("SET default_transaction_read_only = on").await.unwrap();
    let refused: fc_app::AppError = fc_store::desired::next_epoch(&mut c).await.map(|_| ()).map_err(fc_app::AppError::from).unwrap_err();
    assert!(matches!(refused, fc_app::AppError::Unavailable(_)), "a write refused by a read-only server is unavailable, not internal: {refused:?}");
    drop(c);

    // It is not handed out again, however often the pool is used.
    for _ in 0..30 {
        let mut c = pool.acquire().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *c).await.unwrap();
        assert_ne!(pid, old_pid, "the connection that was refused a write came back from the pool");
        let ro: String = sqlx::query_scalar("SHOW transaction_read_only").fetch_one(&mut *c).await.unwrap();
        assert_eq!(ro, "off");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // And the replacement writes.
    assert!(fc_store::desired::next_epoch(&mut pool.acquire().await.unwrap()).await.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_engine_comes_back_by_itself_after_the_database_is_unreachable() {
    let _serial = SERIAL.lock().await;
    let url = database_url();
    READ_ONLY.store(false, Ordering::SeqCst);
    let admin = admin_pool(&url).await;
    fleetcore::migrate(&admin).await.unwrap();
    use_header_certificates(&url).await;
    let id = identity();
    let devices = udids("down", 6);
    enroll(&admin, &id, &devices).await;
    let proxy = Proxy::start(&host_port(&url)).await;
    let via = proxy.via(&url);
    let pool = fleetcore::connect(&db_for(&via)).await.unwrap();
    let node = start_node(pool, &via).await;
    let http = http_client();
    assert_eq!(readyz(&http, &node.base).await.0, 200);
    assert_eq!(idle(&http, &node.base, &id, &devices[0]).await.0, 200);
    let reconnects_before = node.running.app.listener_status().reconnects;

    // The database is gone: every connection closed, none accepted.
    proxy.cut();
    eventually(Duration::from_secs(40), "readyz noticing", || async { readyz(&http, &node.base).await.0 == 503 }).await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(readyz(&http, &node.base).await, (503, "database unavailable".to_owned()));
    // Devices are told to come back later, not refused for good, and not an error.
    for d in &devices[1..4] {
        let (status, r) = idle(&http, &node.base, &id, d).await;
        assert_eq!(status, 503, "{d}");
        assert!(retry_after_ok(r), "Retry-After {r:?}");
    }
    let api = EnrollmentServiceClient::new(HttpClient::plaintext(), ClientConfig::new(node.base.parse().unwrap()).with_default_header("authorization", format!("Bearer {API_KEY}")));
    assert_eq!(api.get(GetEnrollmentRequest { id: devices[0].clone(), ..Default::default() }).await.unwrap_err().code, ErrorCode::Unavailable);
    assert!(!node.running.app.listener_status().connected);
    // The process does not need the database to say it is alive.
    assert_eq!(http.get(format!("{}/healthz", node.base)).send().await.unwrap().status().as_u16(), 200);

    // It is back. Nothing is restarted.
    proxy.point_at(&host_port(&url));
    eventually(Duration::from_secs(40), "readyz ready again", || async { readyz(&http, &node.base).await.0 == 200 }).await;
    assert!(node.running.app.listener_status().reconnects > reconnects_before, "the listener came back on its own");
    eventually(Duration::from_secs(20), "a device being served", || async { idle(&http, &node.base, &id, &devices[4]).await.0 == 200 }).await;
    // The workers are running again: the last-seen worker writes what the request just recorded.
    eventually(Duration::from_secs(20), "the last-seen worker writing", || async {
        sqlx::query_scalar::<_, bool>("SELECT last_seen_at IS NOT NULL FROM enrollments WHERE id = $1").bind(&devices[4]).fetch_one(&admin).await.unwrap_or(false)
    })
    .await;
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_consumer_with_a_cursor_from_another_history_is_told_and_receives_every_later_event() {
    let _serial = SERIAL.lock().await;
    let url = database_url();
    READ_ONLY.store(false, Ordering::SeqCst);
    let admin = admin_pool(&url).await;
    fleetcore::migrate(&admin).await.unwrap();
    let node = start_node(fleetcore::connect(&db_for(&url)).await.unwrap(), &url).await;
    let http = http_client();
    let tag = format!("feed{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let (shard, ids) = ids_in_one_shard(&tag, 12);

    // A consumer from the start sees what is written, each event stamped with the database's timeline.
    let mut c1 = Consumer::open(&node.base, shard, None);
    let first = write_events(&admin, &ids[0..2], 1).await;
    let got = c1.collect(Duration::from_secs(10), |g| events_of(g, &tag).len() >= 2).await;
    let Item::Event { timeline, .. } = events_of(&got, &tag)[0].clone() else { unreachable!() };
    assert!(timeline >= 1, "events carry the timeline they were read on");
    assert!(got.iter().all(|i| matches!(i, Item::Event { .. })), "an ordinary stream is never told it was rewound: {got:?}");
    let cursor = c1.cursor.expect("a cursor");
    assert_eq!((cursor.0, cursor.1 as i64), *first.last().unwrap());

    // A cursor past everything this database has committed (a promoted replica that was behind): told, once, in a batch
    // of its own, and every event written afterwards arrives; nothing from before is replayed or silently skipped past.
    let next_xid: i64 = sqlx::query_scalar("SELECT pg_snapshot_xmax(pg_current_snapshot())::text::bigint").fetch_one(&admin).await.unwrap();
    let ahead = (next_xid as u64 + 10_000_000, 9, timeline);
    let mut c2 = Consumer::open(&node.base, shard, Some(ahead));
    let got = c2.collect(Duration::from_secs(10), |g| g.iter().any(|i| matches!(i, Item::Rewound { .. }))).await;
    let Item::Rewound { reason, from, resume } = got.iter().find(|i| matches!(i, Item::Rewound { .. })).unwrap().clone() else { unreachable!() };
    assert_eq!(reason, "ahead_of_database");
    assert_eq!(from, ahead, "it says which cursor it could not trust");
    assert!(resume.0 < ahead.0 && resume.0 > 0 && resume.2 == timeline, "and where it resumes from: {resume:?}");
    assert!(events_of(&got, &tag).is_empty(), "the events from before are not replayed: the consumer resyncs");
    let later = write_events(&admin, &ids[2..5], 2).await;
    let got = c2.collect(Duration::from_secs(10), |g| events_of(g, &tag).len() >= 3).await;
    let seen: Vec<(u64, i64)> = events_of(&got, &tag).iter().map(|i| if let Item::Event { txid, seq, .. } = i { (*txid, *seq as i64) } else { unreachable!() }).collect();
    assert_eq!(seen, later, "every later event, in order");
    assert!(!got.iter().any(|i| matches!(i, Item::Rewound { .. })), "told once");

    // A cursor on a timeline this database has not reached: another database's history. Told too, as ahead of it. (A
    // cursor on an older timeline whose event is gone is tested on real clusters below: this database has no older one.)
    let behind_but_foreign = (first[0].0, first[0].1 as u64, timeline + 7);
    let mut c3 = Consumer::open(&node.base, shard, Some(behind_but_foreign));
    let got = c3.collect(Duration::from_secs(10), |g| g.iter().any(|i| matches!(i, Item::Rewound { .. }))).await;
    assert!(got.iter().any(|i| matches!(i, Item::Rewound { reason, .. } if reason == "ahead_of_database")), "{got:?}");
    let later2 = write_events(&admin, &ids[5..7], 3).await;
    let got = c3.collect(Duration::from_secs(10), |g| events_of(g, &tag).len() >= 2).await;
    assert_eq!(events_of(&got, &tag).len(), 2);
    assert_eq!(later2.len(), 2);

    // Cursors that are sound are not flagged: this timeline and an older client's that does not say (0).
    for t in [timeline, 0] {
        let mut c = Consumer::open(&node.base, shard, Some((cursor.0, cursor.1, t)));
        let got = c.collect(Duration::from_secs(10), |g| events_of(g, &tag).len() >= 5).await;
        assert!(!got.iter().any(|i| matches!(i, Item::Rewound { .. })), "timeline {t}: {got:?}");
        // From the cursor after the first two: everything written since, nothing missing.
        assert_eq!(events_of(&got, &tag).len(), 5, "timeline {t}");
    }

    let m = scrape(&http, &node.base).await;
    assert_eq!(metric(&m, "fleetcore_event_feed_rewinds_total{kind=\"ahead_of_database\"}"), Some(2.0), "{m}");
    assert_eq!(metric(&m, "fleetcore_event_feed_rewinds_total{kind=\"other_timeline\"}"), None, "{m}");
    assert_eq!(metric(&m, "fleetcore_db_timeline"), Some(f64::from(timeline)), "{m}");
    node.stop().await;
}

// ---------------------------------------------------------------------------------------------------------------
// Real clusters: lose the primary while the copy is behind, promote the copy, point the engine at it
// ---------------------------------------------------------------------------------------------------------------

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set: run this test with scripts/ha-tests.sh"))
}

fn pg(bin: &str, args: &[&str]) {
    let dir = env("FLEETCORE_HA_PGBIN");
    let out = std::process::Command::new(format!("{dir}/{bin}")).args(args).output().unwrap_or_else(|e| panic!("{bin}: {e}"));
    assert!(out.status.success(), "{bin} {args:?} failed: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs throwaway PostgreSQL clusters: run scripts/ha-tests.sh"]
async fn failing_over_to_a_stale_replica_rewinds_the_feed_and_the_engine_recovers_by_itself() {
    let _serial = SERIAL.lock().await;
    READ_ONLY.store(false, Ordering::SeqCst);
    let (dir, primary_url, copy_port) = (env("FLEETCORE_HA_DIR"), env("FLEETCORE_HA_PRIMARY_URL"), env("FLEETCORE_HA_COPY_PORT"));
    let (primary_port, outage) = (env("FLEETCORE_HA_PRIMARY_PORT"), env("FLEETCORE_HA_OUTAGE_SECONDS").parse::<u64>().unwrap());
    let copy_url = primary_url.replace(&format!(":{primary_port}/"), &format!(":{copy_port}/"));
    assert_ne!(copy_url, primary_url);

    // The primary, as the engine is pointed at it: through the endpoint, which later leads elsewhere.
    let proxy = Proxy::start(&host_port(&primary_url)).await;
    let via = proxy.via(&primary_url);
    let primary = admin_pool(&primary_url).await;
    fleetcore::migrate(&primary).await.unwrap();
    use_header_certificates(&primary_url).await;
    let id = identity();
    let devices = udids("fo", 4);
    enroll(&primary, &id, &devices).await;
    let node = start_node(fleetcore::connect(&db_for(&via)).await.unwrap(), &via).await;
    let http = http_client();
    let tag = format!("fo{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let (shard, ids) = ids_in_one_shard(&tag, 30);
    assert_eq!(idle(&http, &node.base, &id, &devices[0]).await.0, 200);

    // A consumer reads the feed live.
    let mut consumer = Consumer::open(&node.base, shard, None);
    let batch1 = write_events(&primary, &ids[0..5], 1).await;
    let got = consumer.collect(Duration::from_secs(15), |g| events_of(g, &tag).len() >= 5).await;
    assert_eq!(events_of(&got, &tag).len(), 5);
    let c1 = consumer.cursor.unwrap();
    assert_eq!((c1.0, c1.1 as i64), *batch1.last().unwrap());
    assert_eq!(c1.2, 1, "the first history is timeline 1");

    // A copy of the primary as it is now: the replica that will be behind when the primary is lost.
    let copy_dir = format!("{dir}/copy");
    pg("pg_basebackup", &["-h", "127.0.0.1", "-p", &primary_port, "-U", "postgres", "-D", &copy_dir, "-Fp", "-Xs", "-R"]);
    // It must not follow the primary any more (it is the stale one), so its source is removed; it stays a standby.
    std::fs::write(format!("{copy_dir}/postgresql.auto.conf"), "# no source: this copy is as far as it got\n").unwrap();
    let opts = format!("-p {copy_port} -c listen_addresses=127.0.0.1 -c unix_socket_directories={dir}");
    pg("pg_ctl", &["-D", &copy_dir, "-o", &opts, "-l", &format!("{dir}/copy.log"), "-w", "-t", "120", "start"]);

    // The primary goes on committing and the consumer sees it: this is what the copy will not have.
    let batch2 = write_events(&primary, &ids[5..10], 2).await;
    let got = consumer.collect(Duration::from_secs(15), |g| events_of(g, &tag).len() >= 5).await;
    assert_eq!(events_of(&got, &tag).len(), 5);
    let c2 = consumer.cursor.unwrap();
    assert_eq!((c2.0, c2.1 as i64), *batch2.last().unwrap());

    // The primary is lost, and stays unreachable for the outage the script asks for (60 s in the real run).
    proxy.cut();
    pg("pg_ctl", &["-D", &format!("{dir}/primary"), "-m", "immediate", "-w", "stop"]);
    eventually(Duration::from_secs(40), "readyz noticing the loss", || async { readyz(&http, &node.base).await.0 == 503 }).await;
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(outage) {
        let (status, r) = idle(&http, &node.base, &id, &devices[1]).await;
        assert_eq!(status, 503, "a device is told to wait while the database is gone");
        assert!(retry_after_ok(r));
        tokio::time::sleep(Duration::from_secs(5)).await;
    }

    // The stale copy is promoted and the endpoint is pointed at it.
    pg("pg_ctl", &["-D", &copy_dir, "-w", "promote"]);
    let copy = admin_pool(&copy_url).await;
    eventually(Duration::from_secs(30), "the copy accepting writes", || async { sqlx::query_scalar::<_, bool>("SELECT NOT pg_is_in_recovery()").fetch_one(&copy).await.unwrap_or(false) }).await;
    let timeline: i32 = sqlx::query_scalar("SELECT fc_timeline()").fetch_one(&copy).await.unwrap();
    assert_eq!(timeline, 2, "promotion starts a new timeline");
    proxy.point_at(&host_port(&copy_url));

    // The engine, never restarted, is ready again and serves devices.
    eventually(Duration::from_secs(60), "readyz ready on the other server", || async { readyz(&http, &node.base).await.0 == 200 }).await;
    eventually(Duration::from_secs(30), "a device being served by the other server", || async { idle(&http, &node.base, &id, &devices[2]).await.0 == 200 }).await;
    assert!(node.running.app.listener_status().reconnects >= 1);

    // The consumer is told. Its cursor is from the old history and ahead of the copy.
    let got = consumer.collect(Duration::from_secs(60), |g| g.iter().any(|i| matches!(i, Item::Rewound { .. }))).await;
    let Some(Item::Rewound { reason, from, resume }) = got.iter().find(|i| matches!(i, Item::Rewound { .. })).cloned() else { unreachable!() };
    assert_eq!(reason, "other_timeline", "the cursor is on timeline 1 and its event is not in the promoted copy");
    assert_eq!(from, c2, "it names the cursor it could not trust");
    assert_eq!(resume.2, 1, "and it resumes after the last event the copy has before it, which is of the old timeline");
    assert!((resume.0, resume.1) >= (c1.0, c1.1) && (resume.0, resume.1) < (c2.0, c2.1), "{resume:?} between {c1:?} and {c2:?}");

    // Everything committed afterwards arrives, though the new history reuses transaction numbers the old cursor is past
    // (they sort after the old history, whatever their numbers).
    let batch3 = write_events(&copy, &ids[10..15], 3).await;
    assert!(
        batch3.iter().any(|(t, s)| (*t, *s as u64) <= (c2.0, c2.1)),
        "the new history must have reused positions the consumer's old cursor is past, or this test shows nothing: {batch3:?} vs {c2:?}"
    );
    let got = consumer.collect(Duration::from_secs(30), |g| events_of(g, &tag).len() >= 5).await;
    let seen: Vec<(u64, i64)> = events_of(&got, &tag).iter().map(|i| if let Item::Event { txid, seq, timeline, .. } = i { assert_eq!(*timeline, 2); (*txid, *seq as i64) } else { unreachable!() }).collect();
    assert_eq!(seen, batch3, "every event after the rewind, in order, none skipped");

    // A consumer that comes back later with the old cursor, after transaction ids have caught up with it, is told too:
    // by the number alone the cursor would look valid, which is the case the timeline exists for.
    loop {
        let next: i64 = sqlx::query_scalar("SELECT pg_snapshot_xmax(pg_current_snapshot())::text::bigint").fetch_one(&copy).await.unwrap();
        if next as u64 > c2.0 + 5 {
            break;
        }
        for _ in 0..500 {
            sqlx::query("SELECT pg_current_xact_id()").execute(&copy).await.unwrap();
        }
    }
    let mut late = Consumer::open(&node.base, shard, Some(c2));
    let got = late.collect(Duration::from_secs(30), |g| g.iter().any(|i| matches!(i, Item::Rewound { .. }))).await;
    assert!(got.iter().any(|i| matches!(i, Item::Rewound { reason, .. } if reason == "other_timeline")), "{got:?}");

    let m = scrape(&http, &node.base).await;
    assert!(metric(&m, "fleetcore_event_feed_rewinds_total{kind=\"ahead_of_database\"}").unwrap_or(0.0) + metric(&m, "fleetcore_event_feed_rewinds_total{kind=\"other_timeline\"}").unwrap_or(0.0) >= 2.0, "{m}");
    assert_eq!(metric(&m, "fleetcore_db_timeline"), Some(2.0), "{m}");
    // The workers came back on the new server too: a request's last-seen time is written.
    eventually(Duration::from_secs(20), "the last-seen worker writing on the new server", || async {
        sqlx::query_scalar::<_, bool>("SELECT last_seen_at IS NOT NULL FROM enrollments WHERE id = $1").bind(&devices[2]).fetch_one(&copy).await.unwrap_or(false)
    })
    .await;
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs throwaway PostgreSQL clusters: run scripts/ha-tests.sh"]
async fn an_engine_whose_connections_are_on_a_real_standby_is_not_ready_never_answers_500_and_recovers_when_it_is_promoted() {
    let _serial = SERIAL.lock().await;
    READ_ONLY.store(false, Ordering::SeqCst);
    let (dir, standby_port, primary_port) = (env("FLEETCORE_HA_DIR"), env("FLEETCORE_HA_STANDBY_PORT"), env("FLEETCORE_HA_PRIMARY2_PORT"));
    let (primary, standby) = (format!("{dir}/primary2"), format!("{dir}/standby2"));
    let opts = |port: &str| format!("-p {port} -c listen_addresses=127.0.0.1 -c unix_socket_directories={dir}");

    // A primary of its own, with the schema, a device and the authority already in it.
    pg("initdb", &["-D", &primary, "-U", "postgres", "-A", "trust", "--no-sync"]);
    pg("pg_ctl", &["-D", &primary, "-o", &opts(&primary_port), "-l", &format!("{dir}/primary2.log"), "-w", "-t", "120", "start"]);
    let mut admin = PgConnection::connect(&format!("postgres://postgres@127.0.0.1:{primary_port}/postgres")).await.unwrap();
    sqlx::query("CREATE DATABASE fleetcore_ha_b").execute(&mut admin).await.unwrap();
    let primary_url = format!("postgres://postgres@127.0.0.1:{primary_port}/fleetcore_ha_b");
    let standby_url = primary_url.replace(&format!(":{primary_port}/"), &format!(":{standby_port}/"));
    let pool = admin_pool(&primary_url).await;
    fleetcore::migrate(&pool).await.unwrap();
    use_header_certificates(&primary_url).await;
    let id = identity();
    let devices = udids("sb", 6);
    enroll(&pool, &id, &devices).await;
    start_node(fleetcore::connect(&db_for(&primary_url)).await.unwrap(), &primary_url).await.stop().await;

    // A standby that follows nothing: a real server in recovery, which is what a demoted primary is.
    pg("pg_basebackup", &["-h", "127.0.0.1", "-p", &primary_port, "-U", "postgres", "-D", &standby, "-Fp", "-Xs", "-R"]);
    std::fs::write(format!("{standby}/postgresql.auto.conf"), "# no source\n").unwrap();
    pg("pg_ctl", &["-D", &primary, "-m", "immediate", "-w", "stop"]);
    pg("pg_ctl", &["-D", &standby, "-o", &opts(&standby_port), "-l", &format!("{dir}/standby2.log"), "-w", "-t", "120", "start"]);

    // The engine's connections are all on the standby.
    let proxy = Proxy::start(&host_port(&standby_url)).await;
    let via = proxy.via(&standby_url);
    let node = start_node_as(fleetcore::connect(&db_for(&via)).await.unwrap(), &via, false).await;
    let http = http_client();
    eventually(Duration::from_secs(20), "readyz saying the database is read-only", || async { readyz(&http, &node.base).await == (503, "database is read-only".to_owned()) }).await;
    for d in &devices[..4] {
        let (status, r) = idle(&http, &node.base, &id, d).await;
        assert_eq!(status, 503, "a device that reports to a server that cannot write is told to wait, not refused or errored");
        assert!(retry_after_ok(r), "Retry-After {r:?}");
    }
    // The management API: every write is UNAVAILABLE, never INTERNAL.
    let api = SettingsServiceClient::new(HttpClient::plaintext(), ClientConfig::new(node.base.parse().unwrap()).with_default_header("authorization", format!("Bearer {API_KEY}")));
    for _ in 0..10 {
        let err = api.update(UpdateSettingsRequest { changes: vec![SettingChange { key: "metrics.sample_seconds".into(), value_json: "20".into(), ..Default::default() }], ..Default::default() }).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::Unavailable);
    }
    let m = scrape(&http, &node.base).await;
    assert!(metric(&m, "fleetcore_db_faults_total{kind=\"read_only\"}").is_some_and(|v| v >= 1.0), "{m}");
    assert_eq!(metric(&m, "fleetcore_db_writable"), Some(0.0), "{m}");
    assert_eq!(metric(&m, "fleetcore_listener_connected"), Some(0.0), "LISTEN needs a primary: {m}");

    // Promoted: no restart, and nothing is left attached to the server that could not write.
    pg("pg_ctl", &["-D", &standby, "-w", "promote"]);
    eventually(Duration::from_secs(60), "readyz ready again", || async { readyz(&http, &node.base).await == (200, "ready".to_owned()) }).await;
    assert!(node.running.app.listener_status().connected);
    eventually(Duration::from_secs(30), "a device being served", || async { idle(&http, &node.base, &id, &devices[4]).await.0 == 200 }).await;
    api.update(UpdateSettingsRequest { changes: vec![SettingChange { key: "metrics.sample_seconds".into(), value_json: "20".into(), ..Default::default() }], ..Default::default() }).await.unwrap();
    node.stop().await;
    pg("pg_ctl", &["-D", &standby, "-m", "immediate", "-w", "stop"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs throwaway PostgreSQL clusters: run scripts/ha-tests.sh"]
async fn promoting_a_replicating_standby_costs_no_consumer_an_event_that_exists_and_stamps_the_new_timeline_at_once() {
    let _serial = SERIAL.lock().await;
    READ_ONLY.store(false, Ordering::SeqCst);
    let (dir, primary_port, standby_port) = (env("FLEETCORE_HA_DIR"), env("FLEETCORE_HA_PRIMARY3_PORT"), env("FLEETCORE_HA_STANDBY3_PORT"));
    let (primary_dir, standby_dir) = (format!("{dir}/primary3"), format!("{dir}/standby3"));
    let opts = |port: &str| format!("-p {port} -c listen_addresses=127.0.0.1 -c unix_socket_directories={dir}");

    // A primary with the schema, and a standby that really replicates from it.
    pg("initdb", &["-D", &primary_dir, "-U", "postgres", "-A", "trust", "--no-sync"]);
    pg("pg_ctl", &["-D", &primary_dir, "-o", &opts(&primary_port), "-l", &format!("{dir}/primary3.log"), "-w", "-t", "120", "start"]);
    let mut admin = PgConnection::connect(&format!("postgres://postgres@127.0.0.1:{primary_port}/postgres")).await.unwrap();
    sqlx::query("CREATE DATABASE fleetcore_ha_c").execute(&mut admin).await.unwrap();
    let primary_url = format!("postgres://postgres@127.0.0.1:{primary_port}/fleetcore_ha_c");
    let standby_url = primary_url.replace(&format!(":{primary_port}/"), &format!(":{standby_port}/"));
    let primary = admin_pool(&primary_url).await;
    fleetcore::migrate(&primary).await.unwrap();
    pg("pg_basebackup", &["-h", "127.0.0.1", "-p", &primary_port, "-U", "postgres", "-D", &standby_dir, "-Fp", "-Xs", "-R"]);
    pg("pg_ctl", &["-D", &standby_dir, "-o", &opts(&standby_port), "-l", &format!("{dir}/standby3.log"), "-w", "-t", "120", "start"]);
    let standby = admin_pool(&standby_url).await;
    let replicated = |lsn: String| {
        let standby = standby.clone();
        async move { sqlx::query_scalar::<_, bool>("SELECT pg_last_wal_replay_lsn() >= $1::text::pg_lsn").bind(lsn).fetch_one(&standby).await.unwrap_or(false) }
    };

    let proxy = Proxy::start(&host_port(&primary_url)).await;
    let via = proxy.via(&primary_url);
    let node = start_node(fleetcore::connect(&db_for(&via)).await.unwrap(), &via).await;
    let http = http_client();
    let tag = format!("pr{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let (shard, ids) = ids_in_one_shard(&tag, 40);
    let t = |w: &[(u64, i64)], timeline: u32| w.iter().map(|(a, b)| (timeline, *a, *b as u64)).collect::<Vec<_>>();

    // A consumer reads batch 1 and stops there: its cursor is the last event of it.
    let batch1 = write_events(&primary, &ids[0..5], 1).await;
    let mut reader = Consumer::open(&node.base, shard, None);
    reader.collect(Duration::from_secs(15), |g| events_of(g, &tag).len() >= 5).await;
    let cursor_a = reader.cursor.unwrap();
    assert_eq!((cursor_a.0, cursor_a.1 as i64, cursor_a.2), (batch1.last().unwrap().0, batch1.last().unwrap().1, 1));
    drop(reader);

    // More is committed and replicated.
    let batch2 = write_events(&primary, &ids[5..10], 2).await;
    let lsn: String = sqlx::query_scalar("SELECT pg_current_wal_lsn()::text").fetch_one(&primary).await.unwrap();
    eventually(Duration::from_secs(30), "the standby replaying batch 2", || replicated(lsn.clone())).await;

    // Then the standby stops following (it keeps what it has), and the primary commits a batch the standby never gets:
    // what a consumer reading live has seen and a promotion will lose.
    sqlx::query("ALTER SYSTEM SET primary_conninfo = ''").execute(&standby).await.unwrap();
    sqlx::query("SELECT pg_reload_conf()").execute(&standby).await.unwrap();
    eventually(Duration::from_secs(30), "the standby's WAL receiver stopping", || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM pg_stat_wal_receiver").fetch_one(&standby).await.map(|n| n == 0).unwrap_or(false)
    })
    .await;
    let lost = write_events(&primary, &ids[10..14], 9).await;
    let cursor_b = (lost.last().unwrap().0, lost.last().unwrap().1 as u64, 1u32);

    // The primary is lost and the standby promoted. The first event committed after the promotion returns carries the new
    // timeline, though no checkpoint has necessarily happened yet.
    proxy.cut();
    pg("pg_ctl", &["-D", &primary_dir, "-m", "immediate", "-w", "stop"]);
    pg("pg_ctl", &["-D", &standby_dir, "-w", "promote"]);
    let promoted = Instant::now();
    let mut c = PgConnection::connect(&standby_url).await.unwrap();
    let first_new = ev::append(&mut c, &Event { kind: EventKind::Idle, enrollment_id: EnrollmentId(ids[14].clone()), payload: serde_json::json!({ "n": 3 }), raw: None }).await.unwrap();
    let (stamped, now_tl, checkpoint_tl): (i32, i32, i32) =
        sqlx::query_as("SELECT (SELECT timeline FROM events WHERE seq = $1), fc_timeline(), (SELECT timeline_id FROM pg_control_checkpoint())").bind(first_new.1).fetch_one(&mut c).await.unwrap();
    eprintln!("first event after the promotion, {:?} later: stamped timeline {stamped}; fc_timeline() {now_tl}; the last checkpoint's timeline {checkpoint_tl}", promoted.elapsed());
    assert_eq!((stamped, now_tl), (2, 2), "the new timeline is exact at once");
    let rest = write_events(&standby, &ids[15..19], 3).await;
    let batch3: Vec<(u64, i64)> = std::iter::once(first_new).chain(rest).collect();
    proxy.point_at(&host_port(&standby_url));
    eventually(Duration::from_secs(60), "readyz ready on the promoted standby", || async { readyz(&http, &node.base).await.0 == 200 }).await;

    // Consumer A's cursor (end of batch 1) exists on the promoted database: it is told nothing, and gets everything after
    // it that exists, in order, once: batch 2 of the old timeline, then the new timeline's events (not the lost batch).
    let mut a = Consumer::open(&node.base, shard, Some(cursor_a));
    let got = a.collect(Duration::from_secs(30), |g| events_of(g, &tag).len() >= 10).await;
    let seen: Vec<(u32, u64, u64)> = events_of(&got, &tag).iter().map(|i| if let Item::Event { txid, seq, timeline, .. } = i { (*timeline, *txid, *seq) } else { unreachable!() }).collect();
    let want: Vec<(u32, u64, u64)> = t(&batch2, 1).into_iter().chain(t(&batch3, 2)).collect();
    assert_eq!(seen, want, "every event that exists after the cursor, once, in the feed's order");
    // Nothing more comes, and no notice.
    while let Ok(Some(Msg::Batch { items, .. })) = tokio::time::timeout(Duration::from_secs(3), a.rx.recv()).await {
        assert!(items.iter().all(|i| matches!(i, Item::Event { who, .. } if !who.starts_with(&tag))), "no repeat and no notice: {items:?}");
    }

    // Consumer B had seen the lost batch: told once, it resumes after the last event the database has before its cursor
    // (the end of batch 2), and then gets the new timeline's events.
    let mut b = Consumer::open(&node.base, shard, Some(cursor_b));
    let got = b.collect(Duration::from_secs(30), |g| events_of(g, &tag).len() >= 5).await;
    let notices: Vec<_> = got.iter().filter(|i| matches!(i, Item::Rewound { .. })).collect();
    assert_eq!(notices.len(), 1, "{got:?}");
    let Item::Rewound { reason, from, resume } = notices[0].clone() else { unreachable!() };
    assert_eq!((reason.as_str(), from), ("other_timeline", cursor_b));
    assert_eq!((resume.2, resume.0, resume.1 as i64), (1, batch2.last().unwrap().0, batch2.last().unwrap().1), "after the last event it has before the lost ones");
    let seen: Vec<(u32, u64, u64)> = events_of(&got, &tag).iter().map(|i| if let Item::Event { txid, seq, timeline, .. } = i { (*timeline, *txid, *seq) } else { unreachable!() }).collect();
    assert_eq!(seen, t(&batch3, 2));

    let m = scrape(&http, &node.base).await;
    assert_eq!(metric(&m, "fleetcore_event_feed_rewinds_total{kind=\"other_timeline\"}"), Some(1.0), "only consumer B was told: {m}");
    assert_eq!(metric(&m, "fleetcore_db_timeline"), Some(2.0), "{m}");
    node.stop().await;
    pg("pg_ctl", &["-D", &standby_dir, "-m", "immediate", "-w", "stop"]);
}
