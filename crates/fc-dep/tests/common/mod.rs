//! A mock Apple (axum on 127.0.0.1) that verifies OAuth signatures for real, shared by the integration tests.
#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, Response};
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use fc_dep::{Clock, DepClient, DepConfig, DepError, RateLimit, RetryPolicy, ServerToken, Sleep};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha1::Sha1;

pub const CK: &str = "CK-secret-key";
pub const CS: &str = "CS-secret/value+=";
pub const AT: &str = "AT-secret token";
pub const AS: &str = "AS-secret&value~";
pub const JSON_TYPE: &str = "application/json;charset=UTF8";
/// The protocol version the client sends by default; the mock insists on it.
pub const PROTOCOL: &str = "10";

// ---------------------------------------------------------------------------------------------------------------
// The mock
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Rec {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: HashMap<String, String>,
    pub body: String,
}

/// A scripted answer for the next API request (one with a valid session).
pub struct Forced {
    pub status: u16,
    pub body: String,
    pub headers: Vec<(String, String)>,
    /// Held back this long (real time) before answering: a way to make the client time out.
    pub delay: Duration,
}

pub struct Inner {
    pub secrets: [&'static str; 4],
    pub requests: Vec<Rec>,
    pub sessions_issued: u32,
    pub sig_failures: u32,
    pub nonces: HashSet<String>,
    pub valid: HashSet<String>,
    pub forced: VecDeque<Forced>,
    pub rotate_next: Option<String>,
    pub reject_all: Option<u16>,
    pub forbidden_style: bool,
    pub delay: Duration,
    pub in_flight: usize,
    pub peak: usize,
    pub log: Vec<Value>,
    pub snapshot_len: usize,
    pub profiles: BTreeMap<String, Value>,
    /// How far an OAuth timestamp may be from this machine's time before `/session` refuses it.
    pub ts_tolerance_secs: u64,
    /// Methods the assign endpoint answers; others get 405.
    pub assign_methods: Vec<&'static str>,
    /// Serial to the number of assign calls that still answer `THROTTLED` for it.
    pub throttle: HashMap<String, u32>,
    pub retry_after_seconds: Option<u64>,
    /// Sent instead of the generated `/session` answer, with the session token it names made valid.
    pub session_body: Option<(String, String)>,
    /// `/session` answers this status and body instead of checking the signature.
    pub session_refusal: Option<(u16, String)>,
}

pub struct Mock {
    pub addr: SocketAddr,
    pub st: Arc<Mutex<Inner>>,
}

impl Mock {
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
    pub fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        f(&mut self.st.lock().unwrap())
    }
    pub fn requests(&self) -> Vec<Rec> {
        self.with(|i| i.requests.clone())
    }
    pub fn api_requests(&self) -> Vec<Rec> {
        self.requests().into_iter().filter(|r| r.path != "/session").collect()
    }
    pub fn sessions(&self) -> u32 {
        self.with(|i| i.sessions_issued)
    }
    pub fn expire_sessions(&self) {
        self.with(|i| i.valid.clear());
    }
    pub fn force(&self, status: u16, body: &str, headers: Vec<(&str, &str)>) {
        self.force_after(status, body, headers, Duration::ZERO);
    }
    pub fn force_after(&self, status: u16, body: &str, headers: Vec<(&str, &str)>, delay: Duration) {
        let headers = headers.into_iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
        self.with(|i| i.forced.push_back(Forced { status, body: body.to_owned(), headers, delay }));
    }
    pub fn push_change(&self, serial: &str, op: &str) {
        self.with(|i| {
            let n = i.log.len();
            i.log.push(device(serial, n, Some(op)));
        });
    }
    /// Appends a device record exactly as given (to serve malformed ones).
    pub fn push_raw(&self, v: Value) {
        self.with(|i| {
            i.log.push(v);
            i.snapshot_len = i.log.len();
        });
    }
}

pub fn device(serial: &str, n: usize, op: Option<&str>) -> Value {
    let mut d = json!({
        "serial_number": serial, "model": "MacBook Air", "description": format!("MacBook Air {n}"), "color": "SILVER",
        "os": "OSX", "device_family": "Mac", "profile_status": "empty",
        "device_assigned_date": "2026-01-01T00:00:00Z", "device_assigned_by": "admin@example.com",
        "apple_added_this_later": {"x": n}
    });
    if let Some(op) = op {
        d["op_type"] = json!(op);
        d["op_date"] = json!("2026-02-01T00:00:00Z");
    }
    d
}

fn enc(s: &str) -> String {
    let mut o = String::new();
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

fn dec(s: &str) -> String {
    let b = s.as_bytes();
    let mut o = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            o.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            o.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(o).unwrap()
}

/// Verifies the OAuth 1.0a header of a `/session` request by recomputing HMAC-SHA1 from the secrets, independently of
/// the crate's own signing code. The realm is checked and left out of the signature, as RFC 5849 says.
fn verify_oauth(i: &mut Inner, r: &Rec) -> Result<(), String> {
    let h = r.headers.get("authorization").ok_or("no Authorization header")?;
    let rest = h.strip_prefix("OAuth ").ok_or("not OAuth")?;
    let mut p = BTreeMap::new();
    for part in rest.split(", ") {
        let (k, v) = part.split_once('=').ok_or("bad parameter")?;
        p.insert(k.to_owned(), dec(v.trim_matches('"')));
    }
    if p.remove("realm").as_deref() != Some("ADM") {
        return Err("realm must be ADM".into());
    }
    let sig = p.remove("oauth_signature").ok_or("no signature")?;
    if r.method != "GET" {
        return Err("session must be GET".into());
    }
    if p.get("oauth_signature_method").map(String::as_str) != Some("HMAC-SHA1") || p.get("oauth_version").map(String::as_str) != Some("1.0") {
        return Err("method or version".into());
    }
    if p.get("oauth_consumer_key").map(String::as_str) != Some(i.secrets[0]) || p.get("oauth_token").map(String::as_str) != Some(i.secrets[2]) {
        return Err("unknown key or token".into());
    }
    let ts: u64 = p.get("oauth_timestamp").and_then(|t| t.parse().ok()).ok_or("timestamp")?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    if now.abs_diff(ts) > i.ts_tolerance_secs {
        return Err("timestamp out of range".into());
    }
    let nonce = p.get("oauth_nonce").ok_or("nonce")?.clone();
    if nonce.is_empty() || !i.nonces.insert(nonce) {
        return Err("nonce reused".into());
    }
    let mut pairs: Vec<String> = p.iter().map(|(k, v)| format!("{}={}", enc(k), enc(v))).collect();
    if !r.query.is_empty() {
        return Err("session takes no query".into());
    }
    pairs.sort();
    let url = format!("http://{}{}", r.headers["host"], r.path);
    let base = format!("GET&{}&{}", enc(&url), enc(&pairs.join("&")));
    let key = format!("{}&{}", enc(i.secrets[1]), enc(i.secrets[3]));
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key.as_bytes()).unwrap();
    mac.update(base.as_bytes());
    let want = STANDARD.encode(mac.finalize().into_bytes());
    if want == sig {
        Ok(())
    } else {
        Err("signature mismatch".into())
    }
}

type Reply = (u16, Vec<(String, String)>, String);

fn reply(status: u16, body: impl Into<String>) -> Reply {
    (status, vec![], body.into())
}

/// What every request must carry, as Apple's pages say: a User-Agent (`USER_AGENT_MISSING`) and the protocol version.
fn check_common(r: &Rec) -> Option<Reply> {
    if r.headers.get("user-agent").is_none_or(|u| u.is_empty()) {
        return Some(reply(400, "USER_AGENT_MISSING"));
    }
    if r.headers.get("x-server-protocol-version").map(String::as_str) != Some(PROTOCOL) {
        return Some(reply(400, "BAD_PROTOCOL"));
    }
    None
}

fn respond(i: &mut Inner, r: &Rec, forced: Option<Forced>) -> Reply {
    if r.path == "/session" {
        if let Some(bad) = check_common(r) {
            return bad;
        }
        if let Some((status, body)) = i.session_refusal.clone() {
            return reply(status, body);
        }
        return match verify_oauth(i, r) {
            Ok(()) => {
                i.sessions_issued += 1;
                if let Some((token, body)) = i.session_body.clone() {
                    i.valid.insert(token);
                    return reply(200, body);
                }
                let t = format!("sess-{}", i.sessions_issued);
                i.valid.insert(t.clone());
                reply(200, json!({"auth_session_token": t}).to_string())
            }
            Err(e) => {
                i.sig_failures += 1;
                reply(401, e)
            }
        };
    }
    let sess = r.headers.get("x-adm-auth-session").cloned().unwrap_or_default();
    if let Some(status) = i.reject_all {
        return reply(status, if status == 403 { "FORBIDDEN" } else { "" });
    }
    if !i.valid.contains(&sess) {
        return if i.forbidden_style { reply(403, "FORBIDDEN") } else { reply(401, "") };
    }
    if let Some(bad) = check_common(r) {
        return bad;
    }
    if let Some(f) = forced {
        return (f.status, f.headers, f.body);
    }
    let mut out = route(i, r);
    if let Some(new) = i.rotate_next.take() {
        i.valid.remove(&sess);
        i.valid.insert(new.clone());
        out.1.push(("X-ADM-Auth-Session".into(), new));
    }
    out
}

fn route(i: &mut Inner, r: &Rec) -> Reply {
    let body: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
    match (r.method.as_str(), r.path.as_str()) {
        ("GET", "/account") => reply(200, json!({"server_name": "Fleet", "server_uuid": "u-1", "org_name": "Acme", "org_version": "v2", "urls": [{"uri": "/account", "http_method": ["GET"]}], "added_by_apple": true}).to_string()),
        ("POST", "/server/devices") | ("POST", "/devices/sync") => {
            let is_sync = r.path == "/devices/sync";
            if r.headers.get("content-type").map(String::as_str) != Some(JSON_TYPE) {
                return reply(400, "BAD_CONTENT_TYPE");
            }
            let cursor = body.get("cursor").and_then(Value::as_str);
            if is_sync && cursor.is_none() {
                return reply(400, "CURSOR_REQUIRED");
            }
            let offset = match cursor {
                None => 0,
                Some("expired") => return reply(400, if is_sync { "EXPIRED_CURSOR" } else { "INVALID_CURSOR" }),
                Some(c) => match c.strip_prefix('c').and_then(|n| n.parse::<usize>().ok()) {
                    Some(n) if n <= i.log.len() => n,
                    _ => return reply(400, "\"INVALID_CURSOR\""),
                },
            };
            if !is_sync && offset >= i.snapshot_len && cursor.is_some() {
                return reply(400, "EXHAUSTED_CURSOR");
            }
            let limit = body.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            let end_all = if is_sync { i.log.len() } else { i.snapshot_len };
            let end = (offset + limit).min(end_all);
            let mut devices: Vec<Value> = i.log[offset..end.max(offset)].to_vec();
            if !is_sync {
                for d in &mut devices {
                    if let Some(o) = d.as_object_mut() {
                        o.remove("op_type");
                        o.remove("op_date");
                    }
                }
            }
            reply(200, json!({"cursor": format!("c{end}"), "devices": devices, "fetched_until": "2026-02-02T00:00:00Z", "more_to_follow": end < end_all, "apple_page_extra": 1}).to_string())
        }
        ("POST", "/devices") => {
            let mut m = serde_json::Map::new();
            for s in body["devices"].as_array().unwrap() {
                let s = s.as_str().unwrap();
                m.insert(s.to_owned(), if s.starts_with("BAD") { json!({"response_status": "NOT_ACCESSIBLE"}) } else { device(s, 0, None) });
            }
            reply(200, json!({"devices": m}).to_string())
        }
        ("POST", "/profile") => {
            let uuid = format!("PROFILE-{}", i.profiles.len() + 1);
            let mut p = body.clone();
            p["profile_uuid"] = json!(uuid);
            i.profiles.insert(uuid.clone(), p);
            reply(200, json!({"profile_uuid": uuid, "devices": {}}).to_string())
        }
        (m @ ("PUT" | "POST" | "DELETE"), "/profile/devices") => {
            if m != "DELETE" && !i.assign_methods.contains(&m) {
                return reply(405, "");
            }
            let mut res = serde_json::Map::new();
            let mut throttled = false;
            for s in body["devices"].as_array().unwrap() {
                let s = s.as_str().unwrap();
                let status = match i.throttle.get_mut(s) {
                    Some(n) if m != "DELETE" && *n > 0 => {
                        *n -= 1;
                        throttled = true;
                        "THROTTLED"
                    }
                    _ if s.starts_with("BAD") => "NOT_ACCESSIBLE",
                    _ => "SUCCESS",
                };
                res.insert(s.to_owned(), json!(status));
            }
            let mut out = json!({"devices": res});
            if m != "DELETE" {
                out["profile_uuid"] = body["profile_uuid"].clone();
                if let (true, Some(s)) = (throttled, i.retry_after_seconds) {
                    out["retry_after_seconds"] = json!(s);
                }
            }
            reply(200, out.to_string())
        }
        ("GET", "/profile") => {
            let uuid = r.query.strip_prefix("profile_uuid=").unwrap_or("");
            match i.profiles.get(uuid) {
                Some(p) => reply(200, p.to_string()),
                None => reply(400, "NOT_FOUND"),
            }
        }
        _ => reply(404, "NO_ROUTE"),
    }
}

async fn handle(State(st): State<Arc<Mutex<Inner>>>, req: Request<Body>) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, 8 << 20).await.unwrap();
    let rec = Rec {
        method: parts.method.to_string(),
        path: parts.uri.path().to_owned(),
        query: parts.uri.query().unwrap_or("").to_owned(),
        headers: parts.headers.iter().map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_owned())).collect(),
        body: String::from_utf8_lossy(&bytes).into_owned(),
    };
    // A scripted answer is claimed when the request arrives, so one held back (to provoke a timeout) cannot be taken by
    // the request the client sends next.
    let (delay, forced) = {
        let mut i = st.lock().unwrap();
        i.requests.push(rec.clone());
        i.in_flight += 1;
        i.peak = i.peak.max(i.in_flight);
        let session_ok = rec.path != "/session" && i.reject_all.is_none() && i.valid.contains(rec.headers.get("x-adm-auth-session").map(String::as_str).unwrap_or(""));
        let forced = if session_ok { i.forced.pop_front() } else { None };
        (forced.as_ref().map_or(i.delay, |f| f.delay.max(i.delay)), forced)
    };
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    let (status, headers, body) = {
        let mut i = st.lock().unwrap();
        i.in_flight -= 1;
        respond(&mut i, &rec, forced)
    };
    let mut b = Response::builder().status(status);
    for (k, v) in headers {
        b = b.header(k, v);
    }
    b.body(Body::from(body)).unwrap()
}

pub async fn mock_with(secrets: [&'static str; 4]) -> Mock {
    let log: Vec<Value> = (0..5).map(|n| device(&format!("D{n}"), n, Some("added"))).collect();
    let st = Arc::new(Mutex::new(Inner {
        secrets,
        requests: vec![],
        sessions_issued: 0,
        sig_failures: 0,
        nonces: HashSet::new(),
        valid: HashSet::new(),
        forced: VecDeque::new(),
        rotate_next: None,
        reject_all: None,
        forbidden_style: false,
        delay: Duration::ZERO,
        in_flight: 0,
        peak: 0,
        snapshot_len: log.len(),
        log,
        profiles: BTreeMap::new(),
        ts_tolerance_secs: 300,
        assign_methods: vec!["POST", "PUT"],
        throttle: HashMap::new(),
        retry_after_seconds: None,
        session_body: None,
        session_refusal: None,
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().fallback(handle).with_state(st.clone());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Mock { addr, st }
}

pub async fn mock() -> Mock {
    mock_with([CK, CS, AT, AS]).await
}

// ---------------------------------------------------------------------------------------------------------------
// A clock the test controls
// ---------------------------------------------------------------------------------------------------------------

/// Sleeping advances a virtual clock instantly and is recorded, so a test sees every wait the client chose and spends none
/// of it. Wall-clock time (for `Retry-After` dates and OAuth timestamps) moves with the virtual clock.
#[derive(Debug)]
pub struct ManualClock {
    base: tokio::time::Instant,
    base_unix: SystemTime,
    elapsed: Mutex<Duration>,
    sleeps: Mutex<Vec<Duration>>,
    jitter: Mutex<f64>,
}

impl ManualClock {
    pub fn new() -> Arc<Self> {
        Arc::new(Self { base: tokio::time::Instant::now(), base_unix: SystemTime::now(), elapsed: Mutex::new(Duration::ZERO), sleeps: Mutex::new(vec![]), jitter: Mutex::new(1.0) })
    }
    pub fn set_jitter(&self, j: f64) {
        *self.jitter.lock().unwrap() = j;
    }
    /// Every sleep so far, in order.
    pub fn sleeps(&self) -> Vec<Duration> {
        self.sleeps.lock().unwrap().clone()
    }
    pub fn slept(&self) -> Duration {
        self.sleeps().iter().sum()
    }
    pub fn unix_now_for_tests(&self) -> SystemTime {
        self.unix_now()
    }
    pub fn elapsed(&self) -> Duration {
        *self.elapsed.lock().unwrap()
    }
}

impl Clock for ManualClock {
    fn now(&self) -> tokio::time::Instant {
        self.base + self.elapsed()
    }
    fn unix_now(&self) -> SystemTime {
        self.base_unix + self.elapsed()
    }
    fn sleep(&self, d: Duration) -> Sleep<'_> {
        self.sleeps.lock().unwrap().push(d);
        *self.elapsed.lock().unwrap() += d;
        Box::pin(tokio::task::yield_now())
    }
    fn random(&self) -> f64 {
        *self.jitter.lock().unwrap()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Clients
// ---------------------------------------------------------------------------------------------------------------

pub fn token_with(secret: &str) -> ServerToken {
    let j = json!({"consumer_key": CK, "consumer_secret": CS, "access_token": AT, "access_secret": secret, "access_token_expiry": "2030-01-01T00:00:00Z"});
    ServerToken::parse(j.to_string().as_bytes()).unwrap()
}

/// A client with no retries and no rate limiting, so a test sees each failure as Apple sent it.
pub fn client_with(m: &Mock, tweak: impl FnOnce(&mut DepConfig)) -> DepClient {
    let mut cfg = DepConfig { base_url: m.url(), retry: RetryPolicy::none(), rate_limit: RateLimit::unlimited(), ..DepConfig::default() };
    tweak(&mut cfg);
    DepClient::new(cfg, token_with(AS)).unwrap()
}

pub fn client(m: &Mock) -> DepClient {
    client_with(m, |_| {})
}

/// A client with the default retry policy and a [`ManualClock`] (no rate limiting unless the test sets it).
pub fn retrying_client(m: &Mock, clock: &Arc<ManualClock>, tweak: impl FnOnce(&mut DepConfig)) -> DepClient {
    client_with(m, |cfg| {
        cfg.retry = RetryPolicy::default();
        cfg.clock = clock.clone();
        tweak(cfg);
    })
}

pub fn assert_no_secrets(text: &str) {
    for s in [CS, AS, AT, CK] {
        assert!(!text.contains(s), "secret {s:?} leaked into: {text}");
    }
}

pub fn assert_error_is_clean(e: &DepError) {
    assert_no_secrets(&e.to_string());
    assert_no_secrets(&format!("{e:?}"));
}

pub fn serials(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("S{i}")).collect()
}
