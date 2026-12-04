//! The client against a mock Apple (axum on 127.0.0.1) that verifies OAuth signatures for real.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, Response};
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use fc_dep::sync::{RestartReason, Step};
use fc_dep::{sync_step, DepClient, DepConfig, DepError, Device, OpType, Phase, Profile, ServerToken, SyncPosition};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha1::Sha1;

const CK: &str = "CK-secret-key";
const CS: &str = "CS-secret/value+=";
const AT: &str = "AT-secret token";
const AS: &str = "AS-secret&value~";
const JSON_TYPE: &str = "application/json;charset=UTF8";

// ---------------------------------------------------------------------------------------------------------------
// The mock
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Rec {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    body: String,
}

struct Forced {
    status: u16,
    body: &'static str,
    headers: Vec<(&'static str, &'static str)>,
}

struct Inner {
    secrets: [&'static str; 4],
    requests: Vec<Rec>,
    sessions_issued: u32,
    sig_failures: u32,
    nonces: HashSet<String>,
    valid: HashSet<String>,
    forced: VecDeque<Forced>,
    rotate_next: Option<String>,
    reject_all: Option<u16>,
    forbidden_style: bool,
    delay: Duration,
    in_flight: usize,
    peak: usize,
    log: Vec<Value>,
    snapshot_len: usize,
    profiles: BTreeMap<String, Value>,
}

struct Mock {
    addr: SocketAddr,
    st: Arc<Mutex<Inner>>,
}

impl Mock {
    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
    fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        f(&mut self.st.lock().unwrap())
    }
    fn requests(&self) -> Vec<Rec> {
        self.with(|i| i.requests.clone())
    }
    fn api_requests(&self) -> Vec<Rec> {
        self.requests().into_iter().filter(|r| r.path != "/session").collect()
    }
    fn sessions(&self) -> u32 {
        self.with(|i| i.sessions_issued)
    }
    fn expire_sessions(&self) {
        self.with(|i| i.valid.clear());
    }
    fn force(&self, status: u16, body: &'static str, headers: Vec<(&'static str, &'static str)>) {
        self.with(|i| i.forced.push_back(Forced { status, body, headers }));
    }
    fn push_change(&self, serial: &str, op: &str) {
        self.with(|i| {
            let n = i.log.len();
            i.log.push(device(serial, n, Some(op)));
        });
    }
}

fn device(serial: &str, n: usize, op: Option<&str>) -> Value {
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
/// the crate's own signing code.
fn verify_oauth(i: &mut Inner, r: &Rec) -> Result<(), String> {
    let h = r.headers.get("authorization").ok_or("no Authorization header")?;
    let rest = h.strip_prefix("OAuth ").ok_or("not OAuth")?;
    let mut p = BTreeMap::new();
    for part in rest.split(", ") {
        let (k, v) = part.split_once('=').ok_or("bad parameter")?;
        p.insert(k.to_owned(), dec(v.trim_matches('"')));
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
    if now.abs_diff(ts) > 300 {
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

fn respond(i: &mut Inner, r: &Rec) -> Reply {
    if r.path == "/session" {
        if r.headers.get("x-server-protocol-version").map(String::as_str) != Some("7") {
            return reply(400, "BAD_PROTOCOL");
        }
        return match verify_oauth(i, r) {
            Ok(()) => {
                i.sessions_issued += 1;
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
    if r.headers.get("x-server-protocol-version").map(String::as_str) != Some("7") {
        return reply(400, "BAD_PROTOCOL");
    }
    if let Some(f) = i.forced.pop_front() {
        return (f.status, f.headers.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect(), f.body.to_owned());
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
                return reply(400, "INVALID_CURSOR");
            }
            let offset = match cursor {
                None => 0,
                Some("expired") => return reply(400, "EXPIRED_CURSOR"),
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
                    d.as_object_mut().unwrap().remove("op_type");
                    d.as_object_mut().unwrap().remove("op_date");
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
            let mut res = serde_json::Map::new();
            for s in body["devices"].as_array().unwrap() {
                let s = s.as_str().unwrap();
                res.insert(s.to_owned(), json!(if s.starts_with("BAD") { "NOT_ACCESSIBLE" } else { "SUCCESS" }));
            }
            let mut out = json!({"devices": res});
            if m != "DELETE" {
                out["profile_uuid"] = body["profile_uuid"].clone();
            }
            reply(200, out.to_string())
        }
        ("GET", "/profile") => {
            let uuid = r.query.strip_prefix("profile_uuid=").unwrap_or("");
            match i.profiles.get(uuid) {
                Some(p) => reply(200, p.to_string()),
                None => reply(404, "NOT_FOUND"),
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
    let delay = {
        let mut i = st.lock().unwrap();
        i.requests.push(rec.clone());
        i.in_flight += 1;
        i.peak = i.peak.max(i.in_flight);
        i.delay
    };
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    let (status, headers, body) = {
        let mut i = st.lock().unwrap();
        i.in_flight -= 1;
        respond(&mut i, &rec)
    };
    let mut b = Response::builder().status(status);
    for (k, v) in headers {
        b = b.header(k, v);
    }
    b.body(Body::from(body)).unwrap()
}

async fn mock_with(secrets: [&'static str; 4]) -> Mock {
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
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().fallback(handle).with_state(st.clone());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Mock { addr, st }
}

async fn mock() -> Mock {
    mock_with([CK, CS, AT, AS]).await
}

fn token_with(secret: &str) -> ServerToken {
    let j = json!({"consumer_key": CK, "consumer_secret": CS, "access_token": AT, "access_secret": secret, "access_token_expiry": "2030-01-01T00:00:00Z"});
    ServerToken::parse(j.to_string().as_bytes()).unwrap()
}

fn client_with(m: &Mock, tweak: impl FnOnce(&mut DepConfig)) -> DepClient {
    let mut cfg = DepConfig { base_url: m.url(), ..DepConfig::default() };
    tweak(&mut cfg);
    DepClient::new(cfg, token_with(AS)).unwrap()
}

fn client(m: &Mock) -> DepClient {
    client_with(m, |_| {})
}

fn assert_no_secrets(text: &str) {
    for s in [CS, AS, AT, CK] {
        assert!(!text.contains(s), "secret {s:?} leaked into: {text}");
    }
}

fn assert_error_is_clean(e: &DepError) {
    assert_no_secrets(&e.to_string());
    assert_no_secrets(&format!("{e:?}"));
}

fn serials(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("S{i}")).collect()
}

// ---------------------------------------------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_session_is_signed_for_real_and_reused() {
    let m = mock().await;
    let c = client(&m);
    let a = c.account_detail().await.unwrap();
    assert_eq!(a.server_name.as_deref(), Some("Fleet"));
    assert_eq!(a.org_version.as_deref(), Some("v2"));
    assert_eq!(a.extra["added_by_apple"], json!(true), "unknown fields are kept");
    c.account_detail().await.unwrap();

    assert_eq!(m.sessions(), 1, "one sign-in serves both calls");
    assert_eq!(m.with(|i| i.sig_failures), 0);
    let reqs = m.requests();
    assert_eq!(reqs[0].path, "/session");
    assert_eq!(reqs[0].method, "GET");
    assert_eq!(reqs[0].headers["x-server-protocol-version"], "7");
    let api = m.api_requests();
    assert_eq!(api.len(), 2);
    for r in &api {
        assert_eq!(r.headers["x-adm-auth-session"], "sess-1");
        assert_eq!(r.headers["x-server-protocol-version"], "7");
        assert_eq!(r.headers["accept"], JSON_TYPE);
        assert!(r.headers["user-agent"].starts_with("fleetcore-dep/"));
        assert!(!r.headers.contains_key("authorization"), "OAuth is for /session only");
    }
    // The secrets never go on the wire; only the key, the token and the signature do.
    for r in &reqs {
        let all = format!("{} {:?} {}", r.path, r.headers, r.body);
        assert!(!all.contains(CS) && !all.contains(AS) && !all.contains("AS-secret"));
    }
}

#[tokio::test]
async fn a_wrong_secret_is_unauthorized_and_leaks_nothing() {
    let m = mock().await;
    let c = DepClient::new(DepConfig { base_url: m.url(), ..DepConfig::default() }, token_with("not-the-secret")).unwrap();
    let e = c.account_detail().await.unwrap_err();
    assert_eq!(e, DepError::Unauthorized);
    assert_eq!(m.with(|i| i.sig_failures), 1);
    assert!(m.api_requests().is_empty(), "no API call without a session");
    assert_error_is_clean(&e);
    assert_no_secrets(&format!("{c:?} {:?}", c.token()));
    assert!(!format!("{c:?}").contains("not-the-secret"));
}

#[tokio::test]
async fn an_expired_session_signs_in_once_more_and_repeats_the_call() {
    let m = mock().await;
    let c = client(&m);
    c.account_detail().await.unwrap();
    m.expire_sessions();
    let r = c.define_profile(&Profile::new("P", "https://mdm.example/enroll")).await.unwrap();
    assert_eq!(r.profile_uuid.as_deref(), Some("PROFILE-1"));

    assert_eq!(m.sessions(), 2);
    assert_eq!(m.with(|i| i.sig_failures), 0, "the second sign-in used a fresh nonce");
    let posts: Vec<_> = m.api_requests().into_iter().filter(|r| r.path == "/profile").collect();
    assert_eq!(posts.len(), 2, "rejected once, then repeated");
    assert_eq!(posts[0].headers["x-adm-auth-session"], "sess-1");
    assert_eq!(posts[1].headers["x-adm-auth-session"], "sess-2");
    assert_eq!(posts[0].body, posts[1].body, "the body is sent again intact");
    assert!(posts[1].body.contains("\"profile_name\":\"P\""));
}

#[tokio::test]
async fn a_403_forbidden_session_is_handled_like_a_401() {
    let m = mock().await;
    m.with(|i| i.forbidden_style = true);
    let c = client(&m);
    c.account_detail().await.unwrap();
    m.expire_sessions();
    c.account_detail().await.unwrap();
    assert_eq!(m.sessions(), 2);
}

#[tokio::test]
async fn a_rejected_session_is_retried_once_and_then_reported() {
    // A session that exists but Apple will not accept: one sign-in and one repeat, then Unauthorized.
    let m = mock().await;
    let c = client(&m);
    c.account_detail().await.unwrap();
    m.with(|i| i.reject_all = Some(401));
    let e = c.account_detail().await.unwrap_err();
    assert_eq!(e, DepError::Unauthorized);
    assert_eq!(m.sessions(), 2);
    assert_eq!(m.api_requests().len(), 3);
    assert_error_is_clean(&e);

    // No session yet and Apple rejects the new one at once (token revoked after signing in): no second sign-in.
    let m = mock().await;
    m.with(|i| i.reject_all = Some(401));
    let c = client(&m);
    assert_eq!(c.account_detail().await.unwrap_err(), DepError::Unauthorized);
    assert_eq!(m.sessions(), 1);
    assert_eq!(m.api_requests().len(), 1);
}

#[tokio::test]
async fn the_newest_session_token_from_the_response_header_is_kept() {
    let m = mock().await;
    let c = client(&m);
    c.account_detail().await.unwrap();
    m.with(|i| i.rotate_next = Some("sess-rotated-1".into()));
    c.account_detail().await.unwrap();
    m.with(|i| i.rotate_next = Some("sess-rotated-2".into()));
    c.account_detail().await.unwrap();
    c.account_detail().await.unwrap();

    let api = m.api_requests();
    let used: Vec<_> = api.iter().map(|r| r.headers["x-adm-auth-session"].as_str()).collect();
    assert_eq!(used, ["sess-1", "sess-1", "sess-rotated-1", "sess-rotated-2"]);
    assert_eq!(m.sessions(), 1, "rotation never needed a new sign-in (the old tokens were invalidated)");
}

#[tokio::test]
async fn concurrent_callers_share_one_sign_in_and_stay_within_the_bound() {
    let m = mock().await;
    m.with(|i| i.delay = Duration::from_millis(60));
    let c = client_with(&m, |cfg| cfg.max_concurrent = 3);
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..12 {
        let c = c.clone();
        set.spawn(async move { c.account_detail().await });
    }
    while let Some(r) = set.join_next().await {
        r.unwrap().unwrap();
    }
    assert_eq!(m.sessions(), 1, "twelve callers, one /session");
    let peak = m.with(|i| i.peak);
    assert!(peak <= 3, "peak in flight was {peak}");
    assert!(peak >= 2, "the calls did overlap ({peak})");
    assert_eq!(m.api_requests().len(), 12);
}

// ---------------------------------------------------------------------------------------------------------------
// Fetch and sync
// ---------------------------------------------------------------------------------------------------------------

struct Run {
    devices: Vec<Device>,
    cursors: Vec<String>,
    restarts: Vec<RestartReason>,
    cleared: bool,
    calls: usize,
    last: SyncPosition,
}

/// What a caller does: loop `sync_step`, store each cursor, stop when caught up.
async fn run(c: &DepClient, stored: Option<&str>, limit: u32) -> Run {
    let mut pos = SyncPosition::resume(stored.map(str::to_owned));
    let mut out = Run { devices: vec![], cursors: vec![], restarts: vec![], cleared: false, calls: 0, last: pos.clone() };
    loop {
        out.calls += 1;
        assert!(out.calls < 40, "the loop must terminate");
        match sync_step(c, &pos, Some(limit)).await.unwrap() {
            Step::Page(p) => {
                out.devices.extend(p.devices);
                if p.cursor_changed {
                    out.cursors.push(p.cursor.clone());
                }
                pos = p.next.clone();
                if !p.continue_now {
                    break;
                }
            }
            Step::Restart(r) => {
                out.cleared |= r.clear_stored_cursor;
                out.restarts.push(r.reason);
                pos = r.next;
            }
        }
    }
    out.last = pos;
    out
}

#[tokio::test]
async fn a_full_fetch_then_syncs_walk_the_cursors() {
    let m = mock().await;
    let c = client(&m);

    // First run: no cursor. Fetch pages of 2 (3 pages), then the one sync a finished fetch asks for.
    let r1 = run(&c, None, 2).await;
    let serials1: Vec<_> = r1.devices.iter().map(|d| d.serial_number.as_str()).collect();
    assert_eq!(serials1, ["D0", "D1", "D2", "D3", "D4"]);
    assert_eq!(r1.cursors, ["c2", "c4", "c5"]);
    assert_eq!(r1.calls, 4, "three fetch pages and one sync");
    assert!(r1.restarts.is_empty());
    assert_eq!(r1.last, SyncPosition { phase: Phase::Sync, cursor: Some("c5".into()) });
    assert!(r1.devices.iter().all(|d| d.op_type.is_none()), "a fetch carries no op_type");
    assert_eq!(r1.devices[0].extra["apple_added_this_later"], json!({"x": 0}));
    assert_eq!(r1.devices[0].model.as_deref(), Some("MacBook Air"));
    assert!(r1.devices[0].device_assigned_date.is_some());

    let reqs: Vec<_> = m.api_requests().into_iter().map(|r| (r.path, r.body)).collect();
    assert_eq!(reqs[0], ("/server/devices".into(), r#"{"limit":2}"#.into()), "no cursor key on the first fetch");
    assert_eq!(reqs[1].1, r#"{"cursor":"c2","limit":2}"#);
    assert_eq!(reqs[3].0, "/devices/sync");

    // Changes arrive; a restart of the process resumes with the stored cursor. Apple says the fetch cursor is exhausted,
    // and the loop moves on to a sync from the same cursor.
    m.push_change("D1", "modified");
    m.push_change("D9", "added");
    m.push_change("D0", "deleted");
    let before = m.api_requests().len();
    let r2 = run(&c, Some("c5"), 2).await;
    let ops: Vec<_> = r2.devices.iter().map(|d| (d.serial_number.as_str(), d.op_type.clone().unwrap())).collect();
    assert_eq!(ops, [("D1", OpType::Modified), ("D9", OpType::Added), ("D0", OpType::Deleted)]);
    assert_eq!(r2.restarts, [RestartReason::Exhausted]);
    assert!(!r2.cleared);
    assert_eq!(r2.cursors, ["c7", "c8"]);
    let paths: Vec<_> = m.api_requests()[before..].iter().map(|r| r.path.clone()).collect();
    assert_eq!(paths, ["/server/devices", "/devices/sync", "/devices/sync"]);
    assert!(r2.devices[0].op_date.is_some());

    // Nothing new: one sync, an unchanged cursor, caught up.
    let r3 = run(&c, Some("c8"), 2).await;
    assert!(r3.devices.is_empty() && r3.cursors.is_empty());
}

#[tokio::test]
async fn expired_and_invalid_cursors_start_over_with_a_fetch() {
    let m = mock().await;
    let c = client(&m);
    for bad in ["expired", "garbage"] {
        let r = run(&c, Some(bad), 100).await;
        assert!(r.cleared, "{bad}: the stored cursor must be dropped");
        assert!(matches!(r.restarts[0], RestartReason::CursorRejected(DepError::ExpiredCursor | DepError::InvalidCursor)));
        let s: Vec<_> = r.devices.iter().map(|d| d.serial_number.as_str()).collect();
        assert_eq!(s, ["D0", "D1", "D2", "D3", "D4"], "{bad}: the whole list comes again");
        assert_eq!(r.last.cursor.as_deref(), Some("c5"));
    }
    // The bodies Apple's simulator quotes are understood too (`"INVALID_CURSOR"` above); a bare sync with a bad cursor.
    let e = c.sync_devices("garbage", None).await.unwrap_err();
    assert_eq!(e, DepError::InvalidCursor);
}

// ---------------------------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn each_apple_error_is_told_apart() {
    let m = mock().await;
    let c = client(&m);
    c.account_detail().await.unwrap();
    type Headers = Vec<(&'static str, &'static str)>;
    let cases: Vec<(u16, &'static str, Headers, DepError)> = vec![
        (400, "EXPIRED_CURSOR", vec![], DepError::ExpiredCursor),
        (400, "EXHAUSTED_CURSOR", vec![], DepError::ExhaustedCursor),
        (400, "INVALID_CURSOR", vec![], DepError::InvalidCursor),
        (403, "T_C_NOT_SIGNED", vec![], DepError::TermsNotSigned),
        (403, "ACCESS_DENIED", vec![], DepError::AccessDenied),
        (429, "", vec![("Retry-After", "30")], DepError::RateLimited { retry_after: Some(Duration::from_secs(30)) }),
        (429, "", vec![], DepError::RateLimited { retry_after: None }),
    ];
    for (status, body, headers, want) in cases {
        m.force(status, body, headers);
        let e = c.account_detail().await.unwrap_err();
        assert_eq!(e, want, "{status} {body}");
        assert_error_is_clean(&e);
    }
    m.force(500, "internal oops", vec![]);
    match c.account_detail().await.unwrap_err() {
        DepError::Server { status: 500, body } => assert_eq!(body, "internal oops"),
        e => panic!("{e:?}"),
    }
    m.force(404, "NOT_FOUND", vec![]);
    assert!(matches!(c.account_detail().await.unwrap_err(), DepError::Http { status: 404, code: Some(c), .. } if c == "NOT_FOUND"));
    assert_eq!(m.sessions(), 1, "terms, access and cursor errors never trigger a new sign-in");

    assert!(DepError::TermsNotSigned.needs_operator() && DepError::RateLimited { retry_after: None }.is_transient());
}

#[tokio::test]
async fn a_slow_answer_times_out() {
    let m = mock().await;
    let c = client_with(&m, |cfg| cfg.request_timeout = Duration::from_millis(150));
    c.account_detail().await.unwrap();
    m.with(|i| i.delay = Duration::from_millis(800));
    let e = c.account_detail().await.unwrap_err();
    assert_eq!(e, DepError::Timeout);
    assert!(e.is_transient());
    assert_error_is_clean(&e);
}

#[tokio::test]
async fn a_closed_port_is_a_network_error_without_the_url() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = l.local_addr().unwrap();
    drop(l);
    let c = DepClient::new(DepConfig { base_url: format!("http://{dead}"), ..DepConfig::default() }, token_with(AS)).unwrap();
    let e = c.account_detail().await.unwrap_err();
    assert!(matches!(e, DepError::Network(_)), "{e:?}");
    assert!(!e.to_string().contains(&dead.to_string()), "no URL in {e}");
    assert_error_is_clean(&e);
}

// ---------------------------------------------------------------------------------------------------------------
// Profiles and devices
// ---------------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn profiles_are_defined_assigned_removed_and_read() {
    let m = mock().await;
    let c = client(&m);

    let mut p = Profile::new("Fleet enroll", "https://mdm.example/enroll/ade");
    p.is_supervised = Some(true);
    p.is_mandatory = Some(true);
    p.is_mdm_removable = Some(false);
    p.await_device_configured = Some(true);
    p.skip_setup_items = vec!["Siri".into(), "Privacy".into()];
    p.org_magic = Some("magic".into());
    p.anchor_certs = vec!["QQ==".into()];
    p.extra.insert("future_key".into(), json!({"keep": "me"}));
    let defined = c.define_profile(&p).await.unwrap();
    let uuid = defined.profile_uuid.clone().unwrap();

    let got = c.get_profile(&uuid).await.unwrap();
    assert_eq!(got.profile_name.as_deref(), Some("Fleet enroll"));
    assert_eq!(got.extra["future_key"], json!({"keep": "me"}));
    assert_eq!(got.skip_setup_items, ["Siri", "Privacy"]);
    assert_eq!(got.profile_uuid.as_deref(), Some(uuid.as_str()));

    let ss = vec!["S1".to_owned(), "BAD2".to_owned()];
    let assigned = c.assign_profile(&uuid, &ss).await.unwrap();
    assert_eq!(assigned.profile_uuid.as_deref(), Some(uuid.as_str()));
    assert_eq!(assigned.devices["S1"].as_str(), "SUCCESS");
    assert_eq!(assigned.devices["BAD2"].as_str(), "NOT_ACCESSIBLE");
    let removed = c.remove_profile(&ss).await.unwrap();
    assert_eq!(removed.devices["S1"], fc_dep::DeviceResult::Success);

    let details = c.device_details(&ss).await.unwrap();
    assert_eq!(details.devices["S1"].model.as_deref(), Some("MacBook Air"));
    assert_eq!(details.devices["BAD2"].response_status.as_deref(), Some("NOT_ACCESSIBLE"));

    // Request shapes, compared with NanoDEP's: same methods, paths and bodies.
    let api = m.api_requests();
    let by = |method: &str, path: &str| api.iter().find(|r| r.method == method && r.path == path).unwrap().clone();
    let define = by("POST", "/profile");
    assert_eq!(define.headers["content-type"], JSON_TYPE);
    let sent: Value = serde_json::from_str(&define.body).unwrap();
    assert_eq!(sent["profile_name"], "Fleet enroll");
    assert_eq!(sent["is_mdm_removable"], false);
    assert_eq!(sent["future_key"], json!({"keep": "me"}));
    assert!(sent.get("department").is_none(), "unset keys are not sent");
    let get = by("GET", "/profile");
    assert_eq!(get.query, format!("profile_uuid={uuid}"));
    assert!(get.body.is_empty() && !get.headers.contains_key("content-type"));
    let assign = by("PUT", "/profile/devices");
    assert_eq!(serde_json::from_str::<Value>(&assign.body).unwrap(), json!({"devices": ["S1", "BAD2"], "profile_uuid": uuid}));
    let remove = by("DELETE", "/profile/devices");
    assert_eq!(serde_json::from_str::<Value>(&remove.body).unwrap(), json!({"devices": ["S1", "BAD2"]}), "no profile_uuid, as NanoDEP");
    assert_eq!(by("POST", "/devices").body, r#"{"devices":["S1","BAD2"]}"#);
    assert_error_is_clean(&c.get_profile("missing").await.unwrap_err());
}

#[tokio::test]
async fn assignment_can_use_post_when_configured() {
    let m = mock().await;
    let c = client_with(&m, |cfg| cfg.assign_with_post = true);
    c.assign_profile("U", &serials(1)).await.unwrap();
    assert!(m.api_requests().iter().any(|r| r.method == "POST" && r.path == "/profile/devices"));
    assert!(matches!(client(&m).get_profile("nope").await.unwrap_err(), DepError::Http { status: 404, .. }));
}

#[tokio::test]
async fn bad_arguments_never_reach_the_network() {
    let m = mock().await;
    let c = client(&m);
    let too_many = serials(1001);
    let mut errs = vec![
        c.assign_profile("U", &too_many).await.unwrap_err(),
        c.assign_profile("U", &[]).await.unwrap_err(),
        c.assign_profile("", &serials(1)).await.unwrap_err(),
        c.remove_profile(&too_many).await.unwrap_err(),
        c.device_details(&[]).await.unwrap_err(),
        c.fetch_devices(None, Some(0)).await.unwrap_err(),
        c.fetch_devices(None, Some(1001)).await.unwrap_err(),
        c.sync_devices("", None).await.unwrap_err(),
        c.get_profile("").await.unwrap_err(),
        c.define_profile(&Profile::default()).await.unwrap_err(),
        c.define_profile(&Profile { profile_name: Some("x".into()), ..Profile::default() }).await.unwrap_err(),
    ];
    assert!(errs.drain(..).all(|e| matches!(e, DepError::InvalidArgument(_))));
    assert!(m.requests().is_empty());
    // 1000 is allowed.
    c.assign_profile("U", &serials(1000)).await.unwrap();
}

#[tokio::test]
async fn the_base_url_is_validated() {
    let t = token_with(AS);
    for bad in ["", "not a url", "ftp://x.example"] {
        let e = DepClient::new(DepConfig { base_url: bad.into(), ..DepConfig::default() }, t.clone()).unwrap_err();
        assert!(matches!(e, DepError::Config(_)), "{bad}");
    }
    assert!(DepClient::new(DepConfig::default(), t).is_ok());
    assert_eq!(DepConfig::default().base_url, "https://mdmenrollment.apple.com");
}
