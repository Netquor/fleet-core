//! ApnsPusher against a local mock APNs speaking HTTP/2 (plain with prior knowledge, and over TLS with client certificates).

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use fc_app::ports::{PushCertSource, PushIdentity, PushOutcome, Pusher};
use fc_domain::{EnrollmentId, PushInfo};
use fc_push::{ApnsConfig, ApnsPusher, NullPusher};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct Recorded {
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

struct Reply {
    status: u16,
    body: &'static str,
    delay: Duration,
}

impl Reply {
    fn status(status: u16) -> Self {
        Self { status, body: "", delay: Duration::ZERO }
    }
}

type Behavior = Box<dyn Fn(&Recorded) -> Reply + Send + Sync>;

struct State {
    requests: Mutex<Vec<Recorded>>,
    in_flight: AtomicUsize,
    peak: AtomicUsize,
    behavior: Mutex<Behavior>,
    peer_certs: Mutex<Vec<Vec<u8>>>,
}

struct Mock {
    addr: SocketAddr,
    state: Arc<State>,
}

impl Mock {
    fn set(&self, f: impl Fn(&Recorded) -> Reply + Send + Sync + 'static) {
        *self.state.behavior.lock().unwrap() = Box::new(f);
    }
    fn requests(&self) -> Vec<Recorded> {
        self.state.requests.lock().unwrap().clone()
    }
    fn peak(&self) -> usize {
        self.state.peak.load(Ordering::SeqCst)
    }
    fn http_url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

async fn handle(state: Arc<State>, req: Request<hyper::body::Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = req.uri().path().to_owned();
    let headers = req.headers().iter().map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_owned())).collect();
    let body = String::from_utf8_lossy(&req.into_body().collect().await.unwrap().to_bytes()).into_owned();
    let rec = Recorded { path, headers, body };
    let now = state.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
    state.peak.fetch_max(now, Ordering::SeqCst);
    state.requests.lock().unwrap().push(rec.clone());
    let reply = (state.behavior.lock().unwrap())(&rec);
    if !reply.delay.is_zero() {
        tokio::time::sleep(reply.delay).await;
    }
    state.in_flight.fetch_sub(1, Ordering::SeqCst);
    Ok(Response::builder().status(reply.status).body(Full::new(Bytes::from(reply.body))).unwrap())
}

fn new_state() -> Arc<State> {
    Arc::new(State {
        requests: Mutex::new(Vec::new()),
        in_flight: AtomicUsize::new(0),
        peak: AtomicUsize::new(0),
        behavior: Mutex::new(Box::new(|_| Reply::status(200))),
        peer_certs: Mutex::new(Vec::new()),
    })
}

async fn serve_stream<S>(state: Arc<State>, io: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let svc = service_fn(move |req| handle(state.clone(), req));
    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(io), svc).await;
}

async fn mock_plain() -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = new_state();
    let st = state.clone();
    tokio::spawn(async move {
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            tokio::spawn(serve_stream(st.clone(), sock));
        }
    });
    Mock { addr, state }
}

/// A TLS mock that demands a client certificate signed by `client_ca`.
async fn mock_tls(server_cert: &rcgen::Certificate, server_key: &rcgen::KeyPair, client_ca: &rcgen::Certificate) -> Mock {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(client_ca.der().clone()).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(server_key.serialize_der().into());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![server_cert.der().clone()], key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = new_state();
    let st = state.clone();
    tokio::spawn(async move {
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            let st = st.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(sock).await else { return };
                if let Some(certs) = tls.get_ref().1.peer_certificates() {
                    st.peer_certs.lock().unwrap().extend(certs.iter().map(|c| c.as_ref().to_vec()));
                }
                serve_stream(st, tls).await;
            });
        }
    });
    Mock { addr, state }
}

struct Source {
    idents: Mutex<HashMap<String, PushIdentity>>,
    calls: AtomicUsize,
}

impl Source {
    fn new() -> Arc<Self> {
        Arc::new(Self { idents: Mutex::new(HashMap::new()), calls: AtomicUsize::new(0) })
    }
    fn set(&self, topic: &str, ident: PushIdentity) {
        self.idents.lock().unwrap().insert(topic.to_owned(), ident);
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl PushCertSource for Source {
    async fn identity(&self, topic: &str) -> Option<PushIdentity> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.idents.lock().unwrap().get(topic).cloned()
    }
}

fn self_signed_identity() -> PushIdentity {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["push.test".into()]).unwrap().self_signed(&key).unwrap();
    PushIdentity { cert_pem: cert.pem(), key_pem: key.serialize_pem() }
}

fn info(topic: &str, n: u32) -> (EnrollmentId, PushInfo) {
    (
        EnrollmentId(format!("enr-{n}")),
        PushInfo { topic: topic.into(), token: n.to_be_bytes().to_vec(), push_magic: format!("magic-{n}") },
    )
}

const TOPIC: &str = "com.apple.mgmt.External.test";

fn pusher(mock: &Mock, source: Arc<Source>, tweak: impl FnOnce(&mut ApnsConfig)) -> ApnsPusher {
    let mut cfg = ApnsConfig { base_url: mock.http_url(), ..ApnsConfig::default() };
    tweak(&mut cfg);
    ApnsPusher::new(cfg, source)
}

fn source_with_cert() -> Arc<Source> {
    let s = Source::new();
    s.set(TOPIC, self_signed_identity());
    s
}

#[tokio::test]
async fn request_shape() {
    let mock = mock_plain().await;
    let p = pusher(&mock, source_with_cert(), |c| c.expiration = Some(Duration::from_secs(3600)));
    let out = p.push(&[info(TOPIC, 0x0a0b0c0d)]).await;
    assert_eq!(out, vec![PushOutcome::Sent]);
    let r = &mock.requests()[0];
    assert_eq!(r.path, "/3/device/0a0b0c0d");
    assert_eq!(r.headers["apns-topic"], TOPIC);
    assert_eq!(r.headers["apns-push-type"], "mdm");
    assert_eq!(r.headers["content-type"], "application/json");
    assert_eq!(r.body, r#"{"mdm":"magic-168496141"}"#);
    let exp: u64 = r.headers["apns-expiration"].parse().unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    assert!(exp > now + 3500 && exp <= now + 3601);
}

#[tokio::test]
async fn no_expiration_header_by_default() {
    let mock = mock_plain().await;
    let p = pusher(&mock, source_with_cert(), |_| {});
    p.push(&[info(TOPIC, 1)]).await;
    assert!(!mock.requests()[0].headers.contains_key("apns-expiration"));
}

#[tokio::test]
async fn outcome_mapping() {
    let mock = mock_plain().await;
    // The token's number selects the answer.
    mock.set(|r| match r.path.rsplit('/').next().unwrap() {
        "00000001" => Reply::status(200),
        "00000002" => Reply { status: 400, body: r#"{"reason":"BadDeviceToken"}"#, delay: Duration::ZERO },
        "00000003" => Reply { status: 410, body: r#"{"reason":"Unregistered","timestamp":1}"#, delay: Duration::ZERO },
        "00000004" => Reply { status: 429, body: r#"{"reason":"TooManyRequests"}"#, delay: Duration::ZERO },
        "00000005" => Reply { status: 500, body: r#"{"reason":"InternalServerError"}"#, delay: Duration::ZERO },
        "00000006" => Reply { status: 400, body: r#"{"reason":"DeviceTokenNotForTopic"}"#, delay: Duration::ZERO },
        "00000007" => Reply { status: 400, body: r#"{"reason":"PayloadEmpty"}"#, delay: Duration::ZERO },
        _ => Reply { status: 200, body: "", delay: Duration::from_secs(5) },
    });
    let p = pusher(&mock, source_with_cert(), |c| c.request_timeout = Duration::from_millis(400));
    let targets: Vec<_> = (1..=8).map(|n| info(TOPIC, n)).collect();
    let out = p.push(&targets).await;
    assert_eq!(out[0], PushOutcome::Sent);
    assert_eq!(out[1], PushOutcome::TokenInvalid);
    assert_eq!(out[2], PushOutcome::TokenInvalid);
    assert_eq!(out[3], PushOutcome::Failed("APNs 429: TooManyRequests".into()));
    assert_eq!(out[4], PushOutcome::Failed("APNs 500: InternalServerError".into()));
    assert_eq!(out[5], PushOutcome::TokenInvalid);
    assert_eq!(out[6], PushOutcome::Failed("APNs 400: PayloadEmpty".into()));
    match &out[7] {
        PushOutcome::Failed(r) => assert!(r.starts_with("timeout"), "{r}"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn connection_refused_is_failed_without_the_token() {
    let addr = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let cfg = ApnsConfig { base_url: format!("http://{addr}"), ..ApnsConfig::default() };
    let p = ApnsPusher::new(cfg, source_with_cert());
    let out = p.push(&[info(TOPIC, 0xdeadbeef)]).await;
    match &out[0] {
        PushOutcome::Failed(r) => assert!(!r.contains("deadbeef"), "{r}"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn results_follow_input_order() {
    let mock = mock_plain().await;
    // Earlier targets answer slower and with a different status, so completion order is the reverse of input order.
    mock.set(|r| {
        let n = u32::from_str_radix(r.path.rsplit('/').next().unwrap(), 16).unwrap();
        Reply { status: if n % 2 == 0 { 200 } else { 410 }, body: "", delay: Duration::from_millis(u64::from(50 - n * 4)) }
    });
    let p = pusher(&mock, source_with_cert(), |_| {});
    let targets: Vec<_> = (0..10).map(|n| info(TOPIC, n)).collect();
    let out = p.push(&targets).await;
    for (n, o) in out.iter().enumerate() {
        let want = if n % 2 == 0 { PushOutcome::Sent } else { PushOutcome::TokenInvalid };
        assert_eq!(*o, want, "target {n}");
    }
}

#[tokio::test]
async fn concurrency_is_bounded_and_large_slices_work() {
    let mock = mock_plain().await;
    mock.set(|_| Reply { status: 200, body: "", delay: Duration::from_millis(20) });
    let p = pusher(&mock, source_with_cert(), |c| c.max_in_flight = 16);
    let targets: Vec<_> = (0..400).map(|n| info(TOPIC, n)).collect();
    let out = p.push(&targets).await;
    assert_eq!(out.len(), 400);
    assert!(out.iter().all(|o| *o == PushOutcome::Sent));
    let peak = mock.peak();
    assert!(peak <= 16, "peak {peak}");
    assert!(peak >= 8, "bound never approached: {peak}");
    assert_eq!(mock.requests().len(), 400);
}

#[tokio::test]
async fn missing_certificate_fails_without_a_request() {
    let mock = mock_plain().await;
    let p = pusher(&mock, Source::new(), |_| {});
    let out = p.push(&[info(TOPIC, 1), info("other.topic", 2)]).await;
    for o in &out {
        match o {
            PushOutcome::Failed(r) => assert!(r.contains("no push certificate"), "{r}"),
            other => panic!("{other:?}"),
        }
    }
    assert!(mock.requests().is_empty());
}

#[tokio::test]
async fn client_is_cached_then_rebuilt_after_ttl() {
    let mock = mock_plain().await;
    let source = source_with_cert();
    let p = pusher(&mock, source.clone(), |c| c.client_ttl = Duration::from_millis(300));
    p.push(&[info(TOPIC, 1), info(TOPIC, 2), info(TOPIC, 3)]).await;
    p.push(&[info(TOPIC, 4)]).await;
    assert_eq!(source.calls(), 1);
    source.set(TOPIC, self_signed_identity());
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(p.push(&[info(TOPIC, 5)]).await, vec![PushOutcome::Sent]);
    assert_eq!(source.calls(), 2);
}

#[tokio::test]
async fn a_403_drops_the_client_at_once() {
    let mock = mock_plain().await;
    mock.set(|_| Reply { status: 403, body: r#"{"reason":"BadCertificate"}"#, delay: Duration::ZERO });
    let source = source_with_cert();
    let p = pusher(&mock, source.clone(), |_| {});
    let out = p.push(&[info(TOPIC, 1)]).await;
    assert_eq!(out, vec![PushOutcome::Failed("APNs 403: BadCertificate".into())]);
    assert_eq!(source.calls(), 1);
    mock.set(|_| Reply::status(200));
    source.set(TOPIC, self_signed_identity());
    // Default TTL is five minutes, so only the 403 can explain a second read of the certificate.
    assert_eq!(p.push(&[info(TOPIC, 2)]).await, vec![PushOutcome::Sent]);
    assert_eq!(source.calls(), 2);
}

#[tokio::test]
async fn tls_presents_the_client_certificate() {
    // A server certificate (self-signed, trusted by the client through config) and a CA that signs the push certificate.
    let server_key = rcgen::KeyPair::generate().unwrap();
    let mut sp = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    sp.subject_alt_names = vec![rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap())];
    let server_cert = sp.self_signed(&server_key).unwrap();

    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut cap = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    cap.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    cap.distinguished_name.push(rcgen::DnType::CommonName, "push test ca");
    let ca_cert = cap.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(cap, ca_key);

    let client_key = rcgen::KeyPair::generate().unwrap();
    let mut cp = rcgen::CertificateParams::new(vec!["push.test".into()]).unwrap();
    cp.distinguished_name.push(rcgen::DnType::CommonName, "Apple Push Services: test");
    let client_cert = cp.signed_by(&client_key, &issuer).unwrap();

    let mock = mock_tls(&server_cert, &server_key, &ca_cert).await;
    let source = Source::new();
    source.set(TOPIC, PushIdentity { cert_pem: client_cert.pem(), key_pem: client_key.serialize_pem() });
    let cfg = ApnsConfig {
        base_url: format!("https://{}", mock.addr),
        root_certs_pem: vec![server_cert.pem()],
        ..ApnsConfig::default()
    };
    let p = ApnsPusher::new(cfg, source);
    assert_eq!(p.push(&[info(TOPIC, 7)]).await, vec![PushOutcome::Sent]);
    assert_eq!(mock.requests()[0].path, "/3/device/00000007");
    let seen = mock.state.peer_certs.lock().unwrap().clone();
    assert_eq!(seen.first().map(Vec::as_slice), Some(client_cert.der().as_ref()));

    // A push certificate the server does not trust is refused at the handshake and surfaces as Failed.
    let other = Source::new();
    other.set(TOPIC, self_signed_identity());
    let cfg = ApnsConfig {
        base_url: format!("https://{}", mock.addr),
        root_certs_pem: vec![server_cert.pem()],
        ..ApnsConfig::default()
    };
    let p = ApnsPusher::new(cfg, other);
    assert!(matches!(p.push(&[info(TOPIC, 8)]).await[0], PushOutcome::Failed(_)));
}

#[tokio::test]
async fn null_pusher() {
    let t = [info(TOPIC, 1), info(TOPIC, 2)];
    assert_eq!(NullPusher::disabled().push(&t).await, vec![PushOutcome::Failed("push disabled".into()); 2]);
    assert_eq!(NullPusher::sent().push(&t).await, vec![PushOutcome::Sent; 2]);
    assert!(NullPusher::new(true).push(&[]).await.is_empty());
}
