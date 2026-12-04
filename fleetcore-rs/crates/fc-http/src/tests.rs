//! Tests that need no database: the app is built over a pool that never connects, and every request here is
//! answered before it would have to.

use crate::{build, HttpConfig};
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use fc_app::ports::{PushOutcome, Pusher, SealError, Sealer, SystemClock};
use fc_app::{App, Config};
use fc_domain::{EnrollmentId, PushInfo};
use http_body_util::BodyExt;
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

const KEY: &str = "0123456789abcdef0123456789abcdef-test-key";

struct NoPush;

#[async_trait]
impl Pusher for NoPush {
    async fn push(&self, t: &[(EnrollmentId, PushInfo)]) -> Vec<PushOutcome> {
        vec![PushOutcome::Sent; t.len()]
    }
}

struct NoSeal;

impl Sealer for NoSeal {
    fn seal(&self, p: &[u8]) -> Vec<u8> {
        p.to_vec()
    }
    fn open(&self, s: &[u8]) -> Result<Vec<u8>, SealError> {
        Ok(s.to_vec())
    }
}

fn router_with(cfg: HttpConfig) -> Router {
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(300))
        .connect_lazy("postgres://nobody:nothing@127.0.0.1:1/none")
        .unwrap();
    let app = App::new(pool, Arc::new(NoPush), Arc::new(SystemClock), Arc::new(NoSeal), Config::default());
    build(app, cfg).unwrap().router
}

fn router() -> Router {
    router_with(HttpConfig::new(KEY))
}

async fn send(r: &Router, req: Request<Body>) -> (StatusCode, String) {
    let resp = r.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

fn version_call(auth: Option<String>) -> Request<Body> {
    let mut b = Request::post("/fleetcore.v1.SystemService/Version").header(header::CONTENT_TYPE, "application/json");
    if let Some(a) = auth {
        b = b.header(header::AUTHORIZATION, a);
    }
    b.body(Body::from("{}")).unwrap()
}

#[tokio::test]
async fn health_is_up_and_readiness_follows_the_database() {
    let r = router();
    assert_eq!(send(&r, Request::get("/healthz").body(Body::empty()).unwrap()).await.0, StatusCode::OK);
    // The pool cannot connect: not ready, and the body says why.
    let (status, body) = send(&r, Request::get("/readyz").body(Body::empty()).unwrap()).await;
    assert_eq!((status, body.as_str()), (StatusCode::SERVICE_UNAVAILABLE, "database unavailable"));
}

#[tokio::test]
async fn the_management_api_needs_the_key() {
    let r = router();
    let (status, body) = send(&r, version_call(None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(body.contains("unauthenticated"), "{body}");
    assert_eq!(send(&r, version_call(Some("Bearer nope".into()))).await.0, StatusCode::UNAUTHORIZED);

    let (status, body) = send(&r, version_call(Some(format!("Bearer {KEY}")))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains(env!("CARGO_PKG_VERSION")), "{body}");

    let basic = format!("Basic {}", STANDARD.encode(format!("fleetcore:{KEY}")));
    assert_eq!(send(&r, version_call(Some(basic))).await.0, StatusCode::OK);
}

#[tokio::test]
async fn the_device_endpoints_do_not_take_the_api_key_and_refuse_without_a_certificate() {
    let r = router();
    // 400, not 401: a 401 has meaning in the MDM protocol and may make a device unenroll (NanoMDM answers 400 too).
    for uri in ["/mdm", "/checkin"] {
        let req = Request::put(uri).header(header::CONTENT_TYPE, "application/x-apple-aspen-mdm-checkin").body(Body::from("<plist/>")).unwrap();
        assert_eq!(send(&r, req).await.0, StatusCode::BAD_REQUEST, "{uri}");
    }
    // A signature that is not a signature.
    let req = Request::put("/mdm").header("Mdm-Signature", "bm90IGNtcw==").body(Body::from("<plist/>")).unwrap();
    assert_eq!(send(&r, req).await.0, StatusCode::BAD_REQUEST);
    // Not a device method.
    assert_eq!(send(&r, Request::get("/mdm").body(Body::empty()).unwrap()).await.0, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn device_bodies_are_limited_by_the_setting() {
    // The setting's default is 10 MiB; a change is exercised end to end in the fleetcore crate's tests.
    let r = router();
    // Declared too large.
    let req = Request::put("/mdm").header(header::CONTENT_LENGTH, "2000000000").body(Body::from(vec![b'x'; 1000])).unwrap();
    assert_eq!(send(&r, req).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    // Streamed without a declared length.
    let chunks = futures::stream::iter(vec![Ok::<_, std::io::Error>(bytes::Bytes::from(vec![b'x'; 6 << 20])), Ok(bytes::Bytes::from(vec![b'x'; 6 << 20]))]);
    let req = Request::put("/mdm").body(Body::from_stream(chunks)).unwrap();
    assert_eq!(send(&r, req).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    // Within the limit it gets as far as the certificate.
    let req = Request::put("/mdm").body(Body::from("tiny")).unwrap();
    assert_eq!(send(&r, req).await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn build_refuses_an_empty_key() {
    let pool = PgPoolOptions::new().connect_lazy("postgres://nobody:nothing@127.0.0.1:1/none").unwrap();
    let app = App::new(pool, Arc::new(NoPush), Arc::new(SystemClock), Arc::new(NoSeal), Config::default());
    assert!(matches!(build(app, HttpConfig::new("")), Err(crate::BuildError::EmptyApiKey)));
}

#[test]
fn device_statuses() {
    use crate::device::status_of;
    use fc_app::AppError;
    // Not 401: see NOT_AUTHENTICATED in device.rs.
    assert_eq!(status_of(&AppError::Unauthorized("x".into())), StatusCode::BAD_REQUEST);
    assert_eq!(status_of(&AppError::Invalid("x".into())), StatusCode::BAD_REQUEST);
    assert_eq!(status_of(&AppError::Unavailable("x".into())), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(status_of(&AppError::Internal("x".into())), StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn scep_answers_what_it_can_without_an_authority_and_refuses_the_rest_plainly() {
    let r = router();
    // No authority is loaded on this instance (and no database): the answer says the server is not ready, not 500.
    for op in ["GetCACaps", "GetCACert"] {
        let (status, _) = send(&r, Request::get(format!("/scep?operation={op}")).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{op}");
    }
    // What is not SCEP at all is a 400, whatever is loaded.
    for uri in ["/scep", "/scep?operation=Nonsense", "/scep?operation=PKIOperation", "/scep?operation=PKIOperation&message=!!!"] {
        let (status, _) = send(&r, Request::get(uri).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
    }
    let (status, _) = send(&r, Request::post("/scep?operation=PKIOperation").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "an empty POST");
    // A POST over the size limit is refused before it is read.
    let big = Request::post("/scep?operation=PKIOperation").header(header::CONTENT_LENGTH, "10000000").body(Body::from(vec![0u8; 1000])).unwrap();
    assert_eq!(send(&r, big).await.0, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn enroll_is_open_to_devices_and_never_echoes_the_code() {
    let r = router();
    // The database is not there, so the use case cannot answer: 503, and the body does not contain the code.
    let (status, body) = send(&r, Request::get("/enroll?code=SECRET-CODE-123").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!body.contains("SECRET-CODE-123"), "{body}");
    // It does not take the API key, and it is GET only.
    assert_eq!(send(&r, Request::post("/enroll").body(Body::empty()).unwrap()).await.0, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn the_identity_services_need_the_key() {
    let r = router();
    for path in [
        "EnrollmentLinkService/Mint",
        "EnrollmentLinkService/List",
        "EnrollmentLinkService/Revoke",
        "EnrollmentLinkService/Profile",
        "AuthorityService/Get",
        "AuthorityService/ListCertificates",
        "AuthorityService/RevokeCertificates",
    ] {
        let req = Request::post(format!("/fleetcore.v1.{path}")).header(header::CONTENT_TYPE, "application/json").body(Body::from("{}")).unwrap();
        let (status, body) = send(&r, req).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {body}");
    }
}

#[test]
fn url_parameters_are_read_with_bounds() {
    use crate::device::url_params;
    assert!(url_params(None).is_empty() && url_params(Some("")).is_empty());
    let p = url_params(Some("team=ops&batch=7&team=again&sp=a%20b"));
    assert_eq!((p["team"].as_str(), p["batch"].as_str(), p["sp"].as_str()), ("ops", "7", "a b"), "the first value of a name wins");
    assert!(url_params(Some(&format!("a={}", "x".repeat(300)))).is_empty(), "a value that is too long is left out");
    let many: String = (0..50).map(|i| format!("k{i}=v")).collect::<Vec<_>>().join("&");
    assert_eq!(url_params(Some(&many)).len(), 32);
    assert!(url_params(Some(&"a=b&".repeat(2000))).is_empty(), "a query that is too long is ignored");
}

#[tokio::test]
async fn acme_and_account_driven_enrollment_say_so_when_they_are_not_set_up() {
    let r = router();
    // No public URL, no ACME cryptography: a problem document and 503, with a nonce so a client can go on once it is set up.
    for path in ["/acme/directory"] {
        let resp = r.clone().oneshot(Request::get(path).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert_eq!(resp.headers()[header::CONTENT_TYPE], "application/problem+json");
        assert!(resp.headers().contains_key("replay-nonce"));
    }
    let resp = r.clone().oneshot(Request::post("/acme/new-order").header(header::CONTENT_TYPE, "application/jose+json").body(Body::from("{}")).unwrap()).await.unwrap();
    assert!(resp.status() == StatusCode::SERVICE_UNAVAILABLE || resp.status() == StatusCode::BAD_REQUEST);
    assert!(resp.headers().contains_key("replay-nonce"), "an error answer carries a nonce too");
    // An ACME resource takes POST only; the nonce resource takes HEAD and GET.
    assert_eq!(r.clone().oneshot(Request::get("/acme/new-order").body(Body::empty()).unwrap()).await.unwrap().status(), StatusCode::METHOD_NOT_ALLOWED);
    // The ACME endpoints do not take the API key: a request without one is answered by ACME, not refused for it.
    assert_ne!(r.clone().oneshot(Request::post("/acme/new-account").body(Body::from("{}")).unwrap()).await.unwrap().status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_account_driven_endpoints_never_answer_a_device_with_401_but_the_one_challenge() {
    let r = router();
    // Not served without the database to read the settings from: 503, never 401.
    for (method, path) in [("GET", "/.well-known/com.apple.remotemanagement"), ("GET", "/enroll/account/authenticate"), ("POST", "/enroll/account/byod"), ("POST", "/enroll/account/adde")] {
        let req = Request::builder().method(method).uri(path).body(Body::from("<plist/>")).unwrap();
        let resp = r.clone().oneshot(req).await.unwrap();
        assert_ne!(resp.status(), StatusCode::UNAUTHORIZED, "{method} {path}");
    }
}
