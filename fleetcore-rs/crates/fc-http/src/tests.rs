//! Tests that need no database: the app is built over a pool that never connects, and every request here is
//! answered before it would have to.

use crate::{build, CertSource, HttpConfig};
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
    // The pool cannot connect: not ready.
    assert_eq!(send(&r, Request::get("/readyz").body(Body::empty()).unwrap()).await.0, StatusCode::SERVICE_UNAVAILABLE);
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
    for uri in ["/mdm", "/checkin"] {
        let req = Request::put(uri).header(header::CONTENT_TYPE, "application/x-apple-aspen-mdm-checkin").body(Body::from("<plist/>")).unwrap();
        assert_eq!(send(&r, req).await.0, StatusCode::UNAUTHORIZED, "{uri}");
    }
    // A signature that is not a signature.
    let req = Request::put("/mdm").header("Mdm-Signature", "bm90IGNtcw==").body(Body::from("<plist/>")).unwrap();
    assert_eq!(send(&r, req).await.0, StatusCode::UNAUTHORIZED);
    // Not a device method.
    assert_eq!(send(&r, Request::get("/mdm").body(Body::empty()).unwrap()).await.0, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn device_bodies_are_limited() {
    let mut cfg = HttpConfig::new(KEY);
    cfg.max_body_bytes = 16;
    let r = router_with(cfg);
    // Declared too large.
    let req = Request::put("/mdm").header(header::CONTENT_LENGTH, "1000").body(Body::from(vec![b'x'; 1000])).unwrap();
    assert_eq!(send(&r, req).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    // Streamed without a declared length.
    let chunks = futures::stream::iter(vec![Ok::<_, std::io::Error>(bytes::Bytes::from(vec![b'x'; 10])), Ok(bytes::Bytes::from(vec![b'x'; 10]))]);
    let req = Request::put("/mdm").body(Body::from_stream(chunks)).unwrap();
    assert_eq!(send(&r, req).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    // Within the limit it gets as far as the certificate.
    let req = Request::put("/mdm").body(Body::from("tiny")).unwrap();
    assert_eq!(send(&r, req).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_header_certificate_source_reads_its_header() {
    let mut cfg = HttpConfig::new(KEY);
    cfg.cert_source = CertSource::Header("X-Client-Cert".into());
    let r = router_with(cfg);
    let req = Request::put("/mdm").header("X-Client-Cert", "not a certificate").body(Body::from("<plist/>")).unwrap();
    assert_eq!(send(&r, req).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn build_refuses_an_empty_key_and_a_bad_header_name() {
    let pool = PgPoolOptions::new().connect_lazy("postgres://nobody:nothing@127.0.0.1:1/none").unwrap();
    let app = App::new(pool, Arc::new(NoPush), Arc::new(SystemClock), Arc::new(NoSeal), Config::default());
    assert!(matches!(build(app.clone(), HttpConfig::new("")), Err(crate::BuildError::EmptyApiKey)));
    let mut cfg = HttpConfig::new(KEY);
    cfg.cert_source = CertSource::Header("bad header".into());
    assert!(matches!(build(app, cfg), Err(crate::BuildError::BadCertHeader(_))));
}

#[test]
fn device_statuses() {
    use crate::device::status_of;
    use fc_app::AppError;
    assert_eq!(status_of(&AppError::Unauthorized("x".into())), StatusCode::UNAUTHORIZED);
    assert_eq!(status_of(&AppError::Invalid("x".into())), StatusCode::BAD_REQUEST);
    assert_eq!(status_of(&AppError::Unavailable("x".into())), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(status_of(&AppError::Internal("x".into())), StatusCode::INTERNAL_SERVER_ERROR);
}
