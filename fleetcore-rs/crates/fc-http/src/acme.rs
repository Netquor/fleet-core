//! ACME (RFC 8555) over HTTP: the directory, nonces, accounts, orders, the device-attest-01 challenge, finalize and the
//! certificate. Everything protocol-shaped (JSON documents, problem documents, status codes, headers) is here; the rules
//! are `fc_app`'s.
//!
//! None of these take the API key: a request is authorized by its JWS (an account's signature and a nonce), and an order by
//! the one-use grant it is opened with. Every response, an error included, carries a fresh `Replay-Nonce`, and a
//! response to a request that failed is a problem document (`application/problem+json`) with RFC 8555's `type` and status.
//! Nothing here logs a request body.

use crate::api::pem;
use crate::device::{read_body, retry_after, tracked};
use crate::Shared;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, LINK, LOCATION, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use fc_app::{AcmeAuthorization, AcmeChallenge, AcmeError, AcmeOrder, DeviceEndpoint};
use fc_domain::acme::AcmeProblem;
use serde_json::{json, Value};
use std::future::Future;
use std::sync::Arc;
use time::format_description::well_known::Rfc3339;

/// Larger than a CSR or an attestation object (a few kilobytes) needs.
const MAX_REQUEST: usize = 64 * 1024;
const REPLAY_NONCE: HeaderName = HeaderName::from_static("replay-nonce");

fn header(s: &str) -> HeaderValue {
    HeaderValue::from_str(s).unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// Adds what every ACME response carries.
fn finish(s: &Shared, mut r: Response) -> Response {
    let h = r.headers_mut();
    h.insert(REPLAY_NONCE, header(&s.device.acme_new_nonce()));
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(dir) = s.device.acme_url("/directory") {
        h.append(LINK, header(&format!("<{dir}>;rel=\"index\"")));
    }
    r
}

fn json_response(status: StatusCode, body: &Value) -> Response {
    (status, [(CONTENT_TYPE, HeaderValue::from_static("application/json"))], body.to_string()).into_response()
}

fn problem(p: AcmeProblem, detail: &str) -> Response {
    let status = StatusCode::from_u16(p.status()).unwrap_or(StatusCode::BAD_REQUEST);
    (status, [(CONTENT_TYPE, HeaderValue::from_static("application/problem+json"))], json!({"type": p.urn(), "detail": detail, "status": p.status()}).to_string()).into_response()
}

fn error_response(e: AcmeError) -> Response {
    match e {
        AcmeError::Problem { problem: p, detail } => problem(p, &detail),
        AcmeError::NotConfigured(m) => {
            tracing::warn!(reason = %m, "ACME refused: the server is not set up for it");
            let mut r = problem(AcmeProblem::ServerInternal, &m);
            *r.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
            r
        }
        AcmeError::Unavailable(m) => {
            tracing::warn!(error = %m, "ACME request failed: unavailable");
            let mut r = problem(AcmeProblem::ServerInternal, "the server is busy; try again shortly");
            *r.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
            r.headers_mut().insert(RETRY_AFTER, retry_after());
            r
        }
        AcmeError::Internal(m) => {
            tracing::error!(error = %m, "ACME request failed: internal error");
            problem(AcmeProblem::ServerInternal, "internal error")
        }
    }
}

fn rfc3339(t: time::OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

fn order_json(o: &AcmeOrder) -> Value {
    let mut v = json!({
        "status": o.status.as_str(),
        "expires": rfc3339(o.expires),
        "identifiers": [{"type": "permanent-identifier", "value": o.identifier}],
        "authorizations": [o.authorization_url],
        "finalize": o.finalize_url,
    });
    if let Some(c) = &o.certificate_url {
        v["certificate"] = json!(c);
    }
    if let Some(e) = &o.error {
        v["error"] = json!({"type": AcmeProblem::Unauthorized.urn(), "detail": e});
    }
    v
}

fn challenge_json(c: &AcmeChallenge) -> Value {
    let mut v = json!({"type": "device-attest-01", "url": c.url, "status": c.status.as_str(), "token": c.token});
    if let Some(e) = &c.error {
        v["error"] = json!({"type": AcmeProblem::Unauthorized.urn(), "detail": e});
    }
    v
}

fn authz_json(a: &AcmeAuthorization) -> Value {
    json!({
        "status": a.status.as_str(),
        "expires": rfc3339(a.expires),
        "identifier": {"type": "permanent-identifier", "value": a.identifier},
        "challenges": [challenge_json(&a.challenge)],
    })
}

/// Runs an ACME request: the body is read (bounded), `work` answers, and the response gets its nonce.
async fn serve<F, Fut>(s: &Arc<Shared>, endpoint: DeviceEndpoint, headers: &HeaderMap, body: Body, work: F) -> Response
where
    F: FnOnce(Vec<u8>) -> Fut,
    Fut: Future<Output = Result<Response, AcmeError>>,
{
    let s2 = s.clone();
    let r = tracked(s, endpoint, async {
        let bytes = match read_body(headers, body, MAX_REQUEST).await {
            Ok(b) => b,
            Err(status) => return problem(AcmeProblem::Malformed, &format!("the request body was refused ({})", status.as_u16())),
        };
        match work(bytes.to_vec()).await {
            Ok(r) => r,
            Err(e) => error_response(e),
        }
    })
    .await;
    finish(&s2, r)
}

pub(crate) async fn directory(State(s): State<Arc<Shared>>) -> Response {
    let r = tracked(&s, DeviceEndpoint::AcmeDirectory, async {
        match s.device.acme_directory() {
            Ok(d) => json_response(StatusCode::OK, &json!({"newNonce": d.new_nonce, "newAccount": d.new_account, "newOrder": d.new_order, "meta": {"externalAccountRequired": false}})),
            Err(e) => error_response(e),
        }
    })
    .await;
    finish(&s, r)
}

/// `HEAD` answers 200 and `GET` 204 (RFC 8555 section 7.2), both with the nonce.
pub(crate) async fn new_nonce(State(s): State<Arc<Shared>>, method: Method) -> Response {
    let r = tracked(&s, DeviceEndpoint::AcmeNonce, async {
        if let Err(e) = s.device.acme_directory() {
            return error_response(e);
        }
        if method == Method::HEAD { StatusCode::OK.into_response() } else { StatusCode::NO_CONTENT.into_response() }
    })
    .await;
    finish(&s, r)
}

pub(crate) async fn new_account(State(s): State<Arc<Shared>>, headers: HeaderMap, body: Body) -> Response {
    let sc = s.clone();
    serve(&s, DeviceEndpoint::AcmeAccount, &headers, body, move |bytes| async move {
        let url = sc.device.acme_url("/new-account")?;
        let a = sc.device.acme_new_account(&bytes, &url).await?;
        let mut r = json_response(if a.created { StatusCode::CREATED } else { StatusCode::OK }, &json!({"status": "valid", "orders": a.orders_url}));
        r.headers_mut().insert(LOCATION, header(&a.url));
        Ok(r)
    })
    .await
}

pub(crate) async fn account(State(s): State<Arc<Shared>>, Path(id): Path<String>, headers: HeaderMap, body: Body) -> Response {
    let sc = s.clone();
    serve(&s, DeviceEndpoint::AcmeAccount, &headers, body, move |bytes| async move {
        let url = sc.device.acme_url(&format!("/account/{id}"))?;
        let a = sc.device.acme_account(&bytes, &url, &id).await?;
        Ok(json_response(StatusCode::OK, &json!({"status": "valid", "orders": a.orders_url})))
    })
    .await
}

pub(crate) async fn account_orders(State(s): State<Arc<Shared>>, Path(id): Path<String>, headers: HeaderMap, body: Body) -> Response {
    let sc = s.clone();
    serve(&s, DeviceEndpoint::AcmeFetch, &headers, body, move |bytes| async move {
        let url = sc.device.acme_url(&format!("/account/{id}/orders"))?;
        let orders = sc.device.acme_account_orders(&bytes, &url, &id).await?;
        Ok(json_response(StatusCode::OK, &json!({"orders": orders})))
    })
    .await
}

pub(crate) async fn new_order(State(s): State<Arc<Shared>>, headers: HeaderMap, body: Body) -> Response {
    let sc = s.clone();
    serve(&s, DeviceEndpoint::AcmeNewOrder, &headers, body, move |bytes| async move {
        let url = sc.device.acme_url("/new-order")?;
        let o = sc.device.acme_new_order(&bytes, &url).await?;
        let mut r = json_response(StatusCode::CREATED, &order_json(&o));
        r.headers_mut().insert(LOCATION, header(&o.url));
        Ok(r)
    })
    .await
}

pub(crate) async fn order(State(s): State<Arc<Shared>>, Path(id): Path<String>, headers: HeaderMap, body: Body) -> Response {
    let sc = s.clone();
    serve(&s, DeviceEndpoint::AcmeFetch, &headers, body, move |bytes| async move {
        let url = sc.device.acme_url(&format!("/order/{id}"))?;
        let o = sc.device.acme_order(&bytes, &url, &id).await?;
        Ok(json_response(StatusCode::OK, &order_json(&o)))
    })
    .await
}

pub(crate) async fn authorization(State(s): State<Arc<Shared>>, Path(id): Path<String>, headers: HeaderMap, body: Body) -> Response {
    let sc = s.clone();
    serve(&s, DeviceEndpoint::AcmeFetch, &headers, body, move |bytes| async move {
        let url = sc.device.acme_url(&format!("/authz/{id}"))?;
        let a = sc.device.acme_authorization(&bytes, &url, &id).await?;
        Ok(json_response(StatusCode::OK, &authz_json(&a)))
    })
    .await
}

pub(crate) async fn challenge(State(s): State<Arc<Shared>>, Path(id): Path<String>, headers: HeaderMap, body: Body) -> Response {
    let sc = s.clone();
    serve(&s, DeviceEndpoint::AcmeChallenge, &headers, body, move |bytes| async move {
        let url = sc.device.acme_url(&format!("/chall/{id}"))?;
        let c = sc.device.acme_respond(&bytes, &url, &id).await?;
        let mut r = json_response(StatusCode::OK, &challenge_json(&c));
        r.headers_mut().insert(LINK, header(&format!("<{}>;rel=\"up\"", c.authorization_url)));
        Ok(r)
    })
    .await
}

pub(crate) async fn finalize(State(s): State<Arc<Shared>>, Path(id): Path<String>, headers: HeaderMap, body: Body) -> Response {
    let sc = s.clone();
    serve(&s, DeviceEndpoint::AcmeFinalize, &headers, body, move |bytes| async move {
        let url = sc.device.acme_url(&format!("/order/{id}/finalize"))?;
        let o = sc.device.acme_finalize(&bytes, &url, &id).await?;
        let mut r = json_response(StatusCode::OK, &order_json(&o));
        r.headers_mut().insert(LOCATION, header(&o.url));
        Ok(r)
    })
    .await
}

pub(crate) async fn certificate(State(s): State<Arc<Shared>>, Path(id): Path<String>, headers: HeaderMap, body: Body) -> Response {
    let sc = s.clone();
    serve(&s, DeviceEndpoint::AcmeFetch, &headers, body, move |bytes| async move {
        let url = sc.device.acme_url(&format!("/cert/{id}"))?;
        let chain = sc.device.acme_certificate(&bytes, &url, &id).await?;
        let pem: String = chain.iter().map(|der| pem(der)).collect();
        Ok((StatusCode::OK, [(CONTENT_TYPE, HeaderValue::from_static("application/pem-certificate-chain"))], pem).into_response())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn problems_use_the_rfcs_types_and_statuses() {
        let r = problem(AcmeProblem::BadNonce, "x");
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        assert_eq!(r.headers()[CONTENT_TYPE], "application/problem+json");
        assert_eq!(problem(AcmeProblem::OrderNotReady, "x").status(), StatusCode::FORBIDDEN);
        assert_eq!(error_response(AcmeError::Unavailable("db".into())).status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(error_response(AcmeError::Unavailable("db".into())).headers().contains_key(RETRY_AFTER));
        assert_eq!(error_response(AcmeError::Internal("secret detail".into())).status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
