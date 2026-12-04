//! The two device-facing identity endpoints: `GET /enroll?code=...` hands out the enrollment profile, and `/scep` is the
//! SCEP server (RFC 8894) a device gets its certificate from. Neither takes the API key: the code and the one-use
//! challenge are what authorize them.
//!
//! Nothing here logs the code, the query string or a SCEP message: the code and the challenge are secrets.

use crate::device::{read_body, retry_after, status_of, tracked};
use crate::Shared;
use axum::body::Body;
use axum::extract::{RawQuery, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, RETRY_AFTER};
use fc_app::DeviceEndpoint;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use fc_app::{App, AppError, MAX_SCEP_MESSAGE};
use std::collections::HashMap;
use std::sync::Arc;

/// The profile for a code (or an open enrollment), encoded and, when the settings say so, signed. Shared by `/enroll`
/// and the management API's `Profile`. Returns the bytes, the link they were made for and whether they are signed.
pub(crate) async fn profile_bytes(app: &App, code: Option<&str>) -> Result<(Vec<u8>, Option<String>, bool), AppError> {
    let h = app.handout_profile(code).await?;
    let plain = fc_apple::build_enrollment_profile(&h.profile).map_err(AppError::from)?;
    let bytes = if h.sign { app.sign_profile(plain).await? } else { plain };
    Ok((bytes, h.link_id, h.sign))
}

fn query_map(q: Option<&str>) -> HashMap<String, String> {
    q.filter(|q| q.len() <= 8192).and_then(|q| serde_urlencoded::from_str(q).ok()).unwrap_or_default()
}

/// `GET /enroll?code=...`. An unknown, expired, used-up or revoked code is the same bare 404.
pub(crate) async fn enroll(State(s): State<Arc<Shared>>, RawQuery(query): RawQuery) -> Response {
    tracked(&s, DeviceEndpoint::Enroll, enroll_profile(&s, query)).await
}

async fn enroll_profile(s: &Shared, query: Option<String>) -> Response {
    let params = query_map(query.as_deref());
    match profile_bytes(&s.device, params.get("code").map(String::as_str)).await {
        Ok((bytes, _, _)) => (
            [
                (CONTENT_TYPE, HeaderValue::from_static(fc_apple::MOBILECONFIG_CONTENT_TYPE)),
                (CONTENT_DISPOSITION, HeaderValue::from_static("attachment; filename=\"enroll.mobileconfig\"")),
                (CACHE_CONTROL, HeaderValue::from_static("no-store")),
            ],
            bytes,
        )
            .into_response(),
        Err(AppError::NotFound(_)) => StatusCode::NOT_FOUND.into_response(),
        // What the operator still has to set up; it names no secret and tells nothing about any code.
        Err(AppError::NotConfigured(m)) => {
            tracing::warn!(reason = %m, "enrollment refused: the server is not set up for it");
            (StatusCode::SERVICE_UNAVAILABLE, [(CONTENT_TYPE, "text/plain; charset=utf-8")], m).into_response()
        }
        Err(e) => {
            let status = status_of(&e);
            tracing::warn!(status = status.as_u16(), error = %e, "enrollment profile failed");
            with_retry_after(status.into_response())
        }
    }
}

fn text(status: StatusCode, content_type: &'static str, body: impl Into<axum::body::Bytes>) -> Response {
    (status, [(CONTENT_TYPE, HeaderValue::from_static(content_type))], body.into()).into_response()
}

/// `GET` or `POST /scep?operation=GetCACaps|GetCACert|PKIOperation`. The PKIOperation message is the POST body, or
/// base64 in the `message` parameter of a GET. A refused request is answered with a failure CertRep and HTTP 200, as
/// SCEP wants; HTTP errors are only for what is not SCEP at all.
pub(crate) async fn scep(State(s): State<Arc<Shared>>, method: Method, RawQuery(query): RawQuery, headers: HeaderMap, body: Body) -> Response {
    tracked(&s, DeviceEndpoint::Scep, scep_request(&s, method, query, headers, body)).await
}

/// A 503 tells a device when to come back.
fn with_retry_after(mut r: Response) -> Response {
    if r.status() == StatusCode::SERVICE_UNAVAILABLE {
        r.headers_mut().insert(RETRY_AFTER, retry_after());
    }
    r
}

async fn scep_request(s: &Shared, method: Method, query: Option<String>, headers: HeaderMap, body: Body) -> Response {
    let params = query_map(query.as_deref());
    let fail = |e: AppError| -> Response {
        let status = status_of(&e);
        if status.is_server_error() {
            tracing::warn!(status = status.as_u16(), error = %e, "SCEP request failed");
        }
        with_retry_after(status.into_response())
    };
    match params.get("operation").map(String::as_str) {
        Some("GetCACaps") => match s.device.scep_capabilities() {
            Ok(c) => text(StatusCode::OK, "text/plain", c),
            Err(e) => fail(e),
        },
        Some("GetCACert") => match s.device.scep_ca_certificate() {
            Ok(der) => text(StatusCode::OK, "application/x-x509-ca-cert", der),
            Err(e) => fail(e),
        },
        Some("PKIOperation") => {
            let message = if method == Method::POST {
                match read_body(&headers, body, MAX_SCEP_MESSAGE).await {
                    Ok(b) => b.to_vec(),
                    Err(status) => return status.into_response(),
                }
            } else {
                // A `+` in the base64 arrives as a space once the query is decoded.
                match params.get("message").map(|m| m.replace(' ', "+")).and_then(|m| STANDARD.decode(m).ok()) {
                    Some(m) if m.len() <= MAX_SCEP_MESSAGE => m,
                    _ => return StatusCode::BAD_REQUEST.into_response(),
                }
            };
            if message.is_empty() {
                return StatusCode::BAD_REQUEST.into_response();
            }
            match s.device.scep_pki_operation(message).await {
                Ok(reply) => text(StatusCode::OK, "application/x-pki-message", reply),
                Err(e) => fail(e),
            }
        }
        _ => StatusCode::BAD_REQUEST.into_response(),
    }
}
