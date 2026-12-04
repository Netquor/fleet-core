//! The device endpoints: `/mdm` (check-ins and command reports share one URL, told apart by Content-Type) and
//! `/checkin` (check-ins only).
//!
//! What a device is told never contains internal error text; that goes to the log, without tokens or plists.

use crate::{DeviceCert, Shared};
use axum::body::Body;
use axum::extract::State;
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use fc_app::{AppError, CheckInReply};
use fc_domain::{CheckIn, Identity};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use std::sync::Arc;

const CHECKIN_TYPE: &str = "application/x-apple-aspen-mdm-checkin";

/// What a certificate problem is answered with. The Go code answered 400 for a missing certificate, with a
/// comment that a 401 might make a device unenroll; Apple unenrolls on 410 only, and 401 tells a device with a
/// wrong certificate that retrying the same request is pointless.
const NOT_AUTHENTICATED: StatusCode = StatusCode::UNAUTHORIZED;

pub(crate) async fn mdm(State(s): State<Arc<Shared>>, headers: HeaderMap, body: Body) -> Response {
    let checkin = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.trim_start().as_bytes().get(..CHECKIN_TYPE.len()).is_some_and(|p| p.eq_ignore_ascii_case(CHECKIN_TYPE.as_bytes())));
    handle(&s, &headers, body, checkin).await
}

pub(crate) async fn checkin(State(s): State<Arc<Shared>>, headers: HeaderMap, body: Body) -> Response {
    handle(&s, &headers, body, true).await
}

async fn handle(s: &Shared, headers: &HeaderMap, body: Body, checkin: bool) -> Response {
    let body = match read_body(headers, body, s.cfg.max_body_bytes).await {
        Ok(b) => b,
        Err(status) => {
            tracing::info!(status = status.as_u16(), "device request body refused");
            return status.into_response();
        }
    };
    let der = match certificate(s, headers, &body) {
        Ok(d) => d,
        Err(why) => {
            tracing::info!(status = NOT_AUTHENTICATED.as_u16(), reason = %why, "device certificate refused");
            return NOT_AUTHENTICATED.into_response();
        }
    };
    let hash = fc_apple::cert_sha256(&der);
    if checkin {
        check_in(s, &body, &hash).await
    } else {
        command_report(s, &body, &hash).await
    }
}

async fn check_in(s: &Shared, body: &Bytes, hash: &[u8; 32]) -> Response {
    let (identity, msg) = match fc_apple::decode_checkin(body) {
        Ok(v) => v,
        Err(e) => {
            tracing::info!(status = 400, error = %e, "check-in not understood");
            return StatusCode::BAD_REQUEST.into_response();
        }
    };
    let message_type = msg.message_type();
    // Apple: a server that does not do UserAuthenticate answers 410 and the device stops asking. The other two
    // messages are simply not served yet.
    let unsupported = if matches!(msg, CheckIn::UserAuthenticate { .. }) { StatusCode::GONE } else { StatusCode::NOT_IMPLEMENTED };
    match s.app.check_in(&identity, msg, body, hash).await {
        Ok(CheckInReply::Empty) => {
            tracing::debug!(message_type, who = who(&identity), "check-in handled");
            StatusCode::OK.into_response()
        }
        Ok(CheckInReply::BootstrapToken(t)) => plist(fc_apple::bootstrap_token_response(&t)),
        Ok(CheckInReply::NotImplemented) => {
            tracing::info!(message_type, who = who(&identity), status = unsupported.as_u16(), "check-in message not supported");
            unsupported.into_response()
        }
        Err(e) => refuse(&e, message_type, &identity),
    }
}

async fn command_report(s: &Shared, body: &Bytes, hash: &[u8; 32]) -> Response {
    let (identity, report) = match fc_apple::decode_report(body) {
        Ok(v) => v,
        Err(e) => {
            tracing::info!(status = 400, error = %e, "command report not understood");
            return StatusCode::BAD_REQUEST.into_response();
        }
    };
    match s.app.command_report(&identity, report, hash).await {
        Ok(Some(cmd)) => plist(cmd.payload),
        Ok(None) => StatusCode::OK.into_response(),
        Err(e) => refuse(&e, "CommandReport", &identity),
    }
}

/// The device's certificate as DER, or why there is none.
fn certificate(s: &Shared, headers: &HeaderMap, body: &[u8]) -> Result<Vec<u8>, String> {
    match &s.cert {
        DeviceCert::Signature => {
            let h = headers.get("mdm-signature").ok_or("no Mdm-Signature header")?;
            let h = h.to_str().map_err(|_| "Mdm-Signature is not text")?;
            fc_apple::verify_mdm_signature(h, body).map_err(|e| e.to_string())
        }
        DeviceCert::Header(name) => {
            let h = headers.get(name).ok_or_else(|| format!("no {name} header"))?;
            let h = h.to_str().map_err(|_| format!("{name} is not text"))?;
            fc_apple::cert_from_header(h).map_err(|e| e.to_string())
        }
    }
}

async fn read_body(headers: &HeaderMap, body: Body, max: usize) -> Result<Bytes, StatusCode> {
    let declared = headers.get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > max as u64) {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    match Limited::new(body, max).collect().await {
        Ok(c) => Ok(c.to_bytes()),
        Err(e) if e.downcast_ref::<LengthLimitError>().is_some() => Err(StatusCode::PAYLOAD_TOO_LARGE),
        Err(_) => Err(StatusCode::BAD_REQUEST),
    }
}

fn who(i: &Identity) -> &str {
    i.udid.as_deref().or(i.enrollment_id.as_deref()).unwrap_or("")
}

/// A response with a plist body.
fn plist(body: Vec<u8>) -> Response {
    ([(CONTENT_TYPE, HeaderValue::from_static("application/xml"))], body).into_response()
}

/// The status a device is told for a failed use case.
pub(crate) fn status_of(e: &AppError) -> StatusCode {
    match e {
        AppError::Unauthorized(_) => NOT_AUTHENTICATED,
        AppError::Invalid(_) | AppError::NotFound(_) => StatusCode::BAD_REQUEST,
        AppError::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        AppError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn refuse(e: &AppError, message_type: &str, identity: &Identity) -> Response {
    let status = status_of(e);
    if status.is_server_error() {
        tracing::warn!(message_type, who = who(identity), status = status.as_u16(), error = %e, "device request failed");
    } else {
        tracing::info!(message_type, who = who(identity), status = status.as_u16(), error = %e, "device request refused");
    }
    let mut r = status.into_response();
    if status == StatusCode::SERVICE_UNAVAILABLE {
        r.headers_mut().insert(RETRY_AFTER, HeaderValue::from_static("30"));
    }
    r
}
