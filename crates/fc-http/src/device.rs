//! The device endpoints: `/mdm` (check-ins and command reports share one URL, told apart by Content-Type) and
//! `/checkin` (check-ins only).
//!
//! What a device is told never contains internal error text; that goes to the log, without tokens or plists.

use crate::Shared;
use axum::body::Body;
use axum::extract::{RawQuery, State};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use fc_app::settings::Settings;
use fc_app::{AppError, CheckInReply, DeviceCert, DeviceEndpoint, Metrics, Outcome, Refusal};
use fc_domain::{CheckIn, Identity};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

const CHECKIN_TYPE: &str = "application/x-apple-aspen-mdm-checkin";

/// What a missing or refused certificate is answered with: 400, never 401. A 401 has meaning in the MDM protocol and
/// may make a device unenroll itself, so the answer here is deliberately 400.
/// A device told 400 simply tries again later, which is also right once a person has approved a certificate exception.
const NOT_AUTHENTICATED: StatusCode = StatusCode::BAD_REQUEST;

pub(crate) async fn mdm(State(s): State<Arc<Shared>>, headers: HeaderMap, RawQuery(query): RawQuery, body: Body) -> Response {
    let checkin = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.trim_start().as_bytes().get(..CHECKIN_TYPE.len()).is_some_and(|p| p.eq_ignore_ascii_case(CHECKIN_TYPE.as_bytes())));
    let endpoint = if checkin { DeviceEndpoint::CheckIn } else { DeviceEndpoint::Command };
    tracked(&s, endpoint, handle(&s, &headers, query.as_deref(), body, checkin)).await
}

pub(crate) async fn checkin(State(s): State<Arc<Shared>>, headers: HeaderMap, RawQuery(query): RawQuery, body: Body) -> Response {
    tracked(&s, DeviceEndpoint::CheckIn, handle(&s, &headers, query.as_deref(), body, true)).await
}

/// What a device that is turned away is told to wait before it tries again: 15 to 45 seconds, a different one each
/// time, so devices refused together do not come back together.
const RETRY_AFTER_MIN: u64 = 15;
const RETRY_AFTER_SPREAD: u64 = 31;
/// The same for a request refused while this instance has woken devices that have not answered yet: 2 to 8 seconds.
/// A device that was woken for a command and is told to wait half a minute turns a moment of overload into a half-minute
/// delay of that command (nothing wakes it again for an hour). The wake-up pacing keeps the load the wake-ups cause
/// within what is being served, so the devices that come back early are few, and the spread keeps them from arriving
/// together.
const RETRY_AFTER_WAKING_MIN: u64 = 2;
const RETRY_AFTER_WAKING_SPREAD: u64 = 7;

fn random() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    // A fresh `RandomState` is seeded randomly: all the randomness this needs.
    std::collections::hash_map::RandomState::new().build_hasher().finish()
}

pub(crate) fn retry_after() -> HeaderValue {
    HeaderValue::from(RETRY_AFTER_MIN + random() % RETRY_AFTER_SPREAD)
}

/// `Retry-After` for a device request refused now: short while this instance is waiting for devices it woke, the
/// usual 15 to 45 seconds otherwise.
pub(crate) fn retry_after_for(waking: bool) -> HeaderValue {
    if waking {
        HeaderValue::from(RETRY_AFTER_WAKING_MIN + random() % RETRY_AFTER_WAKING_SPREAD)
    } else {
        retry_after()
    }
}

/// 503 with a jittered `Retry-After`: the answer to a device that cannot be served now.
pub(crate) fn unavailable(waking: bool) -> Response {
    let mut r = StatusCode::SERVICE_UNAVAILABLE.into_response();
    r.headers_mut().insert(RETRY_AFTER, retry_after_for(waking));
    r
}

/// Counts a request being served, so `device.max_in_flight` can be enforced and shown.
struct InFlight<'a>(&'a Metrics);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.in_flight_exit();
    }
}

/// Runs a device request under the in-flight limit and records it. Over the limit the request is answered 503
/// before `work` is polled, so its body is never read and nothing is checked or fetched: a storm waits at the load
/// balancer or on the devices instead of piling up in this process.
pub(crate) async fn tracked<F: Future<Output = Response>>(s: &Shared, endpoint: DeviceEndpoint, work: F) -> Response {
    let m: &Metrics = s.app.metrics();
    let before = m.in_flight_enter();
    let _in_flight = InFlight(m);
    if before >= s.app.device_in_flight_limit() as i64 {
        m.device_refused(endpoint, Refusal::InFlight);
        return unavailable(s.app.waking());
    }
    let started = Instant::now();
    // A request that hangs on a connection that went half open (a server that vanished without closing it) must not hold
    // a device, a connection and a slot of the in-flight limit for as long as TCP takes to notice. Giving up is the same
    // answer as a refused connection: the device tries again later, and the pool drops what it opened before.
    let response = match tokio::time::timeout(s.app.settings().device_request_timeout, work).await {
        Ok(r) => r,
        Err(_) => {
            tracing::warn!(endpoint = ?endpoint, "a device request ran past device.request_timeout_ms (the database did not answer); answered 503");
            s.app.note_database_stall();
            unavailable(s.app.waking())
        }
    };
    m.device_request(endpoint, Outcome::of_status(response.status().as_u16()), started.elapsed());
    response
}

async fn handle(s: &Shared, headers: &HeaderMap, query: Option<&str>, body: Body, checkin: bool) -> Response {
    // One snapshot per request: a settings change applies to the next request, never half way through this one.
    let settings = s.app.settings();
    let max = usize::try_from(settings.max_body_bytes()).unwrap_or(usize::MAX);
    let body = match read_body(headers, body, max).await {
        Ok(b) => b,
        Err(status) => {
            tracing::info!(status = status.as_u16(), "device request body refused");
            return status.into_response();
        }
    };
    let signer = match certificate(&settings, headers, &body) {
        Ok(d) => d,
        Err(why) => {
            tracing::info!(status = NOT_AUTHENTICATED.as_u16(), reason = %why, "device certificate refused");
            return NOT_AUTHENTICATED.into_response();
        }
    };
    let hash = fc_apple::cert_sha256(&signer.der);
    let params = url_params(query);
    let cert = DeviceCert::with_subject(&hash, &signer.subject).with_der(&signer.der).with_params(&params);
    if checkin {
        check_in(s, &body, cert).await
    } else {
        command_report(s, &body, cert).await
    }
}

async fn check_in(s: &Shared, body: &Bytes, cert: DeviceCert<'_>) -> Response {
    let (identity, msg) = match fc_apple::decode_checkin(body) {
        Ok(v) => v,
        Err(e) => {
            tracing::info!(status = 400, error = %e, "check-in not understood");
            return StatusCode::BAD_REQUEST.into_response();
        }
    };
    let message_type = msg.message_type();
    let started = Instant::now();
    // Apple: a server that does not do UserAuthenticate answers 410 and the device stops asking. The other two
    // messages are simply not served yet.
    let unsupported = if matches!(msg, CheckIn::UserAuthenticate { .. }) { StatusCode::GONE } else { StatusCode::NOT_IMPLEMENTED };
    let response = match s.device.check_in(&identity, msg, body, cert).await {
        Ok(CheckInReply::Empty) => {
            tracing::debug!(message_type, who = who(&identity), "check-in handled");
            StatusCode::OK.into_response()
        }
        Ok(CheckInReply::BootstrapToken(t)) => plist(fc_apple::bootstrap_token_response(&t)),
        Ok(CheckInReply::Json(body)) => json(body),
        // A declaration the device's manifest does not name: Apple's protocol answers 404, and the device syncs again.
        Err(AppError::NotFound(why)) if message_type == "DeclarativeManagement" => {
            tracing::info!(message_type, who = who(&identity), status = 404, reason = %why, "declaration not found");
            StatusCode::NOT_FOUND.into_response()
        }
        Ok(CheckInReply::NotImplemented) => {
            tracing::info!(message_type, who = who(&identity), status = unsupported.as_u16(), "check-in message not supported");
            unsupported.into_response()
        }
        Err(e) => refuse(s, &e, message_type, &identity),
    };
    s.app.metrics().checkin_message(message_type, Outcome::of_status(response.status().as_u16()), started.elapsed());
    response
}

async fn command_report(s: &Shared, body: &Bytes, cert: DeviceCert<'_>) -> Response {
    let (identity, report) = match fc_apple::decode_report(body) {
        Ok(v) => v,
        Err(e) => {
            tracing::info!(status = 400, error = %e, "command report not understood");
            return StatusCode::BAD_REQUEST.into_response();
        }
    };
    // The answer to a ProfileList command says which profiles the device has: drift is judged against it.
    let inventory = (report.status == fc_domain::ReportStatus::Acknowledged).then(|| fc_apple::profile_list_identifiers(&report.raw)).flatten();
    let result = s.device.command_report(&identity, report, cert).await;
    if let (Some(ids), Ok(_), Ok(who_is)) = (inventory, &result, identity.resolve()) {
        if let Err(e) = s.device.record_profile_inventory(&who_is.id, &ids).await {
            tracing::warn!(error = %e, "could not record a profile list");
        }
    }
    match result {
        Ok(Some(cmd)) => plist(cmd.payload),
        Ok(None) => StatusCode::OK.into_response(),
        Err(e) => refuse(s, &e, "CommandReport", &identity),
    }
}

/// The device's certificate and its subject, or why there is none. The certificate is parsed once, by the call that
/// checks it (the CMS signature, or the header's well-formedness); the subject comes from that parse.
fn certificate(settings: &Settings, headers: &HeaderMap, body: &[u8]) -> Result<fc_apple::DeviceCertificate, String> {
    if settings.cert_source() == "header" {
        let name = settings.cert_header();
        let h = headers.get(name).ok_or_else(|| format!("no {name} header"))?;
        let h = h.to_str().map_err(|_| format!("{name} is not text"))?;
        fc_apple::device_cert_from_header(h).map_err(|e| e.to_string())
    } else {
        let h = headers.get("mdm-signature").ok_or("no Mdm-Signature header")?;
        let h = h.to_str().map_err(|_| "Mdm-Signature is not text")?;
        fc_apple::verify_mdm_signer(h, body).map_err(|e| e.to_string())
    }
}

/// The query parameters of the URL the device called, as an enrollment link put them in the profile. Bounded: a
/// query that is too long or has too many parameters is read as far as the bounds allow, never refused, since these
/// only decorate events. The first value of a repeated name wins.
pub(crate) fn url_params(query: Option<&str>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(q) = query.filter(|q| !q.is_empty() && q.len() <= 4096) else { return out };
    for (k, v) in serde_urlencoded::from_str::<Vec<(String, String)>>(q).unwrap_or_default() {
        if out.len() < 32 && k.len() <= 64 && v.len() <= 256 {
            out.entry(k).or_insert(v);
        }
    }
    out
}

pub(crate) async fn read_body(headers: &HeaderMap, body: Body, max: usize) -> Result<Bytes, StatusCode> {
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

/// A response with a JSON body.
fn json(body: Vec<u8>) -> Response {
    ([(CONTENT_TYPE, HeaderValue::from_static("application/json"))], body).into_response()
}

/// A response with a plist body.
fn plist(body: Vec<u8>) -> Response {
    ([(CONTENT_TYPE, HeaderValue::from_static("application/xml"))], body).into_response()
}

/// The status a device is told for a failed use case.
pub(crate) fn status_of(e: &AppError) -> StatusCode {
    match e {
        AppError::Unauthorized(_) => NOT_AUTHENTICATED,
        AppError::Invalid(_) | AppError::Unprocessable(_) | AppError::NotFound(_) | AppError::Conflict(_) => StatusCode::BAD_REQUEST,
        AppError::Unavailable(_) | AppError::NotConfigured(_) => StatusCode::SERVICE_UNAVAILABLE,
        AppError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn refuse(s: &Shared, e: &AppError, message_type: &str, identity: &Identity) -> Response {
    let status = status_of(e);
    if status.is_server_error() {
        tracing::warn!(message_type, who = who(identity), status = status.as_u16(), error = %e, "device request failed");
    } else {
        tracing::info!(message_type, who = who(identity), status = status.as_u16(), error = %e, "device request refused");
    }
    let mut r = status.into_response();
    if status == StatusCode::SERVICE_UNAVAILABLE {
        r.headers_mut().insert(RETRY_AFTER, retry_after_for(s.app.waking()));
    }
    r
}

#[cfg(test)]
mod retry_after_tests {
    use super::*;

    fn secs(v: HeaderValue) -> u64 {
        v.to_str().unwrap().parse().unwrap()
    }

    #[test]
    fn a_refused_device_waits_two_to_eight_seconds_while_wake_ups_are_out_and_fifteen_to_forty_five_otherwise() {
        let (mut waking, mut idle) = ((u64::MAX, 0), (u64::MAX, 0));
        for _ in 0..2000 {
            let w = secs(retry_after_for(true));
            let i = secs(retry_after_for(false));
            waking = (waking.0.min(w), waking.1.max(w));
            idle = (idle.0.min(i), idle.1.max(i));
        }
        assert!(waking.0 >= 2 && waking.1 <= 8, "{waking:?}");
        assert!(waking.1 - waking.0 >= 4, "the answers must be spread: {waking:?}");
        assert!(idle.0 >= 15 && idle.1 <= 45, "{idle:?}");
        assert!(idle.1 - idle.0 >= 20, "the answers must be spread: {idle:?}");
    }
}
