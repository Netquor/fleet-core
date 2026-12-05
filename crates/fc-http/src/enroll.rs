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
    encode_handout(app, h).await
}

/// A handed-out profile as bytes: encoded, and signed with the authority when the settings say so.
pub(crate) async fn encode_handout(app: &App, h: fc_app::ProfileHandout) -> Result<(Vec<u8>, Option<String>, bool), AppError> {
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

pub(crate) fn profile_response(bytes: Vec<u8>) -> Response {
    (
        [
            (CONTENT_TYPE, HeaderValue::from_static(fc_apple::MOBILECONFIG_CONTENT_TYPE)),
            (CONTENT_DISPOSITION, HeaderValue::from_static("attachment; filename=\"enroll.mobileconfig\"")),
            (CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        bytes,
    )
        .into_response()
}

async fn enroll_profile(s: &Shared, query: Option<String>) -> Response {
    let params = query_map(query.as_deref());
    match profile_bytes(&s.device, params.get("code").map(String::as_str)).await {
        Ok((bytes, _, _)) => profile_response(bytes),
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
pub(crate) fn with_retry_after(mut r: Response) -> Response {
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

/// Apple's root certificate (Apple Root CA), the anchor of the device certificate that signs an Automated Device Enrollment
/// request. Shipped with the server; `ade.trust_roots_pem` replaces it for a test.
const APPLE_ROOT_PEM: &str = include_str!("apple-root-ca.pem");

/// The certificates in PEM text, as DER. Text that is not a certificate is skipped.
fn pem_certificates(text: &str) -> Vec<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let Some(end) = after.find(END) else { break };
        let body: String = after[..end].chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(der) = STANDARD.decode(body) {
            out.push(der);
        }
        rest = &after[end + END.len()..];
    }
    out
}

/// The roots a device certificate must chain to: Apple's, or the ones `ade.trust_roots_pem` names (which replace them).
fn trust_roots(settings: &fc_app::Settings) -> Vec<Vec<u8>> {
    match settings.text("ade.trust_roots_pem") {
        "" => pem_certificates(APPLE_ROOT_PEM),
        custom => pem_certificates(custom),
    }
}

/// `POST /enroll/ade/{profile}`: what a device in Setup Assistant posts to the `url` of its DEP profile, its machine info
/// in a CMS message signed by its own Apple-issued certificate. The signature is checked, then that the certificate
/// chains to Apple's root (without that, anyone could name any serial number), then `fc-app` decides whether this
/// serial number may enroll. Every refusal is 400, never 401: a 401 has meaning to a device.
pub(crate) async fn enroll_ade(State(s): State<Arc<Shared>>, axum::extract::Path(profile): axum::extract::Path<String>, headers: HeaderMap, body: Body) -> Response {
    tracked(&s, DeviceEndpoint::EnrollAde, ade_profile(&s, &profile, &headers, body)).await
}

async fn ade_profile(s: &Shared, profile: &str, headers: &HeaderMap, body: Body) -> Response {
    let settings = s.app.settings();
    let max = usize::try_from(settings.max_body_bytes()).unwrap_or(usize::MAX).min(1 << 20);
    let body = match read_body(headers, body, max).await {
        Ok(b) => b,
        Err(status) => return status.into_response(),
    };
    let message = match fc_apple::decode_ade_message(&body) {
        Ok(m) => m,
        Err(e) => {
            tracing::info!(error = %e, "an Automated Device Enrollment request was not understood");
            return StatusCode::BAD_REQUEST.into_response();
        }
    };
    if let Err(e) = fc_apple::verify_chain_to(&trust_roots(&settings), &message.certificates_der, &message.signer_der, time::OffsetDateTime::now_utc()) {
        tracing::info!(error = %e, "an Automated Device Enrollment request is not signed by a certificate that chains to Apple's root");
        return StatusCode::BAD_REQUEST.into_response();
    }
    match s.device.ade_handout(profile, &message.request).await {
        Ok(h) => match encode_handout(&s.device, h).await {
            Ok((bytes, _, _)) => profile_response(bytes),
            Err(e) => {
                let status = status_of(&e);
                tracing::warn!(status = status.as_u16(), error = %e, "the enrollment profile of an Automated Device Enrollment request could not be made");
                with_retry_after(status.into_response())
            }
        },
        Err(AppError::NotConfigured(m)) => {
            tracing::warn!(reason = %m, "Automated Device Enrollment refused: the server is not set up for enrollment");
            with_retry_after((StatusCode::SERVICE_UNAVAILABLE, [(CONTENT_TYPE, "text/plain; charset=utf-8")], m).into_response())
        }
        Err(e) => {
            let status = status_of(&e);
            if status.is_server_error() {
                tracing::warn!(status = status.as_u16(), error = %e, "Automated Device Enrollment failed");
            } else {
                tracing::info!(status = status.as_u16(), error = %e, "Automated Device Enrollment refused");
            }
            with_retry_after(status.into_response())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apples_root_is_built_in_and_a_setting_replaces_it() {
        let apple = pem_certificates(APPLE_ROOT_PEM);
        assert_eq!(apple.len(), 1, "one certificate: Apple Root CA");
        assert!(apple[0].len() > 1000 && apple[0][0] == 0x30, "DER");
        assert!(pem_certificates("no certificate here").is_empty());
        let two = format!("{APPLE_ROOT_PEM}\nnoise\n{APPLE_ROOT_PEM}");
        assert_eq!(pem_certificates(&two).len(), 2);
        assert!(pem_certificates("-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----").is_empty(), "undecodable text is skipped, never trusted");
    }
}
