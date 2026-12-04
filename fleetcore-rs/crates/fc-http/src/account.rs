//! Account-driven enrollment over HTTP (Apple, "Onboarding users with account-driven enrollment"): service discovery, the
//! web sign-in step, and the endpoints a device asks for its enrollment profile.
//!
//! The one place a device is answered 401: the first request of an enrollment must be, with `WWW-Authenticate: Bearer
//! method="apple-as-web", url="..."`, because that is how the device learns where to sign the person in. Everything else
//! that is refused is 400, 403, 404 or 503, never 401.
//!
//! Nothing here logs the token, the grant or a query string: they are credentials.

use crate::device::{read_body, status_of, tracked};
use crate::enroll::{encode_handout, profile_response, with_retry_after};
use crate::Shared;
use axum::body::Body;
use axum::extract::{RawQuery, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, LOCATION, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use fc_app::{AccountDevice, AccountHandout, AccountMode, AppError, AuthStep, DeviceEndpoint};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;

/// The scheme Apple's web sign-in listens for (`ASWebAuthenticationSession`'s callback scheme).
const CALLBACK: &str = "apple-remotemanagement-user-login://authentication-results";

fn query_map(q: Option<&str>) -> BTreeMap<String, String> {
    q.filter(|q| q.len() <= 8192).and_then(|q| serde_urlencoded::from_str::<Vec<(String, String)>>(q).ok()).unwrap_or_default().into_iter().take(32).collect()
}

fn plain(status: StatusCode, text: &str) -> Response {
    (status, [(CONTENT_TYPE, "text/plain; charset=utf-8")], text.to_owned()).into_response()
}

/// `GET /.well-known/com.apple.remotemanagement`: the discovery document. `user-identifier` and `model-family` are sent by
/// the device; fleetcore does not decide on them (a product that does serves this URL itself and redirects here with
/// `?type=byod` or `?type=adde`). Off, or a type not offered: 404, so the device tries Apple's own discovery.
pub(crate) async fn discovery(State(s): State<Arc<Shared>>, RawQuery(query): RawQuery) -> Response {
    tracked(&s, DeviceEndpoint::AccountDiscovery, async {
        let q = query_map(query.as_deref());
        match s.device.account_discovery(q.get("type").map(String::as_str)).await {
            Ok(d) => (
                StatusCode::OK,
                [(CONTENT_TYPE, HeaderValue::from_static("application/json")), (CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                json!({"Servers": [{"Version": d.version, "BaseURL": d.base_url}]}).to_string(),
            )
                .into_response(),
            Err(AppError::NotFound(_)) => StatusCode::NOT_FOUND.into_response(),
            Err(e) => failure(&e, "service discovery failed"),
        }
    })
    .await
}

fn failure(e: &AppError, what: &str) -> Response {
    let status = status_of(e);
    if status.is_server_error() {
        tracing::warn!(status = status.as_u16(), error = %e, "{what}");
    } else {
        tracing::info!(status = status.as_u16(), error = %e, "{what}");
    }
    match e {
        // What the operator still has to set up; it names no secret.
        AppError::NotConfigured(m) => with_retry_after(plain(StatusCode::SERVICE_UNAVAILABLE, m)),
        _ => with_retry_after(status.into_response()),
    }
}

/// `GET /enroll/account/authenticate`: what the device's web sign-in opens. Without a `grant` it sends the browser on to the
/// product's sign-in page; with one (the product sends the browser back with it) it answers 308 to Apple's callback scheme
/// with the access token, which is how the device gets it.
pub(crate) async fn authenticate(State(s): State<Arc<Shared>>, RawQuery(query): RawQuery) -> Response {
    tracked(&s, DeviceEndpoint::AccountAuthenticate, async {
        let q = query_map(query.as_deref());
        match s.device.account_authenticate(&q).await {
            Ok(AuthStep::Redirect(url)) => match HeaderValue::from_str(&url) {
                Ok(v) => (StatusCode::FOUND, [(LOCATION, v), (CACHE_CONTROL, HeaderValue::from_static("no-store"))]).into_response(),
                Err(_) => plain(StatusCode::SERVICE_UNAVAILABLE, "the sign-in address is not valid"),
            },
            // Apple: a 308 with a Location in the callback scheme and an `access-token` item.
            Ok(AuthStep::Complete { access_token }) => {
                let location = format!("{CALLBACK}?access-token={access_token}");
                match HeaderValue::from_str(&location) {
                    Ok(v) => (StatusCode::PERMANENT_REDIRECT, [(LOCATION, v), (CACHE_CONTROL, HeaderValue::from_static("no-store"))]).into_response(),
                    Err(_) => plain(StatusCode::INTERNAL_SERVER_ERROR, "the access token cannot be sent"),
                }
            }
            // Apple: a failed authentication is "an appropriate HTTP error response code that terminates the enrollment".
            Err(AppError::Unauthorized(m)) => plain(StatusCode::FORBIDDEN, &m),
            Err(e) => failure(&e, "account sign-in failed"),
        }
    })
    .await
}

/// `Authorization: Bearer <token>`.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let v = headers.get(AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = v.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim()).filter(|t| !t.is_empty())
}

pub(crate) async fn enroll_byod(State(s): State<Arc<Shared>>, headers: HeaderMap, body: Body) -> Response {
    tracked(&s, DeviceEndpoint::AccountEnroll, enroll(&s, AccountMode::Byod, &headers, body)).await
}

pub(crate) async fn enroll_adde(State(s): State<Arc<Shared>>, headers: HeaderMap, body: Body) -> Response {
    tracked(&s, DeviceEndpoint::AccountEnroll, enroll(&s, AccountMode::Adde, &headers, body)).await
}

/// `POST /enroll/account/{byod,adde}`: the device asks for its profile. Without a good access token: 401 and where to sign
/// in. With one: the profile, with the person's Managed Apple Account in it (and no `AccessRights` for a User Enrollment).
async fn enroll(s: &Shared, mode: AccountMode, headers: &HeaderMap, body: Body) -> Response {
    let settings = s.app.settings();
    let max = usize::try_from(settings.max_body_bytes()).unwrap_or(usize::MAX).min(1 << 20);
    let body = match read_body(headers, body, max).await {
        Ok(b) => b,
        Err(status) => return status.into_response(),
    };
    let req = match fc_apple::decode_account_request(&body) {
        Ok(r) => r,
        Err(e) => {
            tracing::info!(error = %e, "an account-driven enrollment request was not understood");
            return StatusCode::BAD_REQUEST.into_response();
        }
    };
    let device = AccountDevice { language: req.language, product: req.product, version: req.version };
    match s.device.account_handout(bearer(headers), mode, &device).await {
        Ok(AccountHandout::Challenge { authenticate_url }) => {
            let challenge = format!("Bearer method=\"apple-as-web\", url=\"{authenticate_url}\"");
            let mut r = StatusCode::UNAUTHORIZED.into_response();
            if let Ok(v) = HeaderValue::from_str(&challenge) {
                r.headers_mut().insert(WWW_AUTHENTICATE, v);
            }
            r
        }
        Ok(AccountHandout::Profile(h)) => match encode_handout(&s.device, *h).await {
            Ok((bytes, _, _)) => profile_response(bytes),
            Err(e) => failure(&e, "the enrollment profile of an account-driven enrollment could not be made"),
        },
        Err(AppError::NotFound(_)) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => failure(&e, "account-driven enrollment failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bearer_token_is_read_from_the_authorization_header() {
        let mut h = HeaderMap::new();
        assert_eq!(bearer(&h), None);
        h.insert(AUTHORIZATION, HeaderValue::from_static("Bearer abc123"));
        assert_eq!(bearer(&h), Some("abc123"));
        h.insert(AUTHORIZATION, HeaderValue::from_static("bearer  spaced "));
        assert_eq!(bearer(&h), Some("spaced"));
        for bad in ["Basic abc", "Bearer", "Bearer ", "abc"] {
            h.insert(AUTHORIZATION, HeaderValue::from_str(bad).unwrap());
            assert_eq!(bearer(&h), None, "{bad}");
        }
    }

    #[test]
    fn queries_are_bounded_and_decoded() {
        let q = query_map(Some("user-identifier=a%40b.example&type=adde"));
        assert_eq!(q.get("user-identifier").map(String::as_str), Some("a@b.example"));
        assert!(query_map(Some(&"a=1&".repeat(5000))).is_empty(), "an oversized query is ignored");
        assert!(query_map(None).is_empty());
    }
}
