//! The API key check, once, in front of every management call.

use crate::Shared;
use axum::extract::{Request, State};
use axum::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use fc_api::connectrpc::error::ConnectError;
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Every Connect service path starts with its package.
const API_PREFIX: &str = "/fleetcore.v1.";

pub(crate) async fn require_key(State(s): State<Arc<Shared>>, req: Request, next: Next) -> Response {
    if !req.uri().path().starts_with(API_PREFIX) || key_ok(req.headers(), &s.key_digest) {
        return next.run(req).await;
    }
    s.app.metrics().management_auth_failure();
    let mut r = ConnectError::unauthenticated(
        "a valid API key is required: send it as the HTTP Basic password or as `Authorization: Bearer <key>`",
    )
    .into_response();
    r.headers_mut().insert(WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"fleetcore\", Bearer"));
    r
}

/// The key the caller sent: the Bearer token, or the password of HTTP Basic (the user name is not checked, as
/// in the Go fleetcore).
fn presented_key(headers: &HeaderMap) -> Option<Vec<u8>> {
    let v = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, rest) = v.split_once(' ')?;
    let rest = rest.trim();
    if scheme.eq_ignore_ascii_case("bearer") {
        Some(rest.as_bytes().to_vec())
    } else if scheme.eq_ignore_ascii_case("basic") {
        let decoded = STANDARD.decode(rest).ok()?;
        let pos = decoded.iter().position(|b| *b == b':')?;
        Some(decoded[pos + 1..].to_vec())
    } else {
        None
    }
}

pub(crate) fn key_ok(headers: &HeaderMap, expected: &[u8; 32]) -> bool {
    match presented_key(headers) {
        Some(k) => ct_eq(&Sha256::digest(&k).into(), expected),
        None => false,
    }
}

/// Compares without stopping at the first difference.
fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(AUTHORIZATION, HeaderValue::from_str(v).unwrap());
        h
    }

    fn digest(k: &str) -> [u8; 32] {
        Sha256::digest(k.as_bytes()).into()
    }

    #[test]
    fn bearer_and_basic() {
        let want = digest("the-key");
        assert!(key_ok(&headers("Bearer the-key"), &want));
        assert!(key_ok(&headers("bearer the-key"), &want));
        let basic = format!("Basic {}", STANDARD.encode("fleetcore:the-key"));
        assert!(key_ok(&headers(&basic), &want));
        // A key that contains a colon survives the split at the first one.
        assert!(key_ok(&headers(&format!("Basic {}", STANDARD.encode("u:a:b"))), &digest("a:b")));
    }

    #[test]
    fn refusals() {
        let want = digest("the-key");
        assert!(!key_ok(&HeaderMap::new(), &want));
        assert!(!key_ok(&headers("Bearer wrong"), &want));
        assert!(!key_ok(&headers("Bearer"), &want));
        assert!(!key_ok(&headers("Token the-key"), &want));
        assert!(!key_ok(&headers("Basic !!!"), &want));
        assert!(!key_ok(&headers(&format!("Basic {}", STANDARD.encode("no-colon"))), &want));
        assert!(!key_ok(&headers(&format!("Basic {}", STANDARD.encode("fleetcore:wrong"))), &want));
    }
}
