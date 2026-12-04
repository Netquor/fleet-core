//! Counts and times every management call: by service, method and Connect code.

use crate::Shared;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use std::sync::Arc;
use std::time::Instant;

/// Error bodies of a Connect unary call are small JSON documents; this is far more than any of them.
const MAX_ERROR_BODY: usize = 64 * 1024;

pub(crate) async fn measure_calls(State(s): State<Arc<Shared>>, req: Request, next: Next) -> Response {
    // `/fleetcore.v1.CommandService/Enqueue` -> ("fleetcore.v1.CommandService", "Enqueue"). Anything else (the device
    // endpoints, the probes) is not a management call.
    let name = req.uri().path().strip_prefix('/').and_then(|p| p.split_once('/')).filter(|(svc, _)| svc.starts_with("fleetcore.v1.")).map(|(svc, m)| (svc.to_owned(), m.to_owned()));
    let Some((service, method)) = name else { return next.run(req).await };
    let started = Instant::now();
    let response = next.run(req).await;
    let (response, code) = code_of(response).await;
    s.app.metrics().management_call(service.strip_prefix("fleetcore.v1.").unwrap_or(&service), &method, code, started.elapsed());
    response
}

/// The Connect code of a response, and the response (its body is read back in for an error). A successful unary call
/// and a stream that opened are `ok`; a stream that fails later reports that in its own last message, which is not
/// looked at here.
async fn code_of(response: Response) -> (Response, &'static str) {
    // gRPC clients: the status is in a header (or the trailers of a body that is not read here).
    if let Some(n) = response.headers().get("grpc-status").and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u8>().ok()) {
        return (response, grpc_code(n));
    }
    if response.status().is_success() {
        return (response, "ok");
    }
    let (parts, body) = response.into_parts();
    let status = parts.status;
    match axum::body::to_bytes(body, MAX_ERROR_BODY).await {
        Ok(bytes) => {
            let code = serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .and_then(|v| v.get("code").and_then(|c| c.as_str()).and_then(known_code))
                .unwrap_or_else(|| code_of_status(status.as_u16()));
            (Response::from_parts(parts, Body::from(bytes)), code)
        }
        // A body that cannot be read is an answer already lost; count it by its status.
        Err(_) => (Response::from_parts(parts, Body::empty()), code_of_status(status.as_u16())),
    }
}

/// Connect's code names, as the fixed set a label may take.
fn known_code(name: &str) -> Option<&'static str> {
    const CODES: [&str; 16] = [
        "canceled", "unknown", "invalid_argument", "deadline_exceeded", "not_found", "already_exists", "permission_denied", "resource_exhausted",
        "failed_precondition", "aborted", "out_of_range", "unimplemented", "internal", "unavailable", "data_loss", "unauthenticated",
    ];
    CODES.into_iter().find(|c| *c == name)
}

/// The code Connect's HTTP mapping gives a status, for an error body that has none.
fn code_of_status(status: u16) -> &'static str {
    match status {
        400 => "invalid_argument",
        401 => "unauthenticated",
        403 => "permission_denied",
        404 => "not_found",
        409 => "aborted",
        429 => "resource_exhausted",
        499 => "canceled",
        501 => "unimplemented",
        503 => "unavailable",
        504 => "deadline_exceeded",
        _ => "unknown",
    }
}

fn grpc_code(n: u8) -> &'static str {
    match n {
        0 => "ok",
        1 => "canceled",
        2 => "unknown",
        3 => "invalid_argument",
        4 => "deadline_exceeded",
        5 => "not_found",
        6 => "already_exists",
        7 => "permission_denied",
        8 => "resource_exhausted",
        9 => "failed_precondition",
        10 => "aborted",
        11 => "out_of_range",
        12 => "unimplemented",
        13 => "internal",
        14 => "unavailable",
        15 => "data_loss",
        16 => "unauthenticated",
        _ => "unknown",
    }
}
