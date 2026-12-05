//! The HTTP edge of fleetcore: the device endpoints (Apple's MDM protocol), health probes and the Connect
//! management API, all on one axum router built from an [`fc_app::App`].
//!
//! Everything Apple-, HTTP- or protobuf-shaped is translated here and nowhere else; the use cases never see it.

mod account;
mod acme;
mod api;
mod config;
mod device;
mod enroll;

pub use config::HttpConfig;

use axum::extract::State;
use axum::http::StatusCode;
use axum::middleware::from_fn_with_state;
use axum::routing::{get, post, put};
use axum::Router;
use fc_app::App;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::sync::watch;

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("the management API key is empty: set FLEETCORE_API_KEY")]
    EmptyApiKey,
}

/// What every handler shares.
pub(crate) struct Shared {
    pub app: App,
    /// The same app for device requests: a wait for a database connection is bounded by `device.db_wait_ms`.
    pub device: App,
    pub cfg: HttpConfig,
    /// SHA-256 of the API key: comparing digests keeps the comparison constant-time whatever the lengths.
    pub key_digest: [u8; 32],
    pub stop: watch::Sender<bool>,
}

/// The assembled edge.
pub struct Http {
    /// Serve this with `axum::serve`. Cheap to clone.
    pub router: Router,
    shared: Arc<Shared>,
}

impl Http {
    /// Ends every open event stream (cleanly, so clients reconnect elsewhere). Call it when shutdown begins:
    /// axum's graceful shutdown waits for open responses, and an event stream never ends on its own.
    pub fn close_streams(&self) {
        let _ = self.shared.stop.send(true);
    }
}

/// Builds the router. Open event streams wait on the app's own notification listener ([`App::event_signals`]), so
/// this starts nothing; call `App::reload_settings` before serving, and run the app's listener
/// (`App::spawn_background`) or event streams only see new events at their poll interval.
pub fn build(app: App, cfg: HttpConfig) -> Result<Http, BuildError> {
    if cfg.api_key.is_empty() {
        return Err(BuildError::EmptyApiKey);
    }
    let (stop, _) = watch::channel(false);
    let shared = Arc::new(Shared {
        key_digest: Sha256::digest(cfg.api_key.as_bytes()).into(),
        device: app.for_devices(),
        app,
        cfg,
        stop,
    });
    let router = Router::new()
        .route("/mdm", put(device::mdm).post(device::mdm))
        .route("/checkin", put(device::checkin).post(device::checkin))
        .route("/enroll", get(enroll::enroll))
        .route("/enroll/ade/{profile}", post(enroll::enroll_ade))
        .route("/scep", get(enroll::scep).post(enroll::scep))
        .route("/.well-known/com.apple.remotemanagement", get(account::discovery))
        .route("/enroll/account/authenticate", get(account::authenticate))
        .route("/enroll/account/byod", post(account::enroll_byod))
        .route("/enroll/account/adde", post(account::enroll_adde))
        .route("/acme/directory", get(acme::directory))
        .route("/acme/new-nonce", get(acme::new_nonce).head(acme::new_nonce))
        .route("/acme/new-account", post(acme::new_account))
        .route("/acme/new-order", post(acme::new_order))
        .route("/acme/account/{id}", post(acme::account))
        .route("/acme/account/{id}/orders", post(acme::account_orders))
        .route("/acme/order/{id}", post(acme::order))
        .route("/acme/order/{id}/finalize", post(acme::finalize))
        .route("/acme/authz/{id}", post(acme::authorization))
        .route("/acme/chall/{id}", post(acme::challenge))
        .route("/acme/cert/{id}", post(acme::certificate))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .with_state(shared.clone())
        .fallback_service(api::connect_router(shared.clone()).into_axum_service())
        // Layers added later are outer: the key is checked first, then the call is measured.
        .layer(from_fn_with_state(shared.clone(), api::measure_calls))
        .layer(from_fn_with_state(shared.clone(), api::require_key));
    Ok(Http { router, shared })
}

async fn healthz() -> &'static str {
    "ok"
}

/// `GET /metrics`: Prometheus' text format. It needs the API key (Bearer or Basic, as the management API does) unless
/// the `metrics.public` setting is on, which is for a scraper inside a private network.
async fn metrics(State(s): State<Arc<Shared>>, headers: axum::http::HeaderMap) -> axum::response::Response {
    use axum::http::header::{CONTENT_TYPE, WWW_AUTHENTICATE};
    use axum::response::IntoResponse;
    if !s.app.settings().metrics_public && !api::key_ok(&headers, &s.key_digest) {
        let mut r = (StatusCode::UNAUTHORIZED, "a valid API key is required: send it as the HTTP Basic password or as `Authorization: Bearer <key>`\n").into_response();
        r.headers_mut().insert(WWW_AUTHENTICATE, axum::http::HeaderValue::from_static("Basic realm=\"fleetcore\", Bearer"));
        return r;
    }
    ([(CONTENT_TYPE, fc_app::metrics::CONTENT_TYPE)], s.app.render_metrics()).into_response()
}

/// Ready when the database answers a trivial query in time and the notification listener is connected. A
/// device request would still be answered without the listener (the certificate cache is simply not used), but an
/// instance that cannot hear the others should not be sent traffic by a load balancer; the body says which of the
/// two is wrong.
async fn readyz(State(s): State<Arc<Shared>>) -> (StatusCode, &'static str) {
    let probe = sqlx::query("SELECT 1").execute(s.app.pool());
    match tokio::time::timeout(s.cfg.ready_timeout, probe).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "not ready: the database failed the probe");
            return (StatusCode::SERVICE_UNAVAILABLE, "database unavailable");
        }
        Err(_) => {
            tracing::warn!("not ready: the database probe timed out");
            return (StatusCode::SERVICE_UNAVAILABLE, "database unavailable");
        }
    }
    let listener = s.app.listener_status();
    if !listener.connected {
        tracing::warn!(last_error = ?listener.last_error, "not ready: the notification listener is not connected");
        return (StatusCode::SERVICE_UNAVAILABLE, "notification listener not connected");
    }
    if s.app.authority_expected() && !s.app.authority_ready() {
        return (StatusCode::SERVICE_UNAVAILABLE, "certificate authority not ready");
    }
    (StatusCode::OK, "ready")
}

#[cfg(test)]
mod tests;
