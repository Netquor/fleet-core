//! The HTTP edge of fleetcore: the device endpoints (Apple's MDM protocol), health probes and the Connect
//! management API, all on one axum router built from an [`fc_app::App`].
//!
//! Everything Apple-, HTTP- or protobuf-shaped is translated here and nowhere else; the use cases never see it.

mod api;
mod config;
mod device;
mod hub;

pub use config::{CertSource, HttpConfig};

use axum::extract::State;
use axum::http::{HeaderName, StatusCode};
use axum::middleware::from_fn_with_state;
use axum::routing::{get, put};
use axum::Router;
use fc_app::App;
use hub::EventHub;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::sync::watch;

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("the management API key is empty: set FLEETCORE_API_KEY")]
    EmptyApiKey,
    #[error("{0:?} is not a valid HTTP header name")]
    BadCertHeader(String),
}

/// How device certificates are read, resolved once at build time.
pub(crate) enum DeviceCert {
    Signature,
    Header(HeaderName),
}

/// What every handler shares.
pub(crate) struct Shared {
    pub app: App,
    pub cfg: HttpConfig,
    pub cert: DeviceCert,
    /// SHA-256 of the API key: comparing digests keeps the comparison constant-time whatever the lengths.
    pub key_digest: [u8; 32],
    pub hub: EventHub,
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

/// Builds the router. Must be called inside a Tokio runtime: it starts the event listener, which stops when the
/// last clone of the router is dropped.
pub fn build(app: App, cfg: HttpConfig) -> Result<Http, BuildError> {
    if cfg.api_key.is_empty() {
        return Err(BuildError::EmptyApiKey);
    }
    let cert = match &cfg.cert_source {
        CertSource::Signature => DeviceCert::Signature,
        CertSource::Header(n) => DeviceCert::Header(HeaderName::from_bytes(n.as_bytes()).map_err(|_| BuildError::BadCertHeader(n.clone()))?),
    };
    let (stop, _) = watch::channel(false);
    let shared = Arc::new(Shared {
        key_digest: Sha256::digest(cfg.api_key.as_bytes()).into(),
        hub: EventHub::start(app.pool().clone()),
        app,
        cfg,
        cert,
        stop,
    });
    let router = Router::new()
        .route("/mdm", put(device::mdm).post(device::mdm))
        .route("/checkin", put(device::checkin).post(device::checkin))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(shared.clone())
        .fallback_service(api::connect_router(shared.clone()).into_axum_service())
        .layer(from_fn_with_state(shared.clone(), api::require_key));
    Ok(Http { router, shared })
}

async fn healthz() -> &'static str {
    "ok"
}

/// Ready when the database answers a trivial query in time.
async fn readyz(State(s): State<Arc<Shared>>) -> (StatusCode, &'static str) {
    let probe = sqlx::query("SELECT 1").execute(s.app.pool());
    match tokio::time::timeout(s.cfg.ready_timeout, probe).await {
        Ok(Ok(_)) => (StatusCode::OK, "ready"),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "not ready: the database failed the probe");
            (StatusCode::SERVICE_UNAVAILABLE, "database unavailable")
        }
        Err(_) => {
            tracing::warn!("not ready: the database probe timed out");
            (StatusCode::SERVICE_UNAVAILABLE, "database unavailable")
        }
    }
}

#[cfg(test)]
mod tests;
