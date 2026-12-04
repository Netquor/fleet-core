//! The HTTP edge of fleetcore: the device endpoints (Apple's MDM protocol), health probes and the Connect
//! management API, all on one axum router built from an [`fc_app::App`].
//!
//! Everything Apple-, HTTP- or protobuf-shaped is translated here and nowhere else; the use cases never see it.

mod api;
mod config;
mod device;
mod enroll;

pub use config::HttpConfig;

use axum::extract::State;
use axum::http::StatusCode;
use axum::middleware::from_fn_with_state;
use axum::routing::{get, put};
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
        app,
        cfg,
        stop,
    });
    let router = Router::new()
        .route("/mdm", put(device::mdm).post(device::mdm))
        .route("/checkin", put(device::checkin).post(device::checkin))
        .route("/enroll", get(enroll::enroll))
        .route("/scep", get(enroll::scep).post(enroll::scep))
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
