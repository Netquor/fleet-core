//! fleetcore, assembled. This crate is the composition root: the only place that builds concrete adapters.
//! `main` calls [`serve`]; tests call [`assemble`] to run instances in-process with a fake pusher.

pub mod config;
pub mod sealer;

use anyhow::Context;
use axum::Router;
use fc_app::ports::{Pusher, SystemClock};
use fc_app::{App, Background, StoredPushCertSource};
use fc_http::{Http, HttpConfig};
use fc_push::{ApnsConfig, ApnsPusher, NullPusher};
use sealer::AesGcmSealer;
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use std::time::Duration;

pub use config::{Apns, ConfigError, DbSettings, LogFormat, Settings};
pub use fc_store::PgPool;

/// How long a request may wait for a database connection before the caller is told 503.
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);
/// In-flight requests get this long to finish when shutdown begins.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(20);

/// Connects the pool. Fails when the database cannot be reached.
pub async fn connect(db: &DbSettings) -> anyhow::Result<PgPool> {
    PgPoolOptions::new()
        .max_connections(db.max_connections)
        .acquire_timeout(ACQUIRE_TIMEOUT)
        .connect(&db.database_url)
        .await
        .context("cannot connect to the database: check DATABASE_URL and that PostgreSQL is running")
}

/// Runs the embedded migrations. Safe when several instances start together.
pub async fn migrate(pool: &PgPool) -> anyhow::Result<()> {
    fc_store::migrate(pool).await.context("database migration failed")
}

/// One running instance, minus its listener.
pub struct Running {
    pub app: App,
    /// Serve this with `axum::serve`.
    pub router: Router,
    http: Http,
    background: Background,
}

impl Running {
    /// Begins shutdown: ends open event streams so the server can drain. Call it when the stop signal arrives,
    /// before waiting for the server to finish.
    pub fn close_streams(&self) {
        self.http.close_streams();
    }

    /// Stops the background workers and writes what they still hold. Call after the server has stopped.
    pub async fn shutdown(self) {
        self.background.shutdown().await;
    }
}

/// Adjusts the HTTP tunables.
pub type HttpTweak = Box<dyn FnOnce(&mut HttpConfig) + Send>;

/// What a caller may replace when assembling an instance. The default is what production runs.
#[derive(Default)]
pub struct Options {
    /// Replaces the pusher the settings describe (tests inject a fake that records wake-ups).
    pub pusher: Option<Arc<dyn Pusher>>,
    /// Replaces the use-case tunables (tests shorten intervals). `event_retention` is always taken from the settings.
    pub app: Option<fc_app::Config>,
    /// Adjusts the HTTP tunables after the settings have been applied.
    pub http: Option<HttpTweak>,
}

/// Builds the app, starts the background workers and builds the router.
pub async fn assemble(pool: PgPool, settings: &Settings, opts: Options) -> anyhow::Result<Running> {
    let mut app_cfg = opts.app.unwrap_or_default();
    app_cfg.event_retention = Duration::from_secs(settings.event_retention_days * 86_400);
    let sealer = Arc::new(AesGcmSealer::new(&settings.master_key));
    let pusher: Arc<dyn Pusher> = match (opts.pusher, &settings.apns) {
        (Some(p), _) => p,
        (None, Apns::Disabled) => Arc::new(NullPusher::disabled()),
        (None, Apns::Url(url)) => {
            let source = Arc::new(StoredPushCertSource::new(pool.clone(), sealer.clone()));
            Arc::new(ApnsPusher::new(ApnsConfig { base_url: url.clone(), ..Default::default() }, source))
        }
    };
    let app = App::new(pool, pusher, Arc::new(SystemClock), sealer, app_cfg);
    let mut http_cfg = HttpConfig::new(settings.api_key.clone());
    http_cfg.cert_source = settings.cert_source.clone();
    if let Some(tweak) = opts.http {
        tweak(&mut http_cfg);
    }
    let http = fc_http::build(app.clone(), http_cfg).context("cannot build the HTTP server")?;
    let background = app.spawn_background();
    Ok(Running { app, router: http.router.clone(), http, background })
}

/// `fleetcore serve`: migrate, listen, and run until SIGTERM or SIGINT.
pub async fn serve(settings: Settings) -> anyhow::Result<()> {
    let pool = connect(&settings.db).await?;
    migrate(&pool).await?;
    let running = assemble(pool.clone(), &settings, Options::default()).await?;
    let listener = tokio::net::TcpListener::bind(settings.listen)
        .await
        .with_context(|| format!("cannot listen on {}: is the port in use? (FLEETCORE_LISTEN)", settings.listen))?;
    tracing::info!(listen = %settings.listen, version = env!("CARGO_PKG_VERSION"), "fleetcore is up");

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let mut server = tokio::spawn({
        let router = running.router.clone();
        async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = stop_rx.await;
                })
                .await
        }
    });

    // Either the signal arrives, or the server dies on its own.
    tokio::select! {
        _ = stop_signal() => {
            tracing::info!("stopping: no new connections; in-flight requests may finish");
            running.close_streams();
            let _ = stop_tx.send(());
            match tokio::time::timeout(SHUTDOWN_GRACE, &mut server).await {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(e))) => tracing::warn!(error = %e, "server ended with an error"),
                Ok(Err(e)) => tracing::warn!(error = %e, "server task failed"),
                Err(_) => {
                    tracing::warn!("some requests did not finish in time; closing them");
                    server.abort();
                }
            }
        }
        r = &mut server => {
            running.shutdown().await;
            pool.close().await;
            return match r {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(e).context("the server stopped"),
                Err(e) => Err(e).context("the server task failed"),
            };
        }
    }
    running.shutdown().await;
    pool.close().await;
    tracing::info!("fleetcore stopped");
    Ok(())
}

#[cfg(unix)]
async fn stop_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let (Ok(mut term), Ok(mut int)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) else {
        tracing::error!("cannot install signal handlers; stopping");
        return;
    };
    tokio::select! {
        _ = term.recv() => tracing::info!("SIGTERM received"),
        _ = int.recv() => tracing::info!("SIGINT received"),
    }
}

#[cfg(not(unix))]
async fn stop_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
