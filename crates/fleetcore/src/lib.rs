//! fleetcore, assembled. This crate is the composition root: the only place that builds concrete adapters.
//! `main` calls [`serve`]; tests call [`assemble`] to run instances in-process with a fake pusher.

pub mod acme;
pub mod apple_business;
pub mod authority;
pub mod catalog;
pub mod config;
pub mod escrow;
pub mod logging;
pub mod migrate_from;
pub mod plist;
pub mod pusher;
pub mod sealer;
pub mod vpp;

use anyhow::Context;
use axum::Router;
use fc_app::ports::{Pusher, SystemClock};
use fc_app::{App, Background, StoredPushCertSource};
use fc_http::{Http, HttpConfig};
use pusher::SwapPusher;
use sealer::AesGcmSealer;
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;

/// The build this binary was made from; see `build.rs`.
pub fn build_info() -> fc_app::BuildInfo {
    fc_app::BuildInfo {
        version: env!("CARGO_PKG_VERSION").into(),
        commit: env!("FLEETCORE_BUILD_COMMIT").into(),
        built: env!("FLEETCORE_BUILD_TIME").into(),
    }
}

pub use config::{ConfigError, DbSettings, Settings};
pub use logging::{LogFormat, Logging};
pub use fc_store::PgPool;

/// The longest anything waits for a database connection: a ceiling above every budget a setting can give
/// (`device.db_wait_ms` and `api.db_wait_ms` are bounded by the use cases, well before this).
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(30);
/// Connections kept open from the start (and as a floor).
const MIN_CONNECTIONS: u32 = 8;
/// A connection that has sat idle this long is checked before it is handed out; a busier one is trusted. Checking every
/// connection on every acquire costs a round trip per request, which is more than a hot request's whole query.
const PING_IDLE_AFTER: Duration = Duration::from_secs(10);
/// In-flight requests get this long to finish when shutdown begins.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(20);

/// The longest a check of an idle connection may take. A connection to a server that vanished without closing it never
/// answers, and without a bound the check would wait for TCP to notice, which takes many minutes.
const PING_TIMEOUT: Duration = Duration::from_secs(3);

/// The pool's options, without connecting. [`connect`] uses them; tests that need to add to them (a hook that runs on
/// each new connection) start from here.
///
/// After a failover the pool must not keep using what it opened before: connections to the old primary are dead, or
/// worse, alive but read-only. Three things see to that. A connection is checked when it is returned (sqlx pings it) and
/// when it has been idle for 10 s. And any fault of the kind a failover produces (see `fc_store::health`) retires every
/// connection opened before it, as it is returned or taken, without a round trip.
pub fn pool_options(db: &DbSettings) -> PgPoolOptions {
    PgPoolOptions::new()
        .max_connections(db.max_connections.saturating_add(1))
        // Connections are opened up front, not as the first requests ask: opening one takes tens of milliseconds, which is
        // longer than a device request may wait for one (`device.db_wait_ms`).
        .min_connections(db.max_connections.saturating_add(1).min(MIN_CONNECTIONS))
        .acquire_timeout(ACQUIRE_TIMEOUT)
        // sqlx pings every idle connection it hands out unless told otherwise: one extra round trip per request.
        // A connection that went bad while in use fails its query, and is dropped; one that sat idle is pinged.
        .test_before_acquire(false)
        .before_acquire(|conn, meta| {
            Box::pin(async move {
                use sqlx::Connection;
                if fc_store::health::is_stale(meta.age) {
                    return Ok(false);
                }
                if meta.idle_for >= PING_IDLE_AFTER {
                    // Dead, or not answering in time: either way not this connection.
                    return Ok(matches!(tokio::time::timeout(PING_TIMEOUT, conn.ping()).await, Ok(Ok(()))));
                }
                Ok(true)
            })
        })
        // sqlx pings a connection as it is returned, which drops a dead one; this drops one that is alive but was opened
        // before a failover fault (a primary that was demoted answers pings and refuses every write).
        .after_release(|_, meta| Box::pin(async move { Ok(!fc_store::health::is_stale(meta.age)) }))
}

/// Connects the pool. Fails when the database cannot be reached.
///
/// `FLEETCORE_DB_MAX_CONNECTIONS` is the number of connections for requests and workers. The notification listener
/// (the process's one `LISTEN` session, see `fc_app`) holds a connection of the pool for good, so the pool is one
/// larger than that. `LISTEN` needs a session that lasts: connect to PostgreSQL directly or through a pooler in session
/// mode, never through PgBouncer in transaction mode.
pub async fn connect(db: &DbSettings) -> anyhow::Result<PgPool> {
    pool_options(db)
        .connect(&db.database_url)
        .await
        .context("cannot connect to the database: check DATABASE_URL and that PostgreSQL is running")
}

/// Connects and migrates, trying again until it works or a stop signal arrives. A process that starts while the
/// database is down, or while it is mid-failover and still read-only, waits for it instead of exiting: nobody has to
/// restart it afterward.
async fn connect_and_migrate(db: &DbSettings) -> anyhow::Result<Option<PgPool>> {
    let mut wait = Duration::from_millis(500);
    let mut stop = std::pin::pin!(stop_signal());
    loop {
        let attempt = async {
            let pool = connect(db).await?;
            migrate(&pool).await?;
            anyhow::Ok(pool)
        };
        match attempt.await {
            Ok(pool) => return Ok(Some(pool)),
            Err(e) => tracing::warn!(error = %format!("{e:#}"), retry_in = ?wait, "the database is not ready; waiting for it"),
        }
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = &mut stop => return Ok(None),
        }
        wait = (wait * 2).min(Duration::from_secs(10));
    }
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
    apns_watch: Option<JoinHandle<()>>,
}

impl Running {
    /// Begins shutdown: ends open event streams so the server can drain. Call it when the stop signal arrives,
    /// before waiting for the server to finish.
    pub fn close_streams(&self) {
        self.http.close_streams();
    }

    /// Stops the background workers and writes what they still hold. Call after the server has stopped.
    pub async fn shutdown(self) {
        if let Some(w) = self.apns_watch {
            w.abort();
        }
        self.background.shutdown().await;
    }
}

/// Adjusts the HTTP tunables.
pub type HttpTweak = Box<dyn FnOnce(&mut HttpConfig) + Send>;

/// What a caller may replace when assembling an instance. The default is what production runs.
#[derive(Default)]
pub struct Options {
    /// Replaces the pusher built from `push.apns_url` (tests inject a fake that records wake-ups).
    pub pusher: Option<Arc<dyn Pusher>>,
    /// Replaces the initial defaults of the use-case settings (tests shorten intervals).
    pub app: Option<fc_app::Config>,
    /// Adjusts the HTTP tunables after the settings have been applied.
    pub http: Option<HttpTweak>,
    /// Starts only the notification listener, not the workers (push, last-seen, housekeeping, re-push, sampler). For
    /// tests that count what a request costs and must not hear the workers' own queries.
    pub listener_only: bool,
    /// Replaces the authority's cryptography (tests inject a small-key factory). Default: [`authority::PkiFactory`],
    /// whose keys are always 4096 bits and which refuses a smaller stored one.
    pub authority: Option<Arc<dyn fc_app::ports::AuthorityFactory>>,
    /// Replaces the Apple Business adapter (tests inject one with small keys). Default: [`apple_business::DepFactory`].
    pub apple_business: Option<Arc<dyn fc_app::ports::AppleBusinessFactory>>,
    /// Replaces the ACME cryptography. Default: [`acme::PkiAcme`].
    pub acme: Option<Arc<dyn fc_app::ports::AcmeCrypto>>,
    /// Where Apple's schemas and release catalogs are fetched from. Default: none, so an instance assembled without it
    /// never makes such a request (`serve` passes [`catalog::HttpCatalogSource`]).
    pub catalog: Option<Arc<dyn fc_app::ports::CatalogSource>>,
    /// Replaces the Apps and Books client. Default: [`vpp::HttpVppFactory`] (tests inject a fake: no test makes a request).
    pub apps_and_books: Option<Arc<dyn fc_app::ports::AppsAndBooksFactory>>,
    /// Replaces the one-time-key cryptography of FileVault rotation. Default: [`escrow::PkiEscrow`].
    pub escrow: Option<Arc<dyn fc_app::ports::EscrowCrypto>>,
}

/// Builds the app, reads the settings, starts the background workers and builds the router.
///
/// The settings are read before anything is served, so the first device request already sees them. The APNs client is
/// built from `push.apns_url` and rebuilt when that setting changes; `push.enabled` is honored by the push worker
/// itself.
pub async fn assemble(pool: PgPool, settings: &Settings, opts: Options) -> anyhow::Result<Running> {
    let app_cfg = opts.app.unwrap_or_default();
    let sealer = Arc::new(AesGcmSealer::new(&settings.master_key));
    let (pusher, swap): (Arc<dyn Pusher>, Option<Arc<SwapPusher>>) = match opts.pusher {
        Some(p) => (p, None),
        None => {
            let source = Arc::new(StoredPushCertSource::new(pool.clone(), sealer.clone()));
            let swap = Arc::new(SwapPusher::new(source));
            (swap.clone(), Some(swap))
        }
    };
    let app = App::new(pool, pusher, Arc::new(SystemClock), sealer, app_cfg);
    // Subscribe first, so a change between the two lines below is not missed.
    let mut changes = app.settings_changes();
    app.reload_settings().await.context("cannot read the settings from the database")?;
    let apns_watch = swap.map(|swap| {
        swap.set_url(app.settings().apns_url());
        let app = app.clone();
        tokio::spawn(async move {
            while changes.changed().await.is_ok() {
                let url = app.settings().apns_url().to_owned();
                if swap.set_url(&url) {
                    tracing::info!(%url, "the APNs endpoint changed; wake-ups go there from now on");
                }
            }
        })
    });
    let mut http_cfg = HttpConfig::new(settings.api_key.clone());
    if let Some(tweak) = opts.http {
        tweak(&mut http_cfg);
    }
    // Created by the first instance to get here; the others wait for it and load it. Nothing is served before it exists.
    app.set_authority_factory(opts.authority.unwrap_or_else(|| Arc::new(authority::PkiFactory)));
    app.set_apple_business(opts.apple_business.unwrap_or_else(|| Arc::new(apple_business::DepFactory::default())));
    app.set_acme_crypto(opts.acme.unwrap_or_else(|| Arc::new(acme::PkiAcme)));
    app.set_plist_encoder(Arc::new(plist::XmlPlists));
    app.set_escrow_crypto(opts.escrow.unwrap_or_else(|| Arc::new(escrow::PkiEscrow)));
    app.set_apps_and_books(opts.apps_and_books.unwrap_or_else(|| Arc::new(vpp::HttpVppFactory::new())));
    if let Some(source) = opts.catalog {
        app.set_catalog_source(source);
    }
    app.ensure_authority().await.context("cannot create or load the certificate authority")?;
    app.set_build_info(build_info());
    let http = fc_http::build(app.clone(), http_cfg).context("cannot build the HTTP server")?;
    let background = if opts.listener_only { app.spawn_listener() } else { app.spawn_background() };
    Ok(Running { app, router: http.router.clone(), http, background, apns_watch })
}

/// `fleetcore serve`: migrate, listen, and run until SIGTERM or SIGINT.
pub async fn serve(settings: Settings, logging: &Logging) -> anyhow::Result<()> {
    let Some(pool) = connect_and_migrate(&settings.db).await? else { return Ok(()) };
    let running = assemble(pool.clone(), &settings, Options { catalog: Some(Arc::new(catalog::HttpCatalogSource::new())), ..Default::default() }).await?;
    logging.apply(LogFormat::parse(running.app.settings().log_format()));
    let listener = tokio::net::TcpListener::bind(settings.listen)
        .await
        .with_context(|| format!("cannot listen on {}: is the port in use? (FLEETCORE_LISTEN)", settings.listen))?;
    let build = build_info();
    tracing::info!(listen = %settings.listen, version = %build.version, commit = %build.commit, built = %build.built, "fleetcore is up");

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
