//! The notification listener: one task per process, on its own connection to Postgres, shared by everything in the
//! process that wants to hear from the other instances.
//!
//! It keeps this instance in step with the others. A `fleetcore_invalidate` notification drops what the instance
//! cached for a device; a `fleetcore_settings` notification reloads the settings snapshot; a `fleetcore_events`
//! notification wakes the open event streams of that shard ([`crate::EventSignals`]). While it is not connected the
//! certificate cache is not used at all, and each time it connects the cache is emptied, the settings reloaded and
//! every event stream woken before the cache is used again.
//!
//! The listener holds one connection of the pool for as long as it runs (sqlx's `PgListener` does not detach it),
//! so the pool must have one more connection than the requests need. LISTEN needs a session that lasts: the pool's
//! connection options must reach Postgres directly (or through a pooler in session mode), not through PgBouncer in
//! transaction mode.

use crate::App;
use fc_store::authority::NOTIFY_CHANNEL as AUTHORITY_CHANNEL;
use fc_store::events::NOTIFY_CHANNEL as EVENTS_CHANNEL;
use fc_store::notify::{self, HEARTBEAT_CHANNEL, INVALIDATE_CHANNEL, SETTINGS_CHANNEL};
use sqlx::postgres::PgListener;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

/// How often each instance sends a heartbeat. Any notification proves the connection works; a connection that
/// has been silent for three intervals is taken for dead (a half-open TCP connection never reports an error).
pub(crate) const HEARTBEAT: Duration = Duration::from_secs(10);
const SILENCE: Duration = Duration::from_secs(35);
const BACKOFF_FIRST: Duration = Duration::from_millis(250);
const BACKOFF_MAX: Duration = Duration::from_secs(5);

/// Runs until `stop` turns true.
pub(crate) async fn run(app: App, mut stop: watch::Receiver<bool>) {
    let mut backoff = BACKOFF_FIRST;
    let mut ever_connected = false;
    while !*stop.borrow() {
        match session(&app, &mut stop, &mut ever_connected, &mut backoff).await {
            Ok(()) => break,
            Err(why) => {
                app.inner.co.set_connected(false);
                // Events may be written while nobody listens: let the streams look.
                app.inner.events.wake_all();
                tracing::warn!(error = %why, "notification listener lost; the certificate cache is off until it is back");
                app.inner.co.note_error(why);
            }
        }
        let wait = backoff;
        backoff = (backoff * 2).min(BACKOFF_MAX);
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = stop.changed() => {}
        }
    }
    app.inner.co.set_connected(false);
}

/// One connection's life. `Ok` means stopped on request; `Err` means start over.
async fn session(app: &App, stop: &mut watch::Receiver<bool>, ever_connected: &mut bool, backoff: &mut Duration) -> Result<(), String> {
    let mut l = PgListener::connect_with(&app.inner.pool).await.map_err(|e| e.to_string())?;
    l.listen_all([INVALIDATE_CHANNEL, SETTINGS_CHANNEL, HEARTBEAT_CHANNEL, EVENTS_CHANNEL, AUTHORITY_CHANNEL]).await.map_err(|e| e.to_string())?;
    // LISTEN is in place, so every change from here on is announced. Whatever was cached before is suspect (we may
    // have missed announcements), and the settings may have changed meanwhile.
    app.inner.co.drop_all();
    app.inner.idle_seen.invalidate_all();
    app.reload_settings().await.map_err(|e| e.to_string())?;
    // The authority may have been replaced while the connection was down.
    if let Err(e) = app.reload_authority().await {
        tracing::warn!(error = %e, "could not reload the certificate authority");
    }
    if *ever_connected {
        app.inner.co.note_reconnect();
        app.inner.metrics.listener_reconnected();
    }
    *ever_connected = true;
    *backoff = BACKOFF_FIRST;
    app.inner.co.set_connected(true);
    // Anything may have been written before LISTEN was in place.
    app.inner.events.wake_all();
    tracing::info!("notification listener connected");

    let mut beat = tokio::time::interval(HEARTBEAT);
    let mut last_heard = Instant::now();
    let mut settings_stale = false;
    loop {
        tokio::select! {
            biased;
            r = stop.changed() => {
                // The sender going away (Background dropped) stops the listener as it stops the other workers.
                if r.is_err() || *stop.borrow() {
                    return Ok(());
                }
            }
            n = l.try_recv() => {
                let Some(n) = n.map_err(|e| e.to_string())? else {
                    return Err("the connection was lost".into());
                };
                last_heard = Instant::now();
                match n.channel() {
                    INVALIDATE_CHANNEL => invalidate(app, n.payload()).await,
                    SETTINGS_CHANNEL => settings_stale = !reload(app).await,
                    EVENTS_CHANNEL => app.inner.events.wake_payload(n.payload()),
                    AUTHORITY_CHANNEL => {
                        if let Err(e) = app.reload_authority().await {
                            tracing::warn!(error = %e, "could not reload the certificate authority; the old one stays in use");
                        }
                    }
                    _ => {}
                }
            }
            _ = beat.tick() => {
                if settings_stale {
                    settings_stale = !reload(app).await;
                }
                let sent = tokio::time::timeout(Duration::from_secs(5), async {
                    let mut c = app.inner.pool.acquire().await?;
                    notify::heartbeat(&mut c, &app.inner.cfg.holder_id).await.map_err(|e| match e {
                        fc_store::StoreError::Db(e) => e,
                        other => sqlx::Error::Protocol(other.to_string()),
                    })
                })
                .await;
                match sent {
                    Ok(Ok(())) => {}
                    // The server will not take a notification (it is a standby now, or going down): the LISTEN session is on
                    // that server too, and a standby neither delivers other instances' notifications nor says so. Start over:
                    // connections opened before this fault are retired, so the new session is made on whatever the endpoint
                    // leads to now.
                    Ok(Err(e)) if fc_store::health::fault_of(&e).is_some() => {
                        if let Some(f) = fc_store::health::fault_of(&e) {
                            fc_store::health::note_fault(f);
                        }
                        return Err(format!("the heartbeat was refused ({e}): the database is failing over"));
                    }
                    _ => tracing::debug!("heartbeat not sent"),
                }
            }
            _ = tokio::time::sleep_until(last_heard + SILENCE) => {
                return Err("no notification or heartbeat arrived in time".into());
            }
        }
    }
}

async fn invalidate(app: &App, payload: &str) {
    if payload.is_empty() {
        app.inner.co.drop_all();
        app.inner.idle_seen.invalidate_all();
    } else {
        app.forget_cached(payload).await;
    }
}

/// Reloads the settings, trying a few times. Returns whether it worked; if not, the next heartbeat tries again.
async fn reload(app: &App) -> bool {
    for wait in [Duration::ZERO, Duration::from_millis(200), Duration::from_secs(1)] {
        tokio::time::sleep(wait).await;
        match app.reload_settings().await {
            Ok(()) => return true,
            Err(e) => tracing::warn!(error = %e, "could not reload settings"),
        }
    }
    false
}
