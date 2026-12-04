//! The `NOTIFY` channels instances use to stay in step. Postgres delivers a notification to every listening
//! session when the sending transaction commits (and drops it if the transaction rolls back), so a notification
//! can never announce a change that did not happen.

use crate::Result;
use fc_domain::EnrollmentId;
use sqlx::PgConnection;

/// Payload: the device (channel) id whose certificate rights changed, or empty for "everything".
pub const INVALIDATE_CHANNEL: &str = "fleetcore_invalidate";
/// Payload: empty. Settings changed; reload them.
pub const SETTINGS_CHANNEL: &str = "fleetcore_settings";
/// Payload: the sender's name. Sent periodically so a listener can tell a quiet connection from a dead one.
pub const HEARTBEAT_CHANNEL: &str = "fleetcore_heartbeat";

/// The `NOTIFY` payload meaning "drop everything you cached".
pub const INVALIDATE_ALL: &str = "";

/// The cache key of an enrollment: its device channel (a user channel `device:user` shares its device's
/// certificates).
pub fn device_of(id: &EnrollmentId) -> &str {
    id.as_str().split(':').next().unwrap_or_default()
}

/// SQL that sends the invalidation for the text expression `$e`. A payload over 4 000 bytes (Postgres allows
/// 8 000) is replaced by the empty one, which makes every instance drop its whole cache: slower, never wrong.
macro_rules! invalidate_sql {
    ($e:expr) => {
        concat!("pg_notify('fleetcore_invalidate', CASE WHEN octet_length(", $e, ") < 4000 THEN ", $e, " ELSE '' END)")
    };
}
pub(crate) use invalidate_sql;

/// Tells every instance to drop what it cached for these devices, when the caller's transaction commits.
pub async fn invalidate(conn: &mut PgConnection, devices: &[&str]) -> Result<()> {
    if devices.is_empty() {
        return Ok(());
    }
    sqlx::query(concat!("SELECT ", invalidate_sql!("d"), " FROM unnest($1::text[]) AS d"))
        .bind(devices)
        .execute(conn)
        .await?;
    Ok(())
}

/// Tells every instance to drop its whole certificate cache.
pub async fn invalidate_all(conn: &mut PgConnection) -> Result<()> {
    sqlx::query("SELECT pg_notify('fleetcore_invalidate', '')").execute(conn).await?;
    Ok(())
}

/// One heartbeat from `sender`.
pub async fn heartbeat(conn: &mut PgConnection, sender: &str) -> Result<()> {
    sqlx::query("SELECT pg_notify('fleetcore_heartbeat', $1)").bind(sender).execute(conn).await?;
    Ok(())
}
