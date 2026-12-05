//! The one certificate authority of the instance: its certificate and its sealed key.

use crate::Result;
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;

/// Sent when the authority row is written or replaced; the payload is empty. Instances reload it.
pub const NOTIFY_CHANNEL: &str = "fleetcore_authority";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAuthority {
    pub cert_der: Vec<u8>,
    pub key_sealed: Vec<u8>,
    pub created_at: OffsetDateTime,
    pub created_by: String,
}

pub async fn get(conn: &mut PgConnection) -> Result<Option<StoredAuthority>> {
    let row = sqlx::query("SELECT cert_der, key_sealed, created_at, created_by FROM authority WHERE id = 1").fetch_optional(conn).await?;
    row.map(|r| {
        Ok(StoredAuthority { cert_der: r.try_get("cert_der")?, key_sealed: r.try_get("key_sealed")?, created_at: r.try_get("created_at")?, created_by: r.try_get("created_by")? })
    })
    .transpose()
}

/// Waits for the transaction-scoped lock that serializes creating the authority across instances (and across
/// callers in one instance), for at most `wait_seconds`. Held until the transaction ends. Generating a key takes
/// seconds, so an instance that finds the lock taken waits for the winner instead of generating a second key.
pub async fn lock_for_creation(conn: &mut PgConnection, wait_seconds: u32) -> Result<()> {
    sqlx::query("SELECT set_config('lock_timeout', $1, true)").bind(format!("{}s", wait_seconds)).execute(&mut *conn).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('fleetcore.authority.create'))").execute(conn).await?;
    Ok(())
}

/// Stores the authority if there is none. Returns whether this call stored it (the primary key `id = 1` lets
/// exactly one insert win, so this is safe even without the lock).
pub async fn create(conn: &mut PgConnection, cert_der: &[u8], key_sealed: &[u8], by: &str) -> Result<bool> {
    let r = sqlx::query(
        "WITH i AS (INSERT INTO authority (id, cert_der, key_sealed, created_by) VALUES (1, $1, $2, $3)
                    ON CONFLICT (id) DO NOTHING RETURNING 1)
         SELECT (SELECT count(*) FROM i) AS n, CASE WHEN EXISTS (SELECT 1 FROM i) THEN pg_notify('fleetcore_authority', '') END",
    )
    .bind(cert_der)
    .bind(key_sealed)
    .bind(by)
    .fetch_one(conn)
    .await?;
    let n: i64 = r.try_get("n")?;
    Ok(n > 0)
}

/// Replaces the authority and tells every instance to reload it. Nothing in the product calls this today; it is
/// what a future "re-key the authority" operation would use.
pub async fn replace(conn: &mut PgConnection, cert_der: &[u8], key_sealed: &[u8], by: &str) -> Result<()> {
    sqlx::query(
        "WITH u AS (INSERT INTO authority (id, cert_der, key_sealed, created_by) VALUES (1, $1, $2, $3)
                    ON CONFLICT (id) DO UPDATE SET cert_der = EXCLUDED.cert_der, key_sealed = EXCLUDED.key_sealed,
                        created_at = now(), created_by = EXCLUDED.created_by RETURNING 1)
         SELECT pg_notify('fleetcore_authority', '') FROM u",
    )
    .bind(cert_der)
    .bind(key_sealed)
    .bind(by)
    .execute(conn)
    .await?;
    Ok(())
}
