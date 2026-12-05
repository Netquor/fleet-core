//! Settings rows: key, JSON value, who changed it and when. The definitions (types, defaults, validation) live in
//! `fc-app`; this module stores whatever it is given and tells every instance when it changed.

use crate::Result;
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;

/// The channel every write notifies (empty payload).
pub const NOTIFY_CHANNEL: &str = crate::notify::SETTINGS_CHANNEL;

#[derive(Debug, Clone, PartialEq)]
pub struct StoredSetting {
    pub key: String,
    pub value: serde_json::Value,
    pub updated_at: OffsetDateTime,
    pub updated_by: String,
}

/// Every stored setting. The table is small (one row per changed setting).
pub async fn load_all(conn: &mut PgConnection) -> Result<Vec<StoredSetting>> {
    let rows = sqlx::query("SELECT key, value, updated_at, updated_by FROM settings ORDER BY key").fetch_all(conn).await?;
    rows.iter()
        .map(|r| {
            Ok(StoredSetting {
                key: r.try_get("key")?,
                value: r.try_get("value")?,
                updated_at: r.try_get("updated_at")?,
                updated_by: r.try_get("updated_by")?,
            })
        })
        .collect()
}

/// Stores all `changes` in one statement and sends `fleetcore_settings` when the transaction commits. Keys must be
/// distinct (the caller checks); an existing key is replaced. Returns how many rows were written.
pub async fn upsert_many(conn: &mut PgConnection, changes: &[(String, serde_json::Value)], actor: &str) -> Result<u64> {
    if changes.is_empty() {
        return Ok(0);
    }
    let keys: Vec<&str> = changes.iter().map(|(k, _)| k.as_str()).collect();
    let values: Vec<String> = changes.iter().map(|(_, v)| v.to_string()).collect();
    let row = sqlx::query(
        "WITH u AS (
             INSERT INTO settings (key, value, updated_by, updated_at)
             SELECT k, v::jsonb, $3, now() FROM unnest($1::text[], $2::text[]) AS t(k, v)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = now()
             RETURNING 1
         )
         SELECT (SELECT count(*) FROM u) AS n, pg_notify('fleetcore_settings', '') AS sent",
    )
    .bind(keys)
    .bind(values)
    .bind(actor)
    .fetch_one(conn)
    .await?;
    let n: i64 = row.try_get("n")?;
    Ok(n as u64)
}

/// Deletes the stored values of `keys` (they fall back to their defaults) and notifies. Returns how many existed.
pub async fn delete_many(conn: &mut PgConnection, keys: &[String]) -> Result<u64> {
    if keys.is_empty() {
        return Ok(0);
    }
    let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
    let row = sqlx::query(
        "WITH d AS (DELETE FROM settings WHERE key = ANY($1) RETURNING 1)
         SELECT (SELECT count(*) FROM d) AS n, pg_notify('fleetcore_settings', '') AS sent",
    )
    .bind(keys)
    .fetch_one(conn)
    .await?;
    let n: i64 = row.try_get("n")?;
    Ok(n as u64)
}
