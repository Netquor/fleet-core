//! The catalogs desired state is judged by: Apple's schemas, operating-system releases and applicability overrides.
//! One instance fetches; every instance loads from here at start and when the stored version moves.

use crate::Result;
use serde_json::Value;
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;

/// The stored schema set: `(ref, fetched_at, document)`.
pub async fn load_schemas(conn: &mut PgConnection) -> Result<Option<(String, OffsetDateTime, Value)>> {
    let row = sqlx::query("SELECT ref, fetched_at, doc FROM schema_sets WHERE id = 1").fetch_optional(conn).await?;
    row.map(|r| Ok((r.try_get("ref")?, r.try_get("fetched_at")?, r.try_get("doc")?))).transpose()
}

/// Just the version of the stored set, for a cheap "has it changed" check.
pub async fn schemas_ref(conn: &mut PgConnection) -> Result<Option<String>> {
    Ok(sqlx::query_scalar("SELECT ref FROM schema_sets WHERE id = 1").fetch_optional(conn).await?)
}

/// Stores the schema set. A set that is not newer than the stored one (by `fetched_at`) is not stored, so two instances
/// that fetch at once keep one. Returns whether it was stored.
pub async fn store_schemas(conn: &mut PgConnection, reference: &str, fetched_at: OffsetDateTime, doc: &Value) -> Result<bool> {
    Ok(sqlx::query(
        "INSERT INTO schema_sets (id, ref, fetched_at, doc) VALUES (1, $1, $2, $3)
         ON CONFLICT (id) DO UPDATE SET ref = EXCLUDED.ref, fetched_at = EXCLUDED.fetched_at, doc = EXCLUDED.doc
         WHERE schema_sets.fetched_at < EXCLUDED.fetched_at",
    )
    .bind(reference)
    .bind(fetched_at)
    .bind(doc)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Every stored release as JSON.
pub async fn load_releases(conn: &mut PgConnection) -> Result<Vec<Value>> {
    Ok(sqlx::query_scalar("SELECT release FROM os_releases ORDER BY platform, version").fetch_all(conn).await?)
}

/// Stores releases (a release already stored is replaced: GDMF knows more than the feed). Returns how many rows changed.
pub async fn store_releases(conn: &mut PgConnection, releases: &[(String, String, Value)]) -> Result<u64> {
    if releases.is_empty() {
        return Ok(0);
    }
    let p: Vec<&str> = releases.iter().map(|r| r.0.as_str()).collect();
    let v: Vec<&str> = releases.iter().map(|r| r.1.as_str()).collect();
    let d: Vec<&Value> = releases.iter().map(|r| &r.2).collect();
    Ok(sqlx::query(
        "INSERT INTO os_releases (platform, version, release) SELECT * FROM unnest($1::text[], $2::text[], $3::jsonb[]) ORDER BY 1, 2
         ON CONFLICT (platform, version) DO UPDATE SET release = EXCLUDED.release, updated_at = now() WHERE os_releases.release IS DISTINCT FROM EXCLUDED.release",
    )
    .bind(p)
    .bind(v)
    .bind(d)
    .execute(conn)
    .await?
    .rows_affected())
}

pub async fn get_meta(conn: &mut PgConnection, key: &str) -> Result<Option<(Value, OffsetDateTime)>> {
    let row = sqlx::query("SELECT value, updated_at FROM catalog_meta WHERE key = $1").bind(key).fetch_optional(conn).await?;
    row.map(|r| Ok((r.try_get("value")?, r.try_get("updated_at")?))).transpose()
}

pub async fn set_meta(conn: &mut PgConnection, key: &str, value: &Value) -> Result<()> {
    sqlx::query("INSERT INTO catalog_meta (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()").bind(key).bind(value).execute(conn).await?;
    Ok(())
}

/// A stored override.
#[derive(Debug, Clone, PartialEq)]
pub struct OverrideRow {
    pub id: String,
    pub match_: String,
    pub platforms: Value,
    pub note: String,
    pub updated_at: OffsetDateTime,
    pub updated_by: String,
}

pub async fn list_overrides(conn: &mut PgConnection) -> Result<Vec<OverrideRow>> {
    let rows = sqlx::query("SELECT id, match, platforms, note, updated_at, updated_by FROM applicability_overrides ORDER BY match, id").fetch_all(conn).await?;
    rows.iter()
        .map(|r| Ok(OverrideRow { id: r.try_get("id")?, match_: r.try_get("match")?, platforms: r.try_get("platforms")?, note: r.try_get("note")?, updated_at: r.try_get("updated_at")?, updated_by: r.try_get("updated_by")? }))
        .collect()
}

pub async fn put_override(conn: &mut PgConnection, o: &OverrideRow, actor: &str) -> Result<()> {
    sqlx::query(
        "INSERT INTO applicability_overrides (id, match, platforms, note, updated_by) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (id) DO UPDATE SET match = EXCLUDED.match, platforms = EXCLUDED.platforms, note = EXCLUDED.note, updated_at = now(), updated_by = EXCLUDED.updated_by",
    )
    .bind(&o.id)
    .bind(&o.match_)
    .bind(&o.platforms)
    .bind(&o.note)
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn delete_override(conn: &mut PgConnection, id: &str) -> Result<bool> {
    Ok(sqlx::query("DELETE FROM applicability_overrides WHERE id = $1").bind(id).execute(conn).await?.rows_affected() > 0)
}

pub async fn count_overrides(conn: &mut PgConnection) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM applicability_overrides").fetch_one(conn).await?)
}
