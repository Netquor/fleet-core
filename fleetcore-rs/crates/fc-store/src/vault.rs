//! The vault's tables. The values arrive sealed and leave sealed: this module never sees a secret in the clear. Reading a value
//! for a person writes the audit row in the same statement, so there is no way to get one without it.

use crate::Result;
use sqlx::{PgConnection, Row};
use std::collections::BTreeMap;
use time::OffsetDateTime;

/// One secret to file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSecret {
    pub device: String,
    pub kind: String,
    pub sealed: Vec<u8>,
    /// `current` or `unconfirmed` (a value the device may or may not have taken).
    pub state: String,
    pub created_by: String,
    pub source: String,
}

/// What is known about a stored secret, never its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    pub device: String,
    pub kind: String,
    pub version: i32,
    pub state: String,
    pub created_at: OffsetDateTime,
    pub created_by: String,
    pub source: String,
}

/// Files secrets, each as the next version of its (device, kind), in three statements however many there are: take the version
/// counters (a row lock per device and kind, so writers take turns), take the current mark off the versions a new current
/// one replaces, and insert. Returns `(device, kind, version)` in the order given.
pub async fn put_many(conn: &mut PgConnection, items: &[NewSecret]) -> Result<Vec<(String, String, i32)>> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    // How many of each (device, kind) there are, in key order, so concurrent callers lock the counters in the same order.
    let mut counts: BTreeMap<(&str, &str), i32> = BTreeMap::new();
    for i in items {
        *counts.entry((&i.device, &i.kind)).or_default() += 1;
    }
    let devices: Vec<&str> = counts.keys().map(|k| k.0).collect();
    let kinds: Vec<&str> = counts.keys().map(|k| k.1).collect();
    let ns: Vec<i32> = counts.values().copied().collect();
    let heads = sqlx::query(
        "INSERT INTO vault_heads AS h (device, kind, version) SELECT * FROM unnest($1::text[], $2::text[], $3::int[]) ORDER BY 1, 2
         ON CONFLICT (device, kind) DO UPDATE SET version = h.version + EXCLUDED.version RETURNING device, kind, version",
    )
    .bind(&devices)
    .bind(&kinds)
    .bind(&ns)
    .fetch_all(&mut *conn)
    .await?;
    // The last version of each pair; the batch's items count up to it.
    let mut next: BTreeMap<(String, String), i32> = BTreeMap::new();
    for r in &heads {
        let (device, kind, last): (String, String, i32) = (r.try_get("device")?, r.try_get("kind")?, r.try_get("version")?);
        let n = counts.get(&(device.as_str(), kind.as_str())).copied().unwrap_or(0);
        next.insert((device, kind), last - n + 1);
    }
    let mut versions = Vec::with_capacity(items.len());
    for i in items {
        let v = next.get_mut(&(i.device.clone(), i.kind.clone())).map(|v| {
            let this = *v;
            *v += 1;
            this
        });
        versions.push((i.device.clone(), i.kind.clone(), v.unwrap_or(1)));
    }
    let new_current: Vec<&str> = items.iter().filter(|i| i.state == "current").map(|i| i.device.as_str()).collect();
    let new_current_kinds: Vec<&str> = items.iter().filter(|i| i.state == "current").map(|i| i.kind.as_str()).collect();
    if !new_current.is_empty() {
        sqlx::query(
            "UPDATE vault_secrets s SET state = 'superseded' FROM (SELECT DISTINCT d, k FROM unnest($1::text[], $2::text[]) AS t(d, k)) t
             WHERE s.device = t.d AND s.kind = t.k AND s.state = 'current'",
        )
        .bind(new_current)
        .bind(new_current_kinds)
        .execute(&mut *conn)
        .await?;
    }
    // Two items of one pair that are both current: the later wins, the earlier is filed as superseded.
    let last_current: BTreeMap<(&str, &str), i32> = items.iter().zip(&versions).filter(|(i, _)| i.state == "current").map(|(i, v)| ((i.device.as_str(), i.kind.as_str()), v.2)).collect();
    let states: Vec<&str> = items
        .iter()
        .zip(&versions)
        .map(|(i, v)| if i.state == "current" && last_current.get(&(i.device.as_str(), i.kind.as_str())) != Some(&v.2) { "superseded" } else { i.state.as_str() })
        .collect();
    sqlx::query(
        "INSERT INTO vault_secrets (device, kind, version, state, sealed, created_by, source)
         SELECT * FROM unnest($1::text[], $2::text[], $3::int[], $4::text[], $5::bytea[], $6::text[], $7::text[])",
    )
    .bind(items.iter().map(|i| i.device.as_str()).collect::<Vec<_>>())
    .bind(items.iter().map(|i| i.kind.as_str()).collect::<Vec<_>>())
    .bind(versions.iter().map(|v| v.2).collect::<Vec<_>>())
    .bind(states)
    .bind(items.iter().map(|i| i.sealed.as_slice()).collect::<Vec<_>>())
    .bind(items.iter().map(|i| i.created_by.as_str()).collect::<Vec<_>>())
    .bind(items.iter().map(|i| i.source.as_str()).collect::<Vec<_>>())
    .execute(&mut *conn)
    .await?;
    // The audit of the filing: who and what, never the value.
    sqlx::query("INSERT INTO vault_audit (device, kind, version, action, who) SELECT d, k, v, 'stored', w FROM unnest($1::text[], $2::text[], $3::int[], $4::text[]) AS t(d, k, v, w)")
        .bind(versions.iter().map(|v| v.0.as_str()).collect::<Vec<_>>())
        .bind(versions.iter().map(|v| v.1.as_str()).collect::<Vec<_>>())
        .bind(versions.iter().map(|v| v.2).collect::<Vec<_>>())
        .bind(items.iter().map(|i| i.created_by.as_str()).collect::<Vec<_>>())
        .execute(conn)
        .await?;
    Ok(versions)
}

/// The sealed value a person asked for (the current version, or `version`), with its facts. The audit row is written by the
/// same statement; if it fails the statement fails and no value is returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revealed {
    pub meta: Meta,
    pub sealed: Vec<u8>,
}

pub async fn reveal(conn: &mut PgConnection, device: &str, kind: &str, version: Option<i32>, who: &str, reason: &str) -> Result<Option<Revealed>> {
    let r = sqlx::query(
        "WITH t AS (SELECT device, kind, version, state, sealed, created_at, created_by, source FROM vault_secrets
                    WHERE device = $1 AND kind = $2 AND (version = $3 OR ($3::int IS NULL AND state = 'current'))),
              a AS (INSERT INTO vault_audit (device, kind, version, action, who, reason) SELECT device, kind, version, 'revealed', $4, $5 FROM t RETURNING 1)
         SELECT t.*, (SELECT count(*) FROM a) AS audited FROM t",
    )
    .bind(device)
    .bind(kind)
    .bind(version)
    .bind(who)
    .bind(reason)
    .fetch_optional(conn)
    .await?;
    r.map(|r| {
        Ok(Revealed {
            meta: Meta { device: r.try_get("device")?, kind: r.try_get("kind")?, version: r.try_get("version")?, state: r.try_get("state")?, created_at: r.try_get("created_at")?, created_by: r.try_get("created_by")?, source: r.try_get("source")? },
            sealed: r.try_get("sealed")?,
        })
    })
    .transpose()
}

/// The current secret of a kind for the server's own use (a workflow that needs the old recovery key to rotate it). Not audited:
/// nothing a person sees comes through it.
pub async fn peek_current(conn: &mut PgConnection, device: &str, kind: &str) -> Result<Option<Vec<u8>>> {
    Ok(sqlx::query_scalar("SELECT sealed FROM vault_secrets WHERE device = $1 AND kind = $2 AND state = 'current'").bind(device).bind(kind).fetch_optional(conn).await?)
}

/// The current sealed secret of a kind for many devices, for the server's own use: `(device, sealed)` for those that have one.
pub async fn peek_current_many(conn: &mut PgConnection, devices: &[String], kind: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let rows = sqlx::query("SELECT device, sealed FROM vault_secrets WHERE device = ANY($1) AND kind = $2 AND state = 'current'").bind(devices).bind(kind).fetch_all(conn).await?;
    rows.iter().map(|r| Ok((r.try_get("device")?, r.try_get("sealed")?))).collect()
}

/// Writes one audit row (a request that found nothing, say).
pub async fn record(conn: &mut PgConnection, device: &str, kind: &str, version: Option<i32>, action: &str, who: &str, reason: &str) -> Result<()> {
    sqlx::query("INSERT INTO vault_audit (device, kind, version, action, who, reason) VALUES ($1, $2, $3, $4, $5, $6)").bind(device).bind(kind).bind(version).bind(action).bind(who).bind(reason).execute(conn).await?;
    Ok(())
}

/// What is stored for a device, without values: newest versions first within each kind.
pub async fn list(conn: &mut PgConnection, device: &str) -> Result<Vec<Meta>> {
    let rows = sqlx::query("SELECT device, kind, version, state, created_at, created_by, source FROM vault_secrets WHERE device = $1 ORDER BY kind, version DESC")
        .bind(device)
        .fetch_all(conn)
        .await?;
    rows.iter()
        .map(|r| Ok(Meta { device: r.try_get("device")?, kind: r.try_get("kind")?, version: r.try_get("version")?, state: r.try_get("state")?, created_at: r.try_get("created_at")?, created_by: r.try_get("created_by")?, source: r.try_get("source")? }))
        .collect()
}

/// One entry of the audit trail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    pub seq: i64,
    pub device: String,
    pub kind: String,
    pub version: Option<i32>,
    pub action: String,
    pub who: String,
    pub reason: String,
    pub at: OffsetDateTime,
}

/// Newest first; page with `before` (the `seq` of the last entry of the previous page). `device` and `who` narrow it.
pub async fn audit(conn: &mut PgConnection, device: Option<&str>, who: Option<&str>, before: Option<i64>, limit: i64) -> Result<Vec<Access>> {
    let rows = sqlx::query(
        "SELECT seq, device, kind, version, action, who, reason, at FROM vault_audit
         WHERE ($1::text IS NULL OR device = $1) AND ($2::text IS NULL OR who = $2) AND ($3::bigint IS NULL OR seq < $3)
         ORDER BY seq DESC LIMIT $4",
    )
    .bind(device)
    .bind(who)
    .bind(before)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| Ok(Access { seq: r.try_get("seq")?, device: r.try_get("device")?, kind: r.try_get("kind")?, version: r.try_get("version")?, action: r.try_get("action")?, who: r.try_get("who")?, reason: r.try_get("reason")?, at: r.try_get("at")? }))
        .collect()
}

/// A secret kept elsewhere is revealed: the bootstrap token of an enrollment (sealed in `enrollments`). Writes the audit row and
/// returns the sealed token in one statement.
pub async fn reveal_bootstrap_token(conn: &mut PgConnection, device: &str, who: &str, reason: &str) -> Result<Option<(Vec<u8>, OffsetDateTime)>> {
    let r = sqlx::query(
        "WITH t AS (SELECT bootstrap_token, updated_at FROM enrollments WHERE id = $1 AND bootstrap_token IS NOT NULL),
              a AS (INSERT INTO vault_audit (device, kind, version, action, who, reason) SELECT $1, 'bootstrap_token', NULL, 'revealed', $2, $3 FROM t RETURNING 1)
         SELECT t.bootstrap_token, t.updated_at, (SELECT count(*) FROM a) AS audited FROM t",
    )
    .bind(device)
    .bind(who)
    .bind(reason)
    .fetch_optional(conn)
    .await?;
    r.map(|r| Ok((r.try_get("bootstrap_token")?, r.try_get("updated_at")?))).transpose()
}

/// Whether an enrollment has a bootstrap token escrowed.
pub async fn has_bootstrap_token(conn: &mut PgConnection, device: &str) -> Result<bool> {
    let n: Option<i32> = sqlx::query_scalar("SELECT 1 FROM enrollments WHERE id = $1 AND bootstrap_token IS NOT NULL").bind(device).fetch_optional(conn).await?;
    Ok(n.is_some())
}

/// Counts for the gauges: `(secrets, devices with one, unconfirmed)`.
pub async fn stats(conn: &mut PgConnection) -> Result<(i64, i64, i64)> {
    let r = sqlx::query("SELECT count(*) AS n, count(DISTINCT device) AS d, count(*) FILTER (WHERE state = 'unconfirmed') AS u FROM vault_secrets").fetch_one(conn).await?;
    Ok((r.try_get("n")?, r.try_get("d")?, r.try_get("u")?))
}
