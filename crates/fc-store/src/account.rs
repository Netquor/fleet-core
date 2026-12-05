//! Account-driven enrollment: the grants a product mints for people who signed in, and the access tokens the devices get in
//! exchange. Grants and tokens are kept only as SHA-256 hashes; each step spends the previous one in a single statement.

use crate::{Result, StoreError};
use fc_domain::link::Params;
use serde_json::Value;
use sqlx::{postgres::PgRow, PgConnection, Row};
use time::OffsetDateTime;

macro_rules! grant_hash {
    ($p:literal) => {
        concat!("sha256(convert_to('fleetcore-account-grant:' || ", $p, "::text, 'UTF8'))")
    };
}
macro_rules! token_hash {
    ($p:literal) => {
        concat!("sha256(convert_to('fleetcore-account-token:' || ", $p, "::text, 'UTF8'))")
    };
}

/// Where a grant stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GrantState {
    /// Minted, not yet exchanged for an access token.
    Active,
    /// Exchanged: the device holds an access token and has not fetched its profile yet.
    Redeemed,
    /// The device fetched its enrollment profile.
    Used,
    Expired,
    Revoked,
}

impl GrantState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Redeemed => "redeemed",
            Self::Used => "used",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "active" => Self::Active,
            "redeemed" => Self::Redeemed,
            "used" => Self::Used,
            "expired" => Self::Expired,
            "revoked" => Self::Revoked,
            _ => return None,
        })
    }
}

const STATE_SQL: &str = "CASE WHEN revoked_at IS NOT NULL THEN 'revoked'
    WHEN redeemed_at IS NULL AND expires_at <= now() THEN 'expired'
    WHEN redeemed_at IS NOT NULL AND profile_uses = 0 AND token_expires_at <= now() THEN 'expired'
    WHEN profile_uses > 0 THEN 'used'
    WHEN redeemed_at IS NOT NULL THEN 'redeemed'
    ELSE 'active' END";

#[derive(Debug, Clone, PartialEq)]
pub struct Grant {
    pub id: String,
    pub state: GrantState,
    pub user_identifier: String,
    pub managed_apple_id: String,
    /// `byod` or `adde`.
    pub mode: String,
    pub identity_source: Option<String>,
    pub params: Params,
    pub note: String,
    pub created_at: OffsetDateTime,
    pub created_by: String,
    pub expires_at: OffsetDateTime,
    pub redeemed_at: Option<OffsetDateTime>,
    pub token_expires_at: Option<OffsetDateTime>,
    pub profile_uses: i32,
    pub revoked_at: Option<OffsetDateTime>,
    pub revoked_by: String,
}

fn columns() -> String {
    format!(
        "id, {STATE_SQL} AS state, user_identifier, managed_apple_id, mode, identity_source, params, note, created_at, created_by, expires_at, redeemed_at,
         token_expires_at, profile_uses, revoked_at, revoked_by"
    )
}

fn from_row(r: &PgRow) -> Result<Grant> {
    let state: String = r.try_get("state")?;
    let params: Value = r.try_get("params")?;
    Ok(Grant {
        id: r.try_get("id")?,
        state: GrantState::parse(&state).ok_or_else(|| StoreError::Corrupt(format!("grant state {state:?}")))?,
        user_identifier: r.try_get("user_identifier")?,
        managed_apple_id: r.try_get("managed_apple_id")?,
        mode: r.try_get("mode")?,
        identity_source: r.try_get("identity_source")?,
        params: serde_json::from_value(params).map_err(|e| StoreError::Corrupt(format!("grant params: {e}")))?,
        note: r.try_get("note")?,
        created_at: r.try_get("created_at")?,
        created_by: r.try_get("created_by")?,
        expires_at: r.try_get("expires_at")?,
        redeemed_at: r.try_get("redeemed_at")?,
        token_expires_at: r.try_get("token_expires_at")?,
        profile_uses: r.try_get("profile_uses")?,
        revoked_at: r.try_get("revoked_at")?,
        revoked_by: r.try_get("revoked_by")?,
    })
}

#[derive(Debug, Clone)]
pub struct NewGrant<'a> {
    pub id: &'a str,
    pub secret: &'a str,
    pub user_identifier: &'a str,
    pub managed_apple_id: &'a str,
    pub mode: &'a str,
    pub identity_source: Option<&'a str>,
    pub params: &'a Params,
    pub note: &'a str,
    pub created_by: &'a str,
    pub expires_in_secs: f64,
}

pub async fn create(conn: &mut PgConnection, g: &NewGrant<'_>) -> Result<Grant> {
    let params = serde_json::to_value(g.params).map_err(|e| StoreError::Corrupt(e.to_string()))?;
    let row = sqlx::query(&format!(
        "INSERT INTO account_grants (id, grant_hash, user_identifier, managed_apple_id, mode, identity_source, params, note, created_by, expires_at)
         VALUES ($1, {}, $3, $4, $5, $6, $7, $8, $9, now() + make_interval(secs => $10)) RETURNING {}",
        grant_hash!("$2"),
        columns()
    ))
    .bind(g.id)
    .bind(g.secret)
    .bind(g.user_identifier)
    .bind(g.managed_apple_id)
    .bind(g.mode)
    .bind(g.identity_source)
    .bind(params)
    .bind(g.note)
    .bind(g.created_by)
    .bind(g.expires_in_secs)
    .fetch_one(conn)
    .await?;
    from_row(&row)
}

pub async fn get(conn: &mut PgConnection, id: &str) -> Result<Option<Grant>> {
    let row = sqlx::query(&format!("SELECT {} FROM account_grants WHERE id = $1", columns())).bind(id).fetch_optional(conn).await?;
    row.as_ref().map(from_row).transpose()
}

/// Oldest first (ids are UUIDs version 7); `after` is the last id of the previous page.
pub async fn list(conn: &mut PgConnection, state: Option<GrantState>, user: Option<&str>, limit: i64, after: Option<&str>) -> Result<Vec<Grant>> {
    let rows = sqlx::query(&format!(
        "SELECT {} FROM account_grants
         WHERE ($1::text IS NULL OR id > $1) AND ($2::text IS NULL OR {STATE_SQL} = $2) AND ($3::text IS NULL OR user_identifier = $3)
         ORDER BY id LIMIT $4",
        columns()
    ))
    .bind(after)
    .bind(state.map(GrantState::as_str))
    .bind(user)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(from_row).collect()
}

/// Revokes a grant (and the access token it became). `None`: no such grant. `Some(false)`: it was revoked already.
pub async fn revoke(conn: &mut PgConnection, id: &str, by: &str) -> Result<Option<bool>> {
    let row = sqlx::query(
        "WITH l AS (SELECT revoked_at IS NULL AS fresh FROM account_grants WHERE id = $1),
              u AS (UPDATE account_grants SET revoked_at = now(), revoked_by = $2 WHERE id = $1 AND revoked_at IS NULL RETURNING 1)
         SELECT (SELECT count(*) FROM l) AS found, COALESCE((SELECT fresh FROM l), false) AS fresh",
    )
    .bind(id)
    .bind(by)
    .fetch_one(conn)
    .await?;
    let found: i64 = row.try_get("found")?;
    let fresh: bool = row.try_get("fresh")?;
    Ok((found > 0).then_some(fresh))
}

/// What a redeemed grant is: the person it was minted for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redeemed {
    pub id: String,
    pub mode: String,
}

/// Exchanges the grant for an access token, once: the grant must exist, not have been redeemed, revoked or expired. The
/// token is stored as a hash and lives `token_secs`. `None` when the grant is not good (all the same to the caller).
pub async fn redeem(conn: &mut PgConnection, grant: &str, token: &str, token_secs: f64) -> Result<Option<Redeemed>> {
    let row = sqlx::query(&format!(
        "UPDATE account_grants SET redeemed_at = now(), token_hash = {}, token_expires_at = now() + make_interval(secs => $3)
         WHERE grant_hash = {} AND redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > now() RETURNING id, mode",
        token_hash!("$2"),
        grant_hash!("$1")
    ))
    .bind(grant)
    .bind(token)
    .bind(token_secs)
    .fetch_optional(conn)
    .await?;
    row.map(|r| Ok(Redeemed { id: r.try_get("id")?, mode: r.try_get("mode")? })).transpose()
}

/// The person a device's access token stands for, as the profile is built from it.
#[derive(Debug, Clone, PartialEq)]
pub struct Authorized {
    pub id: String,
    pub user_identifier: String,
    pub managed_apple_id: String,
    pub mode: String,
    pub identity_source: Option<String>,
    pub params: Params,
}

/// Counts one fetch of the enrollment profile against the access token, if the token is good: the grant was redeemed, is not
/// revoked, the token has not expired, the grant is of this `mode`, and fewer than `max_uses` profiles were fetched. One
/// statement, so two requests for the last use cannot both get it. `None` when the token is not good.
pub async fn take_profile_use(conn: &mut PgConnection, token: &str, mode: &str, max_uses: i32) -> Result<Option<Authorized>> {
    let row = sqlx::query(&format!(
        "UPDATE account_grants SET profile_uses = profile_uses + 1
         WHERE token_hash = {} AND revoked_at IS NULL AND token_expires_at > now() AND mode = $2 AND profile_uses < $3
         RETURNING id, user_identifier, managed_apple_id, mode, identity_source, params",
        token_hash!("$1")
    ))
    .bind(token)
    .bind(mode)
    .bind(max_uses)
    .fetch_optional(conn)
    .await?;
    row.map(|r| {
        let params: Value = r.try_get("params")?;
        Ok(Authorized {
            id: r.try_get("id")?,
            user_identifier: r.try_get("user_identifier")?,
            managed_apple_id: r.try_get("managed_apple_id")?,
            mode: r.try_get("mode")?,
            identity_source: r.try_get("identity_source")?,
            params: serde_json::from_value(params).map_err(|e| StoreError::Corrupt(format!("grant params: {e}")))?,
        })
    })
    .transpose()
}

/// Deletes grants that expired (or were revoked) more than `grace_secs` ago, and returns how many.
pub async fn prune(conn: &mut PgConnection, grace_secs: f64, batch: i64) -> Result<u64> {
    let r = sqlx::query(
        "DELETE FROM account_grants WHERE ctid IN (
             SELECT ctid FROM account_grants
             WHERE GREATEST(expires_at, COALESCE(token_expires_at, expires_at)) < now() - make_interval(secs => $1)
                OR revoked_at < now() - make_interval(secs => $1)
             LIMIT $2)",
    )
    .bind(grace_secs)
    .bind(batch)
    .execute(conn)
    .await?;
    Ok(r.rows_affected())
}
