//! Enrollment links (codes) and SCEP challenges. Codes and challenges are stored as SHA-256 hashes only.
//!
//! Every function that spends something (a use of a code, a challenge) is one statement that decides and spends
//! together, so two requests racing for the last use or for one challenge cannot both win.

use crate::{Result, StoreError};
use fc_domain::link::{LinkState, Params};
use fc_domain::{EnrollmentMode, IdentityKind};
use sqlx::{postgres::PgRow, PgConnection, Row};
use time::OffsetDateTime;

/// Hash expressions, in SQL so the store needs no hashing crate. The prefixes keep a code from ever being usable as a
/// challenge or the reverse.
macro_rules! code_hash {
    ($p:literal) => {
        concat!("sha256(convert_to('fleetcore-enrollment-code:' || ", $p, "::text, 'UTF8'))")
    };
}
macro_rules! challenge_hash {
    ($p:literal) => {
        concat!("sha256(convert_to('fleetcore-scep-challenge:' || ", $p, "::text, 'UTF8'))")
    };
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentLink {
    pub id: String,
    pub state: LinkState,
    pub mode: EnrollmentMode,
    pub params: Params,
    pub max_uses: i32,
    pub uses: i32,
    pub expires_at: OffsetDateTime,
    pub created_at: OffsetDateTime,
    pub created_by: String,
    pub revoked_at: Option<OffsetDateTime>,
    pub revoked_by: String,
    pub note: String,
    /// Chosen for this link; `None`: the `enroll.identity_source` setting.
    pub identity_source: Option<IdentityKind>,
}

/// A link to store. `code` is hashed by the database and kept nowhere.
#[derive(Debug, Clone)]
pub struct NewLink<'a> {
    pub id: &'a str,
    pub code: &'a str,
    pub mode: &'a EnrollmentMode,
    pub params: &'a Params,
    pub max_uses: i32,
    pub expires_in_secs: f64,
    pub created_by: &'a str,
    pub note: &'a str,
    pub identity_source: Option<IdentityKind>,
}

const STATE_SQL: &str = "CASE WHEN revoked_at IS NOT NULL THEN 'revoked' WHEN expires_at <= now() THEN 'expired' WHEN uses >= max_uses THEN 'used_up' ELSE 'active' END";

fn columns() -> String {
    format!("id, {STATE_SQL} AS state, mode, params, max_uses, uses, expires_at, created_at, created_by, revoked_at, revoked_by, note, identity_source")
}

fn identity_source(v: Option<String>) -> Result<Option<IdentityKind>> {
    v.map(|s| IdentityKind::parse(&s).ok_or_else(|| StoreError::Corrupt(format!("identity source {s:?}")))).transpose()
}

fn from_row(r: &PgRow) -> Result<EnrollmentLink> {
    let state: String = r.try_get("state")?;
    let mode: serde_json::Value = r.try_get("mode")?;
    let params: serde_json::Value = r.try_get("params")?;
    Ok(EnrollmentLink {
        id: r.try_get("id")?,
        state: LinkState::parse(&state).ok_or_else(|| StoreError::Corrupt(format!("link state {state:?}")))?,
        mode: serde_json::from_value(mode).map_err(|e| StoreError::Corrupt(format!("link mode: {e}")))?,
        params: serde_json::from_value(params).map_err(|e| StoreError::Corrupt(format!("link params: {e}")))?,
        max_uses: r.try_get("max_uses")?,
        uses: r.try_get("uses")?,
        expires_at: r.try_get("expires_at")?,
        created_at: r.try_get("created_at")?,
        created_by: r.try_get("created_by")?,
        revoked_at: r.try_get("revoked_at")?,
        revoked_by: r.try_get("revoked_by")?,
        note: r.try_get("note")?,
        identity_source: identity_source(r.try_get("identity_source")?)?,
    })
}

pub async fn create(conn: &mut PgConnection, l: &NewLink<'_>) -> Result<EnrollmentLink> {
    let mode = serde_json::to_value(l.mode).map_err(|e| StoreError::Corrupt(e.to_string()))?;
    let params = serde_json::to_value(l.params).map_err(|e| StoreError::Corrupt(e.to_string()))?;
    let row = sqlx::query(&format!(
        "INSERT INTO enrollment_links (id, code_hash, mode, params, max_uses, expires_at, created_by, note, identity_source)
         VALUES ($1, {}, $3, $4, $5, now() + make_interval(secs => $6), $7, $8, $9)
         RETURNING {}",
        code_hash!("$2"),
        columns()
    ))
    .bind(l.id)
    .bind(l.code)
    .bind(mode)
    .bind(params)
    .bind(l.max_uses)
    .bind(l.expires_in_secs)
    .bind(l.created_by)
    .bind(l.note)
    .bind(l.identity_source.map(IdentityKind::as_str))
    .fetch_one(conn)
    .await?;
    from_row(&row)
}

/// Oldest first (ids are UUIDs version 7, so they sort by creation); `after` is the last id of the previous page.
pub async fn list(conn: &mut PgConnection, state: Option<LinkState>, limit: i64, after: Option<&str>) -> Result<Vec<EnrollmentLink>> {
    let rows = sqlx::query(&format!(
        "SELECT {} FROM enrollment_links
         WHERE ($1::text IS NULL OR id > $1) AND ($2::text IS NULL OR {STATE_SQL} = $2)
         ORDER BY id LIMIT $3",
        columns()
    ))
    .bind(after)
    .bind(state.map(LinkState::as_str))
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(from_row).collect()
}

pub async fn get(conn: &mut PgConnection, id: &str) -> Result<Option<EnrollmentLink>> {
    let row = sqlx::query(&format!("SELECT {} FROM enrollment_links WHERE id = $1", columns())).bind(id).fetch_optional(conn).await?;
    row.as_ref().map(from_row).transpose()
}

/// Revokes the link and deletes its unused challenges. `None`: no such link. `Some(false)`: it was revoked already.
pub async fn revoke(conn: &mut PgConnection, id: &str, by: &str) -> Result<Option<bool>> {
    let row = sqlx::query(
        "WITH l AS (SELECT id, revoked_at IS NULL AS fresh FROM enrollment_links WHERE id = $1),
              u AS (UPDATE enrollment_links SET revoked_at = now(), revoked_by = $2
                    WHERE id = $1 AND revoked_at IS NULL RETURNING id),
              c AS (DELETE FROM scep_challenges WHERE link_id = $1),
              g AS (DELETE FROM acme_grants WHERE link_id = $1)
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

/// What handing out a profile took: the link (if any) and nothing else, since the challenge is only a hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandedOut {
    pub link_id: String,
    pub mode: EnrollmentMode,
    pub params: Params,
    pub identity_source: Option<IdentityKind>,
}

/// Counts one use of the code and stores what the device will present for it, in one statement: a SCEP challenge, or a
/// grant for an ACME order, by the link's identity source (`default_source` when the link names none). `None` when the
/// code is unknown, expired, used up or revoked (all the same to the caller). The `UPDATE` locks the row, so a second
/// request for the last use waits for the first and then finds none left.
///
/// `secret` is the random text the profile carries (the challenge, or the ACME `ClientIdentifier`); the two are hashed with
/// different prefixes, so one cannot be used as the other.
pub async fn take_use(conn: &mut PgConnection, code: &str, secret: &str, secs: f64, default_source: IdentityKind) -> Result<Option<HandedOut>> {
    let row = sqlx::query(&format!(
        "WITH u AS (
             UPDATE enrollment_links SET uses = uses + 1
             WHERE code_hash = {} AND revoked_at IS NULL AND expires_at > now() AND uses < max_uses
             RETURNING id, mode, params, expires_at, COALESCE(identity_source, $4) AS source
         ), c AS (
             INSERT INTO scep_challenges (hash, link_id, expires_at, origin)
             SELECT {}, id, LEAST(expires_at, now() + make_interval(secs => $3)), jsonb_build_object('source', 'link', 'link_id', id) FROM u WHERE source = 'scep' RETURNING 1
         ), a AS (
             INSERT INTO acme_grants (hash, link_id, expires_at, mode, params, origin)
             SELECT {}, id, LEAST(expires_at, now() + make_interval(secs => $3)), 'device', params, jsonb_build_object('source', 'link', 'link_id', id) FROM u WHERE source = 'acme' RETURNING 1
         )
         SELECT id, mode, params, source FROM u",
        code_hash!("$1"),
        challenge_hash!("$2"),
        crate::acme::grant_hash_sql!("$2")
    ))
    .bind(code)
    .bind(secret)
    .bind(secs)
    .bind(default_source.as_str())
    .fetch_optional(conn)
    .await?;
    row.map(|r| {
        let mode: serde_json::Value = r.try_get("mode")?;
        let params: serde_json::Value = r.try_get("params")?;
        let source: String = r.try_get("source")?;
        Ok(HandedOut {
            link_id: r.try_get("id")?,
            mode: serde_json::from_value(mode).map_err(|e| StoreError::Corrupt(format!("link mode: {e}")))?,
            params: serde_json::from_value(params).map_err(|e| StoreError::Corrupt(format!("link params: {e}")))?,
            identity_source: identity_source(Some(source))?,
        })
    })
    .transpose()
}

/// Stores a challenge that belongs to no link: open enrollment.
pub async fn put_open_challenge(conn: &mut PgConnection, challenge: &str, challenge_secs: f64) -> Result<()> {
    put_challenge(conn, challenge, challenge_secs, &Params::new(), &serde_json::json!({"source": "open"})).await
}

/// Stores a challenge that belongs to no link and carries `params` (what the profile it was made for put in its URLs) and
/// `origin` (how the enrollment came in), which the certificate it buys records. Used by Automated Device Enrollment and
/// account-driven enrollment.
pub async fn put_challenge(conn: &mut PgConnection, challenge: &str, challenge_secs: f64, params: &Params, origin: &serde_json::Value) -> Result<()> {
    let params = serde_json::to_value(params).map_err(|e| StoreError::Corrupt(e.to_string()))?;
    sqlx::query(&format!("INSERT INTO scep_challenges (hash, link_id, expires_at, params, origin) VALUES ({}, NULL, now() + make_interval(secs => $2), $3, $4)", challenge_hash!("$1")))
        .bind(challenge)
        .bind(challenge_secs)
        .bind(params)
        .bind(origin)
        .execute(conn)
        .await?;
    Ok(())
}

/// What a consumed challenge belonged to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consumed {
    /// The link the challenge was made for; `None` for an open enrollment.
    pub link_id: Option<String>,
    /// What the profile the challenge was made for carried in its URLs, when it was not made for a link.
    pub params: Params,
    /// How the enrollment came in (`{"source": ...}`).
    pub origin: serde_json::Value,
}

/// Uses the challenge up if it exists and has not expired. One `DELETE ... RETURNING`: of two requests presenting the
/// same challenge, the second waits for the first's transaction and then finds nothing (or finds it again if the
/// first rolled back, which is the point of consuming inside the issuing transaction). A challenge of a link that
/// has been revoked is deleted with the link, so it is not found.
pub async fn consume_challenge(conn: &mut PgConnection, challenge: &str) -> Result<Option<Consumed>> {
    let row = sqlx::query(&format!("DELETE FROM scep_challenges WHERE hash = {} AND expires_at > now() RETURNING link_id, params, origin", challenge_hash!("$1")))
        .bind(challenge)
        .fetch_optional(conn)
        .await?;
    row.map(|r| {
        let params: serde_json::Value = r.try_get("params")?;
        Ok(Consumed {
            link_id: r.try_get("link_id")?,
            params: serde_json::from_value(params).map_err(|e| StoreError::Corrupt(format!("challenge params: {e}")))?,
            origin: r.try_get("origin")?,
        })
    })
    .transpose()
}

/// Deletes expired challenges and links that expired (or were revoked) more than `grace_secs` ago. Returns how many
/// of each.
pub async fn prune(conn: &mut PgConnection, grace_secs: f64) -> Result<(u64, u64)> {
    let row = sqlx::query(
        "WITH c AS (DELETE FROM scep_challenges WHERE expires_at <= now() RETURNING 1),
              l AS (DELETE FROM enrollment_links
                    WHERE expires_at < now() - make_interval(secs => $1)
                       OR revoked_at < now() - make_interval(secs => $1) RETURNING 1)
         SELECT (SELECT count(*) FROM c) AS challenges, (SELECT count(*) FROM l) AS links",
    )
    .bind(grace_secs)
    .fetch_one(conn)
    .await?;
    let c: i64 = row.try_get("challenges")?;
    let l: i64 = row.try_get("links")?;
    Ok((c as u64, l as u64))
}
