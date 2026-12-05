//! The certificates the authority issued, and who they are bound to.

use crate::notify::invalidate_sql;
use crate::{Result, StoreError};
use fc_domain::EnrollmentId;
use sqlx::{postgres::PgRow, PgConnection, Row};
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CertState {
    Active,
    Revoked,
    Expired,
}

impl CertState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "active" => Self::Active,
            "revoked" => Self::Revoked,
            "expired" => Self::Expired,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedCert {
    pub seq: i64,
    pub sha256: Vec<u8>,
    /// Uppercase hex.
    pub serial: String,
    pub subject: String,
    pub common_name: String,
    pub state: CertState,
    pub issued_at: OffsetDateTime,
    pub not_after: OffsetDateTime,
    pub link_id: Option<String>,
    pub enrollment_id: Option<EnrollmentId>,
    pub renewed_from: Option<String>,
    pub revoked_at: Option<OffsetDateTime>,
    pub revoked_by: String,
    pub revoke_note: String,
    /// `scep` or `acme`.
    pub issued_via: String,
    /// What Apple's attestation vouched for; `None`: the certificate was not attested.
    pub attested: Option<serde_json::Value>,
    /// How the enrollment came in: `{"source": "link" | "open" | "ade" | "account", ...}`.
    pub origin: serde_json::Value,
}

/// A certificate to record. `enrollment_id` is set when a renewal inherits the binding of the certificate it renews.
#[derive(Debug, Clone)]
pub struct NewCert<'a> {
    pub sha256: &'a [u8],
    pub serial: &'a str,
    pub subject: &'a str,
    pub common_name: &'a str,
    pub not_after: OffsetDateTime,
    pub link_id: Option<&'a str>,
    pub enrollment_id: Option<&'a EnrollmentId>,
    pub renewed_from: Option<&'a str>,
    pub issued_via: &'a str,
    pub attested: Option<&'a serde_json::Value>,
    pub origin: &'a serde_json::Value,
}

const STATE_SQL: &str = "CASE WHEN revoked_at IS NOT NULL THEN 'revoked' WHEN not_after <= now() THEN 'expired' ELSE 'active' END";

fn columns() -> String {
    format!("seq, sha256, serial, subject, common_name, {STATE_SQL} AS state, issued_at, not_after, link_id, enrollment_id, renewed_from, revoked_at, revoked_by, revoke_note, issued_via, attested, origin")
}

fn from_row(r: &PgRow) -> Result<IssuedCert> {
    let state: String = r.try_get("state")?;
    Ok(IssuedCert {
        seq: r.try_get("seq")?,
        sha256: r.try_get("sha256")?,
        serial: r.try_get("serial")?,
        subject: r.try_get("subject")?,
        common_name: r.try_get("common_name")?,
        state: CertState::parse(&state).ok_or_else(|| StoreError::Corrupt(format!("certificate state {state:?}")))?,
        issued_at: r.try_get("issued_at")?,
        not_after: r.try_get("not_after")?,
        link_id: r.try_get("link_id")?,
        enrollment_id: r.try_get::<Option<String>, _>("enrollment_id")?.map(EnrollmentId),
        renewed_from: r.try_get("renewed_from")?,
        revoked_at: r.try_get("revoked_at")?,
        revoked_by: r.try_get("revoked_by")?,
        revoke_note: r.try_get("revoke_note")?,
        issued_via: r.try_get("issued_via")?,
        attested: r.try_get("attested")?,
        origin: r.try_get("origin")?,
    })
}

pub async fn insert(conn: &mut PgConnection, c: &NewCert<'_>) -> Result<()> {
    sqlx::query(
        "INSERT INTO issued_certs (sha256, serial, subject, common_name, not_after, link_id, enrollment_id, renewed_from, issued_via, attested, origin)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
        .bind(c.sha256)
        .bind(c.serial)
        .bind(c.subject)
        .bind(c.common_name)
        .bind(c.not_after)
        .bind(c.link_id)
        .bind(c.enrollment_id.map(|e| e.as_str()))
        .bind(c.renewed_from)
        .bind(c.issued_via)
        .bind(c.attested)
        .bind(c.origin)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn get_by_sha(conn: &mut PgConnection, sha256: &[u8]) -> Result<Option<IssuedCert>> {
    let row = sqlx::query(&format!("SELECT {} FROM issued_certs WHERE sha256 = $1", columns())).bind(sha256).fetch_optional(conn).await?;
    row.as_ref().map(from_row).transpose()
}

pub async fn get_by_serial(conn: &mut PgConnection, serial: &str) -> Result<Option<IssuedCert>> {
    let row = sqlx::query(&format!("SELECT {} FROM issued_certs WHERE serial = $1", columns())).bind(serial).fetch_optional(conn).await?;
    row.as_ref().map(from_row).transpose()
}

/// Binds the certificate to the device whose Authenticate used it. Returns whether the certificate is one of ours.
pub async fn bind(conn: &mut PgConnection, sha256: &[u8], device: &EnrollmentId) -> Result<bool> {
    let r = sqlx::query("UPDATE issued_certs SET enrollment_id = $2 WHERE sha256 = $1 AND revoked_at IS NULL").bind(sha256).bind(device.as_str()).execute(conn).await?;
    Ok(r.rows_affected() > 0)
}

/// Puts a renewed certificate on record for the device its predecessor served, if that enrollment still exists, so
/// the device's next request with the new certificate is accepted without a new Authenticate. Sends the
/// invalidation. Returns whether it did.
pub async fn associate_renewal(conn: &mut PgConnection, device: &EnrollmentId, sha256: &[u8]) -> Result<bool> {
    let row = sqlx::query(concat!(
        "WITH i AS (INSERT INTO cert_auth (enrollment_id, cert_sha256) SELECT id, $2::bytea FROM enrollments WHERE id = $1
                    ON CONFLICT DO NOTHING RETURNING 1)
         SELECT (SELECT count(*) FROM i) AS n, ",
        invalidate_sql!("$3::text")
    ))
    .bind(device.as_str())
    .bind(sha256)
    .bind(crate::notify::device_of(device))
    .fetch_one(conn)
    .await?;
    let n: i64 = row.try_get("n")?;
    Ok(n > 0)
}

/// What to list or revoke.
#[derive(Debug, Clone, Default)]
pub struct Filter<'a> {
    pub state: Option<CertState>,
    pub enrollment_id: Option<&'a str>,
    pub link_id: Option<&'a str>,
}

/// Oldest first by issue order; `after` is the `seq` of the last row of the previous page.
pub async fn list(conn: &mut PgConnection, f: &Filter<'_>, limit: i64, after: Option<i64>) -> Result<Vec<IssuedCert>> {
    let rows = sqlx::query(&format!(
        "SELECT {} FROM issued_certs
         WHERE seq > $1 AND ($2::text IS NULL OR {STATE_SQL} = $2) AND ($3::text IS NULL OR enrollment_id = $3)
           AND ($4::text IS NULL OR link_id = $4)
         ORDER BY seq LIMIT $5",
        columns()
    ))
    .bind(after.unwrap_or(0))
    .bind(f.state.map(CertState::as_str))
    .bind(f.enrollment_id)
    .bind(f.link_id)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(from_row).collect()
}

/// Which certificates to revoke.
#[derive(Debug, Clone, Copy)]
pub enum Target<'a> {
    Serial(&'a str),
    Enrollment(&'a str),
    Link(&'a str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revoked {
    pub serials: Vec<String>,
    /// The devices whose cached certificates were invalidated (everyone the certificates were bound to or on record
    /// for).
    pub devices: Vec<String>,
}

/// Revokes the active certificates the target names, takes them off every device's record and sends the
/// invalidation for each device, all in one statement: the instances stop accepting them as soon as it commits.
pub async fn revoke(conn: &mut PgConnection, target: Target<'_>, note: &str, by: &str) -> Result<Revoked> {
    let (kind, value) = match target {
        Target::Serial(s) => ("serial", s),
        Target::Enrollment(e) => ("enrollment", e),
        Target::Link(l) => ("link", l),
    };
    let row = sqlx::query(&format!(
        "WITH r AS (
             UPDATE issued_certs SET revoked_at = now(), revoked_by = $3, revoke_note = $4
             WHERE revoked_at IS NULL AND CASE $1 WHEN 'serial' THEN serial = $2 WHEN 'enrollment' THEN enrollment_id = $2 ELSE link_id = $2 END
             RETURNING sha256, serial, enrollment_id
         ), d AS (
             DELETE FROM cert_auth WHERE cert_sha256 IN (SELECT sha256 FROM r) RETURNING enrollment_id
         ), who AS (
             SELECT DISTINCT split_part(e, ':', 1) AS device
             FROM (SELECT enrollment_id AS e FROM d UNION SELECT enrollment_id FROM r WHERE enrollment_id IS NOT NULL) x
         )
         SELECT ARRAY(SELECT serial FROM r ORDER BY serial) AS serials,
                ARRAY(SELECT device FROM who ORDER BY device) AS devices,
                (SELECT count({}) FROM who) AS notified",
        invalidate_sql!("device")
    ))
    .bind(kind)
    .bind(value)
    .bind(by)
    .bind(note)
    .fetch_one(conn)
    .await?;
    Ok(Revoked { serials: row.try_get("serials")?, devices: row.try_get("devices")? })
}

/// How one device enrollment came in, read from the newest certificate bound to it.
#[derive(Debug, Clone, PartialEq)]
pub struct Origin {
    pub enrollment_id: EnrollmentId,
    pub kind: String,
    pub serial_number: Option<String>,
    /// The newest certificate bound to the enrollment, if there is one (an enrollment imported from elsewhere has none).
    pub certificate: Option<OriginCert>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct OriginCert {
    pub serial: String,
    pub issued_via: String,
    pub attested: Option<serde_json::Value>,
    pub origin: serde_json::Value,
    pub link_id: Option<String>,
    pub issued_at: OffsetDateTime,
}

fn origin_from(r: &PgRow) -> Result<Origin> {
    let serial: Option<String> = r.try_get("cert_serial")?;
    let certificate = match serial {
        None => None,
        Some(serial) => Some(OriginCert {
            serial,
            issued_via: r.try_get("issued_via")?,
            attested: r.try_get("attested")?,
            origin: r.try_get("origin")?,
            link_id: r.try_get("link_id")?,
            issued_at: r.try_get("issued_at")?,
        }),
    };
    Ok(Origin { enrollment_id: EnrollmentId(r.try_get("id")?), kind: r.try_get("kind")?, serial_number: r.try_get("serial_number")?, certificate })
}

const ORIGIN_SQL: &str = "SELECT e.id, e.kind, e.serial_number, c.serial AS cert_serial, c.issued_via, c.attested, c.origin, c.link_id, c.issued_at
    FROM enrollments e
    LEFT JOIN LATERAL (SELECT serial, issued_via, attested, origin, link_id, issued_at FROM issued_certs WHERE enrollment_id = e.id ORDER BY seq DESC LIMIT 1) c ON true";

/// The origin of one enrollment (a device channel).
pub async fn get_origin(conn: &mut PgConnection, id: &EnrollmentId) -> Result<Option<Origin>> {
    let row = sqlx::query(&format!("{ORIGIN_SQL} WHERE e.id = $1")).bind(id.as_str()).fetch_optional(conn).await?;
    row.as_ref().map(origin_from).transpose()
}

/// Device enrollments (not their user channels) by id, `after` being the last id of the previous page.
pub async fn list_origins(conn: &mut PgConnection, limit: i64, after: Option<&EnrollmentId>, source: Option<&str>, issued_via: Option<&str>) -> Result<Vec<Origin>> {
    let rows = sqlx::query(&format!(
        "{ORIGIN_SQL} WHERE e.parent_id IS NULL AND ($1::text IS NULL OR e.id > $1)
           AND ($2::text IS NULL OR c.origin->>'source' = $2) AND ($3::text IS NULL OR c.issued_via = $3)
         ORDER BY e.id LIMIT $4"
    ))
    .bind(after.map(|a| a.as_str()))
    .bind(source)
    .bind(issued_via)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(origin_from).collect()
}
