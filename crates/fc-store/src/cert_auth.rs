//! Which certificates an enrollment authenticated with. Hashes are SHA-256, raw bytes.
//!
//! Every function that changes what a certificate may do sends `fleetcore_invalidate` for the device in the same
//! statement, so every instance drops what it cached for it when the transaction commits.

use crate::cert_exceptions::ExceptionState;
use crate::notify::{device_of, invalidate_sql};
use crate::Result;
use fc_domain::EnrollmentId;
use sqlx::{PgConnection, Row};

/// Records the hash for the enrollment; a repeat is ignored. Other certificates on record stay.
pub async fn associate(conn: &mut PgConnection, id: &EnrollmentId, sha256: &[u8]) -> Result<()> {
    sqlx::query(concat!(
        "WITH i AS (INSERT INTO cert_auth (enrollment_id, cert_sha256) VALUES ($1, $2) ON CONFLICT DO NOTHING RETURNING 1)
         SELECT ",
        invalidate_sql!("$3::text")
    ))
    .bind(id.as_str())
    .bind(sha256)
    .bind(device_of(id))
    .execute(conn)
    .await?;
    Ok(())
}

/// Makes `sha256` the only certificate on record for the enrollment: the others are deleted. This is what a new
/// Authenticate does, because it starts the enrollment afresh and the device now speaks with this certificate.
/// Sends the invalidation only when a certificate was deleted: adding one changes nothing any instance has cached, and
/// a notification costs the transaction a lock that notifying transactions queue for until their commits are durable.
pub async fn replace(conn: &mut PgConnection, id: &EnrollmentId, sha256: &[u8]) -> Result<()> {
    sqlx::query(concat!(
        "WITH d AS (DELETE FROM cert_auth WHERE enrollment_id = $1 AND cert_sha256 <> $2 RETURNING 1),
              i AS (INSERT INTO cert_auth (enrollment_id, cert_sha256) VALUES ($1, $2) ON CONFLICT DO NOTHING)
         SELECT CASE WHEN EXISTS (SELECT 1 FROM d) THEN ",
        invalidate_sql!("$3::text"),
        " END"
    ))
    .bind(id.as_str())
    .bind(sha256)
    .bind(device_of(id))
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn is_associated(conn: &mut PgConnection, id: &EnrollmentId, sha256: &[u8]) -> Result<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM cert_auth WHERE enrollment_id = $1 AND cert_sha256 = $2)")
        .bind(id.as_str())
        .bind(sha256)
        .fetch_one(conn)
        .await?)
}

/// Whether the enrollment has any certificate on record.
pub async fn has_any(conn: &mut PgConnection, id: &EnrollmentId) -> Result<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM cert_auth WHERE enrollment_id = $1)")
        .bind(id.as_str())
        .fetch_one(conn)
        .await?)
}

pub async fn enrollments_for_hash(conn: &mut PgConnection, sha256: &[u8]) -> Result<Vec<EnrollmentId>> {
    let ids: Vec<String> = sqlx::query_scalar("SELECT enrollment_id FROM cert_auth WHERE cert_sha256 = $1 ORDER BY enrollment_id")
        .bind(sha256)
        .fetch_all(conn)
        .await?;
    Ok(ids.into_iter().map(EnrollmentId).collect())
}

/// Everything the certificate rules need to know about one device and one certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertFacts {
    /// The device has an enrollment row.
    pub enrolled: bool,
    /// The certificate is on record for this device.
    pub on_record: bool,
    /// The device has some certificate on record.
    pub has_any: bool,
    /// Other devices the certificate is on record for (at most 50, in id order).
    pub others: Vec<EnrollmentId>,
    /// The state of the exception recorded for this device and certificate, if any.
    pub decision: Option<ExceptionState>,
    /// The certificate is one the authority issued and has since revoked.
    pub revoked: bool,
}

/// One statement, all index lookups: the primary key of `cert_auth`, `cert_auth_hash`, the unique key of
/// `cert_exceptions` and the primary key of `enrollments`.
pub async fn facts(conn: &mut PgConnection, device: &EnrollmentId, sha256: &[u8]) -> Result<CertFacts> {
    let row = sqlx::query(
        "SELECT EXISTS (SELECT 1 FROM enrollments WHERE id = $1) AS enrolled,
                EXISTS (SELECT 1 FROM cert_auth WHERE enrollment_id = $1 AND cert_sha256 = $2) AS on_record,
                EXISTS (SELECT 1 FROM cert_auth WHERE enrollment_id = $1) AS has_any,
                ARRAY(SELECT enrollment_id FROM cert_auth WHERE cert_sha256 = $2 AND enrollment_id <> $1
                      ORDER BY enrollment_id LIMIT 50) AS others,
                (SELECT state FROM cert_exceptions WHERE enrollment_id = $1 AND cert_sha256 = $2) AS decision,
                EXISTS (SELECT 1 FROM issued_certs WHERE sha256 = $2 AND revoked_at IS NOT NULL) AS revoked",
    )
    .bind(device.as_str())
    .bind(sha256)
    .fetch_one(conn)
    .await?;
    let others: Vec<String> = row.try_get("others")?;
    let decision: Option<String> = row.try_get("decision")?;
    Ok(CertFacts {
        enrolled: row.try_get("enrolled")?,
        on_record: row.try_get("on_record")?,
        has_any: row.try_get("has_any")?,
        others: others.into_iter().map(EnrollmentId).collect(),
        decision: decision
            .map(|s| ExceptionState::parse(&s).ok_or_else(|| crate::StoreError::Corrupt(format!("exception state {s:?}"))))
            .transpose()?,
        revoked: row.try_get("revoked")?,
    })
}
