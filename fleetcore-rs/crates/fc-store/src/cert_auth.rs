//! Which certificates an enrollment authenticated with. Hashes are SHA-256, raw bytes.

use crate::Result;
use fc_domain::EnrollmentId;
use sqlx::PgConnection;

/// Records the hash for the enrollment; a repeat is ignored.
pub async fn associate(conn: &mut PgConnection, id: &EnrollmentId, sha256: &[u8]) -> Result<()> {
    sqlx::query("INSERT INTO cert_auth (enrollment_id, cert_sha256) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(id.as_str())
        .bind(sha256)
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
