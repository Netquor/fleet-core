//! Certificate exceptions: requests the certificate rules refused, kept for a person to approve or deny.

use crate::notify::invalidate_sql;
use crate::{Result, StoreError};
use fc_domain::EnrollmentId;
use sqlx::{postgres::PgRow, PgConnection, Row};
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExceptionState {
    Pending,
    Approved,
    Denied,
}

impl ExceptionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => Self::Pending,
            "approved" => Self::Approved,
            "denied" => Self::Denied,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExceptionReason {
    /// The certificate already serves another device.
    CertificateInUse,
    /// The device is enrolled and has no certificate on record.
    NoCertificateOnRecord,
}

impl ExceptionReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CertificateInUse => "certificate_in_use",
            Self::NoCertificateOnRecord => "no_certificate_on_record",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "certificate_in_use" => Self::CertificateInUse,
            "no_certificate_on_record" => Self::NoCertificateOnRecord,
            _ => return None,
        })
    }
}

/// What a person decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Deny,
}

impl Decision {
    pub fn state(self) -> ExceptionState {
        match self {
            Self::Approve => ExceptionState::Approved,
            Self::Deny => ExceptionState::Denied,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertException {
    pub id: i64,
    pub enrollment_id: EnrollmentId,
    pub cert_sha256: Vec<u8>,
    pub cert_subject: String,
    pub reason: ExceptionReason,
    pub conflicts: Vec<EnrollmentId>,
    pub state: ExceptionState,
    pub attempts: i32,
    pub first_seen_at: OffsetDateTime,
    pub last_seen_at: OffsetDateTime,
    pub decided_at: Option<OffsetDateTime>,
    pub decided_by: String,
    pub note: String,
}

const COLUMNS: &str = "id, enrollment_id, cert_sha256, cert_subject, reason, conflicts, state, attempts, first_seen_at, \
     last_seen_at, decided_at, decided_by, note";

fn from_row(r: &PgRow) -> Result<CertException> {
    let reason: String = r.try_get("reason")?;
    let state: String = r.try_get("state")?;
    let conflicts: Vec<String> = r.try_get("conflicts")?;
    Ok(CertException {
        id: r.try_get("id")?,
        enrollment_id: EnrollmentId(r.try_get("enrollment_id")?),
        cert_sha256: r.try_get("cert_sha256")?,
        cert_subject: r.try_get("cert_subject")?,
        reason: ExceptionReason::parse(&reason).ok_or_else(|| StoreError::Corrupt(format!("exception reason {reason:?}")))?,
        conflicts: conflicts.into_iter().map(EnrollmentId).collect(),
        state: ExceptionState::parse(&state).ok_or_else(|| StoreError::Corrupt(format!("exception state {state:?}")))?,
        attempts: r.try_get("attempts")?,
        first_seen_at: r.try_get("first_seen_at")?,
        last_seen_at: r.try_get("last_seen_at")?,
        decided_at: r.try_get("decided_at")?,
        decided_by: r.try_get("decided_by")?,
        note: r.try_get("note")?,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recorded {
    pub id: i64,
    /// This call created the row (the first time the request was seen).
    pub created: bool,
}

/// Records a refused request, once per (enrollment, certificate). An existing pending row has its attempts raised
/// and `last_seen_at` moved, but at most once a minute: a device that retries in a loop costs a write a minute, not
/// one per request. A decided row is never reopened or touched. `None` means nothing was written (the row is
/// decided, or was written less than a minute ago).
pub async fn record(
    conn: &mut PgConnection,
    enrollment: &EnrollmentId,
    sha256: &[u8],
    subject: &str,
    reason: ExceptionReason,
    conflicts: &[EnrollmentId],
) -> Result<Option<Recorded>> {
    let conflicts: Vec<&str> = conflicts.iter().map(|c| c.as_str()).collect();
    let row = sqlx::query(
        "INSERT INTO cert_exceptions AS c (enrollment_id, cert_sha256, cert_subject, reason, conflicts)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (enrollment_id, cert_sha256) DO UPDATE SET
             attempts = c.attempts + 1, last_seen_at = now(), reason = EXCLUDED.reason, conflicts = EXCLUDED.conflicts,
             cert_subject = CASE WHEN EXCLUDED.cert_subject <> '' THEN EXCLUDED.cert_subject ELSE c.cert_subject END
         WHERE c.state = 'pending' AND c.last_seen_at < now() - interval '1 minute'
         RETURNING c.id, (xmax = 0) AS created",
    )
    .bind(enrollment.as_str())
    .bind(sha256)
    .bind(subject)
    .bind(reason.as_str())
    .bind(conflicts)
    .fetch_optional(conn)
    .await?;
    row.map(|r| Ok(Recorded { id: r.try_get("id")?, created: r.try_get("created")? })).transpose()
}

/// The exception recorded for this enrollment and certificate.
pub async fn get_for(conn: &mut PgConnection, enrollment: &EnrollmentId, sha256: &[u8]) -> Result<Option<CertException>> {
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM cert_exceptions WHERE enrollment_id = $1 AND cert_sha256 = $2"))
        .bind(enrollment.as_str())
        .bind(sha256)
        .fetch_optional(conn)
        .await?;
    row.as_ref().map(from_row).transpose()
}

/// Oldest first, keyset paging on id: pass the last id of the previous page as `after_id`. `state: None` is every
/// state.
pub async fn list(conn: &mut PgConnection, state: Option<ExceptionState>, limit: i64, after_id: Option<i64>) -> Result<Vec<CertException>> {
    let after = after_id.unwrap_or(0);
    let rows = match state {
        Some(s) => {
            sqlx::query(&format!("SELECT {COLUMNS} FROM cert_exceptions WHERE state = $1 AND id > $2 ORDER BY id LIMIT $3"))
                .bind(s.as_str())
                .bind(after)
                .bind(limit)
                .fetch_all(conn)
                .await?
        }
        None => {
            sqlx::query(&format!("SELECT {COLUMNS} FROM cert_exceptions WHERE id > $1 ORDER BY id LIMIT $2"))
                .bind(after)
                .bind(limit)
                .fetch_all(conn)
                .await?
        }
    };
    rows.iter().map(from_row).collect()
}

/// What to decide.
#[derive(Debug, Clone, Copy)]
pub enum Target<'a> {
    Ids(&'a [i64]),
    AllPending,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decided {
    /// Rows that were pending and now carry the decision. An id that exists but was decided before is not counted.
    pub decided: u64,
    /// Ids that name no row.
    pub unknown: Vec<i64>,
    /// The first (up to 100) decided ids, for the event.
    pub ids: Vec<i64>,
}

/// Decides in one statement. Each decided device gets `fleetcore_invalidate` (one empty notification, meaning
/// "everything", when more than 1 000 devices are decided at once).
pub async fn decide(conn: &mut PgConnection, target: Target<'_>, decision: Decision, note: &str, actor: &str) -> Result<Decided> {
    let (want, filter) = match target {
        Target::Ids(_) => ("SELECT DISTINCT id FROM unnest($1::bigint[]) AS id", "AND c.id = ANY($1)"),
        Target::AllPending => ("SELECT id FROM unnest($1::bigint[]) AS id WHERE false", ""),
    };
    let sql = format!(
        "WITH want AS ({want}),
              upd AS (
                  UPDATE cert_exceptions c SET state = $2, decided_at = now(), decided_by = $3, note = $4
                  WHERE c.state = 'pending' {filter} RETURNING c.id, c.enrollment_id
              ),
              who AS (
                  SELECT DISTINCT CASE WHEN (SELECT count(*) FROM upd) > 1000 THEN '' ELSE enrollment_id END AS id FROM upd
              )
         SELECT (SELECT count(*) FROM upd) AS decided,
                ARRAY(SELECT w.id FROM want w WHERE NOT EXISTS (SELECT 1 FROM cert_exceptions x WHERE x.id = w.id) ORDER BY w.id) AS unknown,
                ARRAY(SELECT id FROM (SELECT id FROM upd ORDER BY id LIMIT 100) s) AS ids,
                (SELECT count({notify}) FROM who) AS notified",
        notify = invalidate_sql!("id")
    );
    let ids: &[i64] = match target {
        Target::Ids(i) => i,
        Target::AllPending => &[],
    };
    let row = sqlx::query(&sql).bind(ids).bind(decision.state().as_str()).bind(actor).bind(note).fetch_one(conn).await?;
    let decided: i64 = row.try_get("decided")?;
    Ok(Decided { decided: decided as u64, unknown: row.try_get("unknown")?, ids: row.try_get("ids")? })
}
