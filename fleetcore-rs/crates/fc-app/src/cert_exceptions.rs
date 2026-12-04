//! Certificate exceptions: refused requests kept for a person to approve or deny.

use crate::rules::clamp_limit;
use crate::{App, AppError, DeviceCert, Result};
use fc_domain::{EnrollmentId, Event, EventKind};
use fc_store::cert_exceptions::{self as store, Decision, ExceptionReason, ExceptionState, Target};
use fc_store::events;
use serde_json::json;

pub use fc_store::cert_exceptions::{CertException, Decision as ExceptionDecision, ExceptionReason as CertExceptionReason, ExceptionState as CertExceptionState};

/// One over the 1 000 a page shows: see `manage.rs`.
const MAX_PAGE: i64 = 1001;
const DEFAULT_PAGE: i64 = 100;

/// What is stored as the subject of an exception when the edge did not pass one (see [`DeviceCert::subject`]).
pub const CERT_SUBJECT_NOT_PROVIDED: &str = "";

/// What to decide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecideTarget {
    Ids(Vec<i64>),
    /// Every exception that is pending when the call runs.
    AllPending,
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

impl App {
    /// Writes a refused request to `cert_exceptions` on its own transaction, so it survives the refusal. The write
    /// is throttled twice: this instance skips a (device, certificate) it wrote in the last minute without touching
    /// the database, and the statement itself touches an existing row at most once a minute. A failure is logged
    /// and swallowed: the request is refused either way.
    pub(crate) async fn record_exception(&self, device: &EnrollmentId, cert: DeviceCert<'_>, reason: ExceptionReason, conflicts: &[EnrollmentId]) {
        let mut key = Vec::with_capacity(device.as_str().len() + 32);
        key.extend_from_slice(device.as_str().as_bytes());
        key.extend_from_slice(cert.sha256);
        if !self.inner.exception_throttle.entry_by_ref(&key).or_insert(()).await.is_fresh() {
            return;
        }
        self.inner.exception_writes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let res = async {
            let mut tx = self.inner.pool.begin().await?;
            let recorded = store::record(&mut tx, device, cert.sha256, cert.subject.unwrap_or(CERT_SUBJECT_NOT_PROVIDED), reason, conflicts).await?;
            if let Some(r) = recorded.filter(|r| r.created) {
                let payload = json!({
                    "action": "recorded",
                    "id": r.id,
                    "reason": reason.as_str(),
                    "conflicts": conflicts.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
                    "cert_sha256": hex(cert.sha256),
                });
                events::append(&mut tx, &Event { kind: EventKind::CertException, enrollment_id: device.clone(), payload, raw: None }).await?;
            }
            tx.commit().await?;
            Ok::<_, AppError>(())
        }
        .await;
        if let Err(e) = res {
            tracing::warn!(enrollment = %device, error = %e, "could not record a certificate exception");
            self.inner.exception_throttle.invalidate(&key).await;
        }
    }

    /// Exceptions, oldest first, optionally of one state. Page by passing the last id of the previous page as
    /// `after_id`. A `limit` of zero or less means 100; the most is 1 000.
    pub async fn list_cert_exceptions(&self, state: Option<ExceptionState>, limit: i64, after_id: Option<i64>) -> Result<Vec<CertException>> {
        let limit = if limit <= 0 { DEFAULT_PAGE } else { clamp_limit(limit, MAX_PAGE) };
        let mut c = self.inner.pool.acquire().await?;
        Ok(store::list(&mut c, state, limit, after_id).await?)
    }

    /// Approves or denies pending exceptions, in one statement. Returns `(decided, unknown_ids)`: how many changed
    /// (an exception that was decided before is left as it was and not counted) and the ids that do not exist.
    /// `actor` is who asked (the `X-Actor` header). Writes one `cert_exception` event.
    pub async fn decide_cert_exceptions(&self, target: DecideTarget, decision: Decision, note: &str, actor: &str) -> Result<(u64, Vec<i64>)> {
        let ids = match &target {
            DecideTarget::Ids(ids) if ids.is_empty() => {
                return Err(AppError::Invalid("name the exceptions to decide, or ask for all pending".into()));
            }
            DecideTarget::Ids(ids) => ids.as_slice(),
            DecideTarget::AllPending => &[],
        };
        let t = if matches!(target, DecideTarget::AllPending) { Target::AllPending } else { Target::Ids(ids) };
        let mut tx = self.inner.pool.begin().await?;
        let d = store::decide(&mut tx, t, decision, note, actor).await?;
        if d.decided > 0 {
            let payload = json!({
                "action": "decided",
                "decision": decision.state().as_str(),
                "decided": d.decided,
                "ids": d.ids,
                "all_pending": matches!(target, DecideTarget::AllPending),
                "actor": actor,
                "note": note,
            });
            events::append(&mut tx, &Event { kind: EventKind::CertException, enrollment_id: EnrollmentId(String::new()), payload, raw: None }).await?;
        }
        tx.commit().await?;
        Ok((d.decided, d.unknown))
    }
}
