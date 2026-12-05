use crate::rules::clamp_limit;
use crate::{App, AppError, Result};
use fc_domain::{Command, EnrollmentId, Event, EventKind};
use fc_store::certs::Origin as EnrollmentOrigin;
use fc_store::events::{self, StoredEvent};
use fc_store::push_certs::{self, PushCert};
use fc_store::{commands, enrollments, idempotency, push};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::time::Duration;
use time::OffsetDateTime;

/// The most rows a list call returns. The edge shows pages of at most 1 000 and asks for one row more than it shows,
/// to learn whether another page exists, so the use cases allow one over.
const MAX_PAGE: i64 = 1001;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnqueueOutcome {
    /// Queue rows added (an enrollment that already had the command adds none).
    pub queued: u64,
    /// Ids that are not enrollments.
    pub unknown: Vec<EnrollmentId>,
}

impl EnqueueOutcome {
    fn to_json(&self) -> Value {
        json!({ "queued": self.queued, "unknown": self.unknown.iter().map(|i| i.as_str()).collect::<Vec<_>>() })
    }

    fn from_json(v: &Value) -> Result<Self> {
        let bad = || AppError::Internal("stored idempotent response is malformed".into());
        let queued = v.get("queued").and_then(Value::as_u64).ok_or_else(bad)?;
        let unknown = v
            .get("unknown")
            .and_then(Value::as_array)
            .ok_or_else(bad)?
            .iter()
            .map(|s| s.as_str().map(|s| EnrollmentId(s.to_owned())).ok_or_else(bad))
            .collect::<Result<_>>()?;
        Ok(Self { queued, unknown })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushAccepted {
    /// Wake-ups queued.
    pub accepted: u64,
    /// Ids that cannot be pushed: not enrolled, disabled, no token yet, or the token was refused by APNs.
    pub unknown: Vec<EnrollmentId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueSummary {
    pub pending: u64,
    pub stale: u64,
    pub stale_ids: Vec<EnrollmentId>,
}

/// A stored push certificate without its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushCertInfo {
    pub topic: String,
    pub cert_pem: String,
    pub not_after: OffsetDateTime,
}

impl App {
    /// Queues `command` for each id that is an enrollment, and (unless `no_push`) wakes them, in one transaction.
    /// With an idempotency key a repeat returns the first call's outcome and changes nothing; keys are kept for
    /// `idempotency_retention`.
    pub async fn enqueue(&self, command: Command, ids: &[EnrollmentId], no_push: bool, idempotency_key: Option<&str>) -> Result<EnqueueOutcome> {
        if command.uuid.is_empty() || command.request_type.is_empty() || command.payload.is_empty() {
            return Err(AppError::Invalid("a command needs a uuid, a request type and a payload".into()));
        }
        let key = idempotency_key.map(|k| format!("enqueue:{k}"));
        let mut tx = self.begin().await?;
        if let Some(k) = &key {
            if let Some(v) = idempotency::get(&mut tx, k).await? {
                return EnqueueOutcome::from_json(&v);
            }
        }
        // A person's own device (User Enrollment) takes only the commands Apple allows on it: refuse the rest here, with the
        // reason, instead of queuing what the device would answer with an error.
        let restricted = enrollments::restricted_kinds(&mut tx, ids).await?;
        let refused: Vec<String> = restricted
            .iter()
            .filter_map(|(id, kind)| fc_domain::restrict::check_command(*kind, &command.request_type, &command.queries).err().map(|r| format!("{id}: {r}")))
            .collect();
        if !refused.is_empty() {
            let shown = refused.iter().take(3).cloned().collect::<Vec<_>>().join("; ");
            let more = if refused.len() > 3 { format!(" (and {} more enrollments)", refused.len() - 3) } else { String::new() };
            return Err(AppError::Invalid(format!("the command was not queued for any enrollment: {shown}{more}")));
        }
        let (queued, unknown) = commands::enqueue(&mut tx, &command, ids).await?;
        if !no_push {
            let gone: HashSet<&EnrollmentId> = unknown.iter().collect();
            let known: Vec<EnrollmentId> = ids.iter().filter(|i| !gone.contains(i)).cloned().collect();
            push::enqueue_push(&mut tx, &known, self.inner.clock.now()).await?;
        }
        let outcome = EnqueueOutcome { queued, unknown };
        if let Some(k) = &key {
            if !idempotency::put(&mut tx, k, &outcome.to_json()).await? {
                // A concurrent call with the same key committed first: undo ours and answer with theirs.
                drop(tx);
                let mut c = self.acquire().await?;
                let v = idempotency::get(&mut c, k).await?.ok_or_else(|| AppError::Internal("idempotency key vanished".into()))?;
                return EnqueueOutcome::from_json(&v);
            }
        }
        tx.commit().await?;
        self.inner.metrics.command_queued(&command.request_type, outcome.queued);
        if !no_push {
            self.inner.push_wake.notify_one();
        }
        Ok(outcome)
    }

    /// Queues wake-ups for the enrollments that can be pushed.
    pub async fn push(&self, ids: &[EnrollmentId]) -> Result<PushAccepted> {
        let mut tx = self.begin().await?;
        let info = push::push_info(&mut tx, ids).await?;
        let ok: Vec<EnrollmentId> = info.into_iter().map(|(id, _)| id).collect();
        let have: HashSet<&EnrollmentId> = ok.iter().collect();
        let mut unknown: Vec<EnrollmentId> = ids.iter().filter(|i| !have.contains(i)).cloned().collect();
        unknown.sort();
        unknown.dedup();
        push::enqueue_push(&mut tx, &ok, self.inner.clock.now()).await?;
        tx.commit().await?;
        if !ok.is_empty() {
            self.inner.push_wake.notify_one();
        }
        Ok(PushAccepted { accepted: ok.len() as u64, unknown })
    }

    /// Newest first; page with `before` (the `seq` of the last entry of the previous page).
    pub async fn list_queue(&self, id: &EnrollmentId, limit: i64, before: Option<i64>, include_results: bool) -> Result<Vec<fc_store::commands::QueueEntry>> {
        let mut c = self.acquire().await?;
        Ok(commands::list(&mut c, id, clamp_limit(limit, MAX_PAGE), before, include_results).await?)
    }

    pub async fn queue_summary(&self, stale_after: Option<Duration>, stale_limit: i32) -> Result<QueueSummary> {
        let mut c = self.acquire().await?;
        let (pending, stale, stale_ids) = commands::summary(&mut c, stale_after, stale_limit.clamp(0, 1000)).await?;
        Ok(QueueSummary { pending, stale, stale_ids })
    }

    pub async fn get_enrollment(&self, id: &EnrollmentId) -> Result<enrollments::Enrollment> {
        let mut c = self.acquire().await?;
        enrollments::get(&mut c, id).await?.ok_or_else(|| AppError::NotFound(format!("enrollment {id}")))
    }

    /// Keyset paging by id: pass the last id of the previous page as `after`.
    pub async fn list_enrollments(&self, limit: i64, after: Option<&EnrollmentId>, enabled_only: bool, devices_only: bool) -> Result<Vec<enrollments::Enrollment>> {
        let mut c = self.acquire().await?;
        Ok(enrollments::list(&mut c, clamp_limit(limit, MAX_PAGE), after, enabled_only, devices_only).await?)
    }

    /// How one enrollment came in: the certificate it enrolled with, how it was issued (SCEP or ACME), whether its key was
    /// attested, and the link, Apple Business profile or account sign-in it came from.
    pub async fn enrollment_origin(&self, id: &EnrollmentId) -> Result<EnrollmentOrigin> {
        let mut c = self.acquire().await?;
        fc_store::certs::get_origin(&mut c, id).await?.ok_or_else(|| AppError::NotFound(format!("enrollment {id}")))
    }

    /// Device enrollments by id, `after` being the last id of the previous page, optionally only those that came in through
    /// `source` (`link`, `open`, `ade`, `account`) or were issued `via` `scep` or `acme`.
    pub async fn list_enrollment_origins(&self, limit: i64, after: Option<&EnrollmentId>, source: Option<&str>, via: Option<&str>) -> Result<Vec<EnrollmentOrigin>> {
        let mut c = self.acquire().await?;
        Ok(fc_store::certs::list_origins(&mut c, clamp_limit(limit, MAX_PAGE), after, source, via).await?)
    }

    /// Deletes the enrollment, its user channels, its certificate records and exceptions, queue rows and
    /// wake-ups, and writes an `enrollment_forgotten` event. Every instance stops accepting its certificates at
    /// once (this one immediately, the others when the notification the delete sent arrives).
    pub async fn forget_enrollment(&self, id: &EnrollmentId) -> Result<()> {
        let existed = {
            let mut tx = self.begin().await?;
            let existed = enrollments::forget(&mut tx, id).await?;
            if existed {
                let e = Event { kind: EventKind::EnrollmentForgotten, enrollment_id: id.clone(), payload: json!({}), raw: None };
                self.append_event(&mut tx, &e).await?;
            }
            tx.commit().await?;
            existed
        };
        self.forget_cached(fc_store::notify::device_of(id)).await;
        if existed {
            Ok(())
        } else {
            Err(AppError::NotFound(format!("enrollment {id}")))
        }
    }

    /// Stores the push certificate for `topic` (replacing any), its key sealed. The caller parses `topic` and
    /// `not_after` out of the certificate.
    pub async fn put_push_cert(&self, topic: &str, cert_pem: &str, key_pem: &str, not_after: OffsetDateTime) -> Result<()> {
        if topic.is_empty() || cert_pem.is_empty() || key_pem.is_empty() {
            return Err(AppError::Invalid("a push certificate needs a topic, a certificate and a key".into()));
        }
        let cert = PushCert { topic: topic.to_owned(), cert_pem: cert_pem.to_owned(), key_sealed: self.inner.sealer.seal(key_pem.as_bytes()), not_after };
        let mut c = self.acquire().await?;
        Ok(push_certs::put(&mut c, &cert).await?)
    }

    /// The certificate of `topic`, or with `None` the only one stored (`Invalid` when there are several).
    pub async fn get_push_cert(&self, topic: Option<&str>) -> Result<PushCertInfo> {
        let mut c = self.acquire().await?;
        let cert = push_certs::get(&mut c, topic).await?.ok_or_else(|| AppError::NotFound("push certificate".into()))?;
        Ok(PushCertInfo { topic: cert.topic, cert_pem: cert.cert_pem, not_after: cert.not_after })
    }

    pub async fn delete_push_cert(&self, topic: &str) -> Result<()> {
        let mut c = self.acquire().await?;
        if push_certs::delete(&mut c, topic).await? {
            Ok(())
        } else {
            Err(AppError::NotFound(format!("push certificate {topic}")))
        }
    }

    /// Events of one shard after the cursor `(txid, seq)`; empty `kinds` means all. See ARCHITECTURE.md.
    pub async fn read_events(&self, shard: u16, after: Option<(u64, i64)>, limit: i64, kinds: &[EventKind]) -> Result<Vec<StoredEvent>> {
        if shard >= fc_domain::event::EVENT_SHARDS {
            return Err(AppError::Invalid(format!("shard must be below {}", fc_domain::event::EVENT_SHARDS)));
        }
        let mut c = self.acquire().await?;
        Ok(events::read(&mut c, shard, after, clamp_limit(limit, 5000), kinds).await?)
    }
}
