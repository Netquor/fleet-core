use crate::rules::status_str;
use crate::{App, AppError, DeviceCert, Result};
use fc_domain::command::include_not_now;
use fc_domain::{Command, CommandReport, Event, EventKind, Identity, ReportStatus};
use fc_store::commands;

/// Most hand-outs held for the next flush; past it `sent_at` is simply not recorded for the excess (it is informational).
const MAX_UNFLUSHED_SENT: usize = 200_000;

impl App {
    /// Writes `sent_at` for the commands handed out since the last flush, in one statement. On failure they are kept
    /// for the next flush. Returns how many rows changed.
    pub async fn flush_sent(&self) -> Result<u64> {
        let batch: Vec<(fc_domain::EnrollmentId, String)> = std::mem::take(&mut *self.inner.sent.lock().unwrap_or_else(|p| p.into_inner()));
        if batch.is_empty() {
            return Ok(0);
        }
        let res = async {
            let mut c = self.acquire().await?;
            Ok::<_, AppError>(commands::mark_sent(&mut c, &batch).await?)
        }
        .await;
        if res.is_err() {
            let mut sent = self.inner.sent.lock().unwrap_or_else(|p| p.into_inner());
            if sent.len() + batch.len() <= MAX_UNFLUSHED_SENT {
                sent.extend(batch);
            }
        }
        res
    }

    /// A command report (or an Idle) and the answer to it: the next command, if any.
    ///
    /// The hottest path. An Idle that needs no event is one statement. A report is one transaction: lock the
    /// queue row, record the answer, write the event, take the next command.
    ///
    /// A report for a command that is unknown or already finished changes nothing and writes no event, but is
    /// still answered with the next command.
    pub async fn command_report(&self, identity: &Identity, report: CommandReport, cert: DeviceCert<'_>) -> Result<Option<Command>> {
        let who = identity.resolve()?;
        self.authorize_known(who.parent.as_ref().unwrap_or(&who.id), cert).await?;
        self.touch(&who.id);
        let id = &who.id;
        let include = include_not_now(report.status);

        if report.status == ReportStatus::Idle {
            // At a million devices an event per Idle would be a write storm: at most one per interval per instance.
            let interval = self.inner.settings.load().idle_event_interval;
            let fresh = match self.inner.idle_seen.get(id).await {
                Some(at) if at.elapsed() < interval => false,
                _ => {
                    self.inner.idle_seen.insert(id.clone(), std::time::Instant::now()).await;
                    true
                }
            };
            if !fresh {
                let mut c = self.acquire().await?;
                let next = commands::peek_next(&mut c, id, include).await?;
                self.handed_out(id, &next);
                return Ok(next);
            }
            let res = async {
                let mut tx = self.begin().await?;
                let mut payload = serde_json::json!({});
                crate::checkin::with_params(&mut payload, cert);
                let e = Event { kind: EventKind::Idle, enrollment_id: id.clone(), payload, raw: Some(report.raw.clone()) };
                self.append_event(&mut tx, &e).await?;
                let next = commands::peek_next(&mut tx, id, include).await?;
                tx.commit().await?;
                Ok::<_, AppError>(next)
            }
            .await;
            match &res {
                Ok(next) => self.handed_out(id, next),
                Err(_) => self.inner.idle_seen.invalidate(id).await,
            }
            return res;
        }

        let Some(uuid) = report.command_uuid.as_deref().filter(|u| !u.is_empty()) else {
            return Err(AppError::Invalid(format!("a {} report must carry a CommandUUID", status_str(report.status))));
        };
        let mut tx = self.begin().await?;
        let mut answered = None;
        if let Some((current, request_type)) = commands::state_for_update(&mut tx, id, uuid).await? {
            if let Some(to) = current.after(report.status) {
                answered = Some(request_type.clone());
                commands::finish(&mut tx, id, uuid, to, &report.raw).await?;
                let mut payload = serde_json::json!({ "command_uuid": uuid, "status": status_str(report.status), "request_type": request_type });
                crate::checkin::with_params(&mut payload, cert);
                let e = Event { kind: EventKind::CommandResult, enrollment_id: id.clone(), payload, raw: Some(report.raw) };
                self.append_event(&mut tx, &e).await?;
                // An answer to a profile or command the reconciler sent moves that item's state on.
                if uuid.starts_with(fc_domain::desired::RECONCILE_UUID_PREFIX) {
                    self.settle_classic(&mut tx, id.as_str(), uuid, report.status).await?;
                }
            }
        }
        let next = commands::peek_next(&mut tx, id, include).await?;
        tx.commit().await?;
        if let Some(request_type) = answered {
            self.inner.metrics.command_answered(&request_type, status_str(report.status));
        }
        self.handed_out(id, &next);
        Ok(next)
    }

    /// A command was handed to `id`: counted now, and its `sent_at` written with the next batch (see
    /// [`App::flush_sent`]), so handing a command out is a read.
    fn handed_out(&self, id: &fc_domain::EnrollmentId, next: &Option<Command>) {
        if let Some(c) = next {
            self.inner.metrics.command_handed_out(&c.request_type);
            let mut sent = self.inner.sent.lock().unwrap_or_else(|p| p.into_inner());
            if sent.len() < MAX_UNFLUSHED_SENT {
                sent.push((id.clone(), c.uuid.clone()));
            }
        }
    }
}
