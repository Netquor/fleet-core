use crate::rules::status_str;
use crate::{App, AppError, DeviceCert, Result};
use fc_domain::command::include_not_now;
use fc_domain::{Command, CommandReport, Event, EventKind, Identity, ReportStatus};
use fc_store::{commands, events};

impl App {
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
                let mut c = self.inner.pool.acquire().await?;
                return Ok(commands::next(&mut c, id, include).await?);
            }
            let res = async {
                let mut tx = self.inner.pool.begin().await?;
                let mut payload = serde_json::json!({});
                crate::checkin::with_params(&mut payload, cert);
                let e = Event { kind: EventKind::Idle, enrollment_id: id.clone(), payload, raw: Some(report.raw.clone()) };
                events::append(&mut tx, &e).await?;
                let next = commands::next(&mut tx, id, include).await?;
                tx.commit().await?;
                Ok::<_, AppError>(next)
            }
            .await;
            if res.is_err() {
                self.inner.idle_seen.invalidate(id).await;
            }
            return res;
        }

        let Some(uuid) = report.command_uuid.as_deref().filter(|u| !u.is_empty()) else {
            return Err(AppError::Invalid(format!("a {} report must carry a CommandUUID", status_str(report.status))));
        };
        let mut tx = self.inner.pool.begin().await?;
        if let Some((current, request_type)) = commands::state_for_update(&mut tx, id, uuid).await? {
            if let Some(to) = current.after(report.status) {
                commands::finish(&mut tx, id, uuid, to, &report.raw).await?;
                let mut payload = serde_json::json!({ "command_uuid": uuid, "status": status_str(report.status), "request_type": request_type });
                crate::checkin::with_params(&mut payload, cert);
                let e = Event { kind: EventKind::CommandResult, enrollment_id: id.clone(), payload, raw: Some(report.raw) };
                events::append(&mut tx, &e).await?;
            }
        }
        let next = commands::next(&mut tx, id, include).await?;
        tx.commit().await?;
        Ok(next)
    }
}
