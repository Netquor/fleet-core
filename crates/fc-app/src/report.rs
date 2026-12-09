use crate::rules::status_str;
use crate::{App, AppError, DeviceCert, Result};
use fc_domain::command::include_not_now;
use fc_domain::{Command, CommandReport, Event, EventKind, Identity, ReportStatus};
use fc_store::commands;

/// The type of a typed result as a metric label (a fixed set).
fn result_label(t: &str) -> &'static str {
    match t {
        "device_information" => "device_information",
        "installed_application_list" => "installed_application_list",
        "managed_application_list" => "managed_application_list",
        "profile_list" => "profile_list",
        "certificate_list" => "certificate_list",
        "security_info" => "security_info",
        "device_location" => "device_location",
        "available_os_updates" => "available_os_updates",
        "os_update_status" => "os_update_status",
        _ => "other",
    }
}

/// Most hand-outs held for the next flush; past it `sent_at` is simply not recorded for the excess (it is informational).
const MAX_UNFLUSHED_SENT: usize = 200_000;
/// Rows of `sent_at` written by one statement.
const SENT_CHUNK: usize = 250;

impl App {
    /// Writes `sent_at` for the commands handed out since the last flush, in key order, [`SENT_CHUNK`] rows to a
    /// statement, each statement its own short transaction: no statement holds many row locks, and none holds one
    /// across the next chunk (a commit that waits for a replica is what keeps locks, so it must keep few). Rows a device
    /// report holds are skipped (see `commands::mark_sent`). On failure what was not written is kept for the next flush.
    /// Returns how many rows changed.
    pub async fn flush_sent(&self) -> Result<u64> {
        let mut batch: Vec<(fc_domain::EnrollmentId, String)> = std::mem::take(&mut *self.inner.sent.lock().unwrap_or_else(|p| p.into_inner()));
        if batch.is_empty() {
            return Ok(0);
        }
        batch.sort_unstable_by(|a, b| (a.0.as_str(), &a.1).cmp(&(b.0.as_str(), &b.1)));
        let mut changed = 0;
        let mut done = 0;
        let res = async {
            let mut c = self.acquire().await?;
            for chunk in batch.chunks(SENT_CHUNK) {
                changed += commands::mark_sent(&mut c, chunk).await?;
                done += chunk.len();
            }
            Ok::<_, AppError>(())
        }
        .await;
        if let Err(e) = res {
            let mut sent = self.inner.sent.lock().unwrap_or_else(|p| p.into_inner());
            if sent.len() + batch.len() - done <= MAX_UNFLUSHED_SENT {
                sent.extend(batch.drain(done..));
            }
            return Err(e);
        }
        Ok(changed)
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
                // The idle poll writes nothing: a dead connection is retried once on a fresh one (see `retry_fresh`).
                let peeked = {
                    let mut attempt = 0;
                    loop {
                        let mut c = self.acquire().await?;
                        match commands::peek_next(&mut c, id, include).await {
                            Err(e) if self.retry_fresh_store(&e, &mut attempt) => continue,
                            r => break r?,
                        }
                    }
                };
                let next = peeked.map(|c| self.open_command(c)).transpose()?;
                self.handed_out(id, &next);
                return Ok(next);
            }
            let res = async {
                let mut tx = self.begin().await?;
                let mut payload = serde_json::json!({ "last_seen_at": self.inner.clock.now().unix_timestamp() });
                crate::checkin::with_params(&mut payload, cert);
                let e = Event { kind: EventKind::Idle, enrollment_id: id.clone(), payload, raw: Some(report.raw.clone()) };
                self.append_event(&mut tx, &e).await?;
                let next = commands::peek_next(&mut tx, id, include).await?;
                tx.commit().await?;
                next.map(|c| self.open_command(c)).transpose()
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
        let status = report.status;
        let mut raw = report.raw;
        let now = self.inner.clock.now();
        let mut tx = self.begin().await?;
        let mut answered = None;
        let mut workflow_waiting = false;
        if let Some((current, request_type, correlation_id)) = commands::state_for_update(&mut tx, id, uuid).await? {
            if let Some(to) = current.after(status) {
                answered = Some(request_type.clone());
                let mut payload = serde_json::json!({
                    "command_uuid": uuid,
                    "status": status_str(status),
                    "request_type": request_type,
                    "correlation_id": correlation_id,
                    "last_seen_at": now.unix_timestamp(),
                });
                // An inventory answer moves the device's next refresh on; the command was queued with this correlation.
                if correlation_id == "inventory" {
                    self.inventory_answered(&mut tx, id).await?;
                }
                // A workflow's command: the workflow is told, a secret in the answer goes to the vault, and the report that is stored
                // and announced no longer holds it. Any other answer that carries a secret is stored without it too.
                if uuid.starts_with(fc_domain::workflow::WORKFLOW_UUID_PREFIX) {
                    workflow_waiting = self.workflow_answered(&mut tx, id, uuid, status, &request_type, &mut raw).await?;
                } else {
                    self.scrub_secrets(&request_type, &mut raw);
                }
                self.add_typed_result(&request_type, status, &raw, &mut payload);
                commands::finish(&mut tx, id, uuid, to, &raw).await?;
                crate::checkin::with_params(&mut payload, cert);
                let e = Event { kind: EventKind::CommandResult, enrollment_id: id.clone(), payload, raw: Some(raw) };
                self.append_event(&mut tx, &e).await?;
                // An answer to a profile or command the reconciler sent moves that item's state on.
                if uuid.starts_with(fc_domain::desired::RECONCILE_UUID_PREFIX) {
                    self.settle_classic(&mut tx, id.as_str(), uuid, status).await?;
                }
                // A command that held a PIN or a password does not keep it once nobody is waiting for it.
                if fc_domain::command::payload_is_wiped_after_answer(&request_type) {
                    commands::wipe_payload_if_unwaited(&mut tx, uuid).await?;
                }
            }
        }
        let next = commands::peek_next(&mut tx, id, include).await?;
        tx.commit().await?;
        if let Some(request_type) = answered {
            self.inner.metrics.command_answered(&request_type, status_str(status));
        }
        if workflow_waiting {
            self.inner.workflow_wake.notify_waiters();
        }
        let next = next.map(|c| self.open_command(c)).transpose()?;
        self.handed_out(id, &next);
        Ok(next)
    }

    /// The typed result of an acknowledged answer to one of the common commands, and the error text of a failed one, added to
    /// the `command_result` event's payload. The raw report is in the event either way; a report that is not in the shape Apple
    /// documents just has no typed result.
    fn add_typed_result(&self, request_type: &str, status: ReportStatus, raw: &[u8], payload: &mut serde_json::Value) {
        if !self.inner.settings.load().get_bool("commands.typed_results").unwrap_or(true) {
            return;
        }
        let wants_result = status == ReportStatus::Acknowledged && fc_domain::result::is_typed(request_type);
        let wants_error = matches!(status, ReportStatus::Error | ReportStatus::CommandFormatError);
        if !(wants_result || wants_error) {
            return;
        }
        let Some(tree) = self.inner.plist_encoder.get().and_then(|e| e.decode(raw).ok()) else { return };
        if wants_result {
            if let Some(r) = fc_domain::result::parse(request_type, &tree) {
                self.inner.metrics.typed_result(r.get("type").and_then(|t| t.as_str()).map_or("other", result_label));
                payload["result"] = r;
            }
        } else if let Some(e) = fc_domain::result::error_text(&tree) {
            payload["error"] = serde_json::json!(e);
        }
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
