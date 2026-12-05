//! Workflows: ordered command sequences for a device, advanced by the device's answers and by time.
//!
//! The pieces, and who does what so that the request path stays small and several instances can share the work:
//!
//! - **Starting** is one statement for any number of devices (`fc_store::workflows::start`): the steps are one JSON document
//!   shared by every row, and each row holds only its own secrets, sealed.
//! - **An answer** to a workflow's command (recognized by the command UUID's prefix, so no other answer costs a statement) is
//!   one `UPDATE`: the workflow is marked answered and due. A secret the answer carries (a bypass code, a new recovery key) is
//!   filed in the vault in that same transaction and taken out of the stored report, because it must not be stored twice.
//! - **A worker** takes due workflows (`FOR UPDATE SKIP LOCKED` plus a lease), decides what each does next with the pure
//!   [`fc_domain::workflow::transition`], and writes the results back in one transaction of a fixed number of statements: the
//!   workflows (checked against `rev`, so an answer that arrived meanwhile is not overwritten), the next commands, the vault
//!   entries, the events. A worker that dies leaves its lease to expire; another takes the rows, and the step's command UUID
//!   is derived from the workflow and the step, so a step sent twice is queued once.
//! - **Time** is the `due_at` of a workflow: the deadline of the step that is out. No timer exists per workflow.

use crate::ports::EscrowCrypto;
use crate::typed_commands::CommandTarget;
use crate::{App, AppError, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use fc_domain::vault::{random_password, random_pin, SecretKind};
use fc_domain::workflow::{self, Answer, Escrow, EscrowAction, FinalState, Next, Phase, Prepare, Spec, StepResult, StepSpec, Transition};
use fc_domain::{EnrollmentId, Event, EventKind, ReportStatus};
use fc_store::vault::NewSecret;
use fc_store::workflows::{self as store, Update, WorkflowRow};
use fc_store::{commands, desired, groups, push};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;
use time::OffsetDateTime;
use zeroize::Zeroizing;

/// What the built-in workflows are asked with. Which fields a kind reads is in the comments of its builder.
#[derive(Debug, Clone, Default)]
pub struct StartParams {
    /// `lost_mode`, `device_lock`: what the person who finds the device reads.
    pub message: String,
    pub phone_number: String,
    pub footnote: String,
    /// `filevault_rotate`: a password that unlocks FileVault. Without one the recovery key in the vault is used.
    pub password: Option<String>,
    /// `recovery_lock`, `firmware_password`: the new password. Without one the server makes one.
    pub new_password: Option<String>,
    /// `recovery_lock`, `firmware_password`: remove the password instead of setting one.
    pub clear: bool,
}

#[derive(Debug, Clone)]
pub struct StartRequest {
    /// A built-in kind (`inventory`, `lost_mode`, `filevault_rotate`, `recovery_lock`, `firmware_password`,
    /// `activation_lock_bypass`, `device_lock`) or `custom`.
    pub kind: String,
    /// `custom`: its name and steps.
    pub name: String,
    pub steps: Vec<StepSpec>,
    pub params: StartParams,
    pub target: CommandTarget,
    pub actor: String,
}

/// What starting workflows did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StartOutcome {
    pub started: i64,
    /// `(workflow id, enrollment id)` of the first few that were started.
    pub sample: Vec<(String, String)>,
    /// Enrollments that already have a workflow of this kind running, a sample and how many.
    pub already_running: Vec<String>,
    pub already_running_total: i64,
    /// Ids that are not (device) enrollments.
    pub unknown: Vec<String>,
    pub unknown_total: i64,
    /// Enrollments left out because a secret the workflow needs is not held (a FileVault rotation with no password and no key
    /// in the vault).
    pub missing_secret: Vec<String>,
    pub missing_secret_total: i64,
}

/// What one worker round did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WorkflowRound {
    pub claimed: usize,
    /// Step commands queued.
    pub sent: usize,
    /// Steps that ended.
    pub steps_ended: usize,
    /// Workflows that ended.
    pub finished: usize,
    /// Written back late: an answer arrived while the worker was deciding, and the workflow is looked at again at once.
    pub skipped: usize,
}

fn kind_label(kind: &str) -> &'static str {
    workflow::BUILTIN_KINDS.iter().find(|k| **k == kind).copied().unwrap_or("custom")
}

fn random_bytes() -> impl FnMut() -> u8 {
    let mut buf = [0u8; 16];
    let mut at = 16;
    move || {
        if at == 16 {
            buf = *uuid::Uuid::new_v4().as_bytes();
            at = 0;
        }
        at += 1;
        buf[at - 1]
    }
}

/// A secret held by a workflow, by name: what is sealed beside the steps.
type Secrets = BTreeMap<String, String>;

fn seal_secrets(app: &App, s: &Secrets) -> Option<Vec<u8>> {
    if s.is_empty() {
        return None;
    }
    let json = Zeroizing::new(serde_json::to_vec(s).unwrap_or_default());
    Some(app.inner.sealer.seal(&json))
}

fn open_secrets(app: &App, sealed: Option<&[u8]>) -> Secrets {
    sealed.and_then(|b| app.inner.sealer.open(b).ok()).and_then(|plain| serde_json::from_slice::<Secrets>(&plain).ok()).unwrap_or_default()
}

impl App {
    /// Gives the instance the cryptography of one-time reply keys (FileVault rotation). Without it that workflow cannot start.
    pub fn set_escrow_crypto(&self, crypto: std::sync::Arc<dyn EscrowCrypto>) {
        let _ = self.inner.escrow_crypto.set(crypto);
    }

    // -----------------------------------------------------------------------------------------------------------
    // Starting
    // -----------------------------------------------------------------------------------------------------------

    /// Starts a workflow for the enrollments named, or for every member of a group. One statement per kind of spec (two at
    /// most) however many devices; the events in chunks of 2,000 rows.
    pub async fn start_workflows(&self, req: StartRequest) -> Result<StartOutcome> {
        let max = self.settings().get_i64("commands.bulk_max").unwrap_or(1_000_000);
        match &req.target {
            CommandTarget::Enrollments(ids) if ids.is_empty() => return Err(AppError::Invalid("name at least one enrollment".into())),
            CommandTarget::Enrollments(ids) if ids.len() as i64 > max => return Err(AppError::Invalid(format!("the call names {} enrollments; at most {max} at a time (commands.bulk_max)", ids.len()))),
            CommandTarget::Group(g) if g.is_empty() => return Err(AppError::Invalid("name a group".into())),
            _ => {}
        }
        let kind = req.kind.as_str();
        let mut shared: Secrets = Secrets::new();
        // What each kind needs per device. `Plan::PerDevice` rows are made below; the others go as one statement.
        enum Plan {
            Shared(Spec),
            PerDevice,
        }
        let plan = match kind {
            workflow::KIND_INVENTORY => Plan::Shared(workflow::inventory()),
            workflow::KIND_LOST_MODE => Plan::Shared(workflow::lost_mode(&req.params.message, &req.params.phone_number, &req.params.footnote)),
            workflow::KIND_ACTIVATION_LOCK_BYPASS => Plan::Shared(workflow::activation_lock_bypass()),
            workflow::KIND_FILEVAULT_ROTATE if req.params.password.is_some() => {
                shared.insert(workflow::SECRET_UNLOCK.into(), req.params.password.clone().unwrap_or_default());
                Plan::Shared(workflow::filevault_rotate(true))
            }
            workflow::KIND_FILEVAULT_ROTATE | workflow::KIND_RECOVERY_LOCK | workflow::KIND_FIRMWARE_PASSWORD | workflow::KIND_DEVICE_LOCK => Plan::PerDevice,
            "custom" => {
                let mut spec = Spec { kind: format!("custom:{}", req.name), steps: req.steps.clone() };
                for (i, step) in spec.steps.iter_mut().enumerate() {
                    for (name, value) in step.command.take_secrets(&format!("s{i}")) {
                        shared.insert(name, value);
                    }
                }
                Plan::Shared(spec)
            }
            other => return Err(AppError::Invalid(format!("{other:?} is not a workflow: inventory, lost_mode, filevault_rotate, recovery_lock, firmware_password, activation_lock_bypass, device_lock or custom"))),
        };
        // Per-device secrets need the devices named; a group is read into its ids first.
        let mut out = StartOutcome::default();
        let mut tx = self.begin().await?;
        let mut started: Vec<(String, String)> = Vec::new();
        let mut requested: Option<Vec<String>> = None;
        match plan {
            Plan::Shared(spec) => {
                // A FileVault step has no reply certificate until the worker makes its one-time key: that is the one thing it may lack.
                let problems: Vec<_> = spec.problems().into_iter().filter(|p| !p.path.ends_with("reply_certificate")).collect();
                if !problems.is_empty() {
                    return Err(AppError::Invalid(format!("the workflow is not valid: {}", problems.iter().take(5).map(ToString::to_string).collect::<Vec<_>>().join("; "))));
                }
                let steps = serde_json::to_value(&spec.steps).map_err(|e| AppError::Internal(e.to_string()))?;
                let sealed = seal_secrets(self, &shared);
                match &req.target {
                    CommandTarget::Enrollments(ids) => {
                        let ids: Vec<String> = ids.iter().map(|i| i.0.clone()).collect();
                        let rows = vec![sealed; if shared.is_empty() { 0 } else { ids.len() }];
                        started = store::start(&mut tx, &spec.kind, &steps, &ids, &rows, None, &req.actor).await?.started;
                        requested = Some(ids);
                    }
                    CommandTarget::Group(g) => {
                        if groups::get(&mut tx, g).await?.is_none() {
                            return Err(AppError::NotFound(format!("group {g}")));
                        }
                        // A group is not read into a list: its members are inserted from the table. A shared secret is
                        // sealed once and shared by every row.
                        started = start_group_with_secret(&mut tx, &spec.kind, &steps, g, sealed, &req.actor).await?;
                    }
                }
                out.started = started.len() as i64;
            }
            Plan::PerDevice => {
                let ids: Vec<String> = match &req.target {
                    CommandTarget::Enrollments(ids) => ids.iter().map(|i| i.0.clone()).collect(),
                    CommandTarget::Group(g) => {
                        let Some(group) = groups::get(&mut tx, g).await? else { return Err(AppError::NotFound(format!("group {g}"))) };
                        if group.member_count > max {
                            return Err(AppError::Invalid(format!("group {} has {} members; at most {max} at a time (commands.bulk_max)", group.name, group.member_count)));
                        }
                        let mut all = Vec::with_capacity(group.member_count.max(0) as usize);
                        let mut after: Option<String> = None;
                        loop {
                            let page = groups::list_members(&mut tx, g, after.as_deref(), 10_000).await?;
                            let Some(last) = page.last().cloned() else { break };
                            all.extend(page);
                            after = Some(last);
                        }
                        all
                    }
                };
                let (variants, missing) = self.per_device_variants(&mut tx, kind, &req.params, &ids).await?;
                for (spec, rows) in variants {
                    let problems = spec.problems().into_iter().filter(|p| !p.path.ends_with("reply_certificate")).collect::<Vec<_>>();
                    if !problems.is_empty() {
                        return Err(AppError::Invalid(format!("the workflow is not valid: {}", problems.iter().take(5).map(ToString::to_string).collect::<Vec<_>>().join("; "))));
                    }
                    let steps = serde_json::to_value(&spec.steps).map_err(|e| AppError::Internal(e.to_string()))?;
                    let row_ids: Vec<String> = rows.iter().map(|r| r.0.clone()).collect();
                    let sealed: Vec<Option<Vec<u8>>> = rows.into_iter().map(|r| r.1).collect();
                    started.extend(store::start(&mut tx, &spec.kind, &steps, &row_ids, &sealed, None, &req.actor).await?.started);
                }
                out.started = started.len() as i64;
                out.missing_secret_total = missing.len() as i64;
                out.missing_secret = missing.into_iter().take(20).collect();
                requested = Some(ids);
            }
        }
        // Who was left out, and why.
        if let Some(asked) = requested {
            let got: BTreeSet<&str> = started.iter().map(|s| s.1.as_str()).collect();
            let skipped: BTreeSet<&str> = out.missing_secret.iter().map(String::as_str).collect();
            let left: Vec<String> = asked.iter().filter(|i| !got.contains(i.as_str()) && !skipped.contains(i.as_str())).cloned().collect::<BTreeSet<_>>().into_iter().take(1000).collect();
            if !left.is_empty() {
                let exist: BTreeSet<String> = sqlx::query_scalar::<_, String>("SELECT id FROM enrollments WHERE id = ANY($1) AND parent_id IS NULL").bind(&left).fetch_all(&mut *tx).await?.into_iter().collect();
                out.already_running_total = exist.len() as i64;
                out.already_running = exist.iter().take(20).cloned().collect();
                let unknown: Vec<&String> = left.iter().filter(|i| !exist.contains(*i)).collect();
                out.unknown_total = unknown.len() as i64;
                out.unknown = unknown.into_iter().take(20).cloned().collect();
            }
        }
        out.sample = started.iter().take(100).cloned().collect();
        let used_kind = if kind == "custom" { format!("custom:{}", req.name) } else { kind.to_owned() };
        let events: Vec<Event> = started
            .iter()
            .map(|(wf, enrollment)| Event {
                kind: EventKind::WorkflowStarted,
                enrollment_id: EnrollmentId(enrollment.clone()),
                payload: json!({ "workflow": wf, "kind": used_kind, "by": req.actor }),
                raw: None,
            })
            .collect();
        self.append_events(&mut tx, &events).await?;
        tx.commit().await?;
        self.inner.metrics.workflow_started(kind_label(kind), started.len());
        if !started.is_empty() {
            self.inner.workflow_wake.notify_waiters();
        }
        Ok(out)
    }

    /// The specs and the sealed secrets of each device, for the kinds whose secrets differ per device.
    #[allow(clippy::type_complexity)]
    async fn per_device_variants(&self, tx: &mut sqlx::PgConnection, kind: &str, p: &StartParams, ids: &[String]) -> Result<(Vec<(Spec, Vec<(String, Option<Vec<u8>>)>)>, Vec<String>)> {
        let mut next = random_bytes();
        let rows = |secrets: Vec<(String, Secrets)>| -> Vec<(String, Option<Vec<u8>>)> { secrets.into_iter().map(|(id, s)| (id, seal_secrets(self, &s))).collect() };
        async fn held(tx: &mut sqlx::PgConnection, ids: &[String], vault_kind: SecretKind) -> Result<Vec<(String, Vec<u8>)>> {
            Ok(fc_store::vault::peek_current_many(tx, ids, vault_kind.as_str()).await?)
        }
        match kind {
            workflow::KIND_FILEVAULT_ROTATE => {
                let found = held(tx, ids, SecretKind::FileVaultRecoveryKey).await?;
                let mut secrets = Vec::new();
                let have: BTreeMap<String, Vec<u8>> = found.into_iter().collect();
                let mut missing = Vec::new();
                for id in ids {
                    match have.get(id).and_then(|s| self.inner.sealer.open(s).ok()).and_then(|b| String::from_utf8(b).ok()) {
                        Some(key) => secrets.push((id.clone(), Secrets::from([(workflow::SECRET_UNLOCK.to_owned(), key)]))),
                        None => missing.push(id.clone()),
                    }
                }
                Ok((vec![(workflow::filevault_rotate(true), rows(secrets))], missing))
            }
            workflow::KIND_DEVICE_LOCK => {
                let secrets = ids.iter().map(|id| (id.clone(), Secrets::from([(workflow::SECRET_PIN.to_owned(), random_pin(6, &mut next))]))).collect();
                Ok((vec![(workflow::device_lock(&p.message, &p.phone_number), rows(secrets))], Vec::new()))
            }
            workflow::KIND_RECOVERY_LOCK | workflow::KIND_FIRMWARE_PASSWORD => {
                let (vault_kind, build): (SecretKind, fn(bool) -> Spec) = if kind == workflow::KIND_RECOVERY_LOCK { (SecretKind::RecoveryLockPassword, workflow::recovery_lock) } else { (SecretKind::FirmwarePassword, workflow::firmware_password) };
                let current: BTreeMap<String, String> = held(tx, ids, vault_kind)
                    .await?
                    .into_iter()
                    .filter_map(|(id, s)| self.inner.sealer.open(&s).ok().and_then(|b| String::from_utf8(b).ok()).filter(|v| !v.is_empty()).map(|v| (id, v)))
                    .collect();
                let (mut with_current, mut without) = (Vec::new(), Vec::new());
                for id in ids {
                    let new = if p.clear { String::new() } else { p.new_password.clone().unwrap_or_else(|| random_password(16, &mut next)) };
                    let mut s = Secrets::from([(workflow::SECRET_NEW.to_owned(), new)]);
                    if let Some(c) = current.get(id) {
                        s.insert(workflow::SECRET_CURRENT.to_owned(), c.clone());
                        with_current.push((id.clone(), s));
                    } else {
                        without.push((id.clone(), s));
                    }
                }
                let mut v = Vec::new();
                if !with_current.is_empty() {
                    v.push((build(true), rows(with_current)));
                }
                if !without.is_empty() {
                    v.push((build(false), rows(without)));
                }
                Ok((v, Vec::new()))
            }
            _ => Err(AppError::Internal(format!("{kind} has no per-device secrets"))),
        }
    }

    // -----------------------------------------------------------------------------------------------------------
    // The device's answer (called inside the transaction that records it)
    // -----------------------------------------------------------------------------------------------------------

    /// A device finished a command whose UUID is a workflow's. Marks the workflow answered, files a secret the answer carries
    /// in the vault, and takes it out of `raw` so it is not stored twice. Returns whether a workflow was waiting for it.
    pub(crate) async fn workflow_answered(&self, tx: &mut sqlx::PgConnection, id: &EnrollmentId, uuid: &str, status: ReportStatus, request_type: &str, raw: &mut Vec<u8>) -> Result<bool> {
        let ok = status == ReportStatus::Acknowledged;
        let Some(row) = store::answered(tx, id.as_str(), uuid, ok).await? else {
            self.scrub_secrets(request_type, raw);
            return Ok(false);
        };
        let steps: Vec<StepSpec> = serde_json::from_value(row.steps.clone()).unwrap_or_default();
        let step = usize::try_from(row.step).unwrap_or(usize::MAX);
        if ok {
            if let Some(Escrow::FromAnswer { vault }) = steps.get(step).and_then(|s| s.escrow.clone()) {
                match self.capture_from_answer(request_type, vault, raw, &row.sealed, step) {
                    Ok(value) => {
                        let put = NewSecret { device: id.0.clone(), kind: vault.as_str().into(), sealed: self.inner.sealer.seal(value.as_bytes()), state: "current".into(), created_by: row.requested_by.clone(), source: format!("workflow:{}", row.id) };
                        let versions = fc_store::vault::put_many(tx, &[put]).await?;
                        self.inner.metrics.vault_secret_stored(vault.as_str());
                        let version = versions.first().map_or(0, |v| v.2);
                        self.append_event(tx, &Event { kind: EventKind::VaultSecretStored, enrollment_id: id.clone(), payload: json!({ "kind": vault.as_str(), "version": version, "state": "current", "workflow": row.id }), raw: None }).await?;
                    }
                    Err(why) => {
                        store::fail_answer(tx, &row.id, &why).await?;
                    }
                }
            }
        }
        self.scrub_secrets(request_type, raw);
        Ok(true)
    }

    /// Takes the secret of an answer out of it: a bypass code is a string; a new recovery key arrives encrypted to the
    /// one-time certificate, and is opened with the key the workflow kept sealed.
    fn capture_from_answer(&self, request_type: &str, kind: SecretKind, raw: &[u8], sealed: &Option<Vec<u8>>, step: usize) -> std::result::Result<Zeroizing<String>, String> {
        let enc = self.inner.plist_encoder.get().ok_or("no plist reader is set up")?;
        let tree = enc.decode(raw).map_err(|e| format!("the answer cannot be read: {e}"))?;
        match (request_type, kind) {
            ("ActivationLockBypassCode", SecretKind::ActivationLockBypassCode) => tree.get_str("ActivationLockBypassCode").filter(|c| !c.is_empty()).map(|c| Zeroizing::new(c.to_owned())).ok_or_else(|| "the device sent no bypass code".to_owned()),
            ("RotateFileVaultKey", SecretKind::FileVaultRecoveryKey) => {
                let d = tree.as_dict().ok_or("the answer is not a dictionary")?;
                let data = match d.get("EncryptedNewRecoveryKey") {
                    Some(fc_domain::plist_value::Value::Data(b64)) => STANDARD.decode(b64).map_err(|_| "the new recovery key is not data".to_owned())?,
                    _ => {
                        let why = d.get("RotateResult").and_then(fc_domain::plist_value::Value::as_str).unwrap_or("no reason given");
                        return Err(format!("the Mac sent no new recovery key ({why})"));
                    }
                };
                let secrets = open_secrets(self, sealed.as_deref());
                let key = secrets.get(&format!("reply_key.{step}")).and_then(|k| STANDARD.decode(k).ok()).map(Zeroizing::new).ok_or("the one-time key of this rotation is gone")?;
                let cert = secrets.get(&format!("reply_cert.{step}")).and_then(|c| STANDARD.decode(c).ok()).ok_or("the one-time certificate of this rotation is gone")?;
                let crypto = self.inner.escrow_crypto.get().ok_or("no escrow cryptography is set up")?;
                let plain = crypto.open_reply(&cert, &key, &data).map_err(|e| format!("the new recovery key does not open with the one-time key: {e}"))?;
                let text = String::from_utf8(plain.to_vec()).map_err(|_| "the new recovery key is not text".to_owned())?;
                Ok(Zeroizing::new(text.trim().to_owned()))
            }
            _ => Err(format!("{request_type} does not carry a {} to file", kind.as_str())),
        }
    }

    /// Takes the secret keys out of a stored report, when the command's answer holds any.
    pub(crate) fn scrub_secrets(&self, request_type: &str, raw: &mut Vec<u8>) {
        if fc_domain::result::secret_keys(request_type).is_empty() {
            return;
        }
        let scrubbed = self.inner.plist_encoder.get().and_then(|enc| {
            let mut tree = enc.decode(raw).ok()?;
            fc_domain::result::scrub(request_type, &mut tree);
            enc.encode(&tree).ok()
        });
        // A report that cannot be rewritten is not kept: a secret is never stored for want of a way to take it out.
        *raw = scrubbed.unwrap_or_default();
    }

    // -----------------------------------------------------------------------------------------------------------
    // The worker
    // -----------------------------------------------------------------------------------------------------------

    /// Takes due workflows and advances them: one transaction of a fixed number of statements. `None` when none is due.
    pub async fn workflow_round(&self) -> Result<Option<WorkflowRound>> {
        let s = self.settings();
        let batch = s.get_i64("workflows.batch").unwrap_or(500).clamp(1, 5000);
        let lease = Duration::from_secs(s.get_i64("workflows.lease_seconds").unwrap_or(60).max(5) as u64);
        let holder = self.inner.cfg.holder_id.clone();
        let rows = {
            let mut c = self.acquire().await?;
            store::claim_due(&mut c, &holder, lease, batch).await?
        };
        if rows.is_empty() {
            return Ok(None);
        }
        let now = self.inner.clock.now();
        let mut round = WorkflowRound { claimed: rows.len(), ..Default::default() };

        // What the devices answered, for the workflows that were answered: one statement.
        let pairs: Vec<(String, String)> = rows.iter().filter(|r| r.phase == "answered").filter_map(|r| r.step_uuid.clone().map(|u| (r.enrollment_id.clone(), u))).collect();
        let answers: HashMap<(String, String), Option<Vec<u8>>> = {
            let mut c = self.acquire().await?;
            commands::results_of(&mut c, &pairs).await?.into_iter().map(|(e, u, _, r)| ((e, u), r)).collect()
        };

        let mut plan = Plan::default();
        for row in &rows {
            self.decide(row, now, &answers, &mut plan)?;
        }
        self.finish_prepared_keys(&mut plan, now).await?;

        let mut tx = self.begin().await?;
        let applied: BTreeSet<String> = store::apply(&mut tx, &holder, &plan.updates).await?.into_iter().collect();
        let skipped: Vec<String> = rows.iter().map(|r| r.id.clone()).filter(|id| !applied.contains(id)).collect();
        round.skipped = skipped.len();
        store::release(&mut tx, &holder, &skipped).await?;

        // Only what was written is acted on: a workflow whose write was skipped is decided again by the next round.
        let withdraw: Vec<(String, String)> = plan.withdraw.iter().filter(|(wf, _, _)| applied.contains(wf)).map(|(_, e, u)| (e.clone(), u.clone())).collect();
        commands::withdraw(&mut tx, &withdraw).await?;
        let sends: Vec<&Outgoing> = plan.sends.iter().filter(|s| applied.contains(&s.workflow)).collect();
        let cmds: Vec<fc_domain::Command> = sends.iter().map(|s| s.command.clone()).collect();
        let pairs: Vec<(String, String, bool)> = sends.iter().map(|s| (s.enrollment.clone(), s.command.uuid.clone(), false)).collect();
        let queued = desired::enqueue_many(&mut tx, &cmds, &pairs).await?;
        if !queued.is_empty() {
            push::enqueue_push(&mut tx, &queued, now).await?;
        }
        round.sent = sends.len();
        let secrets: Vec<NewSecret> = plan.vault.iter().filter(|(wf, _)| applied.contains(wf)).map(|(_, s)| s.clone()).collect();
        let versions = fc_store::vault::put_many(&mut tx, &secrets).await?;
        let mut events: Vec<Event> = Vec::new();
        for (secret, (device, kind, version)) in secrets.iter().zip(&versions) {
            events.push(Event { kind: EventKind::VaultSecretStored, enrollment_id: EnrollmentId(device.clone()), payload: json!({ "kind": kind, "version": version, "state": secret.state, "source": secret.source }), raw: None });
        }
        let mut steps_ok = 0;
        let mut steps_failed = 0;
        let mut steps_timed_out = 0;
        let mut finished: BTreeMap<&'static str, usize> = BTreeMap::new();
        for e in plan.events.iter().filter(|e| applied.contains(&e.workflow)) {
            match e.step_result {
                Some(StepResult::Ok) => steps_ok += 1,
                Some(StepResult::Failed) => steps_failed += 1,
                Some(StepResult::TimedOut) => steps_timed_out += 1,
                None => {}
            }
            if let Some(f) = e.finished {
                *finished.entry(f).or_default() += 1;
            }
            events.push(Event { kind: e.kind, enrollment_id: EnrollmentId(e.enrollment.clone()), payload: e.payload.clone(), raw: None });
        }
        self.append_events(&mut tx, &events).await?;
        tx.commit().await?;
        round.steps_ended = steps_ok + steps_failed + steps_timed_out;
        round.finished = finished.values().sum();
        let m = &self.inner.metrics;
        m.workflow_step("ok", steps_ok);
        m.workflow_step("failed", steps_failed);
        m.workflow_step("timed_out", steps_timed_out);
        for (state, n) in finished {
            m.workflow_finished(state, n);
        }
        for s in &sends {
            m.command_queued(&s.command.request_type, 1);
        }
        for (_, secret) in plan.vault.iter().filter(|(wf, _)| applied.contains(wf)) {
            if let Some(k) = SecretKind::parse(&secret.kind) {
                m.vault_secret_stored(k.as_str());
            }
        }
        if !queued.is_empty() {
            self.inner.push_wake.notify_one();
        }
        if skipped_any(&round) {
            self.inner.workflow_wake.notify_waiters();
        }
        Ok(Some(round))
    }

    /// Decides what one workflow does and records it in `plan`.
    fn decide(&self, row: &WorkflowRow, now: OffsetDateTime, answers: &HashMap<(String, String), Option<Vec<u8>>>, plan: &mut Plan) -> Result<()> {
        let steps: Vec<StepSpec> = match serde_json::from_value(row.steps.clone()) {
            Ok(s) => s,
            Err(e) => {
                plan.fail(row, now, &format!("the workflow's steps cannot be read: {e}"));
                return Ok(());
            }
        };
        let step = usize::try_from(row.step).unwrap_or(usize::MAX);
        let phase = Phase::parse(&row.phase).unwrap_or(Phase::Ready);
        let answer = row.answer.as_deref().and_then(Answer::parse);
        let overdue = row.deadline_at.is_some_and(|d| d <= now);
        let mut outcomes: Vec<Value> = row.outcomes.as_array().cloned().unwrap_or_default();
        let secrets = open_secrets(self, row.sealed.as_deref());
        let sealed_changed = false;
        let mut current = step;
        let mut cur_phase = phase;
        let mut cur_answer = answer;
        loop {
            match workflow::transition(&steps, current, cur_phase, cur_answer, overdue && cur_phase == Phase::Sent) {
                Transition::Wait => {
                    plan.updates.push(Update {
                        id: row.id.clone(),
                        rev: row.rev,
                        state: "running".into(),
                        step: current as i32,
                        phase: cur_phase.as_str().into(),
                        step_uuid: row.step_uuid.clone(),
                        answer: row.answer.clone(),
                        deadline_at: row.deadline_at,
                        due_at: row.deadline_at.unwrap_or(now + time::Duration::seconds(60)),
                        outcomes: Value::Array(outcomes),
                        sealed: None,
                        error: String::new(),
                    });
                    return Ok(());
                }
                Transition::Send(n) => {
                    let spec = &steps[n];
                    let uuid = workflow::step_uuid(&row.id, n);
                    let mut command = spec.command.clone();
                    if matches!(spec.prepare, Some(Prepare::FileVaultReplyKey)) {
                        // The key pair is made after the decisions (RSA is slow and runs on a blocking thread); a placeholder keeps the place.
                        plan.keys.push(KeyJob { workflow: row.id.clone(), step: n });
                    }
                    if let Err(why) = command.fill_secrets(&secrets) {
                        plan.fail_with(row, now, outcomes, current, &why);
                        return Ok(());
                    }
                    plan.prepared.push(Prepared { workflow: row.id.clone(), enrollment: row.enrollment_id.clone(), step: n, uuid: uuid.clone(), command, secrets: secrets.clone(), sealed_changed, rev: row.rev, outcomes: Value::Array(outcomes), timeout: spec.timeout_secs });
                    return Ok(());
                }
                Transition::Advance { step: ended, result, next } => {
                    let spec = &steps[ended];
                    let raw = answers.get(&(row.enrollment_id.clone(), row.step_uuid.clone().unwrap_or_default())).cloned().flatten();
                    let (detail, error) = self.step_detail(&spec.command.request_type(), result, raw.as_deref());
                    outcomes.push(json!({ "step": ended, "name": spec.name, "result": match result { StepResult::Ok => "ok", StepResult::Failed => "failed", StepResult::TimedOut => "timed_out" }, "at": now.unix_timestamp(), "result_json": detail, "error": error }));
                    let mut payload = json!({ "workflow": row.id, "kind": row.kind, "step": ended, "name": spec.name, "result": match result { StepResult::Ok => "ok", StepResult::Failed => "failed", StepResult::TimedOut => "timed_out" } });
                    if let Some(e) = &error {
                        payload["error"] = json!(e);
                    }
                    if let Some(d) = &detail {
                        payload["result_json"] = d.clone();
                    }
                    plan.events.push(PlanEvent { workflow: row.id.clone(), enrollment: row.enrollment_id.clone(), kind: EventKind::WorkflowStepFinished, payload, step_result: Some(result), finished: None });
                    if result == StepResult::TimedOut {
                        if let Some(u) = &row.step_uuid {
                            plan.withdraw.push((row.id.clone(), row.enrollment_id.clone(), u.clone()));
                        }
                    }
                    match workflow::escrow_action(spec, result) {
                        EscrowAction::Nothing => {}
                        action => {
                            if let Some(Escrow::Generated { secret, vault }) = &spec.escrow {
                                if let Some(value) = secrets.get(secret) {
                                    let state = if action == EscrowAction::Store { "current" } else { "unconfirmed" };
                                    plan.vault.push((row.id.clone(), NewSecret { device: row.enrollment_id.clone(), kind: vault.as_str().into(), sealed: self.inner.sealer.seal(value.as_bytes()), state: state.into(), created_by: row.requested_by.clone(), source: format!("workflow:{}", row.id) }));
                                }
                            }
                        }
                    }
                    match next {
                        Next::Send(n) => {
                            current = n;
                            cur_phase = Phase::Ready;
                            cur_answer = None;
                            continue;
                        }
                        Next::Finish(f) => {
                            let (state, text) = match f {
                                FinalState::Succeeded => ("succeeded", String::new()),
                                FinalState::Failed => ("failed", format!("step {} ({}) failed{}", ended + 1, spec.name, error.as_deref().map(|e| format!(": {e}")).unwrap_or_default())),
                                FinalState::TimedOut => ("timed_out", format!("step {} ({}) was not answered in {} seconds", ended + 1, spec.name, spec.timeout_secs)),
                            };
                            plan.updates.push(Update {
                                id: row.id.clone(),
                                rev: row.rev,
                                state: state.into(),
                                step: steps.len() as i32,
                                phase: "ready".into(),
                                step_uuid: None,
                                answer: None,
                                deadline_at: None,
                                due_at: now,
                                outcomes: Value::Array(outcomes),
                                sealed: Some(None),
                                error: text.clone(),
                            });
                            let mut payload = json!({ "workflow": row.id, "kind": row.kind, "state": state });
                            if !text.is_empty() {
                                payload["error"] = json!(text);
                            }
                            plan.events.push(PlanEvent { workflow: row.id.clone(), enrollment: row.enrollment_id.clone(), kind: EventKind::WorkflowFinished, payload, step_result: None, finished: Some(state_label(state)) });
                            return Ok(());
                        }
                    }
                }
            }
        }
    }

    /// The typed result of an answer and its error text, for the step's outcome.
    fn step_detail(&self, request_type: &str, result: StepResult, raw: Option<&[u8]>) -> (Option<Value>, Option<String>) {
        let Some(raw) = raw.filter(|r| !r.is_empty()) else {
            return (None, if result == StepResult::TimedOut { Some("no answer".into()) } else { None });
        };
        let Some(tree) = self.inner.plist_encoder.get().and_then(|e| e.decode(raw).ok()) else { return (None, None) };
        match result {
            StepResult::Ok => (fc_domain::result::parse(request_type, &tree), None),
            _ => (None, fc_domain::result::error_text(&tree)),
        }
    }

    /// Makes the one-time keys the plan needs (on blocking threads, a few at a time) and builds the step commands.
    async fn finish_prepared_keys(&self, plan: &mut Plan, now: OffsetDateTime) -> Result<()> {
        /// A one-time key pair made for a step: its certificate and its private key.
        type Made = (Vec<u8>, Zeroizing<Vec<u8>>);
        let mut keys: HashMap<(String, usize), Made> = HashMap::new();
        if !plan.keys.is_empty() {
            let crypto = self.inner.escrow_crypto.get().cloned().ok_or_else(|| AppError::NotConfigured("no escrow cryptography is set up, so a FileVault rotation cannot make its one-time key".into()))?;
            let parallel = std::thread::available_parallelism().map_or(2, |n| n.get()).clamp(1, 8);
            for chunk in plan.keys.chunks(parallel) {
                let mut tasks = tokio::task::JoinSet::new();
                for job in chunk {
                    let crypto = crypto.clone();
                    let key = (job.workflow.clone(), job.step);
                    tasks.spawn_blocking(move || (key, crypto.new_reply_key(now)));
                }
                while let Some(done) = tasks.join_next().await {
                    let (key, made) = done.map_err(|e| AppError::Internal(format!("making a one-time key: {e}")))?;
                    match made {
                        Ok(k) => {
                            keys.insert(key, (k.cert_der, k.key_der));
                        }
                        Err(e) => return Err(AppError::Internal(format!("making a one-time key: {e}"))),
                    }
                }
            }
        }
        for p in std::mem::take(&mut plan.prepared) {
            let mut command = p.command;
            let mut secrets = p.secrets;
            let mut sealed_changed = p.sealed_changed;
            if let Some((cert, key)) = keys.remove(&(p.workflow.clone(), p.step)) {
                if let fc_domain::typed::TypedCommand::RotateFileVaultKey { reply_certificate, .. } = &mut command {
                    *reply_certificate = cert.clone();
                }
                secrets.insert(format!("reply_key.{}", p.step), STANDARD.encode(key.as_slice()));
                secrets.insert(format!("reply_cert.{}", p.step), STANDARD.encode(&cert));
                sealed_changed = true;
            }
            let secret_bearing = command.carries_secret();
            let built = match self.make_command(&command, &p.uuid, None) {
                Ok(c) => c,
                Err(e) => {
                    plan.updates.push(Update {
                        id: p.workflow.clone(),
                        rev: p.rev,
                        state: "failed".into(),
                        step: p.step as i32,
                        phase: "ready".into(),
                        step_uuid: None,
                        answer: None,
                        deadline_at: None,
                        due_at: now,
                        outcomes: p.outcomes.clone(),
                        sealed: Some(None),
                        error: format!("step {} cannot be made into a command: {e}", p.step + 1),
                    });
                    plan.events.push(PlanEvent {
                        workflow: p.workflow.clone(),
                        enrollment: p.enrollment.clone(),
                        kind: EventKind::WorkflowFinished,
                        payload: json!({ "workflow": p.workflow, "state": "failed", "error": e.to_string() }),
                        step_result: None,
                        finished: Some("failed"),
                    });
                    continue;
                }
            };
            let _ = secret_bearing;
            let deadline = now + time::Duration::seconds(i64::from(p.timeout));
            plan.updates.push(Update {
                id: p.workflow.clone(),
                rev: p.rev,
                state: "running".into(),
                step: p.step as i32,
                phase: "sent".into(),
                step_uuid: Some(p.uuid.clone()),
                answer: None,
                deadline_at: Some(deadline),
                due_at: deadline,
                outcomes: p.outcomes.clone(),
                sealed: sealed_changed.then(|| seal_secrets(self, &secrets)),
                error: String::new(),
            });
            plan.sends.push(Outgoing { workflow: p.workflow, enrollment: p.enrollment, command: built });
        }
        // A workflow that has both a finished step and a next one produced one update from `decide`'s loop: the last wins.
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut kept: Vec<Update> = Vec::with_capacity(plan.updates.len());
        for u in plan.updates.drain(..).rev() {
            if seen.insert(u.id.clone()) {
                kept.push(u);
            }
        }
        kept.reverse();
        plan.updates = kept;
        Ok(())
    }

    // -----------------------------------------------------------------------------------------------------------
    // Reading and canceling
    // -----------------------------------------------------------------------------------------------------------

    pub async fn get_workflow(&self, id: &str) -> Result<WorkflowRow> {
        let mut c = self.acquire().await?;
        store::get(&mut c, id).await?.ok_or_else(|| AppError::NotFound(format!("workflow {id}")))
    }

    /// Newest first; page with `before` (the creation time and id of the last row of the previous page).
    pub async fn list_workflows(&self, enrollment: Option<&str>, state: Option<&str>, kind: Option<&str>, before: Option<(OffsetDateTime, &str)>, limit: i64) -> Result<Vec<WorkflowRow>> {
        let mut c = self.acquire().await?;
        Ok(store::list(&mut c, enrollment, state, kind, before, crate::rules::clamp_limit(limit, 1001)).await?)
    }

    /// Ends a running workflow. A command it has out that a device has not taken yet is taken back; a secret the device may
    /// already have been given is kept in the vault as unconfirmed, as when a step times out.
    pub async fn cancel_workflow(&self, id: &str, actor: &str) -> Result<WorkflowRow> {
        let mut tx = self.begin().await?;
        let Some(old) = store::cancel(&mut tx, id, actor).await? else {
            return match store::get(&mut tx, id).await? {
                Some(w) => Err(AppError::Conflict(format!("workflow {id} is {}, not running", w.state))),
                None => Err(AppError::NotFound(format!("workflow {id}"))),
            };
        };
        if let (Some(uuid), "sent") = (&old.step_uuid, old.phase.as_str()) {
            commands::withdraw(&mut tx, &[(old.enrollment_id.clone(), uuid.clone())]).await?;
            let steps: Vec<StepSpec> = serde_json::from_value(old.steps.clone()).unwrap_or_default();
            if let Some(Escrow::Generated { secret, vault }) = steps.get(usize::try_from(old.step).unwrap_or(usize::MAX)).and_then(|s| s.escrow.clone()) {
                if let Some(value) = open_secrets(self, old.sealed.as_deref()).get(&secret) {
                    let put = NewSecret { device: old.enrollment_id.clone(), kind: vault.as_str().into(), sealed: self.inner.sealer.seal(value.as_bytes()), state: "unconfirmed".into(), created_by: actor.to_owned(), source: format!("workflow:{}", old.id) };
                    fc_store::vault::put_many(&mut tx, &[put]).await?;
                    self.inner.metrics.vault_secret_stored(vault.as_str());
                }
            }
        }
        self.append_event(&mut tx, &Event { kind: EventKind::WorkflowFinished, enrollment_id: EnrollmentId(old.enrollment_id.clone()), payload: json!({ "workflow": old.id, "kind": old.kind, "state": "canceled", "by": actor }), raw: None }).await?;
        let row = store::get(&mut tx, id).await?.ok_or_else(|| AppError::NotFound(format!("workflow {id}")))?;
        tx.commit().await?;
        self.inner.metrics.workflow_finished("canceled", 1);
        Ok(row)
    }

    /// Deletes workflows that ended more than `workflows.retention_seconds` ago, in bounded batches. For housekeeping.
    pub(crate) async fn prune_workflows(&self, c: &mut sqlx::PgConnection, limit: i64) -> Result<u64> {
        let keep = Duration::from_secs(self.settings().get_i64("workflows.retention_seconds").unwrap_or(2_592_000).max(60) as u64);
        Ok(store::prune(c, keep, limit).await?)
    }
}

fn skipped_any(r: &WorkflowRound) -> bool {
    r.skipped > 0
}

fn state_label(state: &str) -> &'static str {
    match state {
        "succeeded" => "succeeded",
        "failed" => "failed",
        "timed_out" => "timed_out",
        _ => "canceled",
    }
}

/// A group's members started with one shared sealed value, in one statement (the value is the same for every member).
async fn start_group_with_secret(tx: &mut sqlx::PgConnection, kind: &str, steps: &Value, group: &str, sealed: Option<Vec<u8>>, actor: &str) -> Result<Vec<(String, String)>> {
    let Some(sealed) = sealed else { return Ok(store::start(tx, kind, steps, &[], &[], Some(group), actor).await?.started) };
    // The same bytes for every row: bound once, copied by the database.
    let rows = sqlx::query(
        "INSERT INTO workflows (id, kind, enrollment_id, steps, sealed, requested_by)
         SELECT gen_random_uuid()::text, $1, m.enrollment_id, $2, $4, $5 FROM group_members m JOIN enrollments e ON e.id = m.enrollment_id AND e.parent_id IS NULL
         WHERE m.group_id = $3 ORDER BY m.enrollment_id
         ON CONFLICT (enrollment_id, kind) WHERE state = 'running' DO NOTHING RETURNING id, enrollment_id",
    )
    .bind(kind)
    .bind(steps)
    .bind(group)
    .bind(sealed)
    .bind(actor)
    .fetch_all(tx)
    .await?;
    use sqlx::Row;
    rows.iter().map(|r| Ok((r.try_get("id")?, r.try_get("enrollment_id")?))).collect()
}

/// The worker: takes due workflows until none is due, then waits for the poll interval or a wake-up (a workflow started, or a
/// device's answer, on this instance).
pub(crate) async fn workflow_loop(app: App, mut rx: tokio::sync::watch::Receiver<bool>) {
    while !*rx.borrow() {
        let did = match app.workflow_round().await {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(e) => {
                tracing::warn!(error = %e, "the workflow round failed");
                false
            }
        };
        if did {
            continue;
        }
        let poll = Duration::from_millis(app.settings().get_i64("workflows.poll_interval_ms").unwrap_or(2000).max(50) as u64);
        tokio::select! {
            _ = tokio::time::sleep(poll) => {}
            _ = app.inner.workflow_wake.notified() => {}
            r = rx.changed() => if r.is_err() || *rx.borrow() { break },
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// What a round decided, before it is written
// ---------------------------------------------------------------------------------------------------------------

struct KeyJob {
    workflow: String,
    step: usize,
}

/// A step ready to be sent, waiting only for its one-time key (if it needs one).
struct Prepared {
    workflow: String,
    enrollment: String,
    step: usize,
    uuid: String,
    command: fc_domain::typed::TypedCommand,
    secrets: Secrets,
    sealed_changed: bool,
    rev: i64,
    outcomes: Value,
    timeout: u32,
}

struct Outgoing {
    workflow: String,
    enrollment: String,
    command: fc_domain::Command,
}

struct PlanEvent {
    workflow: String,
    enrollment: String,
    kind: EventKind,
    payload: Value,
    step_result: Option<StepResult>,
    finished: Option<&'static str>,
}

#[derive(Default)]
struct Plan {
    updates: Vec<Update>,
    prepared: Vec<Prepared>,
    keys: Vec<KeyJob>,
    sends: Vec<Outgoing>,
    withdraw: Vec<(String, String, String)>,
    vault: Vec<(String, NewSecret)>,
    events: Vec<PlanEvent>,
}

impl Plan {
    /// Ends a workflow as failed with `why`, keeping the outcomes it has.
    fn fail_with(&mut self, row: &WorkflowRow, now: OffsetDateTime, outcomes: Vec<Value>, step: usize, why: &str) {
        self.updates.push(Update {
            id: row.id.clone(),
            rev: row.rev,
            state: "failed".into(),
            step: step as i32,
            phase: "ready".into(),
            step_uuid: None,
            answer: None,
            deadline_at: None,
            due_at: now,
            outcomes: Value::Array(outcomes),
            sealed: Some(None),
            error: why.to_owned(),
        });
        self.events.push(PlanEvent { workflow: row.id.clone(), enrollment: row.enrollment_id.clone(), kind: EventKind::WorkflowFinished, payload: json!({ "workflow": row.id, "kind": row.kind, "state": "failed", "error": why }), step_result: None, finished: Some("failed") });
    }

    fn fail(&mut self, row: &WorkflowRow, now: OffsetDateTime, why: &str) {
        let outcomes = row.outcomes.as_array().cloned().unwrap_or_default();
        self.fail_with(row, now, outcomes, usize::try_from(row.step).unwrap_or(0), why);
    }
}

