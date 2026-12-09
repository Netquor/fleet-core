//! The reconciler: when a blueprint, an assignment or a group's membership changes, work out which devices' desired state
//! changed, rewrite only those, and queue what they need.
//!
//! Sized for one change touching a million devices:
//!
//! - **The change itself is one small transaction.** A blueprint edit, an assignment or a membership change writes its own
//!   rows and a *job* that names what changed (a group, a blueprint's directly assigned enrollments, everything), not the
//!   devices. Explicit enrollments (a few members added) go to `reconcile_dirty` instead.
//! - **A job is expanded by keyset, a batch at a time.** A batch is one transaction of a fixed number of statements whatever
//!   it holds: read the next ids, read their inputs, store new declaration bodies, write the new states, queue the commands
//!   (one set-based statement for every device and command), queue wake-ups, write the events, record the progress. Row
//!   locks are held for one batch (a few thousand rows), never for the job.
//! - **A job is resumable and runs under a lease.** Its cursor is written by every batch's own transaction, together with the
//!   lease renewal, so a crash repeats at most one batch, and an instance that lost the lease finds out in the statement
//!   that would have recorded its progress, which then rolls the batch back. Another instance takes over an expired lease.
//! - **Idempotent.** A device whose computed state equals what is stored is not written, queued or announced. A command's
//!   UUID is derived from its content and the job's generation, so a repeated batch queues nothing twice.
//! - **Two reconciles never undo each other.** A batch takes an advisory lock on the stripes its devices fall in before it
//!   reads their inputs and keeps it until it commits, so a batch that overlaps another on a device reads after the other's
//!   result is committed (see `fc_store::desired::lock_devices`). Ordering by the oldest running transaction id is not
//!   enough: a long transaction freezes it.

use crate::{App, AppError, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use fc_domain::blueprint::Blueprint;
use fc_domain::desired::{deterministic_uuid, reconcile_device, Applied, Env, Install, Reconciled};
use fc_domain::plist_value::Value as Plist;
use fc_domain::rule::{Facts as ScopeFacts, Rule};
use fc_domain::{Command, EnrollmentId, Event, EventKind};
use fc_store::desired::{self as store, BodyWrite, JobRow, Progress, StateWrite};
use fc_store::{blueprints, push};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// What a reconcile job covers. A job holds these, not devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target {
    /// Every member of a group.
    Group { id: String },
    /// The enrollments a blueprint is assigned to directly.
    BlueprintEnrollments { id: String },
    /// Every device channel.
    All,
    /// Every device channel, to work out dynamic group membership again (a rule changed).
    GroupRules,
}

impl Target {
    fn parts(&self) -> (&'static str, &str) {
        match self {
            Self::Group { id } => ("group", id),
            Self::BlueprintEnrollments { id } => ("blueprint_enrollments", id),
            Self::All => ("all", ""),
            Self::GroupRules => ("group_rules", ""),
        }
    }
}

pub use fc_store::desired::JobRow as ReconcileJob;

/// Blueprints the reconciler has read, by id; a revision newer than the one held is read again.
#[derive(Default)]
pub(crate) struct BlueprintCache {
    held: HashMap<String, Arc<Blueprint>>,
}

/// What one batch did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatchOutcome {
    pub looked_at: usize,
    pub changed: usize,
    pub unchanged: usize,
    /// Skipped because a reconcile with newer inputs had already written the device.
    pub superseded: usize,
    /// Queue rows added (one per enrollment and command).
    pub commands: usize,
    pub wakeups: usize,
}

/// What a round of the workers did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileRound {
    pub jobs_finished: usize,
    pub batches: usize,
    pub devices: usize,
    pub changed: usize,
    pub commands: usize,
}

/// A job's progress, and what is waiting.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ReconcileStatus {
    pub jobs_queued: i64,
    pub jobs_running: i64,
    pub oldest_queued_seconds: Option<f64>,
    pub dirty: i64,
}

fn secs(t: time::OffsetDateTime) -> i64 {
    t.unix_timestamp()
}

fn dm_command(app: &App, uuid: &str) -> Result<Command> {
    let dict = Plist::Dict(
        [
            ("CommandUUID".to_string(), Plist::String(uuid.into())),
            ("Command".to_string(), Plist::Dict([("RequestType".to_string(), Plist::String("DeclarativeManagement".into()))].into_iter().collect())),
        ]
        .into_iter()
        .collect(),
    );
    Ok(Command { uuid: uuid.into(), request_type: "DeclarativeManagement".into(), payload: app.encode_plist(&dict)?, queries: Vec::new(), correlation_id: "reconcile".into() })
}

fn classic_command(app: &App, uuid: &str, request_type: &str, extra: BTreeMap<String, Plist>) -> Result<Command> {
    let mut command = extra;
    command.insert("RequestType".into(), Plist::String(request_type.into()));
    let dict = Plist::Dict([("CommandUUID".to_string(), Plist::String(uuid.into())), ("Command".to_string(), Plist::Dict(command))].into_iter().collect());
    Ok(Command { uuid: uuid.into(), request_type: request_type.into(), payload: app.encode_plist(&dict)?, queries: Vec::new(), correlation_id: "reconcile".into() })
}

impl App {
    /// Gives the instance the means to write profiles and commands as plists. Without it desired state can decide but not
    /// queue a profile or a command (the reconciler says so).
    pub fn set_plist_encoder(&self, encoder: Arc<dyn crate::ports::PlistEncoder>) {
        let _ = self.inner.plist_encoder.set(encoder);
    }

    /// Gives the instance a way to fetch Apple's catalogs. Without it they are never fetched: the snapshot built into the
    /// binary and whatever was stored are used.
    pub fn set_catalog_source(&self, source: Arc<dyn crate::ports::CatalogSource>) {
        let _ = self.inner.catalog_source.set(source);
    }

    pub(crate) fn encode_plist(&self, v: &Plist) -> Result<Vec<u8>> {
        let enc = self.inner.plist_encoder.get().ok_or_else(|| AppError::NotConfigured("no plist encoder is set up, so profiles and commands cannot be made".into()))?;
        enc.encode(v).map_err(|e| AppError::Internal(format!("encoding a plist: {e}")))
    }

    /// Queues a reconcile job in the caller's transaction. The caller commits, then wakes the workers.
    pub(crate) async fn create_job(&self, tx: &mut sqlx::PgConnection, reason: &str, actor: &str, targets: &[Target], retry_failed: bool) -> Result<JobRow> {
        let groups_in: Vec<String> = targets.iter().filter_map(|t| if let Target::Group { id } = t { Some(id.clone()) } else { None }).collect();
        let estimate = if targets.iter().any(|t| matches!(t, Target::All)) { None } else { Some(blueprints::reach_upper_bound(tx, &groups_in, 0).await?) };
        let job = store::create_job(tx, reason, actor, &serde_json::to_value(targets).unwrap_or_default(), retry_failed, estimate).await?;
        Ok(job)
    }

    /// Everything about a blueprint's change that reconcile needs to cover: its groups and its directly assigned enrollments.
    pub(crate) async fn blueprint_targets(&self, tx: &mut sqlx::PgConnection, id: &str) -> Result<Vec<Target>> {
        let mut t: Vec<Target> = blueprints::assigned_groups(tx, id).await?.into_iter().map(|id| Target::Group { id }).collect();
        t.push(Target::BlueprintEnrollments { id: id.to_owned() });
        Ok(t)
    }

    // -----------------------------------------------------------------------------------------------------------
    // The batch
    // -----------------------------------------------------------------------------------------------------------

    /// Computes and writes the desired state of `ids` inside the caller's transaction. Statements: lock the devices (1),
    /// read the inputs (1),
    /// read blueprints not held yet (0 or 1), store declaration bodies (0 or 1), write states (1), queue commands (1),
    /// queue wake-ups (1), write events (1): at most eight, whatever the number of ids.
    pub(crate) async fn reconcile_ids(&self, tx: &mut sqlx::PgConnection, ids: &[String], epoch: i64, retry_failed: bool, cache: &mut BlueprintCache) -> Result<BatchOutcome> {
        let mut out = BatchOutcome { looked_at: ids.len(), ..Default::default() };
        if ids.is_empty() {
            return Ok(out);
        }
        // Nothing else may read or write these devices' states until this transaction ends: see `store::lock_devices`.
        store::lock_devices(tx, ids).await?;
        let inputs = store::inputs(tx, ids).await?;
        // Blueprints this batch needs that are not held at their current revision.
        let stale: BTreeSet<String> = inputs.devices.iter().flat_map(|d| d.blueprints.iter().chain(d.scoped.iter())).filter(|(id, rev)| cache.held.get(id).is_none_or(|b| b.revision < *rev)).map(|(id, _)| id.clone()).collect();
        if !stale.is_empty() {
            let ids: Vec<String> = stale.into_iter().collect();
            for row in blueprints::get_many(tx, &ids).await? {
                cache.held.insert(row.blueprint.id.clone(), Arc::new(row.blueprint));
            }
        }
        let view = self.catalog_view();
        let organization = self.settings().text("enroll.organization").to_owned();
        let env = Env { schemas: &view.schemas, overrides: &view.overrides, releases: &view.releases, organization: &organization };
        let now = secs(self.inner.clock.now());

        let mut writes: Vec<StateWrite> = Vec::new();
        let mut plans: HashMap<String, Reconciled> = HashMap::new();
        let mut old_tokens: HashMap<String, String> = HashMap::new();
        for d in &inputs.devices {
            let facts = ScopeFacts {
                platform: d.facts.platform.map(|p| p.as_str()),
                model: d.facts.model.as_deref(),
                serial: d.facts.serial_number.as_deref(),
                name: Some(d.device_name.as_str()).filter(|n| !n.is_empty()),
                enroll_type: d.facts.kind.as_str(),
                os_version: d.facts.os_version.as_deref(),
                groups: &d.groups,
            };
            let mut ids: Vec<&str> = d.blueprints.iter().map(|(id, _)| id.as_str()).collect();
            for (id, _) in &d.scoped {
                if ids.contains(&id.as_str()) {
                    continue;
                }
                let matches = cache.held.get(id).and_then(|b| b.scope.as_ref()).and_then(|s| Rule::parse(s).ok().flatten()).is_some_and(|r| r.matches(&facts));
                if matches {
                    ids.push(id);
                }
            }
            // A staged rollout holds a device back until its ring's turn: a device outside every ring is never reached.
            // The database's clock decides, because `rollout_at` was written with it.
            let bps: Vec<&Blueprint> = ids
                .into_iter()
                .filter_map(|id| cache.held.get(id))
                .filter(|b| b.rolled_out(&d.facts.id, inputs.now))
                .map(|b| &**b)
                .collect();
            let had_state = d.state.is_some();
            if bps.is_empty() && !had_state {
                out.unchanged += 1;
                continue;
            }
            let applied: Applied = d.state.as_ref().and_then(|s| serde_json::from_value(s.applied.clone()).ok()).unwrap_or_default();
            let r = reconcile_device(&d.facts, &bps, &env, &applied, retry_failed, now, epoch);
            let manifest = serde_json::to_value(&r.manifest).unwrap_or_default();
            let items = serde_json::to_value(&r.computed.outcomes).unwrap_or_default();
            let next_applied = serde_json::to_value(&r.plan.next).unwrap_or_default();
            let mut ids_in_force: Vec<String> = fc_domain::desired::precedence(&bps).iter().map(|b| b.id.clone()).collect();
            ids_in_force.sort_unstable();
            let blueprints_json = json!(ids_in_force);
            let same = d.state.as_ref().is_some_and(|s| s.token == r.token && s.manifest == manifest && s.items == items && s.applied == next_applied && s.blueprints == blueprints_json);
            if same {
                out.unchanged += 1;
                continue;
            }
            old_tokens.insert(d.facts.id.clone(), d.state.as_ref().map_or_else(fc_domain::ddm::empty_token, |s| s.token.clone()));
            writes.push(StateWrite { id: d.facts.id.clone(), token: r.token.clone(), manifest, items, applied: next_applied, blueprints: blueprints_json });
            plans.insert(d.facts.id.clone(), r);
        }
        if writes.is_empty() {
            return Ok(out);
        }

        // The bodies of every declaration of every device that changes, once each.
        let mut bodies: BTreeMap<String, BodyWrite> = BTreeMap::new();
        for w in &writes {
            for d in &plans[&w.id].computed.declarations {
                let token = d.token();
                bodies.entry(token.clone()).or_insert_with(|| BodyWrite { token, kind: d.kind.as_str().into(), ty: d.ty.clone(), identifier: d.identifier.clone(), body: d.wire() });
            }
        }
        let bodies: Vec<BodyWrite> = bodies.into_values().collect();
        store::put_bodies(tx, &bodies).await?;
        let written: BTreeSet<String> = store::write_states(tx, &writes, inputs.label).await?.into_iter().collect();
        out.superseded = writes.len() - written.len();
        out.changed = written.len();

        // The commands: each distinct one stored once, one queue row for every device that needs it.
        let mut commands: BTreeMap<String, Command> = BTreeMap::new();
        let mut pairs: Vec<(String, String, bool)> = Vec::new();
        let (mut n_dm, mut n_install, mut n_remove, mut n_command, mut n_app) = (0, 0, 0, 0, 0);
        // Apps and Books: the licenses these devices' app items want and give back, by serial number.
        let serials: HashMap<&str, String> = inputs.devices.iter().filter_map(|d| d.facts.serial_number.as_deref().map(|s| (d.facts.id.as_str(), fc_domain::vpp::normalize_serial(s)))).collect();
        let mut license_wants: Vec<fc_store::vpp::LicenseWant> = Vec::new();
        let mut license_revokes: Vec<fc_store::vpp::LicenseWant> = Vec::new();
        let dm_uuid = deterministic_uuid(&format!("ddm\0{epoch}"));
        let mut encoded_profiles: HashMap<String, Vec<u8>> = HashMap::new();
        for w in writes.iter().filter(|w| written.contains(&w.id)) {
            let r = &plans[&w.id];
            if r.token != old_tokens[&w.id] {
                if !commands.contains_key(&dm_uuid) {
                    commands.insert(dm_uuid.clone(), dm_command(self, &dm_uuid)?);
                }
                pairs.push((w.id.clone(), dm_uuid.clone(), true));
                n_dm += 1;
            }
            for i in &r.plan.installs {
                if !commands.contains_key(&i.uuid) {
                    let bytes = match encoded_profiles.get(&i.hash) {
                        Some(b) => b.clone(),
                        None => {
                            let b = self.encode_plist(&i.profile)?;
                            encoded_profiles.insert(i.hash.clone(), b.clone());
                            b
                        }
                    };
                    commands.insert(i.uuid.clone(), install_command(self, i, &bytes)?);
                }
                pairs.push((w.id.clone(), i.uuid.clone(), false));
                n_install += 1;
            }
            for rm in &r.plan.removals {
                if !commands.contains_key(&rm.uuid) {
                    commands.insert(rm.uuid.clone(), classic_command(self, &rm.uuid, "RemoveProfile", [("Identifier".to_string(), Plist::String(rm.identifier.clone()))].into_iter().collect())?);
                }
                pairs.push((w.id.clone(), rm.uuid.clone(), false));
                n_remove += 1;
            }
            for c in &r.plan.commands {
                if !commands.contains_key(&c.uuid) {
                    let extra = match Plist::from_json(&c.params) {
                        Plist::Dict(d) => d.into_iter().filter(|(k, _)| k != "RequestType").collect(),
                        _ => BTreeMap::new(),
                    };
                    commands.insert(c.uuid.clone(), classic_command(self, &c.uuid, &c.request_type, extra)?);
                }
                pairs.push((w.id.clone(), c.uuid.clone(), false));
                n_command += 1;
            }
            // An app is installed once its license is held, and removed when no item wants it; either way the license follows.
            for a in &r.plan.app_installs {
                if !commands.contains_key(&a.uuid) {
                    commands.insert(a.uuid.clone(), self.make_command(&a.command, &a.uuid, None)?);
                }
                pairs.push((w.id.clone(), a.uuid.clone(), false));
                n_app += 1;
            }
            for rm in &r.plan.app_removals {
                if !commands.contains_key(&rm.uuid) {
                    let remove = fc_domain::typed::TypedCommand::RemoveApplication { identifier: rm.bundle_id.clone() };
                    commands.insert(rm.uuid.clone(), self.make_command(&remove, &rm.uuid, None)?);
                }
                pairs.push((w.id.clone(), rm.uuid.clone(), false));
                n_app += 1;
                if let Some(serial) = serials.get(w.id.as_str()) {
                    license_revokes.push(fc_store::vpp::LicenseWant { token: rm.token.clone(), adam_id: rm.adam_id.clone(), serial: (*serial).to_owned() });
                }
            }
            if let Some(serial) = serials.get(w.id.as_str()) {
                for a in &r.computed.apps {
                    license_wants.push(fc_store::vpp::LicenseWant { token: a.token.clone(), adam_id: a.adam_id.clone(), serial: (*serial).to_owned() });
                }
            }
        }
        let cmds: Vec<Command> = commands.into_values().collect();
        let queued = store::enqueue_many(tx, &cmds, &pairs).await?;
        if !license_wants.is_empty() {
            fc_store::vpp::request(tx, &license_wants, fc_domain::vpp::Want::Assigned, "reconciler").await?;
        }
        if !license_revokes.is_empty() {
            fc_store::vpp::request(tx, &license_revokes, fc_domain::vpp::Want::Revoked, "reconciler").await?;
        }
        if !license_wants.is_empty() || !license_revokes.is_empty() {
            self.inner.apps_wake.notify_waiters();
        }
        out.commands = pairs.len();
        out.wakeups = queued.len();
        if !queued.is_empty() {
            push::enqueue_push(tx, &queued, self.inner.clock.now()).await?;
        }

        // One event for every device whose desired state changed, in one statement.
        let events: Vec<Event> = writes
            .iter()
            .filter(|w| written.contains(&w.id))
            .map(|w| {
                let r = &plans[&w.id];
                Event {
                    kind: EventKind::DesiredStateChanged,
                    enrollment_id: EnrollmentId(w.id.clone()),
                    payload: json!({
                        "declarations_token": r.token,
                        "declarations": r.computed.declarations.len(),
                        "blueprints": w.blueprints,
                        "profiles_installed": r.plan.installs.len(),
                        "profiles_removed": r.plan.removals.len(),
                        "commands": r.plan.commands.len(),
                    }),
                    raw: None,
                }
            })
            .collect();
        self.append_events(tx, &events).await?;
        let m = &self.inner.metrics;
        m.reconciled("changed", out.changed);
        m.reconciled("unchanged", out.unchanged);
        m.reconciled("superseded", out.superseded);
        m.reconcile_commands_queued("declarative_management", n_dm);
        m.reconcile_commands_queued("install_profile", n_install);
        m.reconcile_commands_queued("remove_profile", n_remove);
        m.reconcile_commands_queued("command", n_command);
        m.reconcile_commands_queued("app", n_app);
        Ok(out)
    }

    // -----------------------------------------------------------------------------------------------------------
    // Jobs
    // -----------------------------------------------------------------------------------------------------------

    /// Takes one job (queued, or running with an expired lease) and runs it to its end or until `stop` is set. Returns
    /// `None` when there is no job to take.
    pub async fn reconcile_job_round(&self, stop: Option<&mut watch::Receiver<bool>>) -> Result<Option<ReconcileRound>> {
        self.run_job_round(stop, None).await
    }

    /// Takes one job and runs at most `max_batches` batches of it, then stops as a crash would: the job stays running and
    /// held, to be taken over once its lease expires. For tests of resuming.
    pub async fn reconcile_job_batches(&self, max_batches: usize) -> Result<Option<ReconcileRound>> {
        self.run_job_round(None, Some(max_batches)).await
    }

    /// Measures how many rows the largest reconcile batch has written when it commits (a diagnostic: it costs one more
    /// statement per batch while it is on). Returns the counter.
    pub fn track_batch_writes(&self) -> Arc<std::sync::atomic::AtomicI64> {
        self.inner.batch_writes.get_or_init(|| Arc::new(std::sync::atomic::AtomicI64::new(0))).clone()
    }

    /// The writes counted before a batch starts (0 when measuring is off).
    async fn probe_begin(&self, tx: &mut sqlx::PgConnection) -> Result<i64> {
        match self.inner.batch_writes.get() {
            Some(_) => Ok(store::xact_writes(tx).await?),
            None => Ok(0),
        }
    }

    async fn probe_writes(&self, tx: &mut sqlx::PgConnection, began_at: i64) -> Result<()> {
        if let Some(p) = self.inner.batch_writes.get() {
            let n = store::xact_writes(tx).await? - began_at;
            p.fetch_max(n, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    }

    async fn run_job_round(&self, stop: Option<&mut watch::Receiver<bool>>, max_batches: Option<usize>) -> Result<Option<ReconcileRound>> {
        self.ensure_catalog().await?;
        let holder = self.inner.cfg.holder_id.clone();
        let lease = Duration::from_secs(self.settings().get_i64("desired.lease_seconds").unwrap_or(60).max(5) as u64);
        let job = {
            let mut c = self.acquire().await?;
            store::claim_job(&mut c, &holder, lease).await?
        };
        let Some(job) = job else { return Ok(None) };
        let targets: Vec<Target> = match serde_json::from_value(job.targets.clone()) {
            Ok(t) => t,
            Err(e) => {
                let mut c = self.acquire().await?;
                store::finish_job(&mut c, job.id, &holder, "failed", &format!("the job's targets are not readable: {e}")).await?;
                return Ok(Some(ReconcileRound::default()));
            }
        };
        let mut round = ReconcileRound::default();
        let mut idx = usize::try_from(job.target_index).unwrap_or(0);
        let mut cursor = job.cursor.clone();
        let mut cache = BlueprintCache::default();
        let mut failures = 0;
        loop {
            if stop.as_deref().is_some_and(|rx| *rx.borrow()) {
                let mut c = self.acquire().await?;
                store::release_job(&mut c, job.id, &holder).await?;
                return Ok(Some(round));
            }
            if max_batches.is_some_and(|m| round.batches >= m) {
                return Ok(Some(round));
            }
            let Some(target) = targets.get(idx) else { break };
            let batch_size = self.settings().get_i64("desired.reconcile_batch").unwrap_or(2000).clamp(10, 10_000);
            let started = Instant::now();
            let step = self.job_batch(&job, target, idx, &cursor, batch_size, lease, &holder, &mut cache).await;
            match step {
                Ok(Step::Done) => {
                    idx += 1;
                    cursor.clear();
                }
                Ok(Step::Lost) => {
                    tracing::info!(job = job.id, "the reconcile job was taken over by another instance");
                    return Ok(Some(round));
                }
                Ok(Step::Batch { last, out }) => {
                    failures = 0;
                    cursor = last;
                    round.batches += 1;
                    round.devices += out.looked_at;
                    round.changed += out.changed;
                    round.commands += out.commands;
                    self.inner.metrics.reconcile_batch("job", started.elapsed());
                    if out.wakeups > 0 {
                        self.inner.push_wake.notify_one();
                    }
                }
                Err(e) => {
                    failures += 1;
                    tracing::warn!(job = job.id, error = %e, failures, "a reconcile batch failed");
                    if failures >= 3 {
                        let mut c = self.acquire().await?;
                        store::finish_job(&mut c, job.id, &holder, "failed", &e.to_string()).await?;
                        return Err(e);
                    }
                    tokio::time::sleep(Duration::from_millis(200 * failures)).await;
                }
            }
        }
        // Finished: the job's end and its event are one transaction.
        let mut tx = self.begin().await?;
        if store::finish_job(&mut tx, job.id, &holder, "done", "").await? {
            let done = store::get_job(&mut tx, job.id).await?;
            let payload = done.map_or_else(|| json!({}), |j| json!({"job": j.id, "reason": j.reason, "processed": j.processed, "changed": j.changed, "commands": j.commands, "batches": j.batches}));
            self.append_event(&mut tx, &Event { kind: EventKind::ReconcileFinished, enrollment_id: EnrollmentId(String::new()), payload, raw: None }).await?;
            tx.commit().await?;
            round.jobs_finished += 1;
            // What changed is what compliance is judged by: ask for a new roll-up.
            let mut c = self.acquire().await?;
            store::rollup_request(&mut c).await?;
        }
        Ok(Some(round))
    }

    #[allow(clippy::too_many_arguments)]
    async fn job_batch(&self, job: &JobRow, target: &Target, idx: usize, cursor: &str, batch_size: i64, lease: Duration, holder: &str, cache: &mut BlueprintCache) -> Result<Step> {
        let mut tx = self.begin().await?;
        let began_at = self.probe_begin(&mut tx).await?;
        let (kind, id) = target.parts();
        let ids = store::expand(&mut tx, kind, id, cursor, batch_size).await?;
        let Some(last) = ids.last().cloned() else {
            let _ = tx.rollback().await;
            return Ok(Step::Done);
        };
        // A rule change works out group membership only; the devices whose membership moved are marked for a reconcile.
        let out = if matches!(target, Target::GroupRules) {
            let r = self.recompute_groups_for(&mut tx, &ids).await?;
            BatchOutcome { looked_at: ids.len(), changed: r.changed_devices, ..Default::default() }
        } else {
            self.reconcile_ids(&mut tx, &ids, job.epoch, job.retry_failed, cache).await?
        };
        let p = Progress { target_index: idx as i32, cursor: last.clone(), processed: ids.len() as i64, changed: out.changed as i64, commands: out.commands as i64 };
        if !store::job_progress(&mut tx, job.id, holder, lease, &p).await? {
            let _ = tx.rollback().await;
            return Ok(Step::Lost);
        }
        self.probe_writes(&mut tx, began_at).await?;
        tx.commit().await?;
        Ok(Step::Batch { last, out })
    }

    // -----------------------------------------------------------------------------------------------------------
    // Dirty enrollments
    // -----------------------------------------------------------------------------------------------------------

    /// Looks at one batch of the enrollments marked to be looked at again. `None` when there are none. Instances take
    /// different rows; a claim that is not finished expires and is taken by another.
    pub async fn reconcile_dirty_round(&self) -> Result<Option<BatchOutcome>> {
        self.ensure_catalog().await?;
        let s = self.settings();
        let batch = s.get_i64("desired.reconcile_batch").unwrap_or(2000).clamp(10, 10_000);
        let lease = Duration::from_secs(s.get_i64("desired.lease_seconds").unwrap_or(60).max(5) as u64);
        let claimed = {
            let mut c = self.acquire().await?;
            store::claim_dirty(&mut c, batch, lease).await?
        };
        if claimed.is_empty() {
            return Ok(None);
        }
        let started = Instant::now();
        let ids: Vec<String> = claimed.iter().map(|(i, _)| i.clone()).collect();
        let epoch = claimed.iter().map(|(_, e)| *e).max().unwrap_or(0);
        let mut tx = self.begin().await?;
        let began_at = self.probe_begin(&mut tx).await?;
        let mut cache = BlueprintCache::default();
        let out = self.reconcile_ids(&mut tx, &ids, epoch, false, &mut cache).await?;
        store::finish_dirty(&mut tx, &claimed).await?;
        self.probe_writes(&mut tx, began_at).await?;
        tx.commit().await?;
        self.inner.metrics.reconcile_batch("dirty", started.elapsed());
        if out.wakeups > 0 {
            self.inner.push_wake.notify_one();
        }
        Ok(Some(out))
    }

    /// Queues a job for every blueprint whose next ring became due, so the devices in it are looked at then. The due
    /// boundaries are claimed in one statement, so two instances never queue the same one. Returns how many were due.
    pub async fn reconcile_ring_round(&self) -> Result<usize> {
        let ids = {
            let mut c = self.acquire().await?;
            blueprints::due_rings(&mut c, 100).await?
        };
        if ids.is_empty() {
            return Ok(0);
        }
        let mut tx = self.begin().await?;
        for (id, _) in &ids {
            if let Some(row) = blueprints::get(&mut tx, id).await? {
                blueprints::schedule_next_ring(&mut tx, id).await?;
                self.create_job(&mut tx, &format!("ring of blueprint {:?} due", row.blueprint.name), "ring", &[Target::All], false).await?;
            }
        }
        tx.commit().await?;
        self.inner.reconcile_wake.notify_waiters();
        Ok(ids.len())
    }

    /// Runs the reconciler until nothing is left to do: every queued job and every dirty enrollment. For tests and tools
    /// that do not run the workers.
    pub async fn reconcile_until_idle(&self) -> Result<ReconcileRound> {
        let mut total = ReconcileRound::default();
        loop {
            let mut did = false;
            while let Some(r) = self.reconcile_job_round(None).await? {
                did = true;
                total.jobs_finished += r.jobs_finished;
                total.batches += r.batches;
                total.devices += r.devices;
                total.changed += r.changed;
                total.commands += r.commands;
            }
            while let Some(b) = self.reconcile_dirty_round().await? {
                did = true;
                total.batches += 1;
                total.devices += b.looked_at;
                total.changed += b.changed;
                total.commands += b.commands;
            }
            if !did {
                return Ok(total);
            }
        }
    }

    // -----------------------------------------------------------------------------------------------------------
    // Management
    // -----------------------------------------------------------------------------------------------------------

    /// Looks again at everything a blueprint is assigned to. `retry_failed` also sends again what failed with unchanged content.
    pub async fn reconcile_blueprint(&self, id: &str, retry_failed: bool, actor: &str) -> Result<ReconcileJob> {
        let mut tx = self.begin().await?;
        let bp = blueprints::get(&mut tx, id).await?.ok_or_else(|| AppError::NotFound(format!("blueprint {id}")))?;
        // A scope rule reaches devices no assignment names: look at every device channel then.
        let targets = if bp.blueprint.scope.is_some() {
            vec![Target::All]
        } else {
            self.blueprint_targets(&mut tx, id).await?
        };
        let job = self.create_job(&mut tx, "reconcile requested", actor, &targets, retry_failed).await?;
        tx.commit().await?;
        self.inner.reconcile_wake.notify_waiters();
        Ok(job)
    }

    /// Looks again at every device channel.
    pub async fn reconcile_everything(&self, actor: &str) -> Result<ReconcileJob> {
        let mut tx = self.begin().await?;
        let job = self.create_job(&mut tx, "reconcile of everything requested", actor, &[Target::All], false).await?;
        tx.commit().await?;
        self.inner.reconcile_wake.notify_waiters();
        Ok(job)
    }

    pub async fn reconcile_job(&self, id: i64) -> Result<ReconcileJob> {
        let mut c = self.acquire().await?;
        store::get_job(&mut c, id).await?.ok_or_else(|| AppError::NotFound(format!("reconcile job {id}")))
    }

    /// Newest first; page with `before`, the id of the last job of the previous page.
    pub async fn list_reconcile_jobs(&self, limit: i64, before: Option<i64>, open_only: bool) -> Result<Vec<ReconcileJob>> {
        let mut c = self.acquire().await?;
        Ok(store::list_jobs(&mut c, crate::rules::clamp_limit(limit, 1001), before, open_only).await?)
    }

    pub async fn reconcile_status(&self) -> Result<ReconcileStatus> {
        let mut c = self.acquire().await?;
        let (queued, running, oldest) = store::job_summary(&mut c).await?;
        let dirty = store::dirty_count(&mut c).await?;
        Ok(ReconcileStatus { jobs_queued: queued, jobs_running: running, oldest_queued_seconds: oldest, dirty })
    }

    /// Records facts about a device (what Authenticate, a status report or a product told) and, when they changed and
    /// something manages the device, marks it to be looked at again.
    pub(crate) async fn note_facts(&self, tx: &mut sqlx::PgConnection, id: &str, model: Option<&str>, os_version: Option<&str>, supervised: Option<bool>) -> Result<bool> {
        let facts = store::FactsUpdate {
            platform: model.and_then(fc_domain::platform::Platform::of_model).map(|p| p.as_str().to_owned()),
            os_version: os_version.filter(|v| !v.is_empty()).map(str::to_owned),
            os_num: os_version.and_then(fc_domain::platform::version_num),
            model: model.filter(|m| !m.is_empty()).map(str::to_owned),
            supervised,
        };
        // A device's name, serial number and kind also change on Authenticate: any of them can move it in or out of a
        // dynamic group, so the rules are worked out again for it whether or not the facts below changed.
        fc_store::groups::mark_recompute(tx, &[id.to_owned()]).await?;
        if facts == store::FactsUpdate::default() {
            // A device whose facts are not known yet may still be in a blueprint's scope: a rule that tests nothing it
            // knows can match it, so it is looked at when a scope exists.
            store::mark_dirty_if_scoped(tx, &[id.to_owned()]).await?;
            return Ok(false);
        }
        let changed = store::set_facts(tx, id, &facts).await?;
        if changed {
            store::mark_dirty_if_managed(tx, &[id.to_owned()]).await?;
            self.inner.reconcile_wake.notify_waiters();
        }
        Ok(changed)
    }

    /// Tells fleetcore facts it cannot learn from the device (a product reads `IsSupervised` from DeviceInformation, for
    /// one). Returns whether anything changed; if so the enrollment is looked at again.
    pub async fn set_enrollment_facts(&self, id: &EnrollmentId, platform: Option<&str>, supervised: Option<bool>, os_version: Option<&str>, model: Option<&str>) -> Result<bool> {
        let platform = match platform.filter(|p| !p.is_empty()) {
            Some(p) => Some(fc_domain::platform::Platform::parse(p).ok_or_else(|| AppError::Invalid(format!("{p:?} is not a platform: macOS, iOS, iPadOS, tvOS, watchOS or visionOS")))?),
            None => model.and_then(fc_domain::platform::Platform::of_model),
        };
        if os_version.is_some_and(|v| !v.is_empty() && fc_domain::platform::version_num(v).is_none()) {
            return Err(AppError::Invalid("os_version must look like 15.1 or 15.1.2".into()));
        }
        let mut tx = self.begin().await?;
        let facts = store::FactsUpdate {
            platform: platform.map(|p| p.as_str().to_owned()),
            os_version: os_version.filter(|v| !v.is_empty()).map(str::to_owned),
            os_num: os_version.and_then(fc_domain::platform::version_num),
            model: model.filter(|m| !m.is_empty()).map(str::to_owned),
            supervised,
        };
        if enrollment_is_missing(&mut tx, id).await? {
            return Err(AppError::NotFound(format!("enrollment {id}")));
        }
        let changed = store::set_facts(&mut tx, id.as_str(), &facts).await?;
        if changed {
            store::mark_dirty_if_managed(&mut tx, &[id.as_str().to_owned()]).await?;
            fc_store::groups::mark_recompute(&mut tx, &[id.as_str().to_owned()]).await?;
        }
        tx.commit().await?;
        if changed {
            self.inner.reconcile_wake.notify_waiters();
        }
        Ok(changed)
    }
}

async fn enrollment_is_missing(c: &mut sqlx::PgConnection, id: &EnrollmentId) -> Result<bool> {
    let n: Option<i32> = sqlx::query_scalar("SELECT 1 FROM enrollments WHERE id = $1").bind(id.as_str()).fetch_optional(c).await?;
    Ok(n.is_none())
}

fn install_command(app: &App, i: &Install, profile_bytes: &[u8]) -> Result<Command> {
    classic_command(app, &i.uuid, "InstallProfile", [("Payload".to_string(), Plist::Data(STANDARD.encode(profile_bytes)))].into_iter().collect())
}

enum Step {
    /// The target is expanded to its end.
    Done,
    /// Another instance holds the job now.
    Lost,
    Batch { last: String, out: BatchOutcome },
}

/// The workers: one takes jobs, the other the dirty enrollments. They are separate so a job of a million devices does not
/// hold up the one device a person just added to a group.
pub(crate) async fn reconcile_job_loop(app: App, mut rx: watch::Receiver<bool>) {
    let mut last_ring = Instant::now();
    loop {
        let did = match app.reconcile_job_round(Some(&mut rx)).await {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(e) => {
                tracing::warn!(error = %e, "reconcile job failed");
                false
            }
        };
        if *rx.borrow() {
            break;
        }
        if did {
            continue;
        }
        // A staged rollout becomes due on a clock, not on a change: look for a boundary at most every few seconds.
        if last_ring.elapsed() >= Duration::from_secs(5) {
            last_ring = Instant::now();
            match app.reconcile_ring_round().await {
                Ok(n) if n > 0 => continue,
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "a ring could not be looked at"),
            }
        }
        let poll = Duration::from_millis(app.settings().get_i64("desired.poll_interval_ms").unwrap_or(2000).max(50) as u64);
        tokio::select! {
            _ = tokio::time::sleep(poll) => {}
            _ = app.inner.reconcile_wake.notified() => {}
            r = rx.changed() => if r.is_err() || *rx.borrow() { break },
        }
    }
}

pub(crate) async fn reconcile_dirty_loop(app: App, mut rx: watch::Receiver<bool>) {
    loop {
        let did = match app.reconcile_dirty_round().await {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(e) => {
                tracing::warn!(error = %e, "reconcile of changed enrollments failed");
                false
            }
        };
        if *rx.borrow() {
            break;
        }
        if did {
            continue;
        }
        let poll = Duration::from_millis(app.settings().get_i64("desired.poll_interval_ms").unwrap_or(2000).max(50) as u64);
        tokio::select! {
            _ = tokio::time::sleep(poll) => {}
            _ = app.inner.reconcile_wake.notified() => {}
            r = rx.changed() => if r.is_err() || *rx.borrow() { break },
        }
    }
}
