//! Blueprints and their assignments. Every change that can alter what some device should have commits, in the same
//! transaction, a reconcile job (or the dirty marks) that says what to look at; the reconciler does the rest (see
//! `desired.rs`).
//!
//! A blueprint reaches a device by being assigned to it (through a group or directly) or because its scope rule matches
//! it. The two are additive: an assigned blueprint is on its devices whatever its scope says, and a scope rule adds the
//! devices nobody assigned. A staged rollout (`rings`) then says when each device's turn comes.

use crate::desired::Target;
use crate::{App, AppError, Result};
use fc_domain::blueprint::{check_id, ring_problems, Blueprint, Item, Ring};
use fc_domain::rule::{Facts, Rule};
use fc_domain::{EnrollmentId, Event, EventKind};
use fc_store::blueprints::{self as store, BlueprintRow};
use fc_store::{desired, groups};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use uuid::Uuid;

pub use fc_store::blueprints::{Assignment, BlueprintRow as BlueprintInfo, RevisionDoc, RevisionRow};
pub use fc_store::desired::ApplicationRow;

/// What a person supplies when creating or replacing a blueprint.
#[derive(Debug, Clone, PartialEq)]
pub struct BlueprintDraft {
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub priority: i32,
    pub items: Vec<Item>,
    pub status_items: Vec<String>,
    pub keep_on_leave: bool,
    /// `None`: an assigned blueprint only. `Some({})`: every device.
    pub scope: Option<Value>,
    pub rings: Vec<Ring>,
}

impl BlueprintDraft {
    fn into_blueprint(self, id: &str) -> Blueprint {
        Blueprint {
            id: id.to_owned(),
            name: self.name.trim().to_owned(),
            description: self.description,
            enabled: self.enabled,
            priority: self.priority,
            items: self.items,
            status_items: self.status_items,
            keep_on_leave: self.keep_on_leave,
            revision: 1,
            rollout_at: 0,
            scope: self.scope,
            rings: self.rings,
        }
    }

    fn from_blueprint(b: &Blueprint) -> Self {
        Self {
            name: b.name.clone(),
            description: b.description.clone(),
            enabled: b.enabled,
            priority: b.priority,
            items: b.items.clone(),
            status_items: b.status_items.clone(),
            keep_on_leave: b.keep_on_leave,
            scope: b.scope.clone(),
            rings: b.rings.clone(),
        }
    }
}

/// What an assignment call did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AssignOutcome {
    /// Groups and enrollments the call added (or took away).
    pub groups: usize,
    pub enrollments: usize,
    /// Targets that were already (or were not) assigned.
    pub unchanged: usize,
    /// The reconcile job queued for the groups, if any.
    pub job: Option<i64>,
}

/// A change whose reach a person wants to know before making it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Assign { blueprint: String, groups: Vec<String>, enrollments: Vec<String> },
    Unassign { blueprint: String, groups: Vec<String>, enrollments: Vec<String> },
    /// Editing, enabling, disabling or deleting a blueprint: everything it is assigned to.
    Edit { blueprint: String },
    /// Adding or removing members of a group that has blueprints assigned: just those members.
    Members { group: String, changing: usize },
}

/// How many device channels a change would make the reconciler look at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRun {
    /// At most this many: the sum of the groups' member counts (an enrollment in two groups counts twice) and the
    /// enrollments. Instant: it reads maintained counts.
    pub upper_bound: i64,
    /// The exact number of distinct device channels, when it could be counted within the time allowed (a million
    /// memberships take a second or so).
    pub exact: Option<i64>,
    pub groups: usize,
    pub enrollments: usize,
}

/// One device in a preview's sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewDevice {
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub serial: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub platform: String,
}

/// Who a blueprint (or a draft of one) reaches, and when.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Preview {
    pub devices_in_scope: i64,
    /// Up to 20 devices, in id order.
    pub sample: Vec<PreviewDevice>,
    /// "immediately" | "after <seconds>s" | "not reached" -> how many devices.
    pub rollout: BTreeMap<String, i64>,
}

const DRY_RUN_TIME: std::time::Duration = std::time::Duration::from_secs(5);
const PREVIEW_SAMPLE: usize = 20;

fn blueprint_event(what: &str, b: &Blueprint, actor: &str, extra: serde_json::Value) -> Event {
    let mut payload = json!({ "what": what, "blueprint": b.id, "name": b.name, "revision": b.revision, "enabled": b.enabled, "by": actor });
    if let (Some(p), Some(e)) = (payload.as_object_mut(), extra.as_object()) {
        p.extend(e.clone());
    }
    Event { kind: EventKind::BlueprintChanged, enrollment_id: EnrollmentId(String::new()), payload, raw: None }
}

/// Whether the change from `old` to `new` can change what any device should have: names and descriptions cannot.
fn alters_devices(old: &Blueprint, new: &Blueprint) -> bool {
    old.items != new.items
        || old.enabled != new.enabled
        || old.priority != new.priority
        || old.status_items != new.status_items
        || old.keep_on_leave != new.keep_on_leave
        || old.scope != new.scope
        || old.rings != new.rings
}

/// The key a preview counts a device under: when its ring's turn comes.
fn rollout_key(b: &Blueprint, device: &str) -> String {
    if b.rings.is_empty() {
        return "immediately".into();
    }
    match b.ring_of(device) {
        None => "not reached".into(),
        Some(r) if r.after_seconds == 0 => "immediately".into(),
        Some(r) => format!("after {}s", r.after_seconds),
    }
}

impl App {
    fn check_blueprint(&self, b: &Blueprint) -> Result<()> {
        let view = self.catalog_view();
        let problems = b.problems(&view.schemas);
        if problems.is_empty() {
            Ok(())
        } else {
            Err(AppError::Unprocessable(format!("the blueprint is not valid: {}", problems.join("; "))))
        }
    }

    /// The next moment a ring becomes due, recorded so the reconciler looks at the devices again then. The database's
    /// clock computes it, because `rollout_at` was written with that clock.
    async fn schedule_ring(&self, tx: &mut sqlx::PgConnection, id: &str) -> Result<()> {
        Ok(store::schedule_next_ring(tx, id).await?)
    }

    /// Creates a blueprint under a fresh id.
    pub async fn create_blueprint(&self, draft: BlueprintDraft, actor: &str) -> Result<BlueprintRow> {
        self.create_blueprint_with_id(None, draft, actor).await
    }

    /// Creates a blueprint under the caller's id when one is given, otherwise under a fresh one.
    pub async fn create_blueprint_with_id(&self, id: Option<&str>, draft: BlueprintDraft, actor: &str) -> Result<BlueprintRow> {
        self.ensure_catalog().await?;
        let id = match id {
            Some(i) => {
                check_id(i).map_err(AppError::Unprocessable)?;
                i.to_owned()
            }
            None => Uuid::now_v7().to_string(),
        };
        let b = draft.into_blueprint(&id);
        self.check_blueprint(&b)?;
        let mut tx = self.begin().await?;
        let row = store::create(&mut tx, &b, actor).await?;
        self.schedule_ring(&mut tx, &row.blueprint.id).await?;
        // A scope rule can reach devices no assignment names: on creation, look at every device channel.
        let job = if row.blueprint.enabled && row.blueprint.scope.is_some() {
            Some(self.create_job(&mut tx, &format!("blueprint {:?} created with a scope", row.blueprint.name), actor, &[Target::All], false).await?.id)
        } else {
            None
        };
        self.append_event(&mut tx, &blueprint_event("created", &row.blueprint, actor, json!({"items": row.blueprint.items.len(), "job": job}))).await?;
        tx.commit().await?;
        if job.is_some() {
            self.inner.reconcile_wake.notify_waiters();
        }
        Ok(row)
    }

    pub async fn get_blueprint(&self, id: &str) -> Result<BlueprintRow> {
        let mut c = self.acquire().await?;
        store::get(&mut c, id).await?.ok_or_else(|| AppError::NotFound(format!("blueprint {id}")))
    }

    pub async fn list_blueprints(&self, limit: i64, after: Option<&str>) -> Result<Vec<BlueprintRow>> {
        let mut c = self.acquire().await?;
        Ok(store::list(&mut c, crate::rules::clamp_limit(limit, 1001), after.filter(|a| !a.is_empty())).await?)
    }

    /// Replaces a blueprint's definition. With `expect_revision` the call is refused when someone changed it since the
    /// caller read it. A change that can alter what devices should have queues a reconcile job for everything the
    /// blueprint reaches, in this transaction.
    pub async fn update_blueprint(&self, id: &str, draft: BlueprintDraft, expect_revision: Option<i64>, actor: &str) -> Result<(BlueprintRow, Option<i64>)> {
        self.ensure_catalog().await?;
        check_id(id).map_err(AppError::Unprocessable)?;
        let b = draft.into_blueprint(id);
        self.check_blueprint(&b)?;
        let mut tx = self.begin().await?;
        let old = store::get_for_update(&mut tx, id).await?.ok_or_else(|| AppError::NotFound(format!("blueprint {id}")))?;
        let row = store::update(&mut tx, &b, expect_revision, actor).await?.ok_or_else(|| AppError::NotFound(format!("blueprint {id}")))?;
        self.schedule_ring(&mut tx, &row.blueprint.id).await?;
        let mut job = None;
        if alters_devices(&old.blueprint, &row.blueprint) {
            // A scope rule can reach devices no assignment names, so the job covers every device channel when one is
            // involved; otherwise it is the groups and the directly assigned enrollments.
            let targets = if old.blueprint.scope.is_some() || row.blueprint.scope.is_some() {
                vec![Target::All]
            } else {
                self.blueprint_targets(&mut tx, id).await?
            };
            let has_targets = targets.iter().any(|t| matches!(t, Target::All)) || targets.len() > 1 || store::list_assignments(&mut tx, id, None, 1).await?.len() == 1;
            if has_targets {
                job = Some(self.create_job(&mut tx, &format!("blueprint {:?} changed (revision {})", row.blueprint.name, row.blueprint.revision), actor, &targets, false).await?.id);
            }
        }
        self.append_event(&mut tx, &blueprint_event("updated", &row.blueprint, actor, json!({"job": job}))).await?;
        tx.commit().await?;
        if job.is_some() {
            self.inner.reconcile_wake.notify_waiters();
        }
        Ok((row, job))
    }

    /// Deletes a blueprint. What it put on devices is taken off (profiles it installed are removed unless it keeps them):
    /// a job covers its groups, or every device when its scope reached them, and its directly assigned enrollments are
    /// marked, in this transaction, before the assignments go.
    pub async fn delete_blueprint(&self, id: &str, actor: &str) -> Result<Option<i64>> {
        let mut tx = self.begin().await?;
        let old = store::get_for_update(&mut tx, id).await?.ok_or_else(|| AppError::NotFound(format!("blueprint {id}")))?;
        let groups_in = store::assigned_groups(&mut tx, id).await?;
        desired::mark_dirty_from_assignments(&mut tx, id).await?;
        let targets: Vec<Target> = if old.blueprint.scope.is_some() {
            vec![Target::All]
        } else {
            groups_in.into_iter().map(|id| Target::Group { id }).collect()
        };
        let job = if targets.is_empty() {
            None
        } else {
            Some(self.create_job(&mut tx, &format!("blueprint {:?} deleted", old.blueprint.name), actor, &targets, false).await?.id)
        };
        // The job reads each device's blueprints by assignment: once they are gone (cascade) it sees none and takes the
        // blueprint's profiles off (or leaves them, by the `keep` flag the devices' records hold).
        store::delete(&mut tx, id).await?;
        self.append_event(&mut tx, &blueprint_event("deleted", &old.blueprint, actor, json!({"job": job}))).await?;
        tx.commit().await?;
        self.inner.reconcile_wake.notify_waiters();
        Ok(job)
    }

    /// The saved revisions of a blueprint, newest first. The history outlives the blueprint.
    pub async fn list_blueprint_revisions(&self, id: &str, limit: i64) -> Result<Vec<RevisionRow>> {
        let mut c = self.acquire().await?;
        let rows = store::list_revisions(&mut c, id, crate::rules::clamp_limit(limit, 1001)).await?;
        if rows.is_empty() && store::get(&mut c, id).await?.is_none() {
            return Err(AppError::NotFound(format!("blueprint {id}")));
        }
        Ok(rows)
    }

    /// One saved revision, whole, with who saved it and when. Works after the blueprint was deleted.
    pub async fn blueprint_revision_doc(&self, id: &str, revision: i64) -> Result<RevisionDoc> {
        if revision < 1 {
            return Err(AppError::Invalid("the revision is a number of 1 or more".into()));
        }
        let mut c = self.acquire().await?;
        store::get_revision(&mut c, id, revision).await?.ok_or_else(|| AppError::NotFound(format!("blueprint {id} has no revision {revision}")))
    }

    /// One saved revision's document.
    pub async fn blueprint_revision(&self, id: &str, revision: i64) -> Result<Blueprint> {
        Ok(self.blueprint_revision_doc(id, revision).await?.blueprint)
    }

    /// Saves one past revision as the blueprint's next revision: the document comes back as it was, with a new revision
    /// number and a reconcile job for everything it reaches. A blueprint that was deleted is created again.
    pub async fn rollback_blueprint(&self, id: &str, revision: i64, actor: &str) -> Result<BlueprintRow> {
        let old = self.blueprint_revision(id, revision).await?;
        let draft = BlueprintDraft::from_blueprint(&old);
        let exists = {
            let mut c = self.acquire().await?;
            store::get(&mut c, id).await?.is_some()
        };
        if exists {
            let (row, _) = self.update_blueprint(id, draft, None, actor).await?;
            Ok(row)
        } else {
            self.create_blueprint_with_id(Some(id), draft, actor).await
        }
    }

    /// Who a saved blueprint reaches, and when.
    pub async fn preview_blueprint(&self, id: &str) -> Result<Preview> {
        let b = self.get_blueprint(id).await?;
        let mut c = self.acquire().await?;
        let (groups_in, direct) = store::assignment_targets(&mut c, id).await?;
        drop(c);
        self.preview_of(&b.blueprint, &groups_in, &direct).await
    }

    /// Who an unsaved draft would reach. Writes nothing and looks at no item: only the scope and the rings decide reach.
    pub async fn preview_draft(&self, id: Option<&str>, scope: Option<Value>, rings: Vec<Ring>) -> Result<Preview> {
        if let Some(id) = id {
            check_id(id).map_err(AppError::Unprocessable)?;
        }
        if let Some(s) = &scope {
            Rule::parse(s).map_err(|e| AppError::Unprocessable(e.join("; ")))?;
        }
        let ring_problems = ring_problems(&rings);
        if !ring_problems.is_empty() {
            return Err(AppError::Unprocessable(ring_problems.join("; ")));
        }
        let b = Blueprint {
            id: id.unwrap_or_default().to_owned(),
            name: "draft".into(),
            description: String::new(),
            enabled: true,
            priority: 0,
            items: Vec::new(),
            status_items: Vec::new(),
            keep_on_leave: false,
            revision: 0,
            rollout_at: self.inner.clock.now().unix_timestamp(),
            scope,
            rings,
        };
        self.preview_of(&b, &[], &[]).await
    }

    async fn preview_of(&self, b: &Blueprint, assigned_groups: &[String], direct: &[String]) -> Result<Preview> {
        let devices = {
            let mut c = self.acquire().await?;
            desired::scope_devices(&mut c).await?
        };
        let rule = match &b.scope {
            Some(v) => Rule::parse(v).ok().flatten(),
            None => None,
        };
        let mut out = Preview::default();
        for d in &devices {
            let assigned = direct.iter().any(|x| x == &d.id) || d.groups.iter().any(|g| assigned_groups.iter().any(|a| a == g));
            let facts = Facts {
                platform: d.platform.as_deref(),
                model: d.model.as_deref(),
                serial: Some(d.serial.as_str()).filter(|s| !s.is_empty()),
                name: Some(d.name.as_str()).filter(|s| !s.is_empty()),
                enroll_type: &d.kind,
                os_version: d.os_version.as_deref(),
                groups: &d.groups,
            };
            let in_scope = rule.as_ref().is_some_and(|r| r.matches(&facts));
            if !(assigned || in_scope) {
                continue;
            }
            out.devices_in_scope += 1;
            *out.rollout.entry(rollout_key(b, &d.id)).or_insert(0) += 1;
            if out.sample.len() < PREVIEW_SAMPLE {
                out.sample.push(PreviewDevice { id: d.id.clone(), serial: d.serial.clone(), name: d.name.clone(), platform: d.platform.clone().unwrap_or_default() });
            }
        }
        Ok(out)
    }

    /// The Platform SSO presets a `platform_sso` item may name, by name.
    pub fn blueprint_presets(&self) -> Vec<&'static fc_domain::presets::Preset> {
        fc_domain::presets::all()
    }

    /// One blueprint's items on every device, a page at a time, ordered by device and item. `more` says another page
    /// follows. An unknown blueprint is a 404; a state this engine has no name for is a 422.
    pub async fn list_blueprint_applications(&self, id: &str, state: Option<&str>, q: Option<&str>, after: Option<(&str, &str)>, limit: i64) -> Result<(Vec<ApplicationRow>, bool)> {
        check_application_state(state)?;
        let mut c = self.acquire().await?;
        if store::get(&mut c, id).await?.is_none() {
            return Err(AppError::NotFound(format!("blueprint {id}")));
        }
        let limit = crate::rules::clamp_limit(limit, 1001);
        let mut rows = desired::applications_of_blueprint(&mut c, id, state, q, after, limit + 1).await?;
        let more = rows.len() as i64 > limit;
        rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        Ok((rows, more))
    }

    /// The items of every blueprint (or one) in one state, a page at a time, ordered by blueprint, device and item.
    pub async fn find_blueprint_applications(&self, state: &str, blueprint: Option<&str>, q: Option<&str>, after: Option<(&str, &str, &str)>, limit: i64) -> Result<(Vec<ApplicationRow>, bool)> {
        check_application_state(Some(state))?;
        let mut c = self.acquire().await?;
        let limit = crate::rules::clamp_limit(limit, 1001);
        let mut rows = desired::applications_across(&mut c, state, blueprint, q, after, limit + 1).await?;
        let more = rows.len() as i64 > limit;
        rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        Ok((rows, more))
    }

    /// Assigns a blueprint to groups and to enrollments. New group assignments queue one job for those groups; new
    /// enrollment assignments are marked to be looked at again.
    pub async fn assign_blueprint(&self, id: &str, group_ids: &[String], enrollment_ids: &[String], actor: &str) -> Result<AssignOutcome> {
        let (group_ids, enrollment_ids) = (fc_domain::group::check_ids(group_ids).map_err(AppError::Invalid)?, fc_domain::group::check_ids(enrollment_ids).map_err(AppError::Invalid)?);
        let mut tx = self.begin().await?;
        let bp = store::get_for_update(&mut tx, id).await?.ok_or_else(|| AppError::NotFound(format!("blueprint {id}")))?;
        for g in &group_ids {
            if groups::get(&mut tx, g).await?.is_none() {
                return Err(AppError::NotFound(format!("group {g}")));
            }
        }
        let new_groups = store::assign(&mut tx, id, "group", &group_ids, actor).await?;
        let new_enrollments = store::assign(&mut tx, id, "enrollment", &enrollment_ids, actor).await?;
        let mut job = None;
        if !new_groups.is_empty() {
            let targets: Vec<Target> = new_groups.iter().cloned().map(|id| Target::Group { id }).collect();
            job = Some(self.create_job(&mut tx, &format!("blueprint {:?} assigned", bp.blueprint.name), actor, &targets, false).await?.id);
        }
        if !new_enrollments.is_empty() {
            desired::mark_dirty(&mut tx, &new_enrollments).await?;
        }
        let out = AssignOutcome { groups: new_groups.len(), enrollments: new_enrollments.len(), unchanged: group_ids.len() + enrollment_ids.len() - new_groups.len() - new_enrollments.len(), job };
        if out.groups + out.enrollments > 0 {
            self.append_event(&mut tx, &Event {
                kind: EventKind::AssignmentChanged,
                enrollment_id: EnrollmentId(String::new()),
                payload: json!({"what": "assigned", "blueprint": id, "groups": new_groups, "enrollments": new_enrollments.len(), "job": job, "by": actor}),
                raw: None,
            })
            .await?;
        }
        tx.commit().await?;
        if out.groups + out.enrollments > 0 {
            self.inner.reconcile_wake.notify_waiters();
        }
        Ok(out)
    }

    /// Takes a blueprint away from groups and enrollments; what it put on their devices is taken off by the reconciler.
    pub async fn unassign_blueprint(&self, id: &str, group_ids: &[String], enrollment_ids: &[String], actor: &str) -> Result<AssignOutcome> {
        let (group_ids, enrollment_ids) = (fc_domain::group::check_ids(group_ids).map_err(AppError::Invalid)?, fc_domain::group::check_ids(enrollment_ids).map_err(AppError::Invalid)?);
        let mut tx = self.begin().await?;
        store::get_for_update(&mut tx, id).await?.ok_or_else(|| AppError::NotFound(format!("blueprint {id}")))?;
        let gone_groups = store::unassign(&mut tx, id, "group", &group_ids).await?;
        let gone_enrollments = store::unassign(&mut tx, id, "enrollment", &enrollment_ids).await?;
        let mut job = None;
        if !gone_groups.is_empty() {
            let targets: Vec<Target> = gone_groups.iter().cloned().map(|id| Target::Group { id }).collect();
            job = Some(self.create_job(&mut tx, "blueprint unassigned", actor, &targets, false).await?.id);
        }
        if !gone_enrollments.is_empty() {
            desired::mark_dirty(&mut tx, &gone_enrollments).await?;
        }
        let out = AssignOutcome { groups: gone_groups.len(), enrollments: gone_enrollments.len(), unchanged: group_ids.len() + enrollment_ids.len() - gone_groups.len() - gone_enrollments.len(), job };
        if out.groups + out.enrollments > 0 {
            self.append_event(&mut tx, &Event {
                kind: EventKind::AssignmentChanged,
                enrollment_id: EnrollmentId(String::new()),
                payload: json!({"what": "unassigned", "blueprint": id, "groups": gone_groups, "enrollments": gone_enrollments.len(), "job": job, "by": actor}),
                raw: None,
            })
            .await?;
        }
        tx.commit().await?;
        if out.groups + out.enrollments > 0 {
            self.inner.reconcile_wake.notify_waiters();
        }
        Ok(out)
    }

    /// Keyset paging over a blueprint's assignments: pass the `(kind, target)` of the last one of the previous page.
    pub async fn list_assignments(&self, id: &str, after: Option<(&str, &str)>, limit: i64) -> Result<Vec<Assignment>> {
        let mut c = self.acquire().await?;
        if store::get(&mut c, id).await?.is_none() {
            return Err(AppError::NotFound(format!("blueprint {id}")));
        }
        Ok(store::list_assignments(&mut c, id, after, crate::rules::clamp_limit(limit, 1001)).await?)
    }

    /// How many device channels a change would make the reconciler look at, before the change is made. Nothing is written.
    pub async fn dry_run(&self, change: &Change) -> Result<DryRun> {
        let (groups_in, enrollments, direct_of): (Vec<String>, Vec<String>, Option<String>) = {
            let mut c = self.acquire().await?;
            match change {
                Change::Assign { groups, enrollments, .. } | Change::Unassign { groups, enrollments, .. } => {
                    for g in groups {
                        if fc_store::groups::get(&mut c, g).await?.is_none() {
                            return Err(AppError::NotFound(format!("group {g}")));
                        }
                    }
                    (groups.clone(), enrollments.clone(), None)
                }
                Change::Edit { blueprint } => {
                    if store::get(&mut c, blueprint).await?.is_none() {
                        return Err(AppError::NotFound(format!("blueprint {blueprint}")));
                    }
                    (store::assigned_groups(&mut c, blueprint).await?, Vec::new(), Some(blueprint.clone()))
                }
                Change::Members { group, changing } => {
                    let g = fc_store::groups::get(&mut c, group).await?.ok_or_else(|| AppError::NotFound(format!("group {group}")))?;
                    let assigned = fc_store::groups::is_assigned(&mut c, group).await?;
                    let n = if assigned { *changing as i64 } else { 0 };
                    let _ = g;
                    return Ok(DryRun { upper_bound: n, exact: Some(n), groups: 0, enrollments: *changing });
                }
            }
        };
        let direct_count: i64 = {
            let mut c = self.acquire().await?;
            match &direct_of {
                Some(b) => sqlx::query_scalar("SELECT count(*) FROM assignments WHERE blueprint_id = $1 AND target_kind = 'enrollment'").bind(b).fetch_one(&mut *c).await?,
                None => 0,
            }
        };
        let upper = {
            let mut c = self.acquire().await?;
            store::reach_upper_bound(&mut c, &groups_in, enrollments.len() as i64 + direct_count).await?
        };
        // The exact count reads every membership row, so it runs in a transaction of its own that may be canceled by its
        // timeout (a canceled statement aborts its transaction).
        let exact = {
            let mut tx = self.begin().await?;
            let n = store::reach_exact(&mut tx, &groups_in, &enrollments, direct_of.as_deref(), DRY_RUN_TIME).await?;
            let _ = tx.rollback().await;
            n
        };
        Ok(DryRun { upper_bound: upper, exact, groups: groups_in.len(), enrollments: enrollments.len() + direct_count as usize })
    }
}

/// The states a blueprint application can be in, as the port names them.
pub const APPLICATION_STATES: &[&str] = &["pending", "applied", "failed", "removing", "not_applicable", "licensing"];

fn check_application_state(state: Option<&str>) -> Result<()> {
    match state {
        Some(s) if !APPLICATION_STATES.contains(&s) => Err(AppError::Unprocessable(format!("state is one of {}", APPLICATION_STATES.join(", ")))),
        _ => Ok(()),
    }
}
