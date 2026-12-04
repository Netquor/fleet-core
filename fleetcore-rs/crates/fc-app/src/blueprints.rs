//! Blueprints and their assignments. Every change that can alter what some device should have commits, in the same
//! transaction, a reconcile job (or the dirty marks) that says what to look at; the reconciler does the rest (see
//! `desired.rs`).

use crate::desired::Target;
use crate::{App, AppError, Result};
use fc_domain::blueprint::{Blueprint, Item};
use fc_domain::{EnrollmentId, Event, EventKind};
use fc_store::blueprints::{self as store, BlueprintRow};
use fc_store::{desired, groups};
use serde_json::json;
use std::time::Duration;
use uuid::Uuid;

pub use fc_store::blueprints::{Assignment, BlueprintRow as BlueprintInfo};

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
}

impl BlueprintDraft {
    fn into_blueprint(self, id: &str) -> Blueprint {
        Blueprint { id: id.to_owned(), name: self.name.trim().to_owned(), description: self.description, enabled: self.enabled, priority: self.priority, items: self.items, status_items: self.status_items, keep_on_leave: self.keep_on_leave, revision: 1, rollout_at: 0 }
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

const DRY_RUN_TIME: Duration = Duration::from_secs(5);

fn blueprint_event(what: &str, b: &Blueprint, actor: &str, extra: serde_json::Value) -> Event {
    let mut payload = json!({ "what": what, "blueprint": b.id, "name": b.name, "revision": b.revision, "enabled": b.enabled, "by": actor });
    if let (Some(p), Some(e)) = (payload.as_object_mut(), extra.as_object()) {
        p.extend(e.clone());
    }
    Event { kind: EventKind::BlueprintChanged, enrollment_id: EnrollmentId(String::new()), payload, raw: None }
}

/// Whether the change from `old` to `new` can change what any device should have: names and descriptions cannot.
fn alters_devices(old: &Blueprint, new: &Blueprint) -> bool {
    old.items != new.items || old.enabled != new.enabled || old.priority != new.priority || old.status_items != new.status_items || old.keep_on_leave != new.keep_on_leave
}

impl App {
    fn check_blueprint(&self, b: &Blueprint) -> Result<()> {
        let view = self.catalog_view();
        let problems = b.problems(&view.schemas);
        if problems.is_empty() {
            Ok(())
        } else {
            Err(AppError::Invalid(format!("the blueprint is not valid: {}", problems.join("; "))))
        }
    }

    pub async fn create_blueprint(&self, draft: BlueprintDraft, actor: &str) -> Result<BlueprintRow> {
        self.ensure_catalog().await?;
        let b = draft.into_blueprint(&Uuid::now_v7().to_string());
        self.check_blueprint(&b)?;
        let mut tx = self.begin().await?;
        let row = store::create(&mut tx, &b, actor).await?;
        self.append_event(&mut tx, &blueprint_event("created", &row.blueprint, actor, json!({"items": row.blueprint.items.len()}))).await?;
        tx.commit().await?;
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
    /// blueprint is assigned to, in this transaction.
    pub async fn update_blueprint(&self, id: &str, draft: BlueprintDraft, expect_revision: Option<i64>, actor: &str) -> Result<(BlueprintRow, Option<i64>)> {
        self.ensure_catalog().await?;
        let b = draft.into_blueprint(id);
        self.check_blueprint(&b)?;
        let mut tx = self.begin().await?;
        let old = store::get_for_update(&mut tx, id).await?.ok_or_else(|| AppError::NotFound(format!("blueprint {id}")))?;
        let row = store::update(&mut tx, &b, expect_revision, actor).await?.ok_or_else(|| AppError::NotFound(format!("blueprint {id}")))?;
        let mut job = None;
        if alters_devices(&old.blueprint, &row.blueprint) {
            let targets = self.blueprint_targets(&mut tx, id).await?;
            let has_targets = targets.len() > 1 || store::list_assignments(&mut tx, id, None, 1).await?.len() == 1;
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
    /// a job covers its groups, and its directly assigned enrollments are marked, in this transaction, before the
    /// assignments go.
    pub async fn delete_blueprint(&self, id: &str, actor: &str) -> Result<Option<i64>> {
        let mut tx = self.begin().await?;
        let old = store::get_for_update(&mut tx, id).await?.ok_or_else(|| AppError::NotFound(format!("blueprint {id}")))?;
        let groups_in = store::assigned_groups(&mut tx, id).await?;
        desired::mark_dirty_from_assignments(&mut tx, id).await?;
        let job = if groups_in.is_empty() {
            None
        } else {
            let targets: Vec<Target> = groups_in.into_iter().map(|id| Target::Group { id }).collect();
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
