//! Groups: named sets of enrollments, with membership changes that cost one statement however many enrollments move.
//!
//! A group a product computes (a smart group) is kept up to date through the same calls as a hand-kept one: the product
//! evaluates its query over the inventory it owns and pushes the difference. fleetcore does not evaluate queries.

use crate::{App, AppError, Result};
use fc_domain::group::{check_change, check_name, GroupKind};
use fc_domain::rule::Rule;
use fc_domain::{EnrollmentId, Event, EventKind};
use fc_store::groups::{self, GroupRow};
use fc_store::{desired as store, blueprints};
use serde_json::{json, Value};
use uuid::Uuid;

pub use fc_store::groups::GroupRow as Group;

/// What a membership call did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MembershipOutcome {
    /// Enrollments that became members.
    pub added: usize,
    /// Enrollments that were members and are not any more.
    pub removed: usize,
    /// Ids asked to be added that are not enrollments (nothing was done for them).
    pub unknown: Vec<String>,
    /// Ids already members (add) or not members (remove): nothing was done for them.
    pub unchanged: usize,
    /// Enrollments the reconciler will look at again because the group has a blueprint assigned.
    pub reconciling: usize,
}

/// A group id a caller chooses: 1 to 256 characters, no control characters. It is text, so a product's own id fits.
fn check_group_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 256 || id.chars().any(char::is_control) {
        return Err(AppError::Invalid("a group id is 1 to 256 characters with no control characters".into()));
    }
    Ok(())
}

/// A group's rule is kept for the product that computes its membership; it is checked here so a rule that cannot be
/// understood is refused rather than stored and ignored. fleetcore does not evaluate it: membership is pushed.
fn check_group_rule(rule: &Option<Value>) -> Result<()> {
    if let Some(r) = rule {
        Rule::parse(r).map_err(|e| AppError::Unprocessable(e.join("; ")))?;
    }
    Ok(())
}

fn groups_event(kind_of: &str, group: &GroupRow, actor: &str, extra: serde_json::Value) -> Event {
    let mut payload = json!({ "what": kind_of, "group": group.id, "name": group.name, "by": actor });
    if let (Some(p), Some(e)) = (payload.as_object_mut(), extra.as_object()) {
        p.extend(e.clone());
    }
    Event { kind: EventKind::GroupChanged, enrollment_id: EnrollmentId(String::new()), payload, raw: None }
}

impl App {
    pub async fn create_group(&self, name: &str, description: &str, kind: GroupKind, external_ref: &str, actor: &str) -> Result<GroupRow> {
        self.create_group_with_id(None, name, description, kind, external_ref, None, actor).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_group_with_id(&self, id: Option<&str>, name: &str, description: &str, kind: GroupKind, external_ref: &str, rule: Option<Value>, actor: &str) -> Result<GroupRow> {
        let name = check_name(name).map_err(AppError::Invalid)?;
        let id = match id {
            Some(i) => {
                check_group_id(i)?;
                i.to_owned()
            }
            None => Uuid::now_v7().to_string(),
        };
        if kind == GroupKind::Static && !external_ref.is_empty() {
            return Err(AppError::Invalid("external_ref names a computed group in the product that keeps it: a static group has none".into()));
        }
        check_group_rule(&rule)?;
        let mut tx = self.begin().await?;
        let g = groups::create(&mut tx, &id, &name, description, kind, external_ref, rule.as_ref(), actor).await?;
        self.append_event(&mut tx, &groups_event("created", &g, actor, json!({}))).await?;
        tx.commit().await?;
        Ok(g)
    }

    pub async fn get_group(&self, id: &str) -> Result<GroupRow> {
        let mut c = self.acquire().await?;
        groups::get(&mut c, id).await?.ok_or_else(|| AppError::NotFound(format!("group {id}")))
    }

    /// Keyset paging by id: pass the last id of the previous page as `after`.
    pub async fn list_groups(&self, limit: i64, after: Option<&str>, name_prefix: Option<&str>) -> Result<Vec<GroupRow>> {
        let mut c = self.acquire().await?;
        Ok(groups::list(&mut c, crate::rules::clamp_limit(limit, 1001), after, name_prefix.filter(|p| !p.is_empty())).await?)
    }

    pub async fn update_group(&self, id: &str, name: &str, description: &str, external_ref: &str, actor: &str) -> Result<GroupRow> {
        self.update_group_with_rule(id, name, description, external_ref, None, actor).await
    }

    pub async fn update_group_with_rule(&self, id: &str, name: &str, description: &str, external_ref: &str, rule: Option<Value>, actor: &str) -> Result<GroupRow> {
        let name = check_name(name).map_err(AppError::Invalid)?;
        check_group_id(id)?;
        check_group_rule(&rule)?;
        let mut tx = self.begin().await?;
        let current = groups::get_for_update(&mut tx, id).await?.ok_or_else(|| AppError::NotFound(format!("group {id}")))?;
        if current.kind == GroupKind::Static && !external_ref.is_empty() {
            return Err(AppError::Invalid("external_ref names a computed group in the product that keeps it: a static group has none".into()));
        }
        let g = groups::update(&mut tx, id, &name, description, external_ref, rule.as_ref()).await?.ok_or_else(|| AppError::NotFound(format!("group {id}")))?;
        self.append_event(&mut tx, &groups_event("updated", &g, actor, json!({}))).await?;
        tx.commit().await?;
        Ok(g)
    }

    /// Deletes a group. A group a blueprint is assigned to cannot be deleted: take the assignment away first, so what the
    /// blueprint put on its members is taken off them by a reconcile that still knows who they are.
    pub async fn delete_group(&self, id: &str, actor: &str) -> Result<()> {
        let mut tx = self.begin().await?;
        let g = groups::get_for_update(&mut tx, id).await?.ok_or_else(|| AppError::NotFound(format!("group {id}")))?;
        if groups::is_assigned(&mut tx, id).await? {
            return Err(AppError::Conflict(format!("group {:?} has blueprints assigned: unassign them first, so the devices in it are reconciled while they are still members", g.name)));
        }
        groups::delete(&mut tx, id).await?;
        self.append_event(&mut tx, &groups_event("deleted", &g, actor, json!({"members": g.member_count}))).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Adds and removes members in one transaction, in one statement each, whatever their number (at most
    /// [`fc_domain::group::MAX_IDS_PER_CALL`] ids a call). If a blueprint is assigned to the group, the enrollments that
    /// moved are marked to be looked at again; the same transaction, so a crash cannot lose them.
    pub async fn change_group_members(&self, id: &str, add: &[String], remove: &[String], actor: &str) -> Result<MembershipOutcome> {
        let (add, remove) = check_change(add, remove).map_err(AppError::Invalid)?;
        let mut tx = self.begin().await?;
        let g = groups::get_for_update(&mut tx, id).await?.ok_or_else(|| AppError::NotFound(format!("group {id}")))?;
        let added = groups::add_members(&mut tx, id, &add).await?;
        let removed = groups::remove_members(&mut tx, id, &remove).await?;
        let mut moved: Vec<String> = added.added.iter().chain(removed.iter()).cloned().collect();
        moved.sort();
        let mut reconciling = 0;
        if !moved.is_empty() && groups::is_assigned(&mut tx, id).await? {
            reconciling = store::mark_dirty(&mut tx, &moved).await? as usize;
        }
        let out = MembershipOutcome {
            added: added.added.len(),
            removed: removed.len(),
            unchanged: add.len() - added.added.len() - added.unknown.len() + (remove.len() - removed.len()),
            unknown: added.unknown,
            reconciling,
        };
        if out.added + out.removed > 0 {
            self.append_event(&mut tx, &groups_event("members_changed", &g, actor, json!({"added": out.added, "removed": out.removed, "reconciling": out.reconciling}))).await?;
        }
        tx.commit().await?;
        if reconciling > 0 {
            self.inner.reconcile_wake.notify_waiters();
        }
        Ok(out)
    }

    /// Keyset paging over a group's members by enrollment id.
    pub async fn list_group_members(&self, id: &str, after: Option<&str>, limit: i64) -> Result<Vec<String>> {
        let mut c = self.acquire().await?;
        if groups::get(&mut c, id).await?.is_none() {
            return Err(AppError::NotFound(format!("group {id}")));
        }
        Ok(groups::list_members(&mut c, id, after.filter(|a| !a.is_empty()), crate::rules::clamp_limit(limit, 1001)).await?)
    }

    pub async fn groups_of_enrollment(&self, enrollment: &EnrollmentId) -> Result<Vec<GroupRow>> {
        let mut c = self.acquire().await?;
        Ok(groups::groups_of(&mut c, enrollment.as_str()).await?)
    }

    /// The blueprints assigned to a group.
    pub async fn blueprints_of_group(&self, id: &str) -> Result<Vec<String>> {
        let mut c = self.acquire().await?;
        Ok(blueprints::assigned_to_group(&mut c, id).await?)
    }
}
