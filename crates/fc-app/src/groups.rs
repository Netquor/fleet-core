//! Groups: named sets of enrollments, with membership changes that cost one statement however many enrollments move.
//!
//! A static group is kept by hand. A computed group is kept by a product, which evaluates its query and pushes the
//! difference through the same calls. A dynamic group's rule is evaluated by fleetcore over the facts it holds (see
//! `fc_domain::rule`), when a device's facts change and when the rule does.

use crate::desired::Target;
use crate::{App, AppError, Result};
use fc_domain::group::{check_change, check_name, GroupKind};
use fc_domain::rule::{Facts as RuleFacts, Rule};
use fc_domain::{EnrollmentId, Event, EventKind};
use fc_store::groups::{self, GroupRow};
use fc_store::{desired as store, blueprints};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use tokio::sync::watch;
use uuid::Uuid;

/// The most passes one batch makes so a rule that references a group whose membership also moved settles. Rules nest at
/// most eight deep, so a chain longer than this cannot come from a rule the write-time check accepted.
const MAX_RULE_PASSES: usize = 8;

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
        if kind == GroupKind::Dynamic {
            if !external_ref.is_empty() {
                return Err(AppError::Invalid("a dynamic group is computed by fleetcore from its rule: it has no external_ref".into()));
            }
            if rule.is_none() {
                return Err(AppError::Invalid("a dynamic group needs a rule".into()));
            }
        }
        check_group_rule(&rule)?;
        let mut tx = self.begin().await?;
        let g = groups::create(&mut tx, &id, &name, description, kind, external_ref, rule.as_ref(), actor).await?;
        self.append_event(&mut tx, &groups_event("created", &g, actor, json!({}))).await?;
        if g.kind == GroupKind::Dynamic {
            // The first membership is worked out for every device once this commits.
            self.create_job(&mut tx, &format!("the rule of dynamic group {:?} was defined", g.name), actor, &[Target::GroupRules], false).await?;
        }
        tx.commit().await?;
        if g.kind == GroupKind::Dynamic {
            self.inner.reconcile_wake.notify_waiters();
        }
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
        if current.kind == GroupKind::Dynamic {
            if !external_ref.is_empty() {
                return Err(AppError::Invalid("a dynamic group is computed by fleetcore from its rule: it has no external_ref".into()));
            }
            if rule.is_none() {
                return Err(AppError::Invalid("a dynamic group needs a rule".into()));
            }
        }
        let g = groups::update(&mut tx, id, &name, description, external_ref, rule.as_ref()).await?.ok_or_else(|| AppError::NotFound(format!("group {id}")))?;
        self.append_event(&mut tx, &groups_event("updated", &g, actor, json!({}))).await?;
        if g.kind == GroupKind::Dynamic {
            self.create_job(&mut tx, &format!("the rule of dynamic group {:?} changed", g.name), actor, &[Target::GroupRules], false).await?;
        }
        tx.commit().await?;
        if g.kind == GroupKind::Dynamic {
            self.inner.reconcile_wake.notify_waiters();
        }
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
        // A dynamic group's rule may name the deleted group: work every rule out again.
        let any_dynamic = groups::any_dynamic(&mut tx).await?;
        if any_dynamic {
            self.create_job(&mut tx, &format!("group {:?} was deleted", g.name), actor, &[Target::GroupRules], false).await?;
        }
        tx.commit().await?;
        if any_dynamic {
            self.inner.reconcile_wake.notify_waiters();
        }
        Ok(())
    }

    /// Adds and removes members in one transaction, in one statement each, whatever their number (at most
    /// [`fc_domain::group::MAX_IDS_PER_CALL`] ids a call). If a blueprint is assigned to the group, the enrollments that
    /// moved are marked to be looked at again; the same transaction, so a crash cannot lose them.
    pub async fn change_group_members(&self, id: &str, add: &[String], remove: &[String], actor: &str) -> Result<MembershipOutcome> {
        let (add, remove) = check_change(add, remove).map_err(AppError::Invalid)?;
        let mut tx = self.begin().await?;
        let g = groups::get_for_update(&mut tx, id).await?.ok_or_else(|| AppError::NotFound(format!("group {id}")))?;
        if g.kind == GroupKind::Dynamic {
            return Err(AppError::Conflict(format!("group {:?} is dynamic: its members follow its rule; change the rule instead", g.name)));
        }
        let added = groups::add_members(&mut tx, id, &add).await?;
        let removed = groups::remove_members(&mut tx, id, &remove).await?;
        let mut moved: Vec<String> = added.added.iter().chain(removed.iter()).cloned().collect();
        moved.sort();
        let mut reconciling = 0;
        if !moved.is_empty() {
            // A dynamic group's rule may name this group: work those rules out again for the devices that moved.
            if groups::any_dynamic(&mut tx).await? {
                groups::mark_recompute(&mut tx, &moved).await?;
            }
            if groups::is_assigned(&mut tx, id).await? {
                reconciling = store::mark_dirty(&mut tx, &moved).await? as usize;
            }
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

    /// Works out the dynamic groups' membership for these device channels, inside the caller's transaction, and marks the
    /// devices whose membership moved to be reconciled. A rule may name another group whose membership also moved, so the
    /// pass repeats until nothing moves (bounded by [`MAX_RULE_PASSES`]). Returns what it did.
    pub(crate) async fn recompute_groups_for(&self, tx: &mut sqlx::PgConnection, ids: &[String]) -> Result<GroupRecomputeOutcome> {
        let mut out = GroupRecomputeOutcome { looked_at: ids.len(), ..Default::default() };
        if ids.is_empty() {
            return Ok(out);
        }
        let dynamic = groups::dynamic(tx).await?;
        if dynamic.is_empty() {
            return Ok(out);
        }
        // A rule that cannot be read now (a grammar change, or a row written by hand) matches nobody and is skipped rather
        // than failing every batch.
        let mut names: BTreeMap<String, String> = BTreeMap::new();
        let mut rules: Vec<(String, Rule)> = Vec::new();
        for g in dynamic {
            match Rule::parse(&g.rule) {
                Ok(Some(rule)) => {
                    names.insert(g.id.clone(), g.name);
                    rules.push((g.id, rule));
                }
                Ok(None) | Err(_) => tracing::warn!(group = %g.id, "a dynamic group's rule is not readable; skipping it"),
            }
        }
        if rules.is_empty() {
            return Ok(out);
        }
        let mut changed: BTreeSet<String> = BTreeSet::new();
        let mut per_group: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        for _ in 0..MAX_RULE_PASSES {
            let facts = groups::facts_for(tx, ids).await?;
            let mut adds: BTreeMap<&str, Vec<String>> = BTreeMap::new();
            let mut removes: BTreeMap<&str, Vec<String>> = BTreeMap::new();
            for f in &facts {
                let current: std::collections::HashSet<&str> = f.groups.iter().map(String::as_str).collect();
                let rf = RuleFacts {
                    platform: f.platform.as_deref(),
                    model: f.model.as_deref(),
                    serial: f.serial.as_deref(),
                    name: Some(f.name.as_str()).filter(|n| !n.is_empty()),
                    enroll_type: &f.kind,
                    os_version: f.os_version.as_deref(),
                    groups: &f.groups,
                };
                for (gid, rule) in &rules {
                    let want = rule.matches(&rf);
                    let has = current.contains(gid.as_str());
                    if want && !has {
                        adds.entry(gid.as_str()).or_default().push(f.id.clone());
                    } else if !want && has {
                        removes.entry(gid.as_str()).or_default().push(f.id.clone());
                    }
                }
            }
            if adds.is_empty() && removes.is_empty() {
                break;
            }
            for (gid, list) in adds {
                let a = groups::add_members(tx, gid, &list).await?;
                out.added += a.added.len();
                changed.extend(a.added.iter().cloned());
                let e = per_group.entry(gid.to_owned()).or_default();
                e.0 += a.added.len();
            }
            for (gid, list) in removes {
                let r = groups::remove_members(tx, gid, &list).await?;
                out.removed += r.len();
                changed.extend(r.iter().cloned());
                let e = per_group.entry(gid.to_owned()).or_default();
                e.1 += r.len();
            }
        }
        out.changed_devices = changed.len();
        if changed.is_empty() {
            return Ok(out);
        }
        let moved: Vec<String> = changed.into_iter().collect();
        store::mark_dirty(tx, &moved).await?;
        let events: Vec<Event> = per_group
            .into_iter()
            .filter(|(_, (a, r))| a + r > 0)
            .map(|(gid, (added, removed))| Event {
                kind: EventKind::GroupChanged,
                enrollment_id: EnrollmentId(String::new()),
                payload: json!({
                    "what": "computed",
                    "group": gid,
                    "name": names.get(&gid).cloned().unwrap_or_default(),
                    "added": added,
                    "removed": removed,
                    "by": "fleetcore",
                }),
                raw: None,
            })
            .collect();
        self.append_events(tx, &events).await?;
        Ok(out)
    }

    /// One batch of enrollments whose dynamic-group membership has to be worked out again. `None` when none wait.
    pub async fn group_recompute_round(&self) -> Result<Option<GroupRecomputeOutcome>> {
        let s = self.inner.settings.load();
        let batch = s.get_i64("desired.reconcile_batch").unwrap_or(2000).clamp(10, 10_000);
        let lease = Duration::from_secs(s.get_i64("desired.lease_seconds").unwrap_or(60).max(5) as u64);
        drop(s);
        let claimed = {
            let mut c = self.acquire().await?;
            groups::claim_recompute(&mut c, batch, lease).await?
        };
        if claimed.is_empty() {
            return Ok(None);
        }
        let mut tx = self.begin().await?;
        let out = self.recompute_groups_for(&mut tx, &claimed).await?;
        groups::finish_recompute(&mut tx, &claimed).await?;
        tx.commit().await?;
        if out.changed_devices > 0 {
            self.inner.reconcile_wake.notify_waiters();
        }
        Ok(Some(out))
    }

    /// Runs dynamic-group recomputes until nothing waits. For tests and tools that do not run the workers.
    pub async fn groups_until_idle(&self) -> Result<GroupRecomputeOutcome> {
        let mut total = GroupRecomputeOutcome::default();
        while let Some(o) = self.group_recompute_round().await? {
            total.looked_at += o.looked_at;
            total.added += o.added;
            total.removed += o.removed;
            total.changed_devices += o.changed_devices;
        }
        Ok(total)
    }
}

/// What one dynamic-group recompute did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GroupRecomputeOutcome {
    pub looked_at: usize,
    pub added: usize,
    pub removed: usize,
    /// Devices whose membership moved (and that were marked for a reconcile).
    pub changed_devices: usize,
}

/// The worker: one batch at a time, and it sleeps only when there is nothing to do.
pub(crate) async fn group_recompute_loop(app: App, mut rx: watch::Receiver<bool>) {
    loop {
        let did = match app.group_recompute_round().await {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(e) => {
                tracing::warn!(error = %e, "a dynamic-group recompute failed");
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
