//! The desired-state services: groups, blueprints, the reconciler, compliance and the catalogs.

use super::convert::{connect_err, decode_token, encode_token, page_limit, split_page, ts_opt};
use super::settings::actor;
use crate::Shared;
use fc_api::connectrpc::error::ConnectError;
use fc_api::connectrpc::{RequestContext, Response, ServiceRequest, ServiceResult};
use fc_api::v1 as pb;
use fc_app::{BlueprintDraft, BlueprintInfo, Change, Group, ReconcileJob};
use fc_domain::applicability::Override;
use fc_domain::blueprint::{Item, ItemSpec};
use fc_domain::compliance::Compliance;
use fc_domain::group::GroupKind;
use fc_domain::platform::Platform;
use fc_domain::EnrollmentId;
use std::sync::Arc;

fn need(v: &str, what: &str) -> Result<(), ConnectError> {
    if v.is_empty() {
        Err(ConnectError::invalid_argument(format!("{what} is required")))
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Groups
// ---------------------------------------------------------------------------------------------------------------

pub(crate) struct Groups(pub Arc<Shared>);

fn group(g: &Group) -> pb::Group {
    pb::Group {
        id: g.id.clone(),
        name: g.name.clone(),
        description: g.description.clone(),
        kind: match g.kind {
            GroupKind::Static => pb::GroupKind::GROUP_KIND_STATIC,
            GroupKind::Computed => pb::GroupKind::GROUP_KIND_COMPUTED,
        }
        .into(),
        external_ref: g.external_ref.clone(),
        member_count: g.member_count,
        created_at: ts_opt(Some(g.created_at)),
        created_by: g.created_by.clone(),
        updated_at: ts_opt(Some(g.updated_at)),
        ..Default::default()
    }
}

#[allow(refining_impl_trait)]
impl pb::GroupService for Groups {
    async fn create(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::CreateGroupRequest>) -> ServiceResult<pb::Group> {
        let req = request.to_owned_message();
        let kind = match req.kind.as_known() {
            Some(pb::GroupKind::GROUP_KIND_COMPUTED) => GroupKind::Computed,
            Some(pb::GroupKind::GROUP_KIND_STATIC) | Some(pb::GroupKind::GROUP_KIND_UNSPECIFIED) => GroupKind::Static,
            None => return Err(ConnectError::invalid_argument("kind is not one this API knows")),
        };
        let g = self.0.app.create_group(&req.name, &req.description, kind, &req.external_ref, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(group(&g))
    }

    async fn get(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::GetGroupRequest>) -> ServiceResult<pb::Group> {
        need(request.id, "id")?;
        Response::ok(group(&self.0.app.get_group(request.id).await.map_err(connect_err)?))
    }

    async fn list(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::ListGroupsRequest>) -> ServiceResult<pb::ListGroupsResponse> {
        let req = request.to_owned_message();
        let after = decode_token(&req.page_token)?;
        let limit = page_limit(req.limit);
        let rows = self.0.app.list_groups(limit + 1, after.as_deref(), Some(req.name_prefix.as_str())).await.map_err(connect_err)?;
        let (rows, more) = split_page(rows, limit);
        let next = if more { rows.last().map(|r| encode_token(&r.id)) } else { None };
        Response::ok(pb::ListGroupsResponse { groups: rows.iter().map(group).collect(), next_page_token: next.unwrap_or_default(), ..Default::default() })
    }

    async fn update(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::UpdateGroupRequest>) -> ServiceResult<pb::Group> {
        need(request.id, "id")?;
        let g = self.0.app.update_group(request.id, request.name, request.description, request.external_ref, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(group(&g))
    }

    async fn delete(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::DeleteGroupRequest>) -> ServiceResult<pb::DeleteGroupResponse> {
        need(request.id, "id")?;
        self.0.app.delete_group(request.id, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(pb::DeleteGroupResponse::default())
    }

    async fn change_members(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::ChangeGroupMembersRequest>) -> ServiceResult<pb::ChangeGroupMembersResponse> {
        let req = request.to_owned_message();
        need(&req.id, "id")?;
        let o = self.0.app.change_group_members(&req.id, &req.add_enrollment_ids, &req.remove_enrollment_ids, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(pb::ChangeGroupMembersResponse { added: o.added as u32, removed: o.removed as u32, unknown_ids: o.unknown, unchanged: o.unchanged as u32, reconciling: o.reconciling as u32, ..Default::default() })
    }

    async fn list_members(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::ListGroupMembersRequest>) -> ServiceResult<pb::ListGroupMembersResponse> {
        let req = request.to_owned_message();
        need(&req.id, "id")?;
        let after = decode_token(&req.page_token)?;
        let limit = page_limit(req.limit);
        let rows = self.0.app.list_group_members(&req.id, after.as_deref(), limit + 1).await.map_err(connect_err)?;
        let (rows, more) = split_page(rows, limit);
        let next = if more { rows.last().map(|r| encode_token(r)) } else { None };
        Response::ok(pb::ListGroupMembersResponse { enrollment_ids: rows, next_page_token: next.unwrap_or_default(), ..Default::default() })
    }

    async fn groups_of(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::GroupsOfEnrollmentRequest>) -> ServiceResult<pb::GroupsOfEnrollmentResponse> {
        need(request.enrollment_id, "enrollment_id")?;
        let gs = self.0.app.groups_of_enrollment(&EnrollmentId(request.enrollment_id.to_owned())).await.map_err(connect_err)?;
        Response::ok(pb::GroupsOfEnrollmentResponse { groups: gs.iter().map(group).collect(), ..Default::default() })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Blueprints
// ---------------------------------------------------------------------------------------------------------------

pub(crate) struct Blueprints(pub Arc<Shared>);

fn item_to_pb(i: &Item) -> pb::BlueprintItem {
    let mut out = pb::BlueprintItem { id: i.id.clone(), name: i.name.clone(), hash: i.hash(), ..Default::default() };
    match &i.spec {
        ItemSpec::Declaration { declaration_type, payload, no_activation, predicate } => {
            out.kind = pb::BlueprintItemKind::BLUEPRINT_ITEM_KIND_DECLARATION.into();
            out.declaration_type = declaration_type.clone();
            out.payload_json = payload.to_string();
            out.no_activation = *no_activation;
            out.predicate = predicate.clone().unwrap_or_default();
        }
        ItemSpec::Asset { declaration_type, payload } => {
            out.kind = pb::BlueprintItemKind::BLUEPRINT_ITEM_KIND_ASSET.into();
            out.declaration_type = declaration_type.clone();
            out.payload_json = payload.to_string();
        }
        ItemSpec::Profile { identifier, profile } => {
            out.kind = pb::BlueprintItemKind::BLUEPRINT_ITEM_KIND_PROFILE.into();
            out.profile_identifier = identifier.clone();
            out.profile = fc_apple::encode_xml(profile).unwrap_or_default();
        }
        ItemSpec::OsUpdate { target, deadline_days, deadline_hour, details_url } => {
            out.kind = pb::BlueprintItemKind::BLUEPRINT_ITEM_KIND_OS_UPDATE.into();
            out.target = target.clone();
            out.deadline_days = *deadline_days;
            out.deadline_hour = u32::from(*deadline_hour);
            out.details_url = details_url.clone().unwrap_or_default();
        }
        ItemSpec::Command { request_type, params } => {
            out.kind = pb::BlueprintItemKind::BLUEPRINT_ITEM_KIND_COMMAND.into();
            out.request_type = request_type.clone();
            out.params_json = params.to_string();
        }
        ItemSpec::App { adam_id, token, bundle_id, configuration, attributes, remove_on_unenroll, prevent_backup } => {
            out.kind = pb::BlueprintItemKind::BLUEPRINT_ITEM_KIND_APP.into();
            out.adam_id = adam_id.clone();
            out.app_token = token.clone();
            out.bundle_id = bundle_id.clone();
            out.configuration_json = if configuration.is_null() { String::new() } else { configuration.to_string() };
            out.attributes_json = if attributes.is_null() { String::new() } else { attributes.to_string() };
            out.remove_on_unenroll = *remove_on_unenroll;
            out.prevent_backup = *prevent_backup;
        }
    }
    out
}

fn json_of(text: &str, what: &str, id: &str) -> Result<serde_json::Value, ConnectError> {
    if text.trim().is_empty() {
        return Ok(serde_json::Value::Null);
    }
    serde_json::from_str(text).map_err(|e| ConnectError::invalid_argument(format!("item {id}: {what} is not valid JSON: {e}")))
}

fn item_from_pb(i: pb::BlueprintItem) -> Result<Item, ConnectError> {
    let spec = match i.kind.as_known() {
        Some(pb::BlueprintItemKind::BLUEPRINT_ITEM_KIND_DECLARATION) => {
            let payload = json_of(&i.payload_json, "payload_json", &i.id)?;
            ItemSpec::Declaration { declaration_type: i.declaration_type, payload: if payload.is_null() { serde_json::json!({}) } else { payload }, no_activation: i.no_activation, predicate: Some(i.predicate).filter(|p| !p.is_empty()) }
        }
        Some(pb::BlueprintItemKind::BLUEPRINT_ITEM_KIND_ASSET) => {
            let payload = json_of(&i.payload_json, "payload_json", &i.id)?;
            ItemSpec::Asset { declaration_type: i.declaration_type, payload: if payload.is_null() { serde_json::json!({}) } else { payload } }
        }
        Some(pb::BlueprintItemKind::BLUEPRINT_ITEM_KIND_PROFILE) => {
            let tree = fc_apple::decode_tree(&i.profile).map_err(|e| ConnectError::invalid_argument(format!("item {}: the profile is not a property list: {e}", i.id)))?;
            let identifier = fc_domain::applicability::profile_identifier(&tree).unwrap_or_default().to_owned();
            ItemSpec::Profile { identifier, profile: tree }
        }
        Some(pb::BlueprintItemKind::BLUEPRINT_ITEM_KIND_OS_UPDATE) => ItemSpec::OsUpdate {
            target: if i.target.is_empty() { "latest-in-major".into() } else { i.target },
            deadline_days: if i.deadline_days == 0 { 7 } else { i.deadline_days },
            deadline_hour: u8::try_from(if i.deadline_hour == 0 && i.deadline_days == 0 { 17 } else { i.deadline_hour }).map_err(|_| ConnectError::invalid_argument(format!("item {}: deadline_hour is 0 to 23", i.id)))?,
            details_url: Some(i.details_url).filter(|u| !u.is_empty()),
        },
        Some(pb::BlueprintItemKind::BLUEPRINT_ITEM_KIND_COMMAND) => ItemSpec::Command { request_type: i.request_type, params: json_of(&i.params_json, "params_json", &i.id)? },
        Some(pb::BlueprintItemKind::BLUEPRINT_ITEM_KIND_APP) => ItemSpec::App {
            configuration: json_of(&i.configuration_json, "configuration_json", &i.id)?,
            attributes: json_of(&i.attributes_json, "attributes_json", &i.id)?,
            adam_id: i.adam_id,
            token: i.app_token,
            bundle_id: i.bundle_id,
            remove_on_unenroll: i.remove_on_unenroll,
            prevent_backup: i.prevent_backup,
        },
        _ => return Err(ConnectError::invalid_argument(format!("item {}: kind is required", i.id))),
    };
    Ok(Item { id: i.id, name: i.name, spec })
}

fn blueprint(b: &BlueprintInfo) -> pb::Blueprint {
    let bp = &b.blueprint;
    pb::Blueprint {
        id: bp.id.clone(),
        name: bp.name.clone(),
        description: bp.description.clone(),
        enabled: bp.enabled,
        priority: bp.priority,
        items: bp.items.iter().map(item_to_pb).collect(),
        status_items: bp.status_items.clone(),
        keep_on_leave: bp.keep_on_leave,
        revision: bp.revision,
        rollout_at: ts_opt(time::OffsetDateTime::from_unix_timestamp(bp.rollout_at).ok()),
        created_at: ts_opt(Some(b.created_at)),
        created_by: b.created_by.clone(),
        updated_at: ts_opt(Some(b.updated_at)),
        updated_by: b.updated_by.clone(),
        ..Default::default()
    }
}

fn draft(name: String, description: String, enabled: bool, priority: i32, items: Vec<pb::BlueprintItem>, status_items: Vec<String>, keep_on_leave: bool) -> Result<BlueprintDraft, ConnectError> {
    Ok(BlueprintDraft { name, description, enabled, priority, items: items.into_iter().map(item_from_pb).collect::<Result<_, _>>()?, status_items, keep_on_leave })
}

fn assignment(a: &fc_app::Assignment) -> pb::Assignment {
    pb::Assignment { blueprint_id: a.blueprint_id.clone(), target_kind: a.target_kind.clone(), target_id: a.target_id.clone(), created_at: ts_opt(Some(a.created_at)), created_by: a.created_by.clone(), ..Default::default() }
}

#[allow(refining_impl_trait)]
impl pb::BlueprintService for Blueprints {
    async fn create(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::CreateBlueprintRequest>) -> ServiceResult<pb::Blueprint> {
        let r = request.to_owned_message();
        let d = draft(r.name, r.description, r.enabled, r.priority, r.items, r.status_items, r.keep_on_leave)?;
        let b = self.0.app.create_blueprint(d, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(blueprint(&b))
    }

    async fn get(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::GetBlueprintRequest>) -> ServiceResult<pb::Blueprint> {
        need(request.id, "id")?;
        Response::ok(blueprint(&self.0.app.get_blueprint(request.id).await.map_err(connect_err)?))
    }

    async fn list(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::ListBlueprintsRequest>) -> ServiceResult<pb::ListBlueprintsResponse> {
        let req = request.to_owned_message();
        let after = decode_token(&req.page_token)?;
        let limit = page_limit(req.limit);
        let rows = self.0.app.list_blueprints(limit + 1, after.as_deref()).await.map_err(connect_err)?;
        let (rows, more) = split_page(rows, limit);
        let next = if more { rows.last().map(|r| encode_token(&r.blueprint.id)) } else { None };
        Response::ok(pb::ListBlueprintsResponse { blueprints: rows.iter().map(blueprint).collect(), next_page_token: next.unwrap_or_default(), ..Default::default() })
    }

    async fn update(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::UpdateBlueprintRequest>) -> ServiceResult<pb::UpdateBlueprintResponse> {
        let r = request.to_owned_message();
        need(&r.id, "id")?;
        let d = draft(r.name, r.description, r.enabled, r.priority, r.items, r.status_items, r.keep_on_leave)?;
        let (b, job) = self.0.app.update_blueprint(&r.id, d, (r.expected_revision > 0).then_some(r.expected_revision), &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(pb::UpdateBlueprintResponse { blueprint: blueprint(&b).into(), reconcile_job_id: job.unwrap_or(0), ..Default::default() })
    }

    async fn delete(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::DeleteBlueprintRequest>) -> ServiceResult<pb::DeleteBlueprintResponse> {
        need(request.id, "id")?;
        let job = self.0.app.delete_blueprint(request.id, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(pb::DeleteBlueprintResponse { reconcile_job_id: job.unwrap_or(0), ..Default::default() })
    }

    async fn assign(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::AssignBlueprintRequest>) -> ServiceResult<pb::AssignBlueprintResponse> {
        let r = request.to_owned_message();
        need(&r.blueprint_id, "blueprint_id")?;
        let o = self.0.app.assign_blueprint(&r.blueprint_id, &r.group_ids, &r.enrollment_ids, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(pb::AssignBlueprintResponse { groups: o.groups as u32, enrollments: o.enrollments as u32, unchanged: o.unchanged as u32, reconcile_job_id: o.job.unwrap_or(0), ..Default::default() })
    }

    async fn unassign(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::AssignBlueprintRequest>) -> ServiceResult<pb::AssignBlueprintResponse> {
        let r = request.to_owned_message();
        need(&r.blueprint_id, "blueprint_id")?;
        let o = self.0.app.unassign_blueprint(&r.blueprint_id, &r.group_ids, &r.enrollment_ids, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(pb::AssignBlueprintResponse { groups: o.groups as u32, enrollments: o.enrollments as u32, unchanged: o.unchanged as u32, reconcile_job_id: o.job.unwrap_or(0), ..Default::default() })
    }

    async fn list_assignments(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::ListAssignmentsRequest>) -> ServiceResult<pb::ListAssignmentsResponse> {
        let req = request.to_owned_message();
        need(&req.blueprint_id, "blueprint_id")?;
        let after = decode_token(&req.page_token)?;
        let after = after.as_deref().and_then(|a| a.split_once('\u{1f}'));
        let limit = page_limit(req.limit);
        let rows = self.0.app.list_assignments(&req.blueprint_id, after, limit + 1).await.map_err(connect_err)?;
        let (rows, more) = split_page(rows, limit);
        let next = if more { rows.last().map(|r| encode_token(&format!("{}\u{1f}{}", r.target_kind, r.target_id))) } else { None };
        Response::ok(pb::ListAssignmentsResponse { assignments: rows.iter().map(assignment).collect(), next_page_token: next.unwrap_or_default(), ..Default::default() })
    }

    async fn dry_run(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::DryRunRequest>) -> ServiceResult<pb::DryRunResponse> {
        let r = request.to_owned_message();
        let change = match r.kind.as_known() {
            Some(pb::DryRunKind::DRY_RUN_KIND_ASSIGN) => Change::Assign { blueprint: r.blueprint_id, groups: r.group_ids, enrollments: r.enrollment_ids },
            Some(pb::DryRunKind::DRY_RUN_KIND_UNASSIGN) => Change::Unassign { blueprint: r.blueprint_id, groups: r.group_ids, enrollments: r.enrollment_ids },
            Some(pb::DryRunKind::DRY_RUN_KIND_EDIT) => Change::Edit { blueprint: r.blueprint_id },
            Some(pb::DryRunKind::DRY_RUN_KIND_MEMBERS) => Change::Members { group: r.group_id, changing: r.members_changing as usize },
            _ => return Err(ConnectError::invalid_argument("kind is required")),
        };
        let d = self.0.app.dry_run(&change).await.map_err(connect_err)?;
        Response::ok(pb::DryRunResponse { upper_bound: d.upper_bound, exact_known: d.exact.is_some(), exact: d.exact.unwrap_or(0), groups: d.groups as u32, enrollments: d.enrollments as u32, ..Default::default() })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The reconciler
// ---------------------------------------------------------------------------------------------------------------

pub(crate) struct Reconcile(pub Arc<Shared>);

fn job(j: &ReconcileJob) -> pb::ReconcileJob {
    pb::ReconcileJob {
        id: j.id,
        reason: j.reason.clone(),
        requested_by: j.requested_by.clone(),
        state: j.state.clone(),
        targets_json: j.targets.to_string(),
        retry_failed: j.retry_failed,
        estimate: j.estimate.unwrap_or(0),
        estimate_known: j.estimate.is_some(),
        processed: j.processed,
        changed: j.changed,
        commands: j.commands,
        batches: j.batches,
        holder: j.holder.clone().unwrap_or_default(),
        error: j.error.clone(),
        created_at: ts_opt(Some(j.created_at)),
        started_at: ts_opt(j.started_at),
        finished_at: ts_opt(j.finished_at),
        ..Default::default()
    }
}

#[allow(refining_impl_trait)]
impl pb::ReconcileService for Reconcile {
    async fn list_jobs(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::ListReconcileJobsRequest>) -> ServiceResult<pb::ListReconcileJobsResponse> {
        let req = request.to_owned_message();
        let before = match decode_token(&req.page_token)? {
            Some(t) => Some(t.parse::<i64>().map_err(|_| ConnectError::invalid_argument("page_token is not valid"))?),
            None => None,
        };
        let limit = page_limit(req.limit);
        let rows = self.0.app.list_reconcile_jobs(limit + 1, before, req.open_only).await.map_err(connect_err)?;
        let (rows, more) = split_page(rows, limit);
        let next = if more { rows.last().map(|r| encode_token(&r.id.to_string())) } else { None };
        Response::ok(pb::ListReconcileJobsResponse { jobs: rows.iter().map(job).collect(), next_page_token: next.unwrap_or_default(), ..Default::default() })
    }

    async fn get_job(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::GetReconcileJobRequest>) -> ServiceResult<pb::ReconcileJob> {
        Response::ok(job(&self.0.app.reconcile_job(request.id).await.map_err(connect_err)?))
    }

    async fn status(&self, _ctx: RequestContext, _request: ServiceRequest<'_, pb::ReconcileStatusRequest>) -> ServiceResult<pb::ReconcileStatusResponse> {
        let s = self.0.app.reconcile_status().await.map_err(connect_err)?;
        Response::ok(pb::ReconcileStatusResponse { jobs_queued: s.jobs_queued, jobs_running: s.jobs_running, oldest_queued_seconds: s.oldest_queued_seconds.unwrap_or(0.0), dirty: s.dirty, ..Default::default() })
    }

    async fn reconcile_blueprint(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::ReconcileBlueprintRequest>) -> ServiceResult<pb::ReconcileJob> {
        need(request.blueprint_id, "blueprint_id")?;
        let j = self.0.app.reconcile_blueprint(request.blueprint_id, request.retry_failed, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(job(&j))
    }

    async fn reconcile_everything(&self, ctx: RequestContext, _request: ServiceRequest<'_, pb::ReconcileEverythingRequest>) -> ServiceResult<pb::ReconcileJob> {
        let j = self.0.app.reconcile_everything(&actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(job(&j))
    }

    async fn set_enrollment_facts(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::SetEnrollmentFactsRequest>) -> ServiceResult<pb::SetEnrollmentFactsResponse> {
        need(request.enrollment_id, "enrollment_id")?;
        let changed = self
            .0
            .app
            .set_enrollment_facts(&EnrollmentId(request.enrollment_id.to_owned()), Some(request.platform), request.has_supervised.then_some(request.supervised), Some(request.os_version), Some(request.model))
            .await
            .map_err(connect_err)?;
        Response::ok(pb::SetEnrollmentFactsResponse { changed, ..Default::default() })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Compliance
// ---------------------------------------------------------------------------------------------------------------

pub(crate) struct Compliances(pub Arc<Shared>);

fn state(c: Compliance) -> pb::ComplianceState {
    match c {
        Compliance::NotApplicable => pb::ComplianceState::COMPLIANCE_STATE_NOT_APPLICABLE,
        Compliance::Compliant => pb::ComplianceState::COMPLIANCE_STATE_COMPLIANT,
        Compliance::Pending => pb::ComplianceState::COMPLIANCE_STATE_PENDING,
        Compliance::Failed => pb::ComplianceState::COMPLIANCE_STATE_FAILED,
        Compliance::Drifted => pb::ComplianceState::COMPLIANCE_STATE_DRIFTED,
    }
}

#[allow(refining_impl_trait)]
impl pb::ComplianceService for Compliances {
    async fn get_enrollment(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::GetEnrollmentComplianceRequest>) -> ServiceResult<pb::EnrollmentCompliance> {
        need(request.enrollment_id, "enrollment_id")?;
        let c = self.0.app.enrollment_compliance(&EnrollmentId(request.enrollment_id.to_owned())).await.map_err(connect_err)?;
        Response::ok(pb::EnrollmentCompliance {
            enrollment_id: c.enrollment,
            declarations_token: c.declarations_token.unwrap_or_default(),
            token_at: ts_opt(c.token_at),
            reported_at: ts_opt(c.reported_at),
            os_version: c.os_version.unwrap_or_default(),
            update_state: c.update_state.unwrap_or_default(),
            blueprints: c
                .blueprints
                .into_iter()
                .map(|b| pb::BlueprintStanding {
                    blueprint_id: b.blueprint,
                    state: state(b.state).into(),
                    items: b.items.into_iter().map(|i| pb::ItemCompliance { blueprint_id: i.blueprint, item_id: i.item, kind: i.kind, state: state(i.state).into(), detail: i.detail, ..Default::default() }).collect(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        })
    }

    async fn get_counts(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::GetComplianceCountsRequest>) -> ServiceResult<pb::ComplianceCounts> {
        let c = self.0.app.compliance_counts(Some(request.blueprint_id).filter(|b| !b.is_empty())).await.map_err(connect_err)?;
        Response::ok(pb::ComplianceCounts {
            blueprints: c
                .blueprints
                .into_iter()
                .map(|b| pb::BlueprintCounts { blueprint_id: b.blueprint, counts: b.counts.into_iter().map(|(s, n)| pb::StateCount { state: state(s).into(), devices: n, ..Default::default() }).collect(), ..Default::default() })
                .collect(),
            as_of: ts_opt(c.as_of),
            scanned: c.scanned,
            duration_ms: c.duration_ms,
            running: c.running_scanned.is_some(),
            running_scanned: c.running_scanned.unwrap_or(0),
            ..Default::default()
        })
    }

    async fn request_rollup(&self, _ctx: RequestContext, _request: ServiceRequest<'_, pb::RequestComplianceRollupRequest>) -> ServiceResult<pb::RequestComplianceRollupResponse> {
        self.0.app.request_compliance_rollup().await.map_err(connect_err)?;
        Response::ok(pb::RequestComplianceRollupResponse::default())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Catalogs
// ---------------------------------------------------------------------------------------------------------------

pub(crate) struct Catalogs(pub Arc<Shared>);

#[allow(refining_impl_trait)]
impl pb::CatalogService for Catalogs {
    async fn get_schema_status(&self, _ctx: RequestContext, _request: ServiceRequest<'_, pb::GetSchemaStatusRequest>) -> ServiceResult<pb::SchemaStatus> {
        let s = self.0.app.schema_status().await.map_err(connect_err)?;
        Response::ok(pb::SchemaStatus {
            reference: s.reference,
            fetched_at: s.fetched_at,
            source: s.source.to_owned(),
            profile_payloads: s.profile_payloads as u32,
            declarations: s.declarations as u32,
            status_items: s.status_items as u32,
            last_check_at: ts_opt(s.last_check_at),
            last_error: s.last_error,
            ..Default::default()
        })
    }

    async fn get_release_status(&self, _ctx: RequestContext, _request: ServiceRequest<'_, pb::GetReleaseStatusRequest>) -> ServiceResult<pb::ReleaseStatus> {
        let s = self.0.app.release_status().await.map_err(connect_err)?;
        Response::ok(pb::ReleaseStatus { releases: s.releases as u32, offered_known: s.offered_known, last_check_at: ts_opt(s.last_check_at), last_error: s.last_error, ..Default::default() })
    }

    async fn list_releases(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::ListReleasesRequest>) -> ServiceResult<pb::ListReleasesResponse> {
        let platform = match request.platform {
            "" => None,
            p => Some(Platform::parse(p).ok_or_else(|| ConnectError::invalid_argument("platform is not one of macOS, iOS, iPadOS, tvOS, watchOS, visionOS"))?),
        };
        let rs = self.0.app.list_releases(platform).await.map_err(connect_err)?;
        let at = |t: i64| ts_opt(time::OffsetDateTime::from_unix_timestamp(t).ok().filter(|_| t > 0));
        Response::ok(pb::ListReleasesResponse {
            releases: rs
                .into_iter()
                .map(|r| pb::OsRelease { platform: r.platform.as_str().to_owned(), version: r.version, build: r.build, published_at: at(r.published_at), expires_at: at(r.expires_at), devices: r.devices.len() as u32, source: r.source, ..Default::default() })
                .collect(),
            ..Default::default()
        })
    }

    async fn refresh(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::RefreshCatalogRequest>) -> ServiceResult<pb::RefreshCatalogResponse> {
        let r = self.0.app.catalog_round(request.schemas, request.releases).await.map_err(connect_err)?;
        Response::ok(pb::RefreshCatalogResponse { schemas: r.schemas, releases: r.releases, jobs: r.jobs as u32, ..Default::default() })
    }

    async fn list_overrides(&self, _ctx: RequestContext, _request: ServiceRequest<'_, pb::ListOverridesRequest>) -> ServiceResult<pb::ListOverridesResponse> {
        let os = self.0.app.list_overrides().await.map_err(connect_err)?;
        Response::ok(pb::ListOverridesResponse {
            overrides: os.into_iter().map(|o| pb::ApplicabilityOverride { id: o.id, pattern: o.match_, platforms: o.platforms.iter().map(|p| p.as_str().to_owned()).collect(), note: o.note, ..Default::default() }).collect(),
            ..Default::default()
        })
    }

    async fn put_override(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::PutOverrideRequest>) -> ServiceResult<pb::PutOverrideResponse> {
        let req = request.to_owned_message();
        let o = req.rule.as_option().ok_or_else(|| ConnectError::invalid_argument("rule is required"))?;
        let platforms = o.platforms.iter().map(|p| Platform::parse(p).ok_or_else(|| ConnectError::invalid_argument(format!("{p:?} is not a platform")))).collect::<Result<Vec<_>, _>>()?;
        self.0.app.put_override(Override { id: o.id.clone(), match_: o.pattern.clone(), platforms, note: o.note.clone() }, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(pb::PutOverrideResponse::default())
    }

    async fn delete_override(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::DeleteOverrideRequest>) -> ServiceResult<pb::DeleteOverrideResponse> {
        need(request.id, "id")?;
        self.0.app.delete_override(request.id, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(pb::DeleteOverrideResponse::default())
    }
}
