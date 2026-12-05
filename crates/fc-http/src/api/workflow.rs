//! WorkflowService over `fc_app`.

use super::convert::{connect_err, decode_token, encode_token, page_limit, split_page, ts_opt};
use super::settings::actor;
use crate::Shared;
use fc_api::connectrpc::error::ConnectError;
use fc_api::connectrpc::{RequestContext, Response, ServiceRequest, ServiceResult};
use fc_api::v1 as pb;
use fc_app::{CommandTarget, StartParams, StartRequest, WorkflowRow};
use fc_domain::workflow::StepSpec;
use fc_domain::EnrollmentId;
use std::sync::Arc;
use time::OffsetDateTime;

pub(crate) struct Workflows(pub Arc<Shared>);

fn workflow(w: &WorkflowRow) -> pb::Workflow {
    pb::Workflow {
        id: w.id.clone(),
        kind: w.kind.clone(),
        enrollment_id: w.enrollment_id.clone(),
        state: w.state.clone(),
        step: u32::try_from(w.step).unwrap_or_default(),
        phase: w.phase.clone(),
        steps_json: w.steps.to_string(),
        outcomes_json: w.outcomes.to_string(),
        step_command_uuid: w.step_uuid.clone().unwrap_or_default(),
        deadline_at: ts_opt(w.deadline_at),
        requested_by: w.requested_by.clone(),
        error: w.error.clone(),
        created_at: ts_opt(Some(w.created_at)),
        updated_at: ts_opt(Some(w.updated_at)),
        finished_at: ts_opt(w.finished_at),
        ..Default::default()
    }
}

#[allow(refining_impl_trait)]
impl pb::WorkflowService for Workflows {
    async fn start(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::StartWorkflowRequest>) -> ServiceResult<pb::StartWorkflowResponse> {
        let req = request.to_owned_message();
        let target = match (req.enrollment_ids.is_empty(), req.group_id.is_empty()) {
            (false, true) => CommandTarget::Enrollments(req.enrollment_ids.into_iter().map(EnrollmentId).collect()),
            (true, false) => CommandTarget::Group(req.group_id),
            (true, true) => return Err(ConnectError::invalid_argument("name the enrollments (enrollment_ids) or a group (group_id)")),
            (false, false) => return Err(ConnectError::invalid_argument("name the targets one way: enrollment_ids or group_id, not both")),
        };
        let steps: Vec<StepSpec> = if req.steps_json.trim().is_empty() {
            Vec::new()
        } else {
            serde_json::from_str(&req.steps_json).map_err(|e| ConnectError::invalid_argument(format!("steps_json is not a list of workflow steps: {e}")))?
        };
        let params = StartParams {
            message: req.message,
            phone_number: req.phone_number,
            footnote: req.footnote,
            password: Some(req.password).filter(|p| !p.is_empty()),
            new_password: Some(req.new_password).filter(|p| !p.is_empty()),
            clear: req.clear,
        };
        let out = self.0.app.start_workflows(StartRequest { kind: req.kind, name: req.name, steps, params, target, actor: actor(&ctx) }).await.map_err(connect_err)?;
        let n = |v: i64| u64::try_from(v).unwrap_or_default();
        Response::ok(pb::StartWorkflowResponse {
            started: n(out.started),
            sample: out.sample.into_iter().map(|(id, enrollment_id)| pb::WorkflowRef { id, enrollment_id, ..Default::default() }).collect(),
            already_running_ids: out.already_running,
            already_running_total: n(out.already_running_total),
            unknown_ids: out.unknown,
            unknown_total: n(out.unknown_total),
            missing_secret_ids: out.missing_secret,
            missing_secret_total: n(out.missing_secret_total),
            ..Default::default()
        })
    }

    async fn get(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::GetWorkflowRequest>) -> ServiceResult<pb::Workflow> {
        if request.id.is_empty() {
            return Err(ConnectError::invalid_argument("id is required"));
        }
        Response::ok(workflow(&self.0.app.get_workflow(request.id).await.map_err(connect_err)?))
    }

    async fn list(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::ListWorkflowsRequest>) -> ServiceResult<pb::ListWorkflowsResponse> {
        let req = request.to_owned_message();
        let before = match decode_token(&req.page_token)? {
            None => None,
            Some(t) => {
                let (secs, id) = t.split_once('|').ok_or_else(|| ConnectError::invalid_argument("page_token is not valid: use the next_page_token of the previous response"))?;
                let at = secs.parse::<i128>().ok().and_then(|n| OffsetDateTime::from_unix_timestamp_nanos(n).ok()).ok_or_else(|| ConnectError::invalid_argument("page_token is not valid: use the next_page_token of the previous response"))?;
                Some((at, id.to_owned()))
            }
        };
        let limit = page_limit(req.limit);
        let filter = |s: &str| Some(s.to_owned()).filter(|s| !s.is_empty());
        let (enrollment, state, kind) = (filter(&req.enrollment_id), filter(&req.state), filter(&req.kind));
        let rows = self
            .0
            .app
            .list_workflows(enrollment.as_deref(), state.as_deref(), kind.as_deref(), before.as_ref().map(|(t, i)| (*t, i.as_str())), limit + 1)
            .await
            .map_err(connect_err)?;
        let (rows, more) = split_page(rows, limit);
        let next = if more { rows.last().map(|r| encode_token(&format!("{}|{}", r.created_at.unix_timestamp_nanos(), r.id))) } else { None };
        Response::ok(pb::ListWorkflowsResponse { workflows: rows.iter().map(workflow).collect(), next_page_token: next.unwrap_or_default(), ..Default::default() })
    }

    async fn cancel(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::CancelWorkflowRequest>) -> ServiceResult<pb::Workflow> {
        if request.id.is_empty() {
            return Err(ConnectError::invalid_argument("id is required"));
        }
        Response::ok(workflow(&self.0.app.cancel_workflow(request.id, &actor(&ctx)).await.map_err(connect_err)?))
    }
}
