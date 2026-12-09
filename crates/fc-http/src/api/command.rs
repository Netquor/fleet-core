use super::convert::{connect_err, decode_token, encode_token, page_limit, queued_command, split_page};
use crate::Shared;
use fc_api::connectrpc::error::ConnectError;
use fc_api::connectrpc::{RequestContext, Response, ServiceRequest, ServiceResult};
use fc_api::v1::*;
use fc_domain::{Command, EnrollmentId};
use std::sync::Arc;
use std::time::Duration;

pub(crate) struct Commands(pub Arc<Shared>);

fn ids(raw: Vec<String>) -> Vec<EnrollmentId> {
    raw.into_iter().map(EnrollmentId).collect()
}

// Returning the concrete `ServiceResult<T>` narrows the trait's `impl Encodable<T>` return type; that is intended.
#[allow(refining_impl_trait)]
impl CommandService for Commands {
    async fn enqueue(&self, _ctx: RequestContext, request: ServiceRequest<'_, EnqueueRequest>) -> ServiceResult<EnqueueResponse> {
        let req = request.to_owned_message();
        let info = fc_apple::command_info(&req.command).map_err(|e| ConnectError::invalid_argument(format!("the command is not a valid MDM command plist: {e}")))?;
        let (uuid, request_type) = (info.uuid, info.request_type);
        if req.enrollment_ids.is_empty() {
            return Err(ConnectError::invalid_argument("name at least one enrollment id to queue the command for"));
        }
        let key = (!req.idempotency_key.is_empty()).then_some(req.idempotency_key.as_str());
        let ids = ids(req.enrollment_ids);
        let command = Command { uuid: uuid.clone(), request_type: request_type.clone(), payload: req.command, queries: info.queries, correlation_id: req.correlation_id };
        let out = self.0.app.enqueue(command, &ids, req.no_push, key).await.map_err(connect_err)?;
        Response::ok(EnqueueResponse {
            command_uuid: uuid,
            request_type,
            queued: u32::try_from(out.queued).unwrap_or(u32::MAX),
            unknown_ids: out.unknown.into_iter().map(|i| i.0).collect(),
            ..Default::default()
        })
    }

    async fn push(&self, _ctx: RequestContext, request: ServiceRequest<'_, PushRequest>) -> ServiceResult<PushResponse> {
        let req = request.to_owned_message();
        if req.enrollment_ids.is_empty() {
            return Err(ConnectError::invalid_argument("name at least one enrollment id to wake"));
        }
        let out = self.0.app.push(&ids(req.enrollment_ids)).await.map_err(connect_err)?;
        Response::ok(PushResponse {
            accepted: u32::try_from(out.accepted).unwrap_or(u32::MAX),
            unknown_ids: out.unknown.into_iter().map(|i| i.0).collect(),
            ..Default::default()
        })
    }

    async fn list_queue(&self, _ctx: RequestContext, request: ServiceRequest<'_, ListQueueRequest>) -> ServiceResult<ListQueueResponse> {
        let req = request.to_owned_message();
        if req.enrollment_id.is_empty() {
            return Err(ConnectError::invalid_argument("enrollment_id is required"));
        }
        let before = match decode_token(&req.page_token)? {
            None => None,
            Some(t) => Some(t.parse::<i64>().map_err(|_| ConnectError::invalid_argument("page_token is not valid: use the next_page_token of the previous response"))?),
        };
        let limit = page_limit(req.limit);
        let rows = self
            .0
            .app
            // One row more than the page tells whether there is a next page.
            .list_queue(&EnrollmentId(req.enrollment_id), limit + 1, before, req.include_results)
            .await
            .map_err(connect_err)?;
        let (rows, more) = split_page(rows, limit);
        let next = if more { rows.last().map(|r| encode_token(&r.seq.to_string())) } else { None };
        Response::ok(ListQueueResponse {
            commands: rows.into_iter().map(queued_command).collect(),
            next_page_token: next.unwrap_or_default(),
            ..Default::default()
        })
    }

    async fn enqueue_typed(&self, _ctx: RequestContext, request: ServiceRequest<'_, EnqueueTypedRequest>) -> ServiceResult<EnqueueTypedResponse> {
        let req = request.to_owned_message();
        let command: fc_domain::typed::TypedCommand = serde_json::from_str(&req.command_json)
            .map_err(|e| ConnectError::invalid_argument(format!("command_json is not a typed command: {e}. ListTypedCommands shows every type with an example")))?;
        let target = match (req.enrollment_ids.is_empty(), req.group_id.is_empty()) {
            (false, true) => fc_app::CommandTarget::Enrollments(ids(req.enrollment_ids)),
            (true, false) => fc_app::CommandTarget::Group(req.group_id),
            (true, true) => return Err(ConnectError::invalid_argument("name the enrollments (enrollment_ids) or a group (group_id)")),
            (false, false) => return Err(ConnectError::invalid_argument("name the targets one way: enrollment_ids or group_id, not both")),
        };
        let key = Some(req.idempotency_key).filter(|k| !k.is_empty());
        let out = self
            .0
            .app
            .enqueue_typed(fc_app::TypedRequest { command, target, no_push: req.no_push, idempotency_key: key, correlation_id: req.correlation_id, actor: super::settings::actor(&_ctx) })
            .await
            .map_err(connect_err)?;
        let n = |v: i64| u64::try_from(v).unwrap_or_default();
        Response::ok(EnqueueTypedResponse {
            command_uuid: out.command_uuid,
            request_type: out.request_type,
            targets: n(out.targets),
            queued: n(out.queued),
            unknown_ids: out.unknown,
            unknown_total: n(out.unknown_total),
            not_applicable_ids: out.not_applicable,
            not_applicable_total: n(out.not_applicable_total),
            ..Default::default()
        })
    }

    async fn list_typed_commands(&self, _ctx: RequestContext, _request: ServiceRequest<'_, ListTypedCommandsRequest>) -> ServiceResult<ListTypedCommandsResponse> {
        let commands = fc_domain::typed::examples()
            .iter()
            .map(|c| {
                let r = c.requirements();
                TypedCommandInfo {
                    r#type: fc_domain::typed::type_name(c),
                    request_type: c.request_type(),
                    platforms: r.platform_names().into_iter().map(str::to_owned).collect(),
                    supervised_on: r.supervised_names().into_iter().map(str::to_owned).collect(),
                    answer_is_secret: c.answer_is_secret(),
                    example_json: serde_json::to_string(c).unwrap_or_default(),
                    ..Default::default()
                }
            })
            .collect();
        Response::ok(ListTypedCommandsResponse { commands, ..Default::default() })
    }

    async fn queue_summary(&self, _ctx: RequestContext, request: ServiceRequest<'_, QueueSummaryRequest>) -> ServiceResult<QueueSummaryResponse> {
        let req = request.to_owned_message();
        let stale_after = (req.stale_after_seconds > 0).then(|| Duration::from_secs(u64::from(req.stale_after_seconds)));
        let limit = i32::try_from(req.stale_enrollments_limit).unwrap_or(i32::MAX);
        let s = self.0.app.queue_summary(stale_after, limit).await.map_err(connect_err)?;
        let per = self.0.app.pending_by_enrollment().await.map_err(connect_err)?;
        Response::ok(QueueSummaryResponse {
            pending: s.pending,
            stale: s.stale,
            stale_enrollment_ids: s.stale_ids.into_iter().map(|i| i.0).collect(),
            pending_by_enrollment: per.into_iter().map(|(id, n)| EnrollmentPending { enrollment_id: id.0, pending: u64::try_from(n).unwrap_or(0), ..Default::default() }).collect(),
            ..Default::default()
        })
    }
}
