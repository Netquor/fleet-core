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
        let command = Command { uuid: uuid.clone(), request_type: request_type.clone(), payload: req.command, queries: info.queries };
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

    async fn queue_summary(&self, _ctx: RequestContext, request: ServiceRequest<'_, QueueSummaryRequest>) -> ServiceResult<QueueSummaryResponse> {
        let req = request.to_owned_message();
        let stale_after = (req.stale_after_seconds > 0).then(|| Duration::from_secs(u64::from(req.stale_after_seconds)));
        let limit = i32::try_from(req.stale_enrollments_limit).unwrap_or(i32::MAX);
        let s = self.0.app.queue_summary(stale_after, limit).await.map_err(connect_err)?;
        Response::ok(QueueSummaryResponse {
            pending: s.pending,
            stale: s.stale,
            stale_enrollment_ids: s.stale_ids.into_iter().map(|i| i.0).collect(),
            ..Default::default()
        })
    }
}
