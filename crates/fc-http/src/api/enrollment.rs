use super::convert::{connect_err, decode_token, encode_token, enrollment, page_limit, split_page};
use crate::Shared;
use fc_api::connectrpc::error::ConnectError;
use fc_api::connectrpc::{RequestContext, Response, ServiceRequest, ServiceResult};
use fc_api::v1::*;
use fc_app::AppError;
use fc_domain::EnrollmentId;
use std::sync::Arc;

pub(crate) struct Enrollments(pub Arc<Shared>);

fn need_id(id: &str) -> Result<EnrollmentId, ConnectError> {
    if id.is_empty() {
        Err(ConnectError::invalid_argument("id is required"))
    } else {
        Ok(EnrollmentId(id.to_owned()))
    }
}

#[allow(refining_impl_trait)]
impl EnrollmentService for Enrollments {
    async fn get(&self, _ctx: RequestContext, request: ServiceRequest<'_, GetEnrollmentRequest>) -> ServiceResult<Enrollment> {
        let id = need_id(request.id)?;
        let e = self.0.app.get_enrollment(&id).await.map_err(connect_err)?;
        Response::ok(enrollment(&e))
    }

    async fn list(&self, _ctx: RequestContext, request: ServiceRequest<'_, ListEnrollmentsRequest>) -> ServiceResult<ListEnrollmentsResponse> {
        let req = request.to_owned_message();
        let after = decode_token(&req.page_token)?.map(EnrollmentId);
        let limit = page_limit(req.limit);
        // One row more than the page tells whether there is a next page.
        let rows = self.0.app.list_enrollments(limit + 1, after.as_ref(), req.enabled_only, req.devices_only).await.map_err(connect_err)?;
        let (rows, more) = split_page(rows, limit);
        let next = if more { rows.last().map(|r| encode_token(r.id.as_str())) } else { None };
        Response::ok(ListEnrollmentsResponse {
            enrollments: rows.iter().map(enrollment).collect(),
            next_page_token: next.unwrap_or_default(),
            ..Default::default()
        })
    }

    async fn forget(&self, _ctx: RequestContext, request: ServiceRequest<'_, ForgetEnrollmentRequest>) -> ServiceResult<ForgetEnrollmentResponse> {
        let id = need_id(request.id)?;
        match self.0.app.forget_enrollment(&id).await {
            Ok(()) => Response::ok(ForgetEnrollmentResponse { existed: true, ..Default::default() }),
            // Forgetting twice is not an error.
            Err(AppError::NotFound(_)) => Response::ok(ForgetEnrollmentResponse { existed: false, ..Default::default() }),
            Err(e) => Err(connect_err(e)),
        }
    }
}
