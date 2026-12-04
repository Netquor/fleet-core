use fc_api::connectrpc::{RequestContext, Response, ServiceRequest, ServiceResult};
use fc_api::v1::*;

pub(crate) struct System;

#[allow(refining_impl_trait)]
impl SystemService for System {
    async fn version(&self, _ctx: RequestContext, _request: ServiceRequest<'_, VersionRequest>) -> ServiceResult<VersionResponse> {
        Response::ok(VersionResponse { version: env!("CARGO_PKG_VERSION").into(), ..Default::default() })
    }
}
