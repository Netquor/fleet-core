use crate::Shared;
use fc_api::connectrpc::{RequestContext, Response, ServiceRequest, ServiceResult};
use fc_api::v1::*;
use std::sync::Arc;

pub(crate) struct System(pub Arc<Shared>);

#[allow(refining_impl_trait)]
impl SystemService for System {
    async fn version(&self, _ctx: RequestContext, _request: ServiceRequest<'_, VersionRequest>) -> ServiceResult<VersionResponse> {
        let b = self.0.app.build_info();
        Response::ok(VersionResponse { version: b.version, commit: b.commit, built: b.built, ..Default::default() })
    }
}
