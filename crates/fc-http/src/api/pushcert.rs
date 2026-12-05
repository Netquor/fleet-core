use super::convert::{connect_err, ts};
use crate::Shared;
use fc_api::connectrpc::error::ConnectError;
use fc_api::connectrpc::{RequestContext, Response, ServiceRequest, ServiceResult};
use fc_api::v1::*;
use std::sync::Arc;

pub(crate) struct PushCerts(pub Arc<Shared>);

#[allow(refining_impl_trait)]
impl PushCertService for PushCerts {
    async fn put(&self, _ctx: RequestContext, request: ServiceRequest<'_, PutPushCertRequest>) -> ServiceResult<PushCert> {
        let req = request.to_owned_message();
        // Refuse a key that does not belong to the certificate before anything is stored.
        fc_apple::key_matches_cert(req.cert_pem.as_bytes(), req.key_pem.as_bytes())
            .map_err(|e| ConnectError::invalid_argument(format!("the key and certificate cannot be used together: {e}")))?;
        let (topic, not_after) =
            fc_apple::push_topic(req.cert_pem.as_bytes()).map_err(|e| ConnectError::invalid_argument(format!("this is not an Apple push certificate: {e}")))?;
        self.0.app.put_push_cert(&topic, &req.cert_pem, &req.key_pem, not_after).await.map_err(connect_err)?;
        Response::ok(PushCert { topic, cert_pem: req.cert_pem, not_after: ts(not_after).into(), ..Default::default() })
    }

    async fn get(&self, _ctx: RequestContext, request: ServiceRequest<'_, GetPushCertRequest>) -> ServiceResult<PushCert> {
        let topic = (!request.topic.is_empty()).then_some(request.topic);
        let c = self.0.app.get_push_cert(topic).await.map_err(connect_err)?;
        Response::ok(PushCert { topic: c.topic, cert_pem: c.cert_pem, not_after: ts(c.not_after).into(), ..Default::default() })
    }

    async fn delete(&self, _ctx: RequestContext, request: ServiceRequest<'_, DeletePushCertRequest>) -> ServiceResult<DeletePushCertResponse> {
        if request.topic.is_empty() {
            return Err(ConnectError::invalid_argument("topic is required"));
        }
        self.0.app.delete_push_cert(request.topic).await.map_err(connect_err)?;
        Response::ok(DeletePushCertResponse::default())
    }
}
