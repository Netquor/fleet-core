//! SettingsService: the settings registry over `fc_app`, with the caller named by the `X-Actor` header.

use super::convert::{connect_err, ts};
use crate::Shared;
use fc_api::buffa::{Inline, MessageField};
use fc_api::buffa_types::google::protobuf::Timestamp;
use fc_api::connectrpc::error::ConnectError;
use fc_api::connectrpc::{RequestContext, Response, ServiceRequest, ServiceResult};
use fc_api::v1 as pb;
use fc_app::SettingInfo;
use std::sync::Arc;

pub(crate) struct Settings(pub Arc<Shared>);

/// Who is asking, as the caller says (`X-Actor`); empty when it says nothing. It is recorded with a change, not
/// checked: the API key is what authorizes the call.
pub(crate) fn actor(ctx: &RequestContext) -> String {
    ctx.header("x-actor").and_then(|v| v.to_str().ok()).map(|v| v.trim().to_owned()).unwrap_or_default()
}

fn setting(i: &SettingInfo) -> pb::Setting {
    let updated_at: MessageField<Timestamp, Inline<Timestamp>> = i.updated_at.map(ts).into();
    pb::Setting {
        key: i.key.to_owned(),
        value_json: i.value.to_string(),
        default_json: i.default.to_string(),
        description: i.description.to_owned(),
        r#type: i.ty.as_str().to_owned(),
        allowed: i.allowed.iter().map(|a| (*a).to_owned()).collect(),
        is_default: i.is_default,
        restart_required: i.restart_required,
        updated_at,
        updated_by: i.updated_by.clone(),
        ..Default::default()
    }
}

fn listed(infos: &[SettingInfo]) -> pb::ListSettingsResponse {
    pb::ListSettingsResponse { settings: infos.iter().map(setting).collect(), ..Default::default() }
}

#[allow(refining_impl_trait)]
impl pb::SettingsService for Settings {
    async fn list(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::ListSettingsRequest>) -> ServiceResult<pb::ListSettingsResponse> {
        let infos = self.0.app.list_settings(request.prefix).await.map_err(connect_err)?;
        Response::ok(listed(&infos))
    }

    async fn update(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::UpdateSettingsRequest>) -> ServiceResult<pb::ListSettingsResponse> {
        let req = request.to_owned_message();
        let mut changes = Vec::with_capacity(req.changes.len());
        for c in req.changes {
            let value = serde_json::from_str(&c.value_json)
                .map_err(|e| ConnectError::invalid_argument(format!("setting {}: value_json is not valid JSON: {e}", c.key)))?;
            changes.push((c.key, value));
        }
        let infos = self.0.app.update_settings(&changes, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(listed(&infos))
    }

    async fn reset(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::ResetSettingsRequest>) -> ServiceResult<pb::ListSettingsResponse> {
        let req = request.to_owned_message();
        let infos = self.0.app.reset_settings(&req.keys, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(listed(&infos))
    }
}
