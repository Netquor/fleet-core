//! AppleBusinessService: server tokens, profiles and devices of Apple Business (Automated Device Enrollment).

use super::authority::pem;
use super::convert::{connect_err, decode_token, encode_token, page_limit, split_page, ts_opt};
use super::settings::actor;
use crate::Shared;
use fc_api::connectrpc::error::ConnectError;
use fc_api::connectrpc::{RequestContext, Response, ServiceRequest, ServiceResult};
use fc_api::v1 as pb;
use fc_app::{AdeDeviceFilter, AdeDeviceRow, AdeProfile, AdeTokenInfo, AssignRow};
use fc_domain::ade::{AdeProfileSettings, DefineState, Expiry, SyncState};
use std::sync::Arc;

pub(crate) struct AppleBusiness(pub Arc<Shared>);

fn sync_state(s: SyncState) -> pb::AdeSyncState {
    match s {
        SyncState::Never => pb::AdeSyncState::ADE_SYNC_STATE_NEVER,
        SyncState::Ok => pb::AdeSyncState::ADE_SYNC_STATE_OK,
        SyncState::TokenRejected => pb::AdeSyncState::ADE_SYNC_STATE_TOKEN_REJECTED,
        SyncState::TermsNotSigned => pb::AdeSyncState::ADE_SYNC_STATE_TERMS_NOT_SIGNED,
        SyncState::AccessDenied => pb::AdeSyncState::ADE_SYNC_STATE_ACCESS_DENIED,
        SyncState::Unavailable => pb::AdeSyncState::ADE_SYNC_STATE_UNAVAILABLE,
        SyncState::Error => pb::AdeSyncState::ADE_SYNC_STATE_ERROR,
    }
}

fn expiry(e: Expiry) -> pb::AdeTokenExpiry {
    match e {
        Expiry::Unknown => pb::AdeTokenExpiry::ADE_TOKEN_EXPIRY_UNKNOWN,
        Expiry::Valid => pb::AdeTokenExpiry::ADE_TOKEN_EXPIRY_VALID,
        Expiry::Expiring { .. } => pb::AdeTokenExpiry::ADE_TOKEN_EXPIRY_EXPIRING,
        Expiry::Expired => pb::AdeTokenExpiry::ADE_TOKEN_EXPIRY_EXPIRED,
    }
}

fn define_state(s: DefineState) -> pb::AdeDefineState {
    match s {
        DefineState::Pending => pb::AdeDefineState::ADE_DEFINE_STATE_PENDING,
        DefineState::Defined => pb::AdeDefineState::ADE_DEFINE_STATE_DEFINED,
        DefineState::Unknown => pb::AdeDefineState::ADE_DEFINE_STATE_UNKNOWN,
    }
}

/// "", "scep" or "acme" as a choice of identity source.
pub(crate) fn identity_of(s: &str) -> Result<Option<fc_domain::IdentityKind>, ConnectError> {
    match s {
        "" => Ok(None),
        other => fc_domain::IdentityKind::parse(other).map(Some).ok_or_else(|| ConnectError::invalid_argument("identity_source is scep, acme or empty")),
    }
}

fn text(v: &Option<String>) -> String {
    v.clone().unwrap_or_default()
}

fn token(t: &AdeTokenInfo) -> pb::AdeToken {
    let a = &t.account;
    pb::AdeToken {
        id: t.id.clone(),
        name: t.name.clone(),
        certificate_pem: pem(&t.cert_der),
        next_certificate_pem: t.next_cert_der.as_deref().map(pem).unwrap_or_default(),
        has_token: t.has_token,
        expires_at: ts_opt(t.expires_at),
        expiry: expiry(t.expiry).into(),
        account: pb::AdeAccount {
            server_name: text(&a.server_name),
            server_uuid: text(&a.server_uuid),
            admin_id: text(&a.admin_id),
            org_name: text(&a.org_name),
            org_email: text(&a.org_email),
            org_phone: text(&a.org_phone),
            org_address: text(&a.org_address),
            org_id: text(&a.org_id),
            org_type: text(&a.org_type),
            ..Default::default()
        }
        .into(),
        account_checked_at: ts_opt(t.account_checked_at),
        default_profile_id: t.default_profile_id.clone().unwrap_or_default(),
        auto_assign: t.auto_assign,
        sync_state: sync_state(t.sync_state).into(),
        sync_message: t.sync_message.clone(),
        sync_advice: t.sync_advice.to_owned(),
        last_sync_started_at: ts_opt(t.last_sync_started_at),
        last_sync_at: ts_opt(t.last_sync_at),
        last_sync_ok_at: ts_opt(t.last_sync_ok_at),
        last_sync_changes: t.last_sync_changes,
        sync_requested_at: ts_opt(t.sync_requested_at),
        created_at: ts_opt(Some(t.created_at)),
        created_by: t.created_by.clone(),
        ..Default::default()
    }
}

fn profile(p: &AdeProfile, public_url: &str) -> pb::AdeProfile {
    pb::AdeProfile {
        id: p.id.clone(),
        token_id: p.token_id.clone(),
        name: p.name.clone(),
        settings_json: serde_json::to_string(&p.settings).unwrap_or_else(|_| "{}".into()),
        apple_uuid: p.apple_uuid.clone().unwrap_or_default(),
        define_state: define_state(p.define_state).into(),
        define_attempts: u32::try_from(p.define_attempts).unwrap_or_default(),
        define_attempted_at: ts_opt(p.define_attempted_at),
        define_message: p.define_message.clone(),
        enrollment_url: if public_url.is_empty() { String::new() } else { fc_domain::ade::enrollment_url(public_url, &p.id) },
        created_at: ts_opt(Some(p.created_at)),
        created_by: p.created_by.clone(),
        updated_at: ts_opt(Some(p.updated_at)),
        identity_source: p.identity_source.map(|i| i.as_str().to_owned()).unwrap_or_default(),
        ..Default::default()
    }
}

fn device(r: &AdeDeviceRow) -> pb::AdeDevice {
    let d = &r.device;
    pb::AdeDevice {
        token_id: r.token_id.clone(),
        serial: d.serial.clone(),
        model: text(&d.model),
        description: text(&d.description),
        color: text(&d.color),
        asset_tag: text(&d.asset_tag),
        device_family: text(&d.device_family),
        os: text(&d.os),
        profile_status: text(&d.profile_status),
        profile_uuid: text(&d.profile_uuid),
        profile_assigned_at: ts_opt(d.profile_assign_time),
        profile_pushed_at: ts_opt(d.profile_push_time),
        device_assigned_at: ts_opt(d.device_assigned_date),
        device_assigned_by: text(&d.device_assigned_by),
        op_type: d.op.map(|o| o.as_str().to_owned()).unwrap_or_default(),
        op_date: ts_opt(d.op_date),
        desired_profile_id: r.desired_profile_id.clone().unwrap_or_default(),
        assign_state: r.assign_state.clone(),
        assign_message: r.assign_message.clone(),
        assign_at: ts_opt(r.assign_at),
        assign_retry_at: ts_opt(r.assign_retry_at),
        first_seen_at: ts_opt(Some(r.first_seen_at)),
        updated_at: ts_opt(Some(r.updated_at)),
        ..Default::default()
    }
}

fn assignments(rows: Vec<AssignRow>) -> pb::AssignAdeProfileResponse {
    pb::AssignAdeProfileResponse {
        assignments: rows.into_iter().map(|r| pb::AdeAssignment { serial: r.serial, result: r.result, message: r.message, ..Default::default() }).collect(),
        ..Default::default()
    }
}

fn need(v: &str, what: &str) -> Result<(), ConnectError> {
    if v.trim().is_empty() {
        Err(ConnectError::invalid_argument(format!("{what} is required")))
    } else {
        Ok(())
    }
}

fn settings_of(json: &str) -> Result<AdeProfileSettings, ConnectError> {
    if json.trim().is_empty() {
        return Ok(AdeProfileSettings::default());
    }
    serde_json::from_str(json).map_err(|e| ConnectError::invalid_argument(format!("settings_json is not valid: {e}")))
}

impl AppleBusiness {
    async fn public_url(&self) -> String {
        self.0.app.settings().public_url().to_owned()
    }
}

#[allow(refining_impl_trait)]
impl pb::AppleBusinessService for AppleBusiness {
    async fn create_token(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::CreateAdeTokenRequest>) -> ServiceResult<pb::AdeToken> {
        need(request.name, "name")?;
        let t = self.0.app.ade_create_token(request.name, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(token(&t))
    }

    async fn put_token(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::PutAdeTokenRequest>) -> ServiceResult<pb::AdeToken> {
        need(request.token_id, "token_id")?;
        let t = self.0.app.ade_put_token(request.token_id, request.file, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(token(&t))
    }

    async fn rotate_token(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::RotateAdeTokenRequest>) -> ServiceResult<pb::AdeToken> {
        need(request.token_id, "token_id")?;
        let t = self.0.app.ade_rotate_token(request.token_id, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(token(&t))
    }

    async fn get_token(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::GetAdeTokenRequest>) -> ServiceResult<pb::AdeToken> {
        need(request.token_id, "token_id")?;
        let t = self.0.app.ade_get_token(request.token_id).await.map_err(connect_err)?;
        Response::ok(token(&t))
    }

    async fn list_tokens(&self, _ctx: RequestContext, _request: ServiceRequest<'_, pb::ListAdeTokensRequest>) -> ServiceResult<pb::ListAdeTokensResponse> {
        let t = self.0.app.ade_list_tokens().await.map_err(connect_err)?;
        Response::ok(pb::ListAdeTokensResponse { tokens: t.iter().map(token).collect(), ..Default::default() })
    }

    async fn delete_token(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::DeleteAdeTokenRequest>) -> ServiceResult<pb::DeleteAdeTokenResponse> {
        need(request.token_id, "token_id")?;
        self.0.app.ade_delete_token(request.token_id, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(pb::DeleteAdeTokenResponse::default())
    }

    async fn refresh_account(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::RefreshAdeAccountRequest>) -> ServiceResult<pb::AdeToken> {
        need(request.token_id, "token_id")?;
        let t = self.0.app.ade_refresh_account(request.token_id).await.map_err(connect_err)?;
        Response::ok(token(&t))
    }

    async fn set_default_profile(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::SetAdeDefaultProfileRequest>) -> ServiceResult<pb::AdeToken> {
        need(request.token_id, "token_id")?;
        let p = Some(request.profile_id).filter(|p| !p.is_empty());
        let t = self.0.app.ade_set_default_profile(request.token_id, p, request.auto_assign).await.map_err(connect_err)?;
        Response::ok(token(&t))
    }

    async fn sync_now(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::SyncAdeNowRequest>) -> ServiceResult<pb::AdeToken> {
        need(request.token_id, "token_id")?;
        let t = self.0.app.ade_sync_now(request.token_id).await.map_err(connect_err)?;
        Response::ok(token(&t))
    }

    async fn create_profile(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::CreateAdeProfileRequest>) -> ServiceResult<pb::AdeProfile> {
        need(request.token_id, "token_id")?;
        need(request.name, "name")?;
        let settings = settings_of(request.settings_json)?;
        let identity = identity_of(request.identity_source)?;
        let p = self.0.app.ade_create_profile_with(request.token_id, request.name, settings, identity, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(profile(&p, &self.public_url().await))
    }

    async fn redefine_profile(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::RedefineAdeProfileRequest>) -> ServiceResult<pb::AdeProfile> {
        need(request.profile_id, "profile_id")?;
        let settings = if request.settings_json.trim().is_empty() { None } else { Some(settings_of(request.settings_json)?) };
        // Empty keeps what is stored; "default" goes back to the setting; "scep" and "acme" choose.
        match request.identity_source {
            "" => {}
            "default" => {
                self.0.app.ade_set_profile_identity(request.profile_id, None).await.map_err(connect_err)?;
            }
            other => {
                let kind = identity_of(other)?;
                self.0.app.ade_set_profile_identity(request.profile_id, kind).await.map_err(connect_err)?;
            }
        }
        let p = self.0.app.ade_redefine_profile(request.profile_id, settings, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(profile(&p, &self.public_url().await))
    }

    async fn get_profile(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::GetAdeProfileRequest>) -> ServiceResult<pb::AdeProfile> {
        need(request.profile_id, "profile_id")?;
        let p = self.0.app.ade_get_profile(request.profile_id).await.map_err(connect_err)?;
        Response::ok(profile(&p, &self.public_url().await))
    }

    async fn list_profiles(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::ListAdeProfilesRequest>) -> ServiceResult<pb::ListAdeProfilesResponse> {
        let req = request.to_owned_message();
        let after = decode_token(&req.page_token)?;
        let limit = page_limit(req.limit);
        let token_id = Some(req.token_id.as_str()).filter(|t| !t.is_empty());
        let rows = self.0.app.ade_list_profiles(token_id, limit + 1, after.as_deref()).await.map_err(connect_err)?;
        let (rows, more) = split_page(rows, limit);
        let next = if more { rows.last().map(|r| encode_token(&r.id)) } else { None };
        let public = self.public_url().await;
        Response::ok(pb::ListAdeProfilesResponse { profiles: rows.iter().map(|p| profile(p, &public)).collect(), next_page_token: next.unwrap_or_default(), ..Default::default() })
    }

    async fn delete_profile(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::DeleteAdeProfileRequest>) -> ServiceResult<pb::DeleteAdeProfileResponse> {
        need(request.profile_id, "profile_id")?;
        self.0.app.ade_delete_profile(request.profile_id).await.map_err(connect_err)?;
        Response::ok(pb::DeleteAdeProfileResponse::default())
    }

    async fn assign_profile(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::AssignAdeProfileRequest>) -> ServiceResult<pb::AssignAdeProfileResponse> {
        need(request.profile_id, "profile_id")?;
        let req = request.to_owned_message();
        let rows = self.0.app.ade_assign_profile(&req.profile_id, &req.serials, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(assignments(rows))
    }

    async fn remove_profile(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::RemoveAdeProfileRequest>) -> ServiceResult<pb::AssignAdeProfileResponse> {
        need(request.token_id, "token_id")?;
        let req = request.to_owned_message();
        let rows = self.0.app.ade_remove_profile(&req.token_id, &req.serials, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(assignments(rows))
    }

    async fn list_devices(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::ListAdeDevicesRequest>) -> ServiceResult<pb::ListAdeDevicesResponse> {
        let req = request.to_owned_message();
        // The page token is the last row's token id and serial number.
        let after = decode_token(&req.page_token)?;
        let after = match &after {
            Some(a) => Some(a.split_once('\n').ok_or_else(|| ConnectError::invalid_argument("page_token is not valid: use the next_page_token of the previous response"))?),
            None => None,
        };
        let limit = page_limit(req.limit);
        let non_empty = |s: &str| Some(s.to_owned()).filter(|s| !s.is_empty());
        let (token_id, status, prefix) = (non_empty(&req.token_id), non_empty(&req.profile_status), non_empty(&req.serial_prefix));
        let filter = AdeDeviceFilter { token_id: token_id.as_deref(), profile_status: status.as_deref(), serial_prefix: prefix.as_deref(), include_deleted: req.include_deleted };
        let rows = self.0.app.ade_list_devices(&filter, limit + 1, after).await.map_err(connect_err)?;
        let (rows, more) = split_page(rows, limit);
        let next = if more { rows.last().map(|r| encode_token(&format!("{}\n{}", r.token_id, r.device.serial))) } else { None };
        Response::ok(pb::ListAdeDevicesResponse { devices: rows.iter().map(device).collect(), next_page_token: next.unwrap_or_default(), ..Default::default() })
    }

    async fn get_device(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::GetAdeDeviceRequest>) -> ServiceResult<pb::AdeDevice> {
        need(request.serial, "serial")?;
        let token_id = Some(request.token_id).filter(|t| !t.is_empty());
        let d = self.0.app.ade_get_device(token_id, request.serial).await.map_err(connect_err)?;
        Response::ok(device(&d))
    }
}
