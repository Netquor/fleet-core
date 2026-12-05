//! EnrollmentLinkService: mint, list and revoke enrollment codes, and fetch the profile for one.

use super::convert::{connect_err, decode_token, encode_token, page_limit, split_page, ts_opt};
use super::settings::actor;
use crate::enroll::profile_bytes;
use crate::Shared;
use fc_api::connectrpc::error::ConnectError;
use fc_api::connectrpc::{RequestContext, Response, ServiceRequest, ServiceResult};
use fc_api::v1 as pb;
use fc_app::{EnrollmentLink, LinkState, NewLink};
use fc_domain::EnrollmentMode;
use std::sync::Arc;
use std::time::Duration;

pub(crate) struct EnrollmentLinks(pub Arc<Shared>);

fn state(s: LinkState) -> pb::EnrollmentLinkState {
    match s {
        LinkState::Active => pb::EnrollmentLinkState::ENROLLMENT_LINK_STATE_ACTIVE,
        LinkState::Expired => pb::EnrollmentLinkState::ENROLLMENT_LINK_STATE_EXPIRED,
        LinkState::UsedUp => pb::EnrollmentLinkState::ENROLLMENT_LINK_STATE_USED_UP,
        LinkState::Revoked => pb::EnrollmentLinkState::ENROLLMENT_LINK_STATE_REVOKED,
    }
}

fn state_filter(s: pb::EnrollmentLinkState) -> Option<LinkState> {
    match s {
        pb::EnrollmentLinkState::ENROLLMENT_LINK_STATE_UNSPECIFIED => None,
        pb::EnrollmentLinkState::ENROLLMENT_LINK_STATE_ACTIVE => Some(LinkState::Active),
        pb::EnrollmentLinkState::ENROLLMENT_LINK_STATE_EXPIRED => Some(LinkState::Expired),
        pb::EnrollmentLinkState::ENROLLMENT_LINK_STATE_USED_UP => Some(LinkState::UsedUp),
        pb::EnrollmentLinkState::ENROLLMENT_LINK_STATE_REVOKED => Some(LinkState::Revoked),
    }
}

fn mode_of(mode: pb::EnrollmentLinkMode, managed_apple_id: &str) -> EnrollmentMode {
    match mode {
        pb::EnrollmentLinkMode::ENROLLMENT_LINK_MODE_USER_ENROLLMENT => EnrollmentMode::UserEnrollment { managed_apple_id: managed_apple_id.to_owned() },
        pb::EnrollmentLinkMode::ENROLLMENT_LINK_MODE_ACCOUNT_DRIVEN_DEVICE => EnrollmentMode::AccountDrivenDevice { managed_apple_id: managed_apple_id.to_owned() },
        _ => EnrollmentMode::Device,
    }
}

fn link(l: &EnrollmentLink) -> pb::EnrollmentLink {
    let mode = match &l.mode {
        EnrollmentMode::Device => pb::EnrollmentLinkMode::ENROLLMENT_LINK_MODE_DEVICE,
        EnrollmentMode::UserEnrollment { .. } => pb::EnrollmentLinkMode::ENROLLMENT_LINK_MODE_USER_ENROLLMENT,
        EnrollmentMode::AccountDrivenDevice { .. } => pb::EnrollmentLinkMode::ENROLLMENT_LINK_MODE_ACCOUNT_DRIVEN_DEVICE,
    };
    pb::EnrollmentLink {
        id: l.id.clone(),
        state: state(l.state).into(),
        mode: mode.into(),
        managed_apple_id: l.mode.managed_apple_id().unwrap_or_default().to_owned(),
        params_json: serde_json::to_string(&l.params).unwrap_or_else(|_| "{}".into()),
        max_uses: u32::try_from(l.max_uses).unwrap_or_default(),
        uses: u32::try_from(l.uses).unwrap_or_default(),
        expires_at: ts_opt(Some(l.expires_at)),
        created_at: ts_opt(Some(l.created_at)),
        created_by: l.created_by.clone(),
        revoked_at: ts_opt(l.revoked_at),
        revoked_by: l.revoked_by.clone(),
        note: l.note.clone(),
        identity_source: l.identity_source.map(|i| i.as_str().to_owned()).unwrap_or_default(),
        ..Default::default()
    }
}

#[allow(refining_impl_trait)]
impl pb::EnrollmentLinkService for EnrollmentLinks {
    async fn mint(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::MintEnrollmentLinkRequest>) -> ServiceResult<pb::MintEnrollmentLinkResponse> {
        let req = request.to_owned_message();
        let mode = match req.mode.as_known() {
            Some(m) => mode_of(m, req.managed_apple_id.trim()),
            None => return Err(ConnectError::invalid_argument("mode is not one this API knows")),
        };
        let params = if req.params_json.trim().is_empty() {
            Default::default()
        } else {
            let v: serde_json::Value = serde_json::from_str(&req.params_json).map_err(|e| ConnectError::invalid_argument(format!("params_json is not valid JSON: {e}")))?;
            fc_domain::link::parse_params(&v).map_err(|e| ConnectError::invalid_argument(e.to_string()))?
        };
        let n = NewLink {
            mode,
            params,
            expires_in: (req.expires_in_seconds > 0).then(|| Duration::from_secs(u64::from(req.expires_in_seconds))),
            max_uses: (req.max_uses > 0).then_some(req.max_uses),
            note: req.note,
            identity_source: super::apple_business::identity_of(&req.identity_source)?,
        };
        let m = self.0.app.mint_link(n, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(pb::MintEnrollmentLinkResponse { link: link(&m.link).into(), code: m.code, enroll_url: m.enroll_url.unwrap_or_default(), ..Default::default() })
    }

    async fn list(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::ListEnrollmentLinksRequest>) -> ServiceResult<pb::ListEnrollmentLinksResponse> {
        let req = request.to_owned_message();
        let filter = match req.state.as_known() {
            Some(s) => state_filter(s),
            None => return Err(ConnectError::invalid_argument("state is not one this API knows")),
        };
        let after = decode_token(&req.page_token)?;
        let limit = page_limit(req.limit);
        let rows = self.0.app.list_links(filter, limit + 1, after.as_deref()).await.map_err(connect_err)?;
        let (rows, more) = split_page(rows, limit);
        let next = if more { rows.last().map(|r| encode_token(&r.id)) } else { None };
        Response::ok(pb::ListEnrollmentLinksResponse { links: rows.iter().map(link).collect(), next_page_token: next.unwrap_or_default(), ..Default::default() })
    }

    async fn revoke(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::RevokeEnrollmentLinkRequest>) -> ServiceResult<pb::RevokeEnrollmentLinkResponse> {
        if request.id.is_empty() {
            return Err(ConnectError::invalid_argument("id is required"));
        }
        let revoked = self.0.app.revoke_link(request.id, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(pb::RevokeEnrollmentLinkResponse { revoked, ..Default::default() })
    }

    async fn profile(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::EnrollmentLinkProfileRequest>) -> ServiceResult<pb::EnrollmentLinkProfileResponse> {
        if request.code.is_empty() {
            return Err(ConnectError::invalid_argument("code is required"));
        }
        let (profile, link_id, signed) = profile_bytes(&self.0.app, Some(request.code)).await.map_err(connect_err)?;
        Response::ok(pb::EnrollmentLinkProfileResponse {
            profile,
            content_type: fc_apple::MOBILECONFIG_CONTENT_TYPE.to_owned(),
            link_id: link_id.unwrap_or_default(),
            signed,
            ..Default::default()
        })
    }
}
