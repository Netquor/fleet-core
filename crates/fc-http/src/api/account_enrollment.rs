//! AccountEnrollmentService: the grants a product mints for people who signed in, so their devices can enroll with account
//! sign-in (Apple's `mdm-byod` and `mdm-adde`).

use super::apple_business::identity_of;
use super::convert::{connect_err, decode_token, encode_token, page_limit, split_page, ts_opt};
use super::settings::actor;
use crate::Shared;
use fc_api::connectrpc::error::ConnectError;
use fc_api::connectrpc::{RequestContext, Response, ServiceRequest, ServiceResult};
use fc_api::v1 as pb;
use fc_app::{AccountGrant, AccountMode, GrantState, NewAccountGrant};
use std::sync::Arc;
use std::time::Duration;

pub(crate) struct AccountEnrollments(pub Arc<Shared>);

fn state(s: GrantState) -> pb::AccountGrantState {
    match s {
        GrantState::Active => pb::AccountGrantState::ACCOUNT_GRANT_STATE_ACTIVE,
        GrantState::Redeemed => pb::AccountGrantState::ACCOUNT_GRANT_STATE_REDEEMED,
        GrantState::Used => pb::AccountGrantState::ACCOUNT_GRANT_STATE_USED,
        GrantState::Expired => pb::AccountGrantState::ACCOUNT_GRANT_STATE_EXPIRED,
        GrantState::Revoked => pb::AccountGrantState::ACCOUNT_GRANT_STATE_REVOKED,
    }
}

fn state_filter(s: pb::AccountGrantState) -> Option<GrantState> {
    match s {
        pb::AccountGrantState::ACCOUNT_GRANT_STATE_UNSPECIFIED => None,
        pb::AccountGrantState::ACCOUNT_GRANT_STATE_ACTIVE => Some(GrantState::Active),
        pb::AccountGrantState::ACCOUNT_GRANT_STATE_REDEEMED => Some(GrantState::Redeemed),
        pb::AccountGrantState::ACCOUNT_GRANT_STATE_USED => Some(GrantState::Used),
        pb::AccountGrantState::ACCOUNT_GRANT_STATE_EXPIRED => Some(GrantState::Expired),
        pb::AccountGrantState::ACCOUNT_GRANT_STATE_REVOKED => Some(GrantState::Revoked),
    }
}

fn mode_of(m: &str) -> pb::AccountEnrollmentMode {
    match AccountMode::parse(m) {
        Some(AccountMode::Byod) => pb::AccountEnrollmentMode::ACCOUNT_ENROLLMENT_MODE_BYOD,
        Some(AccountMode::Adde) => pb::AccountEnrollmentMode::ACCOUNT_ENROLLMENT_MODE_ADDE,
        None => pb::AccountEnrollmentMode::ACCOUNT_ENROLLMENT_MODE_UNSPECIFIED,
    }
}

fn grant(g: &AccountGrant) -> pb::AccountGrant {
    pb::AccountGrant {
        id: g.id.clone(),
        state: state(g.state).into(),
        user_identifier: g.user_identifier.clone(),
        managed_apple_id: g.managed_apple_id.clone(),
        mode: mode_of(&g.mode).into(),
        identity_source: g.identity_source.clone().unwrap_or_default(),
        params_json: serde_json::to_string(&g.params).unwrap_or_else(|_| "{}".into()),
        note: g.note.clone(),
        expires_at: ts_opt(Some(g.expires_at)),
        created_at: ts_opt(Some(g.created_at)),
        created_by: g.created_by.clone(),
        redeemed_at: ts_opt(g.redeemed_at),
        token_expires_at: ts_opt(g.token_expires_at),
        profile_fetches: u32::try_from(g.profile_uses).unwrap_or_default(),
        revoked_at: ts_opt(g.revoked_at),
        revoked_by: g.revoked_by.clone(),
        ..Default::default()
    }
}

#[allow(refining_impl_trait)]
impl pb::AccountEnrollmentService for AccountEnrollments {
    async fn mint_grant(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::MintAccountGrantRequest>) -> ServiceResult<pb::MintAccountGrantResponse> {
        let req = request.to_owned_message();
        let mode = match req.mode.as_known() {
            Some(pb::AccountEnrollmentMode::ACCOUNT_ENROLLMENT_MODE_BYOD) => AccountMode::Byod,
            Some(pb::AccountEnrollmentMode::ACCOUNT_ENROLLMENT_MODE_ADDE) => AccountMode::Adde,
            _ => return Err(ConnectError::invalid_argument("mode is BYOD (User Enrollment) or ADDE (account-driven device enrollment)")),
        };
        let params = if req.params_json.trim().is_empty() {
            Default::default()
        } else {
            let v: serde_json::Value = serde_json::from_str(&req.params_json).map_err(|e| ConnectError::invalid_argument(format!("params_json is not valid JSON: {e}")))?;
            fc_domain::link::parse_params(&v).map_err(|e| ConnectError::invalid_argument(e.to_string()))?
        };
        let n = NewAccountGrant {
            user_identifier: req.user_identifier,
            managed_apple_id: req.managed_apple_id,
            mode,
            params,
            expires_in: (req.expires_in_seconds > 0).then(|| Duration::from_secs(u64::from(req.expires_in_seconds))),
            identity_source: identity_of(&req.identity_source)?,
            note: req.note,
        };
        let m = self.0.app.mint_account_grant(n, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(pb::MintAccountGrantResponse { grant: grant(&m.grant).into(), secret: m.secret, authenticate_url: m.authenticate_url.unwrap_or_default(), ..Default::default() })
    }

    async fn list_grants(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::ListAccountGrantsRequest>) -> ServiceResult<pb::ListAccountGrantsResponse> {
        let req = request.to_owned_message();
        let filter = match req.state.as_known() {
            Some(s) => state_filter(s),
            None => return Err(ConnectError::invalid_argument("state is not one this API knows")),
        };
        let after = decode_token(&req.page_token)?;
        let limit = page_limit(req.limit);
        let user = Some(req.user_identifier.as_str()).filter(|u| !u.is_empty());
        let rows = self.0.app.list_account_grants(filter, user, limit + 1, after.as_deref()).await.map_err(connect_err)?;
        let (rows, more) = split_page(rows, limit);
        let next = if more { rows.last().map(|r| encode_token(&r.id)) } else { None };
        Response::ok(pb::ListAccountGrantsResponse { grants: rows.iter().map(grant).collect(), next_page_token: next.unwrap_or_default(), ..Default::default() })
    }

    async fn revoke_grant(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::RevokeAccountGrantRequest>) -> ServiceResult<pb::RevokeAccountGrantResponse> {
        if request.id.is_empty() {
            return Err(ConnectError::invalid_argument("id is required"));
        }
        let revoked = self.0.app.revoke_account_grant(request.id, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(pb::RevokeAccountGrantResponse { revoked, ..Default::default() })
    }
}
