//! VaultService over `fc_app`. A secret's value appears in the response of `Reveal` and nowhere else: not in a log line, a
//! metric label, an error or an event.

use super::convert::{connect_err, decode_token, encode_token, page_limit, split_page, ts_opt};
use super::settings::actor;
use crate::Shared;
use fc_api::connectrpc::error::ConnectError;
use fc_api::connectrpc::{RequestContext, Response, ServiceRequest, ServiceResult};
use fc_api::v1 as pb;
use fc_app::{StartParams, VaultAccess, VaultMeta};
use fc_domain::vault::SecretKind;
use std::sync::Arc;

pub(crate) struct Vault(pub Arc<Shared>);

fn kind(s: &str) -> Result<SecretKind, ConnectError> {
    SecretKind::parse(s).ok_or_else(|| ConnectError::invalid_argument(format!("kind {s:?} is not one of {}", SecretKind::ALL.iter().map(|k| k.as_str()).collect::<Vec<_>>().join(", "))))
}

fn need(v: &str, what: &str) -> Result<(), ConnectError> {
    if v.is_empty() {
        Err(ConnectError::invalid_argument(format!("{what} is required")))
    } else {
        Ok(())
    }
}

fn secret(m: &VaultMeta) -> pb::VaultSecret {
    pb::VaultSecret { device: m.device.clone(), kind: m.kind.clone(), version: u32::try_from(m.version).unwrap_or_default(), state: m.state.clone(), created_at: ts_opt(Some(m.created_at)), created_by: m.created_by.clone(), source: m.source.clone(), ..Default::default() }
}

fn access(a: &VaultAccess) -> pb::VaultAccess {
    pb::VaultAccess {
        seq: u64::try_from(a.seq).unwrap_or_default(),
        device: a.device.clone(),
        kind: a.kind.clone(),
        version: a.version.and_then(|v| u32::try_from(v).ok()).unwrap_or_default(),
        action: a.action.clone(),
        who: a.who.clone(),
        reason: a.reason.clone(),
        at: ts_opt(Some(a.at)),
        ..Default::default()
    }
}

#[allow(refining_impl_trait)]
impl pb::VaultService for Vault {
    async fn list(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::ListVaultRequest>) -> ServiceResult<pb::ListVaultResponse> {
        need(request.device, "device")?;
        let l = self.0.app.vault_list(request.device).await.map_err(connect_err)?;
        Response::ok(pb::ListVaultResponse { secrets: l.secrets.iter().map(secret).collect(), bootstrap_token: l.bootstrap_token, ..Default::default() })
    }

    async fn store(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::StoreSecretRequest>) -> ServiceResult<pb::StoreSecretResponse> {
        let req = request.to_owned_message();
        need(&req.device, "device")?;
        let v = self.0.app.vault_store(&req.device, kind(&req.kind)?, &req.value, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(pb::StoreSecretResponse { version: u32::try_from(v).unwrap_or_default(), ..Default::default() })
    }

    async fn reveal(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::RevealSecretRequest>) -> ServiceResult<pb::RevealSecretResponse> {
        let req = request.to_owned_message();
        need(&req.device, "device")?;
        let version = (req.version > 0).then(|| i32::try_from(req.version).unwrap_or(i32::MAX));
        let r = self.0.app.vault_reveal(&req.device, kind(&req.kind)?, version, &actor(&ctx), &req.reason).await.map_err(connect_err)?;
        Response::ok(pb::RevealSecretResponse {
            kind: r.kind.as_str().to_owned(),
            version: u32::try_from(r.version).unwrap_or_default(),
            state: r.state,
            created_at: ts_opt(Some(r.created_at)),
            created_by: r.created_by,
            value: r.value.to_string(),
            ..Default::default()
        })
    }

    async fn rotate(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::RotateSecretRequest>) -> ServiceResult<pb::RotateSecretResponse> {
        let req = request.to_owned_message();
        need(&req.device, "device")?;
        let params = StartParams { password: Some(req.password).filter(|p| !p.is_empty()), new_password: Some(req.new_password).filter(|p| !p.is_empty()), clear: req.clear, ..Default::default() };
        let id = self.0.app.vault_rotate(&req.device, kind(&req.kind)?, params, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(pb::RotateSecretResponse { workflow_id: id, ..Default::default() })
    }

    async fn audit(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::VaultAuditRequest>) -> ServiceResult<pb::VaultAuditResponse> {
        let req = request.to_owned_message();
        let before = match decode_token(&req.page_token)? {
            None => None,
            Some(t) => Some(t.parse::<i64>().map_err(|_| ConnectError::invalid_argument("page_token is not valid: use the next_page_token of the previous response"))?),
        };
        let limit = page_limit(req.limit);
        let (device, who) = (Some(req.device).filter(|d| !d.is_empty()), Some(req.who).filter(|w| !w.is_empty()));
        let rows = self.0.app.vault_audit(device.as_deref(), who.as_deref(), before, limit + 1).await.map_err(connect_err)?;
        let (rows, more) = split_page(rows, limit);
        let next = if more { rows.last().map(|r| encode_token(&r.seq.to_string())) } else { None };
        Response::ok(pb::VaultAuditResponse { entries: rows.iter().map(access).collect(), next_page_token: next.unwrap_or_default(), ..Default::default() })
    }
}
