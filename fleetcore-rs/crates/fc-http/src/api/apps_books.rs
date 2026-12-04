//! AppsAndBooksService over `fc_app`. No call returns a service token.

use super::convert::{connect_err, decode_token, encode_token, page_limit, split_page, ts_opt};
use super::settings::actor;
use crate::Shared;
use fc_api::connectrpc::error::ConnectError;
use fc_api::connectrpc::{RequestContext, Response, ServiceRequest, ServiceResult};
use fc_api::v1 as pb;
use fc_app::{AppsToken, LicenseTarget, LicenseRow};
use fc_domain::vpp::{Asset, Want};
use fc_domain::EnrollmentId;
use std::sync::Arc;

pub(crate) struct AppsAndBooks(pub Arc<Shared>);

fn token(t: &AppsToken) -> pb::AppsToken {
    pb::AppsToken {
        id: t.id.clone(),
        name: t.name.clone(),
        organization: t.org_name.clone(),
        location: t.location_name.clone(),
        country: t.country.clone(),
        expires_at: ts_opt(t.expires_at),
        max_batch: u32::try_from(t.max_batch).unwrap_or_default(),
        sync_state: t.sync_state.clone(),
        sync_message: t.sync_message.clone(),
        synced_at: ts_opt(t.synced_at),
        created_at: ts_opt(Some(t.created_at)),
        ..Default::default()
    }
}

fn asset(a: &Asset) -> pb::AppsAsset {
    pb::AppsAsset {
        adam_id: a.adam_id.clone(),
        product_type: a.product_type.clone(),
        device_assignable: a.device_assignable,
        revocable: a.revocable,
        supported_platforms: a.supported_platforms.clone(),
        total: a.total,
        assigned: a.assigned,
        retired: a.retired,
        available: a.available,
        ..Default::default()
    }
}

fn license(l: &LicenseRow) -> pb::AppsLicense {
    pb::AppsLicense {
        adam_id: l.adam_id.clone(),
        serial_number: l.serial_number.clone(),
        desired: l.desired.as_str().to_owned(),
        state: l.state.as_str().to_owned(),
        error: l.error.clone(),
        attempts: u32::try_from(l.attempts).unwrap_or_default(),
        updated_at: ts_opt(Some(l.updated_at)),
        ..Default::default()
    }
}

fn need(v: &str, what: &str) -> Result<(), ConnectError> {
    if v.is_empty() {
        Err(ConnectError::invalid_argument(format!("{what} is required")))
    } else {
        Ok(())
    }
}

#[allow(refining_impl_trait)]
impl pb::AppsAndBooksService for AppsAndBooks {
    async fn put_token(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::PutAppsTokenRequest>) -> ServiceResult<pb::AppsToken> {
        let req = request.to_owned_message();
        need(&req.name, "name")?;
        need(&req.service_token, "service_token")?;
        let t = self.0.app.put_apps_token(&req.name, &req.service_token, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(token(&t))
    }

    async fn get_token(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::GetAppsTokenRequest>) -> ServiceResult<pb::AppsToken> {
        need(request.token, "token")?;
        Response::ok(token(&self.0.app.get_apps_token(request.token).await.map_err(connect_err)?))
    }

    async fn list_tokens(&self, _ctx: RequestContext, _request: ServiceRequest<'_, pb::ListAppsTokensRequest>) -> ServiceResult<pb::ListAppsTokensResponse> {
        let rows = self.0.app.list_apps_tokens().await.map_err(connect_err)?;
        Response::ok(pb::ListAppsTokensResponse { tokens: rows.iter().map(token).collect(), ..Default::default() })
    }

    async fn delete_token(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::DeleteAppsTokenRequest>) -> ServiceResult<pb::DeleteAppsTokenResponse> {
        need(request.token, "token")?;
        self.0.app.delete_apps_token(request.token, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(pb::DeleteAppsTokenResponse::default())
    }

    async fn sync_now(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::SyncAppsRequest>) -> ServiceResult<pb::AppsToken> {
        need(request.token, "token")?;
        Response::ok(token(&self.0.app.request_apps_sync(request.token).await.map_err(connect_err)?))
    }

    async fn list_assets(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::ListAppsAssetsRequest>) -> ServiceResult<pb::ListAppsAssetsResponse> {
        let req = request.to_owned_message();
        need(&req.token, "token")?;
        let after = decode_token(&req.page_token)?.unwrap_or_default();
        let limit = page_limit(req.limit);
        let rows = self.0.app.list_apps_assets(&req.token, &after, limit + 1).await.map_err(connect_err)?;
        let (rows, more) = split_page(rows, limit);
        let next = if more { rows.last().map(|r| encode_token(&r.adam_id)) } else { None };
        Response::ok(pb::ListAppsAssetsResponse { assets: rows.iter().map(asset).collect(), next_page_token: next.unwrap_or_default(), ..Default::default() })
    }

    async fn request_licenses(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::RequestLicensesRequest>) -> ServiceResult<pb::RequestLicensesResponse> {
        let req = request.to_owned_message();
        let want = match req.want.as_str() {
            "" | "assigned" => Want::Assigned,
            "revoked" => Want::Revoked,
            other => return Err(ConnectError::invalid_argument(format!("want is assigned or revoked, not {other:?}"))),
        };
        let target = LicenseTarget { serials: req.serial_numbers, enrollment_ids: req.enrollment_ids.into_iter().map(EnrollmentId).collect(), group_id: req.group_id };
        let out = self.0.app.request_licenses(&req.token, &req.adam_ids, &target, want, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(pb::RequestLicensesResponse { written: out.written, no_serial_ids: out.no_serial, ..Default::default() })
    }

    async fn list_licenses(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::ListLicensesRequest>) -> ServiceResult<pb::ListLicensesResponse> {
        let req = request.to_owned_message();
        need(&req.token, "token")?;
        let after = decode_token(&req.page_token)?.map(|t| t.split_once('|').map(|(a, s)| (a.to_owned(), s.to_owned()))).map(|o| o.ok_or_else(|| ConnectError::invalid_argument("page_token is not valid: use the next_page_token of the previous response"))).transpose()?;
        let limit = page_limit(req.limit);
        let filter = |s: &str| Some(s.to_owned()).filter(|s| !s.is_empty());
        let (adam, serial, state) = (filter(&req.adam_id), filter(&req.serial_number), filter(&req.state));
        let rows = self
            .0
            .app
            .list_apps_licenses(&req.token, adam.as_deref(), serial.as_deref(), state.as_deref(), after.as_ref().map(|(a, s)| (a.as_str(), s.as_str())), limit + 1)
            .await
            .map_err(connect_err)?;
        let (rows, more) = split_page(rows, limit);
        let next = if more { rows.last().map(|r| encode_token(&format!("{}|{}", r.adam_id, r.serial_number))) } else { None };
        Response::ok(pb::ListLicensesResponse { licenses: rows.iter().map(license).collect(), next_page_token: next.unwrap_or_default(), ..Default::default() })
    }
}
