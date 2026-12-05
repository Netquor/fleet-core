//! EnrollmentOriginService: how each enrollment came in (link, Apple Business or account sign-in; SCEP or ACME; attested or
//! not), read from the certificate it enrolled with.

use super::convert::{connect_err, decode_token, enrollment_kind, encode_token, page_limit, split_page, ts_opt};
use crate::Shared;
use fc_api::connectrpc::error::ConnectError;
use fc_api::connectrpc::{RequestContext, Response, ServiceRequest, ServiceResult};
use fc_api::v1 as pb;
use fc_app::EnrollmentOrigin;
use fc_domain::{EnrollmentId, EnrollmentKind};
use std::sync::Arc;

pub(crate) struct EnrollmentOrigins(pub Arc<Shared>);

fn source_name(s: pb::EnrollmentSource) -> Option<&'static str> {
    match s {
        pb::EnrollmentSource::ENROLLMENT_SOURCE_UNSPECIFIED | pb::EnrollmentSource::ENROLLMENT_SOURCE_UNKNOWN => None,
        pb::EnrollmentSource::ENROLLMENT_SOURCE_LINK => Some("link"),
        pb::EnrollmentSource::ENROLLMENT_SOURCE_OPEN => Some("open"),
        pb::EnrollmentSource::ENROLLMENT_SOURCE_APPLE_BUSINESS => Some("ade"),
        pb::EnrollmentSource::ENROLLMENT_SOURCE_ACCOUNT => Some("account"),
    }
}

fn origin(o: &EnrollmentOrigin) -> pb::EnrollmentOrigin {
    let kind = EnrollmentKind::parse(&o.kind).map(enrollment_kind).unwrap_or(pb::EnrollmentKind::ENROLLMENT_KIND_UNSPECIFIED);
    let mut m = pb::EnrollmentOrigin {
        enrollment_id: o.enrollment_id.0.clone(),
        kind: kind.into(),
        serial_number: o.serial_number.clone().unwrap_or_default(),
        source: pb::EnrollmentSource::ENROLLMENT_SOURCE_UNKNOWN.into(),
        ..Default::default()
    };
    if let Some(c) = &o.certificate {
        let text = |k: &str| c.attested.as_ref().and_then(|a| a.get(k)).and_then(serde_json::Value::as_str).unwrap_or_default().to_owned();
        m.source = match c.origin.get("source").and_then(serde_json::Value::as_str) {
            Some("link") => pb::EnrollmentSource::ENROLLMENT_SOURCE_LINK,
            Some("open") => pb::EnrollmentSource::ENROLLMENT_SOURCE_OPEN,
            Some("ade") => pb::EnrollmentSource::ENROLLMENT_SOURCE_APPLE_BUSINESS,
            Some("account") => pb::EnrollmentSource::ENROLLMENT_SOURCE_ACCOUNT,
            // A certificate issued before origins were recorded: if it came from a link, it says so.
            _ if c.link_id.is_some() => pb::EnrollmentSource::ENROLLMENT_SOURCE_LINK,
            _ => pb::EnrollmentSource::ENROLLMENT_SOURCE_UNKNOWN,
        }
        .into();
        m.identity_via = if c.issued_via == "acme" { pb::IdentityVia::IDENTITY_VIA_ACME } else { pb::IdentityVia::IDENTITY_VIA_SCEP }.into();
        m.attested = c.attested.is_some();
        m.attested_serial_number = text("serial_number");
        m.attested_udid = text("udid");
        m.attested_json = c.attested.as_ref().map(ToString::to_string).unwrap_or_default();
        m.link_id = c.link_id.clone().unwrap_or_default();
        m.origin_json = c.origin.to_string();
        m.certificate_serial = c.serial.clone();
        m.certificate_issued_at = ts_opt(Some(c.issued_at));
    }
    m
}

#[allow(refining_impl_trait)]
impl pb::EnrollmentOriginService for EnrollmentOrigins {
    async fn get(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::GetEnrollmentOriginRequest>) -> ServiceResult<pb::EnrollmentOrigin> {
        if request.enrollment_id.is_empty() {
            return Err(ConnectError::invalid_argument("enrollment_id is required"));
        }
        let o = self.0.app.enrollment_origin(&EnrollmentId(request.enrollment_id.to_owned())).await.map_err(connect_err)?;
        Response::ok(origin(&o))
    }

    async fn list(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::ListEnrollmentOriginsRequest>) -> ServiceResult<pb::ListEnrollmentOriginsResponse> {
        let req = request.to_owned_message();
        let source = match req.source.as_known() {
            Some(s) => source_name(s),
            None => return Err(ConnectError::invalid_argument("source is not one this API knows")),
        };
        let via = match req.identity_via.as_known() {
            Some(pb::IdentityVia::IDENTITY_VIA_UNSPECIFIED) => None,
            Some(pb::IdentityVia::IDENTITY_VIA_SCEP) => Some("scep"),
            Some(pb::IdentityVia::IDENTITY_VIA_ACME) => Some("acme"),
            None => return Err(ConnectError::invalid_argument("identity_via is not one this API knows")),
        };
        let after = decode_token(&req.page_token)?.map(EnrollmentId);
        let limit = page_limit(req.limit);
        let rows = self.0.app.list_enrollment_origins(limit + 1, after.as_ref(), source, via).await.map_err(connect_err)?;
        let (rows, more) = split_page(rows, limit);
        let next = if more { rows.last().map(|r| encode_token(r.enrollment_id.as_str())) } else { None };
        Response::ok(pb::ListEnrollmentOriginsResponse { origins: rows.iter().map(origin).collect(), next_page_token: next.unwrap_or_default(), ..Default::default() })
    }
}
