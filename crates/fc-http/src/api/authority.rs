//! AuthorityService: the certificate authority, the certificates it issued, and revoking them.

use super::cert_exceptions::hex;
use super::convert::{connect_err, decode_token, encode_token, page_limit, split_page, ts_opt};
use super::settings::actor;
use crate::Shared;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use fc_api::connectrpc::error::ConnectError;
use fc_api::connectrpc::{RequestContext, Response, ServiceRequest, ServiceResult};
use fc_api::v1 as pb;
use fc_app::{CertFilter, CertState, IssuedCert, RevokeTarget};
use std::sync::Arc;

pub(crate) struct Authorities(pub Arc<Shared>);

pub(crate) fn pem(der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

fn state(s: CertState) -> pb::CertificateState {
    match s {
        CertState::Active => pb::CertificateState::CERTIFICATE_STATE_ACTIVE,
        CertState::Revoked => pb::CertificateState::CERTIFICATE_STATE_REVOKED,
        CertState::Expired => pb::CertificateState::CERTIFICATE_STATE_EXPIRED,
    }
}

fn state_filter(s: pb::CertificateState) -> Option<CertState> {
    match s {
        pb::CertificateState::CERTIFICATE_STATE_UNSPECIFIED => None,
        pb::CertificateState::CERTIFICATE_STATE_ACTIVE => Some(CertState::Active),
        pb::CertificateState::CERTIFICATE_STATE_REVOKED => Some(CertState::Revoked),
        pb::CertificateState::CERTIFICATE_STATE_EXPIRED => Some(CertState::Expired),
    }
}

fn certificate(c: &IssuedCert) -> pb::IssuedCertificate {
    pb::IssuedCertificate {
        serial: c.serial.clone(),
        sha256: hex(&c.sha256),
        subject: c.subject.clone(),
        common_name: c.common_name.clone(),
        state: state(c.state).into(),
        issued_at: ts_opt(Some(c.issued_at)),
        not_after: ts_opt(Some(c.not_after)),
        link_id: c.link_id.clone().unwrap_or_default(),
        enrollment_id: c.enrollment_id.as_ref().map(|e| e.0.clone()).unwrap_or_default(),
        renewed_from: c.renewed_from.clone().unwrap_or_default(),
        revoked_at: ts_opt(c.revoked_at),
        revoked_by: c.revoked_by.clone(),
        revoke_note: c.revoke_note.clone(),
        issued_via: c.issued_via.clone(),
        attested_json: c.attested.as_ref().map(|a| a.to_string()).unwrap_or_default(),
        origin_json: c.origin.to_string(),
        ..Default::default()
    }
}

#[allow(refining_impl_trait)]
impl pb::AuthorityService for Authorities {
    async fn get(&self, _ctx: RequestContext, _request: ServiceRequest<'_, pb::GetAuthorityRequest>) -> ServiceResult<pb::Authority> {
        let a = self.0.app.authority_info().map_err(connect_err)?;
        Response::ok(pb::Authority {
            cert_pem: pem(&a.cert_der),
            subject: a.subject,
            fingerprint_sha256: hex(&a.fingerprint_sha256),
            fingerprint_sha1: hex(&a.fingerprint_sha1),
            not_after: ts_opt(Some(a.not_after)),
            created_at: ts_opt(Some(a.created_at)),
            ..Default::default()
        })
    }

    async fn list_certificates(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::ListCertificatesRequest>) -> ServiceResult<pb::ListCertificatesResponse> {
        let req = request.to_owned_message();
        let st = match req.state.as_known() {
            Some(s) => state_filter(s),
            None => return Err(ConnectError::invalid_argument("state is not one this API knows")),
        };
        let after = match decode_token(&req.page_token)? {
            None => None,
            Some(t) => Some(t.parse::<i64>().map_err(|_| ConnectError::invalid_argument("page_token is not valid: use the next_page_token of the previous response"))?),
        };
        let filter = CertFilter {
            state: st,
            enrollment_id: Some(req.enrollment_id.as_str()).filter(|s| !s.is_empty()),
            link_id: Some(req.link_id.as_str()).filter(|s| !s.is_empty()),
        };
        let limit = page_limit(req.limit);
        let rows = self.0.app.list_certificates(&filter, limit + 1, after).await.map_err(connect_err)?;
        let (rows, more) = split_page(rows, limit);
        let next = if more { rows.last().map(|r| encode_token(&r.seq.to_string())) } else { None };
        Response::ok(pb::ListCertificatesResponse { certificates: rows.iter().map(certificate).collect(), next_page_token: next.unwrap_or_default(), ..Default::default() })
    }

    async fn revoke_certificates(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::RevokeCertificatesRequest>) -> ServiceResult<pb::RevokeCertificatesResponse> {
        let req = request.to_owned_message();
        let given = [!req.serial.is_empty(), !req.enrollment_id.is_empty(), !req.link_id.is_empty()];
        if given.iter().filter(|g| **g).count() != 1 {
            return Err(ConnectError::invalid_argument("give exactly one of serial, enrollment_id and link_id"));
        }
        let target = if given[0] {
            RevokeTarget::Serial(&req.serial)
        } else if given[1] {
            RevokeTarget::Enrollment(&req.enrollment_id)
        } else {
            RevokeTarget::Link(&req.link_id)
        };
        let serials = self.0.app.revoke_certificates(target, &req.note, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(pb::RevokeCertificatesResponse { revoked: u32::try_from(serials.len()).unwrap_or(u32::MAX), serials, ..Default::default() })
    }
}
