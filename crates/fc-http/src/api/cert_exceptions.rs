//! CertExceptionService: requests the certificate rules refused, listed and decided over `fc_app`.

use super::convert::{connect_err, decode_token, encode_token, page_limit, split_page, ts};
use super::settings::actor;
use crate::Shared;
use fc_api::buffa::{Inline, MessageField};
use fc_api::buffa_types::google::protobuf::Timestamp;
use fc_api::connectrpc::error::ConnectError;
use fc_api::connectrpc::{RequestContext, Response, ServiceRequest, ServiceResult};
use fc_api::v1 as pb;
use fc_app::{CertExceptionReason, CertExceptionState, DecideTarget, ExceptionDecision};
use std::sync::Arc;

pub(crate) struct CertExceptions(pub Arc<Shared>);

pub(crate) fn state(s: CertExceptionState) -> pb::CertExceptionState {
    match s {
        CertExceptionState::Pending => pb::CertExceptionState::CERT_EXCEPTION_STATE_PENDING,
        CertExceptionState::Approved => pb::CertExceptionState::CERT_EXCEPTION_STATE_APPROVED,
        CertExceptionState::Denied => pb::CertExceptionState::CERT_EXCEPTION_STATE_DENIED,
    }
}

pub(crate) fn reason(r: CertExceptionReason) -> pb::CertExceptionReason {
    match r {
        CertExceptionReason::CertificateInUse => pb::CertExceptionReason::CERT_EXCEPTION_REASON_CERTIFICATE_IN_USE,
        CertExceptionReason::NoCertificateOnRecord => pb::CertExceptionReason::CERT_EXCEPTION_REASON_NO_CERTIFICATE_ON_RECORD,
    }
}

/// The state a list is filtered by: unspecified means every state.
pub(crate) fn state_filter(s: pb::CertExceptionState) -> Option<CertExceptionState> {
    match s {
        pb::CertExceptionState::CERT_EXCEPTION_STATE_UNSPECIFIED => None,
        pb::CertExceptionState::CERT_EXCEPTION_STATE_PENDING => Some(CertExceptionState::Pending),
        pb::CertExceptionState::CERT_EXCEPTION_STATE_APPROVED => Some(CertExceptionState::Approved),
        pb::CertExceptionState::CERT_EXCEPTION_STATE_DENIED => Some(CertExceptionState::Denied),
    }
}

/// What a caller decides. Only APPROVED and DENIED are decisions.
pub(crate) fn decision(s: pb::CertExceptionState) -> Result<ExceptionDecision, ConnectError> {
    match s {
        pb::CertExceptionState::CERT_EXCEPTION_STATE_APPROVED => Ok(ExceptionDecision::Approve),
        pb::CertExceptionState::CERT_EXCEPTION_STATE_DENIED => Ok(ExceptionDecision::Deny),
        pb::CertExceptionState::CERT_EXCEPTION_STATE_UNSPECIFIED => {
            Err(ConnectError::invalid_argument("decision is required: use CERT_EXCEPTION_STATE_APPROVED or CERT_EXCEPTION_STATE_DENIED"))
        }
        pb::CertExceptionState::CERT_EXCEPTION_STATE_PENDING => {
            Err(ConnectError::invalid_argument("PENDING is not a decision: use CERT_EXCEPTION_STATE_APPROVED or CERT_EXCEPTION_STATE_DENIED"))
        }
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[usize::from(b >> 4)] as char);
        s.push(DIGITS[usize::from(b & 15)] as char);
    }
    s
}

fn ts_opt(t: Option<time::OffsetDateTime>) -> MessageField<Timestamp, Inline<Timestamp>> {
    t.map(ts).into()
}

fn exception(e: &fc_app::CertException) -> pb::CertException {
    pb::CertException {
        id: u64::try_from(e.id).unwrap_or_default(),
        enrollment_id: e.enrollment_id.0.clone(),
        cert_sha256: hex(&e.cert_sha256),
        cert_subject: e.cert_subject.clone(),
        reason: reason(e.reason).into(),
        conflicting_enrollment_ids: e.conflicts.iter().map(|c| c.0.clone()).collect(),
        state: state(e.state).into(),
        attempts: u32::try_from(e.attempts).unwrap_or_default(),
        first_seen_at: ts_opt(Some(e.first_seen_at)),
        last_seen_at: ts_opt(Some(e.last_seen_at)),
        decided_at: ts_opt(e.decided_at),
        decided_by: e.decided_by.clone(),
        note: e.note.clone(),
        ..Default::default()
    }
}

#[allow(refining_impl_trait)]
impl pb::CertExceptionService for CertExceptions {
    async fn list(&self, _ctx: RequestContext, request: ServiceRequest<'_, pb::ListCertExceptionsRequest>) -> ServiceResult<pb::ListCertExceptionsResponse> {
        let req = request.to_owned_message();
        let filter = match req.state.as_known() {
            Some(s) => state_filter(s),
            None => return Err(ConnectError::invalid_argument("state is not one this API knows")),
        };
        let after = match decode_token(&req.page_token)? {
            None => None,
            Some(t) => Some(t.parse::<i64>().map_err(|_| ConnectError::invalid_argument("page_token is not valid: use the next_page_token of the previous response"))?),
        };
        let limit = page_limit(req.limit);
        // One row more than the page tells whether there is a next page.
        let rows = self.0.app.list_cert_exceptions(filter, limit + 1, after).await.map_err(connect_err)?;
        let (rows, more) = split_page(rows, limit);
        let next = if more { rows.last().map(|r| encode_token(&r.id.to_string())) } else { None };
        Response::ok(pb::ListCertExceptionsResponse {
            exceptions: rows.iter().map(exception).collect(),
            next_page_token: next.unwrap_or_default(),
            ..Default::default()
        })
    }

    async fn decide(&self, ctx: RequestContext, request: ServiceRequest<'_, pb::DecideCertExceptionsRequest>) -> ServiceResult<pb::DecideCertExceptionsResponse> {
        let req = request.to_owned_message();
        let decided_as = match req.decision.as_known() {
            Some(s) => decision(s)?,
            None => return Err(ConnectError::invalid_argument("decision is not one this API knows: use CERT_EXCEPTION_STATE_APPROVED or CERT_EXCEPTION_STATE_DENIED")),
        };
        let target = if req.all_pending {
            DecideTarget::AllPending
        } else {
            let ids = req
                .ids
                .iter()
                .map(|i| i64::try_from(*i).map_err(|_| ConnectError::invalid_argument(format!("exception id {i} does not exist"))))
                .collect::<Result<Vec<_>, _>>()?;
            DecideTarget::Ids(ids)
        };
        let (decided, unknown) = self.0.app.decide_cert_exceptions(target, decided_as, &req.note, &actor(&ctx)).await.map_err(connect_err)?;
        Response::ok(pb::DecideCertExceptionsResponse {
            decided: u32::try_from(decided).unwrap_or(u32::MAX),
            unknown_ids: unknown.into_iter().filter_map(|i| u64::try_from(i).ok()).collect(),
            ..Default::default()
        })
    }
}
