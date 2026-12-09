//! Generated messages to and from domain types. The only place that knows both.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use fc_api::connectrpc::error::ConnectError;
use fc_api::buffa::{Inline, MessageField};
use fc_api::buffa_types::google::protobuf::Timestamp;
use fc_api::v1 as pb;
use fc_app::{AppError, Enrollment, QueueEntry, StoredEvent};
use fc_domain::{EnrollmentKind, QueueState};
use time::OffsetDateTime;

/// The Connect error for a failed use case. Nothing internal reaches the caller.
pub(crate) fn connect_err(e: AppError) -> ConnectError {
    match e {
        AppError::NotFound(m) => ConnectError::not_found(m),
        AppError::Invalid(m) => ConnectError::invalid_argument(m),
        // 422 is not a Connect code: the message carries the marker the adapter turns into 422, and the HTTP status
        // override is set too, for a client that reads the status.
        AppError::Unprocessable(m) => ConnectError::invalid_argument(format!("unprocessable: {m}")).with_http_status(axum::http::StatusCode::UNPROCESSABLE_ENTITY),
        AppError::Conflict(m) => ConnectError::already_exists(m),
        AppError::Unauthorized(m) => ConnectError::permission_denied(m),
        AppError::NotConfigured(m) => ConnectError::failed_precondition(m),
        AppError::Unavailable(m) => {
            tracing::warn!(error = %m, "management call failed: unavailable");
            ConnectError::unavailable("the database is not available right now; try again shortly")
        }
        AppError::Internal(m) => {
            tracing::error!(error = %m, "management call failed: internal error");
            ConnectError::internal("internal error")
        }
    }
}

pub(crate) fn ts(t: OffsetDateTime) -> Timestamp {
    Timestamp::from_unix(t.unix_timestamp(), t.nanosecond() as i32)
}

pub(crate) fn ts_opt(t: Option<OffsetDateTime>) -> MessageField<Timestamp, Inline<Timestamp>> {
    t.map(ts).into()
}

pub(crate) fn queue_state(s: QueueState) -> pb::QueueState {
    match s {
        QueueState::Queued => pb::QueueState::QUEUE_STATE_QUEUED,
        QueueState::NotNow => pb::QueueState::QUEUE_STATE_NOT_NOW,
        QueueState::Acknowledged => pb::QueueState::QUEUE_STATE_ACKNOWLEDGED,
        QueueState::Error => pb::QueueState::QUEUE_STATE_ERROR,
        QueueState::FormatError => pb::QueueState::QUEUE_STATE_FORMAT_ERROR,
    }
}

pub(crate) fn enrollment_kind(k: EnrollmentKind) -> pb::EnrollmentKind {
    match k {
        EnrollmentKind::Device => pb::EnrollmentKind::ENROLLMENT_KIND_DEVICE,
        EnrollmentKind::User => pb::EnrollmentKind::ENROLLMENT_KIND_USER,
        EnrollmentKind::UserEnrollmentDevice => pb::EnrollmentKind::ENROLLMENT_KIND_USER_ENROLLMENT_DEVICE,
        EnrollmentKind::UserEnrollment => pb::EnrollmentKind::ENROLLMENT_KIND_USER_ENROLLMENT,
        EnrollmentKind::SharedIpad => pb::EnrollmentKind::ENROLLMENT_KIND_SHARED_IPAD,
    }
}

pub(crate) fn enrollment(e: &Enrollment) -> pb::Enrollment {
    pb::Enrollment {
        id: e.id.0.clone(),
        kind: enrollment_kind(e.kind).into(),
        parent_id: e.parent.as_ref().map(|p| p.0.clone()).unwrap_or_default(),
        enabled: e.enabled,
        serial_number: e.serial_number.clone().unwrap_or_default(),
        model: e.model.clone().unwrap_or_default(),
        os_version: e.os_version.clone().unwrap_or_default(),
        device_name: e.device_name.clone().unwrap_or_default(),
        topic: e.topic.clone().unwrap_or_default(),
        push_invalid: e.push_invalid,
        authenticate_at: ts_opt(e.authenticate_at),
        last_seen_at: ts_opt(e.last_seen_at),
        created_at: ts_opt(Some(e.created_at)),
        ..Default::default()
    }
}

pub(crate) fn queued_command(e: QueueEntry) -> pb::QueuedCommand {
    pb::QueuedCommand {
        command_uuid: e.command_uuid,
        request_type: e.request_type,
        state: queue_state(e.state).into(),
        queued_at: ts_opt(Some(e.queued_at)),
        sent_at: ts_opt(e.sent_at),
        answered_at: ts_opt(e.answered_at),
        result: e.result.unwrap_or_default(),
        correlation_id: e.correlation_id,
        ..Default::default()
    }
}

/// A field of the event's small JSON facts as text (`""` when absent).
fn payload_text(payload: &serde_json::Value, key: &str) -> String {
    payload.get(key).and_then(serde_json::Value::as_str).unwrap_or_default().to_owned()
}

/// A field of the event's small JSON facts as JSON text (`""` when absent). The typed result, the typed error and the
/// enrollment origin are already JSON in the payload; the wire carries them as their JSON so a consumer does not have to
/// know which keys of the payload hold them.
fn payload_json(payload: &serde_json::Value, key: &str) -> String {
    payload.get(key).map(serde_json::Value::to_string).unwrap_or_default()
}

pub(crate) fn event(e: StoredEvent) -> pb::Event {
    pb::Event {
        cursor: cursor_of(&e).into(),
        kind: e.kind.as_str().to_owned(),
        enrollment_id: e.enrollment_id.0,
        at: ts_opt(Some(e.at)),
        payload_json: e.payload.to_string(),
        raw: e.raw.unwrap_or_default(),
        request_type: payload_text(&e.payload, "request_type"),
        correlation_id: payload_text(&e.payload, "correlation_id"),
        result_json: payload_json(&e.payload, "result"),
        error_json: payload_json(&e.payload, "error"),
        origin_json: payload_json(&e.payload, "origin"),
        last_seen_at: e.payload.get("last_seen_at").and_then(serde_json::Value::as_i64).map(|s| Timestamp::from_unix(s, 0)).into(),
        ..Default::default()
    }
}

/// The cursor after an event: the timeline it was committed on, its transaction id and sequence number.
pub(crate) fn cursor_of(e: &StoredEvent) -> pb::EventCursor {
    pb::EventCursor { txid: e.txid, seq: e.seq as u64, timeline: e.timeline.max(0) as u32, ..Default::default() }
}

/// Page sizes: 100 when the caller says nothing, never more than 1000.
pub(crate) fn page_limit(requested: u32) -> i64 {
    if requested == 0 {
        100
    } else {
        i64::from(requested.min(1000))
    }
}

/// Splits what a list call returned when it was asked for one row more than the page: the page, and whether
/// another page follows. The last page therefore has no next token.
pub(crate) fn split_page<T>(mut rows: Vec<T>, limit: i64) -> (Vec<T>, bool) {
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let more = rows.len() > limit;
    rows.truncate(limit);
    (rows, more)
}

/// A page token is opaque to callers: base64 of the keyset value.
pub(crate) fn encode_token(keyset: &str) -> String {
    URL_SAFE_NO_PAD.encode(keyset.as_bytes())
}

pub(crate) fn decode_token(token: &str) -> Result<Option<String>, ConnectError> {
    if token.is_empty() {
        return Ok(None);
    }
    URL_SAFE_NO_PAD
        .decode(token)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(Some)
        .ok_or_else(|| ConnectError::invalid_argument("page_token is not valid: use the next_page_token of the previous response"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fc_domain::EnrollmentId;

    #[test]
    fn tokens_round_trip() {
        assert_eq!(decode_token("").unwrap(), None);
        let t = encode_token("device:with/odd chars é");
        assert_eq!(decode_token(&t).unwrap().as_deref(), Some("device:with/odd chars é"));
        assert!(decode_token("***").is_err());
    }

    #[test]
    fn limits() {
        assert_eq!(page_limit(0), 100);
        assert_eq!(page_limit(7), 7);
        assert_eq!(page_limit(1_000_000), 1000);
    }

    #[test]
    fn the_last_page_has_no_next_page() {
        assert_eq!(split_page(vec![1, 2, 3], 3), (vec![1, 2, 3], false), "a full last page is the last page");
        assert_eq!(split_page(vec![1, 2, 3, 4], 3), (vec![1, 2, 3], true));
        assert_eq!(split_page(Vec::<i32>::new(), 3), (vec![], false));
    }

    #[test]
    fn timestamps() {
        let t = OffsetDateTime::from_unix_timestamp_nanos(1_700_000_000_123_456_789).unwrap();
        let p = ts(t);
        assert_eq!((p.seconds, p.nanos), (1_700_000_000, 123_456_789));
    }

    #[test]
    fn errors_hide_internals() {
        use fc_api::connectrpc::error::ErrorCode;
        let e = connect_err(AppError::Internal("password=hunter2 in sql".into()));
        assert_eq!(e.code, ErrorCode::Internal);
        assert!(!format!("{e:?}").contains("hunter2"));
        assert_eq!(connect_err(AppError::Unavailable("x".into())).code, ErrorCode::Unavailable);
        assert_eq!(connect_err(AppError::NotFound("x".into())).code, ErrorCode::NotFound);
        assert_eq!(connect_err(AppError::Invalid("x".into())).code, ErrorCode::InvalidArgument);
        assert_eq!(connect_err(AppError::Unauthorized("x".into())).code, ErrorCode::PermissionDenied);
    }

    #[test]
    fn an_event_exposes_the_commands_answer_without_the_payload() {
        let e = StoredEvent {
            shard: 0,
            timeline: 1,
            txid: 7,
            seq: 3,
            kind: fc_domain::EventKind::CommandResult,
            enrollment_id: EnrollmentId("A".into()),
            payload: serde_json::json!({
                "command_uuid": "C", "status": "Acknowledged", "request_type": "DeviceInformation",
                "correlation_id": "inventory", "result": {"type": "device_information", "responses": {"OSVersion": "18.2"}},
                "last_seen_at": 1_700_000_000_i64,
            }),
            raw: Some(b"plist".to_vec()),
            at: OffsetDateTime::UNIX_EPOCH,
        };
        let p = event(e);
        assert_eq!((p.request_type.as_str(), p.correlation_id.as_str()), ("DeviceInformation", "inventory"));
        assert!(p.result_json.contains("\"OSVersion\":\"18.2\""));
        assert!(p.error_json.is_empty());
        assert_eq!(p.last_seen_at.as_option().map(|t| t.seconds), Some(1_700_000_000));
        assert_eq!(p.raw, b"plist".to_vec());

        let e = StoredEvent {
            shard: 0, timeline: 1, txid: 8, seq: 1, kind: fc_domain::EventKind::CommandResult,
            enrollment_id: EnrollmentId("A".into()),
            payload: serde_json::json!({"request_type": "InstallProfile", "error": "Unable to find the item."}),
            raw: None, at: OffsetDateTime::UNIX_EPOCH,
        };
        let p = event(e);
        assert_eq!(p.error_json, "\"Unable to find the item.\"");
        assert!(p.result_json.is_empty() && p.last_seen_at.is_unset());
    }

    #[test]
    fn kinds_and_states_map() {
        assert_eq!(queue_state(QueueState::NotNow), pb::QueueState::QUEUE_STATE_NOT_NOW);
        assert_eq!(enrollment_kind(EnrollmentKind::SharedIpad), pb::EnrollmentKind::ENROLLMENT_KIND_SHARED_IPAD);
        let e = Enrollment {
            id: EnrollmentId("U".into()),
            kind: EnrollmentKind::Device,
            parent: None,
            enabled: true,
            serial_number: None,
            model: None,
            os_version: None,
            device_name: None,
            topic: None,
            push_token: None,
            push_magic: None,
            push_invalid: false,
            token_update_tally: 0,
            authenticate_at: None,
            last_seen_at: None,
            created_at: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        };
        let m = enrollment(&e);
        assert_eq!(m.id, "U");
        assert!(m.authenticate_at.is_unset());
        assert!(m.created_at.is_set());
    }
}
