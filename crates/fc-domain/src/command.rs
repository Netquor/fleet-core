//! Commands and the life of one command on one enrollment.

use serde::{Deserialize, Serialize};

/// A command as queued: Apple's plist, kept as sent. One command can be queued for any number of enrollments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub uuid: String,
    pub request_type: String,
    /// The whole command plist (`CommandUUID` and `Command` keys), exactly what the device receives.
    pub payload: Vec<u8>,
    /// For `DeviceInformation`: the names in `Queries`, so a restricted enrollment can be refused what it may not be
    /// asked. Empty for every other command, and not stored.
    pub queries: Vec<String>,
    /// The caller's reason for the command (for example `inventory` or `deployment:<id>`), opaque to the engine. Stored
    /// with the command and echoed on its result so a consumer does not need a second table to know why it was sent.
    pub correlation_id: String,
}

/// What a stored payload starts with when the command holds a secret (a PIN, a password) and the plist after it is sealed.
/// A plist never starts with a NUL, so the two cannot be mistaken for each other; the queue and the `commands` table treat
/// the bytes as any other payload, and only the use case that hands a command to a device opens it.
pub const SEALED_PAYLOAD_MAGIC: &[u8] = b"\0FCSEAL1";

pub fn is_sealed_payload(payload: &[u8]) -> bool {
    payload.starts_with(SEALED_PAYLOAD_MAGIC)
}

/// The request types whose command may hold a secret in its parameters, and whose stored payload is therefore emptied once
/// every enrollment it was queued for has answered.
pub fn payload_is_wiped_after_answer(request_type: &str) -> bool {
    matches!(request_type, "DeviceLock" | "EraseDevice" | "SetRecoveryLock" | "SetFirmwarePassword" | "RotateFileVaultKey")
}

/// The Status a device reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ReportStatus {
    Idle,
    Acknowledged,
    Error,
    CommandFormatError,
    NotNow,
}

impl ReportStatus {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "Idle" => Self::Idle,
            "Acknowledged" => Self::Acknowledged,
            "Error" => Self::Error,
            "CommandFormatError" => Self::CommandFormatError,
            "NotNow" => Self::NotNow,
            _ => return None,
        })
    }
}

/// What a device sent to the command endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandReport {
    pub status: ReportStatus,
    /// Absent on Idle.
    pub command_uuid: Option<String>,
    /// The whole report plist as the device sent it.
    pub raw: Vec<u8>,
}

/// Where one command stands for one enrollment. Stored as its `as_str` in Postgres.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueState {
    /// Waiting to be handed to the device.
    Queued,
    /// The device said NotNow: it is handed out again, but only after everything still Queued.
    NotNow,
    Acknowledged,
    Error,
    FormatError,
}

impl QueueState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::NotNow => "not_now",
            Self::Acknowledged => "acknowledged",
            Self::Error => "error",
            Self::FormatError => "format_error",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "queued" => Self::Queued,
            "not_now" => Self::NotNow,
            "acknowledged" => Self::Acknowledged,
            "error" => Self::Error,
            "format_error" => Self::FormatError,
            _ => return None,
        })
    }

    /// Whether the device still has to answer.
    pub fn is_pending(self) -> bool {
        matches!(self, Self::Queued | Self::NotNow)
    }

    /// The state a report moves a pending command to. `None` when the report changes nothing:
    /// an Idle carries no command, and a finished command stays as it finished (a device may repeat a report).
    pub fn after(self, report: ReportStatus) -> Option<Self> {
        if !self.is_pending() {
            return None;
        }
        Some(match report {
            ReportStatus::Idle => return None,
            ReportStatus::Acknowledged => Self::Acknowledged,
            ReportStatus::Error => Self::Error,
            ReportStatus::CommandFormatError => Self::FormatError,
            ReportStatus::NotNow => Self::NotNow,
        })
    }
}

/// Whether to hand out NotNow commands on this request. A device that just said NotNow must not be handed the
/// same command straight back (it would loop), so they are skipped on the request that reported NotNow.
pub fn include_not_now(report: ReportStatus) -> bool {
    report != ReportStatus::NotNow
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_finishes_a_pending_command_once() {
        assert_eq!(QueueState::Queued.after(ReportStatus::Acknowledged), Some(QueueState::Acknowledged));
        assert_eq!(QueueState::NotNow.after(ReportStatus::Error), Some(QueueState::Error));
        assert_eq!(QueueState::Acknowledged.after(ReportStatus::Error), None);
        assert_eq!(QueueState::Queued.after(ReportStatus::Idle), None);
    }

    #[test]
    fn not_now_is_not_handed_straight_back() {
        assert!(!include_not_now(ReportStatus::NotNow));
        assert!(include_not_now(ReportStatus::Idle));
    }

    #[test]
    fn states_round_trip() {
        for s in [QueueState::Queued, QueueState::NotNow, QueueState::Acknowledged, QueueState::Error, QueueState::FormatError] {
            assert_eq!(QueueState::parse(s.as_str()), Some(s));
        }
    }
}
