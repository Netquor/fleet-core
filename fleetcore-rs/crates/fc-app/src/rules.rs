//! Decisions that need no database. `fc-domain` has no rule for these, so they live here.

use crate::ports::PushOutcome;
use fc_domain::{EnrollmentId, ReportStatus};

/// Apple's Status string, as stored in event payloads.
pub fn status_str(s: ReportStatus) -> &'static str {
    match s {
        ReportStatus::Idle => "Idle",
        ReportStatus::Acknowledged => "Acknowledged",
        ReportStatus::Error => "Error",
        ReportStatus::CommandFormatError => "CommandFormatError",
        ReportStatus::NotNow => "NotNow",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertDecision {
    /// The device already authenticated with this certificate.
    AlreadyAssociated,
    /// No other device uses it: record it. A new certificate for a known device is allowed (re-enrollment).
    Associate,
    /// Another device already uses this certificate. One certificate must not serve two devices (NanoMDM's
    /// "cert re-use not permitted"); a device that must re-enroll with a shared embedded identity is out of scope.
    Refuse,
}

/// What an Authenticate does with its certificate, given the enrollments that already have it on record.
pub fn cert_on_authenticate(owners: &[EnrollmentId], device: &EnrollmentId) -> CertDecision {
    if owners.iter().any(|o| o == device) {
        CertDecision::AlreadyAssociated
    } else if owners.is_empty() {
        CertDecision::Associate
    } else {
        CertDecision::Refuse
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushDecision {
    /// Done with this wake-up.
    Complete,
    /// Done, and the token is dead: mark the enrollment so it is not pushed until its next TokenUpdate.
    CompleteInvalid,
    /// Leave it: it comes back when its lease ends.
    Retry,
    /// Failed too often: give up.
    Drop,
}

/// `failures_before` counts earlier failures of this wake-up, not this one.
pub fn push_decision(outcome: &PushOutcome, failures_before: u32, max_attempts: u32) -> PushDecision {
    match outcome {
        PushOutcome::Sent => PushDecision::Complete,
        PushOutcome::TokenInvalid => PushDecision::CompleteInvalid,
        PushOutcome::Failed(_) if failures_before + 1 >= max_attempts => PushDecision::Drop,
        PushOutcome::Failed(_) => PushDecision::Retry,
    }
}

/// Pages are bounded so one call cannot ask for the whole table.
pub fn clamp_limit(limit: i64, max: i64) -> i64 {
    limit.clamp(1, max)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(s: &str) -> EnrollmentId {
        EnrollmentId(s.into())
    }

    #[test]
    fn a_certificate_serves_one_device() {
        let a = id("A");
        assert_eq!(cert_on_authenticate(&[], &a), CertDecision::Associate);
        assert_eq!(cert_on_authenticate(std::slice::from_ref(&a), &a), CertDecision::AlreadyAssociated);
        assert_eq!(cert_on_authenticate(&[id("B")], &a), CertDecision::Refuse);
        assert_eq!(cert_on_authenticate(&[id("B"), a.clone()], &a), CertDecision::AlreadyAssociated);
    }

    #[test]
    fn failed_pushes_are_dropped_after_the_limit() {
        let f = PushOutcome::Failed("x".into());
        assert_eq!(push_decision(&f, 0, 3), PushDecision::Retry);
        assert_eq!(push_decision(&f, 1, 3), PushDecision::Retry);
        assert_eq!(push_decision(&f, 2, 3), PushDecision::Drop);
        assert_eq!(push_decision(&PushOutcome::Sent, 2, 3), PushDecision::Complete);
        assert_eq!(push_decision(&PushOutcome::TokenInvalid, 0, 3), PushDecision::CompleteInvalid);
    }

    #[test]
    fn limits_are_clamped() {
        assert_eq!(clamp_limit(0, 100), 1);
        assert_eq!(clamp_limit(5000, 100), 100);
        assert_eq!(clamp_limit(7, 100), 7);
    }

    #[test]
    fn status_strings_are_apples() {
        assert_eq!(status_str(ReportStatus::CommandFormatError), "CommandFormatError");
        assert_eq!(ReportStatus::parse(status_str(ReportStatus::NotNow)), Some(ReportStatus::NotNow));
    }
}
