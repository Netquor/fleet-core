//! Decisions that need no database. `fc-domain` has no rule for these, so they live here.

use crate::ports::PushOutcome;
use fc_domain::{EnrollmentId, ReportStatus};
use fc_store::cert_exceptions::{ExceptionReason, ExceptionState};
use std::time::Duration;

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

/// What to do about a request the certificate rules would refuse: the value of `auth.duplicate_certificates` and
/// `auth.missing_certificate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CertPolicy {
    /// Refuse and record nothing.
    Refuse,
    /// Refuse and record the request for a person to decide; an approval lets the next attempt through.
    Review,
    /// Accept, and put the certificate on record.
    Allow,
}

impl CertPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Refuse => "refuse",
            Self::Review => "review",
            Self::Allow => "allow",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "refuse" => Self::Refuse,
            "review" => Self::Review,
            "allow" => Self::Allow,
            _ => return None,
        })
    }
}

/// The two policies, as read from the settings snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertPolicies {
    /// A certificate that already serves another device.
    pub duplicate: CertPolicy,
    /// An enrolled device with no certificate on record.
    pub missing: CertPolicy,
}

/// What the database says about one device and one certificate (see `fc_store::cert_auth::facts`).
#[derive(Debug, Clone, Copy)]
pub struct CertCase<'a> {
    /// The request is an Authenticate on a device channel.
    pub is_authenticate: bool,
    /// The device has an enrollment row.
    pub enrolled: bool,
    /// The certificate is on record for this device.
    pub on_record: bool,
    /// The device has some certificate on record.
    pub has_any: bool,
    /// The other devices the certificate is on record for.
    pub others: &'a [EnrollmentId],
    /// The state of the exception recorded for this device and certificate, if there is one.
    pub decision: Option<ExceptionState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertVerdict {
    /// Let the request through; nothing to write.
    Accept,
    /// Let the request through and put the certificate on record for the device.
    AcceptAndAssociate,
    /// Refuse; nothing is recorded.
    Refuse,
    /// Refuse, and record the request as an exception for review.
    RefuseAndRecord(ExceptionReason),
}

/// The three policies against the decision a person may already have made.
///
/// `Refuse` never records and ignores any decision; `Allow` accepts whatever was decided; `Review` follows the
/// decision (approved accepts, denied refuses, none or still pending refuses and records).
pub fn apply_policy(policy: CertPolicy, reason: ExceptionReason, decision: Option<ExceptionState>) -> CertVerdict {
    match policy {
        CertPolicy::Refuse => CertVerdict::Refuse,
        CertPolicy::Allow => CertVerdict::AcceptAndAssociate,
        CertPolicy::Review => match decision {
            Some(ExceptionState::Approved) => CertVerdict::AcceptAndAssociate,
            Some(ExceptionState::Denied) => CertVerdict::Refuse,
            Some(ExceptionState::Pending) | None => CertVerdict::RefuseAndRecord(reason),
        },
    }
}

/// What to do with a certificate, in both places the rules apply:
///
/// - an Authenticate whose certificate already serves another device (`policies.duplicate`);
/// - any other request from an enrolled device that has no certificate on record (`policies.missing`; if the
///   certificate also serves another device it is the duplicate case, so `policies.duplicate` decides).
///
/// A certificate that is on record is accepted. A wrong certificate for a device that has certificates on record is
/// always refused and never recorded: that is not a migration artifact, it is somebody else. A device that is not
/// enrolled has nothing on record to compare with and is refused.
pub fn certificate_verdict(policies: &CertPolicies, c: &CertCase<'_>) -> CertVerdict {
    if c.on_record {
        return CertVerdict::Accept;
    }
    if c.is_authenticate {
        // A certificate nobody uses is the normal way in, for a new device and for a known one re-enrolling.
        if c.others.is_empty() {
            return CertVerdict::AcceptAndAssociate;
        }
        return apply_policy(policies.duplicate, ExceptionReason::CertificateInUse, c.decision);
    }
    if !c.enrolled || c.has_any {
        return CertVerdict::Refuse;
    }
    if !c.others.is_empty() {
        return apply_policy(policies.duplicate, ExceptionReason::CertificateInUse, c.decision);
    }
    apply_policy(policies.missing, ExceptionReason::NoCertificateOnRecord, c.decision)
}

const PUSH_BACKOFF_BASE: Duration = Duration::from_secs(30);
const PUSH_BACKOFF_CAP: Duration = Duration::from_secs(900);

/// When to try a failed wake-up again: 30 s after the first failure, then 1 m, 2 m, 4 m, 8 m, and 15 m from then
/// on, each spread by plus or minus 20% (`unit` is a random number in `[0, 1)`) so instances do not retry in
/// step. `attempts` is how many times the wake-up has been tried, this try included.
pub fn push_backoff(attempts: i32, unit: f64) -> Duration {
    let exp = (attempts.max(1) - 1).min(16) as u32;
    let raw = PUSH_BACKOFF_BASE.saturating_mul(1u32 << exp).min(PUSH_BACKOFF_CAP);
    raw.mul_f64(0.8 + 0.4 * unit.clamp(0.0, 1.0)).min(PUSH_BACKOFF_CAP)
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

    fn case<'a>(auth: bool, others: &'a [EnrollmentId], decision: Option<ExceptionState>) -> CertCase<'a> {
        CertCase { is_authenticate: auth, enrolled: true, on_record: false, has_any: false, others, decision }
    }

    const ALL: CertPolicies = CertPolicies { duplicate: CertPolicy::Review, missing: CertPolicy::Review };

    #[test]
    fn every_policy_against_every_decision() {
        use CertVerdict::{AcceptAndAssociate as Assoc, Refuse as No, RefuseAndRecord as Record};
        for reason in [ExceptionReason::CertificateInUse, ExceptionReason::NoCertificateOnRecord] {
            // For each policy: no decision, pending, approved, denied.
            let rows = [
                (CertPolicy::Refuse, [No; 4]),
                (CertPolicy::Review, [Record(reason), Record(reason), Assoc, No]),
                (CertPolicy::Allow, [Assoc; 4]),
            ];
            for (policy, want) in rows {
                let decisions = [None, Some(ExceptionState::Pending), Some(ExceptionState::Approved), Some(ExceptionState::Denied)];
                for (d, w) in decisions.into_iter().zip(want) {
                    assert_eq!(apply_policy(policy, reason, d), w, "{policy:?} {reason:?} {d:?}");
                }
            }
        }
    }

    #[test]
    fn an_authenticate_with_a_shared_certificate_follows_the_duplicate_policy() {
        let other = [id("B")];
        let p = |dup| CertPolicies { duplicate: dup, missing: CertPolicy::Allow };
        assert_eq!(certificate_verdict(&p(CertPolicy::Review), &case(true, &other, None)), CertVerdict::RefuseAndRecord(ExceptionReason::CertificateInUse));
        assert_eq!(certificate_verdict(&p(CertPolicy::Refuse), &case(true, &other, None)), CertVerdict::Refuse);
        assert_eq!(certificate_verdict(&p(CertPolicy::Allow), &case(true, &other, None)), CertVerdict::AcceptAndAssociate);
        assert_eq!(certificate_verdict(&p(CertPolicy::Review), &case(true, &other, Some(ExceptionState::Approved))), CertVerdict::AcceptAndAssociate);
        // An unused certificate is the normal way in, whatever the policy; one on record is simply accepted.
        assert_eq!(certificate_verdict(&p(CertPolicy::Refuse), &case(true, &[], None)), CertVerdict::AcceptAndAssociate);
        let mut c = case(true, &other, None);
        c.on_record = true;
        assert_eq!(certificate_verdict(&p(CertPolicy::Refuse), &c), CertVerdict::Accept);
    }

    #[test]
    fn a_missing_certificate_follows_the_missing_policy() {
        let p = |m| CertPolicies { duplicate: CertPolicy::Refuse, missing: m };
        assert_eq!(certificate_verdict(&p(CertPolicy::Review), &case(false, &[], None)), CertVerdict::RefuseAndRecord(ExceptionReason::NoCertificateOnRecord));
        assert_eq!(certificate_verdict(&p(CertPolicy::Allow), &case(false, &[], None)), CertVerdict::AcceptAndAssociate);
        assert_eq!(certificate_verdict(&p(CertPolicy::Refuse), &case(false, &[], None)), CertVerdict::Refuse);
        assert_eq!(certificate_verdict(&p(CertPolicy::Review), &case(false, &[], Some(ExceptionState::Denied))), CertVerdict::Refuse);
        // The same certificate on another device is the duplicate case.
        assert_eq!(certificate_verdict(&p(CertPolicy::Allow), &case(false, &[id("B")], None)), CertVerdict::Refuse);
    }

    #[test]
    fn a_wrong_certificate_for_a_device_that_has_certificates_is_never_an_exception() {
        for policy in [CertPolicy::Refuse, CertPolicy::Review, CertPolicy::Allow] {
            let p = CertPolicies { duplicate: policy, missing: policy };
            for decision in [None, Some(ExceptionState::Approved)] {
                let mut c = case(false, &[], decision);
                c.has_any = true;
                assert_eq!(certificate_verdict(&p, &c), CertVerdict::Refuse);
                let b = [id("B")];
                let mut c = case(false, &b, decision);
                c.has_any = true;
                assert_eq!(certificate_verdict(&p, &c), CertVerdict::Refuse);
            }
        }
    }

    #[test]
    fn a_device_that_is_not_enrolled_is_refused() {
        let mut c = case(false, &[], None);
        c.enrolled = false;
        assert_eq!(certificate_verdict(&ALL, &c), CertVerdict::Refuse);
    }

    #[test]
    fn policies_round_trip() {
        for p in [CertPolicy::Refuse, CertPolicy::Review, CertPolicy::Allow] {
            assert_eq!(CertPolicy::parse(p.as_str()), Some(p));
        }
        assert_eq!(CertPolicy::parse("maybe"), None);
    }

    #[test]
    fn failed_pushes_back_off_exponentially_up_to_fifteen_minutes() {
        let at = |n, u| push_backoff(n, u).as_secs_f64();
        assert_eq!(at(1, 0.5), 30.0);
        assert_eq!(at(2, 0.5), 60.0);
        assert_eq!(at(3, 0.5), 120.0);
        assert_eq!(at(4, 0.5), 240.0);
        assert_eq!(at(6, 0.5), 900.0);
        assert_eq!(at(60, 0.5), 900.0);
        assert!((at(1, 0.0) - 24.0).abs() < 1e-9 && (at(1, 1.0) - 36.0).abs() < 1e-9, "plus or minus 20%");
        assert!(at(9, 1.0) <= 900.0, "the cap holds after jitter");
        assert_eq!(at(0, 0.5), 30.0);
    }
}
