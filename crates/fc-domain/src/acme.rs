//! ACME (RFC 8555) as fleetcore serves it to Apple's client: the problem types, the states an order moves through, the
//! policy on attestation, and what an attestation has to say about the device being enrolled. Pure rules; the use cases
//! in `fc-app` apply them to rows and the edge writes them as JSON.

use serde::{Deserialize, Serialize};

/// RFC 8555 section 6.7 problem types, with the HTTP status each is answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AcmeProblem {
    AccountDoesNotExist,
    BadCsr,
    BadNonce,
    BadPublicKey,
    BadSignatureAlgorithm,
    Malformed,
    OrderNotReady,
    RejectedIdentifier,
    ServerInternal,
    Unauthorized,
    UnsupportedIdentifier,
}

impl AcmeProblem {
    /// The `type` URN.
    pub fn urn(self) -> &'static str {
        match self {
            Self::AccountDoesNotExist => "urn:ietf:params:acme:error:accountDoesNotExist",
            Self::BadCsr => "urn:ietf:params:acme:error:badCSR",
            Self::BadNonce => "urn:ietf:params:acme:error:badNonce",
            Self::BadPublicKey => "urn:ietf:params:acme:error:badPublicKey",
            Self::BadSignatureAlgorithm => "urn:ietf:params:acme:error:badSignatureAlgorithm",
            Self::Malformed => "urn:ietf:params:acme:error:malformed",
            Self::OrderNotReady => "urn:ietf:params:acme:error:orderNotReady",
            Self::RejectedIdentifier => "urn:ietf:params:acme:error:rejectedIdentifier",
            Self::ServerInternal => "urn:ietf:params:acme:error:serverInternal",
            Self::Unauthorized => "urn:ietf:params:acme:error:unauthorized",
            Self::UnsupportedIdentifier => "urn:ietf:params:acme:error:unsupportedIdentifier",
        }
    }

    /// The status each is sent with: 400 for most, 403 for `unauthorized` and `orderNotReady` (RFC 8555 section 7.4), 500 for
    /// `serverInternal`.
    pub fn status(self) -> u16 {
        match self {
            Self::Unauthorized | Self::OrderNotReady => 403,
            Self::ServerInternal => 500,
            _ => 400,
        }
    }
}

/// Where an order stands (RFC 8555 section 7.1.6). There is one identifier, so one authorization and one challenge, and
/// the certificate is made while `finalize` is answered, so `processing` is never stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderStatus {
    /// Waiting for the device to prove its attestation.
    Pending,
    /// Authorized: a CSR may be sent.
    Ready,
    /// The certificate was issued.
    Valid,
    /// The proof failed, or the order was refused.
    Invalid,
}

impl OrderStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Ready => "ready",
            Self::Valid => "valid",
            Self::Invalid => "invalid",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => Self::Pending,
            "ready" => Self::Ready,
            "valid" => Self::Valid,
            "invalid" => Self::Invalid,
            _ => return None,
        })
    }

    /// Whether `finalize` may run: only a `ready` order, and only once (a `valid` order has had its CSR).
    pub fn may_finalize(self) -> bool {
        self == Self::Ready
    }
}

/// How hard fleetcore asks for attestation (`acme.attestation`, `acme.user_enrollment_attestation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationPolicy {
    /// The profile asks for attestation and nothing is issued without evidence that checks out.
    Require,
    /// The profile asks for attestation. Evidence that is sent must check out; a device that sends none is served and
    /// recorded as not attested, and the serial number and UDID are checked only when the evidence has them.
    Prefer,
    /// The profile does not ask. The one-use grant in the profile is the only proof; any attestation sent is ignored.
    Off,
}

impl AttestationPolicy {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "require" => Self::Require,
            "prefer" => Self::Prefer,
            "off" => Self::Off,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Require => "require",
            Self::Prefer => "prefer",
            Self::Off => "off",
        }
    }

    /// Whether the profile's ACME payload sets `Attest`.
    pub fn profile_attests(self) -> bool {
        self != Self::Off
    }

    /// Whether an order under this policy needs a device-attest-01 proof before it is ready.
    pub fn challenge_required(self) -> bool {
        self != Self::Off
    }
}

/// What the order was opened for, from the grant that opened it. A device is checked against it when it attests.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expected {
    /// The serial number the enrollment is for: an Apple Business device's, from its Setup Assistant request.
    pub serial: Option<String>,
    /// The UDID, when the request that opened the order named one.
    pub udid: Option<String>,
}

/// The device properties an attestation vouched for.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestedFacts {
    pub serial_number: Option<String>,
    pub udid: Option<String>,
}

fn same(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b.trim())
}

/// Why attested facts and what was expected disagree.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Mismatch {
    #[error("the attested serial number is not the one this enrollment is for")]
    Serial,
    #[error("the attested UDID is not the one this enrollment is for")]
    Udid,
    #[error("the attestation does not name the serial number this enrollment is for")]
    SerialMissing,
}

/// Checks the attestation against what the order expects. A value the attestation does not carry (User Enrollment omits
/// the serial number and UDID) is not a mismatch, except when a serial number is expected and the policy is `require`
/// (`strict`): evidence that cannot say which device it is cannot vouch for a named one.
pub fn check_expected(expected: &Expected, attested: &AttestedFacts, strict: bool) -> Result<(), Mismatch> {
    if let Some(want) = expected.serial.as_deref() {
        match attested.serial_number.as_deref() {
            Some(got) if !same(got, want) => return Err(Mismatch::Serial),
            None if strict => return Err(Mismatch::SerialMissing),
            _ => {}
        }
    }
    if let (Some(want), Some(got)) = (expected.udid.as_deref(), attested.udid.as_deref()) {
        if !same(got, want) {
            return Err(Mismatch::Udid);
        }
    }
    Ok(())
}

/// What the Authenticate that follows an ACME enrollment must agree with: the attested serial number and UDID against the
/// ones the device says it is. `None` for either side means nothing to compare.
pub fn check_authenticate(attested: &AttestedFacts, serial: Option<&str>, udid: Option<&str>) -> Result<(), Mismatch> {
    if let (Some(a), Some(b)) = (attested.serial_number.as_deref(), serial) {
        if !same(a, b) {
            return Err(Mismatch::Serial);
        }
    }
    if let (Some(a), Some(b)) = (attested.udid.as_deref(), udid) {
        if !same(a, b) {
            return Err(Mismatch::Udid);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(s: Option<&str>, u: Option<&str>) -> AttestedFacts {
        AttestedFacts { serial_number: s.map(Into::into), udid: u.map(Into::into) }
    }

    #[test]
    fn problems_carry_the_rfcs_urns_and_statuses() {
        assert_eq!(AcmeProblem::BadNonce.urn(), "urn:ietf:params:acme:error:badNonce");
        assert_eq!(AcmeProblem::OrderNotReady.urn(), "urn:ietf:params:acme:error:orderNotReady");
        assert_eq!((AcmeProblem::Unauthorized.status(), AcmeProblem::OrderNotReady.status(), AcmeProblem::BadCsr.status(), AcmeProblem::ServerInternal.status()), (403, 403, 400, 500));
    }

    #[test]
    fn only_a_ready_order_finalizes() {
        for (s, ok) in [(OrderStatus::Pending, false), (OrderStatus::Ready, true), (OrderStatus::Valid, false), (OrderStatus::Invalid, false)] {
            assert_eq!(s.may_finalize(), ok, "{s:?}");
            assert_eq!(OrderStatus::parse(s.as_str()), Some(s));
        }
    }

    #[test]
    fn the_policy_decides_what_the_profile_asks_and_what_is_required() {
        assert!(AttestationPolicy::Require.profile_attests() && AttestationPolicy::Prefer.profile_attests() && !AttestationPolicy::Off.profile_attests());
        assert!(AttestationPolicy::Require.challenge_required() && !AttestationPolicy::Off.challenge_required());
        for p in [AttestationPolicy::Require, AttestationPolicy::Prefer, AttestationPolicy::Off] {
            assert_eq!(AttestationPolicy::parse(p.as_str()), Some(p));
        }
        assert_eq!(AttestationPolicy::parse("sometimes"), None);
    }

    #[test]
    fn the_attested_device_must_be_the_expected_one() {
        let want = Expected { serial: Some("C02ABC".into()), udid: Some("UDID-1".into()) };
        assert_eq!(check_expected(&want, &facts(Some("c02abc "), Some("udid-1")), true), Ok(()));
        assert_eq!(check_expected(&want, &facts(Some("C02XYZ"), None), true), Err(Mismatch::Serial));
        assert_eq!(check_expected(&want, &facts(Some("C02ABC"), Some("other")), true), Err(Mismatch::Udid));
        // No serial in the evidence: refused when strict, passed when not.
        assert_eq!(check_expected(&want, &facts(None, None), true), Err(Mismatch::SerialMissing));
        assert_eq!(check_expected(&want, &facts(None, None), false), Ok(()));
        // Nothing expected, nothing to compare.
        assert_eq!(check_expected(&Expected::default(), &facts(Some("X"), Some("Y")), true), Ok(()));
    }

    #[test]
    fn the_authenticate_must_agree_with_the_attestation() {
        let a = facts(Some("C02ABC"), Some("UDID-1"));
        assert_eq!(check_authenticate(&a, Some("c02abc"), Some("udid-1")), Ok(()));
        assert_eq!(check_authenticate(&a, Some("C02OTHER"), Some("UDID-1")), Err(Mismatch::Serial));
        assert_eq!(check_authenticate(&a, None, Some("udid-2")), Err(Mismatch::Udid));
        // A User Enrollment attests no serial number: nothing to compare.
        assert_eq!(check_authenticate(&facts(None, None), Some("C02"), Some("U")), Ok(()));
    }
}
