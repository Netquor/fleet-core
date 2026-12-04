//! Who is talking: one device can hold several enrollments (the device channel and one per user).

use crate::{DomainError, Identity};
use serde::{Deserialize, Serialize};

/// The key of one enrollment. A device channel is the UDID (or the EnrollmentID of a user enrollment);
/// a user channel is `<device>:<user>`, the same shape the Go server used, so existing ids carry over.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EnrollmentId(pub String);

impl EnrollmentId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for EnrollmentId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentKind {
    /// A device enrolled by UDID (profile, ADE).
    Device,
    /// The user channel of a device enrollment (macOS).
    User,
    /// A user enrollment (BYOD): the device is known only by its EnrollmentID.
    UserEnrollmentDevice,
    /// The user channel of a user enrollment.
    UserEnrollment,
    /// A Shared iPad user.
    SharedIpad,
}

impl EnrollmentKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::User => "user",
            Self::UserEnrollmentDevice => "user_enrollment_device",
            Self::UserEnrollment => "user_enrollment",
            Self::SharedIpad => "shared_ipad",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "device" => Self::Device,
            "user" => Self::User,
            "user_enrollment_device" => Self::UserEnrollmentDevice,
            "user_enrollment" => Self::UserEnrollment,
            "shared_ipad" => Self::SharedIpad,
            _ => return None,
        })
    }

    /// Whether this is a channel of its own device (not a user channel hanging off one).
    pub fn is_device_channel(self) -> bool {
        matches!(self, Self::Device | Self::UserEnrollmentDevice)
    }
}

/// What an [`Identity`] resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub id: EnrollmentId,
    pub kind: EnrollmentKind,
    /// The device channel a user channel belongs to; `None` for a device channel.
    pub parent: Option<EnrollmentId>,
}

/// The fixed user id Apple sends for Shared iPad's device-level "user" channel.
pub const SHARED_IPAD_USER_ID: &str = "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF";

impl Identity {
    /// Works out which enrollment a message belongs to, by the same rules as the Go server so ids stay compatible.
    pub fn resolve(&self) -> Result<Resolved, DomainError> {
        let ne = |o: &Option<String>| o.as_deref().filter(|s| !s.is_empty()).map(str::to_owned);
        let (device, byod) = match (ne(&self.udid), ne(&self.enrollment_id)) {
            (Some(u), _) => (u, false),
            (None, Some(e)) => (e, true),
            (None, None) => return Err(DomainError::NoIdentity),
        };
        let user = if byod { ne(&self.enrollment_user_id) } else { ne(&self.user_id) };
        let Some(user) = user else {
            return Ok(Resolved {
                id: EnrollmentId(device),
                kind: if byod { EnrollmentKind::UserEnrollmentDevice } else { EnrollmentKind::Device },
                parent: None,
            });
        };
        let kind = if byod {
            EnrollmentKind::UserEnrollment
        } else if user.eq_ignore_ascii_case(SHARED_IPAD_USER_ID) {
            EnrollmentKind::SharedIpad
        } else {
            EnrollmentKind::User
        };
        // A Shared iPad user is told apart by short name: every user shares the same UserID.
        let tail = match (kind, ne(&self.user_short_name)) {
            (EnrollmentKind::SharedIpad, Some(short)) => short,
            _ => user,
        };
        Ok(Resolved { id: EnrollmentId(format!("{device}:{tail}")), kind, parent: Some(EnrollmentId(device)) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ident(udid: &str, user: &str) -> Identity {
        Identity {
            udid: (!udid.is_empty()).then(|| udid.into()),
            user_id: (!user.is_empty()).then(|| user.into()),
            ..Default::default()
        }
    }

    #[test]
    fn device_channel() {
        let r = ident("U1", "").resolve().unwrap();
        assert_eq!((r.id.as_str(), r.kind, r.parent), ("U1", EnrollmentKind::Device, None));
    }

    #[test]
    fn user_channel_hangs_off_device() {
        let r = ident("U1", "USER").resolve().unwrap();
        assert_eq!(r.id.as_str(), "U1:USER");
        assert_eq!(r.kind, EnrollmentKind::User);
        assert_eq!(r.parent, Some(EnrollmentId("U1".into())));
    }

    #[test]
    fn user_enrollment_uses_enrollment_id() {
        let i = Identity { enrollment_id: Some("E1".into()), enrollment_user_id: Some("EU".into()), ..Default::default() };
        let r = i.resolve().unwrap();
        assert_eq!((r.id.as_str(), r.kind), ("E1:EU", EnrollmentKind::UserEnrollment));
        let d = Identity { enrollment_id: Some("E1".into()), ..Default::default() }.resolve().unwrap();
        assert_eq!(d.kind, EnrollmentKind::UserEnrollmentDevice);
    }

    #[test]
    fn shared_ipad_users_differ_by_short_name() {
        let mut i = ident("U1", SHARED_IPAD_USER_ID);
        i.user_short_name = Some("ada".into());
        let r = i.resolve().unwrap();
        assert_eq!((r.id.as_str(), r.kind), ("U1:ada", EnrollmentKind::SharedIpad));
    }

    #[test]
    fn nothing_to_go_by() {
        assert_eq!(Identity::default().resolve(), Err(DomainError::NoIdentity));
    }
}
