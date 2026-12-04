//! Enrollment profiles and the Automated Device Enrollment request: plain data and the rules about it.
//!
//! An [`EnrollmentProfile`] describes the `.mobileconfig` a device installs to enroll: an identity payload (SCEP, or
//! ACME with attestation) and the `com.apple.mdm` payload that points the device at the server. Turning it into a
//! property list is `fc-apple`'s job, including the payload UUIDs, which are derived from the identifier there.

use crate::DomainError;
use serde::{Deserialize, Serialize};

/// The organization name used when none is given, and in the profile's display name and description.
pub const DEFAULT_ORGANIZATION: &str = "Device Management";
/// The SCEP subject common name for a device enrollment: the device substitutes its own hardware UUID. A User
/// Enrollment has no UDID, so it must name its own (see [`EnrollmentProfile::validate`]).
pub const HARDWARE_UUID_PLACEHOLDER: &str = "%HardwareUUID%";

/// Bits of the MDM payload's `AccessRights` (Apple, "MDM Payload"). The sum of all of them is 8191.
pub mod access_rights {
    pub const INSPECT_PROFILES: u32 = 1;
    pub const INSTALL_PROFILES: u32 = 2;
    pub const DEVICE_LOCK_AND_PASSCODE_REMOVAL: u32 = 4;
    pub const DEVICE_ERASE: u32 = 8;
    pub const DEVICE_INFORMATION: u32 = 16;
    pub const NETWORK_INFORMATION: u32 = 32;
    pub const INSPECT_PROVISIONING_PROFILES: u32 = 64;
    pub const INSTALL_PROVISIONING_PROFILES: u32 = 128;
    pub const INSPECT_APPLICATIONS: u32 = 256;
    pub const RESTRICTION_QUERIES: u32 = 512;
    pub const SECURITY_QUERIES: u32 = 1024;
    pub const MANIPULATE_SETTINGS: u32 = 2048;
    pub const APP_MANAGEMENT: u32 = 4096;
    pub const ALL: u32 = 8191;
}

/// SCEP `Key Usage` bits: signing and encryption together (5) is what a device identity needs.
pub const SCEP_KEY_USAGE_SIGNING: u32 = 1;
pub const SCEP_KEY_USAGE_ENCRYPTION: u32 = 4;

/// Every right: what fleetcore's Go profile grants a device enrollment.
pub fn default_access_rights() -> u32 {
    access_rights::ALL
}

/// The capabilities the server advertises in the MDM payload: per-user connections, bootstrap tokens and `GetToken`.
pub fn default_server_capabilities() -> Vec<String> {
    ["com.apple.mdm.per-user-connections", "com.apple.mdm.bootstraptoken", "com.apple.mdm.token"].into_iter().map(str::to_owned).collect()
}

/// How the device is enrolled. This decides `EnrollmentMode`, `AssignedManagedAppleID` and whether `AccessRights` is
/// sent at all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentMode {
    /// A device enrolled by profile or ADE: full management, no `EnrollmentMode` key.
    Device,
    /// User Enrollment (BYOD): the organization manages only its own data and gets no `AccessRights`.
    UserEnrollment { managed_apple_id: String },
    /// Account-driven device enrollment: a full device enrollment that starts from a Managed Apple Account.
    AccountDrivenDevice { managed_apple_id: String },
}

impl EnrollmentMode {
    pub fn managed_apple_id(&self) -> Option<&str> {
        match self {
            Self::Device => None,
            Self::UserEnrollment { managed_apple_id } | Self::AccountDrivenDevice { managed_apple_id } => Some(managed_apple_id),
        }
    }

    /// Apple's `EnrollmentMode` value: `BYOD` or `ADDE`; none for a plain device enrollment.
    pub fn wire_value(&self) -> Option<&'static str> {
        match self {
            Self::Device => None,
            Self::UserEnrollment { .. } => Some("BYOD"),
            Self::AccountDrivenDevice { .. } => Some("ADDE"),
        }
    }

    /// Whether the profile carries `AccessRights`. A User Enrollment grants no rights over the device.
    pub fn grants_access_rights(&self) -> bool {
        !matches!(self, Self::UserEnrollment { .. })
    }
}

/// The `com.apple.security.scep` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScepSettings {
    pub url: String,
    /// The `Name` key: the CA's instance name on the SCEP server.
    pub name: String,
    /// The one-use challenge password.
    pub challenge: String,
    pub subject_common_name: String,
    /// Empty leaves the organization out of the subject.
    pub subject_organization: String,
    pub key_size: u32,
    pub key_usage: u32,
    /// SHA-1 or MD5 of the CA certificate, so the device can check the CA it fetches.
    pub ca_fingerprint: Option<Vec<u8>>,
    pub retries: u32,
    pub retry_delay: u32,
}

impl ScepSettings {
    /// The values fleetcore's Go profile uses: RSA 2048, signing and encryption, 3 tries 10 seconds apart.
    pub fn new(url: impl Into<String>, challenge: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            name: "Device Management Identity".into(),
            challenge: challenge.into(),
            subject_common_name: HARDWARE_UUID_PLACEHOLDER.into(),
            subject_organization: String::new(),
            key_size: 2048,
            key_usage: SCEP_KEY_USAGE_SIGNING | SCEP_KEY_USAGE_ENCRYPTION,
            ca_fingerprint: None,
            retries: 3,
            retry_delay: 10,
        }
    }
}

/// The `com.apple.security.acme` payload: an identity from ACME with hardware attestation (iOS 16, macOS 13.1 and
/// later). The key is hardware bound and never leaves the device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeSettings {
    pub directory_url: String,
    /// `ClientIdentifier`: left `None`, fc-apple derives one from the profile identifier.
    pub client_identifier: Option<String>,
    pub key_size: u32,
    pub hardware_bound: bool,
    pub attest: bool,
    pub usage_flags: u32,
    pub subject_common_name: String,
    pub subject_organization: String,
}

impl AcmeSettings {
    /// ECSECPrimeRandom P-384, hardware bound, attested, as the Go profile.
    pub fn new(directory_url: impl Into<String>) -> Self {
        Self {
            directory_url: directory_url.into(),
            client_identifier: None,
            key_size: 384,
            hardware_bound: true,
            attest: true,
            usage_flags: 1,
            subject_common_name: HARDWARE_UUID_PLACEHOLDER.into(),
            subject_organization: String::new(),
        }
    }
}

/// Which way a device gets its identity certificate (`enroll.identity_source`, and the same choice on an enrollment link
/// and on an Apple Business profile).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityKind {
    Scep,
    Acme,
}

impl IdentityKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scep => "scep",
            Self::Acme => "acme",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "scep" => Self::Scep,
            "acme" => Self::Acme,
            _ => return None,
        })
    }

    /// The kind that applies: the most specific choice (an Apple Business profile's, or a link's), else the setting's.
    pub fn resolve(specific: Option<Self>, default: Self) -> Self {
        specific.unwrap_or(default)
    }
}

/// How the device gets its identity certificate. The MDM payload's `IdentityCertificateUUID` points at this payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentitySource {
    Scep(ScepSettings),
    Acme(AcmeSettings),
}

impl IdentitySource {
    pub fn subject_common_name(&self) -> &str {
        match self {
            Self::Scep(s) => &s.subject_common_name,
            Self::Acme(a) => &a.subject_common_name,
        }
    }
}

/// An enrollment profile to be built. Pure data: no UUIDs (derived from `identifier`) and no plist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentProfile {
    /// The profile's `PayloadIdentifier` (reverse DNS). The identity payload is `<identifier>.scep` (or `.acme`) and
    /// the MDM payload `<identifier>.mdm`.
    pub identifier: String,
    /// Empty means [`DEFAULT_ORGANIZATION`].
    pub organization: String,
    /// Empty means `<organization> Device Management`.
    pub display_name: String,
    /// Empty means `Enrolls this device in <organization> device management.`
    pub description: String,
    /// The APNs topic of the push certificate (`com.apple.mgmt.External.<uuid>`).
    pub topic: String,
    pub server_url: String,
    /// A separate check-in endpoint; `None` makes the device use `server_url` for both.
    pub check_in_url: Option<String>,
    /// Ignored for a User Enrollment, which sends none.
    pub access_rights: u32,
    /// The device signs every request (`Mdm-Signature`).
    pub sign_message: bool,
    /// The device tells the server when the profile is removed.
    pub check_out_when_removed: bool,
    pub server_capabilities: Vec<String>,
    /// Stops the person removing the profile on a supervised device (`PayloadRemovalDisallowed`).
    pub removal_disallowed: bool,
    pub identity: IdentitySource,
    pub mode: EnrollmentMode,
}

impl EnrollmentProfile {
    /// A device enrollment with SCEP and the defaults of fleetcore's Go profile: all access rights, check out when
    /// removed, the default server capabilities. The SCEP subject organization is set to the organization.
    pub fn new_scep(
        identifier: impl Into<String>,
        organization: impl Into<String>,
        topic: impl Into<String>,
        server_url: impl Into<String>,
        mut scep: ScepSettings,
    ) -> Self {
        let mut p = Self {
            identifier: identifier.into(),
            organization: organization.into(),
            display_name: String::new(),
            description: String::new(),
            topic: topic.into(),
            server_url: server_url.into(),
            check_in_url: None,
            access_rights: default_access_rights(),
            sign_message: false,
            check_out_when_removed: true,
            server_capabilities: default_server_capabilities(),
            removal_disallowed: false,
            identity: IdentitySource::Acme(AcmeSettings::new("")),
            mode: EnrollmentMode::Device,
        };
        if scep.subject_organization.is_empty() {
            scep.subject_organization = p.organization().to_owned();
        }
        p.identity = IdentitySource::Scep(scep);
        p
    }

    pub fn organization(&self) -> &str {
        if self.organization.is_empty() {
            DEFAULT_ORGANIZATION
        } else {
            &self.organization
        }
    }

    pub fn display_name(&self) -> String {
        if self.display_name.is_empty() {
            format!("{} Device Management", self.organization())
        } else {
            self.display_name.clone()
        }
    }

    pub fn description(&self) -> String {
        if self.description.is_empty() {
            format!("Enrolls this device in {} device management.", self.organization())
        } else {
            self.description.clone()
        }
    }

    /// The `AccessRights` to send: none for a User Enrollment.
    pub fn effective_access_rights(&self) -> Option<u32> {
        self.mode.grants_access_rights().then_some(self.access_rights)
    }

    /// The same checks the Go profile makes before it builds: an identifier, a server URL, a push topic and an
    /// identity endpoint; and for the enrollments that start from a person, their Managed Apple Account (and, for a
    /// User Enrollment, a certificate name of its own, since a UDID is not available).
    pub fn validate(&self) -> Result<(), DomainError> {
        let need = |v: &str, what: &str| {
            if v.trim().is_empty() {
                Err(DomainError::Invalid(format!("an enrollment profile needs {what}")))
            } else {
                Ok(())
            }
        };
        need(&self.identifier, "an identifier")?;
        need(&self.server_url, "a server URL")?;
        need(&self.topic, "a push topic")?;
        match &self.identity {
            IdentitySource::Scep(s) => need(&s.url, "a SCEP URL")?,
            IdentitySource::Acme(a) => need(&a.directory_url, "an ACME directory URL")?,
        }
        if let Some(id) = self.mode.managed_apple_id() {
            need(id, "the person's Managed Apple Account")?;
        }
        if matches!(self.mode, EnrollmentMode::UserEnrollment { .. }) {
            let cn = self.identity.subject_common_name();
            if cn.is_empty() || cn == HARDWARE_UUID_PLACEHOLDER {
                return Err(DomainError::Invalid("a User Enrollment profile needs a name for the identity certificate: a UDID is not available".into()));
            }
        }
        Ok(())
    }
}

/// What a device in Setup Assistant sends to the profile URL of its DEP profile (Apple, "Implementing the profile
/// request"): the "machine info", in a CMS message signed by the device's own certificate. Only `serial` is certain
/// to be present.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdeRequest {
    /// `SERIAL`
    pub serial: String,
    /// `UDID`
    pub udid: Option<String>,
    /// `PRODUCT`: the model identifier, for example `iPad8,1` or `Mac14,2`.
    pub product: Option<String>,
    /// `VERSION`: the OS build, for example `21A5248v`.
    pub version: Option<String>,
    /// `IMEI` (cellular devices)
    pub imei: Option<String>,
    /// `MEID` (cellular devices)
    pub meid: Option<String>,
    /// `LANGUAGE`: the language chosen in Setup Assistant.
    pub language: Option<String>,
    /// `SUPPORTED_LANGUAGES`
    pub supported_languages: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device() -> EnrollmentProfile {
        EnrollmentProfile::new_scep("com.example.enroll", "Example", "com.apple.mgmt.External.x", "https://mdm.example.com/mdm", ScepSettings::new("https://mdm.example.com/scep", "c"))
    }

    #[test]
    fn the_most_specific_identity_source_wins() {
        assert_eq!(IdentityKind::resolve(None, IdentityKind::Scep), IdentityKind::Scep);
        assert_eq!(IdentityKind::resolve(Some(IdentityKind::Acme), IdentityKind::Scep), IdentityKind::Acme);
        assert_eq!(IdentityKind::parse("acme"), Some(IdentityKind::Acme));
        assert_eq!(IdentityKind::parse("est"), None);
    }

    #[test]
    fn go_defaults() {
        assert_eq!(default_access_rights(), 8191);
        assert_eq!(default_access_rights(), (0..13).map(|b| 1u32 << b).sum::<u32>());
        assert_eq!(default_server_capabilities(), ["com.apple.mdm.per-user-connections", "com.apple.mdm.bootstraptoken", "com.apple.mdm.token"]);
        let p = device();
        assert!(p.check_out_when_removed && !p.sign_message && !p.removal_disallowed);
        let IdentitySource::Scep(s) = &p.identity else { panic!("scep") };
        assert_eq!((s.key_size, s.key_usage, s.retries, s.retry_delay), (2048, 5, 3, 10));
        assert_eq!(s.subject_organization, "Example");
        assert_eq!(s.subject_common_name, "%HardwareUUID%");
    }

    #[test]
    fn names_fall_back_like_the_go_profile() {
        let mut p = device();
        assert_eq!(p.display_name(), "Example Device Management");
        assert_eq!(p.description(), "Enrolls this device in Example device management.");
        p.organization.clear();
        assert_eq!(p.organization(), "Device Management");
        p.display_name = "Mine".into();
        assert_eq!(p.display_name(), "Mine");
    }

    #[test]
    fn user_enrollment_sends_no_access_rights() {
        let mut p = device();
        assert_eq!(p.effective_access_rights(), Some(8191));
        p.mode = EnrollmentMode::AccountDrivenDevice { managed_apple_id: "a@example.com".into() };
        assert_eq!(p.effective_access_rights(), Some(8191));
        assert_eq!(p.mode.wire_value(), Some("ADDE"));
        p.mode = EnrollmentMode::UserEnrollment { managed_apple_id: "a@example.com".into() };
        assert_eq!(p.effective_access_rights(), None);
        assert_eq!(p.mode.wire_value(), Some("BYOD"));
        assert_eq!(EnrollmentMode::Device.wire_value(), None);
    }

    #[test]
    fn validation_matches_the_go_checks() {
        assert!(device().validate().is_ok());
        let clears: [fn(&mut EnrollmentProfile); 4] = [
            |p| p.identifier.clear(),
            |p| p.server_url.clear(),
            |p| p.topic.clear(),
            |p| {
                if let IdentitySource::Scep(s) = &mut p.identity {
                    s.url.clear();
                }
            },
        ];
        for clear in clears {
            let mut p = device();
            clear(&mut p);
            assert!(matches!(p.validate(), Err(DomainError::Invalid(_))));
        }
        let mut ue = device();
        ue.mode = EnrollmentMode::UserEnrollment { managed_apple_id: String::new() };
        assert!(ue.validate().is_err());
        ue.mode = EnrollmentMode::UserEnrollment { managed_apple_id: "a@example.com".into() };
        assert!(ue.validate().is_err(), "the hardware UUID placeholder does not exist on a User Enrollment");
        if let IdentitySource::Scep(s) = &mut ue.identity {
            s.subject_common_name = "ue-123".into();
        }
        assert!(ue.validate().is_ok());
        let mut addde = device();
        addde.mode = EnrollmentMode::AccountDrivenDevice { managed_apple_id: "a@example.com".into() };
        assert!(addde.validate().is_ok());
    }
}
