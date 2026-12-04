//! What each kind of enrollment may be sent. A User Enrollment (a person's own device, enrolled with their Managed Apple
//! Account) gives the organization a fixed, small set of MDM commands and queries; the device refuses the rest with an
//! error, so a server that queued them would only fill the person's queue with failures and show the organization
//! something it cannot do. The domain says which are allowed, and enqueueing refuses the others up front.
//!
//! The lists are Apple's (apple/device-management, `mdm/commands/*.yaml`: each command's `userenrollment.mode`, and for
//! `DeviceInformation` each query's), read on 2026-12-04. A command is allowed here when Apple allows it on at least one
//! platform, because an enrollment does not say which platform it is; the device still answers the rest with an error. A
//! command Apple does not list is refused: fleetcore does not guess about a command it has no rule for.

use crate::EnrollmentKind;

/// The commands allowed on a User Enrollment.
pub const USER_ENROLLMENT_COMMANDS: &[&str] = &[
    "InstallApplication",
    "InstallEnterpriseApplication",
    "InstalledApplicationList",
    "ManagedApplicationList",
    "RemoveApplication",
    "ValidateApplications",
    "CertificateList",
    "DeclarativeManagement",
    "DeviceInformation",
    "SecurityInfo",
    "ManagedApplicationAttributes",
    "ManagedApplicationConfiguration",
    "ManagedApplicationFeedback",
    "InstallMedia",
    "ManagedMediaList",
    "RemoveMedia",
    "RequestMirroring",
    "InstallProfile",
    "ProfileList",
    "InstallProvisioningProfile",
    "ProvisioningProfileList",
    "RemoveProvisioningProfile",
    "RemoveProfile",
    "Settings",
    "DeviceLock",
];

/// The `DeviceInformation` queries that name the person's device or its carrier, and so are not available on a User
/// Enrollment (Apple: `userenrollment: forbidden` on every platform that has the query). Any other query is allowed.
pub const USER_ENROLLMENT_FORBIDDEN_QUERIES: &[&str] = &[
    "UDID",
    "ProvisioningUDID",
    "LastCloudBackupDate",
    "AwaitingConfiguration",
    "iTunesStoreAccountIsActive",
    "iTunesStoreAccountHash",
    "SerialNumber",
    "IMEI",
    "MEID",
    "ModemFirmwareVersion",
    "IsActivationLockEnabled",
    "IsActivationLockSupported",
    "IsDoNotDisturbInEffect",
    "IsCloudBackupEnabled",
    "OSUpdateSettings",
    "AutoSetupAdminAccounts",
    "IsMDMLostModeEnabled",
    "MaximumResidentUsers",
    "EstimatedResidentUsers",
    "QuotaSize",
    "ResidentUsers",
    "UserSessionTimeout",
    "TemporarySessionTimeout",
    "TemporarySessionOnly",
    "ManagedAppleIDDefaultDomains",
    "OnlineAuthenticationGracePeriod",
    "SkipLanguageAndLocaleSetupForNewUsers",
    "ICCID",
    "BluetoothMAC",
    "WiFiMAC",
    "EthernetMAC",
    "CurrentCarrierNetwork",
    "SIMCarrierNetwork",
    "SubscriberCarrierNetwork",
    "CarrierSettingsVersion",
    "PhoneNumber",
    "DataRoamingEnabled",
    "VoiceRoamingEnabled",
    "PersonalHotspotEnabled",
    "IsRoaming",
    "SubscriberMCC",
    "SubscriberMNC",
    "CurrentMCC",
    "CurrentMNC",
    "ServiceSubscriptions",
    "PINRequiredForEraseDevice",
    "PINRequiredForDeviceLock",
    "SoftwareUpdateDeviceID",
    "SoftwareUpdateSettings",
    "AccessibilitySettings",
    "EACSPreflight",
];

/// Why a command may not be queued for an enrollment.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Restriction {
    #[error("{request_type} is not available on a User Enrollment: Apple gives the organization only a fixed set of commands on a person's own device")]
    Command { request_type: String },
    #[error("the {query} query of DeviceInformation is not available on a User Enrollment: it names the person's device, which the organization does not get to see")]
    Query { query: String },
}

/// Whether enrollments of this kind have a restricted command set.
pub fn is_restricted(kind: EnrollmentKind) -> bool {
    matches!(kind, EnrollmentKind::UserEnrollmentDevice | EnrollmentKind::UserEnrollment)
}

/// Checks a command (its `RequestType` and, for `DeviceInformation`, the names in `Queries`) against what an enrollment
/// of `kind` may be sent. Kinds without restrictions allow everything.
pub fn check_command(kind: EnrollmentKind, request_type: &str, queries: &[String]) -> Result<(), Restriction> {
    if !is_restricted(kind) {
        return Ok(());
    }
    if !USER_ENROLLMENT_COMMANDS.contains(&request_type) {
        return Err(Restriction::Command { request_type: request_type.to_owned() });
    }
    if request_type == "DeviceInformation" {
        if let Some(q) = queries.iter().find(|q| USER_ENROLLMENT_FORBIDDEN_QUERIES.contains(&q.as_str())) {
            return Err(Restriction::Query { query: q.clone() });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn only_user_enrollments_are_restricted() {
        for (k, r) in [
            (EnrollmentKind::Device, false),
            (EnrollmentKind::User, false),
            (EnrollmentKind::SharedIpad, false),
            (EnrollmentKind::UserEnrollmentDevice, true),
            (EnrollmentKind::UserEnrollment, true),
        ] {
            assert_eq!(is_restricted(k), r, "{k:?}");
        }
        assert!(check_command(EnrollmentKind::Device, "EraseDevice", &[]).is_ok());
    }

    #[test]
    fn a_user_enrollment_gets_apples_short_list() {
        for ok in ["InstallProfile", "RemoveProfile", "ProfileList", "InstallApplication", "ManagedApplicationList", "DeclarativeManagement", "SecurityInfo", "DeviceInformation", "Settings"] {
            assert_eq!(check_command(EnrollmentKind::UserEnrollmentDevice, ok, &[]), Ok(()), "{ok}");
        }
        for no in ["EraseDevice", "RestartDevice", "ShutDownDevice", "ClearPasscode", "EnableLostMode", "DeviceLocation", "ScheduleOSUpdate", "AvailableOSUpdates", "Restrictions", "UserList", "AccountConfiguration"] {
            assert_eq!(check_command(EnrollmentKind::UserEnrollment, no, &[]), Err(Restriction::Command { request_type: no.into() }), "{no}");
        }
        assert!(check_command(EnrollmentKind::UserEnrollmentDevice, "SomeCommandAppleAddsNextYear", &[]).is_err(), "no rule: refused");
    }

    #[test]
    fn device_information_may_not_ask_for_the_persons_device() {
        assert_eq!(check_command(EnrollmentKind::UserEnrollmentDevice, "DeviceInformation", &q(&["OSVersion", "DeviceName", "Model"])), Ok(()));
        assert_eq!(
            check_command(EnrollmentKind::UserEnrollmentDevice, "DeviceInformation", &q(&["OSVersion", "SerialNumber"])),
            Err(Restriction::Query { query: "SerialNumber".into() })
        );
        for forbidden in ["UDID", "IMEI", "WiFiMAC", "PhoneNumber"] {
            assert!(check_command(EnrollmentKind::UserEnrollmentDevice, "DeviceInformation", &q(&[forbidden])).is_err(), "{forbidden}");
        }
        // A restricted query on a device that is not a User Enrollment is fine.
        assert!(check_command(EnrollmentKind::Device, "DeviceInformation", &q(&["SerialNumber"])).is_ok());
    }

    #[test]
    fn the_messages_say_what_and_why() {
        let e = check_command(EnrollmentKind::UserEnrollmentDevice, "EraseDevice", &[]).unwrap_err().to_string();
        assert!(e.contains("EraseDevice") && e.contains("User Enrollment"), "{e}");
    }
}
