//! Events: what fleetcore tells the products built on it. Written to the outbox in the same transaction as the
//! change they describe.

use crate::EnrollmentId;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// A device began enrolling (Authenticate).
    Authenticate,
    /// A push token arrived. `first` in the payload says whether it completed an enrollment.
    TokenUpdate,
    /// The device left management.
    Checkout,
    /// A device answered a command (Acknowledged, Error, CommandFormatError or NotNow).
    CommandResult,
    /// A device came in with nothing to report.
    Idle,
    BootstrapToken,
    /// A declarative status report.
    DdmStatus,
    /// Settings were changed or reset. The payload names the keys and who did it; no enrollment.
    SettingsChanged,
    /// A request the certificate rules refused was recorded for review, or reviews were decided.
    CertException,
    /// An enrollment (and its user channels) was deleted by an operator.
    EnrollmentForgotten,
    /// The certificate authority was created (once, by the first instance to start).
    AuthorityCreated,
    /// An enrollment code was minted. The payload never holds the code.
    EnrollmentLinkMinted,
    EnrollmentLinkRevoked,
    /// The authority issued a device certificate (enrollment or renewal).
    CertificateIssued,
    /// Issued certificates were revoked.
    CertificateRevoked,
    /// A key pair was made for an Apple Business server token. The payload names the token, never a key.
    AdeTokenCreated,
    /// A server token was stored (or replaced).
    AdeTokenStored,
    AdeTokenDeleted,
    /// A server token is within `ade.expiry_warning_days` of its expiry (repeated daily until it is replaced).
    AdeTokenExpiring,
    /// The state of a token's device sync changed (for example from `ok` to `terms_not_signed`).
    AdeSyncState,
    /// Apple Business lists a device that was not known. `enrollment_id` is the serial number.
    AdeDeviceAdded,
    AdeDeviceModified,
    /// Apple Business no longer lists the device.
    AdeDeviceDeleted,
    /// An enrollment profile was defined with Apple (or its definition was found to be of unknown outcome).
    AdeProfileDefined,
    /// A batch of devices was assigned a profile (or had one removed). The payload counts results by kind.
    AdeProfilesAssigned,
    /// A device in Setup Assistant was handed the MDM enrollment profile. `enrollment_id` is the serial number.
    AdeEnrollmentStarted,
    /// An ACME order was opened with a one-use enrollment grant. `enrollment_id` is empty (no device is known yet).
    AcmeOrderCreated,
    /// A device answered the `device-attest-01` challenge: the payload says whether the attestation held and what it
    /// vouched for.
    AcmeAttestation,
    /// A person was granted the right to enroll through account sign-in (the payload never holds the grant or a token).
    AccountGrantMinted,
    AccountGrantRevoked,
    /// A device with a valid access token was handed its enrollment profile (account-driven enrollment).
    AccountEnrollmentStarted,
    /// A group was created, changed or deleted, or its members were added or removed (the payload counts them and says who).
    GroupChanged,
    /// A blueprint was created, changed, enabled, disabled or deleted. The payload names it and its revision.
    BlueprintChanged,
    /// A blueprint was assigned to, or taken from, groups or enrollments.
    AssignmentChanged,
    /// What an enrollment should have changed: the payload has its new declarations token and the blueprints in force.
    DesiredStateChanged,
    /// A reconcile job finished (or failed); no enrollment. The payload counts what it did.
    ReconcileFinished,
    /// Apple's schemas or the operating-system release catalog were replaced by a newer one.
    CatalogUpdated,
    /// One command was queued for many enrollments in one call (the payload says which, how many, and by whom). No enrollment.
    CommandsQueued,
    /// A workflow was started for an enrollment. The payload names it, its kind and its steps; never a secret.
    WorkflowStarted,
    /// A step of a workflow ended (acknowledged, failed or timed out). The payload has its typed result, never a secret.
    WorkflowStepFinished,
    /// A workflow ended: succeeded, failed, timed out or canceled.
    WorkflowFinished,
    /// A secret was filed in the vault. The payload names the kind and version, never the value.
    VaultSecretStored,
    /// A person revealed a secret: who, why and which version, never the value.
    VaultSecretRevealed,
    /// An Apps and Books service token was stored, replaced or deleted. The payload never holds the token.
    AppsTokenChanged,
    /// The state of an Apps and Books sync changed (for example from `ok` to `token_rejected`).
    AppsSyncState,
    /// Licenses were assigned or taken back (the payload counts them by app and result; no enrollment).
    AppsLicensesChanged,
    /// `fleetcore migrate-from` loaded a file (the payload has the counts; no enrollment).
    MigrationImported,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Authenticate => "authenticate",
            Self::TokenUpdate => "token_update",
            Self::Checkout => "checkout",
            Self::CommandResult => "command_result",
            Self::Idle => "idle",
            Self::BootstrapToken => "bootstrap_token",
            Self::DdmStatus => "ddm_status",
            Self::SettingsChanged => "settings_changed",
            Self::CertException => "cert_exception",
            Self::EnrollmentForgotten => "enrollment_forgotten",
            Self::AuthorityCreated => "authority_created",
            Self::EnrollmentLinkMinted => "enrollment_link_minted",
            Self::EnrollmentLinkRevoked => "enrollment_link_revoked",
            Self::CertificateIssued => "certificate_issued",
            Self::CertificateRevoked => "certificate_revoked",
            Self::AdeTokenCreated => "ade_token_created",
            Self::AdeTokenStored => "ade_token_stored",
            Self::AdeTokenDeleted => "ade_token_deleted",
            Self::AdeTokenExpiring => "ade_token_expiring",
            Self::AdeSyncState => "ade_sync_state",
            Self::AdeDeviceAdded => "ade_device_added",
            Self::AdeDeviceModified => "ade_device_modified",
            Self::AdeDeviceDeleted => "ade_device_deleted",
            Self::AdeProfileDefined => "ade_profile_defined",
            Self::AdeProfilesAssigned => "ade_profiles_assigned",
            Self::AdeEnrollmentStarted => "ade_enrollment_started",
            Self::AcmeOrderCreated => "acme_order_created",
            Self::AcmeAttestation => "acme_attestation",
            Self::AccountGrantMinted => "account_grant_minted",
            Self::AccountGrantRevoked => "account_grant_revoked",
            Self::AccountEnrollmentStarted => "account_enrollment_started",
            Self::GroupChanged => "group_changed",
            Self::BlueprintChanged => "blueprint_changed",
            Self::AssignmentChanged => "assignment_changed",
            Self::DesiredStateChanged => "desired_state_changed",
            Self::ReconcileFinished => "reconcile_finished",
            Self::CatalogUpdated => "catalog_updated",
            Self::CommandsQueued => "commands_queued",
            Self::WorkflowStarted => "workflow_started",
            Self::WorkflowStepFinished => "workflow_step_finished",
            Self::WorkflowFinished => "workflow_finished",
            Self::VaultSecretStored => "vault_secret_stored",
            Self::VaultSecretRevealed => "vault_secret_revealed",
            Self::AppsTokenChanged => "apps_token_changed",
            Self::AppsSyncState => "apps_sync_state",
            Self::AppsLicensesChanged => "apps_licenses_changed",
            Self::MigrationImported => "migration_imported",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "authenticate" => Self::Authenticate,
            "token_update" => Self::TokenUpdate,
            "checkout" => Self::Checkout,
            "command_result" => Self::CommandResult,
            "idle" => Self::Idle,
            "bootstrap_token" => Self::BootstrapToken,
            "ddm_status" => Self::DdmStatus,
            "settings_changed" => Self::SettingsChanged,
            "cert_exception" => Self::CertException,
            "enrollment_forgotten" => Self::EnrollmentForgotten,
            "authority_created" => Self::AuthorityCreated,
            "enrollment_link_minted" => Self::EnrollmentLinkMinted,
            "enrollment_link_revoked" => Self::EnrollmentLinkRevoked,
            "certificate_issued" => Self::CertificateIssued,
            "certificate_revoked" => Self::CertificateRevoked,
            "ade_token_created" => Self::AdeTokenCreated,
            "ade_token_stored" => Self::AdeTokenStored,
            "ade_token_deleted" => Self::AdeTokenDeleted,
            "ade_token_expiring" => Self::AdeTokenExpiring,
            "ade_sync_state" => Self::AdeSyncState,
            "ade_device_added" => Self::AdeDeviceAdded,
            "ade_device_modified" => Self::AdeDeviceModified,
            "ade_device_deleted" => Self::AdeDeviceDeleted,
            "ade_profile_defined" => Self::AdeProfileDefined,
            "ade_profiles_assigned" => Self::AdeProfilesAssigned,
            "ade_enrollment_started" => Self::AdeEnrollmentStarted,
            "acme_order_created" => Self::AcmeOrderCreated,
            "acme_attestation" => Self::AcmeAttestation,
            "account_grant_minted" => Self::AccountGrantMinted,
            "account_grant_revoked" => Self::AccountGrantRevoked,
            "account_enrollment_started" => Self::AccountEnrollmentStarted,
            "group_changed" => Self::GroupChanged,
            "blueprint_changed" => Self::BlueprintChanged,
            "assignment_changed" => Self::AssignmentChanged,
            "desired_state_changed" => Self::DesiredStateChanged,
            "reconcile_finished" => Self::ReconcileFinished,
            "catalog_updated" => Self::CatalogUpdated,
            "commands_queued" => Self::CommandsQueued,
            "workflow_started" => Self::WorkflowStarted,
            "workflow_step_finished" => Self::WorkflowStepFinished,
            "workflow_finished" => Self::WorkflowFinished,
            "vault_secret_stored" => Self::VaultSecretStored,
            "vault_secret_revealed" => Self::VaultSecretRevealed,
            "apps_token_changed" => Self::AppsTokenChanged,
            "apps_sync_state" => Self::AppsSyncState,
            "apps_licenses_changed" => Self::AppsLicensesChanged,
            "migration_imported" => Self::MigrationImported,
            _ => return None,
        })
    }
}

/// An event before it is stored. The store gives it its sequence number and time.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub kind: EventKind,
    pub enrollment_id: EnrollmentId,
    /// Small structured facts (`{"first": true}`, `{"command_uuid": "...", "status": "Acknowledged", "request_type": "..."}`).
    pub payload: serde_json::Value,
    /// The device's plist, whole, when there is one (check-in message or command report).
    pub raw: Option<Vec<u8>>,
}

/// How many shards the event feed has. A consumer may read each shard on its own; order holds within a shard,
/// and an enrollment always lands in the same shard.
pub const EVENT_SHARDS: u16 = 64;

/// The shard of an enrollment: a user channel shares its device's shard, so one device's events stay in order.
/// FNV-1a, fixed here so every instance and every consumer agrees for good.
pub fn shard_of(id: &EnrollmentId) -> u16 {
    let device = id.as_str().split(':').next().unwrap_or_default();
    let mut h: u32 = 0x811c9dc5;
    for b in device.as_bytes() {
        h ^= *b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    (h % EVENT_SHARDS as u32) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_user_channel_shares_its_devices_shard() {
        let d = shard_of(&EnrollmentId("ABC-123".into()));
        assert_eq!(d, shard_of(&EnrollmentId("ABC-123:USER".into())));
        assert!(d < EVENT_SHARDS);
    }

    #[test]
    fn every_kind_round_trips_through_its_name() {
        let all = [
            EventKind::Authenticate,
            EventKind::TokenUpdate,
            EventKind::Checkout,
            EventKind::CommandResult,
            EventKind::Idle,
            EventKind::BootstrapToken,
            EventKind::DdmStatus,
            EventKind::SettingsChanged,
            EventKind::CertException,
            EventKind::EnrollmentForgotten,
            EventKind::AuthorityCreated,
            EventKind::EnrollmentLinkMinted,
            EventKind::EnrollmentLinkRevoked,
            EventKind::CertificateIssued,
            EventKind::CertificateRevoked,
            EventKind::AdeTokenCreated,
            EventKind::AdeTokenStored,
            EventKind::AdeTokenDeleted,
            EventKind::AdeTokenExpiring,
            EventKind::AdeSyncState,
            EventKind::AdeDeviceAdded,
            EventKind::AdeDeviceModified,
            EventKind::AdeDeviceDeleted,
            EventKind::AdeProfileDefined,
            EventKind::AdeProfilesAssigned,
            EventKind::AdeEnrollmentStarted,
            EventKind::AcmeOrderCreated,
            EventKind::AcmeAttestation,
            EventKind::AccountGrantMinted,
            EventKind::AccountGrantRevoked,
            EventKind::AccountEnrollmentStarted,
            EventKind::GroupChanged,
            EventKind::BlueprintChanged,
            EventKind::AssignmentChanged,
            EventKind::DesiredStateChanged,
            EventKind::ReconcileFinished,
            EventKind::CatalogUpdated,
            EventKind::CommandsQueued,
            EventKind::WorkflowStarted,
            EventKind::WorkflowStepFinished,
            EventKind::WorkflowFinished,
            EventKind::VaultSecretStored,
            EventKind::VaultSecretRevealed,
            EventKind::AppsTokenChanged,
            EventKind::AppsSyncState,
            EventKind::AppsLicensesChanged,
            EventKind::MigrationImported,
        ];
        for k in all {
            assert_eq!(EventKind::parse(k.as_str()), Some(k));
        }
        assert_eq!(EventKind::SettingsChanged.as_str(), "settings_changed");
        assert_eq!(EventKind::CertException.as_str(), "cert_exception");
        assert_eq!(EventKind::EnrollmentForgotten.as_str(), "enrollment_forgotten");
        assert_eq!(EventKind::parse("nope"), None);
    }

    #[test]
    fn the_hash_is_fixed() {
        // FNV-1a of "a" is 0xe40c292c.
        assert_eq!(shard_of(&EnrollmentId("a".into())), (0xe40c292cu32 % 64) as u16);
    }
}
