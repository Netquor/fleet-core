//! fleetcore's use cases: one function per thing the outside world asks of the MDM.
//!
//! Use cases take domain types and return domain types. They never see HTTP, plists, protobuf or APNs: the edge
//! crates translate. Postgres is the one detail used directly (through `fc-store`), by decision: see ARCHITECTURE.md.

mod account;
mod acme;
mod ade;
mod app;
mod apps;
mod blueprints;
mod catalog;
mod cert_exceptions;
mod checkin;
mod compliance;
mod coherence;
mod config;
mod ddm;
mod desired;
mod error;
mod event_signals;
mod groups;
mod identity;
mod inventory;
mod listener;
mod manage;
pub mod metrics;
pub mod pacing;
pub mod ports;
mod push_certs;
mod report;
pub mod rules;
pub mod settings;
mod typed_commands;
mod vault;
mod workers;
mod workflows;

pub use account::{AccountAuthenticator, AccountDevice, AccountGrant, AccountHandout, AccountMode, AuthStart, AuthStep, Discovery, GrantAuthenticator, GrantState, MintedGrant, NewAccountGrant, MAX_PROFILE_FETCHES};
pub use acme::{AcmeAccount, AcmeAuthorization, AcmeChallenge, AcmeDirectory, AcmeError, AcmeOrder};
pub use ade::{AdeDeviceFilter, AdeDeviceRow, AdeProfile, AdeTokenInfo, AssignRow, SyncOutcome, SyncReport, MAX_SERIALS_PER_REQUEST};
pub use app::{App, DbClass, DbReadiness, DeviceCert};
pub use apps::{AppsSyncReport, EventRound, LicenseRequested, LicenseRound, LicenseRow, LicenseTarget};
pub use typed_commands::{CommandTarget, TypedOutcome, TypedRequest};
pub use vault::{RevealedSecret, VaultListing};
pub use workflows::{StartOutcome, StartParams, StartRequest, WorkflowRound};
pub use fc_store::vault::{Access as VaultAccess, Meta as VaultMeta};
pub use fc_store::vpp::TokenRow as AppsToken;
pub use fc_store::workflows::WorkflowRow;
pub use blueprints::{ApplicationRow, AssignOutcome, Assignment, BlueprintDraft, BlueprintInfo, Change, DryRun, Preview, PreviewDevice, RevisionRow};
pub use catalog::{CatalogReport, CatalogView, ReleaseStatus, SchemaStatus};
pub use compliance::{BlueprintCompliance, BlueprintStanding, ComplianceCounts, EnrollmentCompliance, RollupRound};
pub use desired::{BatchOutcome, ReconcileJob, ReconcileRound, ReconcileStatus, Target};
pub use ddm::{CoverageItem, DdmCoverage, DdmDeviceState, DdmSyncState, DeliveryCount};
pub use groups::{Group, MembershipOutcome};
pub use metrics::{BuildInfo, DeviceEndpoint, Metrics, Outcome, Refusal, StreamGuard};
pub use cert_exceptions::{CertException, CertExceptionReason, CertExceptionState, DecideTarget, ExceptionDecision, CERT_SUBJECT_NOT_PROVIDED};
pub use checkin::CheckInReply;
pub use coherence::ListenerStatus;
pub use config::Config;
pub use error::AppError;
pub use identity::{AuthorityInfo, CertFilter, EnrollmentLink, IssuedCert, MintedLink, NewLink, ProfileHandout, RevokeTarget, MAX_SCEP_MESSAGE};
pub use inventory::InventoryRound;
pub use event_signals::EventSignals;
pub use manage::{EnqueueOutcome, FeedPosition, FeedRead, PushAccepted, PushCertInfo, QueueSummary};
pub use fc_store::events::{Resume as StoredCursorResume, Rewind as FeedRewind};
pub use push_certs::StoredPushCertSource;
pub use settings::{SettingDef, SettingInfo, SettingType, Settings};
pub use workers::{Background, HousekeepingReport, PushRound, RepushReport};

/// Rows the store returns, re-exported so the edge does not need `fc-store` for their types.
pub use fc_domain::link::{LinkState, Params as LinkParams};
pub use fc_store::certs::{CertState, Origin as EnrollmentOrigin, OriginCert};
pub use fc_store::commands::QueueEntry;
pub use fc_store::enrollments::Enrollment;
pub use fc_store::events::StoredEvent;

pub type Result<T> = std::result::Result<T, AppError>;
