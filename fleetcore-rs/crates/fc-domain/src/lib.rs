//! fleetcore's domain: the Apple MDM rules that hold whatever the database, the web server or the wire format is.
//!
//! This crate is the innermost circle. It has no I/O and depends on no other fleetcore crate. Everything here is a
//! plain type or a pure function, so it is tested without Postgres, HTTP or a device.

pub mod acme;
pub mod ade;
pub mod checkin;
pub mod command;
pub mod enroll;
pub mod enrollment;
pub mod link;
pub mod event;
pub mod push;
pub mod restrict;

pub use checkin::{CheckIn, Identity, TokenUpdate};
pub use command::{Command, CommandReport, QueueState, ReportStatus};
pub use enroll::{access_rights, default_access_rights, default_server_capabilities, AcmeSettings, AdeRequest, EnrollmentMode, EnrollmentProfile, IdentityKind, IdentitySource, ScepSettings};
pub use link::{LinkState, Params};
pub use enrollment::{EnrollmentId, EnrollmentKind, Resolved};
pub use event::{Event, EventKind};
pub use push::PushInfo;

/// A rule of the protocol was broken by what a device (or a caller) sent.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DomainError {
    #[error("the message names no device: it has neither a UDID nor an EnrollmentID")]
    NoIdentity,
    #[error("{0}")]
    Invalid(String),
}
