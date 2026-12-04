//! fleetcore's use cases: one function per thing the outside world asks of the MDM.
//!
//! Use cases take domain types and return domain types. They never see HTTP, plists, protobuf or APNs: the edge
//! crates translate. Postgres is the one detail used directly (through `fc-store`), by decision: see ARCHITECTURE.md.

mod app;
mod checkin;
mod config;
mod error;
mod manage;
pub mod ports;
mod push_certs;
mod report;
pub mod rules;
mod workers;

pub use app::App;
pub use checkin::CheckInReply;
pub use config::Config;
pub use error::AppError;
pub use manage::{EnqueueOutcome, PushAccepted, PushCertInfo, QueueSummary};
pub use push_certs::StoredPushCertSource;
pub use workers::{Background, HousekeepingReport, PushRound};

/// Rows the store returns, re-exported so the edge does not need `fc-store` for their types.
pub use fc_store::commands::QueueEntry;
pub use fc_store::enrollments::Enrollment;
pub use fc_store::events::StoredEvent;

pub type Result<T> = std::result::Result<T, AppError>;
