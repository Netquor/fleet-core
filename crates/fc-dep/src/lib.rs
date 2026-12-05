//! A typed async client for Apple's Device Enrollment API (Automated Device Enrollment, "DEP") at
//! `mdmenrollment.apple.com`, the service Apple Business Manager and Apple School Manager use to tell an MDM server which
//! devices belong to the organization and which enrollment profile each gets.
//!
//! This crate depends on no other fleetcore crate. It takes the decrypted server token ([`ServerToken::parse`]) and speaks
//! its own plain structs. `APPLE-API.md` in this crate records, for every endpoint, what Apple's documentation states
//! and what it does not; where the code relies on something undocumented it says so there.
//!
//! The client absorbs rate limiting and transient failures itself ([`RetryPolicy`], [`RateLimit`]), reads device and
//! profile records field by field so one malformed value cannot stall a sync, and wipes the token's secrets from memory
//! when dropped.
//!
//! `disown` is not offered: it permanently removes devices from the organization and cannot be undone.

mod client;
mod clock;
mod error;
mod lenient;
pub mod oauth1;
mod retry;
pub mod sync;
mod token;
mod types;

pub use client::{AssignMethod, DepClient, DepConfig, DEFAULT_PROTOCOL_VERSION, MAX_PER_CALL, PRODUCTION_URL};
pub use clock::{Clock, Sleep, SystemClock};
pub use error::DepError;
pub use retry::{RateLimit, RetryPolicy};
pub use sync::{sync_step, Phase, Step, SyncPosition};
pub use token::{ServerToken, TokenError};
pub use types::{
    AccountDetail, ApiUrl, Device, DeviceDetails, DeviceFamily, DevicePage, DeviceResult, Extra, Limit, OpType, Os, Profile,
    ProfileResult, ProfileStatus,
};
