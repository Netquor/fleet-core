//! A typed async client for Apple's Device Enrollment (DEP, "Automated Device Enrollment") API at
//! `mdmenrollment.apple.com`, the service Apple Business Manager and Apple School Manager use to tell an MDM server which
//! devices belong to the organization and which enrollment profile each gets.
//!
//! This crate depends on no other fleetcore crate. It takes the decrypted server token ([`ServerToken::parse`]) and speaks
//! its own plain structs. Behavior follows NanoDEP v0.7.0 (`client`, `godep`, `sync`); see each item for where it differs.
//!
//! `disown` is not offered: it permanently removes devices from the organization and cannot be undone.

mod client;
mod error;
pub mod oauth1;
pub mod sync;
mod token;
mod types;

pub use client::{DepClient, DepConfig, DEFAULT_PROTOCOL_VERSION, MAX_PER_CALL, PRODUCTION_URL};
pub use error::DepError;
pub use sync::{sync_step, Phase, Step, SyncPosition};
pub use token::{ServerToken, TokenError};
pub use types::{
    AccountDetail, ApiUrl, Device, DeviceDetails, DeviceFamily, DevicePage, DeviceResult, Extra, Limit, OpType, Os, Profile,
    ProfileResult, ProfileStatus,
};
