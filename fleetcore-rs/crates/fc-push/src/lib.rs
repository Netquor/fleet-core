//! The APNs client: wakes devices with an MDM push over HTTP/2.
//!
//! [`ApnsPusher`] implements `fc_app::ports::Pusher`; [`NullPusher`] is the stand-in for running without APNs.

mod apns;
mod null;

pub use apns::{ApnsConfig, ApnsPusher, PRODUCTION_URL};
pub use null::NullPusher;
