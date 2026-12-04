//! Apple's wire formats, translated to and from `fc-domain` types: check-in and command plists, the `Mdm-Signature`
//! header, device and push certificates.
//!
//! No I/O happens here. Every function takes bytes or text and returns a value or an error.

mod certificate;
mod checkin;
mod command;
mod error;
mod signature;
mod wire;

pub use certificate::{cert_from_header, cert_sha256, device_cert_from_header, key_matches_cert, push_topic, CertInfo, DeviceCertificate};
pub use checkin::{bootstrap_token_response, decode_checkin, decode_report, get_token_response};
pub use command::{build_command, command_meta};
pub use error::{CertError, DecodeError, SignatureError};
pub use signature::{verify_mdm_signature, verify_mdm_signer};
