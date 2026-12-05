//! Apple's wire formats, translated to and from `fc-domain` types: check-in and command plists, the `Mdm-Signature`
//! header, device and push certificates.
//!
//! No I/O happens here. Every function takes bytes or text and returns a value or an error.

mod ade;
mod ber;
mod certificate;
mod chain;
mod checkin;
mod command;
mod error;
mod plist_tree;
mod profile;
mod signature;
mod wire;

pub use ade::{decode_account_request, decode_ade_message, decode_ade_request, AccountRequest, AdeError, AdeMessage};
pub use chain::{verify_chain_to, ChainError};
pub use certificate::{cert_from_header, cert_sha256, device_cert_from_header, key_matches_cert, push_topic, CertInfo, DeviceCertificate};
pub use checkin::{bootstrap_token_response, decode_checkin, decode_report, get_token_response};
pub use command::{build_command, command_info, command_meta, CommandInfo};
pub use error::{CertError, DecodeError, SignatureError};
pub use plist_tree::{decode_tree, encode_xml, profile_list_identifiers};
pub use profile::{build_enrollment_profile, encode_enrollment_profile, payload_uuid, MOBILECONFIG_CONTENT_TYPE};
pub use signature::{verify_mdm_signature, verify_mdm_signer};
