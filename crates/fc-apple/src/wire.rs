//! The one serde shape for everything a device sends. Check-ins and command reports share their identifying keys,
//! so a single struct with every key optional is decoded in one pass over the plist, whatever the message type.

use fc_domain::Identity;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

#[derive(Deserialize, Serialize, Default)]
pub(crate) struct TokenParameters {
    #[serde(rename = "PhoneUDID", skip_serializing_if = "Option::is_none")]
    pub phone_udid: Option<String>,
    #[serde(rename = "SecurityToken", skip_serializing_if = "Option::is_none")]
    pub security_token: Option<String>,
    #[serde(rename = "WatchUDID", skip_serializing_if = "Option::is_none")]
    pub watch_udid: Option<String>,
}

/// Keys we do not name are skipped by serde.
#[derive(Deserialize, Default)]
pub(crate) struct Wire {
    #[serde(rename = "MessageType")]
    pub message_type: Option<String>,

    #[serde(rename = "UDID")]
    pub udid: Option<String>,
    #[serde(rename = "EnrollmentID")]
    pub enrollment_id: Option<String>,
    #[serde(rename = "UserID")]
    pub user_id: Option<String>,
    #[serde(rename = "EnrollmentUserID")]
    pub enrollment_user_id: Option<String>,
    #[serde(rename = "UserShortName")]
    pub user_short_name: Option<String>,
    #[serde(rename = "UserLongName")]
    pub user_long_name: Option<String>,

    #[serde(rename = "Topic")]
    pub topic: Option<String>,
    #[serde(rename = "Token")]
    pub token: Option<ByteBuf>,
    #[serde(rename = "PushMagic")]
    pub push_magic: Option<String>,
    #[serde(rename = "UnlockToken")]
    pub unlock_token: Option<ByteBuf>,
    #[serde(rename = "AwaitingConfiguration")]
    pub awaiting_configuration: Option<bool>,
    #[serde(rename = "NotOnConsole")]
    pub not_on_console: Option<bool>,

    #[serde(rename = "SerialNumber")]
    pub serial_number: Option<String>,
    #[serde(rename = "Model")]
    pub model: Option<String>,
    #[serde(rename = "OSVersion")]
    pub os_version: Option<String>,
    #[serde(rename = "DeviceName")]
    pub device_name: Option<String>,

    #[serde(rename = "BootstrapToken")]
    pub bootstrap_token: Option<ByteBuf>,
    #[serde(rename = "DigestResponse")]
    pub digest_response: Option<String>,
    #[serde(rename = "Endpoint")]
    pub endpoint: Option<String>,
    #[serde(rename = "Data")]
    pub data: Option<ByteBuf>,
    #[serde(rename = "TokenServiceType")]
    pub token_service_type: Option<String>,
    #[serde(rename = "TokenParameters")]
    pub token_parameters: Option<TokenParameters>,

    #[serde(rename = "Status")]
    pub status: Option<String>,
    #[serde(rename = "CommandUUID")]
    pub command_uuid: Option<String>,
}

impl Wire {
    /// Moves the identifying keys out; the rest of the struct stays usable.
    pub(crate) fn take_identity(&mut self) -> Identity {
        Identity {
            udid: self.udid.take(),
            enrollment_id: self.enrollment_id.take(),
            user_id: self.user_id.take(),
            enrollment_user_id: self.enrollment_user_id.take(),
            user_short_name: self.user_short_name.take(),
            user_long_name: self.user_long_name.take(),
        }
    }
}
