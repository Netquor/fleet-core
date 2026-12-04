//! Check-in messages: what a device says about itself, apart from command reports.

use serde::{Deserialize, Serialize};

/// The identifying keys Apple puts on every check-in and command report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub udid: Option<String>,
    pub enrollment_id: Option<String>,
    pub user_id: Option<String>,
    pub enrollment_user_id: Option<String>,
    pub user_short_name: Option<String>,
    pub user_long_name: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUpdate {
    pub topic: String,
    pub token: Vec<u8>,
    pub push_magic: String,
    pub unlock_token: Option<Vec<u8>>,
    pub awaiting_configuration: bool,
    /// Apple's `NotOnConsole`: a user channel that is not the logged-in user.
    pub not_on_console: bool,
}

/// One check-in message, decoded. The raw plist travels beside it (see `fc-app`), because events carry it whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckIn {
    Authenticate { topic: String, serial_number: Option<String>, model: Option<String>, os_version: Option<String>, device_name: Option<String> },
    TokenUpdate(TokenUpdate),
    CheckOut,
    SetBootstrapToken { token: Vec<u8> },
    GetBootstrapToken,
    UserAuthenticate { digest_response: Option<String> },
    DeclarativeManagement { endpoint: String, data: Vec<u8> },
    GetToken { service_type: String, parameters: Vec<u8> },
}

impl CheckIn {
    /// Apple's MessageType.
    pub fn message_type(&self) -> &'static str {
        match self {
            Self::Authenticate { .. } => "Authenticate",
            Self::TokenUpdate(_) => "TokenUpdate",
            Self::CheckOut => "CheckOut",
            Self::SetBootstrapToken { .. } => "SetBootstrapToken",
            Self::GetBootstrapToken => "GetBootstrapToken",
            Self::UserAuthenticate { .. } => "UserAuthenticate",
            Self::DeclarativeManagement { .. } => "DeclarativeManagement",
            Self::GetToken { .. } => "GetToken",
        }
    }
}
