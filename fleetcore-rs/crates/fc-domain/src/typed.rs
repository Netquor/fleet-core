//! Typed MDM commands: the common commands as data a caller can check, from validated input to the plist a device
//! receives. No I/O: `build` returns a tree (`plist_value::Value`) that `fc-apple` writes as XML.
//!
//! The names and types of every key follow Apple's `device-management` schemas (`mdm/commands/*.yaml`, read on 2026-12-04):
//! which keys a command has, which are required, the values a key allows, and on which platforms the command exists and
//! needs a supervised device. A command Apple adds next year is [`TypedCommand::Custom`] until it gets a type here; a custom
//! command is checked for its shape only (a `RequestType` and a JSON object), not for its keys.

use crate::plist_value::Value as Plist;
use crate::platform::Platform;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use std::collections::BTreeMap;

/// One thing wrong with a command, at a path into it (`updates[1].install_action`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    pub path: String,
    pub message: String,
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.path.is_empty() {
            f.write_str(&self.message)
        } else {
            write!(f, "{}: {}", self.path, self.message)
        }
    }
}

fn problem(path: impl Into<String>, message: impl Into<String>) -> Problem {
    Problem { path: path.into(), message: message.into() }
}

/// The most queries, identifiers or updates one command carries: a command is a message to a phone, not a database.
pub const MAX_LIST: usize = 500;
/// The most bytes of a profile, a Wi-Fi profile or other data inside one command.
pub const MAX_DATA: usize = 4 * 1024 * 1024;

/// How the text of a secret that is held back from a stored command is written: `{{secret:<name>}}`. A workflow keeps the
/// command with these and the values sealed beside it.
pub const SECRET_OPEN: &str = "{{secret:";
pub const SECRET_CLOSE: &str = "}}";

pub fn secret_placeholder(name: &str) -> String {
    format!("{SECRET_OPEN}{name}{SECRET_CLOSE}")
}

/// `Some(name)` when `s` is exactly a placeholder.
pub fn placeholder_name(s: &str) -> Option<&str> {
    s.strip_prefix(SECRET_OPEN)?.strip_suffix(SECRET_CLOSE).filter(|n| !n.is_empty() && !n.contains('{'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallAction {
    Default,
    DownloadOnly,
    InstallAsap,
    NotifyOnly,
    InstallLater,
    InstallForceRestart,
}

impl InstallAction {
    fn wire(self) -> &'static str {
        match self {
            Self::Default => "Default",
            Self::DownloadOnly => "DownloadOnly",
            Self::InstallAsap => "InstallASAP",
            Self::NotifyOnly => "NotifyOnly",
            Self::InstallLater => "InstallLater",
            Self::InstallForceRestart => "InstallForceRestart",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsUpdate {
    /// `ProductKey` (from `AvailableOSUpdates`) or `ProductVersion`: one of the two.
    #[serde(default)]
    pub product_key: String,
    #[serde(default)]
    pub product_version: String,
    pub install_action: InstallAction,
    #[serde(default)]
    pub max_user_deferrals: Option<u32>,
    /// `Low` or `High`.
    #[serde(default)]
    pub priority: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Obliteration {
    Default,
    DoNotObliterate,
    ObliterateWithWarning,
    Always,
}

impl Obliteration {
    fn wire(self) -> &'static str {
        match self {
            Self::Default => "Default",
            Self::DoNotObliterate => "DoNotObliterate",
            Self::ObliterateWithWarning => "ObliterateWithWarning",
            Self::Always => "Always",
        }
    }
}

/// `EraseDevice`'s `ReturnToService`: erase and come back enrolled, with no Setup Assistant (Apple: iOS 17 and later,
/// macOS 12 and later).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReturnToService {
    pub enabled: bool,
    /// A Wi-Fi configuration profile, so the device can reach the server after the erase.
    #[serde(default, with = "b64")]
    pub wifi_profile: Vec<u8>,
    #[serde(default, with = "b64")]
    pub mdm_profile: Vec<u8>,
    #[serde(default, with = "b64")]
    pub bootstrap_token: Vec<u8>,
    #[serde(default)]
    pub should_retry_enrollment: Option<bool>,
}

/// Bytes in JSON as base64 text.
pub mod b64 {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        STANDARD.decode(s.trim()).map_err(|e| serde::de::Error::custom(format!("not base64: {e}")))
    }
}

/// One entry of the `Settings` command.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "item", rename_all = "snake_case")]
pub enum Setting {
    DeviceName { name: String },
    HostName { name: String },
    TimeZone { time_zone: String },
    Bluetooth { enabled: bool },
    DataRoaming { enabled: bool },
    VoiceRoaming { enabled: bool },
    PersonalHotspot { enabled: bool },
    DiagnosticSubmission { enabled: bool },
    AppAnalytics { enabled: bool },
    MaximumResidentUsers { count: u32 },
    PasscodeLockGracePeriod { seconds: u32 },
    MdmOptions {
        #[serde(default)]
        activation_lock_allowed_while_supervised: Option<bool>,
        #[serde(default)]
        bootstrap_token_allowed: Option<bool>,
        #[serde(default)]
        prompt_user_to_allow_bootstrap_token_for_authentication: Option<bool>,
        #[serde(default)]
        idle_reboot_allowed: Option<bool>,
    },
    ApplicationConfiguration { identifier: String, configuration: Json },
}

/// How a key of `FileVaultUnlock` unlocks the volume. Only the password is typed here: a private key export is a
/// secret of its own and no workflow of fleetcore holds one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileVaultKeyType {
    Personal,
    Institutional,
}

/// A command a device can be sent, with its parameters checked on the way in.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TypedCommand {
    /// Ask for facts about the device: `queries` names them (`OSVersion`, `IsSupervised`, ...).
    DeviceInformation { queries: Vec<String> },
    SecurityInfo,
    InstalledApplicationList {
        #[serde(default)]
        identifiers: Vec<String>,
        #[serde(default)]
        managed_apps_only: bool,
    },
    ManagedApplicationList {
        #[serde(default)]
        identifiers: Vec<String>,
    },
    ProfileList {
        #[serde(default)]
        managed_only: bool,
    },
    CertificateList {
        #[serde(default)]
        managed_only: bool,
    },
    AvailableOsUpdates,
    OsUpdateStatus,
    /// A configuration profile, whole (the bytes of the `.mobileconfig`).
    InstallProfile {
        #[serde(with = "b64")]
        profile: Vec<u8>,
    },
    RemoveProfile { identifier: String },
    /// Exactly one of `itunes_store_id`, `identifier` (a bundle identifier, for an app already licensed) and `manifest_url`.
    InstallApplication {
        #[serde(default)]
        itunes_store_id: Option<i64>,
        #[serde(default)]
        identifier: String,
        #[serde(default)]
        manifest_url: String,
        /// `Options.PurchaseMethod`: 0 the user's Apple Account buys it, 1 the organization's license (Apps and Books).
        #[serde(default)]
        purchase_method: Option<u8>,
        /// `ManagementFlags` bit 1: take the app off the device when it is unenrolled.
        #[serde(default)]
        remove_on_unenroll: bool,
        /// `ManagementFlags` bit 4: keep the app's data out of backups.
        #[serde(default)]
        prevent_backup: bool,
        /// `Configuration`: the app's managed configuration, any dictionary.
        #[serde(default)]
        configuration: Option<Json>,
        /// `Attributes`: how the app is managed (`Removable`, `Hideable`, `Lockable`, ...), any dictionary.
        #[serde(default)]
        attributes: Option<Json>,
        /// `ChangeManagementState: Managed`: take over an app the user installed.
        #[serde(default)]
        take_over_unmanaged: bool,
        #[serde(default)]
        install_as_managed: Option<bool>,
    },
    InstallEnterpriseApplication { manifest_url: String },
    RemoveApplication { identifier: String },
    /// `pin` is a secret (macOS: the six characters the person types to unlock).
    DeviceLock {
        #[serde(default)]
        pin: Option<String>,
        #[serde(default)]
        message: String,
        #[serde(default)]
        phone_number: String,
    },
    EraseDevice {
        #[serde(default)]
        pin: Option<String>,
        #[serde(default)]
        preserve_data_plan: bool,
        #[serde(default)]
        disallow_proximity_setup: bool,
        #[serde(default)]
        obliteration_behavior: Option<Obliteration>,
        #[serde(default)]
        return_to_service: Option<ReturnToService>,
    },
    RestartDevice {
        #[serde(default)]
        rebuild_kernel_cache: bool,
        #[serde(default)]
        notify_user: bool,
    },
    ShutDownDevice,
    EnableLostMode {
        #[serde(default)]
        message: String,
        #[serde(default)]
        phone_number: String,
        #[serde(default)]
        footnote: String,
    },
    DisableLostMode,
    DeviceLocation,
    PlayLostModeSound,
    /// The device's unlock token is added when the command is made for it; none is taken from the caller.
    ClearPasscode,
    Settings { settings: Vec<Setting> },
    ScheduleOsUpdate { updates: Vec<OsUpdate> },
    ScheduleOsUpdateScan {
        #[serde(default)]
        force: bool,
    },
    LogOutUser,
    /// Starts the rotation of a Mac's FileVault recovery key. The answer carries a secret, so it is sent by a workflow that
    /// files it in the vault (see `workflow`); `password` unlocks FileVault and is a secret.
    RotateFileVaultKey {
        key_type: FileVaultKeyType,
        #[serde(default)]
        password: Option<String>,
        /// A certificate (DER) the device encrypts the new key to, so only its holder can read the answer.
        #[serde(default, with = "b64")]
        reply_certificate: Vec<u8>,
    },
    /// Both passwords are secrets. An empty `new_password` clears the recovery lock.
    SetRecoveryLock {
        #[serde(default)]
        current_password: Option<String>,
        #[serde(default)]
        new_password: Option<String>,
    },
    SetFirmwarePassword {
        #[serde(default)]
        current_password: Option<String>,
        #[serde(default)]
        new_password: Option<String>,
        #[serde(default)]
        allow_oroms: Option<bool>,
    },
    /// Asks a supervised device for the code that lets it be reactivated without its owner's Apple Account. The answer is a
    /// secret: a workflow files it in the vault.
    ActivationLockBypassCode,
    ClearActivationLockBypassCode,
    /// Any other command: `request_type` and a JSON object of its keys, converted as they are (whole numbers become
    /// integers). Not checked against Apple's schema.
    Custom {
        request_type: String,
        #[serde(default)]
        params: Json,
    },
}

/// What Apple says about where a command can go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Requirements {
    /// The platforms the command exists on; empty means any (a custom command).
    pub platforms: &'static [Platform],
    /// The platforms, among those, on which the device must also be supervised.
    pub supervised_on: &'static [Platform],
}

use Platform::{IpadOs, Ios, MacOs, TvOs, VisionOs, WatchOs};

const ALL: &[Platform] = &[Ios, IpadOs, MacOs, TvOs, VisionOs, WatchOs];
const IOS: &[Platform] = &[Ios, IpadOs];
const MAC: &[Platform] = &[MacOs];
const IOS_MAC_TV: &[Platform] = &[Ios, IpadOs, MacOs, TvOs];
const IOS_MAC_TV_VISION_WATCH: &[Platform] = &[Ios, IpadOs, MacOs, TvOs, VisionOs, WatchOs];
const IOS_VISION_WATCH: &[Platform] = &[Ios, IpadOs, VisionOs, WatchOs];
const IOS_MAC_VISION_WATCH: &[Platform] = &[Ios, IpadOs, MacOs, VisionOs, WatchOs];
const IOS_MAC_VISION: &[Platform] = &[Ios, IpadOs, MacOs, VisionOs];
const IOS_TV: &[Platform] = &[Ios, IpadOs, TvOs];
const NONE: &[Platform] = &[];

impl Requirements {
    const fn any() -> Self {
        Self { platforms: NONE, supervised_on: NONE }
    }

    /// Why the command cannot go to a device with these facts, when they are known. A fact that is not known never refuses:
    /// the device answers with an error instead, which is what it would have done anyway.
    pub fn check(&self, request_type: &str, platform: Option<Platform>, supervised: Option<bool>) -> Result<(), String> {
        let Some(p) = platform else { return Ok(()) };
        if !self.platforms.is_empty() && !self.platforms.contains(&p) {
            return Err(format!("{request_type} does not exist on {}", p.as_str()));
        }
        if supervised == Some(false) && self.supervised_on.contains(&p) {
            return Err(format!("{request_type} needs a supervised {} device", p.as_str()));
        }
        Ok(())
    }

    /// The platform names a set-based check compares with (`enrollments.platform`).
    pub fn platform_names(&self) -> Vec<&'static str> {
        self.platforms.iter().map(|p| p.as_str()).collect()
    }

    pub fn supervised_names(&self) -> Vec<&'static str> {
        self.supervised_on.iter().map(|p| p.as_str()).collect()
    }
}

/// A command ready to be queued, minus its UUID.
#[derive(Debug, Clone, PartialEq)]
pub struct Built {
    pub request_type: String,
    /// The keys of the `Command` dictionary except `RequestType`.
    pub body: BTreeMap<String, Plist>,
    /// `DeviceInformation`'s queries, for the User Enrollment check.
    pub queries: Vec<String>,
}

impl Built {
    /// The whole command as a device receives it.
    pub fn plist(&self, uuid: &str) -> Plist {
        let mut command = self.body.clone();
        command.insert("RequestType".into(), Plist::String(self.request_type.clone()));
        Plist::Dict([("CommandUUID".to_string(), Plist::String(uuid.to_owned())), ("Command".to_string(), Plist::Dict(command))].into_iter().collect())
    }
}

fn s(v: &str) -> Plist {
    Plist::String(v.to_owned())
}

fn put_if(m: &mut BTreeMap<String, Plist>, key: &str, v: &str) {
    if !v.is_empty() {
        m.insert(key.into(), s(v));
    }
}

fn put_if_true(m: &mut BTreeMap<String, Plist>, key: &str, v: bool) {
    if v {
        m.insert(key.into(), Plist::Bool(true));
    }
}

fn data(bytes: &[u8]) -> Plist {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    Plist::Data(STANDARD.encode(bytes))
}

fn strings(v: &[String]) -> Plist {
    Plist::Array(v.iter().map(|x| s(x)).collect())
}

/// A JSON value as a plist for a dictionary the schema does not describe: whole numbers are integers, `null` is left out.
fn loose(j: &Json) -> Plist {
    Plist::from_json(j)
}

fn name_ok(n: &str) -> bool {
    !n.is_empty() && n.len() <= 128 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

fn text_ok(v: &str, max: usize) -> bool {
    v.len() <= max && !v.chars().any(|c| c.is_control() && c != '\n')
}

fn pin_ok(p: &str) -> bool {
    p.len() == 6 && p.bytes().all(|b| b.is_ascii_alphanumeric())
}

impl TypedCommand {
    /// Apple's `RequestType`.
    pub fn request_type(&self) -> String {
        match self {
            Self::DeviceInformation { .. } => "DeviceInformation",
            Self::SecurityInfo => "SecurityInfo",
            Self::InstalledApplicationList { .. } => "InstalledApplicationList",
            Self::ManagedApplicationList { .. } => "ManagedApplicationList",
            Self::ProfileList { .. } => "ProfileList",
            Self::CertificateList { .. } => "CertificateList",
            Self::AvailableOsUpdates => "AvailableOSUpdates",
            Self::OsUpdateStatus => "OSUpdateStatus",
            Self::InstallProfile { .. } => "InstallProfile",
            Self::RemoveProfile { .. } => "RemoveProfile",
            Self::InstallApplication { .. } => "InstallApplication",
            Self::InstallEnterpriseApplication { .. } => "InstallEnterpriseApplication",
            Self::RemoveApplication { .. } => "RemoveApplication",
            Self::DeviceLock { .. } => "DeviceLock",
            Self::EraseDevice { .. } => "EraseDevice",
            Self::RestartDevice { .. } => "RestartDevice",
            Self::ShutDownDevice => "ShutDownDevice",
            Self::EnableLostMode { .. } => "EnableLostMode",
            Self::DisableLostMode => "DisableLostMode",
            Self::DeviceLocation => "DeviceLocation",
            Self::PlayLostModeSound => "PlayLostModeSound",
            Self::ClearPasscode => "ClearPasscode",
            Self::Settings { .. } => "Settings",
            Self::ScheduleOsUpdate { .. } => "ScheduleOSUpdate",
            Self::ScheduleOsUpdateScan { .. } => "ScheduleOSUpdateScan",
            Self::LogOutUser => "LogOutUser",
            Self::RotateFileVaultKey { .. } => "RotateFileVaultKey",
            Self::SetRecoveryLock { .. } => "SetRecoveryLock",
            Self::SetFirmwarePassword { .. } => "SetFirmwarePassword",
            Self::ActivationLockBypassCode => "ActivationLockBypassCode",
            Self::ClearActivationLockBypassCode => "ClearActivationLockBypassCode",
            Self::Custom { request_type, .. } => return request_type.clone(),
        }
        .to_owned()
    }

    /// Where Apple lets the command go (from the schemas' `supported_os`).
    pub fn requirements(&self) -> Requirements {
        match self {
            Self::DeviceInformation { .. } | Self::SecurityInfo | Self::ProfileList { .. } | Self::CertificateList { .. } | Self::InstallProfile { .. } | Self::RemoveProfile { .. } | Self::Settings { .. } => {
                Requirements { platforms: IOS_MAC_TV_VISION_WATCH, supervised_on: NONE }
            }
            Self::InstalledApplicationList { .. } | Self::ManagedApplicationList { .. } | Self::InstallApplication { .. } | Self::RemoveApplication { .. } => Requirements { platforms: ALL, supervised_on: NONE },
            Self::InstallEnterpriseApplication { .. } | Self::RotateFileVaultKey { .. } | Self::SetRecoveryLock { .. } | Self::SetFirmwarePassword { .. } => Requirements { platforms: MAC, supervised_on: NONE },
            Self::AvailableOsUpdates => Requirements { platforms: IOS_MAC_TV, supervised_on: &[Ios, IpadOs, TvOs] },
            Self::OsUpdateStatus | Self::ScheduleOsUpdate { .. } => Requirements { platforms: IOS_MAC_TV, supervised_on: IOS_MAC_TV },
            Self::ScheduleOsUpdateScan { .. } => Requirements { platforms: MAC, supervised_on: MAC },
            Self::DeviceLock { .. } => Requirements { platforms: IOS_MAC_VISION_WATCH, supervised_on: NONE },
            Self::EraseDevice { .. } => Requirements { platforms: ALL, supervised_on: NONE },
            Self::RestartDevice { .. } => Requirements { platforms: IOS_MAC_TV, supervised_on: IOS_TV },
            Self::ShutDownDevice => Requirements { platforms: &[Ios, IpadOs, MacOs], supervised_on: IOS },
            Self::EnableLostMode { .. } | Self::DisableLostMode | Self::DeviceLocation | Self::PlayLostModeSound => Requirements { platforms: IOS, supervised_on: IOS },
            Self::ClearPasscode => Requirements { platforms: IOS_VISION_WATCH, supervised_on: NONE },
            Self::LogOutUser => Requirements { platforms: IOS, supervised_on: NONE },
            Self::ActivationLockBypassCode | Self::ClearActivationLockBypassCode => Requirements { platforms: IOS_MAC_VISION, supervised_on: IOS_MAC_VISION },
            Self::Custom { .. } => Requirements::any(),
        }
    }

    /// Whether the command's answer holds a secret. Such a command is sent by a workflow that files the answer in the vault
    /// and keeps it out of the queue and the event feed.
    pub fn answer_is_secret(&self) -> bool {
        matches!(self, Self::RotateFileVaultKey { .. } | Self::ActivationLockBypassCode)
    }

    /// Whether the command is a secret-bearing one: its parameters hold a PIN or a password, so it is stored sealed.
    pub fn carries_secret(&self) -> bool {
        !self.secret_names().is_empty() || matches!(self, Self::RotateFileVaultKey { .. })
    }

    /// Whether the command needs the device's own unlock token (added per device).
    pub fn needs_unlock_token(&self) -> bool {
        matches!(self, Self::ClearPasscode)
    }

    fn secret_names(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        match self {
            Self::DeviceLock { pin: Some(_), .. } | Self::EraseDevice { pin: Some(_), .. } => v.push("pin"),
            Self::SetRecoveryLock { current_password, new_password } | Self::SetFirmwarePassword { current_password, new_password, .. } => {
                if current_password.is_some() {
                    v.push("current_password");
                }
                if new_password.is_some() {
                    v.push("new_password");
                }
            }
            Self::RotateFileVaultKey { password: Some(_), .. } => v.push("password"),
            _ => {}
        }
        v
    }

    fn secret_slots(&mut self) -> Vec<(&'static str, &mut Option<String>)> {
        match self {
            Self::DeviceLock { pin, .. } | Self::EraseDevice { pin, .. } => vec![("pin", pin)],
            Self::SetRecoveryLock { current_password, new_password } | Self::SetFirmwarePassword { current_password, new_password, .. } => vec![("current_password", current_password), ("new_password", new_password)],
            Self::RotateFileVaultKey { password, .. } => vec![("password", password)],
            _ => Vec::new(),
        }
    }

    /// Replaces every secret value by a placeholder named `<prefix>.<field>` and returns the values by name, so a stored
    /// copy of the command holds no secret. A value that already is a placeholder is left as it is.
    pub fn take_secrets(&mut self, prefix: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for (field, slot) in self.secret_slots() {
            if let Some(v) = slot.as_deref() {
                if placeholder_name(v).is_some() {
                    continue;
                }
                let name = format!("{prefix}.{field}");
                out.push((name.clone(), v.to_owned()));
                *slot = Some(secret_placeholder(&name));
            }
        }
        out
    }

    /// The inverse of [`take_secrets`](Self::take_secrets): puts the values back. Names are those of the placeholders found;
    /// a placeholder with no value is an error naming it.
    pub fn fill_secrets(&mut self, values: &BTreeMap<String, String>) -> Result<(), String> {
        for (_, slot) in self.secret_slots() {
            if let Some(v) = slot.as_deref() {
                if let Some(name) = placeholder_name(v) {
                    let real = values.get(name).ok_or_else(|| format!("the secret {name:?} is not held for this workflow"))?;
                    *slot = Some(real.clone());
                }
            }
        }
        Ok(())
    }

    /// Everything wrong with the command, for a person to read; empty when it is fine.
    pub fn problems(&self) -> Vec<Problem> {
        let mut p = Vec::new();
        let list_bound = |p: &mut Vec<Problem>, path: &str, n: usize| {
            if n > MAX_LIST {
                p.push(problem(path, format!("at most {MAX_LIST} entries")));
            }
        };
        match self {
            Self::DeviceInformation { queries } => {
                if queries.is_empty() {
                    p.push(problem("queries", "name at least one thing to ask for (OSVersion, Model, IsSupervised, ...)"));
                }
                list_bound(&mut p, "queries", queries.len());
                for (i, q) in queries.iter().enumerate() {
                    if !name_ok(q) {
                        p.push(problem(format!("queries[{i}]"), "is not the name of a query"));
                    }
                }
            }
            Self::InstalledApplicationList { identifiers, .. } | Self::ManagedApplicationList { identifiers } => {
                list_bound(&mut p, "identifiers", identifiers.len());
                for (i, id) in identifiers.iter().enumerate() {
                    if !name_ok(id) {
                        p.push(problem(format!("identifiers[{i}]"), "is not a bundle identifier"));
                    }
                }
            }
            Self::InstallProfile { profile } => {
                if profile.is_empty() {
                    p.push(problem("profile", "is required"));
                } else if profile.len() > MAX_DATA {
                    p.push(problem("profile", "is too large"));
                }
            }
            Self::RemoveProfile { identifier } | Self::RemoveApplication { identifier } => {
                if identifier.trim().is_empty() || identifier.len() > 256 {
                    p.push(problem("identifier", "is required (at most 256 characters)"));
                }
            }
            Self::InstallApplication { itunes_store_id, identifier, manifest_url, purchase_method, configuration, attributes, .. } => {
                let given = usize::from(itunes_store_id.is_some()) + usize::from(!identifier.is_empty()) + usize::from(!manifest_url.is_empty());
                if given != 1 {
                    p.push(problem("", "name exactly one of itunes_store_id, identifier and manifest_url"));
                }
                if itunes_store_id.is_some_and(|i| i <= 0) {
                    p.push(problem("itunes_store_id", "must be a positive number"));
                }
                if !identifier.is_empty() && !name_ok(identifier) {
                    p.push(problem("identifier", "is not a bundle identifier"));
                }
                if !manifest_url.is_empty() && !manifest_url.starts_with("https://") && !manifest_url.starts_with("http://") {
                    p.push(problem("manifest_url", "must be an http or https address"));
                }
                if purchase_method.is_some_and(|m| m > 1) {
                    p.push(problem("purchase_method", "is 0 (the user's Apple Account) or 1 (the organization's license)"));
                }
                for (path, j) in [("configuration", configuration), ("attributes", attributes)] {
                    if j.as_ref().is_some_and(|j| !j.is_object()) {
                        p.push(problem(path, "must be an object"));
                    }
                }
            }
            Self::InstallEnterpriseApplication { manifest_url } => {
                if !manifest_url.starts_with("https://") && !manifest_url.starts_with("http://") {
                    p.push(problem("manifest_url", "must be an http or https address"));
                }
            }
            Self::DeviceLock { pin, message, phone_number } => {
                if let Some(pin) = pin.as_deref().filter(|v| placeholder_name(v).is_none()) {
                    if !pin_ok(pin) {
                        p.push(problem("pin", "must be six letters or digits"));
                    }
                }
                if !text_ok(message, 500) {
                    p.push(problem("message", "is too long or has control characters"));
                }
                if !text_ok(phone_number, 64) {
                    p.push(problem("phone_number", "is too long or has control characters"));
                }
            }
            Self::EraseDevice { pin, return_to_service, .. } => {
                if let Some(pin) = pin.as_deref().filter(|v| placeholder_name(v).is_none()) {
                    if !pin_ok(pin) {
                        p.push(problem("pin", "must be six letters or digits"));
                    }
                }
                if let Some(r) = return_to_service {
                    if r.enabled && r.wifi_profile.is_empty() && r.mdm_profile.is_empty() {
                        // Apple: with no Wi-Fi profile the device must be on Ethernet or have its connection kept: allowed, so no problem.
                    }
                    for (path, b) in [("return_to_service.wifi_profile", &r.wifi_profile), ("return_to_service.mdm_profile", &r.mdm_profile), ("return_to_service.bootstrap_token", &r.bootstrap_token)] {
                        if b.len() > MAX_DATA {
                            p.push(problem(path, "is too large"));
                        }
                    }
                }
            }
            Self::EnableLostMode { message, phone_number, footnote } => {
                if message.is_empty() && phone_number.is_empty() {
                    p.push(problem("", "Lost Mode needs a message or a phone number to show"));
                }
                for (path, v, max) in [("message", message, 500), ("phone_number", phone_number, 64), ("footnote", footnote, 500)] {
                    if !text_ok(v, max) {
                        p.push(problem(path, "is too long or has control characters"));
                    }
                }
            }
            Self::Settings { settings } => {
                if settings.is_empty() {
                    p.push(problem("settings", "name at least one setting"));
                }
                list_bound(&mut p, "settings", settings.len());
                for (i, st) in settings.iter().enumerate() {
                    let at = |m: &str| problem(format!("settings[{i}]"), m);
                    match st {
                        Setting::DeviceName { name } | Setting::HostName { name } => {
                            if name.trim().is_empty() || name.len() > 255 {
                                p.push(at("the name is required (at most 255 characters)"));
                            }
                        }
                        Setting::TimeZone { time_zone } => {
                            if time_zone.is_empty() || time_zone.len() > 64 || !time_zone.bytes().all(|b| b.is_ascii_alphanumeric() || b"/_+-".contains(&b)) {
                                p.push(at("time_zone is a name such as Europe/Berlin"));
                            }
                        }
                        Setting::PasscodeLockGracePeriod { seconds } => {
                            if ![0, 60, 300, 900, 3600, 14400].contains(seconds) {
                                p.push(at("seconds is 0, 60, 300, 900, 3600 or 14400"));
                            }
                        }
                        Setting::ApplicationConfiguration { identifier, configuration } => {
                            if !name_ok(identifier) {
                                p.push(at("identifier is not a bundle identifier"));
                            }
                            if !(configuration.is_object() || configuration.is_null()) {
                                p.push(at("configuration must be an object"));
                            }
                        }
                        _ => {}
                    }
                }
            }
            Self::ScheduleOsUpdate { updates } => {
                if updates.is_empty() {
                    p.push(problem("updates", "name at least one update"));
                }
                list_bound(&mut p, "updates", updates.len());
                for (i, u) in updates.iter().enumerate() {
                    let at = |m: &str| problem(format!("updates[{i}]"), m);
                    if u.product_key.is_empty() == u.product_version.is_empty() {
                        p.push(at("name exactly one of product_key and product_version"));
                    }
                    if !u.priority.is_empty() && u.priority != "Low" && u.priority != "High" {
                        p.push(at("priority is Low or High"));
                    }
                }
            }
            Self::RotateFileVaultKey { reply_certificate, .. } => {
                if reply_certificate.is_empty() {
                    p.push(problem("reply_certificate", "is required: the new key must be encrypted to a certificate whose key only this server holds"));
                }
            }
            Self::SetRecoveryLock { new_password, .. } | Self::SetFirmwarePassword { new_password, .. } => {
                if new_password.is_none() {
                    p.push(problem("new_password", "is required (an empty one clears it)"));
                }
            }
            Self::Custom { request_type, params } => {
                if !name_ok(request_type) || request_type.contains('.') {
                    p.push(problem("request_type", "is not the name of a command"));
                }
                if matches!(request_type.as_str(), "DeclarativeManagement") {
                    p.push(problem("request_type", "is sent by fleetcore itself when a device's declarations change"));
                }
                if !(params.is_null() || params.is_object()) {
                    p.push(problem("params", "must be an object"));
                } else if let Some(o) = params.as_object() {
                    if o.contains_key("RequestType") {
                        p.push(problem("params.RequestType", "is set by request_type"));
                    }
                }
            }
            _ => {}
        }
        p
    }

    /// Checks the command and builds it.
    pub fn build(&self) -> Result<Built, Vec<Problem>> {
        let problems = self.problems();
        if !problems.is_empty() {
            return Err(problems);
        }
        let mut b: BTreeMap<String, Plist> = BTreeMap::new();
        let mut queries = Vec::new();
        match self {
            Self::DeviceInformation { queries: q } => {
                b.insert("Queries".into(), strings(q));
                queries = q.clone();
            }
            Self::InstalledApplicationList { identifiers, managed_apps_only } => {
                if !identifiers.is_empty() {
                    b.insert("Identifiers".into(), strings(identifiers));
                }
                put_if_true(&mut b, "ManagedAppsOnly", *managed_apps_only);
            }
            Self::ManagedApplicationList { identifiers } => {
                if !identifiers.is_empty() {
                    b.insert("Identifiers".into(), strings(identifiers));
                }
            }
            Self::ProfileList { managed_only } | Self::CertificateList { managed_only } => put_if_true(&mut b, "ManagedOnly", *managed_only),
            Self::InstallProfile { profile } => {
                b.insert("Payload".into(), data(profile));
            }
            Self::RemoveProfile { identifier } | Self::RemoveApplication { identifier } => {
                b.insert("Identifier".into(), s(identifier));
            }
            Self::InstallApplication { itunes_store_id, identifier, manifest_url, purchase_method, remove_on_unenroll, prevent_backup, configuration, attributes, take_over_unmanaged, install_as_managed } => {
                if let Some(id) = itunes_store_id {
                    b.insert("iTunesStoreID".into(), Plist::Integer(*id));
                }
                put_if(&mut b, "Identifier", identifier);
                put_if(&mut b, "ManifestURL", manifest_url);
                if let Some(m) = purchase_method {
                    b.insert("Options".into(), Plist::Dict([("PurchaseMethod".to_string(), Plist::Integer(i64::from(*m)))].into_iter().collect()));
                }
                // Apple allows 1, 4 and 5 (both).
                let flags = i64::from(*remove_on_unenroll) | (i64::from(*prevent_backup) << 2);
                if flags != 0 {
                    b.insert("ManagementFlags".into(), Plist::Integer(flags));
                }
                if let Some(c) = configuration.as_ref().filter(|c| c.as_object().is_some_and(|o| !o.is_empty())) {
                    b.insert("Configuration".into(), loose(c));
                }
                if let Some(a) = attributes.as_ref().filter(|c| c.as_object().is_some_and(|o| !o.is_empty())) {
                    b.insert("Attributes".into(), loose(a));
                }
                if *take_over_unmanaged {
                    b.insert("ChangeManagementState".into(), s("Managed"));
                }
                if let Some(v) = install_as_managed {
                    b.insert("InstallAsManaged".into(), Plist::Bool(*v));
                }
            }
            Self::InstallEnterpriseApplication { manifest_url } => {
                b.insert("ManifestURL".into(), s(manifest_url));
            }
            Self::DeviceLock { pin, message, phone_number } => {
                if let Some(p) = pin {
                    b.insert("PIN".into(), s(p));
                }
                put_if(&mut b, "Message", message);
                put_if(&mut b, "PhoneNumber", phone_number);
            }
            Self::EraseDevice { pin, preserve_data_plan, disallow_proximity_setup, obliteration_behavior, return_to_service } => {
                if let Some(p) = pin {
                    b.insert("PIN".into(), s(p));
                }
                put_if_true(&mut b, "PreserveDataPlan", *preserve_data_plan);
                put_if_true(&mut b, "DisallowProximitySetup", *disallow_proximity_setup);
                if let Some(o) = obliteration_behavior {
                    b.insert("ObliterationBehavior".into(), s(o.wire()));
                }
                if let Some(r) = return_to_service {
                    let mut d: BTreeMap<String, Plist> = BTreeMap::new();
                    d.insert("Enabled".into(), Plist::Bool(r.enabled));
                    if !r.wifi_profile.is_empty() {
                        d.insert("WiFiProfileData".into(), data(&r.wifi_profile));
                    }
                    if !r.mdm_profile.is_empty() {
                        d.insert("MDMProfileData".into(), data(&r.mdm_profile));
                    }
                    if !r.bootstrap_token.is_empty() {
                        d.insert("BootstrapToken".into(), data(&r.bootstrap_token));
                    }
                    if let Some(v) = r.should_retry_enrollment {
                        d.insert("ShouldRetryEnrollment".into(), Plist::Bool(v));
                    }
                    b.insert("ReturnToService".into(), Plist::Dict(d));
                }
            }
            Self::RestartDevice { rebuild_kernel_cache, notify_user } => {
                put_if_true(&mut b, "RebuildKernelCache", *rebuild_kernel_cache);
                put_if_true(&mut b, "NotifyUser", *notify_user);
            }
            Self::EnableLostMode { message, phone_number, footnote } => {
                put_if(&mut b, "Message", message);
                put_if(&mut b, "PhoneNumber", phone_number);
                put_if(&mut b, "Footnote", footnote);
            }
            Self::Settings { settings } => {
                b.insert("Settings".into(), Plist::Array(settings.iter().map(setting_plist).collect()));
            }
            Self::ScheduleOsUpdate { updates } => {
                let list = updates
                    .iter()
                    .map(|u| {
                        let mut d: BTreeMap<String, Plist> = BTreeMap::new();
                        put_if(&mut d, "ProductKey", &u.product_key);
                        put_if(&mut d, "ProductVersion", &u.product_version);
                        d.insert("InstallAction".into(), s(u.install_action.wire()));
                        if let Some(n) = u.max_user_deferrals {
                            d.insert("MaxUserDeferrals".into(), Plist::Integer(i64::from(n)));
                        }
                        put_if(&mut d, "Priority", &u.priority);
                        Plist::Dict(d)
                    })
                    .collect();
                b.insert("Updates".into(), Plist::Array(list));
            }
            Self::ScheduleOsUpdateScan { force } => put_if_true(&mut b, "Force", *force),
            Self::RotateFileVaultKey { key_type, password, reply_certificate } => {
                b.insert("KeyType".into(), s(match key_type {
                    FileVaultKeyType::Personal => "personal",
                    FileVaultKeyType::Institutional => "institutional",
                }));
                let mut unlock: BTreeMap<String, Plist> = BTreeMap::new();
                if let Some(p) = password {
                    unlock.insert("Password".into(), s(p));
                }
                b.insert("FileVaultUnlock".into(), Plist::Dict(unlock));
                b.insert("ReplyEncryptionCertificate".into(), data(reply_certificate));
            }
            Self::SetRecoveryLock { current_password, new_password } => {
                if let Some(c) = current_password {
                    b.insert("CurrentPassword".into(), s(c));
                }
                b.insert("NewPassword".into(), s(new_password.as_deref().unwrap_or_default()));
            }
            Self::SetFirmwarePassword { current_password, new_password, allow_oroms } => {
                if let Some(c) = current_password {
                    b.insert("CurrentPassword".into(), s(c));
                }
                b.insert("NewPassword".into(), s(new_password.as_deref().unwrap_or_default()));
                if let Some(v) = allow_oroms {
                    b.insert("AllowOroms".into(), Plist::Bool(*v));
                }
            }
            Self::Custom { params, .. } => {
                if let Plist::Dict(d) = loose(params) {
                    b.extend(d);
                }
            }
            Self::SecurityInfo
            | Self::AvailableOsUpdates
            | Self::OsUpdateStatus
            | Self::ShutDownDevice
            | Self::DisableLostMode
            | Self::DeviceLocation
            | Self::PlayLostModeSound
            | Self::ClearPasscode
            | Self::LogOutUser
            | Self::ActivationLockBypassCode
            | Self::ClearActivationLockBypassCode => {}
        }
        Ok(Built { request_type: self.request_type(), body: b, queries })
    }
}

/// One example of every typed command, valid as it stands: what the management API shows a caller, and what the tests build to
/// prove each one makes a command.
pub fn examples() -> Vec<TypedCommand> {
    vec![
        TypedCommand::DeviceInformation { queries: vec!["OSVersion".into(), "IsSupervised".into(), "SerialNumber".into()] },
        TypedCommand::SecurityInfo,
        TypedCommand::InstalledApplicationList { identifiers: vec![], managed_apps_only: false },
        TypedCommand::ManagedApplicationList { identifiers: vec![] },
        TypedCommand::ProfileList { managed_only: false },
        TypedCommand::CertificateList { managed_only: false },
        TypedCommand::AvailableOsUpdates,
        TypedCommand::OsUpdateStatus,
        TypedCommand::InstallProfile { profile: b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict/></plist>".to_vec() },
        TypedCommand::RemoveProfile { identifier: "com.example.profile".into() },
        TypedCommand::InstallApplication {
            itunes_store_id: Some(361_309_726),
            identifier: String::new(),
            manifest_url: String::new(),
            purchase_method: Some(1),
            remove_on_unenroll: false,
            prevent_backup: false,
            configuration: None,
            attributes: None,
            take_over_unmanaged: false,
            install_as_managed: None,
        },
        TypedCommand::InstallEnterpriseApplication { manifest_url: "https://example.com/app/manifest.plist".into() },
        TypedCommand::RemoveApplication { identifier: "com.example.app".into() },
        TypedCommand::DeviceLock { pin: Some("123456".into()), message: "Call the help desk".into(), phone_number: "+1 555 0100".into() },
        TypedCommand::EraseDevice { pin: Some("123456".into()), preserve_data_plan: false, disallow_proximity_setup: false, obliteration_behavior: Some(Obliteration::Default), return_to_service: None },
        TypedCommand::RestartDevice { rebuild_kernel_cache: false, notify_user: false },
        TypedCommand::ShutDownDevice,
        TypedCommand::EnableLostMode { message: "This device is lost".into(), phone_number: "+1 555 0100".into(), footnote: String::new() },
        TypedCommand::DisableLostMode,
        TypedCommand::DeviceLocation,
        TypedCommand::PlayLostModeSound,
        TypedCommand::ClearPasscode,
        TypedCommand::Settings { settings: vec![Setting::DeviceName { name: "Front desk".into() }, Setting::Bluetooth { enabled: false }] },
        TypedCommand::ScheduleOsUpdate { updates: vec![OsUpdate { product_key: String::new(), product_version: "18.2".into(), install_action: InstallAction::InstallAsap, max_user_deferrals: Some(2), priority: String::new() }] },
        TypedCommand::ScheduleOsUpdateScan { force: true },
        TypedCommand::LogOutUser,
        TypedCommand::RotateFileVaultKey { key_type: FileVaultKeyType::Personal, password: None, reply_certificate: vec![1] },
        TypedCommand::SetRecoveryLock { current_password: None, new_password: Some("a-new-password".into()) },
        TypedCommand::SetFirmwarePassword { current_password: None, new_password: Some("a-new-password".into()), allow_oroms: None },
        TypedCommand::ActivationLockBypassCode,
        TypedCommand::ClearActivationLockBypassCode,
        TypedCommand::Custom { request_type: "RefreshCellularPlans".into(), params: serde_json::json!({"ESIMServerURL": "https://example.com/esim"}) },
    ]
}

/// The `type` a command has in JSON.
pub fn type_name(c: &TypedCommand) -> String {
    serde_json::to_value(c).ok().and_then(|v| v.get("type").and_then(|t| t.as_str().map(str::to_owned))).unwrap_or_default()
}

fn setting_plist(st: &Setting) -> Plist {
    let mut d: BTreeMap<String, Plist> = BTreeMap::new();
    let enabled = |d: &mut BTreeMap<String, Plist>, item: &str, on: bool| {
        d.insert("Item".into(), s(item));
        d.insert("Enabled".into(), Plist::Bool(on));
    };
    match st {
        Setting::DeviceName { name } => {
            d.insert("Item".into(), s("DeviceName"));
            d.insert("DeviceName".into(), s(name));
        }
        Setting::HostName { name } => {
            d.insert("Item".into(), s("HostName"));
            d.insert("HostName".into(), s(name));
        }
        Setting::TimeZone { time_zone } => {
            d.insert("Item".into(), s("TimeZone"));
            d.insert("TimeZone".into(), s(time_zone));
        }
        Setting::Bluetooth { enabled: e } => enabled(&mut d, "Bluetooth", *e),
        Setting::DataRoaming { enabled: e } => enabled(&mut d, "DataRoaming", *e),
        Setting::VoiceRoaming { enabled: e } => enabled(&mut d, "VoiceRoaming", *e),
        Setting::PersonalHotspot { enabled: e } => enabled(&mut d, "PersonalHotspot", *e),
        Setting::DiagnosticSubmission { enabled: e } => enabled(&mut d, "DiagnosticSubmission", *e),
        Setting::AppAnalytics { enabled: e } => enabled(&mut d, "AppAnalytics", *e),
        Setting::MaximumResidentUsers { count } => {
            d.insert("Item".into(), s("MaximumResidentUsers"));
            d.insert("MaximumResidentUsers".into(), Plist::Integer(i64::from(*count)));
        }
        Setting::PasscodeLockGracePeriod { seconds } => {
            d.insert("Item".into(), s("PasscodeLockGracePeriod"));
            d.insert("PasscodeLockGracePeriod".into(), Plist::Integer(i64::from(*seconds)));
        }
        Setting::MdmOptions { activation_lock_allowed_while_supervised, bootstrap_token_allowed, prompt_user_to_allow_bootstrap_token_for_authentication, idle_reboot_allowed } => {
            d.insert("Item".into(), s("MDMOptions"));
            let mut o: BTreeMap<String, Plist> = BTreeMap::new();
            for (k, v) in [
                ("ActivationLockAllowedWhileSupervised", activation_lock_allowed_while_supervised),
                ("BootstrapTokenAllowed", bootstrap_token_allowed),
                ("PromptUserToAllowBootstrapTokenForAuthentication", prompt_user_to_allow_bootstrap_token_for_authentication),
                ("IdleRebootAllowed", idle_reboot_allowed),
            ] {
                if let Some(v) = v {
                    o.insert(k.into(), Plist::Bool(*v));
                }
            }
            d.insert("MDMOptions".into(), Plist::Dict(o));
        }
        Setting::ApplicationConfiguration { identifier, configuration } => {
            d.insert("Item".into(), s("ApplicationConfiguration"));
            d.insert("Identifier".into(), s(identifier));
            if configuration.as_object().is_some_and(|o| !o.is_empty()) {
                d.insert("Configuration".into(), loose(configuration));
            }
        }
    }
    Plist::Dict(d)
}

/// A command UUID from 16 random bytes: version 4, uppercase, the way Apple's examples write them.
pub fn command_uuid(random: [u8; 16]) -> String {
    let mut b = random;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let x: String = b.iter().map(|v| format!("{v:02X}")).collect();
    format!("{}-{}-{}-{}-{}", &x[0..8], &x[8..12], &x[12..16], &x[16..20], &x[20..])
}

/// Adds the device's unlock token to a `ClearPasscode` built command.
pub fn with_unlock_token(mut built: Built, token: &[u8]) -> Built {
    built.body.insert("UnlockToken".into(), data(token));
    built
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn body(c: &TypedCommand) -> BTreeMap<String, Plist> {
        c.build().unwrap().body
    }

    #[test]
    fn a_command_is_what_apple_describes() {
        let b = TypedCommand::DeviceInformation { queries: vec!["OSVersion".into(), "IsSupervised".into()] }.build().unwrap();
        assert_eq!(b.request_type, "DeviceInformation");
        assert_eq!(b.queries, ["OSVersion", "IsSupervised"]);
        let p = b.plist("UUID-1");
        assert_eq!(p.as_dict().unwrap()["CommandUUID"], Plist::String("UUID-1".into()));
        let cmd = p.as_dict().unwrap()["Command"].as_dict().unwrap();
        assert_eq!(cmd["RequestType"], Plist::String("DeviceInformation".into()));
        assert_eq!(cmd["Queries"], Plist::Array(vec![Plist::String("OSVersion".into()), Plist::String("IsSupervised".into())]));
    }

    #[test]
    fn what_apple_requires_is_required() {
        assert!(!TypedCommand::DeviceInformation { queries: vec![] }.problems().is_empty());
        assert!(TypedCommand::DeviceInformation { queries: vec!["not a name".into()] }.build().is_err());
        assert!(TypedCommand::RemoveProfile { identifier: " ".into() }.build().is_err());
        assert!(TypedCommand::InstallProfile { profile: vec![] }.build().is_err());
        let app = |id: Option<i64>, ident: &str, url: &str| TypedCommand::InstallApplication {
            itunes_store_id: id,
            identifier: ident.into(),
            manifest_url: url.into(),
            purchase_method: None,
            remove_on_unenroll: false,
            prevent_backup: false,
            configuration: None,
            attributes: None,
            take_over_unmanaged: false,
            install_as_managed: None,
        };
        assert!(app(None, "", "").build().is_err(), "an app is named one way");
        assert!(app(Some(1), "com.x", "").build().is_err(), "and only one way");
        assert!(app(Some(361309726), "", "").build().is_ok());
        assert!(app(None, "", "ftp://x").build().is_err());
        let e = TypedCommand::EnableLostMode { message: String::new(), phone_number: String::new(), footnote: "f".into() }.problems();
        assert_eq!(e.len(), 1, "{e:?}");
    }

    #[test]
    fn install_application_keys_follow_the_schema() {
        let c = TypedCommand::InstallApplication {
            itunes_store_id: Some(361309726),
            identifier: String::new(),
            manifest_url: String::new(),
            purchase_method: Some(1),
            remove_on_unenroll: true,
            prevent_backup: true,
            configuration: Some(json!({"server": "x", "retries": 3})),
            attributes: Some(json!({"Removable": false})),
            take_over_unmanaged: true,
            install_as_managed: None,
        };
        let b = body(&c);
        assert_eq!(b["iTunesStoreID"], Plist::Integer(361309726));
        assert_eq!(b["Options"].as_dict().unwrap()["PurchaseMethod"], Plist::Integer(1));
        assert_eq!(b["ManagementFlags"], Plist::Integer(5), "Apple allows 1, 4 and 5");
        assert_eq!(b["Configuration"].as_dict().unwrap()["retries"], Plist::Integer(3));
        assert_eq!(b["Attributes"].as_dict().unwrap()["Removable"], Plist::Bool(false));
        assert_eq!(b["ChangeManagementState"], Plist::String("Managed".into()));
        assert!(!b.contains_key("Identifier"));
    }

    #[test]
    fn erase_schedule_and_settings_are_built() {
        let erase = TypedCommand::EraseDevice {
            pin: Some("123456".into()),
            preserve_data_plan: true,
            disallow_proximity_setup: false,
            obliteration_behavior: Some(Obliteration::ObliterateWithWarning),
            return_to_service: Some(ReturnToService { enabled: true, wifi_profile: vec![1, 2, 3], ..Default::default() }),
        };
        let b = body(&erase);
        assert_eq!(b["PIN"], Plist::String("123456".into()));
        assert_eq!(b["ObliterationBehavior"], Plist::String("ObliterateWithWarning".into()));
        assert_eq!(b["ReturnToService"].as_dict().unwrap()["WiFiProfileData"], Plist::Data("AQID".into()));
        assert!(!b.contains_key("DisallowProximitySetup"), "a false flag is left out");
        assert!(TypedCommand::EraseDevice { pin: Some("12".into()), preserve_data_plan: false, disallow_proximity_setup: false, obliteration_behavior: None, return_to_service: None }.build().is_err());

        let sched = TypedCommand::ScheduleOsUpdate { updates: vec![OsUpdate { product_key: String::new(), product_version: "18.2".into(), install_action: InstallAction::InstallAsap, max_user_deferrals: Some(2), priority: "High".into() }] };
        let built = body(&sched);
        let u = &built["Updates"].as_array().unwrap()[0];
        assert_eq!(u.get_str("InstallAction"), Some("InstallASAP"));
        assert_eq!(u.get_str("ProductVersion"), Some("18.2"));
        assert!(TypedCommand::ScheduleOsUpdate { updates: vec![OsUpdate { product_key: "k".into(), product_version: "1".into(), install_action: InstallAction::Default, max_user_deferrals: None, priority: String::new() }] }.build().is_err(), "a key or a version, not both");

        let settings = TypedCommand::Settings { settings: vec![Setting::DeviceName { name: "Front desk".into() }, Setting::Bluetooth { enabled: false }, Setting::PasscodeLockGracePeriod { seconds: 300 }] };
        let list = &body(&settings)["Settings"];
        let l = list.as_array().unwrap();
        assert_eq!(l[0].get_str("Item"), Some("DeviceName"));
        assert_eq!(l[0].get_str("DeviceName"), Some("Front desk"));
        assert_eq!(l[1].as_dict().unwrap()["Enabled"], Plist::Bool(false));
        assert!(TypedCommand::Settings { settings: vec![Setting::PasscodeLockGracePeriod { seconds: 7 }] }.build().is_err());
    }

    #[test]
    fn json_is_the_form_a_caller_writes() {
        let c: TypedCommand = serde_json::from_value(json!({"type": "device_lock", "pin": "123456", "message": "Call me"})).unwrap();
        assert_eq!(c.request_type(), "DeviceLock");
        let s: TypedCommand = serde_json::from_value(json!({"type": "settings", "settings": [{"item": "device_name", "name": "X"}, {"item": "bluetooth", "enabled": true}]})).unwrap();
        assert!(s.build().is_ok());
        assert!(serde_json::from_value::<TypedCommand>(json!({"type": "device_lock", "pins": "1"})).is_ok(), "unknown keys are ignored by serde; the schema has no such key and nothing is sent for it");
        assert!(serde_json::from_value::<TypedCommand>(json!({"type": "no_such_command"})).is_err());
        let round: TypedCommand = serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
        assert_eq!(round, c);
    }

    #[test]
    fn where_a_command_may_go_is_apples_table() {
        let lost = TypedCommand::EnableLostMode { message: "m".into(), phone_number: String::new(), footnote: String::new() }.requirements();
        assert_eq!(lost.check("EnableLostMode", Some(Platform::Ios), Some(true)), Ok(()));
        assert_eq!(lost.check("EnableLostMode", Some(Platform::IpadOs), Some(false)), Err("EnableLostMode needs a supervised iPadOS device".into()));
        assert_eq!(lost.check("EnableLostMode", Some(Platform::MacOs), None), Err("EnableLostMode does not exist on macOS".into()));
        assert_eq!(lost.check("EnableLostMode", None, None), Ok(()), "an unknown platform never refuses");
        assert_eq!(lost.check("EnableLostMode", Some(Platform::Ios), None), Ok(()), "nor an unknown supervision");
        let restart = TypedCommand::RestartDevice { rebuild_kernel_cache: false, notify_user: false }.requirements();
        assert_eq!(restart.check("RestartDevice", Some(Platform::MacOs), Some(false)), Ok(()), "a Mac needs no supervision to restart");
        assert!(restart.check("RestartDevice", Some(Platform::Ios), Some(false)).is_err());
        let any = TypedCommand::Custom { request_type: "X".into(), params: Json::Null }.requirements();
        assert!(any.check("X", Some(Platform::TvOs), Some(false)).is_ok());
        assert!(TypedCommand::RotateFileVaultKey { key_type: FileVaultKeyType::Personal, password: None, reply_certificate: vec![1] }.requirements().check("RotateFileVaultKey", Some(Platform::Ios), None).is_err());
    }

    #[test]
    fn secrets_are_held_back_and_put_back() {
        let mut c = TypedCommand::SetRecoveryLock { current_password: Some("old-pw".into()), new_password: Some("new-pw".into()) };
        assert!(c.carries_secret());
        let held = c.take_secrets("s0");
        assert_eq!(held, vec![("s0.current_password".to_string(), "old-pw".to_string()), ("s0.new_password".to_string(), "new-pw".to_string())]);
        let text = serde_json::to_string(&c).unwrap();
        assert!(!text.contains("old-pw") && !text.contains("new-pw"), "the stored form has no secret: {text}");
        assert_eq!(placeholder_name("{{secret:s0.new_password}}"), Some("s0.new_password"));
        let values: BTreeMap<String, String> = held.into_iter().collect();
        c.fill_secrets(&values).unwrap();
        assert_eq!(c, TypedCommand::SetRecoveryLock { current_password: Some("old-pw".into()), new_password: Some("new-pw".into()) });
        let mut again = TypedCommand::DeviceLock { pin: Some("{{secret:p}}".into()), message: String::new(), phone_number: String::new() };
        assert!(again.take_secrets("x").is_empty(), "a placeholder is not taken again");
        assert!(again.fill_secrets(&BTreeMap::new()).is_err(), "a missing secret is named");
        assert!(again.problems().is_empty(), "a placeholder passes the PIN check: the value is checked when it is put in");
        let mut filled = TypedCommand::DeviceLock { pin: Some("{{secret:p}}".into()), message: String::new(), phone_number: String::new() };
        filled.fill_secrets(&[("p".to_string(), "12".to_string())].into_iter().collect()).unwrap();
        assert!(!filled.problems().is_empty(), "the value that was put in is checked");
    }

    #[test]
    fn a_command_with_secrets_in_the_answer_is_marked() {
        assert!(TypedCommand::ActivationLockBypassCode.answer_is_secret());
        assert!(TypedCommand::RotateFileVaultKey { key_type: FileVaultKeyType::Personal, password: None, reply_certificate: vec![] }.answer_is_secret());
        assert!(!TypedCommand::SecurityInfo.answer_is_secret());
        assert!(TypedCommand::ClearPasscode.needs_unlock_token());
        let b = with_unlock_token(TypedCommand::ClearPasscode.build().unwrap(), &[9, 9]);
        assert_eq!(b.body["UnlockToken"], Plist::Data("CQk=".into()));
    }

    #[test]
    fn a_custom_command_is_checked_for_its_shape_only() {
        let c = TypedCommand::Custom { request_type: "RefreshCellularPlans".into(), params: json!({"ESIMServerURL": "https://x", "n": 4}) };
        let b = body(&c);
        assert_eq!(b["n"], Plist::Integer(4));
        assert!(TypedCommand::Custom { request_type: "A.B".into(), params: Json::Null }.build().is_err());
        assert!(TypedCommand::Custom { request_type: "DeclarativeManagement".into(), params: Json::Null }.build().is_err());
        assert!(TypedCommand::Custom { request_type: "X".into(), params: json!({"RequestType": "Y"}) }.build().is_err());
        assert!(TypedCommand::Custom { request_type: "X".into(), params: json!([1]) }.build().is_err());
    }

    #[test]
    fn every_example_is_valid_and_has_its_own_name() {
        let ex = examples();
        let mut names: Vec<String> = ex.iter().map(type_name).collect();
        let n = names.len();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), n, "one example for each type, and each type has a name");
        for c in &ex {
            let b = c.build().unwrap_or_else(|p| panic!("{}: {p:?}", type_name(c)));
            assert_eq!(b.request_type, c.request_type());
            // The JSON form is what a caller writes: it reads back to the same command.
            let again: TypedCommand = serde_json::from_value(serde_json::to_value(c).unwrap()).unwrap();
            assert_eq!(&again, c, "{}", type_name(c));
        }
        // Everything Apple lets a typed command do has a platform rule except a custom command.
        for c in &ex {
            assert_eq!(c.requirements().platforms.is_empty(), matches!(c, TypedCommand::Custom { .. }), "{}", type_name(c));
        }
    }

    #[test]
    fn uuids_are_version_four_and_uppercase() {
        let u = command_uuid([0xff; 16]);
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
        assert!(u.chars().all(|c| c == '-' || c.is_ascii_digit() || ('A'..='F').contains(&c)));
        assert_ne!(command_uuid([1; 16]), command_uuid([2; 16]));
    }
}
