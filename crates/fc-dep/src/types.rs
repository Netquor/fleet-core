//! Typed requests and responses of the DEP API. Every struct keeps the JSON keys it does not model in `extra`, so a
//! field Apple adds survives a read and a write back.
//!
//! Reading is lenient, field by field (see [`crate::lenient`]): a wrong type or an unparseable date in one optional field
//! of one record leaves that field `None` (the raw value stays in `extra` under its own key) and names the field in
//! `degraded_fields`. A device record with no serial number is dropped from a page and counted. Only a page whose own
//! structure is unusable (`devices` not an array, `cursor` not a string) fails, because going on would lose devices.

use std::collections::BTreeMap;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use time::OffsetDateTime;

use crate::lenient::Fields;

/// Extra JSON keys, kept verbatim.
pub type Extra = Map<String, Value>;

/// Defines a string-valued enum with an `Other` case, so a value Apple adds later is kept instead of failing a page.
macro_rules! open_enum {
    ($(#[$m:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub enum $name {
            $($variant,)+
            /// A value this crate does not know, as Apple sent it.
            Other(String),
        }
        impl $name {
            pub fn as_str(&self) -> &str {
                match self { $(Self::$variant => $text,)+ Self::Other(s) => s }
            }
        }
        impl From<String> for $name {
            fn from(s: String) -> Self {
                match s.as_str() { $($text => Self::$variant,)+ _ => Self::Other(s) }
            }
        }
        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_str(self.as_str()) }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { Ok(String::deserialize(d)?.into()) }
        }
    };
}

open_enum!(
    /// `op_type` of a device in a sync response.
    OpType { Added => "added", Modified => "modified", Deleted => "deleted" }
);
open_enum!(
    /// `profile_status` of a device.
    ProfileStatus { Empty => "empty", Assigned => "assigned", Pushed => "pushed", Removed => "removed" }
);
open_enum!(
    /// `device_family`.
    DeviceFamily { IPad => "iPad", IPhone => "iPhone", IPod => "iPod", Mac => "Mac", AppleTv => "AppleTV", Vision => "Vision" }
);
open_enum!(
    /// `os`.
    Os { Ios => "iOS", IPadOs => "iPadOS", MacOs => "OSX", TvOs => "tvOS", VisionOs => "visionOS" }
);
open_enum!(
    /// Per-device result of defining, assigning or removing a profile. Apple's pages say only that the value is a string;
    /// `THROTTLED` is the one other value they describe (assign, `X-Server-Protocol-Version` 9 and later).
    DeviceResult { Success => "SUCCESS", Failed => "FAILED", NotAccessible => "NOT_ACCESSIBLE", Throttled => "THROTTLED" }
);

fn read_object<'de, D: Deserializer<'de>>(d: D, what: &str) -> Result<Map<String, Value>, D::Error> {
    match Value::deserialize(d)? {
        Value::Object(m) => Ok(m),
        _ => Err(D::Error::custom(format!("{what} is not a JSON object"))),
    }
}

// A timestamp goes out as RFC 3339, which is a profile of ISO 8601.
use time::serde::rfc3339::option::serialize as ser_date;

/// A device as Apple lists it. In `device_details` answers a serial Apple does not know comes back with only
/// `response_status` (`NOT_ACCESSIBLE`), so `serial_number` may be empty there; the map key is the serial.
///
/// Keys marked "protocol 10" are sent only when the client asks with `X-Server-Protocol-Version` 10 or later.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Device {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub serial_number: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_status: Option<ProfileStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "ser_date")]
    pub profile_assign_time: Option<OffsetDateTime>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "ser_date")]
    pub profile_push_time: Option<OffsetDateTime>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "ser_date")]
    pub device_assigned_date: Option<OffsetDateTime>,
    /// Email of the person who assigned the device.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_assigned_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<Os>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_family: Option<DeviceFamily>,
    /// Only in sync answers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_type: Option<OpType>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "ser_date")]
    pub op_date: Option<OffsetDateTime>,
    /// Protocol version 8 and later.
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "ser_date")]
    pub mdm_migration_deadline: Option<OffsetDateTime>,
    /// Protocol 10.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bluetooth_mac_address: Option<String>,
    /// Protocol 10.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wifi_mac_address: Option<String>,
    /// Protocol 10.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ethernet_mac_address: Option<String>,
    /// The eSIM's embedded identity document. Protocol 10.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eid: Option<String>,
    /// Protocol 10.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub imei: Vec<String>,
    /// Protocol 10.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub meid: Vec<String>,
    /// True when the device replaces another; see the replacement-details call. Protocol 10.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_replacement_device: Option<bool>,
    /// Sync answers with `op_type` `deleted` only. Protocol 10.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub released_by_replacement: Option<bool>,
    /// Present in `device_details` answers (for example `NOT_ACCESSIBLE`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_status: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
    /// Fields of this record that could not be read and were left in `extra` as received. Not part of the wire format.
    #[serde(skip)]
    pub degraded_fields: Vec<&'static str>,
}

impl Device {
    /// Reads one record. `None` when `require_serial` and the record is not an object or has no serial number.
    /// `fallback_serial` only names the record in the log (the key it came under in a details answer).
    fn read(value: Value, fallback_serial: Option<&str>, require_serial: bool) -> Option<Device> {
        let Value::Object(map) = value else { return None };
        let mut f = Fields::new(map);
        let serial_number = f.string("serial_number").unwrap_or_default();
        if require_serial && serial_number.is_empty() {
            return None;
        }
        let d = Device {
            model: f.string("model"),
            description: f.string("description"),
            color: f.string("color"),
            asset_tag: f.string("asset_tag"),
            profile_status: f.text_enum("profile_status"),
            profile_uuid: f.string("profile_uuid"),
            profile_assign_time: f.date("profile_assign_time"),
            profile_push_time: f.date("profile_push_time"),
            device_assigned_date: f.date("device_assigned_date"),
            device_assigned_by: f.string("device_assigned_by"),
            os: f.text_enum("os"),
            device_family: f.text_enum("device_family"),
            op_type: f.text_enum("op_type"),
            op_date: f.date("op_date"),
            mdm_migration_deadline: f.date("mdm_migration_deadline"),
            bluetooth_mac_address: f.string("bluetooth_mac_address"),
            wifi_mac_address: f.string("wifi_mac_address"),
            ethernet_mac_address: f.string("ethernet_mac_address"),
            eid: f.string("eid"),
            imei: f.strings("imei"),
            meid: f.strings("meid"),
            is_replacement_device: f.boolean("is_replacement_device"),
            released_by_replacement: f.boolean("released_by_replacement"),
            response_status: f.string("response_status"),
            serial_number,
            extra: Map::new(),
            degraded_fields: Vec::new(),
        };
        let (extra, degraded_fields) = f.finish();
        if !degraded_fields.is_empty() {
            let serial = if d.serial_number.is_empty() { fallback_serial.unwrap_or("") } else { d.serial_number.as_str() };
            tracing::warn!(serial, fields = ?degraded_fields, "device record has fields that could not be read; they are kept raw and the rest is used");
        }
        Some(Device { extra, degraded_fields, ..d })
    }
}

impl<'de> Deserialize<'de> for Device {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(d)?;
        Device::read(v, None, false).ok_or_else(|| D::Error::custom("a device is not a JSON object"))
    }
}

/// A page of devices from fetch or sync.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct DevicePage {
    /// Pass this to the next call. It can equal the cursor sent.
    pub cursor: String,
    pub devices: Vec<Device>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "ser_date")]
    pub fetched_until: Option<OffsetDateTime>,
    /// True when the limit cut the list short: ask again at once from `cursor`.
    pub more_to_follow: bool,
    #[serde(flatten)]
    pub extra: Extra,
    /// Records in the answer that were unusable and left out (no serial number, or not an object). Not on the wire.
    #[serde(skip)]
    pub skipped_records: u32,
    /// Records kept with at least one field that could not be read (see `Device::degraded_fields`). Not on the wire.
    #[serde(skip)]
    pub degraded_records: u32,
    /// Page-level fields that could not be read (`more_to_follow`, `fetched_until`). Not on the wire.
    #[serde(skip)]
    pub degraded_fields: Vec<&'static str>,
}

impl<'de> Deserialize<'de> for DevicePage {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut f = Fields::new(read_object(d, "a device page")?);
        let cursor = f.string("cursor").unwrap_or_default();
        let more_to_follow = f.boolean("more_to_follow").unwrap_or(false);
        let fetched_until = f.date("fetched_until");
        let raw = match f.raw("devices") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(a)) => a,
            Some(_) => return Err(D::Error::custom("devices is not an array")),
        };
        let (extra, degraded_fields) = f.finish();
        if degraded_fields.contains(&"cursor") {
            // Without a usable cursor the caller cannot continue, and a made-up one would repeat or skip devices.
            return Err(D::Error::custom("cursor is not a string"));
        }
        let (mut skipped_records, mut degraded_records) = (0u32, 0u32);
        let mut devices = Vec::with_capacity(raw.len());
        for v in raw {
            match Device::read(v, None, true) {
                Some(dev) => {
                    degraded_records += u32::from(!dev.degraded_fields.is_empty());
                    devices.push(dev);
                }
                None => skipped_records += 1,
            }
        }
        if skipped_records > 0 || !degraded_fields.is_empty() {
            tracing::warn!(skipped_records, degraded_records, fields = ?degraded_fields, "device page had unusable parts");
        }
        Ok(DevicePage { cursor, devices, fetched_until, more_to_follow, extra, skipped_records, degraded_records, degraded_fields })
    }
}

/// `POST /server/devices`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct FetchRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// `POST /devices/sync`. The cursor is required here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SyncRequest {
    pub cursor: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// Body of `POST /devices`, the assign call and the remove call.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct SerialsRequest {
    pub devices: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_uuid: Option<String>,
}

/// `POST /devices` answer: serial to record.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct DeviceDetails {
    pub devices: BTreeMap<String, Device>,
    #[serde(flatten)]
    pub extra: Extra,
    /// Entries that were not objects and were left out. Not on the wire.
    #[serde(skip)]
    pub skipped_records: u32,
    /// Entries kept with at least one unreadable field. Not on the wire.
    #[serde(skip)]
    pub degraded_records: u32,
}

impl<'de> Deserialize<'de> for DeviceDetails {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut f = Fields::new(read_object(d, "a device details answer")?);
        let raw = match f.raw("devices") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(m)) => m,
            Some(_) => return Err(D::Error::custom("devices is not an object")),
        };
        let (extra, _) = f.finish();
        let (mut skipped_records, mut degraded_records) = (0u32, 0u32);
        let mut devices = BTreeMap::new();
        for (serial, v) in raw {
            match Device::read(v, Some(&serial), false) {
                Some(dev) => {
                    degraded_records += u32::from(!dev.degraded_fields.is_empty());
                    devices.insert(serial, dev);
                }
                None => skipped_records += 1,
            }
        }
        if skipped_records > 0 {
            tracing::warn!(skipped_records, "device details had entries that were not objects");
        }
        Ok(DeviceDetails { devices, extra, skipped_records, degraded_records })
    }
}

/// Answer of define, assign and remove: serial to result, and the profile's uuid where Apple sends it.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ProfileResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_uuid: Option<String>,
    pub devices: BTreeMap<String, DeviceResult>,
    /// Assign answers, `X-Server-Protocol-Version` 10 and later: present when at least one device was `THROTTLED`.
    /// Wait at least this long before assigning those devices again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    #[serde(flatten)]
    pub extra: Extra,
}

impl ProfileResult {
    /// The serials Apple throttled in this answer.
    pub fn throttled(&self) -> Vec<&str> {
        self.devices.iter().filter(|(_, r)| **r == DeviceResult::Throttled).map(|(s, _)| s.as_str()).collect()
    }
}

impl<'de> Deserialize<'de> for ProfileResult {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut f = Fields::new(read_object(d, "a profile result")?);
        let profile_uuid = f.string("profile_uuid");
        let retry_after_seconds = f.uint("retry_after_seconds");
        let devices = match f.raw("devices") {
            None | Some(Value::Null) => BTreeMap::new(),
            Some(Value::Object(m)) => m
                .into_iter()
                .map(|(k, v)| {
                    let r = match v {
                        Value::String(s) => DeviceResult::from(s),
                        other => DeviceResult::Other(other.to_string()),
                    };
                    (k, r)
                })
                .collect(),
            Some(_) => return Err(D::Error::custom("devices is not an object")),
        };
        let (extra, degraded) = f.finish();
        if !degraded.is_empty() {
            tracing::warn!(fields = ?degraded, "profile result has fields that could not be read");
        }
        Ok(ProfileResult { profile_uuid, devices, retry_after_seconds, extra })
    }
}

/// A DEP profile: what a device does in Setup Assistant and where it enrolls.
///
/// Every key is optional here and sent only when set, so Apple's own defaults apply to the rest. Apple documents
/// `is_mdm_removable` as defaulting to true and settable to false only together with `is_supervised: true` (`FLAGS_INVALID`
/// otherwise); this type sends neither unless set, so set both explicitly when it matters.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Profile {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_name: Option<String>,
    /// The MDM enrollment URL the device contacts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Deprecated since iOS 13.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_pairing: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_supervised: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_multi_user: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_mandatory: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub await_device_configured: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_mdm_removable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_return_to_service: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub do_not_use_profile_from_backup: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub support_phone_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub support_email_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_magic: Option<String>,
    /// Base64 DER certificates the device trusts for the MDM server.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub anchor_certs: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub supervising_host_certs: Vec<String>,
    /// Setup panes to skip (Apple's SkipKeys).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skip_setup_items: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub department: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_advance_setup: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configuration_web_url: Option<String>,
    /// Serial numbers to assign when the profile is defined (may be empty).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<String>,
    #[serde(flatten)]
    pub extra: Extra,
    /// Fields that could not be read from an answer and were left in `extra`. Not on the wire.
    #[serde(skip)]
    pub degraded_fields: Vec<&'static str>,
}

impl<'de> Deserialize<'de> for Profile {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut f = Fields::new(read_object(d, "a profile")?);
        let p = Profile {
            profile_uuid: f.string("profile_uuid"),
            profile_name: f.string("profile_name"),
            url: f.string("url"),
            allow_pairing: f.boolean("allow_pairing"),
            is_supervised: f.boolean("is_supervised"),
            is_multi_user: f.boolean("is_multi_user"),
            is_mandatory: f.boolean("is_mandatory"),
            await_device_configured: f.boolean("await_device_configured"),
            is_mdm_removable: f.boolean("is_mdm_removable"),
            is_return_to_service: f.boolean("is_return_to_service"),
            do_not_use_profile_from_backup: f.boolean("do_not_use_profile_from_backup"),
            support_phone_number: f.string("support_phone_number"),
            support_email_address: f.string("support_email_address"),
            org_magic: f.string("org_magic"),
            anchor_certs: f.strings("anchor_certs"),
            supervising_host_certs: f.strings("supervising_host_certs"),
            skip_setup_items: f.strings("skip_setup_items"),
            department: f.string("department"),
            language: f.string("language"),
            region: f.string("region"),
            auto_advance_setup: f.boolean("auto_advance_setup"),
            configuration_web_url: f.string("configuration_web_url"),
            devices: f.strings("devices"),
            extra: Map::new(),
            degraded_fields: Vec::new(),
        };
        let (extra, degraded_fields) = f.finish();
        if !degraded_fields.is_empty() {
            tracing::warn!(profile_uuid = p.profile_uuid.as_deref().unwrap_or(""), fields = ?degraded_fields, "profile has fields that could not be read; they are kept raw and the rest is used");
        }
        Ok(Profile { extra, degraded_fields, ..p })
    }
}

impl Profile {
    /// The two keys Apple requires.
    pub fn new(profile_name: impl Into<String>, url: impl Into<String>) -> Self {
        Self { profile_name: Some(profile_name.into()), url: Some(url.into()), ..Self::default() }
    }
}

/// One entry of `urls` in an account answer.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ApiUrl {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub http_method: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<Limit>,
    #[serde(flatten)]
    pub extra: Extra,
}

impl ApiUrl {
    fn read(map: Map<String, Value>) -> Self {
        let mut f = Fields::new(map);
        let http_method = f.strings("http_method");
        let uri = f.string("uri");
        let limit = f.object("limit").map(Limit::read);
        let (extra, _) = f.finish();
        ApiUrl { http_method, uri, limit, extra }
    }
}

impl<'de> Deserialize<'de> for ApiUrl {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(ApiUrl::read(read_object(d, "an api url")?))
    }
}

/// A page-size limit: `default` and `maximum` entries per call. This is not a rate limit.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Limit {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum: Option<u32>,
    #[serde(flatten)]
    pub extra: Extra,
}

impl Limit {
    fn read(map: Map<String, Value>) -> Self {
        let mut f = Fields::new(map);
        let default = f.uint("default").and_then(|n| u32::try_from(n).ok());
        let maximum = f.uint("maximum").and_then(|n| u32::try_from(n).ok());
        let (extra, _) = f.finish();
        Limit { default, maximum, extra }
    }
}

impl<'de> Deserialize<'de> for Limit {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Limit::read(read_object(d, "a limit")?))
    }
}

/// `GET /account`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AccountDetail {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_uuid: Option<String>,
    /// Apple Account of the person who generated the token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_id: Option<String>,
    /// Deprecated name of `admin_id`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub facilitator_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_phone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_id_hash: Option<String>,
    /// `edu`, `org` or `tvprovider`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_type: Option<String>,
    /// `v1` (Apple Business Manager) or `v2` (Apple School Manager).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_version: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub urls: Vec<ApiUrl>,
    #[serde(flatten)]
    pub extra: Extra,
    /// Fields that could not be read and were left in `extra`. Not on the wire.
    #[serde(skip)]
    pub degraded_fields: Vec<&'static str>,
}

impl<'de> Deserialize<'de> for AccountDetail {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut f = Fields::new(read_object(d, "an account detail")?);
        let a = AccountDetail {
            server_name: f.string("server_name"),
            server_uuid: f.string("server_uuid"),
            admin_id: f.string("admin_id"),
            facilitator_id: f.string("facilitator_id"),
            org_name: f.string("org_name"),
            org_email: f.string("org_email"),
            org_phone: f.string("org_phone"),
            org_address: f.string("org_address"),
            org_id: f.string("org_id"),
            org_id_hash: f.string("org_id_hash"),
            org_type: f.string("org_type"),
            org_version: f.string("org_version"),
            urls: f.objects("urls").into_iter().map(ApiUrl::read).collect(),
            extra: Map::new(),
            degraded_fields: Vec::new(),
        };
        let (extra, degraded_fields) = f.finish();
        if !degraded_fields.is_empty() {
            tracing::warn!(fields = ?degraded_fields, "account detail has fields that could not be read");
        }
        Ok(AccountDetail { extra, degraded_fields, ..a })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn round_trip<T: Serialize + for<'de> Deserialize<'de>>(v: &Value) -> Value {
        serde_json::to_value(serde_json::from_value::<T>(v.clone()).unwrap()).unwrap()
    }

    #[test]
    fn unknown_fields_survive_a_round_trip() {
        let device = json!({
            "serial_number": "C02XYZ", "model": "MacBook Air", "description": "MacBook Air M2", "color": "SILVER",
            "asset_tag": "A-1", "profile_status": "pushed", "profile_uuid": "U1",
            "profile_assign_time": "2026-01-02T03:04:05Z", "profile_push_time": "2026-01-02T03:05:05Z",
            "device_assigned_date": "2026-01-01T00:00:00Z", "device_assigned_by": "a@example.com", "os": "OSX",
            "device_family": "Mac", "op_type": "modified", "op_date": "2026-01-03T00:00:00Z",
            "imei": ["1", "2"], "is_replacement_device": true, "eid": "E",
            "brand_new_key": {"nested": [1, 2, 3]}
        });
        assert_eq!(round_trip::<Device>(&device), device);
        let page = json!({"cursor": "c1", "devices": [device], "fetched_until": "2026-01-04T00:00:00Z", "more_to_follow": true, "next_thing": 7});
        assert_eq!(round_trip::<DevicePage>(&page), page);
        let profile = json!({
            "profile_uuid": "P", "profile_name": "n", "url": "https://mdm.example/enroll", "allow_pairing": false, "is_supervised": true,
            "is_multi_user": false, "is_mandatory": true, "await_device_configured": true, "is_mdm_removable": false,
            "support_phone_number": "1", "support_email_address": "a@b.c", "org_magic": "m", "anchor_certs": ["QQ=="],
            "supervising_host_certs": ["Qg=="], "skip_setup_items": ["Siri", "Privacy"], "department": "IT", "language": "en",
            "region": "US", "auto_advance_setup": true, "configuration_web_url": "https://mdm.example/web", "devices": ["S1"],
            "is_return_to_service": false, "do_not_use_profile_from_backup": true, "some_future_key": "x"
        });
        assert_eq!(round_trip::<Profile>(&profile), profile);
        let account = json!({
            "server_name": "s", "server_uuid": "u", "admin_id": "a", "facilitator_id": "f", "org_name": "o", "org_email": "e",
            "org_phone": "p", "org_address": "ad", "org_id": "1", "org_id_hash": "h", "org_type": "org", "org_version": "v2",
            "urls": [{"uri": "/account", "http_method": ["GET"], "limit": {"default": 100, "maximum": 1000, "x": 1}, "y": 2}], "z": 3
        });
        assert_eq!(round_trip::<AccountDetail>(&account), account);
        let res = json!({"profile_uuid": "P", "retry_after_seconds": 30, "devices": {"S1": "SUCCESS", "S2": "NOT_ACCESSIBLE", "S3": "WEIRD", "S4": "THROTTLED"}, "k": 1});
        assert_eq!(round_trip::<ProfileResult>(&res), res);
    }

    #[test]
    fn unknown_enum_values_are_kept() {
        let d: Device = serde_json::from_value(json!({"serial_number": "S", "op_type": "teleported", "os": "futureOS"})).unwrap();
        assert_eq!(d.op_type, Some(OpType::Other("teleported".into())));
        assert_eq!(serde_json::to_value(&d).unwrap()["os"], "futureOS");
        let d: Device = serde_json::from_value(json!({"serial_number": "S", "op_type": "deleted", "os": "iPadOS"})).unwrap();
        assert_eq!(d.op_type, Some(OpType::Deleted));
        assert_eq!(d.os, Some(Os::IPadOs));
    }

    #[test]
    fn device_details_may_lack_a_serial() {
        let r: DeviceDetails = serde_json::from_value(json!({"devices": {"X": {"response_status": "NOT_ACCESSIBLE"}}})).unwrap();
        assert_eq!(r.devices["X"].response_status.as_deref(), Some("NOT_ACCESSIBLE"));
        assert_eq!((r.skipped_records, r.degraded_records), (0, 0));
    }

    #[test]
    fn a_bad_field_degrades_that_field_of_that_device_only() {
        let page: DevicePage = serde_json::from_value(json!({
            "cursor": "c1", "more_to_follow": "true", "fetched_until": "last tuesday",
            "devices": [
                {"serial_number": "GOOD", "model": "Mac", "op_date": "2026-02-01T00:00:00.5+01:00"},
                {"serial_number": "BADDATE", "device_assigned_date": "31/12/2025", "model": "Mac", "profile_push_time": 17},
                {"serial_number": "BADTYPE", "model": {"x": 1}, "imei": ["1", 2], "is_replacement_device": "maybe", "color": "RED"},
                {"model": "no serial"},
                {"serial_number": ""},
                {"serial_number": ["S"]},
                "not an object",
                null
            ]
        })).unwrap();
        let serials: Vec<_> = page.devices.iter().map(|d| d.serial_number.as_str()).collect();
        assert_eq!(serials, ["GOOD", "BADDATE", "BADTYPE"]);
        assert_eq!((page.skipped_records, page.degraded_records), (5, 2));
        assert!(page.more_to_follow, "the string \"true\" is read as true");
        assert_eq!(page.degraded_fields, ["fetched_until"]);
        assert_eq!(page.extra["fetched_until"], json!("last tuesday"));

        assert!(page.devices[0].degraded_fields.is_empty());
        assert_eq!(page.devices[0].op_date.unwrap().millisecond(), 500);

        let bad_date = &page.devices[1];
        assert_eq!(bad_date.degraded_fields, ["profile_push_time", "device_assigned_date"]);
        assert_eq!(bad_date.device_assigned_date, None);
        assert_eq!(bad_date.model.as_deref(), Some("Mac"));
        assert_eq!(bad_date.extra["device_assigned_date"], json!("31/12/2025"), "the raw text is kept");
        assert_eq!(bad_date.extra["profile_push_time"], json!(17));

        let bad_type = &page.devices[2];
        assert_eq!(bad_type.degraded_fields, ["model", "imei", "is_replacement_device"]);
        assert_eq!(bad_type.color.as_deref(), Some("RED"));
        assert!(bad_type.model.is_none() && bad_type.imei.is_empty());

        // The raw values are written back unchanged.
        let out = serde_json::to_value(bad_date).unwrap();
        assert_eq!(out["device_assigned_date"], "31/12/2025");
    }

    #[test]
    fn a_page_without_a_usable_structure_still_fails() {
        for v in [json!({"cursor": "c", "devices": {"a": 1}}), json!({"cursor": ["c"], "devices": []}), json!([1])] {
            assert!(serde_json::from_value::<DevicePage>(v).is_err());
        }
        let ok: DevicePage = serde_json::from_value(json!({"cursor": "c"})).unwrap();
        assert!(ok.devices.is_empty());
    }

    #[test]
    fn profiles_and_results_degrade_the_same_way() {
        let p: Profile = serde_json::from_value(json!({"profile_name": "n", "is_supervised": "perhaps", "anchor_certs": "QQ==", "department": "IT"})).unwrap();
        assert_eq!(p.degraded_fields, ["is_supervised", "anchor_certs"]);
        assert_eq!(p.department.as_deref(), Some("IT"));
        assert_eq!(p.extra["is_supervised"], json!("perhaps"));
        let r: ProfileResult = serde_json::from_value(json!({"devices": {"A": "SUCCESS", "B": {"weird": 1}, "C": "THROTTLED"}, "retry_after_seconds": "12"})).unwrap();
        assert_eq!(r.devices["A"], DeviceResult::Success);
        assert!(matches!(r.devices["B"], DeviceResult::Other(_)));
        assert_eq!(r.throttled(), ["C"]);
        assert_eq!(r.retry_after_seconds, Some(12));
        let a: AccountDetail = serde_json::from_value(json!({"org_name": 7, "urls": "none", "server_name": "s"})).unwrap();
        assert_eq!(a.org_name.as_deref(), Some("7"));
        assert_eq!(a.degraded_fields, ["urls"]);
        assert_eq!(a.server_name.as_deref(), Some("s"));
    }

    #[test]
    fn profile_sends_only_what_is_set() {
        let p = Profile::new("Name", "https://mdm.example/enroll");
        assert_eq!(serde_json::to_value(&p).unwrap(), json!({"profile_name": "Name", "url": "https://mdm.example/enroll"}));
    }

    #[test]
    fn requests_have_the_documented_shape() {
        assert_eq!(serde_json::to_value(FetchRequest::default()).unwrap(), json!({}));
        assert_eq!(serde_json::to_value(FetchRequest { cursor: Some("c".into()), limit: Some(5) }).unwrap(), json!({"cursor": "c", "limit": 5}));
        assert_eq!(serde_json::to_value(SyncRequest { cursor: "c".into(), limit: None }).unwrap(), json!({"cursor": "c"}));
        assert_eq!(serde_json::to_value(SerialsRequest { devices: vec!["a".into()], profile_uuid: Some("u".into()) }).unwrap(), json!({"devices": ["a"], "profile_uuid": "u"}));
    }
}
