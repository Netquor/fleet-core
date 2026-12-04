//! Typed requests and responses of the DEP API. Every struct keeps the JSON keys it does not model in `extra`, so a
//! field Apple adds survives a read and a write back.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::OffsetDateTime;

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
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> { Ok(String::deserialize(d)?.into()) }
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
    /// Per-device result of defining, assigning or removing a profile.
    DeviceResult { Success => "SUCCESS", Failed => "FAILED", NotAccessible => "NOT_ACCESSIBLE" }
);

/// A device as Apple lists it. In `device_details` answers a serial Apple does not know comes back with only
/// `response_status` (`NOT_ACCESSIBLE`), so `serial_number` may be empty there; the map key is the serial.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Device {
    #[serde(default)]
    pub serial_number: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_status: Option<ProfileStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "time::serde::rfc3339::option")]
    pub profile_assign_time: Option<OffsetDateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "time::serde::rfc3339::option")]
    pub profile_push_time: Option<OffsetDateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "time::serde::rfc3339::option")]
    pub device_assigned_date: Option<OffsetDateTime>,
    /// Email of the person who assigned the device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_assigned_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Os>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_family: Option<DeviceFamily>,
    /// Only in sync answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_type: Option<OpType>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "time::serde::rfc3339::option")]
    pub op_date: Option<OffsetDateTime>,
    /// Protocol version 8 and later.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "time::serde::rfc3339::option")]
    pub mdm_migration_deadline: Option<OffsetDateTime>,
    /// Present in `device_details` answers (for example `NOT_ACCESSIBLE`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_status: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// A page of devices from fetch or sync.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DevicePage {
    /// Pass this to the next call. It can equal the cursor sent.
    #[serde(default)]
    pub cursor: String,
    #[serde(default)]
    pub devices: Vec<Device>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "time::serde::rfc3339::option")]
    pub fetched_until: Option<OffsetDateTime>,
    /// True when the limit cut the list short: ask again at once from `cursor`.
    #[serde(default)]
    pub more_to_follow: bool,
    #[serde(flatten)]
    pub extra: Extra,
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
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DeviceDetails {
    #[serde(default)]
    pub devices: BTreeMap<String, Device>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// Answer of define, assign and remove: serial to result, and the profile's uuid where Apple sends it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProfileResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_uuid: Option<String>,
    #[serde(default)]
    pub devices: BTreeMap<String, DeviceResult>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// A DEP profile: what a device does in Setup Assistant and where it enrolls.
///
/// Every key is optional here and sent only when set, so Apple's own defaults apply to the rest. NanoDEP always sends
/// `is_mdm_removable` (false when unset); this type does not, so set it explicitly when it matters.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_name: Option<String>,
    /// The MDM enrollment URL the device contacts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Deprecated since iOS 13.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_pairing: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_supervised: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_multi_user: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_mandatory: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub await_device_configured: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_mdm_removable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_return_to_service: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub do_not_use_profile_from_backup: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_phone_number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_email_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_magic: Option<String>,
    /// Base64 DER certificates the device trusts for the MDM server.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anchor_certs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supervising_host_certs: Vec<String>,
    /// Setup panes to skip (Apple's SkipKeys).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skip_setup_items: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub department: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_advance_setup: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration_web_url: Option<String>,
    /// Serial numbers to assign when the profile is defined (may be empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

impl Profile {
    /// The two keys Apple requires.
    pub fn new(profile_name: impl Into<String>, url: impl Into<String>) -> Self {
        Self { profile_name: Some(profile_name.into()), url: Some(url.into()), ..Self::default() }
    }
}

/// One entry of `urls` in an account answer.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ApiUrl {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http_method: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<Limit>,
    #[serde(flatten)]
    pub extra: Extra,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Limit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum: Option<u32>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `GET /account`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AccountDetail {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_uuid: Option<String>,
    /// Apple Account of the person who generated the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_id: Option<String>,
    /// Deprecated name of `admin_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facilitator_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_phone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id_hash: Option<String>,
    /// `edu`, `org` or `tvprovider`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_type: Option<String>,
    /// `v1` (Apple Business Manager) or `v2` (Apple School Manager).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub urls: Vec<ApiUrl>,
    #[serde(flatten)]
    pub extra: Extra,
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
        let res = json!({"profile_uuid": "P", "devices": {"S1": "SUCCESS", "S2": "NOT_ACCESSIBLE", "S3": "WEIRD"}, "k": 1});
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
    }

    #[test]
    fn profile_sends_only_what_is_set() {
        let p = Profile::new("Name", "https://mdm.example/enroll");
        assert_eq!(serde_json::to_value(&p).unwrap(), json!({"profile_name": "Name", "url": "https://mdm.example/enroll"}));
    }

    #[test]
    fn requests_have_nanodeps_shape() {
        assert_eq!(serde_json::to_value(FetchRequest::default()).unwrap(), json!({}));
        assert_eq!(serde_json::to_value(FetchRequest { cursor: Some("c".into()), limit: Some(5) }).unwrap(), json!({"cursor": "c", "limit": 5}));
        assert_eq!(serde_json::to_value(SyncRequest { cursor: "c".into(), limit: None }).unwrap(), json!({"cursor": "c"}));
        assert_eq!(serde_json::to_value(SerialsRequest { devices: vec!["a".into()], profile_uuid: Some("u".into()) }).unwrap(), json!({"devices": ["a"], "profile_uuid": "u"}));
    }
}
