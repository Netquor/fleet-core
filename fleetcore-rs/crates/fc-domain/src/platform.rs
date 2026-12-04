//! Platforms, versions, and the small value types the desired-state rules share. Nothing here does I/O.

use crate::EnrollmentKind;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// An Apple operating system. iPadOS shares iOS's entries in Apple's schemas ([`Platform::schema_os`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Platform {
    #[serde(rename = "macOS")]
    MacOs,
    #[serde(rename = "iOS")]
    Ios,
    #[serde(rename = "iPadOS")]
    IpadOs,
    #[serde(rename = "tvOS")]
    TvOs,
    #[serde(rename = "watchOS")]
    WatchOs,
    #[serde(rename = "visionOS")]
    VisionOs,
}

impl Platform {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MacOs => "macOS",
            Self::Ios => "iOS",
            Self::IpadOs => "iPadOS",
            Self::TvOs => "tvOS",
            Self::WatchOs => "watchOS",
            Self::VisionOs => "visionOS",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "macOS" => Self::MacOs,
            "iOS" => Self::Ios,
            "iPadOS" => Self::IpadOs,
            "tvOS" => Self::TvOs,
            "watchOS" => Self::WatchOs,
            "visionOS" => Self::VisionOs,
            _ => return None,
        })
    }

    /// The operating-system key Apple's schemas use for this platform: iPadOS is listed under iOS.
    pub fn schema_os(self) -> &'static str {
        match self {
            Self::IpadOs => "iOS",
            p => p.as_str(),
        }
    }

    /// The platform a hardware model identifier belongs to (`Mac14,3`, `iPhone15,2`, `iPad13,4`, `AppleTV14,1`,
    /// `Watch6,1`, `RealityDevice14,1`). `None` for anything else: a platform is never guessed.
    pub fn of_model(model: &str) -> Option<Self> {
        let m = model.trim();
        let starts = |p: &str| m.len() >= p.len() && m.as_bytes()[..p.len()].eq_ignore_ascii_case(p.as_bytes());
        if starts("iPhone") || starts("iPod") {
            Some(Self::Ios)
        } else if starts("iPad") {
            Some(Self::IpadOs)
        } else if starts("AppleTV") {
            Some(Self::TvOs)
        } else if starts("Watch") || starts("AppleWatch") {
            Some(Self::WatchOs)
        } else if starts("RealityDevice") || starts("RealityPro") {
            Some(Self::VisionOs)
        } else if starts("Mac") || starts("iMac") || starts("VirtualMac") || starts("Xserve") {
            Some(Self::MacOs)
        } else {
            None
        }
    }
}

/// `15.1.1` as 15001001, so versions compare as numbers (up to three parts, each below 1000). `None` for anything else.
pub fn version_num(v: &str) -> Option<i64> {
    let parts: Vec<&str> = v.trim().split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let mut n = 0i64;
    let mut mul = 1_000_000i64;
    for p in parts {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let x: i64 = p.parse().ok()?;
        if x > 999 {
            return None;
        }
        n += x * mul;
        mul /= 1000;
    }
    Some(n)
}

/// What the desired-state rules know about one device channel. The store fills it from the enrollment row; nothing in
/// it is a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceFacts {
    pub id: String,
    pub kind: EnrollmentKind,
    pub platform: Option<Platform>,
    pub os_version: Option<String>,
    pub model: Option<String>,
    /// Learned from the device (`IsSupervised`) or told by the product; `None` until known.
    pub supervised: Option<bool>,
    /// What Authenticate stored; a User Enrollment has none. Apps and Books licenses are assigned by it.
    pub serial_number: Option<String>,
    /// The App Store ids of the apps this device holds a device license for (Apps and Books says so, not the device).
    pub licensed: std::collections::BTreeSet<String>,
}

impl DeviceFacts {
    /// A person's own device (User Enrollment): the organization manages only its own data.
    pub fn user_enrollment(&self) -> bool {
        crate::restrict::is_restricted(self.kind)
    }

    /// The word Apple's schemas use for allowed-enrollments: `user`, `supervised` or `device`.
    pub fn enroll_kind(&self) -> &'static str {
        if self.user_enrollment() {
            "user"
        } else if self.supervised == Some(true) {
            "supervised"
        } else {
            "device"
        }
    }

    pub fn os_num(&self) -> Option<i64> {
        self.os_version.as_deref().and_then(version_num)
    }
}

/// JSON with object keys sorted at every level and no whitespace: the same value always gives the same text, whatever
/// order a map was built in. Tokens and hashes are computed over this, so they are stable across processes and releases.
pub fn canonical_json(v: &serde_json::Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &serde_json::Value, out: &mut String) {
    use serde_json::Value;
    match v {
        Value::Object(m) => {
            let sorted: BTreeMap<&String, &Value> = m.iter().collect();
            out.push('{');
            for (i, (k, v)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                write_canonical(v, out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, v) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(v, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// The first `bytes` bytes of the SHA-256 of `data`, as lowercase hex.
pub fn sha256_hex(data: &[u8], bytes: usize) -> String {
    let d = Sha256::digest(data);
    d.iter().take(bytes).map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn platforms_come_from_model_identifiers() {
        for (m, p) in [
            ("Mac14,3", Platform::MacOs),
            ("MacBookPro18,3", Platform::MacOs),
            ("iMac21,1", Platform::MacOs),
            ("Macmini9,1", Platform::MacOs),
            ("VirtualMac2,1", Platform::MacOs),
            ("iPhone15,2", Platform::Ios),
            ("iPad13,4", Platform::IpadOs),
            ("AppleTV14,1", Platform::TvOs),
            ("Watch6,1", Platform::WatchOs),
            ("RealityDevice14,1", Platform::VisionOs),
        ] {
            assert_eq!(Platform::of_model(m), Some(p), "{m}");
        }
        assert_eq!(Platform::of_model(""), None);
        assert_eq!(Platform::of_model("Toaster1,1"), None);
        assert_eq!(Platform::IpadOs.schema_os(), "iOS");
        assert_eq!(Platform::parse("macOS"), Some(Platform::MacOs));
        assert_eq!(Platform::parse("macos"), None);
    }

    #[test]
    fn versions_compare_as_numbers() {
        assert_eq!(version_num("15"), Some(15_000_000));
        assert_eq!(version_num("15.1.1"), Some(15_001_001));
        assert_eq!(version_num(" 14.2 "), Some(14_002_000));
        assert!(version_num("15.10").unwrap() > version_num("15.9").unwrap());
        for bad in ["", "a", "1.2.3.4", "1..2", "1000", "-1", "1.x", "1.2-beta"] {
            assert_eq!(version_num(bad), None, "{bad}");
        }
    }

    #[test]
    fn enrollment_kind_words_follow_apples_schemas() {
        let f = |kind, supervised| DeviceFacts { id: "x".into(), kind, platform: None, os_version: None, model: None, supervised, serial_number: None, licensed: Default::default() };
        assert_eq!(f(EnrollmentKind::Device, None).enroll_kind(), "device");
        assert_eq!(f(EnrollmentKind::Device, Some(false)).enroll_kind(), "device");
        assert_eq!(f(EnrollmentKind::Device, Some(true)).enroll_kind(), "supervised");
        assert_eq!(f(EnrollmentKind::UserEnrollmentDevice, Some(true)).enroll_kind(), "user");
    }

    #[test]
    fn canonical_json_ignores_key_order() {
        let a = json!({"b": 1, "a": {"y": [1, {"d": 1, "c": 2}], "x": null}});
        let b: serde_json::Value = serde_json::from_str(r#"{"a":{"x":null,"y":[1,{"c":2,"d":1}]},"b":1}"#).unwrap();
        assert_eq!(canonical_json(&a), canonical_json(&b));
        assert_eq!(canonical_json(&a), r#"{"a":{"x":null,"y":[1,{"c":2,"d":1}]},"b":1}"#);
        assert_eq!(sha256_hex(b"abc", 4), "ba7816bf");
    }
}
