//! Apps and Books (formerly VPP): the licenses an organization owns for apps, and who holds them. Licenses are assigned to
//! devices by serial number, so an app installs with no Apple Account on the device.
//!
//! The rules only: reading a service token, what an asset says about whether it can be given to a device, and how many of a
//! batch the asset can cover. Calling Apple is a port in `fc-app`.

use crate::platform::Platform;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// A service token as Apps and Books issues it: base64 of a JSON document. `raw` is what was downloaded (and is what the
/// service takes as the bearer credential), `token` the secret inside it.
#[derive(Clone, PartialEq, Eq)]
pub struct ServiceToken {
    pub raw: String,
    pub expires_at: Option<OffsetDateTime>,
    pub org_name: String,
}

impl std::fmt::Debug for ServiceToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceToken").field("raw", &"<hidden>").field("expires_at", &self.expires_at).field("org_name", &self.org_name).finish()
    }
}

#[derive(Deserialize)]
struct TokenDoc {
    #[serde(default)]
    token: String,
    #[serde(default, rename = "expDate")]
    exp_date: String,
    #[serde(default, rename = "orgName")]
    org_name: String,
}

fn parse_date(s: &str) -> Option<OffsetDateTime> {
    use time::format_description::{parse_borrowed, well_known::Rfc3339};
    if let Ok(t) = OffsetDateTime::parse(s, &Rfc3339) {
        return Some(t);
    }
    // Apple writes `2026-04-02T21:52:06-0700`: no colon in the offset.
    if let Ok(f) = parse_borrowed::<2>("[year]-[month]-[day]T[hour]:[minute]:[second][offset_hour sign:mandatory][offset_minute]") {
        if let Ok(t) = OffsetDateTime::parse(s, &f[..]) {
            return Some(t);
        }
    }
    None
}

/// Reads a service token. Does not ask Apple whether it is good.
pub fn parse_token(s: &str) -> Result<ServiceToken, String> {
    let s = s.trim();
    let bytes = STANDARD.decode(s).or_else(|_| STANDARD_NO_PAD.decode(s)).map_err(|_| "the service token is not base64: upload the file Apps and Books issues, unchanged".to_owned())?;
    let doc: TokenDoc = serde_json::from_slice(&bytes).map_err(|_| "the service token is not the file Apps and Books issues".to_owned())?;
    if doc.token.is_empty() {
        return Err("the service token is not the file Apps and Books issues".into());
    }
    Ok(ServiceToken { raw: s.to_owned(), expires_at: parse_date(&doc.exp_date), org_name: doc.org_name })
}

/// An app (or book) the organization owns licenses for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asset {
    pub adam_id: String,
    pub pricing_param: String,
    pub product_type: String,
    pub device_assignable: bool,
    pub revocable: bool,
    pub supported_platforms: Vec<String>,
    pub total: i64,
    pub assigned: i64,
    pub retired: i64,
    pub available: i64,
}

impl Asset {
    /// Whether the app runs on a platform. An asset that names none is taken to run anywhere.
    pub fn supports(&self, platform: Platform) -> bool {
        self.supported_platforms.is_empty() || self.supported_platforms.iter().any(|p| p.eq_ignore_ascii_case(platform.schema_os()))
    }
}

/// Whether `asset` can be given to devices: as a device license, and on the platform of the device when it is known.
pub fn check_assignable(adam_id: &str, asset: Option<&Asset>, platform: Option<Platform>) -> Result<(), String> {
    let Some(a) = asset else { return Err(format!("the organization owns no licenses of app {adam_id}")) };
    if !a.device_assignable {
        return Err(format!("app {adam_id} cannot be licensed to devices; it needs user licensing"));
    }
    if let Some(p) = platform.filter(|p| !a.supports(*p)) {
        return Err(format!("app {adam_id} is not available for {}", p.as_str()));
    }
    Ok(())
}

/// How many of `wanted` new licenses the asset can cover: its available count. A `None` asset (not synced yet) covers all of
/// them, and Apple says no if it cannot.
pub fn coverable(asset: Option<&Asset>, wanted: usize) -> usize {
    match asset {
        Some(a) => wanted.min(usize::try_from(a.available.max(0)).unwrap_or(usize::MAX)),
        None => wanted,
    }
}

pub fn no_licenses_left(adam_id: &str, a: &Asset) -> String {
    format!("no licenses of app {adam_id} are left ({} owned, {} assigned)", a.total, a.assigned)
}

/// What a license row says it wants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Want {
    Assigned,
    Revoked,
}

impl Want {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Assigned => "assigned",
            Self::Revoked => "revoked",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "assigned" => Self::Assigned,
            "revoked" => Self::Revoked,
            _ => return None,
        })
    }
}

/// Where Apple stands on a license row. A row is in step when its state is the one it wants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseState {
    /// Not asked of Apple yet.
    Requested,
    /// Apple accepted the request and is carrying it out (an event is in flight).
    Pending,
    Assigned,
    Revoked,
    /// Apple said no; tried again later, up to a limit.
    Failed,
}

impl LicenseState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Pending => "pending",
            Self::Assigned => "assigned",
            Self::Revoked => "revoked",
            Self::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "requested" => Self::Requested,
            "pending" => Self::Pending,
            "assigned" => Self::Assigned,
            "revoked" => Self::Revoked,
            "failed" => Self::Failed,
            _ => return None,
        })
    }

    pub fn is_in_step(self, want: Want) -> bool {
        matches!((self, want), (Self::Assigned, Want::Assigned) | (Self::Revoked, Want::Revoked))
    }
}

/// How long to wait before asking Apple again after the `attempts`-th failure: a minute, doubling, at most an hour.
pub fn retry_after_secs(attempts: u32) -> u64 {
    (60u64 << attempts.saturating_sub(1).min(6)).min(3600)
}

/// The most times a license row is asked for again before it is left failed for a person to look at.
pub const MAX_ATTEMPTS: u32 = 8;

/// A serial number as Apple writes them: upper case, no spaces.
pub fn normalize_serial(s: &str) -> String {
    s.trim().to_ascii_uppercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn token(doc: serde_json::Value) -> String {
        STANDARD.encode(doc.to_string())
    }

    fn asset(available: i64, platforms: &[&str], device: bool) -> Asset {
        Asset { adam_id: "361309726".into(), pricing_param: "STDQ".into(), product_type: "App".into(), device_assignable: device, revocable: true, supported_platforms: platforms.iter().map(|s| (*s).to_owned()).collect(), total: 10, assigned: 10 - available, retired: 0, available }
    }

    #[test]
    fn a_service_token_is_read_without_showing_its_secret() {
        let t = parse_token(&token(json!({"token": "SECRET", "expDate": "2030-04-02T21:52:06-0700", "orgName": "Acme"}))).unwrap();
        assert_eq!(t.org_name, "Acme");
        let e = t.expires_at.unwrap();
        assert_eq!((e.year(), e.month() as u8, e.hour()), (2030, 4, 21));
        assert!(!format!("{t:?}").contains("SECRET") && !format!("{t:?}").contains(&t.raw));
        let rfc = parse_token(&token(json!({"token": "x", "expDate": "2031-01-02T03:04:05Z"}))).unwrap();
        assert!(rfc.expires_at.is_some());
        assert!(parse_token(&token(json!({"token": "x"}))).unwrap().expires_at.is_none(), "no date: not known");
        assert!(parse_token("not base64 !!").is_err());
        assert!(parse_token(&token(json!({"expDate": "x"}))).is_err(), "no token inside");
        assert!(parse_token(&STANDARD.encode("plain text")).is_err());
        assert!(parse_token(&format!("  {}\n", token(json!({"token": "t"})))).is_ok(), "whitespace around the file is fine");
    }

    #[test]
    fn an_asset_must_be_ownable_by_devices_and_run_there() {
        let a = asset(5, &["iOS"], true);
        assert_eq!(check_assignable("1", Some(&a), Some(Platform::Ios)), Ok(()));
        assert_eq!(check_assignable("1", Some(&a), Some(Platform::IpadOs)), Ok(()), "iPadOS counts as iOS");
        assert!(check_assignable("1", Some(&a), Some(Platform::MacOs)).unwrap_err().contains("not available for macOS"));
        assert_eq!(check_assignable("1", Some(&a), None), Ok(()), "an unknown platform does not refuse");
        assert!(check_assignable("1", Some(&asset(5, &[], false)), None).unwrap_err().contains("user licensing"));
        assert!(check_assignable("9", None, None).unwrap_err().contains("owns no licenses of app 9"));
        assert_eq!(check_assignable("1", Some(&asset(5, &[], true)), Some(Platform::TvOs)), Ok(()), "no platforms listed: anywhere");
    }

    #[test]
    fn a_batch_is_covered_by_what_is_left() {
        assert_eq!(coverable(Some(&asset(3, &[], true)), 10), 3);
        assert_eq!(coverable(Some(&asset(30, &[], true)), 10), 10);
        assert_eq!(coverable(Some(&asset(0, &[], true)), 10), 0);
        assert_eq!(coverable(None, 10), 10, "not synced yet: Apple decides");
        assert!(no_licenses_left("1", &asset(0, &[], true)).contains("10 owned, 10 assigned"));
    }

    #[test]
    fn rows_know_when_they_are_in_step() {
        assert!(LicenseState::Assigned.is_in_step(Want::Assigned));
        assert!(LicenseState::Revoked.is_in_step(Want::Revoked));
        assert!(!LicenseState::Assigned.is_in_step(Want::Revoked));
        assert!(!LicenseState::Pending.is_in_step(Want::Assigned));
        for s in [LicenseState::Requested, LicenseState::Pending, LicenseState::Assigned, LicenseState::Revoked, LicenseState::Failed] {
            assert_eq!(LicenseState::parse(s.as_str()), Some(s));
        }
        assert_eq!(Want::parse("revoked"), Some(Want::Revoked));
    }

    #[test]
    fn retries_back_off_and_stop_growing() {
        assert_eq!(retry_after_secs(1), 60);
        assert_eq!(retry_after_secs(2), 120);
        assert_eq!(retry_after_secs(4), 480);
        assert_eq!(retry_after_secs(20), 3600);
        assert_eq!(normalize_serial(" c02abc12 "), "C02ABC12");
    }
}
