//! What a device answers to the common commands, as plain data for the event feed.
//!
//! A report is Apple's plist (kept whole in the event's `raw`); the typed result is the part a product reads, as JSON with
//! stable names, so it does not have to know Apple's keys. A report that does not have the shape Apple documents gives
//! `None` and the event carries the raw report only: nothing here ever fails a request.
//!
//! The key names of the answers are from Apple's MDM documentation, not from the schema repository (which describes
//! commands, not their answers); none has been checked against a device.

use crate::plist_value::Value as Plist;
use serde_json::{json, Map, Value as Json};

/// The most entries of a list that go into one event's payload: a device with 5,000 apps still gets a bounded event, and the
/// whole answer is in `raw`.
pub const MAX_RESULT_ITEMS: usize = 1000;

/// A plist tree as JSON: dictionaries are objects, data and dates are text, a real that is not finite is `null`.
pub fn to_json(v: &Plist) -> Json {
    match v {
        Plist::Dict(d) => Json::Object(d.iter().map(|(k, v)| (k.clone(), to_json(v))).collect()),
        Plist::Array(a) => Json::Array(a.iter().map(to_json).collect()),
        Plist::String(s) | Plist::Data(s) | Plist::Date(s) => Json::String(s.clone()),
        Plist::Integer(i) => json!(i),
        Plist::Real(r) => serde_json::Number::from_f64(*r).map_or(Json::Null, Json::Number),
        Plist::Bool(b) => json!(b),
    }
}

fn pick(d: &std::collections::BTreeMap<String, Plist>, keys: &[(&str, &str)]) -> Json {
    let mut o = Map::new();
    for (from, to) in keys {
        if let Some(v) = d.get(*from) {
            o.insert((*to).to_owned(), to_json(v));
        }
    }
    Json::Object(o)
}

fn list(report: &Plist, key: &str, keys: &[(&str, &str)]) -> Option<(Vec<Json>, usize)> {
    let items = report.as_dict()?.get(key)?.as_array()?;
    let out: Vec<Json> = items.iter().filter_map(|i| i.as_dict()).take(MAX_RESULT_ITEMS).map(|d| pick(d, keys)).collect();
    Some((out, items.len()))
}

/// The commands whose answers are read.
pub fn is_typed(request_type: &str) -> bool {
    matches!(
        request_type,
        "DeviceInformation" | "InstalledApplicationList" | "ManagedApplicationList" | "ProfileList" | "CertificateList" | "SecurityInfo" | "DeviceLocation" | "AvailableOSUpdates" | "OSUpdateStatus"
    )
}

/// The typed result of an acknowledged answer to `request_type`, or `None`.
pub fn parse(request_type: &str, report: &Plist) -> Option<Json> {
    let d = report.as_dict()?;
    Some(match request_type {
        "DeviceInformation" => json!({ "type": "device_information", "responses": to_json(d.get("QueryResponses")?) }),
        "InstalledApplicationList" => {
            let (apps, total) = list(
                report,
                "InstalledApplicationList",
                &[
                    ("Identifier", "identifier"),
                    ("Name", "name"),
                    ("Version", "version"),
                    ("ShortVersion", "short_version"),
                    ("BundleSize", "bundle_size"),
                    ("DynamicSize", "dynamic_size"),
                    ("IsValidated", "is_validated"),
                    ("Installing", "installing"),
                    ("HasUpdateAvailable", "has_update_available"),
                    ("BetaApp", "beta"),
                ],
            )?;
            json!({ "type": "installed_application_list", "applications": apps, "total": total, "truncated": total > apps.len() })
        }
        "ManagedApplicationList" => json!({ "type": "managed_application_list", "applications": to_json(d.get("ManagedApplicationList")?) }),
        "ProfileList" => {
            let (profiles, total) = list(
                report,
                "ProfileList",
                &[
                    ("PayloadIdentifier", "identifier"),
                    ("PayloadDisplayName", "display_name"),
                    ("PayloadUUID", "uuid"),
                    ("PayloadVersion", "version"),
                    ("PayloadOrganization", "organization"),
                    ("PayloadRemovalDisallowed", "removal_disallowed"),
                    ("IsManaged", "managed"),
                    ("IsEncrypted", "encrypted"),
                ],
            )?;
            json!({ "type": "profile_list", "profiles": profiles, "total": total, "truncated": total > profiles.len() })
        }
        // The certificates themselves (`Data`) are left out: a product wants to know which are there.
        "CertificateList" => {
            let (certs, total) = list(report, "CertificateList", &[("CommonName", "common_name"), ("IsIdentity", "is_identity")])?;
            json!({ "type": "certificate_list", "certificates": certs, "total": total, "truncated": total > certs.len() })
        }
        "SecurityInfo" => json!({ "type": "security_info", "info": to_json(d.get("SecurityInfo")?) }),
        "DeviceLocation" => {
            let mut o = pick(d, &[("Latitude", "latitude"), ("Longitude", "longitude"), ("Altitude", "altitude"), ("HorizontalAccuracy", "horizontal_accuracy"), ("VerticalAccuracy", "vertical_accuracy"), ("Speed", "speed"), ("Course", "course"), ("Timestamp", "timestamp")]);
            o.as_object_mut()?.insert("type".into(), json!("device_location"));
            if o.get("latitude").is_none() || o.get("longitude").is_none() {
                return None;
            }
            o
        }
        "AvailableOSUpdates" => {
            let (updates, total) = list(
                report,
                "AvailableOSUpdates",
                &[("ProductKey", "product_key"), ("HumanReadableName", "name"), ("Version", "version"), ("Build", "build"), ("IsCritical", "critical"), ("RestartRequired", "restart_required"), ("AllowsInstallLater", "allows_install_later"), ("DownloadSize", "download_size")],
            )?;
            json!({ "type": "available_os_updates", "updates": updates, "total": total })
        }
        "OSUpdateStatus" => json!({ "type": "os_update_status", "status": to_json(d.get("OSUpdateStatus")?) }),
        _ => return None,
    })
}

/// The keys of an answer that hold a secret. They are taken out of the report before it is stored or announced, and a
/// workflow that asked for them files them in the vault first.
pub fn secret_keys(request_type: &str) -> &'static [&'static str] {
    match request_type {
        "ActivationLockBypassCode" => &["ActivationLockBypassCode"],
        "RotateFileVaultKey" => &["EncryptedNewRecoveryKey"],
        _ => &[],
    }
}

/// Removes the secret keys of `request_type` from a report. Returns whether any was there.
pub fn scrub(request_type: &str, report: &mut Plist) -> bool {
    let keys = secret_keys(request_type);
    let Some(d) = report.as_dict_mut() else { return false };
    let mut found = false;
    for k in keys {
        found |= d.remove(*k).is_some();
    }
    found
}

/// The first line of the error a device reports (`ErrorChain[0].LocalizedDescription`, else its error code), for a person
/// to read when a command failed.
pub fn error_text(report: &Plist) -> Option<String> {
    let first = report.as_dict()?.get("ErrorChain")?.as_array()?.first()?.as_dict()?;
    let text = first.get("LocalizedDescription").or_else(|| first.get("USEnglishDescription")).and_then(Plist::as_str).map(str::to_owned);
    let code = first.get("ErrorCode").and_then(|c| if let Plist::Integer(i) = c { Some(*i) } else { None });
    let domain = first.get("ErrorDomain").and_then(Plist::as_str);
    match (text, code, domain) {
        (Some(t), _, _) => Some(t),
        (None, Some(c), Some(d)) => Some(format!("{d} error {c}")),
        (None, Some(c), None) => Some(format!("error {c}")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn dict(items: &[(&str, Plist)]) -> Plist {
        Plist::Dict(items.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect::<BTreeMap<_, _>>())
    }

    fn s(v: &str) -> Plist {
        Plist::String(v.into())
    }

    #[test]
    fn device_information_keeps_the_answers_as_they_came() {
        let r = dict(&[("QueryResponses", dict(&[("OSVersion", s("18.2")), ("IsSupervised", Plist::Bool(true)), ("BatteryLevel", Plist::Real(0.5))]))]);
        let j = parse("DeviceInformation", &r).unwrap();
        assert_eq!(j["type"], "device_information");
        assert_eq!(j["responses"]["OSVersion"], "18.2");
        assert_eq!(j["responses"]["IsSupervised"], true);
        assert!(parse("DeviceInformation", &dict(&[])).is_none(), "an answer without QueryResponses is not read");
    }

    #[test]
    fn lists_are_renamed_and_bounded() {
        let apps: Vec<Plist> = (0..1500).map(|i| dict(&[("Identifier", s(&format!("com.x.{i}"))), ("Name", s("X")), ("BundleSize", Plist::Integer(7)), ("Secret", s("not picked"))])).collect();
        let r = dict(&[("InstalledApplicationList", Plist::Array(apps))]);
        let j = parse("InstalledApplicationList", &r).unwrap();
        assert_eq!(j["applications"].as_array().unwrap().len(), MAX_RESULT_ITEMS);
        assert_eq!((j["total"].as_u64(), j["truncated"].as_bool()), (Some(1500), Some(true)));
        assert_eq!(j["applications"][0]["identifier"], "com.x.0");
        assert!(j["applications"][0].get("Secret").is_none() && j["applications"][0].get("secret").is_none());
        let p = dict(&[("ProfileList", Plist::Array(vec![dict(&[("PayloadIdentifier", s("com.a")), ("PayloadDisplayName", s("A")), ("IsManaged", Plist::Bool(true))])]))]);
        let j = parse("ProfileList", &p).unwrap();
        assert_eq!((j["profiles"][0]["identifier"].as_str(), j["profiles"][0]["managed"].as_bool(), j["truncated"].as_bool()), (Some("com.a"), Some(true), Some(false)));
    }

    #[test]
    fn certificates_are_listed_without_their_data() {
        let r = dict(&[("CertificateList", Plist::Array(vec![dict(&[("CommonName", s("Root")), ("IsIdentity", Plist::Bool(false)), ("Data", Plist::Data("AAEC".into()))])]))]);
        let j = parse("CertificateList", &r).unwrap();
        assert_eq!(j["certificates"][0]["common_name"], "Root");
        assert!(!j.to_string().contains("AAEC"));
    }

    #[test]
    fn a_location_needs_a_position() {
        let r = dict(&[("Latitude", Plist::Real(52.5)), ("Longitude", Plist::Real(13.4)), ("Timestamp", Plist::Date("2026-01-01T00:00:00Z".into()))]);
        let j = parse("DeviceLocation", &r).unwrap();
        assert_eq!((j["latitude"].as_f64(), j["timestamp"].as_str()), (Some(52.5), Some("2026-01-01T00:00:00Z")));
        assert!(parse("DeviceLocation", &dict(&[("Latitude", Plist::Real(1.0))])).is_none());
    }

    #[test]
    fn only_the_common_commands_are_read() {
        assert!(is_typed("ProfileList") && is_typed("SecurityInfo"));
        assert!(!is_typed("EraseDevice") && !is_typed("ActivationLockBypassCode"));
        assert!(parse("EraseDevice", &dict(&[])).is_none());
    }

    #[test]
    fn secrets_are_taken_out_of_an_answer() {
        let mut r = dict(&[("Status", s("Acknowledged")), ("ActivationLockBypassCode", s("ABCD-EFGH")), ("CommandUUID", s("U"))]);
        assert!(scrub("ActivationLockBypassCode", &mut r));
        assert!(r.as_dict().unwrap().get("ActivationLockBypassCode").is_none());
        assert_eq!(r.get_str("Status"), Some("Acknowledged"));
        assert!(!scrub("ActivationLockBypassCode", &mut r), "nothing left to take");
        let mut f = dict(&[("RotateResult", s("ok")), ("EncryptedNewRecoveryKey", Plist::Data("AAAA".into()))]);
        assert!(scrub("RotateFileVaultKey", &mut f));
        assert!(!scrub("SecurityInfo", &mut f));
    }

    #[test]
    fn a_failure_is_explained_in_a_line() {
        let r = dict(&[("ErrorChain", Plist::Array(vec![dict(&[("ErrorCode", Plist::Integer(12021)), ("ErrorDomain", s("MCMDMErrorDomain")), ("LocalizedDescription", s("Unable to find the item."))])]))]);
        assert_eq!(error_text(&r).as_deref(), Some("Unable to find the item."));
        let no_text = dict(&[("ErrorChain", Plist::Array(vec![dict(&[("ErrorCode", Plist::Integer(7)), ("ErrorDomain", s("D"))])]))]);
        assert_eq!(error_text(&no_text).as_deref(), Some("D error 7"));
        assert_eq!(error_text(&dict(&[])), None);
    }
}
