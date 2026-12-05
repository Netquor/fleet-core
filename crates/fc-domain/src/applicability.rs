//! What part of a configuration profile a device can use. The profile that reaches a device has the payloads and keys its
//! platform, its OS version and its kind of enrollment do not support left out, so one profile can be written once and
//! assigned to a mixed fleet.
//!
//! Two sources are combined: Apple's schemas ([`crate::schema`]) say which payload types and keys exist where; overrides
//! (data, editable through the management API) say what Apple's schemas cannot know, such as a third-party preference
//! domain that is macOS only. A payload type nobody knows is kept: the device ignores what it does not understand, and
//! guessing wrong would silently drop a customer's setting.

use crate::platform::Platform;
use crate::plist_value::Value;
use crate::schema::{KeyDef, SchemaSet};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Says on which platforms a payload type or preference domain applies. `match_` is exact, or a prefix when it ends in `*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Override {
    pub id: String,
    #[serde(rename = "match")]
    pub match_: String,
    pub platforms: Vec<Platform>,
    #[serde(default)]
    pub note: String,
}

impl Override {
    pub fn matches(&self, name: &str) -> bool {
        match self.match_.strip_suffix('*') {
            Some(prefix) => name.starts_with(prefix),
            None => self.match_ == name,
        }
    }

    pub fn allows(&self, platform: Platform) -> bool {
        self.platforms.iter().any(|p| *p == platform || (*p == Platform::Ios && platform == Platform::IpadOs))
    }

    /// A problem with the override itself, for a person to read.
    pub fn check(&self) -> Result<(), String> {
        if self.id.trim().is_empty() || self.match_.trim().is_empty() || self.platforms.is_empty() {
            return Err("an override needs an id, a match and at least one platform".into());
        }
        if self.match_ == "*" {
            return Err("an override must name a payload type or preference domain, or a prefix of one: \"*\" alone would cover everything".into());
        }
        Ok(())
    }
}

/// The overrides shipped with fleetcore: Chrome, Edge and Firefox managed preferences are macOS preference domains.
pub fn default_overrides() -> Vec<Override> {
    let mac = |id: &str, m: &str, note: &str| Override { id: id.into(), match_: m.into(), platforms: vec![Platform::MacOs], note: note.into() };
    vec![
        mac("chrome", "com.google.Chrome*", "Chrome reads managed preferences from a macOS preference domain; iOS uses managed app configuration instead."),
        mac("edge", "com.microsoft.Edge*", "Edge managed preferences are a macOS preference domain."),
        mac("firefox", "org.mozilla.firefox*", "Firefox enterprise policies apply to macOS."),
    ]
}

/// Something removed from a profile for a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftOut {
    pub payload: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
    pub reason: String,
}

/// A profile adapted to one device.
#[derive(Debug, Clone, PartialEq)]
pub struct Adapted {
    /// The profile to send; `None` when nothing in it applies.
    pub profile: Option<Value>,
    pub left_out: Vec<LeftOut>,
}

impl Adapted {
    pub fn not_applicable(&self) -> bool {
        self.profile.is_none()
    }

    /// One line saying what was left out, or empty.
    pub fn summary(&self) -> String {
        match self.left_out.len() {
            0 => String::new(),
            1 => format!("left out: {}", self.left_out[0].reason),
            n => format!("left out {n} settings: {}, and {} more", self.left_out[0].reason, n - 1),
        }
    }
}

/// The keys every payload has; they are never judged.
const BASE_KEYS: &[&str] = &["PayloadType", "PayloadVersion", "PayloadIdentifier", "PayloadUUID", "PayloadDisplayName", "PayloadDescription", "PayloadOrganization", "PayloadEnabled"];

fn find_override<'a>(overrides: &'a [Override], name: &str) -> Option<&'a Override> {
    overrides.iter().find(|o| o.matches(name))
}

/// Adapts a profile (its property list tree) to a platform, its OS version when known, and its kind of enrollment.
pub fn adapt_profile(profile: &Value, platform: Platform, os_version: Option<&str>, user_enrollment: bool, set: &SchemaSet, overrides: &[Override]) -> Adapted {
    let Some(root) = profile.as_dict() else { return Adapted { profile: Some(profile.clone()), left_out: Vec::new() } };
    let Some(Value::Array(content)) = root.get("PayloadContent") else { return Adapted { profile: Some(profile.clone()), left_out: Vec::new() } };
    if content.is_empty() {
        return Adapted { profile: Some(profile.clone()), left_out: Vec::new() };
    }
    let os = platform.schema_os();
    let mut left_out = Vec::new();
    let mut kept: Vec<Value> = Vec::with_capacity(content.len());
    for item in content {
        let Value::Dict(payload) = item else {
            kept.push(item.clone());
            continue;
        };
        let mut payload = payload.clone();
        let typ = payload.get("PayloadType").and_then(Value::as_str).unwrap_or_default().to_owned();
        if let Some(o) = find_override(overrides, &typ) {
            if !o.allows(platform) {
                left_out.push(LeftOut { payload: typ, key: String::new(), reason: format!("override {}: not for {}", o.id, platform.as_str()) });
                continue;
            }
        } else if let Some(def) = set.profile(&typ) {
            if let Some(info) = def.os.get(os) {
                if user_enrollment && info.user_enrollment == "forbidden" {
                    left_out.push(LeftOut { reason: format!("{typ} is not allowed on User Enrollment (BYOD)"), payload: typ, key: String::new() });
                    continue;
                }
                if info.unsupported_on(os_version) {
                    left_out.push(LeftOut { reason: format!("{typ} does not exist on {} {}", platform.as_str(), os_version.unwrap_or_default()).trim_end().to_owned(), payload: typ, key: String::new() });
                    continue;
                }
            }
            drop_keys(&mut payload, &typ, &def.keys, platform, os_version, user_enrollment, &mut left_out);
        }
        if typ == "com.apple.ManagedClient.preferences" {
            if let Some(Value::Dict(domains)) = payload.get_mut("PayloadContent") {
                let names: Vec<String> = domains.keys().cloned().collect();
                for domain in names {
                    if let Some(o) = find_override(overrides, &domain) {
                        if !o.allows(platform) {
                            domains.remove(&domain);
                            left_out.push(LeftOut { payload: typ.clone(), key: domain, reason: format!("override {}: not for {}", o.id, platform.as_str()) });
                        }
                    }
                }
                if domains.is_empty() {
                    continue;
                }
            }
        }
        kept.push(Value::Dict(payload));
    }
    if kept.is_empty() {
        return Adapted { profile: None, left_out };
    }
    if left_out.is_empty() {
        return Adapted { profile: Some(profile.clone()), left_out };
    }
    let mut out = root.clone();
    out.insert("PayloadContent".into(), Value::Array(kept));
    Adapted { profile: Some(Value::Dict(out)), left_out }
}

/// Removes the keys the device cannot use from a payload, descending into dictionaries the schema describes.
fn drop_keys(payload: &mut BTreeMap<String, Value>, typ: &str, keys: &[KeyDef], platform: Platform, os_version: Option<&str>, ue: bool, out: &mut Vec<LeftOut>) {
    let by_name: BTreeMap<&str, &KeyDef> = keys.iter().map(|k| (k.key.as_str(), k)).collect();
    walk(payload, &by_name, "", typ, platform, os_version, ue, out);
}

#[allow(clippy::too_many_arguments)]
fn walk(m: &mut BTreeMap<String, Value>, ks: &BTreeMap<&str, &KeyDef>, path: &str, typ: &str, platform: Platform, os_version: Option<&str>, ue: bool, out: &mut Vec<LeftOut>) {
    let os = platform.schema_os();
    let names: Vec<String> = m.keys().cloned().collect();
    for name in names {
        if path.is_empty() && BASE_KEYS.contains(&name.as_str()) {
            continue;
        }
        let Some(k) = ks.get(name.as_str()) else { continue };
        let full = if path.is_empty() { name.clone() } else { format!("{path}.{name}") };
        if let Some(info) = k.os.get(os) {
            if ue && info.user_enrollment == "forbidden" {
                m.remove(&name);
                out.push(LeftOut { payload: typ.into(), reason: format!("{name} is not allowed on User Enrollment (BYOD)"), key: full });
                continue;
            }
            if info.unsupported_on(os_version) {
                m.remove(&name);
                out.push(LeftOut { payload: typ.into(), reason: format!("{name} does not exist on {}", platform.as_str()), key: full });
                continue;
            }
        }
        if k.ty == "dictionary" && !k.keys.is_empty() && !k.recursive {
            if let Some(Value::Dict(sub)) = m.get_mut(&name) {
                let inner: BTreeMap<&str, &KeyDef> = k.keys.iter().map(|k| (k.key.as_str(), k)).collect();
                walk(sub, &inner, &full, typ, platform, os_version, ue, out);
            }
        }
    }
}

/// The `PayloadIdentifier` of a profile.
pub fn profile_identifier(profile: &Value) -> Option<&str> {
    profile.get_str("PayloadIdentifier").filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(x: &str) -> Value {
        Value::String(x.into())
    }

    fn dict(entries: Vec<(&str, Value)>) -> Value {
        Value::Dict(entries.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    fn payload(ty: &str, rest: Vec<(&str, Value)>) -> Value {
        let mut e = vec![("PayloadType", s(ty)), ("PayloadIdentifier", s("p.1")), ("PayloadUUID", s("U")), ("PayloadVersion", Value::Integer(1))];
        e.extend(rest);
        dict(e)
    }

    fn profile(content: Vec<Value>) -> Value {
        dict(vec![("PayloadIdentifier", s("com.example.p")), ("PayloadType", s("Configuration")), ("PayloadContent", Value::Array(content))])
    }

    fn schema() -> SchemaSet {
        SchemaSet::from_json(
            r#"{"ref":"t","fetched_at":"x","profiles":[
              {"payload_type":"com.apple.mac-only","os":{"macOS":{"introduced":"10.7"},"iOS":{"introduced":"n/a"}},"keys":[]},
              {"payload_type":"com.apple.no-byod","os":{"iOS":{"introduced":"7.0","user_enrollment":"forbidden"},"macOS":{"introduced":"10.7","user_enrollment":"forbidden"}},"keys":[]},
              {"payload_type":"com.apple.removed","os":{"iOS":{"introduced":"7.0","removed":"16.0"}},"keys":[]},
              {"payload_type":"com.apple.mixed","os":{"iOS":{"introduced":"7.0"},"macOS":{"introduced":"10.7"}},"keys":[
                 {"key":"Everywhere","type":"string"},
                 {"key":"MacOnly","type":"boolean","os":{"iOS":{"introduced":"n/a"}}},
                 {"key":"NoByod","type":"boolean","os":{"iOS":{"introduced":"7.0","user_enrollment":"forbidden"}}},
                 {"key":"Nested","type":"dictionary","keys":[{"key":"Inner","type":"string","os":{"iOS":{"introduced":"n/a"}}},{"key":"Ok","type":"string"}]}]}
            ]}"#,
        )
        .unwrap()
    }

    #[test]
    fn a_payload_the_platform_lacks_is_left_out_and_an_empty_profile_is_not_applicable() {
        let set = schema();
        let p = profile(vec![payload("com.apple.mac-only", vec![]), payload("com.apple.unknown.thing", vec![])]);
        let a = adapt_profile(&p, Platform::Ios, Some("17.0"), false, &set, &[]);
        assert_eq!(a.left_out.len(), 1);
        assert!(a.left_out[0].reason.contains("com.apple.mac-only does not exist on iOS"), "{:?}", a.left_out);
        let kept = a.profile.unwrap();
        assert_eq!(kept.as_dict().unwrap()["PayloadContent"].as_array().unwrap().len(), 1, "an unknown payload type is kept");
        let only = profile(vec![payload("com.apple.mac-only", vec![])]);
        let a = adapt_profile(&only, Platform::IpadOs, None, false, &set, &[]);
        assert!(a.not_applicable());
        assert!(adapt_profile(&only, Platform::MacOs, Some("15.0"), false, &set, &[]).left_out.is_empty());
    }

    #[test]
    fn an_unchanged_profile_is_returned_as_it_was() {
        let set = schema();
        let p = profile(vec![payload("com.apple.mixed", vec![("Everywhere", s("x"))])]);
        let a = adapt_profile(&p, Platform::MacOs, Some("15.0"), false, &set, &[]);
        assert_eq!(a.profile.as_ref(), Some(&p));
        assert_eq!(a.summary(), "");
        let flat = payload("com.apple.mixed", vec![]);
        assert_eq!(adapt_profile(&flat, Platform::Ios, None, false, &set, &[]).profile.as_ref(), Some(&flat), "no PayloadContent: nothing to adapt");
    }

    #[test]
    fn keys_are_dropped_by_platform_by_version_and_for_user_enrollment_and_inside_dictionaries() {
        let set = schema();
        let p = profile(vec![payload(
            "com.apple.mixed",
            vec![("Everywhere", s("x")), ("MacOnly", Value::Bool(true)), ("NoByod", Value::Bool(true)), ("Nested", dict(vec![("Inner", s("i")), ("Ok", s("o"))]))],
        )]);
        let a = adapt_profile(&p, Platform::Ios, Some("17.0"), false, &set, &[]);
        let keys: Vec<&str> = a.left_out.iter().map(|l| l.key.as_str()).collect();
        assert_eq!(keys.len(), 2);
        assert!(keys.contains(&"MacOnly") && keys.contains(&"Nested.Inner"), "{keys:?}");
        let kept = a.profile.unwrap();
        let pl = kept.as_dict().unwrap()["PayloadContent"].as_array().unwrap()[0].as_dict().unwrap().clone();
        assert!(pl.contains_key("NoByod") && pl.contains_key("Everywhere") && !pl.contains_key("MacOnly"));
        assert!(!pl["Nested"].as_dict().unwrap().contains_key("Inner"));
        // On a User Enrollment the key Apple forbids there goes too; base keys never do.
        let ue = adapt_profile(&p, Platform::Ios, Some("17.0"), true, &set, &[]);
        assert!(ue.left_out.iter().any(|l| l.key == "NoByod" && l.reason.contains("User Enrollment")));
        let pl = ue.profile.unwrap().as_dict().unwrap()["PayloadContent"].as_array().unwrap()[0].as_dict().unwrap().clone();
        assert!(pl.contains_key("PayloadUUID") && pl.contains_key("PayloadType"));
    }

    #[test]
    fn a_payload_forbidden_on_user_enrollment_is_left_out_only_there() {
        let set = schema();
        let p = profile(vec![payload("com.apple.no-byod", vec![]), payload("com.apple.mixed", vec![])]);
        let on_device = adapt_profile(&p, Platform::MacOs, None, false, &set, &[]);
        assert!(on_device.left_out.is_empty());
        let on_ue = adapt_profile(&p, Platform::MacOs, None, true, &set, &[]);
        assert_eq!(on_ue.left_out.len(), 1);
        assert!(on_ue.summary().contains("User Enrollment"));
    }

    #[test]
    fn a_payload_removed_before_the_device_version_is_left_out() {
        let set = schema();
        let p = profile(vec![payload("com.apple.removed", vec![]), payload("com.apple.mixed", vec![])]);
        assert_eq!(adapt_profile(&p, Platform::Ios, Some("15.8"), false, &set, &[]).left_out.len(), 0);
        let a = adapt_profile(&p, Platform::Ios, Some("16.0"), false, &set, &[]);
        assert_eq!(a.left_out.len(), 1);
        assert_eq!(adapt_profile(&p, Platform::Ios, None, false, &set, &[]).left_out.len(), 0, "no version: not judged by version");
    }

    #[test]
    fn overrides_decide_for_what_apple_cannot_know() {
        let set = schema();
        let prefs = |domains: Vec<(&str, Value)>| payload("com.apple.ManagedClient.preferences", vec![("PayloadContent", dict(domains))]);
        let p = profile(vec![prefs(vec![("com.google.Chrome", dict(vec![])), ("com.example.app", dict(vec![]))])]);
        let ov = default_overrides();
        let a = adapt_profile(&p, Platform::Ios, None, false, &set, &ov);
        assert_eq!(a.left_out.len(), 1);
        assert_eq!(a.left_out[0].key, "com.google.Chrome");
        let only_chrome = profile(vec![prefs(vec![("com.google.Chrome", dict(vec![]))])]);
        assert!(adapt_profile(&only_chrome, Platform::Ios, None, false, &set, &ov).not_applicable());
        assert!(adapt_profile(&only_chrome, Platform::MacOs, None, false, &set, &ov).left_out.is_empty());
        // An override for a payload type beats the schema, and iPadOS follows iOS.
        let o = Override { id: "x".into(), match_: "com.apple.mixed".into(), platforms: vec![Platform::Ios], note: String::new() };
        let m = profile(vec![payload("com.apple.mixed", vec![])]);
        assert!(adapt_profile(&m, Platform::IpadOs, None, false, &set, std::slice::from_ref(&o)).left_out.is_empty());
        assert!(adapt_profile(&m, Platform::MacOs, None, false, &set, std::slice::from_ref(&o)).not_applicable());
    }

    #[test]
    fn overrides_are_checked_and_matched() {
        let o = Override { id: "a".into(), match_: "com.x.*".into(), platforms: vec![Platform::MacOs], note: String::new() };
        assert!(o.matches("com.x.y") && !o.matches("com.y") && o.check().is_ok());
        let exact = Override { match_: "com.x".into(), ..o.clone() };
        assert!(exact.matches("com.x") && !exact.matches("com.x.y"));
        assert!(Override { match_: "*".into(), ..o.clone() }.check().is_err());
        assert!(Override { platforms: vec![], ..o.clone() }.check().is_err());
        assert!(Override { id: " ".into(), ..o }.check().is_err());
    }

    #[test]
    fn the_identifier_is_read_from_the_profile() {
        assert_eq!(profile_identifier(&profile(vec![])), Some("com.example.p"));
        assert_eq!(profile_identifier(&dict(vec![])), None);
    }
}
