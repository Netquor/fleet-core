//! Blueprints: a named, versioned bundle of desired-state items. Items are assigned (through groups, or to single
//! enrollments) and the reconciler keeps every enrollment in scope true to them.
//!
//! A blueprint is plain data; whether an item applies to a device is decided by [`crate::desired`].

use crate::plist_value::Value as Plist;
use crate::platform::{canonical_json, sha256_hex};
use crate::schema::SchemaSet;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The most items a blueprint holds. A blueprint is a document, not a database: a device's declarations are one
/// manifest, so there is no use for thousands.
pub const MAX_ITEMS: usize = 200;
/// The most status items a blueprint adds to the subscription.
pub const MAX_STATUS_ITEMS: usize = 100;
/// The prefix of every declaration identifier fleetcore makes: `fc.<blueprint id>.<item id>`.
pub const IDENTIFIER_PREFIX: &str = "fc.";
/// How a configuration names an asset of the same blueprint: `"$asset:<item id>"` where the asset's identifier belongs.
pub const ASSET_PREFIX: &str = "$asset:";

/// What an item is. The kinds follow what Apple lets a server put on a device.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ItemSpec {
    /// A declarative configuration or management declaration (for example `com.apple.configuration.passcode.settings`).
    /// A configuration is activated automatically unless `no_activation`; `predicate` limits the activation to devices
    /// where it is true on the device (Apple's predicate format).
    Declaration {
        declaration_type: String,
        payload: Value,
        #[serde(default)]
        no_activation: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        predicate: Option<String>,
    },
    /// Data a configuration refers to (`com.apple.asset.credential.userpassword`, ...), with the data inline in `payload`.
    Asset { declaration_type: String, payload: Value },
    /// A classic configuration profile, installed with `InstallProfile` and removed with `RemoveProfile`.
    Profile { identifier: String, profile: Plist },
    /// Moves devices to a release by a deadline, with a declarative software update enforcement. `target` is `latest` (the
    /// newest release the device's hardware supports), `latest-in-major` (the newest of its own major version) or a version.
    OsUpdate {
        target: String,
        #[serde(default = "default_deadline_days")]
        deadline_days: u32,
        #[serde(default = "default_deadline_hour")]
        deadline_hour: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        details_url: Option<String>,
    },
    /// Any MDM command from the catalog, sent once for each change of the item (not on every drift check).
    Command { request_type: String, #[serde(default)] params: Value },
    /// An app from Apps and Books: the organization's license is assigned to the device by its serial number, and when
    /// Apple has done that `InstallApplication` is sent. When the item goes (or the device leaves the blueprint) the app is
    /// removed and the license taken back, unless `keep_on_leave`.
    App {
        /// The App Store id (`adamId`, `iTunesStoreID`).
        adam_id: String,
        /// The name of the Apps and Books token the license is taken from; empty means the only token there is.
        #[serde(default)]
        token: String,
        /// The app's bundle identifier: what removing it needs. Without it the app is not removed when the item goes.
        #[serde(default)]
        bundle_id: String,
        /// `Configuration` of `InstallApplication`: the app's managed configuration.
        #[serde(default)]
        configuration: Value,
        /// `Attributes` of `InstallApplication`.
        #[serde(default)]
        attributes: Value,
        #[serde(default)]
        remove_on_unenroll: bool,
        #[serde(default)]
        prevent_backup: bool,
    },
}

fn default_deadline_days() -> u32 {
    7
}
fn default_deadline_hour() -> u8 {
    17
}

impl ItemSpec {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Declaration { .. } => "declaration",
            Self::Asset { .. } => "asset",
            Self::Profile { .. } => "profile",
            Self::OsUpdate { .. } => "os_update",
            Self::Command { .. } => "command",
            Self::App { .. } => "app",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Item {
    /// Unique within the blueprint; part of declaration identifiers, so it is short and plain.
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(flatten)]
    pub spec: ItemSpec,
}

impl Item {
    /// Identifies the item's content: when it changes, devices get the new version.
    pub fn hash(&self) -> String {
        let v = serde_json::to_value(&self.spec).unwrap_or(Value::Null);
        sha256_hex(canonical_json(&v).as_bytes(), 12)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Blueprint {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// A disabled blueprint is assigned and kept, and puts nothing on any device.
    pub enabled: bool,
    /// When two blueprints put the same profile (or a declaration type Apple allows only once) on one device, the higher
    /// priority wins; equal priorities are broken by id, so the choice is always the same.
    pub priority: i32,
    pub items: Vec<Item>,
    /// Extra status items devices in scope are asked to report over the declarative status channel.
    #[serde(default)]
    pub status_items: Vec<String>,
    /// Leave the profiles installed when a device leaves the blueprint or it is deleted or disabled (the default removes them).
    #[serde(default)]
    pub keep_on_leave: bool,
    /// Grows with every change; a reconcile records the revisions it computed from.
    pub revision: i64,
    /// Unix seconds of the last change of the items: update deadlines count from here when it is later than the release.
    #[serde(default)]
    pub rollout_at: i64,
}

/// The identifier of the declaration an item makes.
pub fn declaration_identifier(blueprint_id: &str, item_id: &str) -> String {
    format!("{IDENTIFIER_PREFIX}{blueprint_id}.{item_id}")
}

fn id_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Commands fleetcore sends itself for the other items; an item may not send them by hand, or two writers would fight
/// over one device's state.
pub const RESERVED_COMMANDS: &[&str] = &["DeclarativeManagement", "InstallProfile", "RemoveProfile"];

/// Every `$asset:<id>` an item's payload names.
pub fn asset_refs(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    collect_refs(v, &mut out);
    out
}

fn collect_refs(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => {
            if let Some(id) = s.strip_prefix(ASSET_PREFIX) {
                out.push(id.to_owned());
            }
        }
        Value::Array(a) => a.iter().for_each(|e| collect_refs(e, out)),
        Value::Object(m) => m.values().for_each(|e| collect_refs(e, out)),
        _ => {}
    }
}

/// Replaces each `$asset:<id>` with the identifier the asset has on the device.
pub fn resolve_assets(v: &Value, blueprint_id: &str) -> Value {
    match v {
        Value::String(s) => match s.strip_prefix(ASSET_PREFIX) {
            Some(id) => Value::String(declaration_identifier(blueprint_id, id)),
            None => v.clone(),
        },
        Value::Array(a) => Value::Array(a.iter().map(|e| resolve_assets(e, blueprint_id)).collect()),
        Value::Object(m) => Value::Object(m.iter().map(|(k, e)| (k.clone(), resolve_assets(e, blueprint_id))).collect()),
        other => other.clone(),
    }
}

impl Blueprint {
    /// Everything wrong with the blueprint, for a person to read; empty when it is fine. `set` is consulted for what Apple
    /// says a declaration type is, when it knows the type.
    pub fn problems(&self, set: &SchemaSet) -> Vec<String> {
        let mut p = Vec::new();
        let name = self.name.trim();
        if name.is_empty() || name.len() > 200 {
            p.push("the name must be 1 to 200 characters".into());
        }
        if self.items.len() > MAX_ITEMS {
            p.push(format!("a blueprint holds at most {MAX_ITEMS} items"));
        }
        if self.status_items.len() > MAX_STATUS_ITEMS || self.status_items.iter().any(|s| s.is_empty() || s.len() > 200) {
            p.push(format!("status_items: at most {MAX_STATUS_ITEMS} names of at most 200 characters"));
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut profiles = std::collections::BTreeSet::new();
        for it in &self.items {
            if !id_ok(&it.id) {
                p.push(format!("item id {:?} is not valid: use 1 to 64 letters, digits, '-' or '_'", it.id));
                continue;
            }
            if !seen.insert(it.id.as_str()) {
                p.push(format!("item id {:?} is used twice", it.id));
            }
            let at = |m: String| format!("item {}: {m}", it.id);
            match &it.spec {
                ItemSpec::Declaration { declaration_type, payload, predicate, .. } => {
                    if declaration_type.is_empty() {
                        p.push(at("declaration_type is required".into()));
                    } else if let Some(def) = set.declaration(declaration_type) {
                        if def.kind != "configuration" && def.kind != "management" {
                            p.push(at(format!("{declaration_type} is a {} declaration: fleetcore makes activations itself, and an asset is an item of its own", def.kind)));
                        }
                    }
                    if !payload.is_object() {
                        p.push(at("payload must be a JSON object".into()));
                    }
                    if predicate.as_deref().is_some_and(|s| s.len() > 2000) {
                        p.push(at("predicate is too long".into()));
                    }
                }
                ItemSpec::Asset { declaration_type, payload } => {
                    if declaration_type.is_empty() {
                        p.push(at("declaration_type is required".into()));
                    } else if let Some(def) = set.declaration(declaration_type) {
                        if def.kind != "asset" {
                            p.push(at(format!("{declaration_type} is a {} declaration, not an asset", def.kind)));
                        }
                    }
                    if !payload.is_object() {
                        p.push(at("payload must be a JSON object".into()));
                    }
                }
                ItemSpec::Profile { identifier, profile } => {
                    if identifier.is_empty() {
                        p.push(at("the profile has no PayloadIdentifier".into()));
                    } else if !profiles.insert(identifier.as_str()) {
                        p.push(at(format!("the profile {identifier} is in this blueprint twice")));
                    }
                    if profile.as_dict().is_none() {
                        p.push(at("the profile is not a property list dictionary".into()));
                    }
                }
                ItemSpec::OsUpdate { target, deadline_hour, details_url, .. } => {
                    if !(target == "latest" || target == "latest-in-major" || crate::platform::version_num(target).is_some()) {
                        p.push(at(format!("target {target:?} must be \"latest\", \"latest-in-major\" or a version such as 15.1")));
                    }
                    if *deadline_hour > 23 {
                        p.push(at("deadline_hour is 0 to 23".into()));
                    }
                    if details_url.as_deref().is_some_and(|u| !(u.starts_with("https://") || u.starts_with("http://"))) {
                        p.push(at("details_url must be an http or https address".into()));
                    }
                }
                ItemSpec::Command { request_type, params } => {
                    if request_type.is_empty() {
                        p.push(at("request_type is required".into()));
                    } else if RESERVED_COMMANDS.contains(&request_type.as_str()) {
                        p.push(at(format!("{request_type} is sent by fleetcore itself for profiles and declarations; use a profile or declaration item")));
                    }
                    if !(params.is_null() || params.is_object()) {
                        p.push(at("params must be a JSON object".into()));
                    }
                }
                ItemSpec::App { adam_id, token, bundle_id, configuration, attributes, .. } => {
                    if adam_id.is_empty() || adam_id.len() > 20 || !adam_id.bytes().all(|b| b.is_ascii_digit()) {
                        p.push(at("adam_id is the App Store id, digits only".into()));
                    }
                    if token.len() > 100 {
                        p.push(at("token is the name of an Apps and Books token (at most 100 characters)".into()));
                    }
                    if !bundle_id.is_empty() && (bundle_id.len() > 256 || !bundle_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')) {
                        p.push(at("bundle_id is not a bundle identifier".into()));
                    }
                    for (name, v) in [("configuration", configuration), ("attributes", attributes)] {
                        if !(v.is_null() || v.is_object()) {
                            p.push(at(format!("{name} must be a JSON object")));
                        }
                    }
                }
            }
        }
        // Every asset a configuration names must be an asset item of this blueprint.
        for it in &self.items {
            if let ItemSpec::Declaration { payload, .. } = &it.spec {
                for r in asset_refs(payload) {
                    let ok = self.items.iter().any(|a| a.id == r && matches!(a.spec, ItemSpec::Asset { .. }));
                    if !ok {
                        p.push(format!("item {}: refers to asset {r:?}, which is not an asset item of this blueprint", it.id));
                    }
                }
            }
        }
        p
    }

    /// Whether the blueprint has anything the catalogs (Apple's schemas, the releases) could change the outcome of: used
    /// to decide which blueprints to reconcile when a catalog changes.
    pub fn depends_on_schemas(&self) -> bool {
        self.items.iter().any(|i| !matches!(i.spec, ItemSpec::Command { .. } | ItemSpec::App { .. }))
    }

    pub fn depends_on_releases(&self) -> bool {
        self.items.iter().any(|i| matches!(i.spec, ItemSpec::OsUpdate { .. }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;

    pub fn decl(id: &str, ty: &str, payload: Value) -> Item {
        Item { id: id.into(), name: String::new(), spec: ItemSpec::Declaration { declaration_type: ty.into(), payload, no_activation: false, predicate: None } }
    }

    pub fn blueprint(items: Vec<Item>) -> Blueprint {
        Blueprint { id: "bp1".into(), name: "Baseline".into(), description: String::new(), enabled: true, priority: 0, items, status_items: vec![], keep_on_leave: false, revision: 1, rollout_at: 0 }
    }

    fn profile(id: &str) -> Item {
        Item { id: format!("p-{}", id.replace('.', "-")), name: String::new(), spec: ItemSpec::Profile { identifier: id.into(), profile: Plist::Dict(BTreeMap::new()) } }
    }

    #[test]
    fn a_good_blueprint_has_no_problems() {
        let set = SchemaSet::builtin();
        let b = blueprint(vec![
            decl("pass", "com.apple.configuration.passcode.settings", json!({"RequireAlphanumericPasscode": true})),
            profile("com.example.wifi"),
            Item { id: "os".into(), name: String::new(), spec: ItemSpec::OsUpdate { target: "latest".into(), deadline_days: 7, deadline_hour: 17, details_url: None } },
            Item { id: "info".into(), name: String::new(), spec: ItemSpec::Command { request_type: "DeviceInformation".into(), params: json!({"Queries": ["OSVersion"]}) } },
        ]);
        assert_eq!(b.problems(&set), Vec::<String>::new());
    }

    #[test]
    fn problems_are_listed_for_a_person() {
        let set = SchemaSet::builtin();
        let b = Blueprint {
            name: " ".into(),
            status_items: vec!["".into()],
            ..blueprint(vec![
                decl("a b", "com.apple.configuration.passcode.settings", json!({})),
                decl("dup", "com.apple.configuration.passcode.settings", json!([1])),
                decl("dup", "com.apple.activation.simple", json!({})),
                decl("refs", "com.apple.configuration.passcode.settings", json!({"X": "$asset:nope"})),
                Item { id: "asset".into(), name: String::new(), spec: ItemSpec::Asset { declaration_type: "com.apple.configuration.passcode.settings".into(), payload: json!({}) } },
                profile("same"),
                Item { id: "p2".into(), name: String::new(), spec: ItemSpec::Profile { identifier: "same".into(), profile: Plist::Dict(BTreeMap::new()) } },
                Item { id: "os".into(), name: String::new(), spec: ItemSpec::OsUpdate { target: "newest".into(), deadline_days: 7, deadline_hour: 30, details_url: Some("ftp://x".into()) } },
                Item { id: "c".into(), name: String::new(), spec: ItemSpec::Command { request_type: "InstallProfile".into(), params: json!(1) } },
            ])
        };
        let p = b.problems(&set).join("\n");
        for needle in [
            "the name must be",
            "status_items",
            "item id \"a b\"",
            "payload must be a JSON object",
            "used twice",
            "fleetcore makes activations itself",
            "asset \"nope\"",
            "not an asset",
            "in this blueprint twice",
            "target \"newest\"",
            "deadline_hour",
            "details_url",
            "InstallProfile is sent by fleetcore itself",
            "params must be",
        ] {
            assert!(p.contains(needle), "missing {needle:?} in:\n{p}");
        }
    }

    #[test]
    fn assets_are_resolved_to_the_identifier_they_have_on_the_device() {
        let v = json!({"Credential": "$asset:cred", "List": ["$asset:a", "plain"], "N": 3});
        assert_eq!(asset_refs(&v).len(), 2);
        let r = resolve_assets(&v, "bp1");
        assert_eq!(r["Credential"], json!("fc.bp1.cred"));
        assert_eq!(r["List"], json!(["fc.bp1.a", "plain"]));
        assert_eq!(r["N"], json!(3));
        assert_eq!(declaration_identifier("bp1", "x"), "fc.bp1.x");
    }

    #[test]
    fn an_items_hash_follows_its_content() {
        let a = decl("a", "t", json!({"x": 1, "y": 2}));
        let b = decl("a", "t", serde_json::from_str(r#"{"y":2,"x":1}"#).unwrap());
        assert_eq!(a.hash(), b.hash());
        assert_ne!(a.hash(), decl("a", "t", json!({"x": 2, "y": 2})).hash());
        assert_eq!(a.hash().len(), 24);
    }

    #[test]
    fn a_blueprint_survives_json() {
        let b = blueprint(vec![
            decl("pass", "com.apple.configuration.passcode.settings", json!({"X": 1})),
            profile("com.example.wifi"),
            Item { id: "os".into(), name: "OS".into(), spec: ItemSpec::OsUpdate { target: "latest".into(), deadline_days: 3, deadline_hour: 9, details_url: Some("https://x".into()) } },
        ]);
        let s = serde_json::to_string(&b).unwrap();
        assert_eq!(serde_json::from_str::<Blueprint>(&s).unwrap(), b);
        assert!(s.contains(r#""kind":"declaration""#));
        let minimal: Item = serde_json::from_str(r#"{"id":"o","kind":"os_update","target":"latest"}"#).unwrap();
        assert!(matches!(minimal.spec, ItemSpec::OsUpdate { deadline_days: 7, deadline_hour: 17, .. }));
    }

    #[test]
    fn catalog_dependence_follows_the_kinds() {
        let cmd = Item { id: "c".into(), name: String::new(), spec: ItemSpec::Command { request_type: "DeviceInformation".into(), params: Value::Null } };
        assert!(!blueprint(vec![cmd.clone()]).depends_on_schemas());
        assert!(blueprint(vec![cmd, profile("x")]).depends_on_schemas());
        assert!(!blueprint(vec![profile("x")]).depends_on_releases());
    }
}
