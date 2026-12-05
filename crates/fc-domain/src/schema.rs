//! Apple's device-management definitions (github.com/apple/device-management) as fleetcore uses them: which
//! configuration profile payloads and keys, which declarations and which status items exist on which operating system,
//! from which version, and for which kinds of enrollment.
//!
//! A snapshot is built into the binary (`schemas_builtin.json`, trimmed to what desired state reads) and replaced at
//! run time by a newer one that the catalog worker fetches (see `fc-app`), so a new Apple release is understood without
//! a new build. The set is plain data: this module parses and indexes it and answers questions; it fetches nothing.

use crate::platform::{version_num, DeviceFacts, Platform};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// What a schema says about one operating system.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsInfo {
    /// The first version that has it; `n/a` means it does not exist there.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub introduced: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub deprecated: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub removed: String,
    /// `allowed`, `forbidden` or `ignored` for a User Enrollment.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user_enrollment: String,
    /// Declarations and status items: the kinds of enrollment (`supervised`, `device`, `user`, `local`) and scopes
    /// (`system`, `user`) that take it. An entry that lists none allows every kind.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_enrollments: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_scopes: Vec<String>,
}

impl OsInfo {
    /// The schema says the thing does not exist on this operating system.
    pub fn unsupported(&self) -> bool {
        self.introduced == "n/a"
    }

    /// [`OsInfo::unsupported`], and also true when it was removed at or before `version`.
    pub fn unsupported_on(&self, version: Option<&str>) -> bool {
        if self.unsupported() {
            return true;
        }
        if self.removed.is_empty() || self.removed == "n/a" {
            return false;
        }
        match (version.and_then(version_num), version_num(&self.removed)) {
            (Some(have), Some(gone)) => have >= gone,
            _ => false,
        }
    }

    pub fn allows_enrollment(&self, kind: &str) -> bool {
        self.allowed_enrollments.is_empty() || self.allowed_enrollments.iter().any(|k| k == kind)
    }

    pub fn allows_scope(&self, scope: &str) -> bool {
        self.allowed_scopes.iter().any(|s| s == scope) || (scope == "system" && self.allowed_scopes.is_empty())
    }
}

/// One key of a payload or declaration, with the keys inside it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyDef {
    pub key: String,
    #[serde(default, rename = "type")]
    pub ty: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub os: BTreeMap<String, OsInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<KeyDef>,
    /// The key contains itself (a recursive structure): its inner keys are not listed.
    #[serde(default)]
    pub recursive: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileDef {
    pub payload_type: String,
    #[serde(default)]
    pub os: BTreeMap<String, OsInfo>,
    #[serde(default)]
    pub keys: Vec<KeyDef>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclarationDef {
    #[serde(rename = "type")]
    pub ty: String,
    /// `configuration`, `activation`, `asset` or `management`.
    pub kind: String,
    #[serde(default)]
    pub title: String,
    /// `multiple`, `single` or `combined`: how several of them on one device interact.
    #[serde(default)]
    pub apply: String,
    #[serde(default)]
    pub os: BTreeMap<String, OsInfo>,
    #[serde(default)]
    pub keys: Vec<KeyDef>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusItemDef {
    pub name: String,
    #[serde(default)]
    pub os: BTreeMap<String, OsInfo>,
}

/// A complete snapshot of one Apple release.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SchemaSet {
    /// The commit (or `builtin-<date>`) the set came from.
    #[serde(rename = "ref")]
    pub reference: String,
    pub fetched_at: String,
    #[serde(default)]
    pub profiles: Vec<ProfileDef>,
    #[serde(default)]
    pub declarations: Vec<DeclarationDef>,
    #[serde(default)]
    pub status_items: Vec<StatusItemDef>,
    #[serde(skip)]
    profile_ix: HashMap<String, usize>,
    #[serde(skip)]
    decl_ix: HashMap<String, usize>,
    #[serde(skip)]
    status_ix: HashMap<String, usize>,
}

#[derive(Debug, thiserror::Error)]
pub enum SchemaError {
    #[error("the schema set is not valid JSON: {0}")]
    Json(String),
    #[error("{0}")]
    Implausible(String),
}

const BUILTIN: &str = include_str!("schemas_builtin.json");

impl SchemaSet {
    pub fn from_json(text: &str) -> Result<Self, SchemaError> {
        let mut s: SchemaSet = serde_json::from_str(text).map_err(|e| SchemaError::Json(e.to_string()))?;
        s.index();
        Ok(s)
    }

    /// A set with no definitions yet, for an adapter to fill in and [`SchemaSet::index`].
    pub fn empty(reference: &str, fetched_at: &str) -> Self {
        Self { reference: reference.to_owned(), fetched_at: fetched_at.to_owned(), ..Default::default() }
    }

    /// The snapshot built into the binary.
    pub fn builtin() -> Self {
        Self::from_json(BUILTIN).expect("the built-in schema snapshot parses")
    }

    /// Builds the lookups; call after assembling a set by hand.
    pub fn index(&mut self) {
        self.profile_ix = self.profiles.iter().enumerate().map(|(i, p)| (p.payload_type.clone(), i)).collect();
        self.decl_ix = self.declarations.iter().enumerate().map(|(i, d)| (d.ty.clone(), i)).collect();
        self.status_ix = self.status_items.iter().enumerate().map(|(i, d)| (d.name.clone(), i)).collect();
    }

    pub fn profile(&self, payload_type: &str) -> Option<&ProfileDef> {
        self.profile_ix.get(payload_type).map(|i| &self.profiles[*i])
    }

    pub fn declaration(&self, ty: &str) -> Option<&DeclarationDef> {
        self.decl_ix.get(ty).map(|i| &self.declarations[*i])
    }

    pub fn status_item(&self, name: &str) -> Option<&StatusItemDef> {
        self.status_ix.get(name).map(|i| &self.status_items[*i])
    }

    /// A fetched set must not have lost most of what the one in use has (a broken download, or a restructured
    /// repository): fewer than 80% of the profile payloads or declarations is refused.
    pub fn check_against(&self, current: &SchemaSet) -> Result<(), SchemaError> {
        if self.profiles.len() * 10 < current.profiles.len() * 8 || self.declarations.len() * 10 < current.declarations.len() * 8 {
            return Err(SchemaError::Implausible(format!(
                "the new set has {} profile payloads and {} declarations against {} and {}: not using it",
                self.profiles.len(),
                self.declarations.len(),
                current.profiles.len(),
                current.declarations.len()
            )));
        }
        Ok(())
    }

    /// Whether a declaration type can go to a device: Apple's schema must define it for the platform, from a version
    /// the device has, for the device's kind of enrollment. A type the set does not know is let through (Apple may
    /// have added it since the set was made; the device decides). The error says why not, for a person to read.
    pub fn declaration_gate(&self, f: &DeviceFacts, ty: &str) -> Result<(), String> {
        let Some(def) = self.declaration(ty) else { return Ok(()) };
        let Some(platform) = f.platform else { return Err("the device's platform is not known yet".into()) };
        let title = if def.title.is_empty() { ty } else { &def.title };
        let Some(info) = def.os.get(platform.schema_os()) else { return Err(format!("{title} does not exist on {}", platform.as_str())) };
        if info.unsupported() {
            return Err(format!("{title} does not exist on {}", platform.as_str()));
        }
        if info.unsupported_on(f.os_version.as_deref()) {
            return Err(format!("{title} was removed before {} {}", platform.as_str(), f.os_version.as_deref().unwrap_or_default()));
        }
        if let (Some(have), Some(need)) = (f.os_num(), version_num(&info.introduced)) {
            if have < need {
                return Err(format!("{title} needs {} {} or later", platform.as_str(), info.introduced));
            }
        }
        if !info.allows_enrollment(f.enroll_kind()) {
            return Err(format!("{title} is not available to a {} enrollment (it needs one of: {})", f.enroll_kind(), info.allowed_enrollments.join(", ")));
        }
        Ok(())
    }

    /// Whether a status item exists on the device (version and enrollment kind judged like a declaration's); an unknown
    /// item is let through.
    pub fn status_item_gate(&self, f: &DeviceFacts, name: &str) -> bool {
        let Some(def) = self.status_item(name) else { return true };
        let Some(platform) = f.platform else { return false };
        let Some(info) = def.os.get(platform.schema_os()) else { return false };
        if info.unsupported() || !info.allows_enrollment(f.enroll_kind()) {
            return false;
        }
        match (f.os_num(), version_num(&info.introduced)) {
            (Some(have), Some(need)) => have >= need,
            _ => true,
        }
    }

    /// Whether a key of a declaration exists on the device's version (a key can be newer than its declaration).
    pub fn declaration_key_supported(&self, f: &DeviceFacts, ty: &str, key: &str) -> bool {
        let Some(def) = self.declaration(ty) else { return false };
        let Some(platform) = f.platform else { return false };
        let Some(k) = def.keys.iter().find(|k| k.key == key) else { return false };
        match k.os.get(platform.schema_os()) {
            None => true,
            Some(info) if info.unsupported() => false,
            Some(info) => matches!((f.os_num(), version_num(&info.introduced)), (Some(have), Some(need)) if have >= need),
        }
    }

    /// Whether a declaration can be delivered to a channel scope (`system` or `user`) on the device's platform.
    pub fn scope_gate(&self, platform: Platform, ty: &str, scope: &str) -> bool {
        match self.declaration(ty).and_then(|d| d.os.get(platform.schema_os())) {
            Some(info) => info.allows_scope(scope),
            None => self.declaration(ty).is_none(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EnrollmentKind;

    fn facts(platform: Platform, version: &str, kind: EnrollmentKind, supervised: Option<bool>) -> DeviceFacts {
        DeviceFacts { id: "d".into(), kind, platform: Some(platform), os_version: Some(version.into()), model: None, supervised, serial_number: None, licensed: Default::default() }
    }

    fn small() -> SchemaSet {
        SchemaSet::from_json(
            r#"{"ref":"t","fetched_at":"2026-01-01T00:00:00Z",
                "declarations":[
                  {"type":"com.apple.configuration.passcode.settings","kind":"configuration","title":"Passcode","apply":"single",
                   "os":{"iOS":{"introduced":"15.0","allowed_enrollments":["supervised","device","user"]},"macOS":{"introduced":"13.0","allowed_enrollments":["supervised","device"]},"tvOS":{"introduced":"n/a"}}},
                  {"type":"com.apple.configuration.old","kind":"configuration","title":"Old","os":{"iOS":{"introduced":"15.0","removed":"17.0"}}}
                ],
                "status_items":[{"name":"device.model.family","os":{"iOS":{"introduced":"16.0","allowed_enrollments":["supervised","device","user"]}}}],
                "profiles":[{"payload_type":"com.apple.x","os":{"iOS":{"introduced":"7.0"}},"keys":[]}]}"#,
        )
        .unwrap()
    }

    #[test]
    fn the_built_in_snapshot_parses_and_knows_the_common_declarations() {
        let s = SchemaSet::builtin();
        assert!(s.profiles.len() > 100 && s.declarations.len() > 40 && s.status_items.len() > 40);
        assert!(s.declaration("com.apple.configuration.management.status-subscriptions").is_some());
        assert!(s.declaration("com.apple.activation.simple").is_some());
        assert!(s.profile("com.apple.applicationaccess").is_some());
        assert!(s.status_item("device.operating-system.version").is_some());
        assert!(s.reference.starts_with("builtin-"));
    }

    #[test]
    fn a_declaration_is_gated_by_platform_version_and_enrollment() {
        let s = small();
        let ty = "com.apple.configuration.passcode.settings";
        assert!(s.declaration_gate(&facts(Platform::Ios, "17.0", EnrollmentKind::Device, None), ty).is_ok());
        assert!(s.declaration_gate(&facts(Platform::IpadOs, "17.0", EnrollmentKind::Device, None), ty).is_ok(), "iPadOS reads iOS's entry");
        let old = s.declaration_gate(&facts(Platform::Ios, "14.8", EnrollmentKind::Device, None), ty).unwrap_err();
        assert!(old.contains("15.0 or later"), "{old}");
        let none = s.declaration_gate(&facts(Platform::TvOs, "17.0", EnrollmentKind::Device, None), ty).unwrap_err();
        assert!(none.contains("does not exist on tvOS"), "{none}");
        let ue = s.declaration_gate(&facts(Platform::MacOs, "14.0", EnrollmentKind::UserEnrollmentDevice, None), ty).unwrap_err();
        assert!(ue.contains("user enrollment"), "{ue}");
        assert!(s.declaration_gate(&facts(Platform::Ios, "17.0", EnrollmentKind::UserEnrollmentDevice, None), ty).is_ok());
        let gone = s.declaration_gate(&facts(Platform::Ios, "17.2", EnrollmentKind::Device, None), "com.apple.configuration.old").unwrap_err();
        assert!(gone.contains("removed before"), "{gone}");
        // A type the set does not know is let through; a device with no platform is not.
        assert!(s.declaration_gate(&facts(Platform::Ios, "17.0", EnrollmentKind::Device, None), "com.apple.configuration.new").is_ok());
        let mut f = facts(Platform::Ios, "17.0", EnrollmentKind::Device, None);
        f.platform = None;
        assert!(s.declaration_gate(&f, ty).unwrap_err().contains("platform is not known"));
    }

    #[test]
    fn status_items_and_scopes_are_gated() {
        let s = small();
        assert!(s.status_item_gate(&facts(Platform::Ios, "16.1", EnrollmentKind::Device, None), "device.model.family"));
        assert!(!s.status_item_gate(&facts(Platform::Ios, "15.4", EnrollmentKind::Device, None), "device.model.family"));
        assert!(!s.status_item_gate(&facts(Platform::MacOs, "15.0", EnrollmentKind::Device, None), "device.model.family"));
        assert!(s.status_item_gate(&facts(Platform::MacOs, "15.0", EnrollmentKind::Device, None), "something.new"));
        assert!(s.scope_gate(Platform::Ios, "com.apple.configuration.passcode.settings", "system"));
        assert!(!s.scope_gate(Platform::Ios, "com.apple.configuration.passcode.settings", "user"));
    }

    #[test]
    fn a_set_that_lost_most_of_the_old_one_is_refused() {
        let cur = SchemaSet::builtin();
        let mut shrunk = cur.clone();
        shrunk.profiles.truncate(cur.profiles.len() / 2);
        assert!(shrunk.check_against(&cur).is_err());
        assert!(cur.check_against(&cur).is_ok());
        assert!(SchemaSet::from_json("{").is_err());
    }

    #[test]
    fn key_support_follows_the_key_not_just_the_declaration() {
        let mut s = small();
        s.declarations[0].keys = vec![KeyDef { key: "Newer".into(), ty: "string".into(), os: [("iOS".to_string(), OsInfo { introduced: "17.0".into(), ..Default::default() })].into(), ..Default::default() }];
        s.index();
        let ty = "com.apple.configuration.passcode.settings";
        assert!(s.declaration_key_supported(&facts(Platform::Ios, "17.1", EnrollmentKind::Device, None), ty, "Newer"));
        assert!(!s.declaration_key_supported(&facts(Platform::Ios, "16.1", EnrollmentKind::Device, None), ty, "Newer"));
        assert!(!s.declaration_key_supported(&facts(Platform::Ios, "17.1", EnrollmentKind::Device, None), ty, "Nope"));
    }
}
