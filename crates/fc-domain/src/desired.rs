//! Desired state for one device: from the blueprints assigned to it and what is known about it, work out what it should
//! have (declarations, classic profiles, one-shot commands), what does not apply and why, and which classic commands must
//! be sent to bring what was sent before in line. No database and no clock are involved, so every rule is a unit test.
//!
//! The reconciler (in `fc-app`) calls [`reconcile_device`] for a batch of devices, compares the result with what is
//! stored and writes only the difference.

use crate::applicability::{adapt_profile, Override};
use crate::blueprint::{asset_refs, declaration_identifier, resolve_assets, Blueprint, Item, ItemSpec};
use crate::ddm::{declarations_token, manifest, DeclKind, Declaration, ManifestItem};
use crate::osrelease::{Catalog, Release};
use crate::platform::{canonical_json, sha256_hex, DeviceFacts, Platform};
use crate::plist_value::Value as Plist;
use crate::schema::SchemaSet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const STATUS_SUBSCRIPTIONS: &str = "com.apple.configuration.management.status-subscriptions";
pub const SIMPLE_ACTIVATION: &str = "com.apple.activation.simple";
pub const ENFORCE_SPECIFIC: &str = "com.apple.configuration.softwareupdate.enforcement.specific";
pub const ORG_INFO: &str = "com.apple.management.organization-info";
pub const SERVER_CAPABILITIES: &str = "com.apple.management.server-capabilities";

/// Identifiers of the declarations fleetcore adds to every device that takes declarations.
pub const SYSTEM_STATUS: &str = "fc.status";
pub const SYSTEM_STATUS_ACTIVATION: &str = "fc.status.act";
pub const SYSTEM_CAPABILITIES: &str = "fc.capabilities";
pub const SYSTEM_ORG: &str = "fc.org";

/// What every device is asked to report: enough to keep its facts true, to know what its declarations did, and to follow
/// a software update.
pub const STATUS_ITEMS: &[&str] = &[
    "management.declarations",
    "device.operating-system.version",
    "device.operating-system.build-version",
    "device.operating-system.supplemental.build-version",
    "device.model.identifier",
    "device.identifier.serial-number",
    "softwareupdate.pending-version",
    "softwareupdate.install-state",
    "softwareupdate.failure-reason",
    "softwareupdate.install-reason",
];

/// What the rules need besides the device and its blueprints.
pub struct Env<'a> {
    pub schemas: &'a SchemaSet,
    pub overrides: &'a [Override],
    pub releases: &'a Catalog,
    /// Shown to the device in the organization-info declaration; empty leaves the declaration out.
    pub organization: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeState {
    /// The item applies and goes to the device.
    Applies,
    /// It cannot go to this device; `note` says why.
    NotApplicable,
    /// It applies and there is nothing to send: for an update, the device is already at the target.
    Satisfied,
}

/// What became of one item for one device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemOutcome {
    #[serde(rename = "b")]
    pub blueprint: String,
    #[serde(rename = "i")]
    pub item: String,
    #[serde(rename = "k")]
    pub kind: String,
    #[serde(rename = "s")]
    pub state: OutcomeState,
    #[serde(rename = "n", default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// Content hash of what was decided (the item's hash, and for a profile or an update what it was adapted to).
    #[serde(rename = "h", default)]
    pub hash: String,
    /// What the item is judged by: the configuration identifier in a status report for a declarative item, the key in the
    /// applied record (`p:<identifier>`, `c:<blueprint>/<item>`) for a classic one. Empty when it does not apply.
    #[serde(rename = "d", default, skip_serializing_if = "String::is_empty")]
    pub declaration: String,
    /// The item has an activation the device must report active.
    #[serde(rename = "a", default, skip_serializing_if = "std::ops::Not::not")]
    pub activated: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProfileWant {
    pub blueprint: String,
    pub item: String,
    pub identifier: String,
    /// Item hash and the hash of what the profile was adapted to: it changes when either does.
    pub hash: String,
    pub profile: Plist,
    pub keep: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CommandWant {
    pub blueprint: String,
    pub item: String,
    pub request_type: String,
    pub params: Value,
    pub hash: String,
}

/// An app a device should have, from an app item.
#[derive(Debug, Clone, PartialEq)]
pub struct AppWant {
    pub blueprint: String,
    pub item: String,
    pub adam_id: String,
    /// The Apps and Books token's name; empty is the only one.
    pub token: String,
    pub bundle_id: String,
    pub hash: String,
    pub keep: bool,
    /// The `InstallApplication` to send once the license is held.
    pub command: crate::typed::TypedCommand,
    /// The device holds the license.
    pub ready: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Computed {
    pub declarations: Vec<Declaration>,
    pub profiles: Vec<ProfileWant>,
    pub commands: Vec<CommandWant>,
    pub apps: Vec<AppWant>,
    pub outcomes: Vec<ItemOutcome>,
}

fn outcome(bp: &Blueprint, it: &Item, state: OutcomeState, note: impl Into<String>, hash: &str) -> ItemOutcome {
    ItemOutcome { blueprint: bp.id.clone(), item: it.id.clone(), kind: it.spec.kind_name().into(), state, note: note.into(), hash: hash.into(), declaration: String::new(), activated: false }
}

/// The blueprints that count for a device, strongest first: enabled ones, by priority (higher first) and then id.
pub fn precedence<'a>(blueprints: &[&'a Blueprint]) -> Vec<&'a Blueprint> {
    let mut v: Vec<&Blueprint> = blueprints.iter().copied().filter(|b| b.enabled).collect();
    v.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.id.cmp(&b.id)));
    v.dedup_by(|a, b| a.id == b.id);
    v
}

fn activation(identifier: &str, config: &str, predicate: Option<&str>, kind: DeclKind) -> Declaration {
    let mut payload = json!({ "StandardConfigurations": [config] });
    if let Some(p) = predicate.filter(|p| !p.is_empty()) {
        payload["Predicate"] = json!(p);
    }
    Declaration { kind, ty: SIMPLE_ACTIVATION.into(), identifier: identifier.into(), payload }
}

/// The declarations every device that takes declarations has: the status subscription (so the server hears what the
/// device runs and what became of its declarations) and the management declarations that describe the server.
pub fn system_declarations(f: &DeviceFacts, env: &Env<'_>, extra_status: &BTreeSet<String>) -> Vec<Declaration> {
    if env.schemas.declaration_gate(f, STATUS_SUBSCRIPTIONS).is_err() {
        return Vec::new();
    }
    let mut seen = BTreeSet::new();
    let mut items = Vec::new();
    for name in STATUS_ITEMS.iter().map(|s| s.to_string()).chain(extra_status.iter().cloned()) {
        if seen.insert(name.clone()) && env.schemas.status_item_gate(f, &name) {
            items.push(json!({ "Name": name }));
        }
    }
    let mut out = vec![
        Declaration { kind: DeclKind::Configuration, ty: STATUS_SUBSCRIPTIONS.into(), identifier: SYSTEM_STATUS.into(), payload: json!({ "StatusItems": items }) },
        activation(SYSTEM_STATUS_ACTIVATION, SYSTEM_STATUS, None, DeclKind::Activation),
    ];
    if env.schemas.declaration_gate(f, SERVER_CAPABILITIES).is_ok() {
        out.push(Declaration { kind: DeclKind::Management, ty: SERVER_CAPABILITIES.into(), identifier: SYSTEM_CAPABILITIES.into(), payload: json!({ "Version": "1.0", "SupportedFeatures": {} }) });
    }
    if !env.organization.is_empty() && env.schemas.declaration_gate(f, ORG_INFO).is_ok() {
        out.push(Declaration { kind: DeclKind::Management, ty: ORG_INFO.into(), identifier: SYSTEM_ORG.into(), payload: json!({ "Name": env.organization }) });
    }
    out
}

/// The release an update item moves this device to.
fn resolve_target<'a>(f: &DeviceFacts, platform: Platform, target: &str, releases: &'a Catalog) -> Option<&'a Release> {
    let current_major = f.os_num().map(|n| n / 1_000_000).unwrap_or(0);
    match target {
        "latest" => releases.best_for(platform, f.model.as_deref(), 0),
        "latest-in-major" | "" => releases.best_for(platform, f.model.as_deref(), current_major),
        version => {
            let num = crate::platform::version_num(version)?;
            // The exact version asked for must be on offer for this device.
            let r = releases.best_for(platform, f.model.as_deref(), num / 1_000_000);
            if r.is_some_and(|r| r.version == version) {
                return r;
            }
            releases
                .all()
                .iter()
                .find(|r| (r.platform == platform || (platform == Platform::IpadOs && r.platform == Platform::Ios)) && r.version == version && releases.available(r.platform, &r.version))
        }
    }
}

/// `2025-10-14T17:00:00`: the deadline of an update, local to the device, `days` after `base` (unix seconds) at `hour`.
fn deadline(base: i64, days: u32, hour: u8) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp(base).unwrap_or(time::OffsetDateTime::UNIX_EPOCH) + time::Duration::days(i64::from(days));
    format!("{:04}-{:02}-{:02}T{:02}:00:00", t.year(), u8::from(t.month()), t.day(), hour.min(23))
}

/// What should be on `f`, from the blueprints assigned to it.
pub fn compute(f: &DeviceFacts, blueprints: &[&Blueprint], env: &Env<'_>) -> Computed {
    let ordered = precedence(blueprints);
    let mut c = Computed::default();
    let mut profile_owner: BTreeMap<String, String> = BTreeMap::new();
    let mut single_owner: BTreeMap<String, String> = BTreeMap::new();
    let mut extra_status: BTreeSet<String> = BTreeSet::new();
    // Declarations made per item, so a configuration that needs an asset that does not apply can be withdrawn.
    let mut per_item: Vec<(usize, Vec<Declaration>, Vec<String>)> = Vec::new();
    let no_platform = "the device's platform is not known yet";

    for bp in &ordered {
        extra_status.extend(bp.status_items.iter().cloned());
        for it in &bp.items {
            let hash = it.hash();
            match &it.spec {
                ItemSpec::Profile { identifier, profile } => {
                    let Some(platform) = f.platform else {
                        c.outcomes.push(outcome(bp, it, OutcomeState::NotApplicable, no_platform, &hash));
                        continue;
                    };
                    if let Some(owner) = profile_owner.get(identifier) {
                        c.outcomes.push(outcome(bp, it, OutcomeState::NotApplicable, format!("{owner} puts this profile on the device and takes precedence"), &hash));
                        continue;
                    }
                    let adapted = adapt_profile(profile, platform, f.os_version.as_deref(), f.user_enrollment(), env.schemas, env.overrides);
                    let Some(p) = adapted.profile.clone() else {
                        let note = if adapted.summary().is_empty() { format!("nothing in this profile applies to {} {}", platform.as_str(), f.os_version.as_deref().unwrap_or_default()) } else { adapted.summary() };
                        c.outcomes.push(outcome(bp, it, OutcomeState::NotApplicable, note.trim().to_owned(), &format!("{hash}|na")));
                        continue;
                    };
                    profile_owner.insert(identifier.clone(), format!("{}/{}", bp.id, it.id));
                    let full = format!("{hash}|{}", sha256_hex(canonical_json(&serde_json::to_value(&p).unwrap_or(Value::Null)).as_bytes(), 6));
                    let mut o = outcome(bp, it, OutcomeState::Applies, adapted.summary(), &full);
                    o.declaration = profile_key(identifier);
                    c.outcomes.push(o);
                    c.profiles.push(ProfileWant { blueprint: bp.id.clone(), item: it.id.clone(), identifier: identifier.clone(), hash: full, profile: p, keep: bp.keep_on_leave });
                }
                ItemSpec::Command { request_type, params } => {
                    let queries: Vec<String> = params.get("Queries").and_then(Value::as_array).map(|a| a.iter().filter_map(|q| q.as_str().map(str::to_owned)).collect()).unwrap_or_default();
                    if let Err(e) = crate::restrict::check_command(f.kind, request_type, &queries) {
                        c.outcomes.push(outcome(bp, it, OutcomeState::NotApplicable, e.to_string(), &hash));
                        continue;
                    }
                    let mut o = outcome(bp, it, OutcomeState::Applies, "", &hash);
                    o.declaration = command_key(&bp.id, &it.id);
                    c.outcomes.push(o);
                    c.commands.push(CommandWant { blueprint: bp.id.clone(), item: it.id.clone(), request_type: request_type.clone(), params: params.clone(), hash });
                }
                ItemSpec::App { adam_id, token, bundle_id, configuration, attributes, remove_on_unenroll, prevent_backup } => {
                    // Apps and Books licenses go to a device by its serial number, which a User Enrollment does not give.
                    if f.user_enrollment() {
                        c.outcomes.push(outcome(bp, it, OutcomeState::NotApplicable, "a User Enrollment has no serial number to license an app to", &hash));
                        continue;
                    }
                    if f.platform.is_none() {
                        c.outcomes.push(outcome(bp, it, OutcomeState::NotApplicable, no_platform, &hash));
                        continue;
                    }
                    if f.serial_number.as_deref().is_none_or(str::is_empty) {
                        c.outcomes.push(outcome(bp, it, OutcomeState::NotApplicable, "the device has no serial number to license the app to", &hash));
                        continue;
                    }
                    let ready = f.licensed.contains(adam_id);
                    let mut o = outcome(bp, it, OutcomeState::Applies, if ready { "" } else { "waiting for Apple to assign the license" }, &hash);
                    o.declaration = app_key(&bp.id, &it.id);
                    c.outcomes.push(o);
                    let command = crate::typed::TypedCommand::InstallApplication {
                        itunes_store_id: adam_id.parse().ok(),
                        identifier: String::new(),
                        manifest_url: String::new(),
                        purchase_method: Some(1),
                        remove_on_unenroll: *remove_on_unenroll,
                        prevent_backup: *prevent_backup,
                        configuration: Some(configuration.clone()).filter(|v| v.is_object()),
                        attributes: Some(attributes.clone()).filter(|v| v.is_object()),
                        take_over_unmanaged: false,
                        install_as_managed: None,
                    };
                    c.apps.push(AppWant { blueprint: bp.id.clone(), item: it.id.clone(), adam_id: adam_id.clone(), token: token.clone(), bundle_id: bundle_id.clone(), hash, keep: bp.keep_on_leave, command, ready });
                }
                ItemSpec::Declaration { .. } | ItemSpec::Asset { .. } | ItemSpec::OsUpdate { .. } => {
                    let Some(platform) = f.platform else {
                        c.outcomes.push(outcome(bp, it, OutcomeState::NotApplicable, no_platform, &hash));
                        continue;
                    };
                    if let Err(why) = env.schemas.declaration_gate(f, STATUS_SUBSCRIPTIONS) {
                        c.outcomes.push(outcome(bp, it, OutcomeState::NotApplicable, format!("this device cannot take declarative management: {why}"), &hash));
                        continue;
                    }
                    let id = declaration_identifier(&bp.id, &it.id);
                    match &it.spec {
                        ItemSpec::Declaration { declaration_type, payload, no_activation, predicate } => {
                            if let Err(why) = env.schemas.declaration_gate(f, declaration_type) {
                                c.outcomes.push(outcome(bp, it, OutcomeState::NotApplicable, why, &hash));
                                continue;
                            }
                            if !env.schemas.scope_gate(platform, declaration_type, "system") {
                                c.outcomes.push(outcome(bp, it, OutcomeState::NotApplicable, format!("{declaration_type} is delivered to the user channel on {}", platform.as_str()), &hash));
                                continue;
                            }
                            let def = env.schemas.declaration(declaration_type);
                            if let Some(d) = def.filter(|d| d.apply == "single") {
                                if let Some(owner) = single_owner.get(declaration_type) {
                                    c.outcomes.push(outcome(bp, it, OutcomeState::NotApplicable, format!("conflicts with {owner}: the device takes only one {} declaration", if d.title.is_empty() { declaration_type } else { &d.title }), &hash));
                                    continue;
                                }
                                single_owner.insert(declaration_type.clone(), format!("{}/{}", bp.id, it.id));
                            }
                            let kind = if def.is_some_and(|d| d.kind == "management") { DeclKind::Management } else { DeclKind::Configuration };
                            let resolved = resolve_assets(payload, &bp.id);
                            let mut decls = vec![Declaration { kind, ty: declaration_type.clone(), identifier: id.clone(), payload: resolved }];
                            let activated = kind == DeclKind::Configuration && !*no_activation;
                            if activated {
                                decls.push(activation(&format!("{id}.act"), &id, predicate.as_deref(), DeclKind::Activation));
                            }
                            let mut o = outcome(bp, it, OutcomeState::Applies, "", &format!("{hash}|{}", decls[0].token()));
                            o.declaration = id;
                            o.activated = activated;
                            c.outcomes.push(o);
                            per_item.push((c.outcomes.len() - 1, decls, asset_refs(payload)));
                        }
                        ItemSpec::Asset { declaration_type, payload, asset_data, content_type } => {
                            if let Err(why) = env.schemas.declaration_gate(f, declaration_type) {
                                c.outcomes.push(outcome(bp, it, OutcomeState::NotApplicable, why, &hash));
                                continue;
                            }
                            let mut body = payload.clone();
                            if let Some(data) = asset_data.as_deref().filter(|d| !d.is_empty()) {
                                if !body.is_object() {
                                    body = json!({});
                                }
                                body["Data"] = json!(data);
                                body["ContentType"] = json!(content_type.as_deref().unwrap_or_default());
                            }
                            let d = Declaration { kind: DeclKind::Asset, ty: declaration_type.clone(), identifier: id.clone(), payload: body };
                            let mut o = outcome(bp, it, OutcomeState::Applies, "", &format!("{hash}|{}", d.token()));
                            o.declaration = id;
                            c.outcomes.push(o);
                            per_item.push((c.outcomes.len() - 1, vec![d], Vec::new()));
                        }
                        ItemSpec::OsUpdate { target, deadline_days, deadline_hour, details_url } => {
                            if let Err(why) = env.schemas.declaration_gate(f, ENFORCE_SPECIFIC) {
                                c.outcomes.push(outcome(bp, it, OutcomeState::NotApplicable, why, &hash));
                                continue;
                            }
                            let Some(rel) = resolve_target(f, platform, target, env.releases) else {
                                c.outcomes.push(outcome(bp, it, OutcomeState::Satisfied, "Apple offers no matching update for this device right now", &hash));
                                continue;
                            };
                            if f.os_num().is_some_and(|cur| cur >= rel.num) {
                                c.outcomes.push(outcome(bp, it, OutcomeState::Satisfied, format!("already on {}", f.os_version.as_deref().unwrap_or_default()), &format!("{hash}|{}", rel.version)));
                                continue;
                            }
                            let when = deadline(rel.published_at.max(bp.rollout_at), *deadline_days, *deadline_hour);
                            let mut payload = json!({ "TargetOSVersion": rel.version, "TargetLocalDateTime": when });
                            if let Some(u) = details_url {
                                payload["DetailsURL"] = json!(u);
                            }
                            let decls = vec![
                                Declaration { kind: DeclKind::Configuration, ty: ENFORCE_SPECIFIC.into(), identifier: id.clone(), payload },
                                activation(&format!("{id}.act"), &id, None, DeclKind::Activation),
                            ];
                            let mut o = outcome(bp, it, OutcomeState::Applies, format!("install {} by {when}", rel.version), &format!("{hash}|{}", decls[0].token()));
                            o.declaration = id;
                            o.activated = true;
                            c.outcomes.push(o);
                            per_item.push((c.outcomes.len() - 1, decls, Vec::new()));
                        }
                        _ => unreachable!("matched above"),
                    }
                }
            }
        }
    }

    // A configuration that names an asset the device cannot take is itself not applicable.
    for (oi, decls, refs) in per_item.iter_mut() {
        let bp_id = c.outcomes[*oi].blueprint.clone();
        let missing = refs.iter().find(|r| c.outcomes.iter().any(|o| o.blueprint == bp_id && o.item == **r && o.state == OutcomeState::NotApplicable)).cloned();
        if let Some(r) = missing {
            let why = c.outcomes.iter().find(|o| o.blueprint == bp_id && o.item == r).map(|o| o.note.clone()).unwrap_or_default();
            let o = &mut c.outcomes[*oi];
            o.state = OutcomeState::NotApplicable;
            o.note = format!("needs asset {r}, which does not apply here: {why}");
            o.declaration.clear();
            o.activated = false;
            decls.clear();
        }
    }
    for (_, decls, _) in per_item {
        c.declarations.extend(decls);
    }
    if !c.declarations.is_empty() {
        let mut sys = system_declarations(f, env, &extra_status);
        sys.append(&mut c.declarations);
        c.declarations = sys;
    }
    c
}

// ---------------------------------------------------------------------------------------------------------------
// Classic items: what was sent, and what must be sent now
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppliedState {
    Pending,
    Applied,
    Failed,
    Removing,
}

/// A classic command that was sent for an item, and how it went.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedEntry {
    #[serde(rename = "h")]
    pub hash: String,
    #[serde(rename = "s")]
    pub state: AppliedState,
    /// The command that last acted on the item.
    #[serde(rename = "u")]
    pub uuid: String,
    #[serde(rename = "n", default)]
    pub attempts: u32,
    /// Unix seconds of the last change.
    #[serde(rename = "t", default)]
    pub at: i64,
    /// Leave the profile installed when it is no longer wanted.
    #[serde(rename = "k", default, skip_serializing_if = "std::ops::Not::not")]
    pub keep: bool,
    /// `profile` or `command`.
    #[serde(rename = "c")]
    pub class: String,
    /// The profile's `PayloadIdentifier` (needed to remove it when no blueprint says so any more).
    #[serde(rename = "p", default, skip_serializing_if = "String::is_empty")]
    pub identifier: String,
    #[serde(rename = "e", default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// For an app: `<token name>|<adam id>`, what takes its license back when the app is removed.
    #[serde(rename = "l", default, skip_serializing_if = "String::is_empty")]
    pub license: String,
}

/// What has been sent to a device for classic items, keyed `p:<identifier>` for a profile and `c:<blueprint>/<item>`
/// for a command.
pub type Applied = BTreeMap<String, AppliedEntry>;

#[derive(Debug, Clone, PartialEq)]
pub struct Install {
    pub key: String,
    pub identifier: String,
    pub hash: String,
    pub uuid: String,
    pub profile: Plist,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removal {
    pub key: String,
    pub identifier: String,
    pub uuid: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CommandSend {
    pub key: String,
    pub request_type: String,
    pub params: Value,
    pub hash: String,
    pub uuid: String,
}

/// An `InstallApplication` to send now: the license is held and the item is new or changed.
#[derive(Debug, Clone, PartialEq)]
pub struct AppSend {
    pub key: String,
    pub uuid: String,
    pub adam_id: String,
    pub command: crate::typed::TypedCommand,
}

/// An app no blueprint wants any more: `RemoveApplication` goes out and the license is taken back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRemoval {
    pub key: String,
    pub uuid: String,
    pub bundle_id: String,
    pub token: String,
    pub adam_id: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Plan {
    pub next: Applied,
    pub installs: Vec<Install>,
    pub removals: Vec<Removal>,
    pub commands: Vec<CommandSend>,
    pub app_installs: Vec<AppSend>,
    pub app_removals: Vec<AppRemoval>,
}

/// The first group of every command UUID the reconciler makes. A device's answer to a command is matched to the item it
/// was sent for only when the UUID starts with this, so an answer to anyone else's command costs no extra statement.
pub const RECONCILE_UUID_PREFIX: &str = "FC0C0DE5-";

/// A UUID derived from a seed: the same seed gives the same command UUID, so a reconcile that runs twice (a crash, or two
/// instances) queues each command once, and devices that need the same bytes share one stored command. It starts with
/// [`RECONCILE_UUID_PREFIX`] (a UUID version 5 in every other respect).
pub fn deterministic_uuid(seed: &str) -> String {
    let h = sha256_hex(seed.as_bytes(), 16);
    let mut b: Vec<u8> = (0..16).map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap_or(0)).collect();
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let x: String = b.iter().map(|v| format!("{v:02X}")).collect();
    format!("FC0C0DE5-{}-{}-{}-{}", &x[8..12], &x[12..16], &x[16..20], &x[20..])
}

pub fn profile_key(identifier: &str) -> String {
    format!("p:{identifier}")
}

pub fn command_key(blueprint: &str, item: &str) -> String {
    format!("c:{blueprint}/{item}")
}

pub fn app_key(blueprint: &str, item: &str) -> String {
    format!("a:{blueprint}/{item}")
}

/// What the license of an app is called in an [`AppliedEntry`]: `<token name>|<adam id>`.
pub fn license_ref(token: &str, adam_id: &str) -> String {
    format!("{token}|{adam_id}")
}

pub fn split_license_ref(s: &str) -> Option<(&str, &str)> {
    s.rsplit_once('|').filter(|(_, adam)| !adam.is_empty())
}

/// Adds to `plan` what the apps need: `InstallApplication` for an app whose license is held and whose item is new or changed,
/// nothing for one still waiting for its license (it is looked at again when Apple has assigned it), and `RemoveApplication`
/// for an app no item wants any more, unless another item wants the same app or the blueprint keeps what it installed.
pub fn plan_apps(apps: &[AppWant], have: &Applied, retry_failed: bool, now: i64, epoch: i64, plan: &mut Plan) {
    let wanted: BTreeSet<&str> = apps.iter().map(|a| a.adam_id.as_str()).collect();
    for w in apps {
        let key = app_key(&w.blueprint, &w.item);
        let license = license_ref(&w.token, &w.adam_id);
        let prior = have.get(&key);
        match prior {
            Some(e) if e.hash == w.hash && matches!(e.state, AppliedState::Applied | AppliedState::Pending) => {
                plan.next.insert(key, AppliedEntry { keep: w.keep, identifier: w.bundle_id.clone(), license, ..e.clone() });
                continue;
            }
            Some(e) if e.hash == w.hash && e.state == AppliedState::Failed && !retry_failed => {
                plan.next.insert(key, AppliedEntry { keep: w.keep, identifier: w.bundle_id.clone(), license, ..e.clone() });
                continue;
            }
            _ => {}
        }
        if !w.ready {
            // Nothing is sent before Apple has assigned the license; an app that was installed under an older version of the
            // item stays as it is until then.
            if let Some(e) = prior {
                plan.next.insert(key, AppliedEntry { keep: w.keep, identifier: w.bundle_id.clone(), license, ..e.clone() });
            }
            continue;
        }
        let attempts = prior.filter(|e| e.hash == w.hash).map_or(1, |e| e.attempts + 1);
        let uuid = deterministic_uuid(&format!("app\0{}\0{}\0{epoch}", w.adam_id, w.hash));
        plan.next.insert(
            key.clone(),
            AppliedEntry { hash: w.hash.clone(), state: AppliedState::Pending, uuid: uuid.clone(), attempts, at: now, keep: w.keep, class: "app".into(), identifier: w.bundle_id.clone(), error: String::new(), license },
        );
        plan.app_installs.push(AppSend { key, uuid, adam_id: w.adam_id.clone(), command: w.command.clone() });
    }
    for (key, e) in have {
        if e.class != "app" || plan.next.contains_key(key) {
            continue;
        }
        let Some((token, adam)) = split_license_ref(&e.license) else { continue };
        let removable = !e.keep && !e.identifier.is_empty() && !wanted.contains(adam);
        match e.state {
            AppliedState::Removing => {
                plan.next.insert(key.clone(), e.clone());
            }
            _ if removable => {
                let uuid = deterministic_uuid(&format!("remove-app\0{}\0{epoch}", e.identifier));
                plan.next.insert(key.clone(), AppliedEntry { state: AppliedState::Removing, uuid: uuid.clone(), at: now, attempts: 1, error: String::new(), ..e.clone() });
                plan.app_removals.push(AppRemoval { key: key.clone(), uuid, bundle_id: e.identifier.clone(), token: token.to_owned(), adam_id: adam.to_owned() });
            }
            _ => {}
        }
    }
}

/// Compares what a device should have with what was sent, and says what to send. `epoch` is the generation of the
/// inputs: it goes into command UUIDs, so one reconcile makes the same commands however often it runs, and a later one
/// (a profile installed again after it was removed) makes new ones. `retry_failed` sends again what failed with the same
/// content; otherwise a failure stays failed until the content changes.
pub fn plan_classic(profiles: &[ProfileWant], commands: &[CommandWant], have: &Applied, retry_failed: bool, now: i64, epoch: i64) -> Plan {
    let mut plan = Plan::default();
    let wanted: BTreeSet<&str> = profiles.iter().map(|p| p.identifier.as_str()).collect();
    for w in profiles {
        let key = profile_key(&w.identifier);
        let keep_as_is = |e: &AppliedEntry| AppliedEntry { keep: w.keep, ..e.clone() };
        let attempts = match have.get(&key) {
            Some(e) if e.hash == w.hash && matches!(e.state, AppliedState::Applied | AppliedState::Pending) => {
                plan.next.insert(key, keep_as_is(e));
                continue;
            }
            Some(e) if e.hash == w.hash && e.state == AppliedState::Failed && !retry_failed => {
                plan.next.insert(key, keep_as_is(e));
                continue;
            }
            Some(e) if e.hash == w.hash => e.attempts + 1,
            _ => 1,
        };
        let uuid = deterministic_uuid(&format!("install\0{}\0{}\0{epoch}", w.identifier, w.hash));
        plan.next.insert(key.clone(), AppliedEntry { hash: w.hash.clone(), state: AppliedState::Pending, uuid: uuid.clone(), attempts, at: now, keep: w.keep, class: "profile".into(), identifier: w.identifier.clone(), error: String::new(), license: String::new() });
        plan.installs.push(Install { key, identifier: w.identifier.clone(), hash: w.hash.clone(), uuid, profile: w.profile.clone() });
    }
    for w in commands {
        let key = command_key(&w.blueprint, &w.item);
        match have.get(&key) {
            Some(e) if e.hash == w.hash && (e.state != AppliedState::Failed || !retry_failed) => {
                plan.next.insert(key, e.clone());
            }
            prior => {
                let attempts = prior.filter(|e| e.hash == w.hash).map_or(1, |e| e.attempts + 1);
                let uuid = deterministic_uuid(&format!("command\0{}\0{}\0{epoch}", w.request_type, w.hash));
                plan.next.insert(key.clone(), AppliedEntry { hash: w.hash.clone(), state: AppliedState::Pending, uuid: uuid.clone(), attempts, at: now, keep: false, class: "command".into(), identifier: String::new(), error: String::new(), license: String::new() });
                plan.commands.push(CommandSend { key, request_type: w.request_type.clone(), params: w.params.clone(), hash: w.hash.clone(), uuid });
            }
        }
    }
    // What no blueprint wants any more.
    for (key, e) in have {
        if plan.next.contains_key(key) {
            continue;
        }
        if e.class != "profile" {
            continue; // a one-shot command leaves no trace on the device to take away
        }
        let removable = !e.keep && !e.identifier.is_empty() && !wanted.contains(e.identifier.as_str());
        match e.state {
            AppliedState::Removing => {
                plan.next.insert(key.clone(), e.clone());
            }
            _ if removable => {
                let uuid = deterministic_uuid(&format!("remove\0{}\0{epoch}", e.identifier));
                plan.next.insert(key.clone(), AppliedEntry { state: AppliedState::Removing, uuid: uuid.clone(), at: now, attempts: 1, error: String::new(), ..e.clone() });
                plan.removals.push(Removal { key: key.clone(), identifier: e.identifier.clone(), uuid });
            }
            _ => {} // kept on the device, or wanted under another key: forgotten
        }
    }
    plan
}

/// The device answered a classic command. Returns whether an entry changed. A removed profile's entry goes away; a
/// profile that was not installed to begin with counts as removed too.
pub fn settle(applied: &mut Applied, uuid: &str, ok: bool, error: &str, now: i64) -> bool {
    let Some(key) = applied.iter().find(|(_, e)| e.uuid == uuid).map(|(k, _)| k.clone()) else { return false };
    let e = applied.get_mut(&key).expect("found above");
    match (e.state, ok) {
        (AppliedState::Removing, true) => {
            applied.remove(&key);
        }
        (AppliedState::Removing, false) => {
            e.state = AppliedState::Failed;
            e.error = error.to_owned();
            e.at = now;
        }
        (AppliedState::Pending, true) => {
            e.state = AppliedState::Applied;
            e.error.clear();
            e.at = now;
        }
        (AppliedState::Pending, false) => {
            e.state = AppliedState::Failed;
            e.error = error.to_owned();
            e.at = now;
        }
        _ => return false,
    }
    true
}

/// Everything the rules decide for one device.
#[derive(Debug, Clone, PartialEq)]
pub struct Reconciled {
    pub computed: Computed,
    pub manifest: Vec<ManifestItem>,
    /// The declarations token of the manifest.
    pub token: String,
    pub plan: Plan,
}

pub fn reconcile_device(f: &DeviceFacts, blueprints: &[&Blueprint], env: &Env<'_>, have: &Applied, retry_failed: bool, now: i64, epoch: i64) -> Reconciled {
    let computed = compute(f, blueprints, env);
    let m = manifest(&computed.declarations);
    let token = declarations_token(&m);
    let mut plan = plan_classic(&computed.profiles, &computed.commands, have, retry_failed, now, epoch);
    plan_apps(&computed.apps, have, retry_failed, now, epoch, &mut plan);
    Reconciled { computed, manifest: m, token, plan }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EnrollmentKind;

    fn ios(os: &str) -> DeviceFacts {
        DeviceFacts { id: "d1".into(), kind: EnrollmentKind::Device, platform: Some(Platform::Ios), os_version: Some(os.into()), model: Some("iPhone15,2".into()), supervised: None, serial_number: Some("C02TEST1".into()), licensed: Default::default() }
    }

    fn bp(id: &str, priority: i32, items: Vec<Item>) -> Blueprint {
        Blueprint { id: id.into(), name: id.into(), description: String::new(), enabled: true, priority, items, status_items: vec![], keep_on_leave: false, revision: 1, rollout_at: 0, scope: None, rings: vec![] }
    }

    fn decl(id: &str, ty: &str, payload: Value) -> Item {
        Item { id: id.into(), name: String::new(), spec: ItemSpec::Declaration { declaration_type: ty.into(), payload, no_activation: false, predicate: None } }
    }

    fn profile(item: &str, identifier: &str) -> Item {
        let p = Plist::Dict([("PayloadIdentifier".to_string(), Plist::String(identifier.into())), ("PayloadContent".to_string(), Plist::Array(vec![]))].into_iter().collect());
        Item { id: item.into(), name: String::new(), spec: ItemSpec::Profile { identifier: identifier.into(), profile: p } }
    }

    fn env<'a>(set: &'a SchemaSet, rel: &'a Catalog) -> Env<'a> {
        Env { schemas: set, overrides: &[], releases: rel, organization: "Acme" }
    }

    const PASS: &str = "com.apple.configuration.passcode.settings";

    /// A small schema set with exactly what these tests need, so they do not depend on Apple's current data.
    fn small_set() -> SchemaSet {
        SchemaSet::from_json(
            r#"{"ref":"t","fetched_at":"x","declarations":[
              {"type":"com.apple.configuration.management.status-subscriptions","kind":"configuration","apply":"combined","os":{"iOS":{"introduced":"15.0","allowed_enrollments":["supervised","device","user"]}}},
              {"type":"com.apple.activation.simple","kind":"activation","os":{"iOS":{"introduced":"15.0"}}},
              {"type":"com.apple.configuration.single","kind":"configuration","title":"Single","apply":"single","os":{"iOS":{"introduced":"15.0"}}},
              {"type":"com.apple.configuration.cfg","kind":"configuration","apply":"multiple","os":{"iOS":{"introduced":"15.0"}}},
              {"type":"com.apple.asset.test","kind":"asset","os":{"iOS":{"introduced":"n/a"}}},
              {"type":"com.apple.asset.fine","kind":"asset","os":{"iOS":{"introduced":"15.0"}}}]}"#,
        )
        .unwrap()
    }

    #[test]
    fn a_declaration_becomes_a_configuration_an_activation_and_the_system_declarations() {
        let set = SchemaSet::builtin();
        let rel = Catalog::default();
        let b = bp("b1", 0, vec![decl("pass", PASS, json!({"MinimumLength": 8}))]);
        let c = compute(&ios("17.0"), &[&b], &env(&set, &rel));
        let ids: Vec<&str> = c.declarations.iter().map(|d| d.identifier.as_str()).collect();
        assert_eq!(ids, ["fc.status", "fc.status.act", "fc.capabilities", "fc.org", "fc.b1.pass", "fc.b1.pass.act"]);
        let act = c.declarations.last().unwrap();
        assert_eq!(act.kind, DeclKind::Activation);
        assert_eq!(act.payload, json!({"StandardConfigurations": ["fc.b1.pass"]}));
        assert_eq!(c.outcomes.len(), 1);
        assert_eq!((c.outcomes[0].state, c.outcomes[0].declaration.as_str(), c.outcomes[0].activated), (OutcomeState::Applies, "fc.b1.pass", true));
        let status = &c.declarations[0].payload["StatusItems"];
        assert!(status.as_array().unwrap().iter().any(|i| i["Name"] == "management.declarations"));
    }

    #[test]
    fn a_device_with_nothing_to_receive_gets_no_declarations_at_all() {
        let set = SchemaSet::builtin();
        let rel = Catalog::default();
        let c = compute(&ios("17.0"), &[], &env(&set, &rel));
        assert_eq!(c, Computed::default());
        // Not even the status subscription: a device that has no declarative item is never told about declarations.
        let only_command = bp("b1", 0, vec![Item { id: "c".into(), name: String::new(), spec: ItemSpec::Command { request_type: "DeviceInformation".into(), params: json!({"Queries": ["OSVersion"]}) } }]);
        let c = compute(&ios("17.0"), &[&only_command], &env(&set, &rel));
        assert!(c.declarations.is_empty());
        assert_eq!(c.commands.len(), 1);
    }

    #[test]
    fn an_activation_predicate_and_no_activation_are_honored() {
        let set = SchemaSet::builtin();
        let rel = Catalog::default();
        let mut with_pred = decl("a", PASS, json!({}));
        if let ItemSpec::Declaration { predicate, .. } = &mut with_pred.spec {
            *predicate = Some("@status(device.model.family) == 'iPhone'".into());
        }
        let mut none = decl("n", PASS, json!({}));
        if let ItemSpec::Declaration { no_activation, .. } = &mut none.spec {
            *no_activation = true;
        }
        let c = compute(&ios("17.0"), &[&bp("b", 0, vec![with_pred])], &env(&set, &rel));
        assert_eq!(c.declarations.last().unwrap().payload["Predicate"], json!("@status(device.model.family) == 'iPhone'"));
        let c = compute(&ios("17.0"), &[&bp("b", 0, vec![none])], &env(&set, &rel));
        assert!(!c.declarations.iter().any(|d| d.kind == DeclKind::Activation && d.identifier.starts_with("fc.b.")));
        assert!(!c.outcomes[0].activated);
    }

    #[test]
    fn a_device_that_cannot_take_declarations_says_why() {
        let set = SchemaSet::builtin();
        let rel = Catalog::default();
        let b = bp("b1", 0, vec![decl("pass", PASS, json!({}))]);
        let old = compute(&ios("14.8"), &[&b], &env(&set, &rel));
        assert!(old.declarations.is_empty());
        assert_eq!(old.outcomes[0].state, OutcomeState::NotApplicable);
        assert!(old.outcomes[0].note.contains("cannot take declarative management") && old.outcomes[0].note.contains("15.0 or later"), "{}", old.outcomes[0].note);
        let mut nowhere = ios("17.0");
        nowhere.platform = None;
        let n = compute(&nowhere, &[&b], &env(&set, &rel));
        assert!(n.outcomes[0].note.contains("platform is not known"));
        // macOS asks for a supervised enrollment before it takes the status subscription.
        let mut mac = ios("15.0");
        mac.platform = Some(Platform::MacOs);
        let m = compute(&mac, &[&b], &env(&set, &rel));
        assert_eq!(m.outcomes[0].state, OutcomeState::NotApplicable);
        mac.supervised = Some(true);
        assert_eq!(compute(&mac, &[&b], &env(&set, &rel)).outcomes[0].state, OutcomeState::Applies);
    }

    #[test]
    fn a_user_enrollment_does_not_receive_what_apple_or_the_command_rules_forbid_there() {
        let set = SchemaSet::builtin();
        let rel = Catalog::default();
        let mut ue = ios("17.0");
        ue.kind = EnrollmentKind::UserEnrollmentDevice;
        // Software update enforcement is for supervised and device enrollments only.
        let os = Item { id: "os".into(), name: String::new(), spec: ItemSpec::OsUpdate { target: "latest".into(), deadline_days: 7, deadline_hour: 17, details_url: None } };
        // A command a person's own device refuses.
        let erase = Item { id: "erase".into(), name: String::new(), spec: ItemSpec::Command { request_type: "RestartDevice".into(), params: Value::Null } };
        let ok = Item { id: "ok".into(), name: String::new(), spec: ItemSpec::Command { request_type: "SecurityInfo".into(), params: Value::Null } };
        let b = bp("b1", 0, vec![decl("pass", PASS, json!({})), os, erase, ok]);
        let c = compute(&ue, &[&b], &env(&set, &rel));
        let by = |i: &str| c.outcomes.iter().find(|o| o.item == i).unwrap();
        assert_eq!(by("pass").state, OutcomeState::Applies, "the passcode declaration allows user enrollments");
        assert_eq!(by("os").state, OutcomeState::NotApplicable);
        assert!(by("os").note.contains("user enrollment"), "{}", by("os").note);
        assert_eq!(by("erase").state, OutcomeState::NotApplicable);
        assert!(by("erase").note.contains("RestartDevice") && by("erase").note.contains("User Enrollment"));
        assert_eq!(by("ok").state, OutcomeState::Applies);
        assert_eq!(c.commands.len(), 1);
        assert!(!c.declarations.iter().any(|d| d.ty == ENFORCE_SPECIFIC));
    }

    #[test]
    fn the_higher_priority_blueprint_wins_a_profile_and_a_single_declaration() {
        let set = small_set();
        let rel = Catalog::default();
        let low = bp("a-low", 1, vec![profile("p", "com.example.wifi"), decl("x", "com.apple.configuration.single", json!({"v": "low"}))]);
        let high = bp("z-high", 9, vec![profile("p", "com.example.wifi"), decl("x", "com.apple.configuration.single", json!({"v": "high"}))]);
        let c = compute(&ios("17.0"), &[&low, &high], &env(&set, &rel));
        assert_eq!(c.profiles.len(), 1);
        assert_eq!(c.profiles[0].blueprint, "z-high");
        let lost = c.outcomes.iter().find(|o| o.blueprint == "a-low" && o.item == "p").unwrap();
        assert_eq!(lost.state, OutcomeState::NotApplicable);
        assert!(lost.note.contains("z-high/p"));
        assert!(c.declarations.iter().any(|d| d.identifier == "fc.z-high.x") && !c.declarations.iter().any(|d| d.identifier == "fc.a-low.x"));
        assert!(c.outcomes.iter().find(|o| o.blueprint == "a-low" && o.item == "x").unwrap().note.contains("conflicts with z-high/x"));
        // Equal priority: the id decides, always the same way round.
        let a = bp("a", 5, vec![profile("p", "com.example.wifi")]);
        let b = bp("b", 5, vec![profile("p", "com.example.wifi")]);
        assert_eq!(compute(&ios("17.0"), &[&b, &a], &env(&set, &rel)).profiles[0].blueprint, "a");
        let mut off = a.clone();
        off.enabled = false;
        assert_eq!(compute(&ios("17.0"), &[&off, &b], &env(&set, &rel)).profiles[0].blueprint, "b", "a disabled blueprint puts nothing on the device");
    }

    #[test]
    fn a_configuration_that_needs_an_asset_follows_the_asset() {
        let set = small_set();
        let rel = Catalog::default();
        let asset = |ty: &str| Item { id: "cred".into(), name: String::new(), spec: ItemSpec::Asset { declaration_type: ty.into(), payload: json!({"Reference": {}}), asset_data: None, content_type: None } };
        let cfg = decl("acct", "com.apple.configuration.cfg", json!({"Credential": "$asset:cred"}));
        let fine = bp("b", 0, vec![asset("com.apple.asset.fine"), cfg.clone()]);
        let c = compute(&ios("17.0"), &[&fine], &env(&set, &rel));
        let cfg_decl = c.declarations.iter().find(|d| d.identifier == "fc.b.acct").unwrap();
        assert_eq!(cfg_decl.payload["Credential"], json!("fc.b.cred"));
        assert!(c.declarations.iter().any(|d| d.kind == DeclKind::Asset && d.identifier == "fc.b.cred"));
        // Where the asset does not exist, the configuration that needs it is withdrawn with the reason.
        let broken = bp("b", 0, vec![asset("com.apple.asset.test"), cfg]);
        let c = compute(&ios("17.0"), &[&broken], &env(&set, &rel));
        assert!(c.declarations.is_empty(), "{:?}", c.declarations);
        let o = c.outcomes.iter().find(|o| o.item == "acct").unwrap();
        assert_eq!(o.state, OutcomeState::NotApplicable);
        assert!(o.note.contains("needs asset cred"), "{}", o.note);
    }

    fn catalog() -> Catalog {
        let r = |p, v: &str, published| Release { platform: p, version: v.into(), build: "B".into(), major: crate::platform::version_num(v).unwrap() / 1_000_000, num: crate::platform::version_num(v).unwrap(), published_at: published, expires_at: 0, devices: vec![], source: "gdmf".into() };
        Catalog::new(vec![r(Platform::Ios, "18.1", 1_760_400_000), r(Platform::Ios, "17.7.2", 1_760_000_000)], None)
    }

    #[test]
    fn an_update_item_targets_a_release_with_a_deadline_and_is_satisfied_when_there() {
        let set = SchemaSet::builtin();
        let rel = catalog();
        let os = |target: &str| Item { id: "os".into(), name: String::new(), spec: ItemSpec::OsUpdate { target: target.into(), deadline_days: 3, deadline_hour: 9, details_url: Some("https://example.com/u".into()) } };
        let c = compute(&ios("17.5"), &[&bp("b", 0, vec![os("latest")])], &env(&set, &rel));
        let cfg = c.declarations.iter().find(|d| d.ty == ENFORCE_SPECIFIC).unwrap();
        assert_eq!(cfg.payload["TargetOSVersion"], json!("18.1"));
        // 1_760_400_000 is 2025-10-14T00:00:00Z; three days on, at 09:00.
        assert_eq!(cfg.payload["TargetLocalDateTime"], json!("2025-10-17T09:00:00"));
        assert_eq!(cfg.payload["DetailsURL"], json!("https://example.com/u"));
        assert!(c.outcomes[0].note.contains("install 18.1 by 2025-10-17T09:00:00"));
        let major = compute(&ios("17.5"), &[&bp("b", 0, vec![os("latest-in-major")])], &env(&set, &rel));
        assert_eq!(major.declarations.iter().find(|d| d.ty == ENFORCE_SPECIFIC).unwrap().payload["TargetOSVersion"], json!("17.7.2"));
        let exact = compute(&ios("17.5"), &[&bp("b", 0, vec![os("17.7.2")])], &env(&set, &rel));
        assert_eq!(exact.declarations.iter().find(|d| d.ty == ENFORCE_SPECIFIC).unwrap().payload["TargetOSVersion"], json!("17.7.2"));
        let there = compute(&ios("18.1"), &[&bp("b", 0, vec![os("latest")])], &env(&set, &rel));
        assert_eq!(there.outcomes[0].state, OutcomeState::Satisfied);
        assert!(there.declarations.is_empty(), "nothing to enforce, nothing to send");
        let none = compute(&ios("17.5"), &[&bp("b", 0, vec![os("99.0")])], &env(&set, &rel));
        assert_eq!(none.outcomes[0].state, OutcomeState::Satisfied);
        assert!(none.outcomes[0].note.contains("no matching update"));
        // A later rollout moves the deadline: it counts from the change when that is after the release.
        let mut late = bp("b", 0, vec![os("latest")]);
        late.rollout_at = 1_761_000_000; // 2025-10-20
        let l = compute(&ios("17.5"), &[&late], &env(&set, &rel));
        assert_eq!(l.declarations.iter().find(|d| d.ty == ENFORCE_SPECIFIC).unwrap().payload["TargetLocalDateTime"], json!("2025-10-23T09:00:00"));
    }

    #[test]
    fn a_profile_is_adapted_per_device_and_changes_its_hash_with_it() {
        let set = SchemaSet::builtin();
        let rel = Catalog::default();
        let p = Item {
            id: "p".into(),
            name: String::new(),
            spec: ItemSpec::Profile {
                identifier: "com.example.p".into(),
                profile: Plist::Dict(
                    [
                        ("PayloadIdentifier".to_string(), Plist::String("com.example.p".into())),
                        ("PayloadContent".to_string(), Plist::Array(vec![Plist::Dict([("PayloadType".to_string(), Plist::String("com.apple.dock".into()))].into_iter().collect())])),
                    ]
                    .into_iter()
                    .collect(),
                ),
            },
        };
        let b = bp("b", 0, vec![p]);
        let mac = DeviceFacts { platform: Some(Platform::MacOs), os_version: Some("15.0".into()), model: Some("Mac14,3".into()), ..ios("15.0") };
        let on_mac = compute(&mac, &[&b], &env(&set, &rel));
        assert_eq!(on_mac.outcomes[0].state, OutcomeState::Applies);
        let on_ios = compute(&ios("17.0"), &[&b], &env(&set, &rel));
        assert_eq!(on_ios.outcomes[0].state, OutcomeState::NotApplicable, "the Dock payload is macOS only: nothing in the profile applies");
        assert!(on_ios.profiles.is_empty());
        assert!(on_ios.outcomes[0].note.contains("com.apple.dock"), "{}", on_ios.outcomes[0].note);
    }

    fn want(identifier: &str, hash: &str, keep: bool) -> ProfileWant {
        ProfileWant { blueprint: "b".into(), item: "p".into(), identifier: identifier.into(), hash: hash.into(), profile: Plist::Dict(Default::default()), keep }
    }

    #[test]
    fn classic_planning_sends_what_is_new_or_changed_and_nothing_else() {
        let first = plan_classic(&[want("com.a", "h1", false)], &[], &Applied::new(), false, 100, 7);
        assert_eq!(first.installs.len(), 1);
        assert_eq!(first.next["p:com.a"].state, AppliedState::Pending);
        // Re-planning the same inputs at the same epoch makes the same command: queuing it twice adds nothing.
        let again = plan_classic(&[want("com.a", "h1", false)], &[], &Applied::new(), false, 200, 7);
        assert_eq!(again.installs[0].uuid, first.installs[0].uuid);
        assert_ne!(plan_classic(&[want("com.a", "h1", false)], &[], &Applied::new(), false, 100, 8).installs[0].uuid, first.installs[0].uuid);
        // Pending and applied with the same hash: nothing to send.
        let mut have = first.next.clone();
        assert!(plan_classic(&[want("com.a", "h1", false)], &[], &have, false, 300, 9).installs.is_empty());
        assert!(settle(&mut have, &first.installs[0].uuid, true, "", 400));
        assert_eq!(have["p:com.a"].state, AppliedState::Applied);
        let idle = plan_classic(&[want("com.a", "h1", false)], &[], &have, false, 500, 10);
        assert!(idle.installs.is_empty() && idle.removals.is_empty());
        assert_eq!(idle.next, have);
        // A change of content installs again.
        assert_eq!(plan_classic(&[want("com.a", "h2", false)], &[], &have, false, 500, 11).installs.len(), 1);
    }

    #[test]
    fn a_failed_install_waits_for_a_change_or_an_explicit_retry() {
        let first = plan_classic(&[want("com.a", "h1", false)], &[], &Applied::new(), false, 1, 1);
        let mut have = first.next;
        assert!(settle(&mut have, &first.installs[0].uuid, false, "no", 2));
        assert_eq!(have["p:com.a"].state, AppliedState::Failed);
        assert_eq!(have["p:com.a"].error, "no");
        assert!(plan_classic(&[want("com.a", "h1", false)], &[], &have, false, 3, 2).installs.is_empty());
        let retry = plan_classic(&[want("com.a", "h1", false)], &[], &have, true, 3, 2);
        assert_eq!(retry.installs.len(), 1);
        assert_eq!(retry.next["p:com.a"].attempts, 2);
        assert!(!settle(&mut have, "unknown", true, "", 4));
    }

    #[test]
    fn a_profile_no_one_wants_any_more_is_removed_unless_kept_or_wanted_elsewhere() {
        let mut have = Applied::new();
        for (id, keep) in [("com.gone", false), ("com.kept", true), ("com.still", false)] {
            have.insert(profile_key(id), AppliedEntry { hash: "h".into(), state: AppliedState::Applied, uuid: format!("u-{id}"), attempts: 1, at: 1, keep, class: "profile".into(), identifier: id.into(), error: String::new(), license: String::new() });
        }
        have.insert(command_key("b", "c"), AppliedEntry { hash: "h".into(), state: AppliedState::Applied, uuid: "uc".into(), attempts: 1, at: 1, keep: false, class: "command".into(), identifier: String::new(), error: String::new(), license: String::new() });
        // com.still is wanted again under the same identifier (another blueprint's item): not removed.
        let plan = plan_classic(&[want("com.still", "h", false)], &[], &have, false, 10, 3);
        assert_eq!(plan.removals.iter().map(|r| r.identifier.as_str()).collect::<Vec<_>>(), ["com.gone"]);
        assert_eq!(plan.next["p:com.gone"].state, AppliedState::Removing);
        assert!(!plan.next.contains_key("p:com.kept"), "a kept profile is forgotten, not removed");
        assert!(!plan.next.contains_key("c:b/c"), "a command leaves nothing to take away");
        // While the removal is out it is not queued again; once answered the entry is gone.
        let mut next = plan.next.clone();
        assert!(plan_classic(&[want("com.still", "h", false)], &[], &next, false, 11, 4).removals.is_empty());
        assert!(settle(&mut next, &plan.removals[0].uuid, true, "", 12));
        assert!(!next.contains_key("p:com.gone"));
    }

    #[test]
    fn a_command_item_is_sent_once_per_change() {
        let c = |hash: &str| CommandWant { blueprint: "b".into(), item: "c".into(), request_type: "SecurityInfo".into(), params: Value::Null, hash: hash.into() };
        let first = plan_classic(&[], &[c("h1")], &Applied::new(), false, 1, 1);
        assert_eq!(first.commands.len(), 1);
        let mut have = first.next;
        assert!(plan_classic(&[], &[c("h1")], &have, false, 2, 2).commands.is_empty());
        assert!(settle(&mut have, &first.commands[0].uuid, true, "", 3));
        assert!(plan_classic(&[], &[c("h1")], &have, false, 4, 3).commands.is_empty(), "answered and unchanged: not sent again");
        assert_eq!(plan_classic(&[], &[c("h2")], &have, false, 5, 4).commands.len(), 1);
    }

    #[test]
    fn reconciling_twice_converges_to_the_same_state() {
        let set = SchemaSet::builtin();
        let rel = Catalog::default();
        let b = bp("b", 0, vec![decl("pass", PASS, json!({"x": 1})), profile("p", "com.example.p")]);
        let f = ios("17.0");
        let one = reconcile_device(&f, &[&b], &env(&set, &rel), &Applied::new(), false, 1, 1);
        let two = reconcile_device(&f, &[&b], &env(&set, &rel), &one.plan.next, false, 2, 2);
        assert_eq!(one.token, two.token);
        assert_eq!(one.manifest, two.manifest);
        assert!(two.plan.installs.is_empty() && two.plan.removals.is_empty());
        assert_eq!(one.plan.installs.len(), 1);
        let b2 = bp("b", 0, vec![decl("pass", PASS, json!({"x": 2})), profile("p", "com.example.p")]);
        assert_ne!(reconcile_device(&f, &[&b2], &env(&set, &rel), &one.plan.next, false, 3, 3).token, one.token);
    }

    #[test]
    fn deterministic_uuids_look_like_uuids() {
        let u = deterministic_uuid("x");
        assert_eq!(u, deterministic_uuid("x"));
        assert_ne!(u, deterministic_uuid("y"));
        assert_eq!(u.len(), 36);
        assert_eq!(u.as_bytes()[14], b'5');
        assert!(u.starts_with(RECONCILE_UUID_PREFIX));
        assert!(u.chars().all(|c| c == '-' || c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));
    }

    fn app_item(id: &str, adam: &str, bundle: &str) -> Item {
        Item { id: id.into(), name: String::new(), spec: ItemSpec::App { adam_id: adam.into(), token: String::new(), bundle_id: bundle.into(), configuration: Value::Null, attributes: Value::Null, remove_on_unenroll: false, prevent_backup: false } }
    }

    #[test]
    fn an_app_waits_for_its_license_is_installed_once_and_removed_with_its_item() {
        let set = SchemaSet::builtin();
        let rel = Catalog::default();
        let b = bp("b", 0, vec![app_item("a1", "361309726", "com.example.app")]);
        let mut f = ios("17.0");
        let one = reconcile_device(&f, &[&b], &env(&set, &rel), &Applied::new(), false, 1, 1);
        assert!(one.plan.app_installs.is_empty(), "no license, nothing sent");
        assert_eq!(one.computed.outcomes[0].note, "waiting for Apple to assign the license");
        assert_eq!(one.computed.outcomes[0].state, OutcomeState::Applies);
        assert!(one.plan.next.is_empty(), "and nothing recorded as sent");
        assert_eq!(one.computed.apps.len(), 1, "the license is still wanted");

        f.licensed.insert("361309726".into());
        let two = reconcile_device(&f, &[&b], &env(&set, &rel), &one.plan.next, false, 2, 2);
        assert_eq!(two.plan.app_installs.len(), 1);
        let send = &two.plan.app_installs[0];
        assert!(send.uuid.starts_with(RECONCILE_UUID_PREFIX));
        let built = send.command.build().unwrap();
        assert_eq!(built.request_type, "InstallApplication");
        assert_eq!(built.body["iTunesStoreID"], Plist::Integer(361309726));
        assert_eq!(built.body["Options"].as_dict().unwrap()["PurchaseMethod"], Plist::Integer(1), "the organization's license, not the person's Apple Account");

        let three = reconcile_device(&f, &[&b], &env(&set, &rel), &two.plan.next, false, 3, 3);
        assert!(three.plan.app_installs.is_empty(), "asked once");
        let mut have = three.plan.next.clone();
        assert_eq!(have["a:b/a1"].state, AppliedState::Pending);
        assert!(settle(&mut have, &send.uuid, true, "", 4));
        assert_eq!(have["a:b/a1"].state, AppliedState::Applied);

        // The item goes: the app is removed, and its license named for taking back.
        let gone = reconcile_device(&f, &[], &env(&set, &rel), &have, false, 5, 4);
        assert_eq!(gone.plan.app_removals.len(), 1);
        assert_eq!((gone.plan.app_removals[0].bundle_id.as_str(), gone.plan.app_removals[0].adam_id.as_str()), ("com.example.app", "361309726"));
        assert_eq!(gone.plan.next["a:b/a1"].state, AppliedState::Removing);
        let again = reconcile_device(&f, &[], &env(&set, &rel), &gone.plan.next, false, 6, 5);
        assert!(again.plan.app_removals.is_empty(), "removed once");
        let mut after = again.plan.next.clone();
        assert!(settle(&mut after, &gone.plan.app_removals[0].uuid, true, "", 7));
        assert!(after.is_empty(), "nothing is left to remember");

        // Another item that wants the same app keeps it.
        let other = bp("c", 0, vec![app_item("x", "361309726", "com.example.app")]);
        let kept = reconcile_device(&f, &[&other], &env(&set, &rel), &have, false, 8, 6);
        assert!(kept.plan.app_removals.is_empty(), "wanted elsewhere");
        // keep_on_leave leaves it installed.
        let mut keeper = bp("b", 0, vec![app_item("a1", "361309726", "com.example.app")]);
        keeper.keep_on_leave = true;
        let installed = reconcile_device(&f, &[&keeper], &env(&set, &rel), &Applied::new(), false, 9, 7);
        let left = reconcile_device(&f, &[], &env(&set, &rel), &installed.plan.next, false, 10, 8);
        assert!(left.plan.app_removals.is_empty());
    }

    #[test]
    fn an_app_needs_a_serial_number_and_not_a_user_enrollment() {
        let set = SchemaSet::builtin();
        let rel = Catalog::default();
        let b = bp("b", 0, vec![app_item("a1", "1", "com.x")]);
        let mut no_serial = ios("17.0");
        no_serial.serial_number = None;
        let r = reconcile_device(&no_serial, &[&b], &env(&set, &rel), &Applied::new(), false, 1, 1);
        assert_eq!(r.computed.outcomes[0].state, OutcomeState::NotApplicable);
        assert!(r.computed.outcomes[0].note.contains("serial number"));
        assert!(r.computed.apps.is_empty());
        let ue = DeviceFacts { kind: EnrollmentKind::UserEnrollmentDevice, ..ios("17.0") };
        let r = reconcile_device(&ue, &[&b], &env(&set, &rel), &Applied::new(), false, 1, 1);
        assert!(r.computed.outcomes[0].note.contains("User Enrollment"));
        let problems = bp("b", 0, vec![app_item("a1", "not a number", "com x")]).problems(&set);
        assert_eq!(problems.len(), 2, "{problems:?}");
    }
}
