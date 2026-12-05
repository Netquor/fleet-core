//! Declarative device management (DDM), the device side of the protocol, as pure rules: what a declaration is, how its
//! token and the declarations token are computed, what the server answers to `tokens`, `declaration-items` and
//! `declaration/<type>/<id>`, and how a device's status report is read.
//!
//! The protocol, in short: the server queues a `DeclarativeManagement` command (no data); the device answers it by
//! asking for `tokens`; if the declarations token changed it asks for `declaration-items` and fetches each declaration
//! whose server token it does not have; it reports the status of what it processed to `status`.

use crate::platform::{canonical_json, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeclKind {
    Configuration,
    Activation,
    Asset,
    Management,
}

impl DeclKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::Activation => "activation",
            Self::Asset => "asset",
            Self::Management => "management",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "configuration" => Self::Configuration,
            "activation" => Self::Activation,
            "asset" => Self::Asset,
            "management" => Self::Management,
            _ => return None,
        })
    }
}

/// One declaration for one device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Declaration {
    pub kind: DeclKind,
    /// `com.apple.configuration.passcode.settings`
    #[serde(rename = "type")]
    pub ty: String,
    pub identifier: String,
    pub payload: Value,
}

impl Declaration {
    /// The declaration's `ServerToken`: it changes when, and only when, the declaration's content does.
    pub fn token(&self) -> String {
        let text = format!("{}\0{}\0{}\0{}", self.kind.as_str(), self.ty, self.identifier, canonical_json(&self.payload));
        sha256_hex(text.as_bytes(), 16)
    }

    /// The declaration as the device receives it: `Type`, `Identifier`, `ServerToken` and `Payload`.
    pub fn wire(&self) -> Value {
        json!({ "Type": self.ty, "Identifier": self.identifier, "ServerToken": self.token(), "Payload": self.payload })
    }
}

/// One line of a device's manifest: what `declaration-items` lists.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ManifestItem {
    #[serde(rename = "k")]
    pub kind: DeclKind,
    #[serde(rename = "i")]
    pub identifier: String,
    /// The declaration's server token; the body is stored under it.
    #[serde(rename = "t")]
    pub token: String,
}

/// The manifest of a set of declarations, in a fixed order (kind, then identifier).
pub fn manifest(decls: &[Declaration]) -> Vec<ManifestItem> {
    let mut m: Vec<ManifestItem> = decls.iter().map(|d| ManifestItem { kind: d.kind, identifier: d.identifier.clone(), token: d.token() }).collect();
    m.sort();
    m
}

/// The `DeclarationsToken` of a manifest: it changes when any declaration is added, removed or changed.
pub fn declarations_token(items: &[ManifestItem]) -> String {
    let mut lines: Vec<String> = items.iter().map(|i| format!("{}/{}/{}", i.kind.as_str(), i.identifier, i.token)).collect();
    lines.sort();
    let mut text = String::new();
    for l in lines {
        text.push_str(&l);
        text.push('\n');
    }
    sha256_hex(text.as_bytes(), 16)
}

/// The token of a device that has no declarations.
pub fn empty_token() -> String {
    declarations_token(&[])
}

/// The answer to `tokens`: `SyncTokens` with the declarations token and when it last changed (RFC 3339, UTC).
pub fn tokens_wire(token: &str, at_unix: i64) -> Value {
    let ts = time::OffsetDateTime::from_unix_timestamp(at_unix)
        .ok()
        .and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".into());
    json!({ "SyncTokens": { "DeclarationsToken": token, "Timestamp": ts } })
}

/// The answer to `declaration-items`: every declaration of the device by kind, with its server token.
pub fn items_wire(items: &[ManifestItem], token: &str) -> Value {
    let mut groups: BTreeMap<DeclKind, Vec<Value>> = BTreeMap::new();
    for i in items {
        groups.entry(i.kind).or_default().push(json!({ "Identifier": i.identifier, "ServerToken": i.token }));
    }
    let mut take = |k: DeclKind| Value::Array(groups.remove(&k).unwrap_or_default());
    json!({
        "Declarations": {
            "Activations": take(DeclKind::Activation),
            "Assets": take(DeclKind::Asset),
            "Configurations": take(DeclKind::Configuration),
            "Management": take(DeclKind::Management),
        },
        "DeclarationsToken": token,
    })
}

/// What a device asks of the server in a `DeclarativeManagement` check-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    Tokens,
    DeclarationItems,
    /// `declaration/<kind>/<identifier>`
    Declaration { kind: DeclKind, identifier: String },
    Status,
}

impl Endpoint {
    pub fn parse(endpoint: &str) -> Result<Self, String> {
        match endpoint {
            "tokens" => Ok(Self::Tokens),
            "declaration-items" => Ok(Self::DeclarationItems),
            "status" => Ok(Self::Status),
            other => {
                let rest = other.strip_prefix("declaration/").ok_or_else(|| format!("unknown declarative management endpoint {other:?}"))?;
                let (kind, identifier) = rest.split_once('/').ok_or_else(|| format!("malformed declaration endpoint {other:?}"))?;
                let kind = DeclKind::parse(kind).ok_or_else(|| format!("unknown declaration kind {kind:?}"))?;
                if identifier.is_empty() {
                    return Err(format!("malformed declaration endpoint {other:?}"));
                }
                Ok(Self::Declaration { kind, identifier: identifier.to_owned() })
            }
        }
    }
}

/// Whether a declaration is valid, as the device says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Validity {
    Valid,
    Invalid,
    Unknown,
}

impl Validity {
    fn parse(s: &str) -> Self {
        match s {
            "valid" => Self::Valid,
            "invalid" => Self::Invalid,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reason {
    pub code: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
}

/// A device's report on one declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclarationStatus {
    pub identifier: String,
    #[serde(rename = "t")]
    pub server_token: String,
    #[serde(rename = "a")]
    pub active: bool,
    #[serde(rename = "v")]
    pub valid: Validity,
    #[serde(rename = "r", default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<Reason>,
}

/// A status report from a device, parsed.
#[derive(Debug, Clone, PartialEq)]
pub struct StatusReport {
    /// Status item name to value, as reported.
    pub items: BTreeMap<String, Value>,
    pub errors: Vec<(String, Vec<Reason>)>,
    pub full_report: bool,
}

fn reasons_of(v: Option<&Value>) -> Vec<Reason> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|r| Reason {
                    code: r.get("Code").or_else(|| r.get("code")).and_then(Value::as_str).unwrap_or_default().to_owned(),
                    description: r.get("Description").or_else(|| r.get("description")).and_then(Value::as_str).unwrap_or_default().to_owned(),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The largest status report accepted. A real one is a few kilobytes.
pub const MAX_REPORT_BYTES: usize = 1 << 20;

impl StatusReport {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() > MAX_REPORT_BYTES {
            return Err("the status report is too large".into());
        }
        let v: Value = serde_json::from_slice(data).map_err(|e| format!("status report: {e}"))?;
        let obj = v.as_object().ok_or("status report: not a JSON object")?;
        let items = obj.get("StatusItems").and_then(Value::as_object).map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect()).unwrap_or_default();
        let errors = obj
            .get("Errors")
            .and_then(Value::as_array)
            .map(|a| a.iter().map(|e| (e.get("StatusItem").and_then(Value::as_str).unwrap_or_default().to_owned(), reasons_of(e.get("Reasons")))).collect())
            .unwrap_or_default();
        Ok(Self { items, errors, full_report: obj.get("FullReport").and_then(Value::as_bool).unwrap_or(false) })
    }

    /// The declarations the `management.declarations` item reports (activations, configurations, assets, management).
    pub fn declarations(&self) -> Vec<DeclarationStatus> {
        let Some(m) = self.items.get("management.declarations").and_then(Value::as_object) else { return Vec::new() };
        let mut out = Vec::new();
        for list in ["activations", "configurations", "assets", "management"] {
            for d in m.get(list).and_then(Value::as_array).into_iter().flatten() {
                let Some(identifier) = d.get("identifier").and_then(Value::as_str) else { continue };
                out.push(DeclarationStatus {
                    identifier: identifier.to_owned(),
                    server_token: d.get("server-token").and_then(Value::as_str).unwrap_or_default().to_owned(),
                    active: d.get("active").and_then(Value::as_bool).unwrap_or(false),
                    valid: Validity::parse(d.get("valid").and_then(Value::as_str).unwrap_or_default()),
                    reasons: reasons_of(d.get("reasons")),
                });
            }
        }
        out
    }

    /// A status item that is a string, such as `device.operating-system.version`.
    pub fn string_item(&self, name: &str) -> Option<&str> {
        self.items.get(name)?.as_str().filter(|s| !s.is_empty())
    }
}

/// Reasons as one line for a person.
pub fn reason_text(rs: &[Reason]) -> String {
    rs.iter().map(|r| if r.description.is_empty() { r.code.clone() } else { format!("{}: {}", r.code, r.description) }).collect::<Vec<_>>().join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(kind: DeclKind, id: &str, payload: Value) -> Declaration {
        Declaration { kind, ty: "com.apple.configuration.x".into(), identifier: id.into(), payload }
    }

    #[test]
    fn a_declarations_token_follows_its_content_and_nothing_else() {
        let a = d(DeclKind::Configuration, "fc.a", json!({"x": 1, "y": {"b": 2, "a": 1}}));
        let same = d(DeclKind::Configuration, "fc.a", serde_json::from_str(r#"{"y":{"a":1,"b":2},"x":1}"#).unwrap());
        assert_eq!(a.token(), same.token(), "key order is not content");
        assert_eq!(a.token().len(), 32);
        for other in [
            d(DeclKind::Configuration, "fc.a", json!({"x": 2, "y": {"b": 2, "a": 1}})),
            d(DeclKind::Configuration, "fc.b", json!({"x": 1, "y": {"b": 2, "a": 1}})),
            d(DeclKind::Management, "fc.a", json!({"x": 1, "y": {"b": 2, "a": 1}})),
            Declaration { ty: "com.apple.configuration.z".into(), ..a.clone() },
        ] {
            assert_ne!(a.token(), other.token());
        }
    }

    #[test]
    fn the_declarations_token_ignores_order_and_changes_with_any_member() {
        let one = d(DeclKind::Configuration, "fc.a", json!({"x": 1}));
        let two = d(DeclKind::Activation, "fc.a.act", json!({"c": ["fc.a"]}));
        let t1 = declarations_token(&manifest(&[one.clone(), two.clone()]));
        let t2 = declarations_token(&manifest(&[two.clone(), one.clone()]));
        assert_eq!(t1, t2);
        assert_ne!(t1, declarations_token(&manifest(std::slice::from_ref(&one))));
        assert_ne!(t1, declarations_token(&manifest(&[one, d(DeclKind::Activation, "fc.a.act", json!({"c": ["fc.b"]}))])));
        assert_eq!(empty_token(), declarations_token(&[]));
        assert_ne!(empty_token(), t1);
    }

    #[test]
    fn the_wire_forms_are_what_the_protocol_names() {
        let c = d(DeclKind::Configuration, "fc.a", json!({"x": 1}));
        let act = d(DeclKind::Activation, "fc.a.act", json!({"StandardConfigurations": ["fc.a"]}));
        let m = manifest(&[act.clone(), c.clone()]);
        let tok = declarations_token(&m);
        let items = items_wire(&m, &tok);
        assert_eq!(items["DeclarationsToken"], json!(tok));
        assert_eq!(items["Declarations"]["Configurations"], json!([{"Identifier": "fc.a", "ServerToken": c.token()}]));
        assert_eq!(items["Declarations"]["Activations"], json!([{"Identifier": "fc.a.act", "ServerToken": act.token()}]));
        assert_eq!(items["Declarations"]["Assets"], json!([]));
        assert_eq!(items["Declarations"]["Management"], json!([]));
        let w = c.wire();
        assert_eq!((w["Type"].as_str(), w["Identifier"].as_str(), w["ServerToken"].as_str()), (Some("com.apple.configuration.x"), Some("fc.a"), Some(c.token().as_str())));
        assert_eq!(w["Payload"], json!({"x": 1}));
        let t = tokens_wire(&tok, 1_760_461_200);
        assert_eq!(t["SyncTokens"]["DeclarationsToken"], json!(tok));
        assert_eq!(t["SyncTokens"]["Timestamp"], json!("2025-10-14T17:00:00Z"));
    }

    #[test]
    fn endpoints_are_parsed_and_refused_with_a_reason() {
        assert_eq!(Endpoint::parse("tokens"), Ok(Endpoint::Tokens));
        assert_eq!(Endpoint::parse("status"), Ok(Endpoint::Status));
        assert_eq!(Endpoint::parse("declaration-items"), Ok(Endpoint::DeclarationItems));
        assert_eq!(Endpoint::parse("declaration/configuration/fc.a.b"), Ok(Endpoint::Declaration { kind: DeclKind::Configuration, identifier: "fc.a.b".into() }));
        assert_eq!(Endpoint::parse("declaration/asset/x/y"), Ok(Endpoint::Declaration { kind: DeclKind::Asset, identifier: "x/y".into() }));
        for bad in ["", "declaration", "declaration/configuration", "declaration/configuration/", "declaration/other/x", "declarations", "Tokens"] {
            assert!(Endpoint::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_status_report_is_read_the_way_devices_send_it() {
        let body = br#"{"StatusItems":{
            "device.operating-system.version":"15.1",
            "management.declarations":{
              "configurations":[{"identifier":"fc.a","server-token":"T1","active":true,"valid":"valid"},
                                {"identifier":"fc.b","server-token":"T2","active":false,"valid":"invalid","reasons":[{"Code":"Error.ConfigurationCannotBeApplied","Description":"no"}]}],
              "activations":[{"identifier":"fc.a.act","server-token":"T3","active":true,"valid":"valid"}],
              "assets":[],"management":[{"identifier":"fc.m","server-token":"T4","active":true,"valid":"unknown"}]}},
            "Errors":[{"StatusItem":"device.power.battery","Reasons":[{"Code":"Error.NotSupported"}]}],"FullReport":true}"#;
        let r = StatusReport::parse(body).unwrap();
        assert!(r.full_report);
        assert_eq!(r.string_item("device.operating-system.version"), Some("15.1"));
        assert_eq!(r.string_item("management.declarations"), None);
        let ds = r.declarations();
        assert_eq!(ds.len(), 4);
        let b = ds.iter().find(|d| d.identifier == "fc.b").unwrap();
        assert_eq!((b.valid, b.active, b.server_token.as_str()), (Validity::Invalid, false, "T2"));
        assert_eq!(reason_text(&b.reasons), "Error.ConfigurationCannotBeApplied: no");
        assert_eq!(ds.iter().find(|d| d.identifier == "fc.m").unwrap().valid, Validity::Unknown);
        assert_eq!(r.errors, vec![("device.power.battery".to_string(), vec![Reason { code: "Error.NotSupported".into(), description: String::new() }])]);
    }

    #[test]
    fn a_report_that_is_not_json_or_too_large_is_refused() {
        assert!(StatusReport::parse(b"nope").is_err());
        assert!(StatusReport::parse(b"[]").is_err());
        assert!(StatusReport::parse(&vec![b' '; MAX_REPORT_BYTES + 1]).is_err());
        let empty = StatusReport::parse(b"{}").unwrap();
        assert!(empty.declarations().is_empty() && !empty.full_report);
    }
}
