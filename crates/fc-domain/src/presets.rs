//! The Platform SSO presets a `platform_sso` blueprint item may name.
//!
//! A preset is a single sign-on extension for macOS with a fixed set of settings; the item's `parameters` supplies them.
//! Each preset's schema says which parameters it takes, and every one of them is a required string: a preset with a
//! missing setting is a profile that does not work, so it is refused rather than installed half-configured.

/// One preset: the extension it configures, and the settings it needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Preset {
    /// The name an item's `preset` uses.
    pub name: &'static str,
    pub title: &'static str,
    pub note: &'static str,
    /// `(parameter, what it is)`, in a fixed order.
    pub parameters: &'static [(&'static str, &'static str)],
}

/// Every preset, by name.
pub const PRESETS: &[Preset] = &[
    Preset {
        name: "entra",
        title: "Microsoft Entra ID",
        note: "The Microsoft Enterprise SSO plug-in, configured with the tenant and the application registered for it. The Company Portal app is installed first.",
        parameters: &[
            ("tenant_id", "The directory (tenant) id the devices sign in to."),
            ("client_id", "The application (client) id registered for the single sign-on extension."),
        ],
    },
    Preset {
        name: "google",
        title: "Google Workspace",
        note: "The Google single sign-on extension, configured with the organization's domain. Google Workspace is the identity provider.",
        parameters: &[("domain", "The organization's primary domain, such as example.com.")],
    },
    Preset {
        name: "okta",
        title: "Okta",
        note: "The Okta Verify single sign-on extension, configured with the organization's Okta domain. Okta Verify is installed first.",
        parameters: &[("domain", "The organization's Okta domain, such as example.okta.com.")],
    },
    Preset {
        name: "ping",
        title: "PingFederate",
        note: "The PingFederate single sign-on extension, configured with the issuer of the organization's identity provider.",
        parameters: &[("issuer", "The issuer URL of the PingFederate server, such as https://sso.example.com.")],
    },
];

/// The presets, in name order.
pub fn all() -> Vec<&'static Preset> {
    let mut out: Vec<&Preset> = PRESETS.iter().collect();
    out.sort_by_key(|p| p.name);
    out
}

impl Preset {
    pub fn find(name: &str) -> Option<&'static Preset> {
        PRESETS.iter().find(|p| p.name == name)
    }

    /// The preset's parameters as a JSON Schema: an object whose every property is a required, non-empty string.
    pub fn schema(&self) -> serde_json::Value {
        let mut properties = serde_json::Map::new();
        let mut required = Vec::new();
        for (key, description) in self.parameters {
            properties.insert((*key).to_owned(), serde_json::json!({ "type": "string", "minLength": 1, "description": description }));
            required.push(serde_json::Value::String((*key).to_owned()));
        }
        serde_json::json!({ "type": "object", "properties": properties, "required": required, "additionalProperties": false })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_preset_is_sorted_named_and_fully_required() {
        let all = all();
        assert!(all.len() >= 2);
        let names: Vec<&str> = all.iter().map(|p| p.name).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted);
        for p in all {
            assert!(!p.title.is_empty() && !p.note.is_empty(), "{}", p.name);
            let schema = p.schema();
            assert_eq!(schema["type"], "object");
            let props = schema["properties"].as_object().unwrap();
            let required: Vec<String> = schema["required"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_owned()).collect();
            let mut keys: Vec<String> = props.keys().cloned().collect();
            let mut req = required.clone();
            keys.sort();
            req.sort();
            assert_eq!(keys, req);
            for prop in props.values() {
                assert_eq!(prop["type"], "string");
            }
            assert!(Preset::find(p.name).is_some());
        }
        assert!(Preset::find("nope").is_none());
    }
}
