//! Enrollment links: the rules about the parameters a code carries, the states a code is in, and the names derived
//! from the address devices use. Pure functions; the store and the edge do the rest.

use crate::DomainError;
use std::collections::BTreeMap;

/// Parameters of an enrollment link: names to text. They ride in the query of the profile's URLs, so they come back
/// on every request the device makes (and into the payload of its events as `url_params`).
pub type Params = BTreeMap<String, String>;

pub const MAX_PARAMS: usize = 16;
pub const MAX_PARAM_NAME: usize = 64;
pub const MAX_PARAM_VALUE: usize = 256;

/// A code expires after this many seconds unless the caller says otherwise.
pub const DEFAULT_LINK_TTL_SECS: u32 = 3600;
/// The longest a code may live.
pub const MAX_LINK_TTL_SECS: u32 = 30 * 86_400;
pub const DEFAULT_MAX_USES: u32 = 1;
pub const MAX_MAX_USES: u32 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkState {
    Active,
    Expired,
    UsedUp,
    Revoked,
}

impl LinkState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Expired => "expired",
            Self::UsedUp => "used_up",
            Self::Revoked => "revoked",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "active" => Self::Active,
            "expired" => Self::Expired,
            "used_up" => Self::UsedUp,
            "revoked" => Self::Revoked,
            _ => return None,
        })
    }
}

fn name_ok(n: &str) -> bool {
    !n.is_empty() && n.len() <= MAX_PARAM_NAME && n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Reads the parameters of a mint call: a JSON object (or nothing) whose values are strings, numbers or booleans.
/// Numbers and booleans are kept as the text they were written as, because a URL query has only text.
pub fn parse_params(v: &serde_json::Value) -> Result<Params, DomainError> {
    use serde_json::Value;
    let bad = |m: String| DomainError::Invalid(format!("parameters: {m}"));
    let obj = match v {
        Value::Null => return Ok(Params::new()),
        Value::Object(o) => o,
        _ => return Err(bad("use a JSON object".into())),
    };
    if obj.len() > MAX_PARAMS {
        return Err(bad(format!("at most {MAX_PARAMS} are allowed")));
    }
    let mut out = Params::new();
    for (k, v) in obj {
        if !name_ok(k) {
            return Err(bad(format!("the name {k:?} is not valid: use up to {MAX_PARAM_NAME} letters, digits, '_', '-' or '.'")));
        }
        let text = match v {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            _ => return Err(bad(format!("the value of {k} must be a string, number or boolean"))),
        };
        if text.len() > MAX_PARAM_VALUE || text.chars().any(char::is_control) {
            return Err(bad(format!("the value of {k} is longer than {MAX_PARAM_VALUE} characters or has control characters")));
        }
        out.insert(k.clone(), text);
    }
    Ok(out)
}

fn percent_encode(s: &str, out: &mut String) {
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
}

/// `url` with the parameters as a query string (`?a=1&b=two`), in name order. `url` has no query of its own.
pub fn with_query(url: &str, params: &Params) -> String {
    let mut out = url.to_owned();
    for (i, (k, v)) in params.iter().enumerate() {
        out.push(if i == 0 { '?' } else { '&' });
        percent_encode(k, &mut out);
        out.push('=');
        percent_encode(v, &mut out);
    }
    out
}

/// The host of an `http(s)://host[:port][/...]` base address, without the port.
pub fn host_of(base: &str) -> Option<&str> {
    let rest = base.strip_prefix("https://").or_else(|| base.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit('@').next()?;
    let host = if let Some(v6) = authority.strip_prefix('[') { v6.split(']').next()? } else { authority.split(':').next()? };
    (!host.is_empty()).then_some(host)
}

/// The base address devices use, as the setting is allowed to hold it: `http(s)://host[:port]` with no path, query
/// or user, and no trailing slash. Returns why not when it is something else.
pub fn check_public_url(url: &str) -> Result<(), &'static str> {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")).ok_or("start with https:// (http:// only for a trial)")?;
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', ' ']) {
        return Err("use only the scheme, host and optional port, for example https://mdm.example.com, with no path, query or trailing slash");
    }
    if host_of(url).is_none() {
        return Err("name a host");
    }
    Ok(())
}

/// The profile identifier used when `enroll.profile_identifier` is not set: the host's labels reversed, then
/// `.enroll` (`mdm.example.com` gives `com.example.mdm.enroll`). An address that is not a name is used as it is.
pub fn default_profile_identifier(public_url: &str) -> Option<String> {
    let host = host_of(public_url)?;
    let numeric = host.bytes().all(|b| b.is_ascii_digit() || b == b'.' || b == b':');
    let id = if numeric || host.contains(':') {
        format!("{}.enroll", host.replace(':', "-"))
    } else {
        let labels: Vec<&str> = host.rsplit('.').collect();
        format!("{}.enroll", labels.join("."))
    };
    Some(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn params_are_scalars_with_sane_names() {
        let p = parse_params(&json!({"team": "ops", "n": 7, "ok": true})).unwrap();
        assert_eq!(p.get("n").map(String::as_str), Some("7"));
        assert_eq!(p.get("ok").map(String::as_str), Some("true"));
        assert!(parse_params(&json!(null)).unwrap().is_empty());
        for bad in [json!([1]), json!({"a b": 1}), json!({"": 1}), json!({"a": [1]}), json!({"a": {"b": 1}}), json!({"a": null}), json!({"a": "x".repeat(257)}), json!({"a": "line\nbreak"})] {
            assert!(parse_params(&bad).is_err(), "{bad}");
        }
        let many: serde_json::Map<String, serde_json::Value> = (0..17).map(|i| (format!("k{i}"), json!(1))).collect();
        assert!(parse_params(&serde_json::Value::Object(many)).is_err());
    }

    #[test]
    fn query_strings_are_escaped_and_ordered() {
        let p = parse_params(&json!({"b": "a b&c=d", "a": "é"})).unwrap();
        assert_eq!(with_query("https://x/mdm", &p), "https://x/mdm?a=%C3%A9&b=a%20b%26c%3Dd");
        assert_eq!(with_query("https://x/mdm", &Params::new()), "https://x/mdm");
    }

    #[test]
    fn public_urls() {
        for ok in ["https://mdm.example.com", "https://mdm.example.com:8443", "http://127.0.0.1:9000"] {
            assert_eq!(check_public_url(ok), Ok(()), "{ok}");
        }
        for bad in ["mdm.example.com", "ftp://x", "https://", "https://x/", "https://x/mdm", "https://u@x", "https://x?a=1"] {
            assert!(check_public_url(bad).is_err(), "{bad}");
        }
        assert_eq!(host_of("https://mdm.example.com:8443"), Some("mdm.example.com"));
        assert_eq!(host_of("http://[::1]:9000"), Some("::1"));
    }

    #[test]
    fn the_profile_identifier_follows_the_host() {
        assert_eq!(default_profile_identifier("https://mdm.example.com:8443").as_deref(), Some("com.example.mdm.enroll"));
        assert_eq!(default_profile_identifier("http://127.0.0.1:9000").as_deref(), Some("127.0.0.1.enroll"));
        assert_eq!(default_profile_identifier("nonsense"), None);
    }

    #[test]
    fn link_states_round_trip() {
        for s in [LinkState::Active, LinkState::Expired, LinkState::UsedUp, LinkState::Revoked] {
            assert_eq!(LinkState::parse(s.as_str()), Some(s));
        }
        assert_eq!(LinkState::parse("x"), None);
    }
}
