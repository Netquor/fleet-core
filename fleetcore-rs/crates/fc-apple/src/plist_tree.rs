//! Property lists to and from the plain tree `fc-domain` works on (`fc_domain::plist_value::Value`), so the rules that adapt
//! a configuration profile need no plist library, and the one place that writes Apple's XML is here.

use crate::error::DecodeError;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use fc_domain::plist_value::Value as Tree;
use serde::Deserialize;

/// A property list (XML or binary) as a tree. Data becomes base64 text and dates their ISO 8601 text, and come back
/// the same way; a UID (which only an archive holds) is refused.
pub fn decode_tree(bytes: &[u8]) -> Result<Tree, DecodeError> {
    if bytes.is_empty() {
        return Err(DecodeError::Empty);
    }
    let v: plist::Value = plist::from_bytes(bytes)?;
    to_tree(&v).ok_or(DecodeError::MissingField("a property list without UID values"))
}

fn to_tree(v: &plist::Value) -> Option<Tree> {
    Some(match v {
        plist::Value::Dictionary(d) => Tree::Dict(d.iter().map(|(k, v)| Some((k.clone(), to_tree(v)?))).collect::<Option<_>>()?),
        plist::Value::Array(a) => Tree::Array(a.iter().map(to_tree).collect::<Option<_>>()?),
        plist::Value::String(s) => Tree::String(s.clone()),
        plist::Value::Boolean(b) => Tree::Bool(*b),
        plist::Value::Integer(i) => match i.as_signed() {
            Some(n) => Tree::Integer(n),
            None => Tree::Real(i.as_unsigned()? as f64),
        },
        plist::Value::Real(r) => Tree::Real(*r),
        plist::Value::Data(d) => Tree::Data(STANDARD.encode(d)),
        plist::Value::Date(d) => Tree::Date(d.to_xml_format()),
        _ => return None,
    })
}

fn from_tree(t: &Tree) -> Result<plist::Value, String> {
    Ok(match t {
        Tree::Dict(d) => plist::Value::Dictionary(d.iter().map(|(k, v)| Ok((k.clone(), from_tree(v)?))).collect::<Result<plist::Dictionary, String>>()?),
        Tree::Array(a) => plist::Value::Array(a.iter().map(from_tree).collect::<Result<_, _>>()?),
        Tree::String(s) => plist::Value::String(s.clone()),
        Tree::Integer(i) => plist::Value::Integer((*i).into()),
        Tree::Real(r) => plist::Value::Real(*r),
        Tree::Bool(b) => plist::Value::Boolean(*b),
        Tree::Data(s) => plist::Value::Data(STANDARD.decode(s).map_err(|e| format!("data is not base64: {e}"))?),
        Tree::Date(s) => plist::Value::Date(plist::Date::from_xml_format(s).map_err(|e| format!("{s:?} is not a date: {e}"))?),
    })
}

/// A tree as an XML property list.
pub fn encode_xml(t: &Tree) -> Result<Vec<u8>, String> {
    let v = from_tree(t)?;
    let mut out = Vec::with_capacity(1024);
    v.to_writer_xml(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

#[derive(Deserialize)]
struct ProfileListAnswer {
    #[serde(rename = "ProfileList")]
    list: Option<Vec<ProfileEntry>>,
}

#[derive(Deserialize)]
struct ProfileEntry {
    #[serde(rename = "PayloadIdentifier")]
    identifier: Option<String>,
}

/// The `PayloadIdentifier`s in a device's answer to `ProfileList`. `None` when the report is not such an answer (it has
/// no `ProfileList`), so the caller can ask this of every report that is not an Idle.
pub fn profile_list_identifiers(report: &[u8]) -> Option<Vec<String>> {
    // Cheap test first: a report that does not mention it is not one, and most are not.
    if !report.windows(11).any(|w| w == b"ProfileList") {
        return None;
    }
    let a: ProfileListAnswer = plist::from_bytes(report).ok()?;
    Some(a.list?.into_iter().filter_map(|e| e.identifier).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILE: &str = r#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>PayloadIdentifier</key><string>com.example.p</string>
  <key>PayloadVersion</key><integer>1</integer>
  <key>PayloadRemovalDisallowed</key><false/>
  <key>Ratio</key><real>0.5</real>
  <key>Blob</key><data>AAEC</data>
  <key>When</key><date>2025-10-14T17:00:00Z</date>
  <key>PayloadContent</key><array><dict><key>PayloadType</key><string>com.apple.dock</string></dict></array>
</dict></plist>"#;

    #[test]
    fn a_profile_survives_the_tree_and_back() {
        let tree = decode_tree(PROFILE.as_bytes()).unwrap();
        assert_eq!(tree.get_str("PayloadIdentifier"), Some("com.example.p"));
        let d = tree.as_dict().unwrap();
        assert_eq!(d["Blob"], Tree::Data("AAEC".into()));
        assert_eq!(d["When"], Tree::Date("2025-10-14T17:00:00Z".into()));
        assert_eq!(d["PayloadVersion"], Tree::Integer(1));
        let xml = encode_xml(&tree).unwrap();
        assert!(xml.starts_with(b"<?xml"));
        assert_eq!(decode_tree(&xml).unwrap(), tree, "what was written reads back the same");
        let direct: plist::Value = plist::from_bytes(&xml).unwrap();
        let original: plist::Value = plist::from_bytes(PROFILE.as_bytes()).unwrap();
        assert_eq!(direct, original);
    }

    #[test]
    fn binary_plists_and_bad_input() {
        let mut bin = Vec::new();
        plist::Value::Dictionary([("A".to_string(), plist::Value::Integer(7.into()))].into_iter().collect()).to_writer_binary(&mut bin).unwrap();
        assert_eq!(decode_tree(&bin).unwrap().as_dict().unwrap()["A"], Tree::Integer(7));
        assert!(decode_tree(b"").is_err());
        assert!(decode_tree(b"not a plist").is_err());
        assert!(encode_xml(&Tree::Data("***".into())).is_err());
        assert!(encode_xml(&Tree::Date("yesterday".into())).is_err());
    }

    #[test]
    fn a_profile_list_answer_gives_its_identifiers() {
        let answer = br#"<?xml version="1.0"?><plist version="1.0"><dict><key>CommandUUID</key><string>U</string><key>Status</key><string>Acknowledged</string>
            <key>ProfileList</key><array><dict><key>PayloadIdentifier</key><string>com.a</string></dict><dict><key>PayloadDisplayName</key><string>x</string></dict><dict><key>PayloadIdentifier</key><string>com.b</string></dict></array></dict></plist>"#;
        assert_eq!(profile_list_identifiers(answer), Some(vec!["com.a".to_string(), "com.b".to_string()]));
        let other = br#"<?xml version="1.0"?><plist version="1.0"><dict><key>Status</key><string>Acknowledged</string></dict></plist>"#;
        assert_eq!(profile_list_identifiers(other), None);
        let empty = br#"<?xml version="1.0"?><plist version="1.0"><dict><key>ProfileList</key><array/></dict></plist>"#;
        assert_eq!(profile_list_identifiers(empty), Some(vec![]));
    }
}
