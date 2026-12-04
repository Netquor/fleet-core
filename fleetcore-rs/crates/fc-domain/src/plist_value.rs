//! A property list as a plain tree. `fc-apple` converts between this and Apple's XML and binary plists; the rules that
//! work on a configuration profile (leaving out what a platform does not understand) work on this and so need no plist
//! library. `Data` holds base64 text and `Date` holds the ISO 8601 text, exactly as the codec read them.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", content = "v", rename_all = "snake_case")]
pub enum Value {
    Dict(BTreeMap<String, Value>),
    Array(Vec<Value>),
    String(String),
    Integer(i64),
    Real(f64),
    Bool(bool),
    Data(String),
    Date(String),
}

impl Value {
    pub fn as_dict(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Self::Dict(d) => Some(d),
            _ => None,
        }
    }

    pub fn as_dict_mut(&mut self) -> Option<&mut BTreeMap<String, Value>> {
        match self {
            Self::Dict(d) => Some(d),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    /// `dict[key]` as text, when this is a dictionary and the entry a string.
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.as_dict()?.get(key)?.as_str()
    }

    /// A plain JSON value as a property list. `null` has no plist form and is left out of dictionaries (an array
    /// entry that is `null` becomes an empty string).
    pub fn from_json(j: &serde_json::Value) -> Value {
        use serde_json::Value as J;
        match j {
            J::Null => Value::String(String::new()),
            J::Bool(b) => Value::Bool(*b),
            J::Number(n) => match n.as_i64() {
                Some(i) => Value::Integer(i),
                None => Value::Real(n.as_f64().unwrap_or_default()),
            },
            J::String(s) => Value::String(s.clone()),
            J::Array(a) => Value::Array(a.iter().map(Value::from_json).collect()),
            J::Object(o) => Value::Dict(o.iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k.clone(), Value::from_json(v))).collect()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn json_becomes_a_plist_tree() {
        let v = Value::from_json(&json!({"a": 1, "b": [true, 2.5, "s", null], "c": {"d": null}}));
        let d = v.as_dict().unwrap();
        assert_eq!(d["a"], Value::Integer(1));
        assert_eq!(d["b"], Value::Array(vec![Value::Bool(true), Value::Real(2.5), Value::String("s".into()), Value::String(String::new())]));
        assert_eq!(d["c"], Value::Dict(BTreeMap::new()));
    }

    #[test]
    fn it_round_trips_through_json() {
        let v = Value::Dict([("k".to_string(), Value::Data("AAEC".into())), ("n".to_string(), Value::Integer(-3))].into_iter().collect());
        let s = serde_json::to_string(&v).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&s).unwrap(), v);
        assert_eq!(v.get_str("k"), None);
    }
}
