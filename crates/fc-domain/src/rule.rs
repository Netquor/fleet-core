//! Scope rules: one JSON grammar for a blueprint's scope, a group's rule and a device query.
//!
//! A rule is exactly one of `all` (a list of rules, every one true), `any` (a list, one true), `not` (a rule, false),
//! or a field test (`field`, `op`, `value`). `{}` matches every device. The grammar is checked at write time, so a rule
//! fleetcore cannot judge is refused then rather than silently matching nobody.
//!
//! A rule is judged from what fleetcore knows about a device itself (its platform, model, serial number, name, kind of
//! enrollment, OS version) and its group memberships. It does not judge a product's inventory (tags, Apple Business
//! names, user names): fleetcore does not own it, so a rule that names it is refused.

use serde_json::Value;
use std::fmt;

/// How deeply rules may nest. A rule that nests further is a mistake, not a query.
pub const MAX_DEPTH: usize = 8;

/// The fields a rule may test, and the fields fleetcore can judge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Platform,
    Model,
    Serial,
    Name,
    EnrollType,
    OsVersion,
    Group,
    /// Grammar only: a product's tags, which fleetcore does not own.
    Tag,
    /// Grammar only: the Apple Business device name, which fleetcore does not own.
    DepName,
    /// Grammar only: the user of a channel, which fleetcore does not own.
    User,
}

impl Field {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "platform" => Self::Platform,
            "model" => Self::Model,
            "serial" => Self::Serial,
            "name" => Self::Name,
            "enroll_type" => Self::EnrollType,
            "os_version" => Self::OsVersion,
            "group" => Self::Group,
            "tag" => Self::Tag,
            "dep_name" => Self::DepName,
            "user" => Self::User,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Platform => "platform",
            Self::Model => "model",
            Self::Serial => "serial",
            Self::Name => "name",
            Self::EnrollType => "enroll_type",
            Self::OsVersion => "os_version",
            Self::Group => "group",
            Self::Tag => "tag",
            Self::DepName => "dep_name",
            Self::User => "user",
        }
    }

    /// Whether fleetcore holds the fact this field names. The others are grammar a product may have used; a rule that
    /// names one is refused rather than judged false forever.
    pub fn known(self) -> bool {
        !matches!(self, Self::Tag | Self::DepName | Self::User)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Eq,
    Ne,
    Prefix,
    In,
    Nin,
    Gte,
    Gt,
    Lte,
    Lt,
}

impl Op {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "eq" => Self::Eq,
            "ne" => Self::Ne,
            "prefix" => Self::Prefix,
            "in" => Self::In,
            "nin" => Self::Nin,
            "gte" => Self::Gte,
            "gt" => Self::Gt,
            "lte" => Self::Lte,
            "lt" => Self::Lt,
            _ => return None,
        })
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Eq => "eq",
            Self::Ne => "ne",
            Self::Prefix => "prefix",
            Self::In => "in",
            Self::Nin => "nin",
            Self::Gte => "gte",
            Self::Gt => "gt",
            Self::Lte => "lte",
            Self::Lt => "lt",
        }
    }
}

/// One field test. `value` is set for every op but `in`/`nin`, which use `list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldTest {
    pub field: Field,
    pub op: Op,
    pub value: String,
    pub list: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    /// `{}`: every device.
    Everyone,
    All(Vec<Rule>),
    Any(Vec<Rule>),
    Not(Box<Rule>),
    Field(FieldTest),
}

impl Rule {
    /// Parses and checks a rule; `Err` carries the sentences a person can act on. `None` and `null` are no rule.
    pub fn parse(v: &Value) -> Result<Option<Rule>, Vec<String>> {
        let mut problems = Vec::new();
        let rule = parse_rule(v, "scope", 0, &mut problems);
        if problems.is_empty() {
            Ok(rule)
        } else {
            Err(problems)
        }
    }

    /// Parses a rule from JSON text, as the management API carries it. An empty string is no rule.
    pub fn parse_json(text: &str) -> Result<Option<Rule>, Vec<String>> {
        if text.trim().is_empty() {
            return Ok(None);
        }
        let v: Value = serde_json::from_str(text).map_err(|e| vec![format!("scope: not valid JSON: {e}")])?;
        Rule::parse(&v)
    }

    /// Whether the rule matches a device. A group reference is a group id: membership is what fleetcore stores.
    pub fn matches(&self, f: &Facts<'_>) -> bool {
        match self {
            Self::Everyone => true,
            Self::All(rs) => rs.iter().all(|r| r.matches(f)),
            Self::Any(rs) => rs.iter().any(|r| r.matches(f)),
            Self::Not(r) => !r.matches(f),
            Self::Field(t) => t.matches(f),
        }
    }
}

impl FieldTest {
    fn matches(&self, f: &Facts<'_>) -> bool {
        let have = match self.field {
            Field::Platform => f.platform.unwrap_or_default(),
            Field::Model => f.model.unwrap_or_default(),
            Field::Serial => f.serial.unwrap_or_default(),
            Field::Name => f.name.unwrap_or_default(),
            Field::EnrollType => f.enroll_type,
            Field::OsVersion => f.os_version.unwrap_or_default(),
            Field::Group => {
                let has = self.list.iter().any(|g| f.groups.iter().any(|m| m == g)) || f.groups.iter().any(|m| m == &self.value);
                return self.negate(has);
            }
            Field::Tag | Field::DepName | Field::User => return false,
        };
        if self.field == Field::OsVersion {
            let c = compare_versions(have, &self.value);
            return match self.op {
                Op::Eq => c == 0,
                Op::Ne => c != 0,
                Op::Gte => c >= 0,
                Op::Gt => c > 0,
                Op::Lte => c <= 0,
                Op::Lt => c < 0,
                _ => false,
            };
        }
        let has = match self.op {
            Op::Eq => have == self.value,
            Op::Ne => have != self.value,
            Op::Prefix => have.starts_with(&self.value),
            Op::In => self.list.iter().any(|x| x == have),
            Op::Nin => !self.list.iter().any(|x| x == have),
            _ => false,
        };
        has
    }

    /// `ne` and `nin` negate the whole test; `eq` and `in` mean "has it".
    fn negate(&self, has: bool) -> bool {
        match self.op {
            Op::Ne | Op::Nin => !has,
            Op::Eq | Op::In => has,
            _ => false,
        }
    }
}

/// What a rule is judged from: facts about one device channel that fleetcore holds.
#[derive(Debug, Clone, Copy)]
pub struct Facts<'a> {
    pub platform: Option<&'a str>,
    pub model: Option<&'a str>,
    pub serial: Option<&'a str>,
    pub name: Option<&'a str>,
    /// `fc_domain::EnrollmentKind::as_str`.
    pub enroll_type: &'a str,
    pub os_version: Option<&'a str>,
    /// The ids of the groups the device is in.
    pub groups: &'a [String],
}

/// A version such as `15.1.2` as numbers, compared part by part (missing parts are zero). Anything that is not a
/// version sorts as 0.0.0, which is what a rule can only name after the write-time check.
fn compare_versions(a: &str, b: &str) -> i32 {
    let parts = |s: &str| -> Vec<i64> { s.split('.').map(|p| p.parse::<i64>().unwrap_or(0)).collect() };
    let (x, y) = (parts(a), parts(b));
    for i in 0..x.len().max(y.len()).max(3) {
        let d = x.get(i).copied().unwrap_or(0) - y.get(i).copied().unwrap_or(0);
        if d != 0 {
            return if d < 0 { -1 } else { 1 };
        }
    }
    0
}

fn is_version(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    (1..=3).contains(&parts.len()) && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn parse_rule(v: &Value, path: &str, depth: usize, problems: &mut Vec<String>) -> Option<Rule> {
    let Some(obj) = v.as_object() else {
        problems.push(format!("{path}: a rule is an object"));
        return None;
    };
    if depth > MAX_DEPTH {
        problems.push(format!("{path}: nested more than {MAX_DEPTH} levels deep"));
        return None;
    }
    let present: Vec<&str> = ["all", "any", "not", "field"].into_iter().filter(|k| obj.contains_key(*k)).collect();
    if present.is_empty() {
        if obj.is_empty() {
            return Some(Rule::Everyone);
        }
        problems.push(format!("{path}: a rule is one of all, any, not or a field test"));
        return None;
    }
    if present.len() > 1 {
        problems.push(format!("{path}: a rule is one of all, any, not or a field test"));
        return None;
    }
    match present[0] {
        "all" | "any" => {
            let key = present[0];
            let Some(list) = obj.get(key).and_then(Value::as_array) else {
                problems.push(format!("{path}.{key}: a list of rules"));
                return None;
            };
            let rules: Vec<Rule> = list
                .iter()
                .enumerate()
                .filter_map(|(i, c)| parse_rule(c, &format!("{path}.{key}[{i}]"), depth + 1, problems))
                .collect();
            Some(if key == "all" { Rule::All(rules) } else { Rule::Any(rules) })
        }
        "not" => parse_rule(obj.get("not").unwrap_or(&Value::Null), &format!("{path}.not"), depth + 1, problems).map(|r| Rule::Not(Box::new(r))),
        _ => parse_field(obj, path, problems).map(Rule::Field),
    }
}

fn parse_field(obj: &serde_json::Map<String, Value>, path: &str, problems: &mut Vec<String>) -> Option<FieldTest> {
    let field_name = obj.get("field").and_then(Value::as_str).unwrap_or_default();
    let Some(field) = Field::parse(field_name) else {
        problems.push(format!("{path}: unknown field {field_name:?}"));
        return None;
    };
    if !field.known() {
        problems.push(format!("{path}: fleetcore has no {} to judge a rule by; its product owns it", field.as_str()));
        return None;
    }
    let op_name = obj.get("op").and_then(Value::as_str).unwrap_or_default();
    let Some(op) = Op::parse(op_name) else {
        problems.push(format!("{path}: {} does not support {op_name:?}", field.as_str()));
        return None;
    };
    let allowed = match field {
        Field::OsVersion => matches!(op, Op::Eq | Op::Ne | Op::Gte | Op::Gt | Op::Lte | Op::Lt),
        Field::Group => matches!(op, Op::Eq | Op::Ne | Op::In | Op::Nin),
        _ => matches!(op, Op::Eq | Op::Ne | Op::Prefix | Op::In | Op::Nin),
    };
    if !allowed {
        problems.push(format!("{path}: {} does not support {:?}", field.as_str(), op.as_str()));
        return None;
    }
    let value = obj.get("value");
    if matches!(op, Op::In | Op::Nin) {
        let Some(list) = value.and_then(Value::as_array) else {
            problems.push(format!("{path}: {} {} needs a list of strings", field.as_str(), op.as_str()));
            return None;
        };
        let mut out = Vec::with_capacity(list.len());
        for x in list {
            let Some(s) = x.as_str() else {
                problems.push(format!("{path}: {} {} needs a list of strings", field.as_str(), op.as_str()));
                return None;
            };
            if field == Field::OsVersion && !is_version(s) {
                problems.push(format!("{path}: {s:?} is not a version (like 14.2 or 15.0.1)"));
                return None;
            }
            out.push(s.to_owned());
        }
        return Some(FieldTest { field, op, value: String::new(), list: out });
    }
    let Some(s) = value.and_then(Value::as_str) else {
        problems.push(format!("{path}: {} {} needs a string", field.as_str(), op.as_str()));
        return None;
    };
    if field == Field::OsVersion && !is_version(s) && s != "latest" && s != "latest-in-major" {
        problems.push(format!("{path}: {s:?} is not a version (like 14.2 or 15.0.1)"));
        return None;
    }
    Some(FieldTest { field, op, value: s.to_owned(), list: Vec::new() })
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Everyone => f.write_str("every device"),
            Self::All(rs) => write!(f, "all of [{}]", rs.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")),
            Self::Any(rs) => write!(f, "any of [{}]", rs.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")),
            Self::Not(r) => write!(f, "not ({r})"),
            Self::Field(t) if matches!(t.op, Op::In | Op::Nin) => write!(f, "{} {} [{}]", t.field.as_str(), t.op.as_str(), t.list.join(", ")),
            Self::Field(t) => write!(f, "{} {} {:?}", t.field.as_str(), t.op.as_str(), t.value),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn facts<'a>(groups: &'a [String]) -> Facts<'a> {
        Facts { platform: Some("macOS"), model: Some("Mac14,3"), serial: Some("C02X"), name: Some("Desk"), enroll_type: "device", os_version: Some("15.1.2"), groups }
    }

    #[test]
    fn an_empty_rule_matches_everyone() {
        assert_eq!(Rule::parse(&json!({})).unwrap(), Some(Rule::Everyone));
        assert_eq!(Rule::parse_json("").unwrap(), None);
        assert!(Rule::Everyone.matches(&facts(&[])));
    }

    #[test]
    fn field_tests_compare_strings_versions_and_groups() {
        let g = vec!["pilot".to_string()];
        let f = facts(&g);
        for (rule, want) in [
            (json!({"field": "platform", "op": "eq", "value": "macOS"}), true),
            (json!({"field": "platform", "op": "ne", "value": "iOS"}), true),
            (json!({"field": "platform", "op": "in", "value": ["iOS", "macOS"]}), true),
            (json!({"field": "platform", "op": "nin", "value": ["iOS"]}), true),
            (json!({"field": "serial", "op": "prefix", "value": "C02"}), true),
            (json!({"field": "os_version", "op": "gte", "value": "15.1"}), true),
            (json!({"field": "os_version", "op": "gt", "value": "15.1.2"}), false),
            (json!({"field": "os_version", "op": "lt", "value": "16"}), true),
            (json!({"field": "group", "op": "in", "value": ["pilot"]}), true),
            (json!({"field": "group", "op": "nin", "value": ["pilot"]}), false),
            (json!({"field": "enroll_type", "op": "eq", "value": "device"}), true),
        ] {
            let r = Rule::parse(&rule).unwrap().unwrap();
            assert_eq!(r.matches(&f), want, "{rule}");
        }
        // A fact fleetcore does not hold is false, never an error.
        let empty = Facts { platform: None, model: None, serial: None, name: None, enroll_type: "device", os_version: None, groups: &[] };
        assert!(!Rule::parse(&json!({"field": "os_version", "op": "gte", "value": "1"})).unwrap().unwrap().matches(&empty));
        assert!(!Rule::parse(&json!({"field": "group", "op": "in", "value": ["pilot"]})).unwrap().unwrap().matches(&empty));
    }

    #[test]
    fn all_any_and_not_compose() {
        let f = facts(&[]);
        let r = Rule::parse(&json!({"any": [
            {"field": "platform", "op": "eq", "value": "iOS"},
            {"all": [{"field": "serial", "op": "prefix", "value": "C0"}, {"not": {"field": "model", "op": "eq", "value": "Mac14,3"}}]}
        ]})).unwrap().unwrap();
        assert!(!r.matches(&f));
        let r = Rule::parse(&json!({"all": [{"field": "platform", "op": "eq", "value": "macOS"}, {"not": {"field": "model", "op": "eq", "value": "x"}}]})).unwrap().unwrap();
        assert!(r.matches(&f));
    }

    #[test]
    fn a_rule_that_cannot_be_understood_is_refused_with_its_path() {
        let cases = [
            (json!({"field": "no_such_field", "op": "eq", "value": "x"}), "unknown field"),
            (json!({"field": "platform", "op": "gte", "value": "1"}), "does not support"),
            (json!({"field": "platform", "op": "eq", "value": 1}), "needs a string"),
            (json!({"field": "platform", "op": "in", "value": "x"}), "needs a list"),
            (json!({"field": "os_version", "op": "eq", "value": "newest"}), "not a version"),
            (json!({"field": "tag", "op": "eq", "value": "x"}), "has no tag"),
            (json!({"field": "user", "op": "eq", "value": "x"}), "has no user"),
            (json!({"all": "x"}), "a list of rules"),
            (json!({"all": [], "any": []}), "one of all"),
            (json!({"platform": "macOS"}), "one of all"),
            (json!([1]), "a rule is an object"),
        ];
        for (rule, needle) in cases {
            let e = Rule::parse(&rule).unwrap_err().join("; ");
            assert!(e.contains(needle), "{rule}: {e}");
        }
        let nested = json!({"not": {"not": {"not": {"not": {"not": {"not": {"not": {"not": {"not": {"field": "platform", "op": "eq", "value": "macOS"}}}}}}}}}});
        assert!(Rule::parse(&nested).unwrap_err().join("; ").contains("nested more than"));
    }

    #[test]
    fn the_display_is_a_sentence() {
        let r = Rule::parse(&json!({"field": "serial", "op": "in", "value": ["A", "B"]})).unwrap().unwrap();
        assert_eq!(r.to_string(), "serial in [A, B]");
    }
}
