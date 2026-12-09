//! Groups: named sets of enrollments. Membership is data: fleetcore stores it and acts on it. A group the product
//! computes is pushed in as membership changes; a dynamic group's rule is evaluated by fleetcore over the facts it
//! holds (see `rule.rs`). `kind` says who keeps the membership.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The most ids one membership call carries: one call is one transaction and one statement per step, so it is bounded.
pub const MAX_IDS_PER_CALL: usize = 50_000;
pub const MAX_NAME: usize = 200;
const MAX_ID_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupKind {
    /// Kept by hand (or by a script) through the membership calls.
    Static,
    /// Computed by a product, which pushes the membership: `external_ref` names the group there.
    Computed,
    /// Computed by fleetcore from the group's rule over the facts it holds. Membership follows the rule; a manual
    /// membership change is refused.
    Dynamic,
}

impl GroupKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Computed => "computed",
            Self::Dynamic => "dynamic",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "static" => Some(Self::Static),
            "computed" => Some(Self::Computed),
            "dynamic" => Some(Self::Dynamic),
            _ => None,
        }
    }
}

/// A group's name: 1 to 200 characters after trimming, no control characters.
pub fn check_name(name: &str) -> Result<String, String> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > MAX_NAME {
        return Err(format!("a name is 1 to {MAX_NAME} characters"));
    }
    if n.chars().any(char::is_control) {
        return Err("a name has no control characters".into());
    }
    Ok(n.to_owned())
}

/// The ids of a membership call: trimmed, each non-empty and of sensible length, duplicates folded, and in a fixed order
/// (so concurrent calls take row locks in the same order). Refuses a call that carries more than [`MAX_IDS_PER_CALL`].
pub fn check_ids(ids: &[String]) -> Result<Vec<String>, String> {
    if ids.len() > MAX_IDS_PER_CALL {
        return Err(format!("one call carries at most {MAX_IDS_PER_CALL} enrollment ids; send several calls"));
    }
    let mut set = BTreeSet::new();
    for id in ids {
        let id = id.trim();
        if id.is_empty() || id.len() > MAX_ID_LEN {
            return Err(format!("an enrollment id is 1 to {MAX_ID_LEN} characters; got {:?}", id.chars().take(40).collect::<String>()));
        }
        set.insert(id.to_owned());
    }
    Ok(set.into_iter().collect())
}

/// What a membership call asked for, after folding: an id both added and removed in one call is a mistake, not a no-op.
pub fn check_change(add: &[String], remove: &[String]) -> Result<(Vec<String>, Vec<String>), String> {
    let (add, remove) = (check_ids(add)?, check_ids(remove)?);
    if let Some(both) = add.iter().find(|a| remove.binary_search(a).is_ok()) {
        return Err(format!("{both:?} is in both the ids to add and the ids to remove"));
    }
    Ok((add, remove))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn names_are_trimmed_and_bounded() {
        assert_eq!(check_name("  Engineering ").unwrap(), "Engineering");
        assert!(check_name("   ").is_err());
        assert!(check_name(&"x".repeat(201)).is_err());
        assert!(check_name("a\nb").is_err());
        assert!(check_name(&"é".repeat(200)).is_ok(), "length counts characters, not bytes");
    }

    #[test]
    fn ids_are_folded_sorted_and_bounded() {
        assert_eq!(check_ids(&v(&["b", " a ", "b"])).unwrap(), v(&["a", "b"]));
        assert!(check_ids(&v(&["a", ""])).is_err());
        assert!(check_ids(&[String::from("x").repeat(257)]).is_err());
        assert!(check_ids(&vec!["a".to_string(); MAX_IDS_PER_CALL + 1]).is_err());
        assert_eq!(check_ids(&[]).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn a_change_may_not_add_and_remove_the_same_id() {
        assert_eq!(check_change(&v(&["a", "b"]), &v(&["c"])).unwrap(), (v(&["a", "b"]), v(&["c"])));
        assert!(check_change(&v(&["a", "b"]), &v(&["b"])).unwrap_err().contains("both"));
        for k in [GroupKind::Static, GroupKind::Computed, GroupKind::Dynamic] {
            assert_eq!(GroupKind::parse(k.as_str()), Some(k));
        }
        assert_eq!(GroupKind::parse("x"), None);
    }
}
