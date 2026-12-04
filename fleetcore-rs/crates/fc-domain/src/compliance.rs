//! Drift: comparing what a device reports with what it should have. Pure: the inputs are the desired state the reconciler
//! stored for the device and the latest report, so a person's read of one enrollment and the roll-up over a fleet use the
//! same function.

use crate::ddm::{DeclKind, DeclarationStatus, ManifestItem, Validity};
use crate::desired::{Applied, AppliedState, ItemOutcome, OutcomeState};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// How one item, or a whole blueprint, stands on one device. Ordered by how much attention it needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Compliance {
    /// Nothing in scope applies to this device (so it is neither right nor wrong).
    NotApplicable,
    /// The device reports what it should have.
    Compliant,
    /// Sent or queued, not confirmed yet.
    Pending,
    /// The device says it is not what it should be, or a command failed.
    Failed,
    /// It was confirmed once and the device's own report now says otherwise (a profile missing from its profile list).
    Drifted,
}

impl Compliance {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotApplicable => "not_applicable",
            Self::Compliant => "compliant",
            Self::Pending => "pending",
            Self::Failed => "failed",
            Self::Drifted => "drifted",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "not_applicable" => Self::NotApplicable,
            "compliant" => Self::Compliant,
            "pending" => Self::Pending,
            "failed" => Self::Failed,
            "drifted" => Self::Drifted,
            _ => return None,
        })
    }

    pub const ALL: [Compliance; 5] = [Self::Compliant, Self::Pending, Self::Failed, Self::Drifted, Self::NotApplicable];
}

/// What a device last reported that compliance is judged by.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Reported {
    /// The latest status of each declaration, by identifier.
    pub declarations: BTreeMap<String, DeclarationStatus>,
    /// Unix seconds of the last status report; `None` until the device has sent one.
    pub reported_at: Option<i64>,
    /// The `PayloadIdentifier`s of the device's installed profiles, when a `ProfileList` answer is known.
    pub installed_profiles: Option<BTreeSet<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemCompliance {
    pub blueprint: String,
    pub item: String,
    pub kind: String,
    pub state: Compliance,
    pub detail: String,
}

/// Judges every item that was decided for a device.
pub fn evaluate(outcomes: &[ItemOutcome], manifest: &[ManifestItem], applied: &Applied, reported: &Reported) -> Vec<ItemCompliance> {
    outcomes
        .iter()
        .map(|o| {
            let (state, detail) = judge(o, manifest, applied, reported);
            ItemCompliance { blueprint: o.blueprint.clone(), item: o.item.clone(), kind: o.kind.clone(), state, detail }
        })
        .collect()
}

fn judge(o: &ItemOutcome, manifest: &[ManifestItem], applied: &Applied, reported: &Reported) -> (Compliance, String) {
    match o.state {
        OutcomeState::NotApplicable => return (Compliance::NotApplicable, o.note.clone()),
        OutcomeState::Satisfied => return (Compliance::Compliant, o.note.clone()),
        OutcomeState::Applies => {}
    }
    if o.declaration.starts_with("p:") || o.declaration.starts_with("c:") {
        let Some(e) = applied.get(&o.declaration) else { return (Compliance::Pending, "not sent yet".into()) };
        return match e.state {
            AppliedState::Pending | AppliedState::Removing => (Compliance::Pending, "sent, not answered yet".into()),
            AppliedState::Failed => (Compliance::Failed, e.error.clone()),
            AppliedState::Applied => match (&reported.installed_profiles, o.declaration.starts_with("p:")) {
                (Some(installed), true) if !installed.contains(&e.identifier) => (Compliance::Drifted, "installed once, and missing from the device's profile list".into()),
                _ => (Compliance::Compliant, String::new()),
            },
        };
    }
    // A declaration is judged by the configuration's own report: the token the device holds must be the current one.
    let Some(expect) = manifest.iter().find(|m| m.identifier == o.declaration) else { return (Compliance::Pending, "not in the device's manifest yet".into()) };
    let Some(st) = reported.declarations.get(&o.declaration) else {
        return (Compliance::Pending, if reported.reported_at.is_some() { "the device has not reported it yet".into() } else { "the device has not reported yet".into() });
    };
    if st.server_token != expect.token {
        return (Compliance::Pending, "the device has not applied the current version yet".into());
    }
    match st.valid {
        Validity::Invalid => {
            let why = crate::ddm::reason_text(&st.reasons);
            (Compliance::Failed, if why.is_empty() { "the device reported the declaration invalid".into() } else { why })
        }
        Validity::Unknown => (Compliance::Pending, "the device has not decided whether it is valid".into()),
        Validity::Valid if o.activated && expect.kind == DeclKind::Configuration && !st.active => (Compliance::Pending, "valid, not active (an activation predicate may be false)".into()),
        Validity::Valid => (Compliance::Compliant, String::new()),
    }
}

/// The state of a blueprint on one device: the worst of its items; `NotApplicable` only when every item is.
pub fn rollup(items: &[ItemCompliance]) -> Compliance {
    items.iter().map(|i| i.state).filter(|s| *s != Compliance::NotApplicable).max().unwrap_or(Compliance::NotApplicable)
}

/// Per blueprint, how many devices are in each state.
pub type Counts = BTreeMap<String, BTreeMap<Compliance, u64>>;

/// Adds one device's blueprints to `counts`.
pub fn tally(counts: &mut Counts, items: &[ItemCompliance]) {
    let mut by_bp: BTreeMap<&str, Vec<&ItemCompliance>> = BTreeMap::new();
    for i in items {
        by_bp.entry(i.blueprint.as_str()).or_default().push(i);
    }
    for (bp, list) in by_bp {
        let owned: Vec<ItemCompliance> = list.into_iter().cloned().collect();
        *counts.entry(bp.to_owned()).or_default().entry(rollup(&owned)).or_default() += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desired::{AppliedEntry, AppliedState};

    fn outcome(bp: &str, item: &str, state: OutcomeState, declaration: &str, activated: bool) -> ItemOutcome {
        ItemOutcome { blueprint: bp.into(), item: item.into(), kind: "declaration".into(), state, note: String::new(), hash: "h".into(), declaration: declaration.into(), activated }
    }

    fn mi(id: &str, token: &str) -> ManifestItem {
        ManifestItem { kind: DeclKind::Configuration, identifier: id.into(), token: token.into() }
    }

    fn st(id: &str, token: &str, valid: Validity, active: bool) -> DeclarationStatus {
        DeclarationStatus { identifier: id.into(), server_token: token.into(), active, valid, reasons: vec![] }
    }

    fn reported(list: Vec<DeclarationStatus>) -> Reported {
        Reported { declarations: list.into_iter().map(|d| (d.identifier.clone(), d)).collect(), reported_at: Some(1), installed_profiles: None }
    }

    #[test]
    fn a_declaration_is_judged_by_the_devices_own_report_of_the_current_token() {
        let o = [outcome("b", "i", OutcomeState::Applies, "fc.b.i", true)];
        let m = [mi("fc.b.i", "T2")];
        let j = |r: &Reported| evaluate(&o, &m, &Applied::new(), r)[0].clone();
        assert_eq!(j(&Reported::default()).state, Compliance::Pending);
        assert!(j(&Reported::default()).detail.contains("not reported yet"));
        assert_eq!(j(&reported(vec![])).state, Compliance::Pending);
        let stale = j(&reported(vec![st("fc.b.i", "T1", Validity::Valid, true)]));
        assert_eq!((stale.state, stale.detail.as_str()), (Compliance::Pending, "the device has not applied the current version yet"));
        assert_eq!(j(&reported(vec![st("fc.b.i", "T2", Validity::Valid, true)])).state, Compliance::Compliant);
        assert_eq!(j(&reported(vec![st("fc.b.i", "T2", Validity::Valid, false)])).state, Compliance::Pending, "activated items must be active");
        assert_eq!(j(&reported(vec![st("fc.b.i", "T2", Validity::Unknown, true)])).state, Compliance::Pending);
        let mut bad = st("fc.b.i", "T2", Validity::Invalid, false);
        bad.reasons = vec![crate::ddm::Reason { code: "Error.X".into(), description: "nope".into() }];
        let f = j(&reported(vec![bad]));
        assert_eq!((f.state, f.detail.as_str()), (Compliance::Failed, "Error.X: nope"));
        // An item with no activation is not asked to be active.
        let o2 = [outcome("b", "i", OutcomeState::Applies, "fc.b.i", false)];
        assert_eq!(evaluate(&o2, &m, &Applied::new(), &reported(vec![st("fc.b.i", "T2", Validity::Valid, false)]))[0].state, Compliance::Compliant);
    }

    #[test]
    fn classic_items_follow_what_was_sent_and_the_profile_list_when_there_is_one() {
        let o = [outcome("b", "p", OutcomeState::Applies, "p:com.a", false)];
        let entry = |state| AppliedEntry { hash: "h".into(), state, uuid: "u".into(), attempts: 1, at: 1, keep: false, class: "profile".into(), identifier: "com.a".into(), error: "boom".into(), license: String::new() };
        let j = |state: Option<AppliedState>, r: &Reported| {
            let mut a = Applied::new();
            if let Some(s) = state {
                a.insert("p:com.a".into(), entry(s));
            }
            evaluate(&o, &[], &a, r)[0].state
        };
        let none = Reported::default();
        assert_eq!(j(None, &none), Compliance::Pending);
        assert_eq!(j(Some(AppliedState::Pending), &none), Compliance::Pending);
        assert_eq!(j(Some(AppliedState::Failed), &none), Compliance::Failed);
        assert_eq!(j(Some(AppliedState::Applied), &none), Compliance::Compliant, "no profile list: the answer to the install is all there is");
        let listed = Reported { installed_profiles: Some(["com.a".to_string()].into()), ..Default::default() };
        assert_eq!(j(Some(AppliedState::Applied), &listed), Compliance::Compliant);
        let missing = Reported { installed_profiles: Some(["com.other".to_string()].into()), ..Default::default() };
        assert_eq!(j(Some(AppliedState::Applied), &missing), Compliance::Drifted);
        assert_eq!(j(Some(AppliedState::Pending), &missing), Compliance::Pending, "only a confirmed profile can drift");
    }

    #[test]
    fn what_does_not_apply_or_is_already_satisfied_needs_no_report() {
        let mut na = outcome("b", "x", OutcomeState::NotApplicable, "", false);
        na.note = "not for tvOS".into();
        let sat = outcome("b", "y", OutcomeState::Satisfied, "", false);
        let r = evaluate(&[na, sat], &[], &Applied::new(), &Reported::default());
        assert_eq!((r[0].state, r[0].detail.as_str()), (Compliance::NotApplicable, "not for tvOS"));
        assert_eq!(r[1].state, Compliance::Compliant);
    }

    #[test]
    fn a_blueprint_is_as_bad_as_its_worst_applicable_item() {
        let ic = |state| ItemCompliance { blueprint: "b".into(), item: "i".into(), kind: "declaration".into(), state, detail: String::new() };
        assert_eq!(rollup(&[]), Compliance::NotApplicable);
        assert_eq!(rollup(&[ic(Compliance::NotApplicable), ic(Compliance::NotApplicable)]), Compliance::NotApplicable);
        assert_eq!(rollup(&[ic(Compliance::NotApplicable), ic(Compliance::Compliant)]), Compliance::Compliant);
        assert_eq!(rollup(&[ic(Compliance::Compliant), ic(Compliance::Pending)]), Compliance::Pending);
        assert_eq!(rollup(&[ic(Compliance::Pending), ic(Compliance::Failed), ic(Compliance::Compliant)]), Compliance::Failed);
        assert_eq!(rollup(&[ic(Compliance::Drifted), ic(Compliance::Failed)]), Compliance::Drifted);
        for c in Compliance::ALL {
            assert_eq!(Compliance::parse(c.as_str()), Some(c));
        }
    }

    #[test]
    fn counts_add_one_device_at_a_time() {
        let ic = |bp: &str, state| ItemCompliance { blueprint: bp.into(), item: "i".into(), kind: "declaration".into(), state, detail: String::new() };
        let mut counts = Counts::new();
        tally(&mut counts, &[ic("a", Compliance::Compliant), ic("a", Compliance::Pending), ic("b", Compliance::Compliant)]);
        tally(&mut counts, &[ic("a", Compliance::Compliant)]);
        assert_eq!(counts["a"][&Compliance::Pending], 1);
        assert_eq!(counts["a"][&Compliance::Compliant], 1);
        assert_eq!(counts["b"][&Compliance::Compliant], 1);
    }
}
