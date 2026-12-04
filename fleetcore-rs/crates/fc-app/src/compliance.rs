//! Drift and compliance: what devices report against what they should have.
//!
//! One enrollment's compliance is computed when asked, from its stored desired state and its latest report (one read of
//! two rows). A blueprint's counts are not: a count by scanning every device on each read would not do at a million
//! devices, and a counter kept up by deltas would have to be changed by the reconciler and by every status report, two
//! writers on a few hot rows, and it would drift whenever one of them failed between its two writes. So the counts come
//! from a **roll-up**: one complete pass over the devices that have state, in batches of `desired.compliance_batch`, under a
//! lease, resumable (its cursor and its counts so far are stored after every batch), started every
//! `desired.compliance_interval_seconds` and right after a reconcile job finishes. A read returns the last complete pass and
//! says when it was made, so it is exact as of then and costs a primary-key lookup. The price is staleness of up to one
//! interval, paid by the reader knowing the time rather than by the writers.

use crate::ddm::statuses_from;
use crate::{App, AppError, Result};
use fc_domain::compliance::{evaluate, rollup, tally, Compliance, Counts, ItemCompliance, Reported};
use fc_domain::ddm::ManifestItem;
use fc_domain::desired::{Applied, ItemOutcome};
use fc_domain::EnrollmentId;
use fc_store::desired::{self as store, DeviceRecord};
use fc_store::leases;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::watch;

const ROLLUP_LEASE: &str = "compliance";

/// One blueprint on one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlueprintStanding {
    pub blueprint: String,
    pub state: Compliance,
    pub items: Vec<ItemCompliance>,
}

/// One enrollment's compliance, computed now.
#[derive(Debug, Clone, PartialEq)]
pub struct EnrollmentCompliance {
    pub enrollment: String,
    /// The declarations token the server wants the device to have, and when it last changed.
    pub declarations_token: Option<String>,
    pub token_at: Option<OffsetDateTime>,
    pub reported_at: Option<OffsetDateTime>,
    pub os_version: Option<String>,
    pub update_state: Option<String>,
    pub blueprints: Vec<BlueprintStanding>,
}

/// How many devices are in each state for a blueprint, as of the last complete roll-up.
#[derive(Debug, Clone, PartialEq)]
pub struct BlueprintCompliance {
    pub blueprint: String,
    pub counts: BTreeMap<Compliance, i64>,
    pub as_of: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ComplianceCounts {
    pub blueprints: Vec<BlueprintCompliance>,
    pub as_of: Option<OffsetDateTime>,
    /// Devices the last complete roll-up looked at, and how long it took.
    pub scanned: i64,
    pub duration_ms: i64,
    /// A roll-up is under way (how far it has got).
    pub running_scanned: Option<i64>,
}

/// What one call of the roll-up did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RollupRound {
    pub batches: usize,
    pub scanned: i64,
    pub finished: bool,
    /// Another instance holds the roll-up.
    pub busy: bool,
}

fn standing(rec: &DeviceRecord) -> Vec<ItemCompliance> {
    let Some(state) = &rec.state else { return Vec::new() };
    let outcomes: Vec<ItemOutcome> = serde_json::from_value(state.items.clone()).unwrap_or_default();
    let manifest: Vec<ManifestItem> = serde_json::from_value(state.manifest.clone()).unwrap_or_default();
    let applied: Applied = serde_json::from_value(state.applied.clone()).unwrap_or_default();
    let installed: Option<BTreeSet<String>> = rec.installed_profiles.as_ref().and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok()).map(|v| v.into_iter().collect());
    let reported = Reported { declarations: statuses_from(&rec.declarations), reported_at: rec.reported_at.map(OffsetDateTime::unix_timestamp), installed_profiles: installed };
    evaluate(&outcomes, &manifest, &applied, &reported)
}

impl App {
    /// One enrollment's compliance, per blueprint and per item, computed from what is stored now.
    pub async fn enrollment_compliance(&self, id: &EnrollmentId) -> Result<EnrollmentCompliance> {
        let rec = {
            let mut c = self.acquire().await?;
            store::device_record(&mut c, id.as_str()).await?.ok_or_else(|| AppError::NotFound(format!("enrollment {id}")))?
        };
        let items = standing(&rec);
        let mut by_bp: BTreeMap<String, Vec<ItemCompliance>> = BTreeMap::new();
        for i in items {
            by_bp.entry(i.blueprint.clone()).or_default().push(i);
        }
        let blueprints = by_bp.into_iter().map(|(blueprint, items)| BlueprintStanding { state: rollup(&items), blueprint, items }).collect();
        Ok(EnrollmentCompliance {
            enrollment: rec.id,
            declarations_token: rec.state.as_ref().map(|s| s.token.clone()),
            token_at: rec.token_at,
            reported_at: rec.reported_at,
            os_version: rec.os_version,
            update_state: rec.update_state,
            blueprints,
        })
    }

    /// The counts of one blueprint, or of every blueprint, from the last complete roll-up. Never scans.
    pub async fn compliance_counts(&self, blueprint: Option<&str>) -> Result<ComplianceCounts> {
        let mut c = self.acquire().await?;
        let rows = store::compliance_counts(&mut c, blueprint).await?;
        let state = store::rollup_state(&mut c).await?;
        let mut by_bp: BTreeMap<String, BTreeMap<Compliance, i64>> = BTreeMap::new();
        for (bp, st, n) in rows {
            if let Some(s) = Compliance::parse(&st) {
                by_bp.entry(bp).or_default().insert(s, n);
            }
        }
        if let Some(b) = blueprint {
            by_bp.entry(b.to_owned()).or_default();
        }
        Ok(ComplianceCounts {
            blueprints: by_bp.into_iter().map(|(blueprint, counts)| BlueprintCompliance { blueprint, counts, as_of: state.as_of }).collect(),
            as_of: state.as_of,
            scanned: state.scanned,
            duration_ms: state.duration_ms,
            running_scanned: state.run_started_at.map(|_| state.run_scanned),
        })
    }

    /// Asks for a roll-up now: the next round (of any instance) starts one.
    pub async fn request_compliance_rollup(&self) -> Result<()> {
        let mut c = self.acquire().await?;
        store::rollup_request(&mut c).await?;
        Ok(())
    }

    /// Works on the roll-up: starts a pass when one is due or asked for, and reads batches of devices until `max_batches`
    /// (0: until the pass ends). One instance at a time (a lease renewed by every batch); a pass interrupted by a crash
    /// resumes from its stored cursor and counts.
    pub async fn compliance_round(&self, max_batches: usize) -> Result<RollupRound> {
        let s = self.settings();
        let interval = Duration::from_secs(s.get_i64("desired.compliance_interval_seconds").unwrap_or(60).max(5) as u64);
        let batch = s.get_i64("desired.compliance_batch").unwrap_or(2000).clamp(10, 10_000);
        let holder = &self.inner.cfg.holder_id;
        let mut round = RollupRound::default();
        let started = std::time::Instant::now();
        loop {
            let mut tx = self.begin().await?;
            if !leases::try_acquire(&mut tx, ROLLUP_LEASE, holder, Duration::from_secs(120)).await? {
                let _ = tx.rollback().await;
                round.busy = true;
                return Ok(round);
            }
            let mut st = store::rollup_state(&mut tx).await?;
            if st.run_started_at.is_none() {
                let now = self.inner.clock.now();
                let due = st.requested_at.is_some() || st.as_of.is_none_or(|t| now - t >= time::Duration::seconds(interval.as_secs() as i64));
                if !due {
                    let _ = tx.commit().await;
                    return Ok(round);
                }
                store::rollup_begin(&mut tx).await?;
                st = store::rollup_state(&mut tx).await?;
            }
            let mut counts: Counts = serde_json::from_value(st.run_counts.clone()).unwrap_or_default();
            let slice = store::rollup_slice(&mut tx, &st.run_cursor, batch).await?;
            for rec in &slice {
                tally(&mut counts, &standing(rec));
            }
            let scanned = st.run_scanned + slice.len() as i64;
            round.batches += 1;
            round.scanned += slice.len() as i64;
            if (slice.len() as i64) < batch {
                let flat: Vec<(String, String, i64)> = counts.iter().flat_map(|(bp, m)| m.iter().map(move |(s, n)| (bp.clone(), s.as_str().to_owned(), *n as i64))).collect();
                store::rollup_finish(&mut tx, &flat, scanned, started.elapsed().as_millis() as i64).await?;
                tx.commit().await?;
                round.finished = true;
                return Ok(round);
            }
            let cursor = slice.last().map(|r| r.id.clone()).unwrap_or_default();
            store::rollup_progress(&mut tx, &cursor, scanned, &serde_json::to_value(&counts).unwrap_or_default()).await?;
            tx.commit().await?;
            if max_batches > 0 && round.batches >= max_batches {
                return Ok(round);
            }
        }
    }
}

/// The roll-up worker: looks about every few seconds whether a pass is due (the interval and a request decide), and runs it.
pub(crate) async fn compliance_loop(app: App, mut rx: watch::Receiver<bool>) {
    loop {
        if let Err(e) = app.compliance_round(0).await {
            tracing::warn!(error = %e, "compliance roll-up failed; will retry");
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
            r = rx.changed() => if r.is_err() || *rx.borrow() { break },
        }
    }
}
