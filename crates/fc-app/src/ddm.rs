//! Declarative management, the device side: what a device asks for in `DeclarativeManagement` check-ins, answered from the
//! state the reconciler precomputed. Each read is one indexed statement on one device's row; no blueprint, group or
//! assignment is consulted on a request.

use crate::{App, AppError, CheckInReply, DeviceCert, Result};
use fc_domain::ddm::{self, DeclarationStatus, Endpoint, ManifestItem, StatusReport, Validity};
use fc_domain::{EnrollmentId, Event, EventKind};
use fc_store::desired as store;
use serde_json::{json, Value};

fn to_json(v: &Value) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|e| AppError::Internal(e.to_string()))
}

impl App {
    /// `tokens`: the declarations token and when it last changed. A device with no state has the token of no declarations.
    pub async fn ddm_tokens(&self, id: &EnrollmentId) -> Result<Vec<u8>> {
        self.inner.metrics.ddm_request("tokens");
        let row = {
            let mut c = self.acquire().await?;
            store::tokens(&mut c, id.as_str()).await?
        };
        let (token, at) = match row {
            Some((t, at)) => (t, at.unix_timestamp()),
            None => (ddm::empty_token(), 0),
        };
        to_json(&ddm::tokens_wire(&token, at))
    }

    /// `declaration-items`: every declaration of the device with its server token, and the declarations token.
    pub async fn ddm_items(&self, id: &EnrollmentId) -> Result<Vec<u8>> {
        self.inner.metrics.ddm_request("declaration_items");
        let row = {
            let mut c = self.acquire().await?;
            store::manifest(&mut c, id.as_str()).await?
        };
        let (token, items): (String, Vec<ManifestItem>) = match row {
            Some((t, m)) => (t, serde_json::from_value(m).map_err(|e| AppError::Internal(format!("a stored manifest is not valid: {e}")))?),
            None => (ddm::empty_token(), Vec::new()),
        };
        to_json(&ddm::items_wire(&items, &token))
    }

    /// `declaration/<kind>/<identifier>`: the declaration as the device receives it. `NotFound` for one the device's
    /// manifest does not name.
    pub async fn ddm_declaration(&self, id: &EnrollmentId, kind: ddm::DeclKind, identifier: &str) -> Result<Vec<u8>> {
        self.inner.metrics.ddm_request("declaration");
        let body = {
            let mut c = self.acquire().await?;
            store::declaration(&mut c, id.as_str(), kind.as_str(), identifier).await?
        };
        match body {
            Some(b) => to_json(&b),
            None => Err(AppError::NotFound(format!("no {} declaration {identifier:?} for this device", kind.as_str()))),
        }
    }

    /// `status`: keeps the latest report (the whole of it, and the fields that are filtered on), learns the facts it
    /// carries (the OS version and model decide what applies, so a change looks the device up again), and writes an event.
    pub async fn ddm_status(&self, id: &EnrollmentId, data: &[u8], cert: DeviceCert<'_>) -> Result<()> {
        self.inner.metrics.ddm_request("status");
        let report = match StatusReport::parse(data) {
            Ok(r) => r,
            Err(e) => {
                self.inner.metrics.ddm_status("refused");
                return Err(AppError::Invalid(e));
            }
        };
        let statuses = report.declarations();
        let has_declarations = report.items.contains_key("management.declarations");
        let write = store::StatusWrite {
            declarations: statuses.iter().filter_map(|s| Some((s.identifier.clone(), serde_json::to_value(s).ok()?))).collect(),
            full: report.full_report && has_declarations,
            items: report.items.iter().filter(|(k, _)| k.as_str() != "management.declarations").map(|(k, v)| (k.clone(), v.clone())).collect(),
            errors: json!(report.errors.iter().map(|(item, rs)| json!({"item": item, "reasons": ddm::reason_text(rs)})).collect::<Vec<_>>()),
            os_version: report.string_item("device.operating-system.version").map(str::to_owned),
            model: report.string_item("device.model.identifier").map(str::to_owned),
            serial_number: report.string_item("device.identifier.serial-number").map(str::to_owned),
            update_state: report.string_item("softwareupdate.install-state").map(str::to_owned),
        };
        let (valid, invalid) = (statuses.iter().filter(|s| s.valid == Validity::Valid).count(), statuses.iter().filter(|s| s.valid == Validity::Invalid).count());
        let mut tx = self.begin().await?;
        store::record_status(&mut tx, id.as_str(), &write).await?;
        if write.os_version.is_some() || write.model.is_some() {
            // Only a device channel has facts of its own.
            let device = fc_store::notify::device_of(id);
            self.note_facts(&mut tx, device, write.model.as_deref(), write.os_version.as_deref(), None).await?;
        }
        let mut payload = json!({
            "last_seen_at": self.inner.clock.now().unix_timestamp(),
            "declarations": statuses.len(), "valid": valid, "invalid": invalid, "full": report.full_report,
            "status_items": report.items.keys().collect::<Vec<_>>(),
            "invalid_declarations": statuses.iter().filter(|s| s.valid == Validity::Invalid).map(|s| json!({"identifier": s.identifier, "reasons": ddm::reason_text(&s.reasons)})).collect::<Vec<_>>(),
        });
        crate::checkin::with_params(&mut payload, cert);
        self.append_event(&mut tx, &Event { kind: EventKind::DdmStatus, enrollment_id: id.clone(), payload, raw: Some(data.to_vec()) }).await?;
        tx.commit().await?;
        self.inner.metrics.ddm_status("stored");
        Ok(())
    }

    /// One `DeclarativeManagement` check-in. The caller has authorized the device.
    pub(crate) async fn declarative_management(&self, id: &EnrollmentId, endpoint: &str, data: &[u8], cert: DeviceCert<'_>) -> Result<CheckInReply> {
        match Endpoint::parse(endpoint).map_err(AppError::Invalid)? {
            Endpoint::Tokens => Ok(CheckInReply::Json(self.ddm_tokens(id).await?)),
            Endpoint::DeclarationItems => Ok(CheckInReply::Json(self.ddm_items(id).await?)),
            Endpoint::Declaration { kind, identifier } => Ok(CheckInReply::Json(self.ddm_declaration(id, kind, &identifier).await?)),
            Endpoint::Status => {
                self.ddm_status(id, data, cert).await?;
                Ok(CheckInReply::Empty)
            }
        }
    }

    /// An answer to a command the reconciler sent (a profile install or removal, or a one-shot command) moves the item's
    /// record on. Called inside the transaction that records the answer.
    pub(crate) async fn settle_classic(&self, tx: &mut sqlx::PgConnection, id: &str, uuid: &str, status: fc_domain::ReportStatus) -> Result<()> {
        // NotNow is not an answer: the device will be handed the command again.
        if status == fc_domain::ReportStatus::NotNow {
            return Ok(());
        }
        let Some(current) = store::applied_for_update(tx, id).await? else { return Ok(()) };
        let mut applied: fc_domain::desired::Applied = serde_json::from_value(current).unwrap_or_default();
        let ok = status == fc_domain::ReportStatus::Acknowledged;
        let error = if ok { String::new() } else { format!("the device answered {}", crate::rules::status_str(status)) };
        if fc_domain::desired::settle(&mut applied, uuid, ok, &error, self.inner.clock.now().unix_timestamp()) {
            store::set_applied(tx, id, &serde_json::to_value(&applied).unwrap_or_default()).await?;
        }
        Ok(())
    }

    /// The answer to a `ProfileList` command: the identifiers of the profiles the device has. Drift is judged against it.
    pub async fn record_profile_inventory(&self, id: &EnrollmentId, identifiers: &[String]) -> Result<()> {
        let mut c = self.acquire().await?;
        store::record_profile_list(&mut c, id.as_str(), identifiers).await?;
        Ok(())
    }

    /// What the engine delivers declaratively: every item of every enabled blueprint, and how the applications stand by
    /// kind and delivery. `profile_payloads_with_native_declarations` is the product's translator's count, which the
    /// engine cannot make (it does not translate profiles), so it is 0.
    pub async fn ddm_coverage(&self) -> Result<DdmCoverage> {
        let mut c = self.acquire().await?;
        let blueprints = fc_store::blueprints::list_enabled(&mut c).await?;
        let by_delivery = store::applications_by_delivery(&mut c).await?;
        let mut items = Vec::new();
        for b in &blueprints {
            for it in &b.blueprint.items {
                let (delivery, payloads) = match &it.spec {
                    fc_domain::blueprint::ItemSpec::Declaration { payload, .. } | fc_domain::blueprint::ItemSpec::Asset { payload, .. } => ("declarative", vec![payload.clone()]),
                    fc_domain::blueprint::ItemSpec::Profile { .. } => ("profile", Vec::new()),
                    _ => ("", Vec::new()),
                };
                items.push(CoverageItem { blueprint: b.blueprint.id.clone(), item: it.id.clone(), kind: it.spec.kind_name().to_owned(), delivery: delivery.to_owned(), payloads });
            }
        }
        Ok(DdmCoverage {
            items,
            applications_by_delivery: by_delivery.into_iter().map(|(kind, delivery, state, count)| DeliveryCount { kind, delivery, state, count }).collect(),
            profile_payloads_with_native_declarations: 0,
        })
    }

    /// One device's declarative state: the declarations it holds, how in step it is, and what it last reported. An
    /// enrollment the engine does not know is a 404; one it knows but manages nothing on has an empty state.
    pub async fn ddm_device_state(&self, id: &EnrollmentId) -> Result<DdmDeviceState> {
        let row = {
            let mut c = self.acquire().await?;
            let known: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM enrollments WHERE id = $1)").bind(id.as_str()).fetch_one(&mut *c).await?;
            if !known {
                return Err(AppError::NotFound(format!("enrollment {id}")));
            }
            store::ddm_device(&mut c, id.as_str()).await?
        };
        let Some(row) = row else {
            return Ok(DdmDeviceState::default());
        };
        let manifest: Vec<ManifestItem> = serde_json::from_value(row.manifest).unwrap_or_default();
        let declarations: Vec<Value> = manifest.iter().map(|m| json!({"kind": m.kind.as_str(), "identifier": m.identifier, "serverToken": m.token})).collect();
        let reported: std::collections::BTreeMap<String, DeclarationStatus> = serde_json::from_value(row.declarations.clone()).unwrap_or_default();
        let in_step = !manifest.is_empty()
            && manifest.iter().all(|m| reported.get(&m.identifier).is_some_and(|s| s.server_token == m.token && s.valid == Validity::Valid));
        let sync = DdmSyncState {
            token: Some(row.token.clone()),
            updated_at: Some(row.token_at),
            notified_token: None,
            notified_at: row.notified_at,
            synced_token: in_step.then(|| row.token.clone()),
            synced_at: in_step.then_some(row.reported_at).flatten(),
        };
        Ok(DdmDeviceState {
            declarations: Some(declarations),
            sync: Some(sync),
            status: row.reported_at.map(|_| row.declarations.clone()),
            status_items: row.reported_at.map(|_| row.status_items.clone()),
            status_at: row.reported_at,
        })
    }
}

/// One item of an enabled blueprint, as the coverage report lists it.
#[derive(Debug, Clone, PartialEq)]
pub struct CoverageItem {
    pub blueprint: String,
    pub item: String,
    pub kind: String,
    /// `declarative`, `profile`, or empty for an item that is neither.
    pub delivery: String,
    pub payloads: Vec<Value>,
}

/// How many applications of one kind are in one state through one delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryCount {
    pub kind: String,
    pub delivery: String,
    pub state: String,
    pub count: i64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DdmCoverage {
    pub items: Vec<CoverageItem>,
    pub applications_by_delivery: Vec<DeliveryCount>,
    pub profile_payloads_with_native_declarations: i64,
}

/// How in step a device is with the declarations the server has for it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DdmSyncState {
    pub token: Option<String>,
    pub updated_at: Option<time::OffsetDateTime>,
    pub notified_token: Option<String>,
    pub notified_at: Option<time::OffsetDateTime>,
    pub synced_token: Option<String>,
    pub synced_at: Option<time::OffsetDateTime>,
}

/// One device's declarative state.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DdmDeviceState {
    pub declarations: Option<Vec<Value>>,
    pub sync: Option<DdmSyncState>,
    pub status: Option<Value>,
    pub status_items: Option<Value>,
    pub status_at: Option<time::OffsetDateTime>,
}

/// A stored declaration status, as the compliance rules read it.
pub(crate) fn statuses_from(v: &Value) -> std::collections::BTreeMap<String, DeclarationStatus> {
    serde_json::from_value(v.clone()).unwrap_or_default()
}
