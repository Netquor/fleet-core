//! Inventory freshness: the engine keeps a device's inventory current by asking for it when the last answer is old.
//!
//! The five commands are the same for every device, so one command of each is stored per round and queued for every
//! device that is due, in one statement each. A device is not asked again while an inventory command is still waiting
//! (see `fc_store::inventory::due`), and an answer moves its next refresh on. The typed answers reach a product through
//! the event feed; nothing here parses them.

use crate::{App, Result};
use fc_domain::typed::TypedCommand;
use fc_store::commands::{self, Applicability};
use fc_store::{inventory, push};
use std::time::Duration;
use tokio::sync::watch;

/// The inventory command set. The queries are the facts a product shows for a device; Apple ignores the ones a platform
/// does not have.
const QUERIES: &[&str] = &[
    "DeviceName",
    "OSVersion",
    "BuildVersion",
    "ModelName",
    "Model",
    "ModelIdentifier",
    "SerialNumber",
    "IsSupervised",
    "IsDeviceLocatorServiceEnabled",
    "IsCloudBackupEnabled",
    "IsMDMLostModeEnabled",
    "SystemIntegrityProtectionEnabled",
    "SupportsLOMDevice",
    "HasBattery",
    "BatteryLevel",
    "IsAppleSilicon",
    "LocalHostName",
    "HostName",
    "TimeZone",
    "ProvisioningUDID",
    "OSUpdateSettings",
];

/// What one round did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InventoryRound {
    /// Devices whose inventory was due.
    pub due: usize,
    /// Queue rows added (five per device unless it already had the command).
    pub queued: usize,
}

fn commands_to_send() -> Vec<TypedCommand> {
    vec![
        TypedCommand::DeviceInformation { queries: QUERIES.iter().map(|q| (*q).to_owned()).collect() },
        TypedCommand::SecurityInfo,
        TypedCommand::ProfileList { managed_only: false },
        TypedCommand::InstalledApplicationList { identifiers: Vec::new(), managed_apps_only: false },
        TypedCommand::CertificateList { managed_only: false },
    ]
}

impl App {
    /// Queues the inventory commands for one batch of devices whose inventory is due. `None` when the worker is off or
    /// nothing is due.
    pub async fn inventory_round(&self) -> Result<Option<InventoryRound>> {
        if !self.inner.settings.load().inventory_enabled {
            return Ok(None);
        }
        self.inventory_round_now().await
    }

    /// [`App::inventory_round`] without the `inventory.enabled` check, for a deployment that owns the schedule itself.
    pub async fn inventory_round_now(&self) -> Result<Option<InventoryRound>> {
        let s = self.inner.settings.load();
        let refresh = s.inventory_refresh_after;
        let batch = s.inventory_batch.clamp(1, 5_000);
        drop(s);
        let mut tx = self.begin().await?;
        let ids = inventory::due(&mut tx, batch).await?;
        if ids.is_empty() {
            return Ok(None);
        }
        let targets: Vec<fc_domain::EnrollmentId> = ids.iter().cloned().map(fc_domain::EnrollmentId).collect();
        let mut queued = 0usize;
        for typed in commands_to_send() {
            let uuid = uuid::Uuid::new_v4().to_string();
            let mut command = self.make_command(&typed, &uuid, None)?;
            command.correlation_id = "inventory".into();
            let info = typed.requirements();
            let applicability = Applicability { platforms: info.platform_names().into_iter().map(str::to_owned).collect(), supervised_on: info.supervised_names().into_iter().map(str::to_owned).collect() };
            let out = commands::enqueue_bulk_ids(&mut tx, &command, &targets, &applicability, false).await?;
            queued += usize::try_from(out.queued).unwrap_or(0);
        }
        inventory::mark_queued(&mut tx, &ids, refresh).await?;
        push::enqueue_push(&mut tx, &targets, self.inner.clock.now()).await?;
        tx.commit().await?;
        if !targets.is_empty() {
            self.inner.push_wake.notify_one();
        }
        Ok(Some(InventoryRound { due: ids.len(), queued }))
    }

    /// Records that an inventory command was answered. Called in the transaction that records the command result.
    pub(crate) async fn inventory_answered(&self, tx: &mut sqlx::PgConnection, id: &fc_domain::EnrollmentId) -> Result<()> {
        let refresh = self.inner.settings.load().inventory_refresh_after;
        Ok(inventory::answered(tx, id.as_str(), refresh).await?)
    }
}

/// The inventory worker: a round every `inventory.poll_seconds`, or at once when something asks for one.
pub(crate) async fn inventory_loop(app: App, mut rx: watch::Receiver<bool>) {
    loop {
        match app.inventory_round().await {
            Ok(Some(_)) => {}
            Ok(None) => {}
            Err(e) => tracing::warn!(error = %e, "an inventory round failed"),
        }
        if *rx.borrow() {
            break;
        }
        let poll = app.settings().inventory_poll.max(Duration::from_secs(1));
        tokio::select! {
            _ = tokio::time::sleep(poll) => {}
            r = rx.changed() => if r.is_err() || *rx.borrow() { break },
        }
    }
}
