//! The vault: secrets a device management server ends up holding for a device, sealed with the master key, revealed only to a
//! named person with a stated reason, and every time recorded.
//!
//! What is promised, and how:
//!
//! - **Sealed at rest.** Values go in through the [`Sealer`](crate::ports::Sealer) and come out of the database sealed; the
//!   store never sees one in the clear.
//! - **No record, no secret.** A reveal writes its audit row in the statement that reads the value; there is no read without it.
//! - **Never in the event feed, the logs or an error.** The feed says that a secret was filed or revealed, which kind and
//!   version, and who; never the value.
//! - **History is kept.** A new version does not replace the old one: the key before a rotation is what a person locked out of a
//!   Mac sometimes needs. A value a device may or may not have taken (a step that timed out) is kept as `unconfirmed`.
//! - **They outlive the enrollment.** The vault is keyed by the device's id, not a foreign key: a Mac that was unenrolled is still
//!   encrypted.

use crate::typed_commands::CommandTarget;
use crate::workflows::{StartParams, StartRequest};
use crate::{App, AppError, Result};
use fc_domain::vault::{check_actor, check_reason, SecretKind};
use fc_domain::{EnrollmentId, Event, EventKind};
use fc_store::vault::{self as store, Access, Meta, NewSecret};
use serde_json::json;
use time::OffsetDateTime;
use zeroize::Zeroizing;

/// A secret as a person receives it. `Debug` hides the value.
pub struct RevealedSecret {
    pub kind: SecretKind,
    pub version: i32,
    pub state: String,
    pub created_at: OffsetDateTime,
    pub created_by: String,
    pub value: Zeroizing<String>,
}

impl std::fmt::Debug for RevealedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevealedSecret").field("kind", &self.kind).field("version", &self.version).field("value", &"<hidden>").finish()
    }
}

/// What the vault holds for a device, with no values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultListing {
    pub secrets: Vec<Meta>,
    /// The enrollment holds a bootstrap token (kept with the enrollment; revealed through the same call).
    pub bootstrap_token: bool,
}

impl App {
    /// Files a secret a person or product has (the vault does not only hold what workflows make). The next version of its kind.
    pub async fn vault_store(&self, device: &str, kind: SecretKind, value: &str, actor: &str) -> Result<i32> {
        let who = check_actor(actor).map_err(AppError::Invalid)?;
        if kind == SecretKind::BootstrapToken {
            return Err(AppError::Invalid("a bootstrap token is stored by the device that made it, with its enrollment".into()));
        }
        if device.is_empty() || value.is_empty() || value.len() > 64 * 1024 {
            return Err(AppError::Invalid("a secret needs a device and a value of up to 64 KiB".into()));
        }
        let secret = NewSecret { device: device.to_owned(), kind: kind.as_str().into(), sealed: self.inner.sealer.seal(value.as_bytes()), state: "current".into(), created_by: who.clone(), source: "api".into() };
        let mut tx = self.begin().await?;
        let versions = store::put_many(&mut tx, &[secret]).await?;
        let version = versions.first().map_or(1, |v| v.2);
        self.append_event(&mut tx, &Event { kind: EventKind::VaultSecretStored, enrollment_id: EnrollmentId(device.to_owned()), payload: json!({ "kind": kind.as_str(), "version": version, "state": "current", "by": who, "source": "api" }), raw: None }).await?;
        tx.commit().await?;
        self.inner.metrics.vault_secret_stored(kind.as_str());
        Ok(version)
    }

    /// What is stored for a device: kinds, versions, who and when. Never a value.
    pub async fn vault_list(&self, device: &str) -> Result<VaultListing> {
        let mut c = self.acquire().await?;
        let secrets = store::list(&mut c, device).await?;
        let bootstrap_token = store::has_bootstrap_token(&mut c, device).await?;
        Ok(VaultListing { secrets, bootstrap_token })
    }

    /// Reveals a secret to `actor` for `reason` (`version` `None`: the current one). The access is recorded in the same
    /// statement that reads the value, an event says it happened (never what the value was), and a request that finds
    /// nothing is recorded too.
    pub async fn vault_reveal(&self, device: &str, kind: SecretKind, version: Option<i32>, actor: &str, reason: &str) -> Result<RevealedSecret> {
        let refuse = |m: &'static str, e: String| {
            self.inner.metrics.vault_reveal(m);
            AppError::Invalid(e)
        };
        let who = check_actor(actor).map_err(|e| refuse("refused", e))?;
        let reason = check_reason(reason).map_err(|e| refuse("refused", e))?;
        let mut tx = self.begin().await?;
        if kind == SecretKind::BootstrapToken {
            let found = store::reveal_bootstrap_token(&mut tx, device, &who, &reason).await?;
            let Some((sealed, at)) = found else {
                store::record(&mut tx, device, kind.as_str(), None, "not_found", &who, &reason).await?;
                tx.commit().await?;
                self.inner.metrics.vault_reveal("not_found");
                return Err(AppError::NotFound(format!("no bootstrap token is held for {device}")));
            };
            // A bootstrap token is bytes, not text: it is revealed as base64.
            let plain = Zeroizing::new(self.inner.sealer.open(&sealed).map_err(|_| AppError::Internal("a stored secret cannot be opened: was the master key changed?".into()))?);
            let value = Zeroizing::new(base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &*plain));
            self.append_event(&mut tx, &Event { kind: EventKind::VaultSecretRevealed, enrollment_id: EnrollmentId(device.to_owned()), payload: json!({ "kind": kind.as_str(), "by": who, "reason": reason }), raw: None }).await?;
            tx.commit().await?;
            self.inner.metrics.vault_reveal("revealed");
            return Ok(RevealedSecret { kind, version: 0, state: "current".into(), created_at: at, created_by: String::new(), value });
        }
        let Some(r) = store::reveal(&mut tx, device, kind.as_str(), version, &who, &reason).await? else {
            store::record(&mut tx, device, kind.as_str(), version, "not_found", &who, &reason).await?;
            tx.commit().await?;
            self.inner.metrics.vault_reveal("not_found");
            return Err(AppError::NotFound(format!("no {} is held for {device}{}", kind.as_str(), version.map(|v| format!(" at version {v}")).unwrap_or_default())));
        };
        let value = self.open_secret(&r.sealed)?;
        self.append_event(
            &mut tx,
            &Event { kind: EventKind::VaultSecretRevealed, enrollment_id: EnrollmentId(device.to_owned()), payload: json!({ "kind": kind.as_str(), "version": r.meta.version, "by": who, "reason": reason }), raw: None },
        )
        .await?;
        tx.commit().await?;
        self.inner.metrics.vault_reveal("revealed");
        Ok(RevealedSecret { kind, version: r.meta.version, state: r.meta.state, created_at: r.meta.created_at, created_by: r.meta.created_by, value })
    }

    fn open_secret(&self, sealed: &[u8]) -> Result<Zeroizing<String>> {
        let plain = Zeroizing::new(self.inner.sealer.open(sealed).map_err(|_| AppError::Internal("a stored secret cannot be opened: was the master key changed?".into()))?);
        String::from_utf8(plain.to_vec()).map(Zeroizing::new).map_err(|_| AppError::Internal("a stored secret is not text".into()))
    }

    /// Who looked at what, newest first. `before` is the `seq` of the last entry of the previous page.
    pub async fn vault_audit(&self, device: Option<&str>, who: Option<&str>, before: Option<i64>, limit: i64) -> Result<Vec<Access>> {
        let mut c = self.acquire().await?;
        Ok(store::audit(&mut c, device, who, before, crate::rules::clamp_limit(limit, 1001)).await?)
    }

    /// Makes a new secret of `kind` on the device, where Apple has a command for it: starts the workflow that does it and files
    /// the result as the next version (the old one stays). `password` unlocks FileVault when the vault holds no key; a recovery
    /// lock or firmware password is made by the server unless `new_password` says what it is, or `clear`.
    pub async fn vault_rotate(&self, device: &str, kind: SecretKind, params: StartParams, actor: &str) -> Result<String> {
        let who = check_actor(actor).map_err(AppError::Invalid)?;
        let workflow_kind = kind.rotation().ok_or_else(|| AppError::Invalid(format!("Apple has no command to make a new {}", kind.as_str())))?;
        let out = self.start_workflows(StartRequest { kind: workflow_kind.into(), name: String::new(), steps: Vec::new(), params, target: CommandTarget::Enrollments(vec![EnrollmentId(device.to_owned())]), actor: who }).await?;
        match out.sample.first() {
            Some((id, _)) => Ok(id.clone()),
            None if out.missing_secret_total > 0 => Err(AppError::Invalid(format!("{device} has no recovery key in the vault to unlock FileVault with: give a password that unlocks it"))),
            None if out.already_running_total > 0 => Err(AppError::Conflict(format!("a {workflow_kind} workflow is already running for {device}"))),
            None => Err(AppError::NotFound(format!("device {device}"))),
        }
    }
}
