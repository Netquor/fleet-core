//! Workflows: what an administrator does to one device that takes more than sending a command. An ordered list of steps,
//! each a command; the next is sent when the device has answered the one before; each step has a time limit; and a step can
//! file a secret in the vault (a new recovery key, a recovery lock password, a bypass code).
//!
//! This module is the rules and nothing else: what the steps are, and what to do next given how the current step stands
//! ([`transition`]). Storing them, sending the commands and the lease that makes one instance at a time look at a workflow
//! belong to `fc-store` and `fc-app`.

use crate::typed::{secret_placeholder, FileVaultKeyType, Problem, TypedCommand};
use crate::vault::SecretKind;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The first group of every command UUID a workflow makes. The answer to a command with this start is looked up among the
/// workflows; an answer to anyone else's command costs no statement.
pub const WORKFLOW_UUID_PREFIX: &str = "FC0F10A0-";

pub const MAX_STEPS: usize = 20;
pub const MIN_TIMEOUT_SECS: u32 = 30;
pub const MAX_TIMEOUT_SECS: u32 = 30 * 86_400;
/// A device that is off or away for a day has not failed: the default wait is long, because an MDM command waits for the
/// device to come in.
pub const DEFAULT_TIMEOUT_SECS: u32 = 86_400;

/// The UUID of the command that carries out `step` of a workflow. It depends on the two alone, so a worker that sends a step
/// twice (a crash between sending and recording it) queues one command.
pub fn step_uuid(workflow_id: &str, step: usize) -> String {
    let mut h = Sha256::new();
    h.update(b"workflow-step\0");
    h.update(workflow_id.as_bytes());
    h.update(b"\0");
    h.update(step.to_string().as_bytes());
    let d = h.finalize();
    let mut b: [u8; 16] = d[..16].try_into().unwrap_or([0; 16]);
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let x: String = b.iter().map(|v| format!("{v:02X}")).collect();
    format!("{WORKFLOW_UUID_PREFIX}{}-{}-{}-{}", &x[8..12], &x[12..16], &x[16..20], &x[20..])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OnFailure {
    /// The workflow ends, failed (or timed out).
    #[default]
    Abort,
    /// The step is recorded as failed and the next one is sent.
    Continue,
}

/// What a step files in the vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "how", rename_all = "snake_case")]
pub enum Escrow {
    /// A secret the workflow made (held sealed under `secret`) and put in the command: filed when the device acknowledges it.
    /// If no answer ever comes, the device may still have taken it, so it is filed as unconfirmed rather than lost.
    Generated { secret: String, vault: SecretKind },
    /// What the device's answer holds (a bypass code, a new FileVault key): filed when the answer arrives.
    FromAnswer { vault: SecretKind },
}

/// Work the worker does before it sends the step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Prepare {
    /// Make a one-time key pair, put its certificate in the command's `reply_certificate` and keep the private key sealed with
    /// the workflow: the device encrypts the new FileVault key to it, and only this server can read it.
    FileVaultReplyKey,
}

fn default_timeout() -> u32 {
    DEFAULT_TIMEOUT_SECS
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepSpec {
    #[serde(default)]
    pub name: String,
    pub command: TypedCommand,
    /// Seconds from sending the command to giving up on an answer.
    #[serde(default = "default_timeout")]
    pub timeout_secs: u32,
    #[serde(default)]
    pub on_failure: OnFailure,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escrow: Option<Escrow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepare: Option<Prepare>,
}

impl StepSpec {
    pub fn new(name: &str, command: TypedCommand) -> Self {
        Self { name: name.into(), command, timeout_secs: DEFAULT_TIMEOUT_SECS, on_failure: OnFailure::Abort, escrow: None, prepare: None }
    }

    fn keep_going(mut self) -> Self {
        self.on_failure = OnFailure::Continue;
        self
    }
}

/// A kind of workflow and its steps.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Spec {
    /// What it is called: a built-in (`inventory`, `lost_mode`, ...) or `custom:<name>`. One workflow of a kind runs on a
    /// device at a time.
    pub kind: String,
    pub steps: Vec<StepSpec>,
}

pub const KIND_INVENTORY: &str = "inventory";
pub const KIND_LOST_MODE: &str = "lost_mode";
pub const KIND_FILEVAULT_ROTATE: &str = "filevault_rotate";
pub const KIND_RECOVERY_LOCK: &str = "recovery_lock";
pub const KIND_FIRMWARE_PASSWORD: &str = "firmware_password";
pub const KIND_ACTIVATION_LOCK_BYPASS: &str = "activation_lock_bypass";
pub const KIND_DEVICE_LOCK: &str = "device_lock";

pub const BUILTIN_KINDS: &[&str] = &[KIND_INVENTORY, KIND_LOST_MODE, KIND_FILEVAULT_ROTATE, KIND_RECOVERY_LOCK, KIND_FIRMWARE_PASSWORD, KIND_ACTIVATION_LOCK_BYPASS, KIND_DEVICE_LOCK];

/// The names of the secrets the built-in workflows keep sealed beside the steps.
pub const SECRET_UNLOCK: &str = "unlock";
pub const SECRET_CURRENT: &str = "current";
pub const SECRET_NEW: &str = "new";
pub const SECRET_PIN: &str = "pin";

impl Spec {
    /// Everything wrong with the workflow; empty when it is fine.
    pub fn problems(&self) -> Vec<Problem> {
        let mut p = Vec::new();
        let custom = self.kind.strip_prefix("custom:");
        if !(BUILTIN_KINDS.contains(&self.kind.as_str()) || custom.is_some_and(|n| !n.is_empty() && n.len() <= 64 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))) {
            p.push(Problem { path: "kind".into(), message: "is a built-in workflow, or custom:<name> of letters, digits, '-' and '_'".into() });
        }
        if self.steps.is_empty() {
            p.push(Problem { path: "steps".into(), message: "name at least one step".into() });
        }
        if self.steps.len() > MAX_STEPS {
            p.push(Problem { path: "steps".into(), message: format!("at most {MAX_STEPS} steps") });
        }
        for (i, s) in self.steps.iter().enumerate() {
            for mut q in s.command.problems() {
                q.path = if q.path.is_empty() { format!("steps[{i}].command") } else { format!("steps[{i}].command.{}", q.path) };
                p.push(q);
            }
            if !(MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS).contains(&s.timeout_secs) {
                p.push(Problem { path: format!("steps[{i}].timeout_secs"), message: format!("is {MIN_TIMEOUT_SECS} to {MAX_TIMEOUT_SECS} seconds") });
            }
            if s.name.len() > 100 {
                p.push(Problem { path: format!("steps[{i}].name"), message: "is at most 100 characters".into() });
            }
            if s.command.answer_is_secret() && !matches!(s.escrow, Some(Escrow::FromAnswer { .. })) {
                p.push(Problem { path: format!("steps[{i}].escrow"), message: format!("{} answers with a secret: say which vault entry the answer is filed in", s.command.request_type()) });
            }
            if s.prepare.is_some() && !matches!(s.command, TypedCommand::RotateFileVaultKey { .. }) {
                p.push(Problem { path: format!("steps[{i}].prepare"), message: "only a FileVault rotation needs its reply key made".into() });
            }
        }
        p
    }

    /// The names of the secrets the steps ask for and that a caller or the app must supply (the placeholders in the
    /// commands, and the `Generated` escrows).
    pub fn generated_secrets(&self) -> Vec<String> {
        let mut v: Vec<String> = self.steps.iter().filter_map(|s| if let Some(Escrow::Generated { secret, .. }) = &s.escrow { Some(secret.clone()) } else { None }).collect();
        v.sort();
        v.dedup();
        v
    }
}

/// Facts about the device: platform, queries... nothing. Asks what is installed and how it is set up, one query after the
/// other. Every step may fail (a tvOS device has no `InstalledApplicationList`) without stopping the rest.
pub fn inventory() -> Spec {
    let queries = ["DeviceName", "OSVersion", "BuildVersion", "ModelName", "Model", "SerialNumber", "IsSupervised", "IsMultiUser", "AvailableDeviceCapacity", "BatteryLevel", "IsActivationLockEnabled", "IsDeviceLocatorServiceEnabled"];
    Spec {
        kind: KIND_INVENTORY.into(),
        steps: vec![
            StepSpec::new("device information", TypedCommand::DeviceInformation { queries: queries.iter().map(|q| (*q).to_owned()).collect() }).keep_going(),
            StepSpec::new("installed applications", TypedCommand::InstalledApplicationList { identifiers: vec![], managed_apps_only: false }).keep_going(),
            StepSpec::new("profiles", TypedCommand::ProfileList { managed_only: false }).keep_going(),
            StepSpec::new("security info", TypedCommand::SecurityInfo).keep_going(),
        ],
    }
}

/// Turns on Lost Mode and asks where the device is. Locating works only in Lost Mode, so it is the second step, and a device
/// that cannot say where it is does not undo the lock.
pub fn lost_mode(message: &str, phone_number: &str, footnote: &str) -> Spec {
    Spec {
        kind: KIND_LOST_MODE.into(),
        steps: vec![
            StepSpec::new("enable Lost Mode", TypedCommand::EnableLostMode { message: message.into(), phone_number: phone_number.into(), footnote: footnote.into() }),
            StepSpec::new("locate", TypedCommand::DeviceLocation).keep_going(),
        ],
    }
}

/// Asks a supervised device for its Activation Lock bypass code and files it.
pub fn activation_lock_bypass() -> Spec {
    let mut s = StepSpec::new("ask for the bypass code", TypedCommand::ActivationLockBypassCode);
    s.escrow = Some(Escrow::FromAnswer { vault: SecretKind::ActivationLockBypassCode });
    Spec { kind: KIND_ACTIVATION_LOCK_BYPASS.into(), steps: vec![s] }
}

/// Rotates a Mac's personal FileVault recovery key. `with_unlock` says that a password to unlock FileVault is held under
/// [`SECRET_UNLOCK`] (the previous recovery key accepts as one).
pub fn filevault_rotate(with_unlock: bool) -> Spec {
    let mut s = StepSpec::new(
        "rotate the recovery key",
        TypedCommand::RotateFileVaultKey { key_type: FileVaultKeyType::Personal, password: with_unlock.then(|| secret_placeholder(SECRET_UNLOCK)), reply_certificate: Vec::new() },
    );
    s.prepare = Some(Prepare::FileVaultReplyKey);
    s.escrow = Some(Escrow::FromAnswer { vault: SecretKind::FileVaultRecoveryKey });
    Spec { kind: KIND_FILEVAULT_ROTATE.into(), steps: vec![s] }
}

/// Sets, changes or clears a Mac's recovery lock. The new password is held under [`SECRET_NEW`] (empty when clearing), the
/// current one, if there is one, under [`SECRET_CURRENT`].
pub fn recovery_lock(has_current: bool) -> Spec {
    let mut s = StepSpec::new(
        "set the recovery lock",
        TypedCommand::SetRecoveryLock { current_password: has_current.then(|| secret_placeholder(SECRET_CURRENT)), new_password: Some(secret_placeholder(SECRET_NEW)) },
    );
    s.escrow = Some(Escrow::Generated { secret: SECRET_NEW.into(), vault: SecretKind::RecoveryLockPassword });
    Spec { kind: KIND_RECOVERY_LOCK.into(), steps: vec![s] }
}

/// The same for an Intel Mac's firmware password.
pub fn firmware_password(has_current: bool) -> Spec {
    let mut s = StepSpec::new(
        "set the firmware password",
        TypedCommand::SetFirmwarePassword { current_password: has_current.then(|| secret_placeholder(SECRET_CURRENT)), new_password: Some(secret_placeholder(SECRET_NEW)), allow_oroms: None },
    );
    s.escrow = Some(Escrow::Generated { secret: SECRET_NEW.into(), vault: SecretKind::FirmwarePassword });
    Spec { kind: KIND_FIRMWARE_PASSWORD.into(), steps: vec![s] }
}

/// Locks a device with a PIN the server makes and keeps, so the person who finds it (or the administrator) can unlock it.
pub fn device_lock(message: &str, phone_number: &str) -> Spec {
    let mut s = StepSpec::new("lock the device", TypedCommand::DeviceLock { pin: Some(secret_placeholder(SECRET_PIN)), message: message.into(), phone_number: phone_number.into() });
    s.escrow = Some(Escrow::Generated { secret: SECRET_PIN.into(), vault: SecretKind::DeviceLockPin });
    Spec { kind: KIND_DEVICE_LOCK.into(), steps: vec![s] }
}

/// Where the current step stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Its command has not been sent.
    Ready,
    /// Sent; the device has not finished it.
    Sent,
    /// The device has finished it (see [`Answer`]).
    Answered,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Sent => "sent",
            Self::Answered => "answered",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "ready" => Self::Ready,
            "sent" => Self::Sent,
            "answered" => Self::Answered,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Acknowledged,
    /// `Error` or `CommandFormatError`.
    Failed,
}

impl Answer {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Acknowledged => "acknowledged",
            Self::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "acknowledged" => Self::Acknowledged,
            "failed" => Self::Failed,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepResult {
    Ok,
    Failed,
    TimedOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalState {
    Succeeded,
    Failed,
    TimedOut,
}

impl FinalState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::TimedOut => "timed_out",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// Send this step's command.
    Send(usize),
    Finish(FinalState),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    /// Nothing to do yet: the command is out and the time is not up.
    Wait,
    /// The step's command has not been sent: send it.
    Send(usize),
    /// The step is over, with `result`; then `next`.
    Advance { step: usize, result: StepResult, next: Next },
}

/// What to do for a workflow whose current step is `step`, in `phase`, answered with `answer` (when answered), whose time is
/// up when `overdue`. A pure function of those, so every instance decides the same.
pub fn transition(steps: &[StepSpec], step: usize, phase: Phase, answer: Option<Answer>, overdue: bool) -> Transition {
    let Some(spec) = steps.get(step) else {
        return Transition::Advance { step, result: StepResult::Ok, next: Next::Finish(FinalState::Succeeded) };
    };
    let result = match (phase, answer) {
        (Phase::Ready, _) => return Transition::Send(step),
        (Phase::Answered, Some(Answer::Acknowledged)) => StepResult::Ok,
        (Phase::Answered, _) => StepResult::Failed,
        (Phase::Sent, _) if overdue => StepResult::TimedOut,
        (Phase::Sent, _) => return Transition::Wait,
    };
    let next = match (result, spec.on_failure) {
        (StepResult::Ok, _) | (_, OnFailure::Continue) => {
            if step + 1 < steps.len() {
                Next::Send(step + 1)
            } else {
                Next::Finish(FinalState::Succeeded)
            }
        }
        (StepResult::Failed, OnFailure::Abort) => Next::Finish(FinalState::Failed),
        (StepResult::TimedOut, OnFailure::Abort) => Next::Finish(FinalState::TimedOut),
    };
    Transition::Advance { step, result, next }
}

/// What to do with a step's escrow when the step ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscrowAction {
    Nothing,
    /// File the secret as the device's current one.
    Store,
    /// File it, marked as unconfirmed: the command may have been carried out.
    StoreUnconfirmed,
}

pub fn escrow_action(step: &StepSpec, result: StepResult) -> EscrowAction {
    match (&step.escrow, result) {
        (Some(Escrow::Generated { .. }), StepResult::Ok) => EscrowAction::Store,
        // A command the device never answered may still have been run: keep what it was given, but do not call it current.
        (Some(Escrow::Generated { .. }), StepResult::TimedOut) => EscrowAction::StoreUnconfirmed,
        _ => EscrowAction::Nothing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn two(first: OnFailure) -> Vec<StepSpec> {
        let mut a = StepSpec::new("a", TypedCommand::SecurityInfo);
        a.on_failure = first;
        vec![a, StepSpec::new("b", TypedCommand::ProfileList { managed_only: false })]
    }

    #[test]
    fn a_workflow_goes_one_step_at_a_time_in_order() {
        let steps = two(OnFailure::Abort);
        assert_eq!(transition(&steps, 0, Phase::Ready, None, false), Transition::Send(0));
        assert_eq!(transition(&steps, 0, Phase::Sent, None, false), Transition::Wait);
        assert_eq!(transition(&steps, 0, Phase::Answered, Some(Answer::Acknowledged), false), Transition::Advance { step: 0, result: StepResult::Ok, next: Next::Send(1) });
        assert_eq!(transition(&steps, 1, Phase::Answered, Some(Answer::Acknowledged), false), Transition::Advance { step: 1, result: StepResult::Ok, next: Next::Finish(FinalState::Succeeded) });
    }

    #[test]
    fn a_failed_step_aborts_or_is_passed_over_as_the_step_says() {
        let abort = two(OnFailure::Abort);
        assert_eq!(transition(&abort, 0, Phase::Answered, Some(Answer::Failed), false), Transition::Advance { step: 0, result: StepResult::Failed, next: Next::Finish(FinalState::Failed) });
        let go = two(OnFailure::Continue);
        assert_eq!(transition(&go, 0, Phase::Answered, Some(Answer::Failed), false), Transition::Advance { step: 0, result: StepResult::Failed, next: Next::Send(1) });
    }

    #[test]
    fn time_runs_out_only_for_a_command_that_was_sent() {
        let abort = two(OnFailure::Abort);
        assert_eq!(transition(&abort, 0, Phase::Sent, None, true), Transition::Advance { step: 0, result: StepResult::TimedOut, next: Next::Finish(FinalState::TimedOut) });
        assert_eq!(transition(&abort, 0, Phase::Ready, None, true), Transition::Send(0), "a step not yet sent is sent, however late");
        let go = two(OnFailure::Continue);
        assert_eq!(transition(&go, 0, Phase::Sent, None, true), Transition::Advance { step: 0, result: StepResult::TimedOut, next: Next::Send(1) });
        // An answer that arrived just as time ran out is the answer.
        assert_eq!(transition(&abort, 0, Phase::Answered, Some(Answer::Acknowledged), true), Transition::Advance { step: 0, result: StepResult::Ok, next: Next::Send(1) });
    }

    #[test]
    fn a_workflow_past_its_last_step_is_done() {
        assert_eq!(transition(&two(OnFailure::Abort), 2, Phase::Ready, None, false), Transition::Advance { step: 2, result: StepResult::Ok, next: Next::Finish(FinalState::Succeeded) });
    }

    #[test]
    fn step_uuids_are_stable_distinct_and_recognizable() {
        let u = step_uuid("wf-1", 0);
        assert!(u.starts_with(WORKFLOW_UUID_PREFIX));
        assert_eq!(u.len(), 36);
        assert_eq!(u, step_uuid("wf-1", 0));
        assert_ne!(u, step_uuid("wf-1", 1));
        assert_ne!(u, step_uuid("wf-2", 0));
        assert!(!u.starts_with(crate::desired::RECONCILE_UUID_PREFIX));
    }

    #[test]
    fn the_built_in_workflows_are_valid_and_keep_their_secrets_out_of_the_steps() {
        for spec in [inventory(), lost_mode("m", "", ""), activation_lock_bypass(), filevault_rotate(true), recovery_lock(true), firmware_password(false), device_lock("m", "")] {
            let p = spec.problems();
            // The FileVault step has no reply certificate until the worker makes one; that is the one thing it may lack.
            let p: Vec<_> = p.into_iter().filter(|q| !q.path.ends_with("reply_certificate")).collect();
            assert!(p.is_empty(), "{}: {p:?}", spec.kind);
            let text = serde_json::to_string(&spec).unwrap();
            assert!(!text.contains("password\":\"") || text.contains("{{secret:"), "{text}");
        }
        assert_eq!(recovery_lock(true).generated_secrets(), vec!["new".to_string()]);
        assert!(inventory().steps.iter().all(|s| s.on_failure == OnFailure::Continue));
        let rotate = filevault_rotate(false);
        assert_eq!(rotate.steps[0].prepare, Some(Prepare::FileVaultReplyKey));
    }

    #[test]
    fn a_workflow_is_checked_before_it_is_stored() {
        assert!(!Spec { kind: "nonsense".into(), steps: two(OnFailure::Abort) }.problems().is_empty());
        assert!(Spec { kind: "custom:x".into(), steps: two(OnFailure::Abort) }.problems().is_empty());
        assert!(!Spec { kind: "custom:x".into(), steps: vec![] }.problems().is_empty());
        let mut slow = two(OnFailure::Abort);
        slow[0].timeout_secs = 1;
        assert!(Spec { kind: "custom:x".into(), steps: slow }.problems().iter().any(|p| p.path == "steps[0].timeout_secs"));
        let mut secret_answer = vec![StepSpec::new("a", TypedCommand::ActivationLockBypassCode)];
        assert!(Spec { kind: "custom:y".into(), steps: secret_answer.clone() }.problems().iter().any(|p| p.path == "steps[0].escrow"), "an answer with a secret must be filed somewhere");
        secret_answer[0].escrow = Some(Escrow::FromAnswer { vault: SecretKind::ActivationLockBypassCode });
        assert!(Spec { kind: "custom:y".into(), steps: secret_answer }.problems().is_empty());
        let bad = vec![StepSpec::new("a", TypedCommand::RemoveProfile { identifier: String::new() })];
        assert!(Spec { kind: "custom:z".into(), steps: bad }.problems().iter().any(|p| p.path.starts_with("steps[0].command")));
    }

    #[test]
    fn a_secret_a_device_may_have_taken_is_not_lost() {
        let spec = recovery_lock(false);
        let step = &spec.steps[0];
        assert_eq!(escrow_action(step, StepResult::Ok), EscrowAction::Store);
        assert_eq!(escrow_action(step, StepResult::TimedOut), EscrowAction::StoreUnconfirmed);
        assert_eq!(escrow_action(step, StepResult::Failed), EscrowAction::Nothing, "the device said no: nothing changed on it");
        assert_eq!(escrow_action(&activation_lock_bypass().steps[0], StepResult::Ok), EscrowAction::Nothing, "an answer's secret is filed when the answer arrives");
    }

    #[test]
    fn phases_and_answers_round_trip() {
        for p in [Phase::Ready, Phase::Sent, Phase::Answered] {
            assert_eq!(Phase::parse(p.as_str()), Some(p));
        }
        for a in [Answer::Acknowledged, Answer::Failed] {
            assert_eq!(Answer::parse(a.as_str()), Some(a));
        }
    }
}
