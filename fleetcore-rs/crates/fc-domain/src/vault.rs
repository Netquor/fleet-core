//! The vault's vocabulary: which secrets a device management server ends up holding for a device, what may be said about
//! one without revealing it, and the rules for asking for it. No storage and no cryptography here.

use serde::{Deserialize, Serialize};

/// What is escrowed. Each is a secret that someone locked out of a device needs, or that a workflow needs to rotate it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    /// The personal recovery key of a Mac's FileVault volume.
    FileVaultRecoveryKey,
    /// The bootstrap token a Mac escrowed with the server (kept with the enrollment, not in the vault's own table).
    BootstrapToken,
    /// The code that reactivates a supervised device whose Activation Lock the owner cannot clear.
    ActivationLockBypassCode,
    /// The PIN a device was locked with.
    DeviceLockPin,
    /// The recovery lock password of an Apple silicon Mac.
    RecoveryLockPassword,
    /// The firmware password of an Intel Mac.
    FirmwarePassword,
}

impl SecretKind {
    pub const ALL: [SecretKind; 6] = [Self::FileVaultRecoveryKey, Self::BootstrapToken, Self::ActivationLockBypassCode, Self::DeviceLockPin, Self::RecoveryLockPassword, Self::FirmwarePassword];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::FileVaultRecoveryKey => "filevault_recovery_key",
            Self::BootstrapToken => "bootstrap_token",
            Self::ActivationLockBypassCode => "activation_lock_bypass_code",
            Self::DeviceLockPin => "device_lock_pin",
            Self::RecoveryLockPassword => "recovery_lock_password",
            Self::FirmwarePassword => "firmware_password",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// The workflow that makes a new one on the device, where Apple has a command for it. A bootstrap token is made by the
    /// Mac itself, and a lock PIN is chosen when a device is locked, so neither is rotated.
    pub fn rotation(self) -> Option<&'static str> {
        match self {
            Self::FileVaultRecoveryKey => Some("filevault_rotate"),
            Self::RecoveryLockPassword => Some("recovery_lock"),
            Self::FirmwarePassword => Some("firmware_password"),
            Self::ActivationLockBypassCode => Some("activation_lock_bypass"),
            Self::BootstrapToken | Self::DeviceLockPin => None,
        }
    }
}

/// The least a reason must say: it is recorded with who asked, and "x" tells an auditor nothing.
pub const MIN_REASON_CHARS: usize = 8;
pub const MAX_REASON_CHARS: usize = 1000;

/// The reason, trimmed, or what is wrong with it.
pub fn check_reason(reason: &str) -> Result<String, String> {
    let r = reason.trim();
    if r.chars().count() < MIN_REASON_CHARS {
        return Err(format!("say why the secret is needed (at least {MIN_REASON_CHARS} characters): the reason is recorded with who asked"));
    }
    if r.chars().count() > MAX_REASON_CHARS {
        return Err(format!("the reason is at most {MAX_REASON_CHARS} characters"));
    }
    Ok(r.to_owned())
}

/// Who asked: the actor of the management call. A secret is not revealed to nobody.
pub fn check_actor(actor: &str) -> Result<String, String> {
    let a = actor.trim();
    if a.is_empty() || a == "unknown" {
        return Err("say who is asking (the X-Actor header): the reveal is recorded with it".into());
    }
    Ok(a.to_owned())
}

/// Letters and digits that cannot be misread (no `l`, `1`, `I`, `O`, `0`, `o`).
const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// A random password of `len` characters from a source of random bytes. Bytes past the largest multiple of the alphabet's
/// size are skipped, so every character is equally likely.
pub fn random_password(len: usize, next: &mut impl FnMut() -> u8) -> String {
    let limit = (256 / ALPHABET.len()) * ALPHABET.len();
    let mut out = String::with_capacity(len);
    while out.len() < len {
        let b = usize::from(next());
        if b < limit {
            out.push(char::from(ALPHABET[b % ALPHABET.len()]));
        }
    }
    out
}

/// A random PIN of `len` digits.
pub fn random_pin(len: usize, next: &mut impl FnMut() -> u8) -> String {
    let mut out = String::with_capacity(len);
    while out.len() < len {
        let b = next();
        if b < 250 {
            out.push(char::from(b'0' + b % 10));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_round_trip_and_name_their_rotation() {
        for k in SecretKind::ALL {
            assert_eq!(SecretKind::parse(k.as_str()), Some(k));
        }
        assert_eq!(SecretKind::parse("nope"), None);
        assert_eq!(SecretKind::FileVaultRecoveryKey.rotation(), Some("filevault_rotate"));
        assert_eq!(SecretKind::BootstrapToken.rotation(), None);
        assert_eq!(SecretKind::DeviceLockPin.rotation(), None);
    }

    #[test]
    fn a_reveal_needs_a_reason_and_a_person() {
        assert!(check_reason("   x ").is_err());
        assert!(check_reason("short").is_err());
        assert_eq!(check_reason("  Ticket 4411: user locked out  ").unwrap(), "Ticket 4411: user locked out");
        assert!(check_reason(&"a".repeat(1001)).is_err());
        assert!(check_actor("").is_err() && check_actor("unknown").is_err());
        assert_eq!(check_actor(" alice ").unwrap(), "alice");
    }

    #[test]
    fn random_text_uses_only_what_it_should() {
        let mut n = 0u8;
        let mut next = move || {
            n = n.wrapping_add(37);
            n
        };
        let p = random_password(16, &mut next);
        assert_eq!(p.len(), 16);
        assert!(p.bytes().all(|b| ALPHABET.contains(&b)));
        let pin = random_pin(6, &mut next);
        assert_eq!(pin.len(), 6);
        assert!(pin.bytes().all(|b| b.is_ascii_digit()));
        // Bytes that would make some characters likelier are skipped, not used.
        let mut high = [255u8, 255, 3, 4].into_iter().cycle();
        assert_eq!(random_pin(2, &mut || high.next().unwrap()), "34");
    }
}
