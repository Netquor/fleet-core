//! Configuration from environment variables, all validated up front so a mistake is reported in full, in words,
//! before anything starts.
//!
//! Only what the process needs before it can reach the database is read here: `DATABASE_URL`,
//! `FLEETCORE_DB_MAX_CONNECTIONS`, `FLEETCORE_LISTEN`, `FLEETCORE_API_KEY` and `FLEETCORE_MASTER_KEY` (and
//! `RUST_LOG`, which the logger reads). Everything else is a setting in the database.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use std::net::SocketAddr;

/// What `migrate` needs.
#[derive(Debug, Clone)]
pub struct DbSettings {
    pub database_url: String,
    pub max_connections: u32,
}

#[derive(Clone)]
pub struct Settings {
    pub db: DbSettings,
    pub listen: SocketAddr,
    pub api_key: String,
    pub master_key: [u8; 32],
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("db", &"<hidden>")
            .field("listen", &self.listen)
            .field("api_key", &"<redacted>")
            .field("master_key", &"<redacted>")
            .finish()
    }
}

/// Every problem found, one line each.
#[derive(Debug, thiserror::Error)]
#[error("{}", .0.join("\n"))]
pub struct ConfigError(pub Vec<String>);

pub const MIN_API_KEY_LEN: usize = 32;

fn get(env: &dyn Fn(&str) -> Option<String>, name: &str) -> Option<String> {
    env(name).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

fn number<T: std::str::FromStr + PartialOrd + Copy + std::fmt::Display>(
    env: &dyn Fn(&str) -> Option<String>,
    name: &str,
    default: T,
    min: T,
    errors: &mut Vec<String>,
) -> T {
    match get(env, name) {
        None => default,
        Some(v) => match v.parse::<T>() {
            Ok(n) if n >= min => n,
            _ => {
                errors.push(format!("{name} must be a whole number of at least {min}, not {v:?}"));
                default
            }
        },
    }
}

impl DbSettings {
    pub fn from_lookup(env: &dyn Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let mut errors = Vec::new();
        let s = Self::collect(env, &mut errors);
        match s {
            Some(s) if errors.is_empty() => Ok(s),
            _ => Err(ConfigError(errors)),
        }
    }

    fn collect(env: &dyn Fn(&str) -> Option<String>, errors: &mut Vec<String>) -> Option<Self> {
        let max_connections = number(env, "FLEETCORE_DB_MAX_CONNECTIONS", 20u32, 1, errors);
        let database_url = get(env, "DATABASE_URL");
        match database_url {
            None => {
                errors.push("DATABASE_URL is not set: give the PostgreSQL connection string, for example postgres://user:password@host:5432/fleetcore".into());
                None
            }
            Some(u) if !(u.starts_with("postgres://") || u.starts_with("postgresql://")) => {
                errors.push("DATABASE_URL must start with postgres:// or postgresql://".into());
                None
            }
            Some(database_url) => Some(Self { database_url, max_connections }),
        }
    }
}

impl Settings {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(&|k| std::env::var(k).ok())
    }

    /// Reads settings through `env` (the process environment in production, a map in tests).
    pub fn from_lookup(env: &dyn Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let mut errors = Vec::new();
        let db = DbSettings::collect(env, &mut errors);

        let listen = match get(env, "FLEETCORE_LISTEN") {
            None => SocketAddr::from(([0, 0, 0, 0], 9000)),
            Some(v) => v.parse().unwrap_or_else(|_| {
                errors.push(format!("FLEETCORE_LISTEN must be an address and port such as 0.0.0.0:9000, not {v:?}"));
                SocketAddr::from(([0, 0, 0, 0], 9000))
            }),
        };

        let api_key = match get(env, "FLEETCORE_API_KEY") {
            None => {
                errors.push(format!("FLEETCORE_API_KEY is not set: choose a secret of at least {MIN_API_KEY_LEN} characters (the management API is closed without it)"));
                String::new()
            }
            Some(k) if k.chars().count() < MIN_API_KEY_LEN => {
                errors.push(format!("FLEETCORE_API_KEY is too short: use at least {MIN_API_KEY_LEN} characters"));
                String::new()
            }
            Some(k) => k,
        };

        let master_key = match get(env, "FLEETCORE_MASTER_KEY") {
            None => {
                errors.push("FLEETCORE_MASTER_KEY is not set: it seals stored secrets; create one with `fleetcore keygen` and keep it safe".into());
                [0; 32]
            }
            Some(v) => match STANDARD.decode(v.as_bytes()).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) {
                Some(k) => k,
                None => {
                    errors.push("FLEETCORE_MASTER_KEY must be base64 of exactly 32 bytes: create one with `fleetcore keygen`".into());
                    [0; 32]
                }
            },
        };

        match db {
            Some(db) if errors.is_empty() => Ok(Self { db, listen, api_key, master_key }),
            _ => Err(ConfigError(errors)),
        }
    }
}

/// What a command that touches the database and the sealed secrets but serves nobody needs (`migrate-from`): the database and the
/// master key. The API key and the listen address are not asked for.
pub fn db_and_master_key(env: &dyn Fn(&str) -> Option<String>) -> Result<(DbSettings, [u8; 32]), ConfigError> {
    let mut errors = Vec::new();
    let db = DbSettings::collect(env, &mut errors);
    let key = match get(env, "FLEETCORE_MASTER_KEY") {
        None => {
            errors.push("FLEETCORE_MASTER_KEY is not set: the loaded tokens are sealed with it; use the key the server runs with".into());
            None
        }
        Some(v) => match STANDARD.decode(v.as_bytes()).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) {
            Some(k) => Some(k),
            None => {
                errors.push("FLEETCORE_MASTER_KEY must be base64 of exactly 32 bytes".into());
                None
            }
        },
    };
    match (db, key) {
        (Some(db), Some(key)) if errors.is_empty() => Ok((db, key)),
        _ => Err(ConfigError(errors)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const KEY32: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="; // bytes 0..32

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        move |k| m.get(k).cloned()
    }

    fn base() -> Vec<(&'static str, &'static str)> {
        vec![
            ("DATABASE_URL", "postgres://u:p@h/db"),
            ("FLEETCORE_API_KEY", "0123456789abcdef0123456789abcdef"),
            ("FLEETCORE_MASTER_KEY", KEY32),
        ]
    }

    #[test]
    fn defaults() {
        let s = Settings::from_lookup(&env(&base())).unwrap();
        assert_eq!(s.db.max_connections, 20);
        assert_eq!(s.listen.to_string(), "0.0.0.0:9000");
        assert_eq!(s.master_key[31], 31);
        assert!(!format!("{s:?}").contains("0123456789abcdef"));
    }

    #[test]
    fn every_setting() {
        let mut v = base();
        v.extend([("FLEETCORE_DB_MAX_CONNECTIONS", "5"), ("FLEETCORE_LISTEN", "127.0.0.1:8080")]);
        let s = Settings::from_lookup(&env(&v)).unwrap();
        assert_eq!(s.db.max_connections, 5);
        assert_eq!(s.listen.port(), 8080);
    }

    #[test]
    fn options_that_became_settings_are_ignored() {
        // They are settings now (device.cert_source, push.apns_url, log.format, events.retention_days).
        let mut v = base();
        v.extend([("FLEETCORE_CERT_SOURCE", "mtls"), ("FLEETCORE_APNS_URL", "ftp://x"), ("FLEETCORE_LOG", "xml"), ("FLEETCORE_EVENT_RETENTION_DAYS", "week")]);
        assert!(Settings::from_lookup(&env(&v)).is_ok());
    }

    #[test]
    fn all_problems_are_reported_together() {
        let e = Settings::from_lookup(&env(&[("FLEETCORE_API_KEY", "short"), ("FLEETCORE_MASTER_KEY", "bm90MzJieXRlcw==")])).unwrap_err();
        let text = e.to_string();
        assert!(text.contains("DATABASE_URL is not set"), "{text}");
        assert!(text.contains("FLEETCORE_API_KEY is too short"), "{text}");
        assert!(text.contains("FLEETCORE_MASTER_KEY must be base64 of exactly 32 bytes"), "{text}");
        assert_eq!(e.0.len(), 3);
    }

    #[test]
    fn bad_values() {
        for (name, value) in [("FLEETCORE_LISTEN", "nowhere"), ("FLEETCORE_DB_MAX_CONNECTIONS", "0"), ("DATABASE_URL", "mysql://x")] {
            let mut v: Vec<_> = base().into_iter().filter(|(k, _)| *k != name).collect();
            v.push((name, value));
            let e = Settings::from_lookup(&env(&v)).unwrap_err();
            assert_eq!(e.0.len(), 1, "{name}: {e}");
            assert!(e.0[0].contains(name) || name == "DATABASE_URL", "{e}");
        }
    }

    #[test]
    fn migrate_needs_only_the_database() {
        assert!(DbSettings::from_lookup(&env(&[("DATABASE_URL", "postgres://x/y")])).is_ok());
        assert!(DbSettings::from_lookup(&env(&[])).is_err());
    }
}
