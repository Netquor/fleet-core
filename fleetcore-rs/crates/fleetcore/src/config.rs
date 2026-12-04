//! Configuration from environment variables, all validated up front so a mistake is reported in full, in words,
//! before anything starts.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use fc_http::CertSource;
use std::net::SocketAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Json,
}

/// Where wake-ups go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Apns {
    /// APNs at this base URL (production unless overridden).
    Url(String),
    /// No wake-ups are sent (they are logged as failed and dropped after a few tries).
    Disabled,
}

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
    pub cert_source: CertSource,
    pub apns: Apns,
    pub log: LogFormat,
    pub event_retention_days: u64,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("db", &"<hidden>")
            .field("listen", &self.listen)
            .field("api_key", &"<redacted>")
            .field("master_key", &"<redacted>")
            .field("cert_source", &self.cert_source)
            .field("apns", &self.apns)
            .field("log", &self.log)
            .field("event_retention_days", &self.event_retention_days)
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

        let cert_source = match get(env, "FLEETCORE_CERT_SOURCE") {
            None => CertSource::Signature,
            Some(v) => CertSource::parse(&v).unwrap_or_else(|e| {
                errors.push(format!("FLEETCORE_CERT_SOURCE: {e}"));
                CertSource::Signature
            }),
        };

        let apns = match get(env, "FLEETCORE_APNS_URL") {
            None => Apns::Url(fc_push::PRODUCTION_URL.to_owned()),
            Some(v) if v.eq_ignore_ascii_case("disabled") => Apns::Disabled,
            Some(v) if v.starts_with("https://") || v.starts_with("http://") => Apns::Url(v.trim_end_matches('/').to_owned()),
            Some(v) => {
                errors.push(format!("FLEETCORE_APNS_URL must be an http(s) URL or `disabled`, not {v:?}"));
                Apns::Disabled
            }
        };

        let log = match get(env, "FLEETCORE_LOG").as_deref() {
            None | Some("text") => LogFormat::Text,
            Some("json") => LogFormat::Json,
            Some(v) => {
                errors.push(format!("FLEETCORE_LOG must be `text` or `json`, not {v:?}"));
                LogFormat::Text
            }
        };

        let event_retention_days = number(env, "FLEETCORE_EVENT_RETENTION_DAYS", 7u64, 1, &mut errors);

        match db {
            Some(db) if errors.is_empty() => Ok(Self { db, listen, api_key, master_key, cert_source, apns, log, event_retention_days }),
            _ => Err(ConfigError(errors)),
        }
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
        assert_eq!(s.cert_source, CertSource::Signature);
        assert_eq!(s.apns, Apns::Url("https://api.push.apple.com".into()));
        assert_eq!(s.log, LogFormat::Text);
        assert_eq!(s.event_retention_days, 7);
        assert_eq!(s.master_key[31], 31);
        assert!(!format!("{s:?}").contains("0123456789abcdef"));
    }

    #[test]
    fn every_setting() {
        let mut v = base();
        v.extend([
            ("FLEETCORE_DB_MAX_CONNECTIONS", "5"),
            ("FLEETCORE_LISTEN", "127.0.0.1:8080"),
            ("FLEETCORE_CERT_SOURCE", "header:X-Client-Cert"),
            ("FLEETCORE_APNS_URL", "http://127.0.0.1:2197/"),
            ("FLEETCORE_LOG", "json"),
            ("FLEETCORE_EVENT_RETENTION_DAYS", "30"),
        ]);
        let s = Settings::from_lookup(&env(&v)).unwrap();
        assert_eq!((s.db.max_connections, s.event_retention_days), (5, 30));
        assert_eq!(s.listen.port(), 8080);
        assert_eq!(s.cert_source, CertSource::Header("X-Client-Cert".into()));
        assert_eq!(s.apns, Apns::Url("http://127.0.0.1:2197".into()));
        assert_eq!(s.log, LogFormat::Json);
        let mut v = base();
        v.push(("FLEETCORE_APNS_URL", "disabled"));
        assert_eq!(Settings::from_lookup(&env(&v)).unwrap().apns, Apns::Disabled);
    }

    #[test]
    fn all_problems_are_reported_together() {
        let e = Settings::from_lookup(&env(&[("FLEETCORE_API_KEY", "short"), ("FLEETCORE_MASTER_KEY", "bm90MzJieXRlcw=="), ("FLEETCORE_CERT_SOURCE", "mtls")])).unwrap_err();
        let text = e.to_string();
        assert!(text.contains("DATABASE_URL is not set"), "{text}");
        assert!(text.contains("FLEETCORE_API_KEY is too short"), "{text}");
        assert!(text.contains("FLEETCORE_MASTER_KEY must be base64 of exactly 32 bytes"), "{text}");
        assert!(text.contains("mtls is not supported"), "{text}");
        assert_eq!(e.0.len(), 4);
    }

    #[test]
    fn bad_values() {
        for (name, value) in [
            ("FLEETCORE_LISTEN", "nowhere"),
            ("FLEETCORE_LOG", "xml"),
            ("FLEETCORE_DB_MAX_CONNECTIONS", "0"),
            ("FLEETCORE_EVENT_RETENTION_DAYS", "week"),
            ("FLEETCORE_APNS_URL", "ftp://x"),
            ("DATABASE_URL", "mysql://x"),
        ] {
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
