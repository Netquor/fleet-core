//! Logging that starts before the database is reachable and learns its format from the settings afterwards.
//!
//! The format is the `log.format` setting, which lives in the database, so the process starts with text on stderr
//! and swaps in the configured format once the settings are read ([`Logging::apply`]). `RUST_LOG` picks the level
//! throughout. The setting is read once at start (it is marked as needing a restart).

use tracing_subscriber::prelude::*;
use tracing_subscriber::{fmt, reload, EnvFilter, Layer, Registry};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Json,
}

impl LogFormat {
    /// The value of `log.format`; anything unknown is text.
    pub fn parse(s: &str) -> Self {
        if s.eq_ignore_ascii_case("json") {
            Self::Json
        } else {
            Self::Text
        }
    }
}

type Boxed = Box<dyn Layer<Registry> + Send + Sync>;

fn layer(format: LogFormat) -> Boxed {
    match format {
        LogFormat::Json => Box::new(fmt::layer().json().with_writer(std::io::stderr)),
        LogFormat::Text => Box::new(fmt::layer().with_writer(std::io::stderr)),
    }
}

/// The installed subscriber's way to change format.
pub struct Logging {
    handle: reload::Handle<Boxed, Registry>,
}

/// Installs text logging to stderr. Call once, first thing.
pub fn init() -> Logging {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let (layer, handle) = reload::Layer::new(layer(LogFormat::Text));
    tracing_subscriber::registry().with(layer).with(filter).init();
    Logging { handle }
}

impl Logging {
    /// Switches to `format`. Lines logged before this stay text.
    pub fn apply(&self, format: LogFormat) {
        if let Err(e) = self.handle.reload(layer(format)) {
            tracing::warn!(error = %e, "could not switch the log format");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(LogFormat::parse("json"), LogFormat::Json);
        assert_eq!(LogFormat::parse("JSON"), LogFormat::Json);
        assert_eq!(LogFormat::parse("text"), LogFormat::Text);
        assert_eq!(LogFormat::parse("anything else"), LogFormat::Text);
    }
}
