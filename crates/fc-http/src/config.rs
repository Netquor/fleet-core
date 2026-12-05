use std::time::Duration;

/// What the HTTP edge is tuned with that is not a setting. `HttpConfig::new(api_key)` gives production defaults.
///
/// What a device request is checked against (`device.cert_source`, `device.cert_header`, `device.max_body_bytes`) is
/// read from the settings snapshot on every request, so a change applies at once and needs no restart.
#[derive(Clone)]
pub struct HttpConfig {
    /// The management API key (HTTP Basic password or Bearer token). Must not be empty.
    pub api_key: String,
    /// How long `/readyz` waits for the database. Default 2 s.
    pub ready_timeout: Duration,
    /// How often an open event stream re-reads when no notification came, so a missed `NOTIFY` only costs this.
    /// Default 2 s.
    pub event_poll_interval: Duration,
    /// Batch size when the caller names none. Default 500.
    pub event_default_batch: u32,
    /// Largest batch a caller may ask for. Default 5000.
    pub event_max_batch: u32,
    /// An idle event stream sends a heartbeat this often: a batch with no events that carries the resume cursor (when
    /// there is one). A reader must accept an empty batch. It keeps load balancers from dropping the connection and
    /// lets the server notice a client that went away. Default 15 s.
    pub event_heartbeat: Duration,
}

impl HttpConfig {
    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            api_key: api_key.into(),
            ready_timeout: Duration::from_secs(2),
            event_poll_interval: Duration::from_secs(2),
            event_default_batch: 500,
            event_max_batch: 5000,
            event_heartbeat: Duration::from_secs(15),
        }
    }
}

impl std::fmt::Debug for HttpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpConfig")
            .field("api_key", &"<redacted>")
            .field("ready_timeout", &self.ready_timeout)
            .field("event_poll_interval", &self.event_poll_interval)
            .field("event_default_batch", &self.event_default_batch)
            .field("event_max_batch", &self.event_max_batch)
            .field("event_heartbeat", &self.event_heartbeat)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_hides_the_key() {
        assert!(!format!("{:?}", HttpConfig::new("super-secret-key")).contains("super-secret"));
    }
}
