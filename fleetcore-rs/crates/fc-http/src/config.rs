use std::time::Duration;

/// Where a device's identity certificate comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertSource {
    /// The `Mdm-Signature` header: a detached CMS signature over the body that carries the certificate. Works
    /// behind any proxy, and is the default.
    Signature,
    /// A proxy that ended TLS passes the client certificate in this header (URL-escaped PEM or RFC 9440).
    Header(String),
}

impl CertSource {
    /// Parses `signature` or `header:<Header-Name>`. `mtls` is not supported yet and says so.
    pub fn parse(s: &str) -> Result<Self, String> {
        let t = s.trim();
        if t.eq_ignore_ascii_case("signature") {
            return Ok(Self::Signature);
        }
        if let Some(name) = t.strip_prefix("header:") {
            let name = name.trim();
            if name.is_empty() {
                return Err("`header:` needs a header name, for example header:X-Client-Cert".into());
            }
            return Ok(Self::Header(name.to_owned()));
        }
        if t.eq_ignore_ascii_case("mtls") {
            return Err("mtls is not supported in this release: use `signature` or `header:<Header-Name>`".into());
        }
        Err(format!("unknown certificate source {t:?}: use `signature` or `header:<Header-Name>`"))
    }
}

/// Everything the HTTP edge can be tuned with. `HttpConfig::new(api_key)` gives production defaults.
#[derive(Clone)]
pub struct HttpConfig {
    pub cert_source: CertSource,
    /// The management API key (HTTP Basic password or Bearer token). Must not be empty.
    pub api_key: String,
    /// Largest device request body accepted; more is answered 413. Default 4 MiB.
    pub max_body_bytes: usize,
    /// How long `/readyz` waits for the database. Default 2 s.
    pub ready_timeout: Duration,
    /// How often an open event stream re-reads when no notification came, so a missed `NOTIFY` only costs this.
    /// Default 2 s.
    pub event_poll_interval: Duration,
    /// Batch size when the caller names none. Default 500.
    pub event_default_batch: u32,
    /// Largest batch a caller may ask for. Default 5000.
    pub event_max_batch: u32,
    /// An idle event stream sends an empty batch (carrying the resume cursor) this often. It keeps load
    /// balancers from dropping the connection and lets the server notice a client that went away. Default 15 s.
    pub event_heartbeat: Duration,
}

impl HttpConfig {
    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            cert_source: CertSource::Signature,
            api_key: api_key.into(),
            max_body_bytes: 4 * 1024 * 1024,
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
            .field("cert_source", &self.cert_source)
            .field("api_key", &"<redacted>")
            .field("max_body_bytes", &self.max_body_bytes)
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
    fn cert_sources() {
        assert_eq!(CertSource::parse("signature"), Ok(CertSource::Signature));
        assert_eq!(CertSource::parse(" Signature "), Ok(CertSource::Signature));
        assert_eq!(CertSource::parse("header:X-Client-Cert"), Ok(CertSource::Header("X-Client-Cert".into())));
        assert!(CertSource::parse("header:").is_err());
        assert!(CertSource::parse("mtls").unwrap_err().contains("not supported"));
        assert!(CertSource::parse("nope").is_err());
    }

    #[test]
    fn debug_hides_the_key() {
        assert!(!format!("{:?}", HttpConfig::new("super-secret-key")).contains("super-secret"));
    }
}
