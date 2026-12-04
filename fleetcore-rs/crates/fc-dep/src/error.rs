use std::error::Error as _;
use std::time::Duration;

/// Everything a call to Apple's DEP API can come to, with the cases a sync loop must tell apart kept apart.
///
/// No variant holds a credential, a session token or a request URL.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum DepError {
    /// 400 `EXPIRED_CURSOR`: the cursor is older than Apple keeps (seven days). Start over with a fetch.
    #[error("the cursor has expired")]
    ExpiredCursor,
    /// 400 `EXHAUSTED_CURSOR`: a fetch cursor that already returned every device. Continue with a sync.
    #[error("the cursor has returned all devices")]
    ExhaustedCursor,
    /// 400 `INVALID_CURSOR`. Start over with a fetch.
    #[error("the cursor is invalid")]
    InvalidCursor,
    /// 403 `T_C_NOT_SIGNED`: an administrator must accept Apple's new terms and conditions in the portal.
    #[error("Apple's terms and conditions must be accepted in the portal")]
    TermsNotSigned,
    /// 403 `ACCESS_DENIED`: the token's server may not do this.
    #[error("access denied")]
    AccessDenied,
    /// 401, or `/session` refused the signature: the token is expired, revoked, or replaced by a newer one.
    #[error("unauthorized: the server token is expired or revoked")]
    Unauthorized,
    /// 429. Wait `retry_after` (when Apple said how long) before the next call.
    #[error("rate limited")]
    RateLimited { retry_after: Option<Duration> },
    /// 5xx.
    #[error("Apple server error {status}")]
    Server { status: u16, body: String },
    /// Any other non-success status: a request Apple refused.
    #[error("Apple refused the request: HTTP {status}{}", code_suffix(.code))]
    Http { status: u16, code: Option<String>, body: String },
    /// The request did not finish within the configured time.
    #[error("the request timed out")]
    Timeout,
    /// Could not connect or the connection broke. The text names the cause, never the URL.
    #[error("network error: {0}")]
    Network(String),
    /// Apple answered 2xx with a body that is not what was expected.
    #[error("unexpected response: {0}")]
    Decode(String),
    /// The caller passed something Apple would refuse (too many serials, a profile without a name). Nothing was sent.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// The client could not be built (bad URL, bad certificate).
    #[error("configuration error: {0}")]
    Config(String),
}

fn code_suffix(code: &Option<String>) -> String {
    code.as_ref().map(|c| format!(" ({c})")).unwrap_or_default()
}

impl DepError {
    /// True for failures worth retrying later without anyone changing anything (not for 4xx, tokens, terms).
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::RateLimited { .. } | Self::Server { .. } | Self::Timeout | Self::Network(_))
    }

    /// True when a person must act: renew the token, accept terms, fix access.
    pub fn needs_operator(&self) -> bool {
        matches!(self, Self::Unauthorized | Self::TermsNotSigned | Self::AccessDenied)
    }

    /// True for the three cursor errors.
    pub fn is_cursor_error(&self) -> bool {
        matches!(self, Self::ExpiredCursor | Self::ExhaustedCursor | Self::InvalidCursor)
    }
}

/// Apple's error bodies are a bare code (`EXPIRED_CURSOR`), sometimes JSON-quoted. NanoDEP searches the body for the
/// code, so this does too. A body is looked at only to the first KiB.
fn body_has(body: &[u8], code: &str) -> bool {
    let body = &body[..body.len().min(1024)];
    body.windows(code.len()).any(|w| w == code.as_bytes())
}

/// A short, printable excerpt of an error body for diagnostics.
fn excerpt(body: &[u8]) -> String {
    String::from_utf8_lossy(&body[..body.len().min(200)]).chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

/// True when a 403 means "this session token is not known" rather than a permission problem. NanoDEP re-authenticates
/// on exactly this (the body `FORBIDDEN`, seen from Apple's simulator and after a session lapses).
pub(crate) fn is_session_forbidden(status: u16, body: &[u8]) -> bool {
    status == 403 && body_has(body, "FORBIDDEN") && !body_has(body, "T_C_NOT_SIGNED") && !body_has(body, "ACCESS_DENIED")
}

/// Maps a non-success HTTP answer to an error. Pure.
pub(crate) fn classify(status: u16, retry_after: Option<&str>, body: &[u8]) -> DepError {
    match status {
        401 => DepError::Unauthorized,
        403 if body_has(body, "T_C_NOT_SIGNED") => DepError::TermsNotSigned,
        403 if body_has(body, "ACCESS_DENIED") => DepError::AccessDenied,
        403 if is_session_forbidden(status, body) => DepError::Unauthorized,
        400 if body_has(body, "EXPIRED_CURSOR") => DepError::ExpiredCursor,
        400 if body_has(body, "EXHAUSTED_CURSOR") => DepError::ExhaustedCursor,
        400 if body_has(body, "INVALID_CURSOR") => DepError::InvalidCursor,
        429 => DepError::RateLimited { retry_after: retry_after.and_then(parse_retry_after) },
        500..=599 => DepError::Server { status, body: excerpt(body) },
        _ => {
            let text = excerpt(body);
            let t = text.trim().trim_matches('"');
            let code = (!t.is_empty() && t.len() <= 64 && t.chars().all(|c| c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit())).then(|| t.to_owned());
            DepError::Http { status, code, body: text }
        }
    }
}

/// `Retry-After` is whole seconds or an HTTP date.
pub(crate) fn parse_retry_after(v: &str) -> Option<Duration> {
    let v = v.trim();
    if let Ok(s) = v.parse::<u64>() {
        return Some(Duration::from_secs(s));
    }
    let at = httpdate::parse_http_date(v).ok()?;
    Some(at.duration_since(std::time::SystemTime::now()).unwrap_or(Duration::ZERO))
}

/// A transport error with its causes, without the URL.
pub(crate) fn transport(e: reqwest::Error) -> DepError {
    if e.is_timeout() {
        return DepError::Timeout;
    }
    let e = e.without_url();
    let mut out = String::from(if e.is_connect() { "connect" } else { "request" });
    let mut src = e.source();
    while let Some(s) = src {
        out.push_str(": ");
        out.push_str(&s.to_string());
        src = s.source();
    }
    DepError::Network(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_apples_codes() {
        assert_eq!(classify(400, None, b"EXPIRED_CURSOR"), DepError::ExpiredCursor);
        assert_eq!(classify(400, None, b"\"EXHAUSTED_CURSOR\""), DepError::ExhaustedCursor);
        assert_eq!(classify(400, None, b"INVALID_CURSOR"), DepError::InvalidCursor);
        assert_eq!(classify(403, None, b"T_C_NOT_SIGNED"), DepError::TermsNotSigned);
        assert_eq!(classify(403, None, b"ACCESS_DENIED"), DepError::AccessDenied);
        assert_eq!(classify(403, None, b"FORBIDDEN"), DepError::Unauthorized);
        assert_eq!(classify(401, None, b""), DepError::Unauthorized);
        assert_eq!(classify(429, Some("30"), b""), DepError::RateLimited { retry_after: Some(Duration::from_secs(30)) });
        assert_eq!(classify(429, None, b""), DepError::RateLimited { retry_after: None });
        assert!(matches!(classify(503, None, b"oops"), DepError::Server { status: 503, .. }));
        match classify(400, None, b"BAD_REQUEST") {
            DepError::Http { status: 400, code: Some(c), .. } => assert_eq!(c, "BAD_REQUEST"),
            e => panic!("{e:?}"),
        }
        assert!(matches!(classify(404, None, b"<html>not found</html>"), DepError::Http { status: 404, code: None, .. }));
    }

    #[test]
    fn cursor_codes_only_count_on_400() {
        assert!(matches!(classify(500, None, b"EXPIRED_CURSOR"), DepError::Server { .. }));
    }

    #[test]
    fn terms_are_not_mistaken_for_an_expired_session() {
        assert!(!is_session_forbidden(403, b"T_C_NOT_SIGNED"));
        assert!(is_session_forbidden(403, b"FORBIDDEN"));
        assert!(!is_session_forbidden(401, b"FORBIDDEN"));
    }

    #[test]
    fn retry_after_forms() {
        assert_eq!(parse_retry_after(" 120 "), Some(Duration::from_secs(120)));
        assert_eq!(parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT"), Some(Duration::ZERO));
        assert_eq!(parse_retry_after("soon"), None);
    }

    #[test]
    fn helpers() {
        assert!(DepError::Timeout.is_transient());
        assert!(!DepError::TermsNotSigned.is_transient());
        assert!(DepError::TermsNotSigned.needs_operator());
        assert!(DepError::ExpiredCursor.is_cursor_error());
    }
}
