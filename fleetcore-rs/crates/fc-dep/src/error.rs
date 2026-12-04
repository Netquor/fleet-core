use std::error::Error as _;
use std::time::{Duration, SystemTime};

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
    /// A transient failure that survived every attempt the retry policy allows. `last` is the final failure, `waited`
    /// is the time spent in backoff and rate-limit spacing between the first attempt and the last.
    #[error("gave up after {attempts} attempts and {waited:?} of waiting: {last}")]
    RetriesExhausted { last: Box<DepError>, attempts: u32, waited: Duration },
    /// The next wait would have crossed the per-call deadline, so the call stopped instead of sleeping. Same fields as
    /// [`DepError::RetriesExhausted`].
    #[error("gave up at the call deadline after {attempts} attempts and {waited:?} of waiting: {last}")]
    DeadlineExceeded { last: Box<DepError>, attempts: u32, waited: Duration },
    /// The request may or may not have taken effect (it timed out, or the connection broke after it was sent, or Apple
    /// answered 5xx) and the call is one that must not be repeated blindly: it was not retried. `cause` is what was seen.
    /// Only `define_profile` returns this: each call creates a new profile.
    #[error("the outcome is unknown ({cause}); the request was not repeated")]
    OutcomeUnknown { cause: Box<DepError> },
}

fn code_suffix(code: &Option<String>) -> String {
    code.as_ref().map(|c| format!(" ({c})")).unwrap_or_default()
}

impl DepError {
    /// True for failures worth retrying later without anyone changing anything (not for 4xx, tokens, terms). A call that
    /// already used up its retries is still transient: try again at the next interval.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::RetriesExhausted { last, .. } | Self::DeadlineExceeded { last, .. } => last.is_transient(),
            Self::OutcomeUnknown { .. } => false,
            e => matches!(e, Self::RateLimited { .. } | Self::Server { .. } | Self::Timeout | Self::Network(_)),
        }
    }

    /// True when a person must act: renew the token, accept terms, fix access.
    pub fn needs_operator(&self) -> bool {
        matches!(self.root(), Self::Unauthorized | Self::TermsNotSigned | Self::AccessDenied)
    }

    /// True for the three cursor errors.
    pub fn is_cursor_error(&self) -> bool {
        matches!(self, Self::ExpiredCursor | Self::ExhaustedCursor | Self::InvalidCursor)
    }

    /// True when the request may have been applied by Apple although the call failed.
    pub fn is_outcome_unknown(&self) -> bool {
        matches!(self, Self::OutcomeUnknown { .. })
    }

    /// The failure underneath [`DepError::RetriesExhausted`], [`DepError::DeadlineExceeded`] and
    /// [`DepError::OutcomeUnknown`]; any other error is its own root.
    pub fn root(&self) -> &DepError {
        match self {
            Self::RetriesExhausted { last, .. } | Self::DeadlineExceeded { last, .. } => last.root(),
            Self::OutcomeUnknown { cause } => cause.root(),
            e => e,
        }
    }

    /// How long the call spent waiting before it gave up, when it did.
    pub fn waited(&self) -> Option<Duration> {
        match self {
            Self::RetriesExhausted { waited, .. } | Self::DeadlineExceeded { waited, .. } => Some(*waited),
            _ => None,
        }
    }
}

/// Apple's pages list error codes (`EXPIRED_CURSOR`, `DEVICE_ID_REQUIRED`, ...) under each 400 and say nothing about the body
/// format around them: no JSON envelope, quoting or content type is documented. Real answers have been a bare code, sometimes
/// JSON-quoted, so the body is searched for a code instead of being parsed. A body is looked at only to the first KiB.
fn body_has(body: &[u8], code: &str) -> bool {
    let body = &body[..body.len().min(1024)];
    body.windows(code.len()).any(|w| w == code.as_bytes())
}

/// The error code in a body, when there is one: the whole body (bare or JSON-quoted), a `code`-like member of a JSON
/// object, or, failing both, the first upper-case word with an underscore in it. A trailing colon is dropped (Apple's
/// own pages write `USER_AGENT_INVALID:`).
fn code_of(body: &[u8]) -> Option<String> {
    fn clean(s: &str) -> Option<String> {
        let t = s.trim().trim_matches('"').trim_end_matches(':').trim();
        let ok = (1..=64).contains(&t.len()) && t.starts_with(|c: char| c.is_ascii_uppercase()) && t.chars().all(|c| c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit());
        ok.then(|| t.to_owned())
    }
    let body = &body[..body.len().min(4096)];
    let text = String::from_utf8_lossy(body);
    if let Some(c) = clean(&text) {
        return Some(c);
    }
    if let Ok(serde_json::Value::Object(m)) = serde_json::from_slice::<serde_json::Value>(body) {
        for k in ["code", "error", "error_code", "errorCode", "reason", "message"] {
            if let Some(c) = m.get(k).and_then(|v| v.as_str()).and_then(clean) {
                return Some(c);
            }
        }
    }
    text.split(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')).find(|w| w.len() >= 5 && w.contains('_') && w.starts_with(|c: char| c.is_ascii_uppercase())).map(str::to_owned)
}

/// A short, printable excerpt of an error body for diagnostics.
fn excerpt(body: &[u8]) -> String {
    String::from_utf8_lossy(&body[..body.len().min(200)]).chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

/// True when a 403 means "this session token is not known" rather than a permission problem. Apple's pages document only
/// 401 for an unknown or expired session; a 403 with the body `FORBIDDEN` has been seen from Apple's simulator and after a
/// session lapses, so it is treated the same (one repeat after a new sign-in, then `Unauthorized`).
pub(crate) fn is_session_forbidden(status: u16, body: &[u8]) -> bool {
    status == 403 && body_has(body, "FORBIDDEN") && !body_has(body, "T_C_NOT_SIGNED") && !body_has(body, "ACCESS_DENIED")
}

/// Maps a non-success HTTP answer to an error. Pure; `now` is only used to turn a `Retry-After` date into a duration.
pub(crate) fn classify(status: u16, retry_after: Option<&str>, body: &[u8], now: SystemTime) -> DepError {
    match status {
        401 => DepError::Unauthorized,
        403 if body_has(body, "T_C_NOT_SIGNED") => DepError::TermsNotSigned,
        403 if body_has(body, "ACCESS_DENIED") => DepError::AccessDenied,
        403 if is_session_forbidden(status, body) => DepError::Unauthorized,
        400 if body_has(body, "EXPIRED_CURSOR") => DepError::ExpiredCursor,
        400 if body_has(body, "EXHAUSTED_CURSOR") => DepError::ExhaustedCursor,
        400 if body_has(body, "INVALID_CURSOR") => DepError::InvalidCursor,
        429 => DepError::RateLimited { retry_after: retry_after.and_then(|v| parse_retry_after(v, now)) },
        500..=599 => DepError::Server { status, body: excerpt(body) },
        _ => DepError::Http { status, code: code_of(body), body: excerpt(body) },
    }
}

/// What a refused sign-in (`GET /session`, a 4xx) means. Apple documents no error for this call, so three cases are told
/// apart by what the answer says and everything else is read as the token's own problem:
///
/// * the terms and conditions need accepting (`T_C_NOT_SIGNED`, whatever the status): an administrator must act in the
///   portal, and replacing the token would not help;
/// * the token's server may not do this (`ACCESS_DENIED`);
/// * the request itself is wrong: a user agent Apple refuses, or an address or method it does not serve (404, 405, 406,
///   415). That is a bug on this side, not a token that went bad, and stays [`DepError::Http`] with its status and code;
/// * anything else (401, 403, a 400 with no code) is a rejected or expired token: [`DepError::Unauthorized`].
///
/// `classified` is what [`classify`] made of the answer; 429 and 5xx pass through unchanged.
pub(crate) fn sign_in_refusal(status: u16, body: &[u8], classified: DepError) -> DepError {
    if body_has(body, "T_C_NOT_SIGNED") {
        return DepError::TermsNotSigned;
    }
    if body_has(body, "ACCESS_DENIED") {
        return DepError::AccessDenied;
    }
    match classified {
        DepError::Http { ref code, .. } => {
            let about_the_request = matches!(code.as_deref(), Some("USER_AGENT_INVALID" | "USER_AGENT_MISSING")) || matches!(status, 404 | 405 | 406 | 415);
            if about_the_request {
                classified
            } else {
                DepError::Unauthorized
            }
        }
        other => other,
    }
}

/// `Retry-After` is whole seconds or an HTTP date (RFC 9110 section 10.2.3). Apple documents neither the header nor a
/// 429; this is the generic rule. A date in the past is no wait at all.
pub(crate) fn parse_retry_after(v: &str, now: SystemTime) -> Option<Duration> {
    let v = v.trim();
    if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
        return v.parse::<u64>().ok().map(Duration::from_secs);
    }
    let at = httpdate::parse_http_date(v).ok()?;
    Some(at.duration_since(now).unwrap_or(Duration::ZERO))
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

    fn now() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }
    fn classify(status: u16, ra: Option<&str>, body: &[u8]) -> DepError {
        super::classify(status, ra, body, now())
    }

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
    fn every_documented_code_is_extracted_in_any_plausible_wrapping() {
        let codes = [
            "DEVICE_ID_REQUIRED", "PROFILE_UUID_REQUIRED", "USER_AGENT_INVALID", "USER_AGENT_MISSING", "CURSOR_REQUIRED", "NOT_FOUND",
            "CONFIG_NAME_INVALID", "CONFIG_NAME_REQUIRED", "CONFIG_URL_INVALID", "CONFIG_URL_REQUIRED", "DEPARTMENT_INVALID",
            "FLAGS_INVALID", "LOCALE_INVALID", "MAGIC_INVALID", "SUPPORT_EMAIL_INVALID", "SUPPORT_PHONE_INVALID", "DEVICE_NOT_FOUND",
        ];
        for code in codes {
            for body in [code.to_owned(), format!("\"{code}\""), format!("{code}:"), format!("{{\"code\":\"{code}\"}}"), format!("{{\"error\": \"{code}\", \"detail\": 1}}"), format!("Bad request: {code} (see docs)")] {
                match classify(400, None, body.as_bytes()) {
                    DepError::Http { status: 400, code: Some(c), .. } => assert_eq!(c, code, "{body}"),
                    e => panic!("{body}: {e:?}"),
                }
            }
        }
        assert!(matches!(classify(400, None, b"{\"message\":\"nope\"}"), DepError::Http { code: None, .. }));
        assert!(matches!(classify(404, None, b"Not Found"), DepError::Http { code: None, .. }));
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
    fn a_refused_sign_in_is_told_apart() {
        let signin = |status: u16, body: &[u8]| sign_in_refusal(status, body, classify(status, None, body));
        // The token: 401, a bare 403 or 400.
        for (status, body) in [(401, &b""[..]), (403, b"FORBIDDEN"), (400, b""), (403, b""), (400, b"INVALID_SIGNATURE")] {
            assert_eq!(signin(status, body), DepError::Unauthorized, "{status} {body:?}");
        }
        // The terms, whatever the status.
        for status in [400, 401, 403] {
            assert_eq!(signin(status, b"T_C_NOT_SIGNED"), DepError::TermsNotSigned, "{status}");
        }
        assert_eq!(signin(403, b"ACCESS_DENIED"), DepError::AccessDenied);
        // The request: not the token's fault.
        assert!(matches!(signin(400, b"USER_AGENT_MISSING"), DepError::Http { status: 400, code: Some(c), .. } if c == "USER_AGENT_MISSING"));
        for status in [404, 405, 406, 415] {
            assert!(matches!(signin(status, b""), DepError::Http { .. }), "{status}");
        }
        // Not a client error at all.
        assert!(matches!(signin(429, b""), DepError::RateLimited { .. }));
    }

    #[test]
    fn retry_after_forms() {
        assert_eq!(parse_retry_after(" 120 ", now()), Some(Duration::from_secs(120)));
        assert_eq!(parse_retry_after("0", now()), Some(Duration::ZERO));
        // 1_800_000_000 is Fri, 15 Jan 2027 08:00:00 GMT.
        assert_eq!(parse_retry_after("Fri, 15 Jan 2027 08:00:42 GMT", now()), Some(Duration::from_secs(42)));
        assert_eq!(parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT", now()), Some(Duration::ZERO));
        for bad in ["soon", "", "-5", "1.5", "12s"] {
            assert_eq!(parse_retry_after(bad, now()), None, "{bad:?}");
        }
    }

    #[test]
    fn helpers() {
        assert!(DepError::Timeout.is_transient());
        assert!(!DepError::TermsNotSigned.is_transient());
        assert!(DepError::TermsNotSigned.needs_operator());
        assert!(DepError::ExpiredCursor.is_cursor_error());
        let gave_up = DepError::RetriesExhausted { last: Box::new(DepError::Server { status: 503, body: String::new() }), attempts: 5, waited: Duration::from_secs(9) };
        assert!(gave_up.is_transient() && !gave_up.needs_operator());
        assert_eq!(gave_up.waited(), Some(Duration::from_secs(9)));
        assert!(matches!(gave_up.root(), DepError::Server { status: 503, .. }));
        let unknown = DepError::OutcomeUnknown { cause: Box::new(DepError::Timeout) };
        assert!(unknown.is_outcome_unknown() && !unknown.is_transient());
        assert_eq!(unknown.root(), &DepError::Timeout);
        let auth = DepError::DeadlineExceeded { last: Box::new(DepError::Unauthorized), attempts: 1, waited: Duration::ZERO };
        assert!(auth.needs_operator() && !auth.is_transient());
    }
}
