//! Apple Business (Automated Device Enrollment): the devices Apple says belong to the organization, the enrollment
//! profiles that tell them where to enroll, and the rules about both. Pure: no HTTP, no database.
//!
//! Apple's pages are the authority for every limit and name here; `fc-dep`'s `APPLE-API.md` records what they say and
//! what they leave out.

use crate::link::Params;
use crate::DomainError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Apple's per-call limit for assigning or removing a profile ("limit requests to 1000 devices at a time").
pub const MAX_SERIALS_PER_CALL: usize = 1000;
/// Apple's page size limit for a fetch or sync.
pub const MAX_PAGE_SIZE: u32 = 1000;

// ---------------------------------------------------------------------------------------------------------------
// Devices
// ---------------------------------------------------------------------------------------------------------------

/// What a sync says happened to a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdeOp {
    Added,
    Modified,
    Deleted,
}

impl AdeOp {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "added" => Self::Added,
            "modified" => Self::Modified,
            "deleted" => Self::Deleted,
            _ => return None,
        })
    }
}

/// A device as Apple Business lists it. Every field but the serial number is optional: Apple sends what it has.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdeDevice {
    /// Upper case, trimmed (see [`normalize_serial`]).
    pub serial: String,
    pub model: Option<String>,
    pub description: Option<String>,
    pub color: Option<String>,
    pub asset_tag: Option<String>,
    /// `iPad`, `iPhone`, `iPod`, `Mac`, `AppleTV`, `Vision` (kept as Apple wrote it).
    pub device_family: Option<String>,
    /// `iOS`, `iPadOS`, `OSX`, `tvOS`, `visionOS`.
    pub os: Option<String>,
    /// `empty`, `assigned`, `pushed`, `removed`.
    pub profile_status: Option<String>,
    /// Apple's uuid of the profile assigned to the device.
    pub profile_uuid: Option<String>,
    pub profile_assign_time: Option<OffsetDateTime>,
    pub profile_push_time: Option<OffsetDateTime>,
    pub device_assigned_date: Option<OffsetDateTime>,
    pub device_assigned_by: Option<String>,
    /// Only in a sync answer; a fetch has none.
    pub op: Option<AdeOp>,
    pub op_date: Option<OffsetDateTime>,
}

/// A serial number as it is stored and compared: trimmed and upper case.
pub fn normalize_serial(s: &str) -> String {
    s.trim().to_ascii_uppercase()
}

fn stamp(t: Option<OffsetDateTime>) -> Value {
    t.and_then(|t| t.format(&Rfc3339).ok()).map_or(Value::Null, Value::String)
}

impl AdeDevice {
    /// The payload of the device's events. A product reads the device's facts from here.
    pub fn event_payload(&self, token_id: &str, token_name: &str) -> Value {
        json!({
            "token_id": token_id, "token_name": token_name, "serial": self.serial,
            "model": self.model, "description": self.description, "color": self.color, "asset_tag": self.asset_tag,
            "device_family": self.device_family, "os": self.os,
            "profile_status": self.profile_status, "profile_uuid": self.profile_uuid,
            "profile_assigned_at": stamp(self.profile_assign_time), "profile_pushed_at": stamp(self.profile_push_time),
            "device_assigned_at": stamp(self.device_assigned_date), "device_assigned_by": self.device_assigned_by,
            "op_type": self.op.map(AdeOp::as_str), "op_date": stamp(self.op_date),
        })
    }

    /// True for a device that has no profile yet, which is what a default profile is for.
    pub fn lacks_profile(&self) -> bool {
        self.profile_uuid.as_deref().is_none_or(str::is_empty) && matches!(self.profile_status.as_deref(), None | Some("") | Some("empty"))
    }
}

/// Apple "may return the same device more than once" in a sync and says to keep "the record with the latest `op_date`".
/// Keeps one record per serial: the one with the latest `op_date`; of equal dates (or none) the later in the list,
/// since Apple lists a page in chronological order. The result is in the order serials were first seen.
pub fn dedupe_latest(devices: Vec<AdeDevice>) -> Vec<AdeDevice> {
    use std::collections::HashMap;
    let mut at: HashMap<String, usize> = HashMap::with_capacity(devices.len());
    let mut out: Vec<AdeDevice> = Vec::with_capacity(devices.len());
    for d in devices {
        match at.get(&d.serial) {
            Some(&i) => {
                if d.op_date >= out[i].op_date {
                    out[i] = d;
                }
            }
            None => {
                at.insert(d.serial.clone(), out.len());
                out.push(d);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------
// Errors from Apple, as the use cases need to tell them apart
// ---------------------------------------------------------------------------------------------------------------

/// What a call to Apple Business can come to. The cases a sync must tell apart are kept apart; no variant holds a
/// credential.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AbError {
    /// The cursor is older than Apple keeps (seven days). Start over with a fetch.
    #[error("the cursor has expired")]
    ExpiredCursor,
    /// A fetch cursor that already returned every device. Continue with a sync.
    #[error("the cursor has returned all devices")]
    ExhaustedCursor,
    #[error("the cursor is invalid")]
    InvalidCursor,
    /// Apple refused the server token: expired, revoked, or replaced by a newer one.
    #[error("Apple rejected the server token")]
    TokenRejected,
    /// An administrator must accept Apple's new terms and conditions in Apple Business.
    #[error("Apple's terms and conditions must be accepted in Apple Business")]
    TermsNotSigned,
    /// The token's server may not do this.
    #[error("access denied")]
    AccessDenied,
    /// A failure worth trying again later without anyone changing anything (network, 5xx, rate limit).
    #[error("Apple Business is not reachable right now: {0}")]
    Transient(String),
    /// The request may or may not have taken effect and must not be repeated blindly (define profile).
    #[error("the outcome is unknown: {0}")]
    OutcomeUnknown(String),
    /// Apple refused the request (a 4xx with, when Apple sent one, its error code).
    #[error("Apple refused the request{}: {message}", .code.as_ref().map(|c| format!(" ({c})")).unwrap_or_default())]
    Refused { code: Option<String>, message: String },
    #[error("{0}")]
    Other(String),
}

impl AbError {
    pub fn is_cursor_error(&self) -> bool {
        matches!(self, Self::ExpiredCursor | Self::ExhaustedCursor | Self::InvalidCursor)
    }

    /// True when a person must act: replace the token, accept terms, fix access.
    pub fn needs_operator(&self) -> bool {
        matches!(self, Self::TokenRejected | Self::TermsNotSigned | Self::AccessDenied)
    }
}

/// How a token's device sync stands, as an operator reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SyncState {
    /// No sync has run (no token yet, or none since it was stored).
    Never,
    Ok,
    /// Apple rejected the token: it is expired, revoked or replaced.
    TokenRejected,
    /// Apple's terms and conditions need accepting in Apple Business.
    TermsNotSigned,
    AccessDenied,
    /// The last attempt could not reach Apple; it will be tried again.
    Unavailable,
    Error,
}

impl SyncState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::Ok => "ok",
            Self::TokenRejected => "token_rejected",
            Self::TermsNotSigned => "terms_not_signed",
            Self::AccessDenied => "access_denied",
            Self::Unavailable => "unavailable",
            Self::Error => "error",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "never" => Self::Never,
            "ok" => Self::Ok,
            "token_rejected" => Self::TokenRejected,
            "terms_not_signed" => Self::TermsNotSigned,
            "access_denied" => Self::AccessDenied,
            "unavailable" => Self::Unavailable,
            "error" => Self::Error,
            _ => return None,
        })
    }

    /// The state a failed call leaves a token in.
    pub fn of(e: &AbError) -> Self {
        match e {
            AbError::TokenRejected => Self::TokenRejected,
            AbError::TermsNotSigned => Self::TermsNotSigned,
            AbError::AccessDenied => Self::AccessDenied,
            AbError::Transient(_) => Self::Unavailable,
            _ => Self::Error,
        }
    }

    /// What to tell a person, for the states that need one to act.
    pub fn advice(self) -> &'static str {
        match self {
            Self::TokenRejected => "Apple rejected the server token: it is expired, revoked or replaced. Download a new token in Apple Business and upload it.",
            Self::TermsNotSigned => "Apple's terms and conditions need accepting: sign in to Apple Business as an administrator and accept them.",
            Self::AccessDenied => "Apple denied this token access: check its role and the MDM server's assignment in Apple Business.",
            Self::Unavailable => "Apple Business could not be reached; the sync is tried again at the next interval.",
            Self::Never | Self::Ok | Self::Error => "",
        }
    }
}

/// How the result of one device in an assign or remove call reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssignResult {
    Success,
    Failed,
    /// Apple does not know the serial, or it is not assigned to this server.
    NotAccessible,
    /// Apple asked to try again later (`X-Server-Protocol-Version` 9 and later).
    Throttled,
    Other(String),
}

impl AssignResult {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Success => "success",
            Self::Failed => "failed",
            Self::NotAccessible => "not_accessible",
            Self::Throttled => "throttled",
            Self::Other(s) => s,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The device sync loop, as pure decisions (the same rules as Apple's two calls need; see `fc-dep`'s sync module)
// ---------------------------------------------------------------------------------------------------------------

/// Which of Apple's two calls comes next. A fetch walks the whole list from nothing; a sync returns what changed since a
/// cursor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Fetch,
    Sync,
}

/// Where a sync run stands. Only the cursor is stored; the phase is rebuilt at the start of each run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Position {
    pub phase: Phase,
    pub cursor: Option<String>,
}

impl Position {
    /// The start of a run: a fetch from the stored cursor, or from nothing. A fetch that is already complete answers
    /// `EXHAUSTED_CURSOR` and the run goes on with a sync from the same cursor.
    pub fn resume(stored: Option<String>) -> Self {
        Self { phase: Phase::Fetch, cursor: stored.filter(|c| !c.is_empty()) }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    Fetch { cursor: Option<String> },
    Sync { cursor: String },
}

/// The call a position needs. A sync with no cursor is a fetch.
pub fn plan(pos: &Position) -> Call {
    match (pos.phase, &pos.cursor) {
        (Phase::Sync, Some(c)) => Call::Sync { cursor: c.clone() },
        _ => Call::Fetch { cursor: pos.cursor.clone() },
    }
}

/// One answer page, in domain terms.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdePage {
    pub cursor: String,
    pub devices: Vec<AdeDevice>,
    pub more_to_follow: bool,
    /// Records Apple sent that had no usable serial number.
    pub skipped_records: u32,
    /// Records with a field that could not be read.
    pub degraded_records: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageStep {
    pub page: AdePage,
    pub cursor_changed: bool,
    /// True when the page came from a fetch.
    pub was_fetch: bool,
    pub next: Position,
    /// Call again now with `next`; false: caught up, wait for the next interval.
    pub continue_now: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestartReason {
    /// A fetch cursor that had already returned everything: sync from it.
    Exhausted,
    /// Expired or invalid: start over from a fetch with no cursor.
    CursorRejected(AbError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartStep {
    pub next: Position,
    pub reason: RestartReason,
    /// The stored cursor is useless and the whole list will arrive again: clear it, so a crash does not resume from it.
    pub clear_stored_cursor: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Page(PageStep),
    Restart(RestartStep),
}

/// Decides what an answer means. Errors other than the recoverable cursor cases come back unchanged; a cursor error that
/// starting over cannot fix (the fetch with no cursor failed too) is returned as well, so a loop cannot spin.
pub fn decide(pos: &Position, answer: Result<AdePage, AbError>) -> Result<Step, AbError> {
    let was_fetch = matches!(plan(pos), Call::Fetch { .. });
    match answer {
        Ok(page) => {
            let more = page.more_to_follow;
            let cursor_changed = pos.cursor.as_deref() != Some(page.cursor.as_str());
            let (phase, continue_now) = match (was_fetch, more) {
                (true, true) => (Phase::Fetch, true),
                (false, true) => (Phase::Sync, true),
                // A finished fetch goes straight on to one sync.
                (true, false) => (Phase::Sync, true),
                (false, false) => (Phase::Sync, false),
            };
            let next = Position { phase, cursor: (!page.cursor.is_empty()).then(|| page.cursor.clone()) };
            Ok(Step::Page(PageStep { page, cursor_changed, was_fetch, next, continue_now }))
        }
        Err(AbError::ExhaustedCursor) if was_fetch && pos.cursor.is_some() => Ok(Step::Restart(RestartStep {
            next: Position { phase: Phase::Sync, cursor: pos.cursor.clone() },
            reason: RestartReason::Exhausted,
            clear_stored_cursor: false,
        })),
        Err(e @ (AbError::ExpiredCursor | AbError::InvalidCursor)) if pos.cursor.is_some() => Ok(Step::Restart(RestartStep {
            next: Position { phase: Phase::Fetch, cursor: None },
            reason: RestartReason::CursorRejected(e),
            clear_stored_cursor: true,
        })),
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------------------------------------------

/// Where a server token stands against its expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    /// The token carries no date.
    Unknown,
    Valid,
    /// Within the warning window; `days_left` rounds down (0 on the last day).
    Expiring { days_left: i64 },
    Expired,
}

pub fn expiry_of(expires_at: Option<OffsetDateTime>, now: OffsetDateTime, warn_days: i64) -> Expiry {
    let Some(e) = expires_at else { return Expiry::Unknown };
    if e <= now {
        return Expiry::Expired;
    }
    let left = (e - now).whole_days();
    if left < warn_days {
        Expiry::Expiring { days_left: left }
    } else {
        Expiry::Valid
    }
}

/// A token name: what an operator calls the Apple Business MDM server. 1 to 100 characters, no control characters.
pub fn check_token_name(name: &str) -> Result<(), DomainError> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 100 || n.chars().any(char::is_control) {
        return Err(DomainError::Invalid("a token name is 1 to 100 characters, without control characters".into()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// Profiles
// ---------------------------------------------------------------------------------------------------------------

/// The settings of a DEP profile that Apple's "Define a Profile" call takes, other than its name and URL (fleetcore
/// sets the URL: the device must come back here). Unset keys are not sent, so Apple's own defaults apply.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdeProfileSettings {
    pub allow_pairing: Option<bool>,
    pub is_supervised: Option<bool>,
    pub is_multi_user: Option<bool>,
    pub is_mandatory: Option<bool>,
    pub await_device_configured: Option<bool>,
    /// Apple allows false only together with `is_supervised`.
    pub is_mdm_removable: Option<bool>,
    pub is_return_to_service: Option<bool>,
    pub do_not_use_profile_from_backup: Option<bool>,
    pub support_phone_number: Option<String>,
    pub support_email_address: Option<String>,
    pub org_magic: Option<String>,
    pub department: Option<String>,
    pub language: Option<String>,
    pub region: Option<String>,
    pub configuration_web_url: Option<String>,
    pub auto_advance_setup: Option<bool>,
    /// Setup Assistant panes to skip (`Passcode`, `Location`, ...), as Apple names them.
    pub skip_setup_items: Vec<String>,
    /// Base64 DER certificates the device trusts during enrollment.
    pub anchor_certs: Vec<String>,
    pub supervising_host_certs: Vec<String>,
}

/// Apple's limits on the keys of a profile (the error codes under "Define a Profile"), checked before a call so a
/// refusal is explained in words.
pub fn validate_profile(name: &str, s: &AdeProfileSettings) -> Result<(), DomainError> {
    let bad = |m: String| Err(DomainError::Invalid(m));
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 125 {
        return bad("a profile name is 1 to 125 characters".into());
    }
    let over = |v: &Option<String>, max: usize| v.as_ref().is_some_and(|v| v.chars().count() > max);
    if over(&s.department, 125) {
        return bad("the department is at most 125 characters".into());
    }
    if over(&s.org_magic, 256) {
        return bad("org_magic is at most 256 characters".into());
    }
    if over(&s.support_email_address, 250) {
        return bad("the support email address is at most 250 characters".into());
    }
    if over(&s.support_phone_number, 50) {
        return bad("the support phone number is at most 50 characters".into());
    }
    if s.is_mdm_removable == Some(false) && s.is_supervised != Some(true) {
        return bad("a profile can make the MDM profile non-removable only when devices are supervised (is_supervised true)".into());
    }
    if s.skip_setup_items.iter().any(|i| i.trim().is_empty() || i.len() > 64) {
        return bad("skip_setup_items names Setup Assistant panes: each is 1 to 64 characters".into());
    }
    Ok(())
}

/// Defining a profile with Apple: where it stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefineState {
    /// Not defined with Apple yet (or its definition was refused and can be retried).
    Pending,
    Defined,
    /// A definition call may or may not have created the profile. Nothing in Apple's API lists profiles, so the next
    /// attempt defines it again and may leave an unused profile on Apple's side.
    Unknown,
}

impl DefineState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Defined => "defined",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => Self::Pending,
            "defined" => Self::Defined,
            "unknown" => Self::Unknown,
            _ => return None,
        })
    }
}

/// The URL a profile gives Apple: the device posts its signed machine info here. The profile's own id is in the path, so
/// the request says which token and profile it belongs to without relying on anything Apple might do to a query string.
pub fn enrollment_url(public_url: &str, profile_id: &str) -> String {
    format!("{public_url}/enroll/ade/{profile_id}")
}

pub const PARAM_TOKEN: &str = "ade_token";
pub const PARAM_PROFILE: &str = "ade_profile";
pub const PARAM_SERIAL: &str = "ade_serial";

/// The URL parameters that go into an ADE enrollment profile's MDM and check-in URLs, so that the first events of the
/// enrollment say which token, profile and serial number they came from (as an enrollment link's parameters do).
pub fn enrollment_params(token_id: &str, profile_id: &str, serial: &str) -> Params {
    let mut p = Params::new();
    p.insert(PARAM_TOKEN.into(), token_id.into());
    p.insert(PARAM_PROFILE.into(), profile_id.into());
    // A parameter value is at most 256 characters; a serial number is about a dozen.
    p.insert(PARAM_SERIAL.into(), serial.chars().take(64).collect());
    p
}

/// A serial number is what the device sent: letters and digits. Anything else is not one Apple Business can know.
pub fn plausible_serial(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(serial: &str, op: Option<AdeOp>, at: Option<i64>) -> AdeDevice {
        AdeDevice { serial: serial.into(), op, op_date: at.map(|t| OffsetDateTime::from_unix_timestamp(t).unwrap()), ..Default::default() }
    }

    fn page(cursor: &str, more: bool) -> AdePage {
        AdePage { cursor: cursor.into(), more_to_follow: more, ..Default::default() }
    }

    fn pos(phase: Phase, cursor: Option<&str>) -> Position {
        Position { phase, cursor: cursor.map(str::to_owned) }
    }

    fn step(r: Result<Step, AbError>) -> PageStep {
        match r.unwrap() {
            Step::Page(p) => p,
            Step::Restart(r) => panic!("expected a page, got {r:?}"),
        }
    }

    #[test]
    fn serials_are_normalized() {
        assert_eq!(normalize_serial(" c02abc123 "), "C02ABC123");
        assert!(plausible_serial("C02ABC123") && !plausible_serial("") && !plausible_serial("a b") && !plausible_serial(&"A".repeat(65)));
    }

    #[test]
    fn the_latest_record_of_a_serial_wins() {
        let out = dedupe_latest(vec![
            dev("A", Some(AdeOp::Added), Some(10)),
            dev("B", Some(AdeOp::Added), Some(11)),
            dev("A", Some(AdeOp::Deleted), Some(20)),
            dev("B", Some(AdeOp::Modified), Some(5)),
            dev("C", None, None),
            dev("C", None, None),
        ]);
        let ops: Vec<(&str, Option<AdeOp>)> = out.iter().map(|d| (d.serial.as_str(), d.op)).collect();
        assert_eq!(ops, [("A", Some(AdeOp::Deleted)), ("B", Some(AdeOp::Added)), ("C", None)], "older records lose, first-seen order is kept");
        // Equal dates: the later record in the page wins.
        let out = dedupe_latest(vec![dev("A", Some(AdeOp::Added), Some(10)), dev("A", Some(AdeOp::Modified), Some(10))]);
        assert_eq!(out[0].op, Some(AdeOp::Modified));
    }

    #[test]
    fn event_payloads_carry_the_facts() {
        let mut d = dev("C02X", Some(AdeOp::Added), Some(1_700_000_000));
        d.model = Some("Mac14,2".into());
        let p = d.event_payload("tok", "School");
        assert_eq!(p["serial"], "C02X");
        assert_eq!(p["token_name"], "School");
        assert_eq!(p["model"], "Mac14,2");
        assert_eq!(p["op_type"], "added");
        assert_eq!(p["op_date"], "2023-11-14T22:13:20Z");
        assert!(p["asset_tag"].is_null());
    }

    #[test]
    fn a_device_without_a_profile_is_one_a_default_profile_is_for() {
        assert!(dev("A", None, None).lacks_profile());
        let mut d = dev("A", None, None);
        d.profile_status = Some("empty".into());
        assert!(d.lacks_profile());
        d.profile_status = Some("assigned".into());
        d.profile_uuid = Some("U".into());
        assert!(!d.lacks_profile());
    }

    #[test]
    fn errors_map_to_the_state_an_operator_reads() {
        assert_eq!(SyncState::of(&AbError::TermsNotSigned), SyncState::TermsNotSigned);
        assert_eq!(SyncState::of(&AbError::TokenRejected), SyncState::TokenRejected);
        assert_eq!(SyncState::of(&AbError::AccessDenied), SyncState::AccessDenied);
        assert_eq!(SyncState::of(&AbError::Transient("x".into())), SyncState::Unavailable);
        assert_eq!(SyncState::of(&AbError::Refused { code: None, message: "x".into() }), SyncState::Error);
        assert!(SyncState::TermsNotSigned.advice().contains("terms"));
        assert!(!SyncState::TokenRejected.advice().contains("terms"));
        for s in [SyncState::Never, SyncState::Ok, SyncState::TokenRejected, SyncState::TermsNotSigned, SyncState::AccessDenied, SyncState::Unavailable, SyncState::Error] {
            assert_eq!(SyncState::parse(s.as_str()), Some(s));
        }
        assert!(AbError::TermsNotSigned.needs_operator() && !AbError::Transient(String::new()).needs_operator());
    }

    #[test]
    fn a_fetch_with_more_continues_and_a_finished_one_goes_straight_to_a_sync() {
        let p = step(decide(&pos(Phase::Fetch, None), Ok(page("c1", true))));
        assert!(p.was_fetch && p.continue_now && p.cursor_changed);
        assert_eq!(p.next, pos(Phase::Fetch, Some("c1")));
        let p = step(decide(&pos(Phase::Fetch, Some("c1")), Ok(page("c2", false))));
        assert!(p.continue_now);
        assert_eq!(p.next, pos(Phase::Sync, Some("c2")));
    }

    #[test]
    fn a_sync_stops_when_it_has_caught_up() {
        let p = step(decide(&pos(Phase::Sync, Some("c2")), Ok(page("c3", true))));
        assert!(p.continue_now && !p.was_fetch);
        let p = step(decide(&pos(Phase::Sync, Some("c3")), Ok(page("c3", false))));
        assert!(!p.continue_now && !p.cursor_changed);
    }

    #[test]
    fn an_exhausted_fetch_cursor_means_sync_from_it() {
        let s = decide(&pos(Phase::Fetch, Some("c9")), Err(AbError::ExhaustedCursor)).unwrap();
        assert_eq!(s, Step::Restart(RestartStep { next: pos(Phase::Sync, Some("c9")), reason: RestartReason::Exhausted, clear_stored_cursor: false }));
    }

    #[test]
    fn an_expired_or_invalid_cursor_starts_over_and_clears_the_stored_one() {
        for e in [AbError::ExpiredCursor, AbError::InvalidCursor] {
            for p in [pos(Phase::Fetch, Some("c")), pos(Phase::Sync, Some("c"))] {
                let s = decide(&p, Err(e.clone())).unwrap();
                assert_eq!(s, Step::Restart(RestartStep { next: pos(Phase::Fetch, None), reason: RestartReason::CursorRejected(e.clone()), clear_stored_cursor: true }));
            }
        }
    }

    #[test]
    fn a_cursor_error_that_starting_over_cannot_fix_is_returned() {
        for e in [AbError::ExpiredCursor, AbError::InvalidCursor, AbError::ExhaustedCursor] {
            assert_eq!(decide(&pos(Phase::Fetch, None), Err(e.clone())).unwrap_err(), e);
        }
        assert_eq!(decide(&pos(Phase::Sync, Some("c")), Err(AbError::ExhaustedCursor)).unwrap_err(), AbError::ExhaustedCursor);
        assert_eq!(decide(&pos(Phase::Sync, Some("c")), Err(AbError::TermsNotSigned)).unwrap_err(), AbError::TermsNotSigned);
    }

    #[test]
    fn resume_drops_an_empty_cursor_and_plan_picks_the_call() {
        assert_eq!(Position::resume(Some(String::new())), pos(Phase::Fetch, None));
        assert_eq!(plan(&pos(Phase::Sync, None)), Call::Fetch { cursor: None });
        assert_eq!(plan(&pos(Phase::Sync, Some("c"))), Call::Sync { cursor: "c".into() });
    }

    #[test]
    fn expiry_windows() {
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let in_days = |d: i64| Some(now + time::Duration::days(d) + time::Duration::hours(1));
        assert_eq!(expiry_of(None, now, 30), Expiry::Unknown);
        assert_eq!(expiry_of(in_days(90), now, 30), Expiry::Valid);
        assert_eq!(expiry_of(in_days(29), now, 30), Expiry::Expiring { days_left: 29 });
        assert_eq!(expiry_of(Some(now - time::Duration::seconds(1)), now, 30), Expiry::Expired);
        assert_eq!(expiry_of(Some(now + time::Duration::hours(3)), now, 30), Expiry::Expiring { days_left: 0 });
    }

    #[test]
    fn profile_limits_follow_apples_error_codes() {
        let ok = AdeProfileSettings::default();
        assert!(validate_profile("Setup", &ok).is_ok());
        assert!(validate_profile("", &ok).is_err());
        assert!(validate_profile(&"n".repeat(126), &ok).is_err());
        assert!(validate_profile(&"n".repeat(125), &ok).is_ok());
        let long = |f: fn(&mut AdeProfileSettings, String)| {
            let mut s = AdeProfileSettings::default();
            f(&mut s, "x".repeat(300));
            validate_profile("p", &s)
        };
        assert!(long(|s, v| s.department = Some(v)).is_err());
        assert!(long(|s, v| s.org_magic = Some(v)).is_err());
        assert!(long(|s, v| s.support_email_address = Some(v)).is_err());
        assert!(long(|s, v| s.support_phone_number = Some(v)).is_err());
        let s = AdeProfileSettings { is_mdm_removable: Some(false), ..Default::default() };
        assert!(validate_profile("p", &s).is_err(), "non-removable needs supervised");
        let s = AdeProfileSettings { is_mdm_removable: Some(false), is_supervised: Some(true), ..Default::default() };
        assert!(validate_profile("p", &s).is_ok());
    }

    #[test]
    fn the_enrollment_url_and_parameters_name_their_origin() {
        assert_eq!(enrollment_url("https://mdm.example.com", "p1"), "https://mdm.example.com/enroll/ade/p1");
        let p = enrollment_params("t1", "p1", "C02X");
        assert_eq!((p[PARAM_TOKEN].as_str(), p[PARAM_PROFILE].as_str(), p[PARAM_SERIAL].as_str()), ("t1", "p1", "C02X"));
        // They fit the limits an enrollment link's parameters have.
        assert!(crate::link::parse_params(&serde_json::to_value(&p).unwrap()).is_ok());
    }

    #[test]
    fn token_names_and_define_states() {
        assert!(check_token_name("School district").is_ok());
        assert!(check_token_name("  ").is_err() && check_token_name("a\nb").is_err() && check_token_name(&"x".repeat(101)).is_err());
        for s in [DefineState::Pending, DefineState::Defined, DefineState::Unknown] {
            assert_eq!(DefineState::parse(s.as_str()), Some(s));
        }
    }
}
