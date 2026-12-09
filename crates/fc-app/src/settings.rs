//! Settings: what an operator can change at run time, stored in the database and held in memory by every instance.
//!
//! [`DEFINITIONS`] is the one place a setting is defined. Validation is a pure function ([`SettingDef::validate`]).
//! Every instance holds a typed [`Settings`] snapshot behind an `ArcSwap`: reading a value takes no lock and
//! allocates nothing, and a change (a `fleetcore_settings` notification) swaps in a new snapshot.
//!
//! A stored value wins over the matching [`Config`] field, and the `Config` field wins over the built-in default:
//! `Config` supplies the *initial default* of the settings that used to be fields (it can hold sub-second values a
//! setting cannot), and a reset puts a setting back to it.

use crate::rules::CertPolicy;
use crate::{App, AppError, Config, Result};
use fc_domain::{EnrollmentId, Event, EventKind};
use fc_store::settings::{self as store, StoredSetting};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingType {
    Bool,
    Integer,
    /// A whole number of seconds.
    DurationSeconds,
    String,
    /// One of a fixed set of strings ([`SettingDef::allowed`]).
    Enum,
}

impl SettingType {
    /// The name the management API shows.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bool => "bool",
            Self::Integer => "integer",
            Self::DurationSeconds => "duration_seconds",
            Self::String => "string",
            Self::Enum => "enum",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultValue {
    Bool(bool),
    Int(i64),
    Str(&'static str),
}

/// Checks the shape of a string setting; the error says what is wrong.
pub type ShapeCheck = fn(&str) -> std::result::Result<(), &'static str>;

/// A setting: its key, type, default and limits.
#[derive(Debug, Clone, Copy)]
pub struct SettingDef {
    pub key: &'static str,
    pub ty: SettingType,
    /// The built-in default (see the module docs for `Config`).
    pub default: DefaultValue,
    pub description: &'static str,
    /// For an enum: the values allowed.
    pub allowed: &'static [&'static str],
    pub min: Option<i64>,
    pub max: Option<i64>,
    /// For an enum: values that are recognized but cannot be chosen yet. They are refused with a message that says so.
    pub not_yet: &'static [&'static str],
    /// For a string: it must start with one of these (empty: anything).
    pub prefixes: &'static [&'static str],
    /// For a string: a further check of its shape; the error says what is wrong.
    pub check: Option<ShapeCheck>,
    /// A change takes effect only after instances restart.
    pub restart_required: bool,
    /// Its value is left out of events.
    pub sensitive: bool,
    /// For a string: the empty string is a value (it means "not set").
    pub allow_empty: bool,
}

const MAX_STRING: usize = 2048;

impl SettingDef {
    const fn base(key: &'static str, ty: SettingType, default: DefaultValue, description: &'static str) -> Self {
        Self { key, ty, default, description, allowed: &[], min: None, max: None, not_yet: &[], prefixes: &[], check: None, restart_required: false, sensitive: false, allow_empty: false }
    }

    const fn boolean(key: &'static str, default: bool, description: &'static str) -> Self {
        Self::base(key, SettingType::Bool, DefaultValue::Bool(default), description)
    }

    const fn int(key: &'static str, default: i64, min: i64, max: i64, description: &'static str) -> Self {
        Self { min: Some(min), max: Some(max), ..Self::base(key, SettingType::Integer, DefaultValue::Int(default), description) }
    }

    const fn seconds(key: &'static str, default: i64, min: i64, max: i64, description: &'static str) -> Self {
        Self { min: Some(min), max: Some(max), ..Self::base(key, SettingType::DurationSeconds, DefaultValue::Int(default), description) }
    }

    const fn text(key: &'static str, default: &'static str, description: &'static str) -> Self {
        Self::base(key, SettingType::String, DefaultValue::Str(default), description)
    }

    const fn choice(key: &'static str, default: &'static str, allowed: &'static [&'static str], description: &'static str) -> Self {
        Self { allowed, ..Self::base(key, SettingType::Enum, DefaultValue::Str(default), description) }
    }

    const fn empty_ok(self) -> Self {
        Self { allow_empty: true, ..self }
    }

    const fn restart(self) -> Self {
        Self { restart_required: true, ..self }
    }

    const fn not_yet(self, values: &'static [&'static str]) -> Self {
        Self { not_yet: values, ..self }
    }

    const fn checked(self, check: ShapeCheck) -> Self {
        Self { check: Some(check), ..self }
    }

    const fn starting_with(self, prefixes: &'static [&'static str]) -> Self {
        Self { prefixes, ..self }
    }

    pub fn default_json(&self) -> Value {
        match self.default {
            DefaultValue::Bool(b) => json!(b),
            DefaultValue::Int(i) => json!(i),
            DefaultValue::Str(s) => json!(s),
        }
    }

    /// What this setting accepts, in words.
    pub fn requirement(&self) -> String {
        match self.ty {
            SettingType::Bool => "use true or false".into(),
            SettingType::Enum => format!("use one of: {}", self.allowed.join(", ")),
            SettingType::Integer | SettingType::DurationSeconds => {
                let unit = if self.ty == SettingType::DurationSeconds { "a whole number of seconds" } else { "a whole number" };
                match (self.min, self.max) {
                    (Some(lo), Some(hi)) => format!("use {unit} from {lo} to {hi}"),
                    (Some(lo), None) => format!("use {unit} of at least {lo}"),
                    (None, Some(hi)) => format!("use {unit} of at most {hi}"),
                    (None, None) => format!("use {unit}"),
                }
            }
            SettingType::String if self.prefixes.is_empty() => format!("use text of {} to {MAX_STRING} characters", u8::from(!self.allow_empty)),
            SettingType::String => format!("use text starting with {}", self.prefixes.join(" or ")),
        }
    }

    /// Checks a proposed JSON value. The error names the key and says what is allowed.
    pub fn validate(&self, v: &Value) -> std::result::Result<(), String> {
        let bad = || {
            let mut shown = v.to_string();
            if shown.len() > 60 {
                shown.truncate(shown.char_indices().nth(57).map_or(shown.len(), |(i, _)| i));
                shown.push_str("...");
            }
            Err(format!("setting {}: {shown} is not valid; {}", self.key, self.requirement()))
        };
        match self.ty {
            SettingType::Bool => {
                if v.is_boolean() {
                    Ok(())
                } else {
                    bad()
                }
            }
            SettingType::Integer | SettingType::DurationSeconds => match v.as_i64() {
                Some(n) if self.min.is_none_or(|lo| n >= lo) && self.max.is_none_or(|hi| n <= hi) => Ok(()),
                _ => bad(),
            },
            SettingType::String => match v.as_str() {
                Some("") if self.allow_empty => Ok(()),
                Some(s) if !s.is_empty() && s.len() <= MAX_STRING && (self.prefixes.is_empty() || self.prefixes.iter().any(|p| s.starts_with(p))) => {
                    match self.check.map(|check| check(s)) {
                        Some(Err(why)) => Err(format!("setting {}: {s:?} is not valid; {why}", self.key)),
                        _ => Ok(()),
                    }
                }
                _ => bad(),
            },
            SettingType::Enum => match v.as_str() {
                Some(s) if self.allowed.contains(&s) => Ok(()),
                Some(s) if self.not_yet.contains(&s) => Err(format!("setting {}: {s:?} is not available yet; {}", self.key, self.requirement())),
                _ => bad(),
            },
        }
    }
}

/// A header name as the settings take it: letters, digits and hyphens.
fn header_name(s: &str) -> std::result::Result<(), &'static str> {
    if s.len() <= 100 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        Ok(())
    } else {
        Err("use a header name of letters, digits and hyphens, for example X-Client-Cert")
    }
}

fn pem_roots(s: &str) -> std::result::Result<(), &'static str> {
    if s.contains("-----BEGIN CERTIFICATE-----") && s.contains("-----END CERTIFICATE-----") {
        Ok(())
    } else {
        Err("use PEM certificates (-----BEGIN CERTIFICATE-----), or leave it empty for Apple's root")
    }
}

fn public_url(s: &str) -> std::result::Result<(), &'static str> {
    fc_domain::link::check_public_url(s)
}

/// Every setting there is.
pub static DEFINITIONS: &[SettingDef] = &[
    SettingDef::choice(
        "auth.duplicate_certificates",
        "review",
        &["refuse", "review", "allow"],
        "What happens when an Authenticate arrives with a certificate that already serves another device. refuse: refuse it. \
         review: refuse it and keep it for a person to approve or deny (an approval lets the next attempt through). allow: accept it.",
    ),
    SettingDef::choice(
        "auth.missing_certificate",
        "review",
        &["refuse", "review", "allow"],
        "What happens when an enrolled device with no certificate on record (for example one imported from another server) \
         makes a request. refuse: refuse it. review: refuse it and keep it for a person to approve or deny. \
         allow: accept it and put its certificate on record.",
    ),
    SettingDef::boolean(
        "auth.require_own_certificates",
        true,
        "Accept an Authenticate only from a certificate this server's own authority issued (through SCEP), that is on record and \
         not revoked. The certificate-exception settings above then decide only what remains: a certificate already serving \
         another device, or an enrolled device with no certificate on record. Turn it off to accept devices whose identity came \
         from elsewhere (certificates from another authority, imported enrollments); the exception review then covers them.",
    ),
    SettingDef::seconds(
        "auth.cache_ttl_seconds",
        60,
        1,
        86_400,
        "How long this instance remembers a successful certificate check. It only bounds memory: a revoked certificate is \
         dropped by notification, never left to expire.",
    ),
    SettingDef::seconds(
        "events.idle_interval_seconds",
        300,
        1,
        86_400,
        "A device that reports nothing produces at most one idle event per this many seconds (per instance).",
    ),
    SettingDef::int("events.retention_days", 7, 1, 3650, "How many days of events are kept. Older day partitions are dropped."),
    SettingDef::seconds(
        "device.last_seen_interval_seconds",
        5,
        1,
        3600,
        "How often the devices heard from are written to their last-seen time, in one batch per instance.",
    ),
    SettingDef::choice(
        "device.cert_source",
        "signature",
        &["signature", "header"],
        "Where a device request carries its identity certificate: signature (the Mdm-Signature header) or header (a proxy \
         that ended TLS passes the client certificate in the header named by device.cert_header). mtls (fleetcore ends \
         TLS itself) is not available yet.",
    )
    .not_yet(&["mtls"]),
    SettingDef::text(
        "device.cert_header",
        "X-Client-Cert",
        "The header a proxy passes the client certificate in (URL-escaped PEM, or RFC 9440 base64) when device.cert_source is header.",
    )
    .checked(header_name),
    SettingDef::int(
        "device.max_body_bytes",
        10_485_760,
        1024,
        1_073_741_824,
        "The largest device request body accepted, in bytes.",
    ),
    SettingDef::int(
        "device.db_wait_ms",
        1000,
        1,
        30_000,
        "The longest a device request waits for a database connection, in milliseconds. A request that cannot get one in time \
         is refused at once with 503 and a Retry-After of 15 to 45 seconds, so a storm queues at the load balancer or on the \
         devices instead of inside the process. (The pool itself gives up after 30 seconds.)",
    ),
    SettingDef::int(
        "device.request_timeout_ms",
        30_000,
        1000,
        600_000,
        "The longest one device request may take in all, in milliseconds. A request still waiting on the database after this \
         (a connection that went half open when a server vanished, which TCP alone would not report for many minutes) is \
         abandoned and answered 503 with a Retry-After of 15 to 45 seconds, and the connections opened before it are retired.",
    ),
    SettingDef::int(
        "api.db_wait_ms",
        2000,
        1,
        30_000,
        "The longest a management call waits for a database connection, in milliseconds, before it is refused with `unavailable`.",
    ),
    SettingDef::int(
        "device.max_in_flight",
        0,
        0,
        1_000_000,
        "The most device requests one instance serves at once. Beyond it a request is answered 503 with a Retry-After of 15 to 45 \
         seconds before its body is read. This guards memory, not the database (device.db_wait_ms does that), so it is \
         generous: devices arrive in bursts when many are woken at once. 0: 512 times the instance's connection pool.",
    ),
    SettingDef::boolean(
        "metrics.public",
        false,
        "Serve GET /metrics without the API key, for a scraper inside a private network. Off: /metrics needs the key, as the \
         management API does.",
    ),
    SettingDef::seconds(
        "metrics.sample_seconds",
        15,
        1,
        3600,
        "How often each instance reads the command queue, the wake-up queue and the lag of its open event streams from the \
         database for the metrics.",
    ),
    SettingDef::text("server.public_url", "", "The address devices use to reach this server, for example https://mdm.example.com (scheme, host and optional port; no path). Enrollment profiles are built from it, and enrollment refuses until it is set. Devices need https; http is for a trial.")
        .empty_ok()
        .checked(public_url),
    SettingDef::text("enroll.organization", "", "The organization shown on the enrollment profile and put in the device certificate's subject. Empty: \"Device Management\".")
        .empty_ok(),
    SettingDef::text(
        "enroll.profile_identifier",
        "",
        "The enrollment profile's PayloadIdentifier (reverse DNS). Empty: derived from the host of server.public_url (mdm.example.com gives com.example.mdm.enroll).",
    )
    .empty_ok(),
    SettingDef::boolean("enroll.sign_profiles", true, "Sign enrollment profiles with the certificate authority (CMS), so a device can tell that they were not changed on the way."),
    SettingDef::boolean(
        "enroll.open",
        false,
        "Let GET /enroll answer without a code (open enrollment): anyone who can reach the server can enroll a device. Leave it off unless the network is the access control.",
    ),
    SettingDef::seconds("enroll.challenge_seconds", 86_400, 60, 2_592_000, "How long the one-use SCEP challenge in a profile works after the profile was handed out."),
    SettingDef::text("ca.common_name", "fleetcore Device CA", "The common name of the certificate authority. Used once, when the authority is created; changing it later changes nothing."),
    SettingDef::text("ca.organization", "fleetcore", "The organization of the certificate authority. Used once, when the authority is created; changing it later changes nothing."),
    SettingDef::int("ca.device_cert_days", 365, 1, 3650, "How many days a device certificate issued through SCEP is valid."),
    SettingDef::seconds(
        "ade.sync_interval_seconds",
        900,
        30,
        86_400,
        "How often each Apple Business server token's device list is synced. Apple keeps a sync cursor for seven days, so a longer interval would make every sync start over. A sync can also be requested at once (AppleBusinessService/SyncNow).",
    ),
    SettingDef::int("ade.page_size", 1000, 1, 1000, "Devices asked of Apple Business per page when syncing. Apple's maximum is 1000."),
    SettingDef::boolean(
        "ade.auto_assign",
        true,
        "Assign a token's default enrollment profile to devices that Apple Business newly lists with no profile, for the tokens that have one set up with auto-assign. Off: no token assigns automatically.",
    ),
    SettingDef::choice(
        "ade.unknown_serials",
        "refuse",
        &["refuse", "allow"],
        "What happens when a device in Setup Assistant asks for the enrollment profile with a serial number that the token's device list does not hold. refuse: it gets none (400). allow: it is enrolled anyway, so a device Apple has not told fleetcore about yet can still enroll; the sync catches up.",
    ),
    SettingDef::int("ade.expiry_warning_days", 30, 1, 365, "A server token that expires within this many days is announced with an ade_token_expiring event, once a day until it is replaced."),
    SettingDef::text("ade.api_url", "https://mdmenrollment.apple.com", "The address of Apple's Device Enrollment API. Change it only to reach a test server. A change applies to the next call.")
        .starting_with(&["https://", "http://"]),
    SettingDef::int(
        "ade.rate_limit_per_second",
        1,
        1,
        100,
        "How many calls per second fleetcore makes to Apple Business for one server token (a burst of five is allowed first). Apple documents no rate limit; the default is slow enough that paging a large device list does not look like a burst.",
    ),
    SettingDef::text(
        "ade.trust_roots_pem",
        "",
        "PEM certificates that the device certificate of an Automated Device Enrollment request must chain to. Empty: Apple's root certificate, built in. Set it only to test with devices that do not come from Apple. It replaces the built-in root. At most 2048 characters.",
    )
    .empty_ok()
    .checked(pem_roots),
    SettingDef::choice(
        "enroll.identity_source",
        "scep",
        &["scep", "acme"],
        "How a device gets its identity certificate, for an enrollment link, an Apple Business profile or an account-driven enrollment that does not choose for itself. scep: the SCEP payload and a one-use challenge. acme: the ACME payload, with a hardware-bound key and, by acme.attestation, Apple's device attestation.",
    ),
    SettingDef::choice(
        "acme.attestation",
        "require",
        &["require", "prefer", "off"],
        "How hard the ACME server asks for Apple's device attestation of a device enrollment. require: the profile asks for it and no certificate is issued without evidence that chains to Apple's attestation root (or acme.trust_roots_pem), carries the challenge's freshness code and certifies the key in the CSR. prefer: the profile asks; evidence that is sent must check out, and a device that sends none is served and recorded as not attested. off: the profile does not ask, and the one-use grant in it is the only proof.",
    ),
    SettingDef::choice(
        "acme.user_enrollment_attestation",
        "prefer",
        &["require", "prefer", "off"],
        "acme.attestation for User Enrollment (account-driven BYOD). Apple leaves the serial number and UDID out of the attestation of a User Enrollment, so it can vouch for the key and the hardware, not for which device it is.",
    ),
    SettingDef::choice(
        "acme.match",
        "enforce",
        &["enforce", "off"],
        "Whether the serial number and UDID in an attestation must be those of the enrollment: the Apple Business device the order was opened for, and the device that then sends Authenticate with the certificate. off: the attestation is checked and recorded, and not compared.",
    ),
    SettingDef::seconds("acme.order_seconds", 3600, 60, 86_400, "How long an ACME order lives from the moment it is opened: the device must attest and finalize within it."),
    SettingDef::seconds("acme.nonce_seconds", 600, 10, 86_400, "How long an ACME replay nonce can be used after it was issued."),
    SettingDef::seconds(
        "acme.retention_seconds",
        86_400,
        60,
        2_592_000,
        "How long a finished or expired ACME order, and an ACME account with no order, is kept before housekeeping deletes it. The certificate it issued stays on record in issued_certs.",
    ),
    SettingDef::text(
        "acme.trust_roots_pem",
        "",
        "PEM certificates that an attestation must chain to. Empty: Apple's Enterprise Attestation Root CA, built in. Set it only to test with an attestation authority of your own. It replaces the built-in root. At most 2048 characters.",
    )
    .empty_ok()
    .checked(pem_roots),
    SettingDef::choice(
        "account.enrollment_types",
        "off",
        &["off", "byod", "adde", "both"],
        "Which account-driven enrollments the service discovery document (GET /.well-known/com.apple.remotemanagement) offers: byod (User Enrollment, mdm-byod), adde (account-driven device enrollment, mdm-adde), both, or off. Apple lets one discovery answer name one type: with both, the answer is mdm-byod unless the request says ?type=adde (a product that decides per person serves the discovery URL itself and redirects here with the type).",
    ),
    SettingDef::text(
        "account.base_url",
        "",
        "The address the discovery document sends devices to (scheme, host and optional port; no path), for example https://mdm.example.com. Empty: server.public_url.",
    )
    .empty_ok()
    .checked(public_url),
    SettingDef::text(
        "account.login_url",
        "",
        "The sign-in page of the product that authenticates people. The device's web sign-in is sent there with ?user-identifier=...&return_url=...; the product signs the person in, mints a grant (AccountEnrollmentService/MintGrant) and sends the browser to return_url with &grant=... appended. Empty: sign-in is not set up and account-driven enrollment answers 503.",
    )
    .empty_ok()
    .starting_with(&["https://", "http://"]),
    SettingDef::seconds("account.grant_seconds", 300, 10, 3600, "How long a minted grant can be redeemed when the mint call does not say."),
    SettingDef::seconds("account.token_seconds", 900, 30, 86_400, "How long a device's access token works after its grant was redeemed: the time in which the device must fetch its enrollment profile."),
    SettingDef::int("desired.reconcile_batch", 2000, 10, 10_000, "Enrollments the reconciler looks at in one transaction. Each batch is a fixed number of statements however many enrollments it holds, and holds that many rows' locks until it commits: smaller means shorter locks, larger means fewer round trips."),
    SettingDef::seconds("desired.lease_seconds", 60, 5, 3600, "How long an instance holds a reconcile job without renewing it (every batch renews it). A job whose holder stopped is taken over by another instance after this."),
    SettingDef::int("desired.poll_interval_ms", 2000, 50, 60_000, "How long the reconcile workers sleep, in milliseconds, when there is nothing to do (they are also woken at once by a change made on the same instance)."),
    SettingDef::seconds("desired.compliance_interval_seconds", 60, 5, 86_400, "How often the compliance counts are recomputed (a complete pass over every device that has state, in batches). Reads of the counts never scan; they say when they were computed. A pass can also be asked for."),
    SettingDef::int("desired.compliance_batch", 2000, 10, 10_000, "Devices the compliance roll-up reads per statement."),
    SettingDef::seconds("desired.job_retention_seconds", 604_800, 60, 31_536_000, "How long a finished reconcile job is kept for people to read."),
    SettingDef::seconds("desired.body_retention_seconds", 604_800, 3600, 31_536_000, "How long the declarations of a deleted blueprint are kept before housekeeping deletes them."),
    SettingDef::int("commands.bulk_max", 1_000_000, 100, 10_000_000, "The most enrollments one call may queue a command for (a list of ids, or a group's members). A larger target is refused with a message to split it; the whole call is one statement and one transaction, so this is also how large a transaction one call may make."),
    SettingDef::boolean("commands.typed_results", true, "Read the answers to the common commands (DeviceInformation, InstalledApplicationList, ProfileList, SecurityInfo, ...) into a typed result in the command_result event's payload. The raw answer is in the event either way."),
    SettingDef::int("workflows.batch", 500, 1, 5000, "Workflows one worker takes and advances in one round: one transaction of a fixed number of statements, whatever it holds."),
    SettingDef::seconds("workflows.lease_seconds", 60, 5, 3600, "How long an instance holds the workflows it took without writing them back. A worker that stops is replaced by another after this."),
    SettingDef::int("workflows.poll_interval_ms", 2000, 50, 60_000, "How long the workflow workers sleep, in milliseconds, when no workflow is due (an answer from a device wakes them at once on the instance that took it)."),
    SettingDef::seconds("workflows.retention_seconds", 2_592_000, 60, 31_536_000, "How long a finished workflow is kept for people to read."),
    SettingDef::seconds("apps.sync_interval_seconds", 3600, 60, 604_800, "How often an Apps and Books token's assets (apps, licenses owned and left) and assignments are read from Apple. A sync can also be asked for."),
    SettingDef::text("apps.api_url", "https://vpp.itunes.apple.com/mdm/v2", "The address of Apple's Apps and Books service. Change it only to reach a test server. A change applies to the next call.").starting_with(&["https://", "http://"]),
    SettingDef::int("apps.rate_limit_per_second", 5, 1, 100, "Calls per second to Apple's Apps and Books service for one token."),
    SettingDef::int("apps.license_batch", 2000, 10, 20_000, "License rows one instance takes per round; they are grouped by app and sent to Apple in calls of at most the location's batch size (Apple's maxBatchAssociateSize)."),
    SettingDef::int("apps.poll_interval_ms", 2000, 50, 60_000, "How long the license workers sleep, in milliseconds, when no license is waiting to be asked for or checked."),
    SettingDef::seconds("apps.event_poll_seconds", 15, 1, 3600, "How long to wait before asking Apple again whether a license request it accepted has been carried out."),
    SettingDef::boolean("apps.sync_assignments", true, "Also read every license Apple lists as assigned (not only the app counts), so a license assigned outside fleetcore is known and a device that has one is not asked for another."),
    SettingDef::int("catalog.schemas_refresh_hours", 24, 0, 8760, "How often the Apple device-management schemas are checked for a new release and replaced. 0 turns it off (the snapshot built into the binary, or the last one fetched, stays in use)."),
    SettingDef::int("catalog.releases_refresh_hours", 6, 0, 8760, "How often Apple's operating-system release feed and GDMF are read. 0 turns it off."),
    SettingDef::text("catalog.schemas_ref", "release", "The branch, tag or commit of github.com/apple/device-management the schemas follow. release is the branch Apple publishes releases on.").checked(not_blank),
    SettingDef::text("catalog.github_api_url", "https://api.github.com", "Where the schemas' commit is looked up. Change it only to reach a test server.").starting_with(&["https://", "http://"]),
    SettingDef::text("catalog.github_download_url", "https://codeload.github.com", "Where the schemas' archive is downloaded from. Change it only to reach a test server.").starting_with(&["https://", "http://"]),
    SettingDef::text("catalog.releases_feed_url", "https://developer.apple.com/news/releases/rss/releases.rss", "Apple's public releases feed.").starting_with(&["https://", "http://"]),
    SettingDef::text("catalog.gdmf_url", "https://gdmf.apple.com/v2/pmv", "Apple's software lookup service (GDMF): the releases on offer, with their hardware and expiry.").starting_with(&["https://", "http://"]),
    SettingDef::int("push.batch", 500, 1, 5000, "Wake-ups one instance claims and sends per round."),
    SettingDef::seconds(
        "push.lease_seconds",
        60,
        1,
        3600,
        "How long a claimed wake-up stays invisible to other instances. It only covers a worker that crashes mid-round; \
         failed pushes are rescheduled with backoff.",
    ),
    SettingDef::int(
        "push.max_per_second",
        0,
        0,
        1_000_000,
        "The most wake-ups per second the whole cluster sends. Each instance takes its share (this divided by the instances that \
         are running). 0 means no fixed ceiling: each instance paces itself from how well it is serving devices.",
    ),
    SettingDef::boolean(
        "push.adaptive",
        true,
        "Whether each instance paces wake-ups by how well it is serving devices (a window that grows while the database keeps up \
         and is cut when devices are refused or wait for a connection). When false wake-ups go out as fast as they are due, \
         still within push.max_per_second.",
    ),
    SettingDef::int("push.max_attempts", 5, 1, 100, "Times a wake-up is tried before it is given up."),
    SettingDef::int("push.poll_interval_ms", 1000, 10, 60_000, "How long the push worker sleeps, in milliseconds, when no wake-up is due."),
    SettingDef::seconds(
        "push.repush_after_seconds",
        3600,
        0,
        2_592_000,
        "An enabled device that has had a command waiting longer than this is woken again, and again at this interval \
         while the command waits. 0 turns it off.",
    ),
    SettingDef::boolean(
        "push.enabled",
        true,
        "Whether wake-ups are sent. When false they stay queued and nothing is sent; turning it on again sends them. Use it to \
         run without Apple push, for example on a trial.",
    ),
    SettingDef::text("push.apns_url", "https://api.push.apple.com", "The APNs endpoint wake-ups are sent to. A change applies to the next wake-up.")
        .starting_with(&["https://", "http://"]),
    SettingDef::boolean(
        "inventory.enabled",
        false,
        "Whether the engine keeps device inventory fresh by sending the inventory commands (DeviceInformation, SecurityInfo, \
         ProfileList, InstalledApplicationList, CertificateList) when a device's answer is older than \
         inventory.refresh_after_seconds. Off until a deployment turns it on, so an upgrade does not start sending commands \
         by itself. A product that reads the answers from the event feed does not need to send them.",
    ),
    SettingDef::seconds(
        "inventory.refresh_after_seconds",
        86_400,
        300,
        2_592_000,
        "How long a device's inventory answer stays fresh. A device whose last answer is older is asked again, unless an \
         inventory command is still waiting.",
    ),
    SettingDef::seconds("inventory.poll_seconds", 60, 5, 3_600, "How often the inventory worker looks for devices whose inventory is due."),
    SettingDef::int("inventory.batch", 500, 1, 5_000, "Devices the inventory worker queues the inventory commands for in one round."),
    SettingDef::seconds("housekeeping.interval_seconds", 3600, 10, 86_400, "How often one instance creates and drops event partitions and prunes old idempotency keys."),
    SettingDef::int("idempotency.retention_days", 7, 1, 365, "How many days a management call's idempotency key is remembered."),
    SettingDef::choice(
        "log.format",
        "text",
        &["json", "text"],
        "How the process writes its logs. Logs are text until the settings are read at start; a change applies at the next start.",
    )
    .restart(),
];

fn not_blank(v: &str) -> std::result::Result<(), &'static str> {
    if v.trim().is_empty() {
        Err("must not be empty")
    } else {
        Ok(())
    }
}

pub fn definition(key: &str) -> Option<&'static SettingDef> {
    DEFINITIONS.iter().find(|d| d.key == key)
}

fn ceil_secs(d: Duration) -> i64 {
    (d.as_secs() + u64::from(d.subsec_nanos() > 0)) as i64
}

fn ceil_days(d: Duration) -> i64 {
    ((ceil_secs(d) + 86_399) / 86_400).max(1)
}

/// The default of a setting for a process started with `cfg`: the built-in one, except where a `Config` field
/// says otherwise.
fn default_for(def: &SettingDef, cfg: &Config) -> Value {
    match def.key {
        "auth.missing_certificate" if cfg.allow_retroactive => json!("allow"),
        "auth.cache_ttl_seconds" => json!(ceil_secs(cfg.auth_cache_ttl)),
        "auth.require_own_certificates" => json!(cfg.require_own_certificates),
        "events.idle_interval_seconds" => json!(ceil_secs(cfg.idle_event_interval)),
        "events.retention_days" => json!(ceil_days(cfg.event_retention)),
        "device.last_seen_interval_seconds" => json!(ceil_secs(cfg.last_seen_interval)),
        "push.batch" => json!(cfg.push_batch),
        "push.lease_seconds" => json!(ceil_secs(cfg.push_lease)),
        "push.max_attempts" => json!(cfg.push_max_attempts),
        "push.poll_interval_ms" => json!(cfg.push_poll_interval.as_millis() as i64),
        "housekeeping.interval_seconds" => json!(ceil_secs(cfg.housekeeping_interval)),
        "idempotency.retention_days" => json!(ceil_days(cfg.idempotency_retention)),
        _ => def.default_json(),
    }
}

/// The settings in effect on this instance, typed. Cheap to read; replaced whole when a setting changes.
#[derive(Debug, Clone)]
pub struct Settings {
    /// `auth.duplicate_certificates`
    pub duplicate_certificates: CertPolicy,
    /// `auth.missing_certificate`
    pub missing_certificate: CertPolicy,
    /// `auth.require_own_certificates`
    pub require_own_certificates: bool,
    /// `auth.cache_ttl_seconds`
    pub auth_cache_ttl: Duration,
    /// `events.idle_interval_seconds`
    pub idle_event_interval: Duration,
    /// `events.retention_days`
    pub event_retention: Duration,
    /// `device.last_seen_interval_seconds`
    pub last_seen_interval: Duration,
    /// `push.batch`
    pub push_batch: i64,
    /// `push.lease_seconds`
    pub push_lease: Duration,
    /// `push.max_per_second`; zero means no fixed ceiling.
    pub push_max_per_second: i64,
    /// `push.adaptive`
    pub push_adaptive: bool,
    /// `push.max_attempts`
    pub push_max_attempts: i32,
    /// `push.poll_interval_ms`
    pub push_poll_interval: Duration,
    /// `push.repush_after_seconds`; zero means the sweeper is off.
    pub push_repush_after: Duration,
    /// `inventory.enabled`
    pub inventory_enabled: bool,
    /// `inventory.refresh_after_seconds`
    pub inventory_refresh_after: Duration,
    /// `inventory.poll_seconds`
    pub inventory_poll: Duration,
    /// `inventory.batch`
    pub inventory_batch: i64,
    /// `housekeeping.interval_seconds`
    pub housekeeping_interval: Duration,
    /// `idempotency.retention_days`
    pub idempotency_retention: Duration,
    /// `device.db_wait_ms`
    pub device_db_wait: Duration,
    /// `device.request_timeout_ms`
    pub device_request_timeout: Duration,
    /// `api.db_wait_ms`
    pub api_db_wait: Duration,
    /// `device.max_in_flight`; 0 means derived from the pool (see `App::device_in_flight_limit`).
    pub device_max_in_flight: u32,
    /// `metrics.public`
    pub metrics_public: bool,
    /// `metrics.sample_seconds`
    pub metrics_sample: Duration,
    cert_source: String,
    cert_header: String,
    push_enabled: bool,
    max_body_bytes: u64,
    apns_url: String,
    log_format: String,
    values: BTreeMap<&'static str, Value>,
}

impl Settings {
    /// Builds the snapshot from the stored values over the defaults. A stored value that no longer validates (the
    /// definition changed, or someone wrote the table by hand) is ignored and logged.
    pub fn build(cfg: &Config, stored: &[StoredSetting]) -> Self {
        let mut good: HashMap<&str, &Value> = HashMap::new();
        for s in stored {
            match definition(&s.key) {
                Some(d) => match d.validate(&s.value) {
                    Ok(()) => {
                        good.insert(d.key, &s.value);
                    }
                    Err(why) => tracing::warn!(%why, "ignoring a stored setting that is no longer valid"),
                },
                None => tracing::warn!(key = %s.key, "ignoring a stored setting nobody defines"),
            }
        }
        let values: BTreeMap<&'static str, Value> =
            DEFINITIONS.iter().map(|d| (d.key, good.get(d.key).map_or_else(|| default_for(d, cfg), |v| (*v).clone()))).collect();
        // Config can hold sub-second values; use it exactly when nothing is stored.
        let dur = |key: &str, from_config: Duration, unit: u64| -> Duration {
            match good.get(key).and_then(|v| v.as_i64()) {
                Some(n) => Duration::from_secs(n.max(0) as u64 * unit),
                None => from_config,
            }
        };
        let int = |key: &str| values[key].as_i64().unwrap_or_default();
        let text = |key: &str| values[key].as_str().unwrap_or_default().to_owned();
        let policy = |key: &str| CertPolicy::parse(values[key].as_str().unwrap_or_default()).unwrap_or(CertPolicy::Review);
        Self {
            duplicate_certificates: policy("auth.duplicate_certificates"),
            missing_certificate: policy("auth.missing_certificate"),
            require_own_certificates: values["auth.require_own_certificates"].as_bool().unwrap_or(true),
            auth_cache_ttl: dur("auth.cache_ttl_seconds", cfg.auth_cache_ttl, 1),
            idle_event_interval: dur("events.idle_interval_seconds", cfg.idle_event_interval, 1),
            event_retention: dur("events.retention_days", cfg.event_retention, 86_400),
            last_seen_interval: dur("device.last_seen_interval_seconds", cfg.last_seen_interval, 1),
            push_batch: int("push.batch"),
            push_lease: dur("push.lease_seconds", cfg.push_lease, 1),
            push_max_per_second: int("push.max_per_second").max(0),
            push_adaptive: values["push.adaptive"].as_bool().unwrap_or(true),
            push_max_attempts: int("push.max_attempts") as i32,
            push_poll_interval: match good.get("push.poll_interval_ms").and_then(|v| v.as_i64()) {
                Some(ms) => Duration::from_millis(ms.max(0) as u64),
                None => cfg.push_poll_interval,
            },
            push_repush_after: dur("push.repush_after_seconds", Duration::from_secs(3600), 1),
            inventory_enabled: values["inventory.enabled"].as_bool().unwrap_or(false),
            inventory_refresh_after: dur("inventory.refresh_after_seconds", Duration::from_secs(86_400), 1),
            inventory_poll: dur("inventory.poll_seconds", Duration::from_secs(60), 1),
            inventory_batch: int("inventory.batch"),
            housekeeping_interval: dur("housekeeping.interval_seconds", cfg.housekeeping_interval, 1),
            idempotency_retention: dur("idempotency.retention_days", cfg.idempotency_retention, 86_400),
            device_db_wait: Duration::from_millis(int("device.db_wait_ms").max(1) as u64),
            device_request_timeout: Duration::from_millis(int("device.request_timeout_ms").max(1000) as u64),
            api_db_wait: Duration::from_millis(int("api.db_wait_ms").max(1) as u64),
            device_max_in_flight: int("device.max_in_flight").clamp(0, 1_000_000) as u32,
            metrics_public: values["metrics.public"].as_bool().unwrap_or(false),
            metrics_sample: Duration::from_secs(int("metrics.sample_seconds").max(1) as u64),
            cert_source: text("device.cert_source"),
            cert_header: text("device.cert_header"),
            push_enabled: values["push.enabled"].as_bool().unwrap_or(true),
            max_body_bytes: int("device.max_body_bytes") as u64,
            apns_url: text("push.apns_url").trim_end_matches('/').to_owned(),
            log_format: text("log.format"),
            values,
        }
    }

    /// `device.cert_source`: `signature` or `header`.
    pub fn cert_source(&self) -> &str {
        &self.cert_source
    }

    /// `device.cert_header`: the header the certificate is read from when the source is `header`.
    pub fn cert_header(&self) -> &str {
        &self.cert_header
    }

    /// `push.enabled`
    pub fn push_enabled(&self) -> bool {
        self.push_enabled
    }

    /// `device.max_body_bytes`
    pub fn max_body_bytes(&self) -> u64 {
        self.max_body_bytes
    }

    /// `push.apns_url`
    pub fn apns_url(&self) -> &str {
        &self.apns_url
    }

    /// `server.public_url`, empty when not set.
    pub fn public_url(&self) -> &str {
        self.get_str("server.public_url").unwrap_or_default()
    }

    /// The text of a string setting, or empty.
    pub fn text(&self, key: &str) -> &str {
        self.get_str(key).unwrap_or_default()
    }

    /// `log.format`: `json` or `text`.
    pub fn log_format(&self) -> &str {
        &self.log_format
    }

    /// Any setting's value in effect, by key.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.values.get(key)
    }

    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key)?.as_bool()
    }

    pub fn get_i64(&self, key: &str) -> Option<i64> {
        self.get(key)?.as_i64()
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key)?.as_str()
    }
}

/// One setting as the management API lists it.
#[derive(Debug, Clone, PartialEq)]
pub struct SettingInfo {
    pub key: &'static str,
    /// The value in effect.
    pub value: Value,
    /// What the value is when nothing is stored.
    pub default: Value,
    pub description: &'static str,
    pub ty: SettingType,
    pub allowed: &'static [&'static str],
    pub min: Option<i64>,
    pub max: Option<i64>,
    /// Nothing is stored for it.
    pub is_default: bool,
    pub restart_required: bool,
    pub updated_at: Option<OffsetDateTime>,
    pub updated_by: String,
}

fn infos(cfg: &Config, stored: &[StoredSetting], prefix: &str) -> Vec<SettingInfo> {
    let by_key: HashMap<&str, &StoredSetting> =
        stored.iter().filter(|s| definition(&s.key).is_some_and(|d| d.validate(&s.value).is_ok())).map(|s| (s.key.as_str(), s)).collect();
    DEFINITIONS
        .iter()
        .filter(|d| d.key.starts_with(prefix))
        .map(|d| {
            let default = default_for(d, cfg);
            let s = by_key.get(d.key);
            SettingInfo {
                key: d.key,
                value: s.map_or_else(|| default.clone(), |s| s.value.clone()),
                default,
                description: d.description,
                ty: d.ty,
                allowed: d.allowed,
                min: d.min,
                max: d.max,
                is_default: s.is_none(),
                restart_required: d.restart_required,
                updated_at: s.map(|s| s.updated_at),
                updated_by: s.map(|s| s.updated_by.clone()).unwrap_or_default(),
            }
        })
        .collect()
}

fn event(payload: Value) -> Event {
    Event { kind: EventKind::SettingsChanged, enrollment_id: EnrollmentId(String::new()), payload, raw: None }
}

impl App {
    /// The settings in effect on this instance.
    pub fn settings(&self) -> Arc<Settings> {
        self.inner.settings.load_full()
    }

    /// Counts snapshot changes: it ticks each time the settings are (re)loaded. A subscriber compares what it cares
    /// about with [`App::settings`] when it ticks (the binary rebuilds its APNs client this way).
    pub fn settings_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.inner.settings_version.subscribe()
    }

    /// One setting's value in effect, by key.
    pub fn setting(&self, key: &str) -> Option<Value> {
        self.inner.settings.load().get(key).cloned()
    }

    /// Reads the settings table and swaps in a new snapshot. The listener does this at start and on every
    /// `fleetcore_settings` notification; call it once before serving when no listener runs.
    pub async fn reload_settings(&self) -> Result<()> {
        let stored = {
            let mut c = self.acquire().await?;
            store::load_all(&mut c).await?
        };
        let new = Arc::new(Settings::build(&self.inner.cfg, &stored));
        let old = self.inner.settings.swap(new.clone());
        if new.push_enabled && !old.push_enabled {
            // Wake-ups queued while push was off go out now, not at the next poll.
            self.inner.push_wake.notify_one();
        }
        self.inner.settings_loaded.store(true, Ordering::Release);
        self.inner.settings_version.send_modify(|v| *v += 1);
        self.inner.metrics.settings_reloaded();
        Ok(())
    }

    /// Loads the settings once if nothing has yet. Called on the slow paths that need a policy.
    pub(crate) async fn ensure_settings(&self) -> Result<()> {
        if self.inner.settings_loaded.load(Ordering::Acquire) {
            return Ok(());
        }
        self.reload_settings().await
    }

    /// Every setting whose key starts with `prefix` (empty: all), read from the database.
    pub async fn list_settings(&self, prefix: &str) -> Result<Vec<SettingInfo>> {
        let stored = {
            let mut c = self.acquire().await?;
            store::load_all(&mut c).await?
        };
        Ok(infos(&self.inner.cfg, &stored, prefix))
    }

    /// Changes settings, all or nothing: one unknown key or invalid value (`AppError::Invalid`, naming the key and
    /// what is allowed) changes none. Returns every setting as it is afterwards. `actor` is who asked (the
    /// `X-Actor` header of the call).
    pub async fn update_settings(&self, changes: &[(String, Value)], actor: &str) -> Result<Vec<SettingInfo>> {
        let mut seen = HashSet::new();
        for (key, value) in changes {
            let def = definition(key).ok_or_else(|| AppError::Invalid(format!("unknown setting {key}")))?;
            def.validate(value).map_err(AppError::Invalid)?;
            if !seen.insert(key.as_str()) {
                return Err(AppError::Invalid(format!("setting {key} is given twice")));
            }
        }
        if !changes.is_empty() {
            let values: serde_json::Map<String, Value> =
                changes.iter().filter(|(k, _)| definition(k).is_some_and(|d| !d.sensitive)).map(|(k, v)| (k.clone(), v.clone())).collect();
            let keys: Vec<&str> = changes.iter().map(|(k, _)| k.as_str()).collect();
            let mut tx = self.begin().await?;
            store::upsert_many(&mut tx, changes, actor).await?;
            self.append_event(&mut tx, &event(json!({ "action": "updated", "keys": keys, "actor": actor, "values": values }))).await?;
            tx.commit().await?;
            self.reload_settings().await?;
        }
        self.list_settings("").await
    }

    /// Puts settings back to their defaults (a key with nothing stored is left as it is). An unknown key is
    /// `AppError::Invalid`. Returns every setting as it is afterwards.
    pub async fn reset_settings(&self, keys: &[String], actor: &str) -> Result<Vec<SettingInfo>> {
        if keys.is_empty() {
            return Err(AppError::Invalid("name the settings to reset".into()));
        }
        for key in keys {
            definition(key).ok_or_else(|| AppError::Invalid(format!("unknown setting {key}")))?;
        }
        let mut tx = self.begin().await?;
        let removed = store::delete_many(&mut tx, keys).await?;
        if removed > 0 {
            self.append_event(&mut tx, &event(json!({ "action": "reset", "keys": keys, "actor": actor }))).await?;
        }
        tx.commit().await?;
        if removed > 0 {
            self.reload_settings().await?;
        }
        self.list_settings("").await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn def(key: &str) -> &'static SettingDef {
        definition(key).unwrap_or_else(|| panic!("no setting {key}"))
    }

    #[test]
    fn keys_are_unique_and_defaults_are_valid() {
        let mut seen = HashSet::new();
        for d in DEFINITIONS {
            assert!(seen.insert(d.key), "{} is defined twice", d.key);
            assert!(!d.description.is_empty());
            assert_eq!(d.validate(&d.default_json()), Ok(()), "the default of {} must be valid", d.key);
            if d.ty == SettingType::Enum {
                assert!(!d.allowed.is_empty());
            }
        }
    }

    #[test]
    fn an_enum_accepts_only_its_values() {
        let d = def("auth.duplicate_certificates");
        for ok in ["refuse", "review", "allow"] {
            assert_eq!(d.validate(&json!(ok)), Ok(()));
        }
        let e = d.validate(&json!("maybe")).unwrap_err();
        assert!(e.contains("auth.duplicate_certificates") && e.contains("refuse, review, allow"), "{e}");
        assert!(d.validate(&json!(1)).is_err());
        assert!(d.validate(&json!(null)).is_err());
    }

    #[test]
    fn integers_are_whole_and_in_range() {
        let d = def("push.batch");
        assert_eq!(d.validate(&json!(1)), Ok(()));
        assert_eq!(d.validate(&json!(5000)), Ok(()));
        for bad in [json!(0), json!(5001), json!(1.5), json!("7"), json!(-3), json!(true)] {
            let e = d.validate(&bad).unwrap_err();
            assert!(e.contains("push.batch") && e.contains("1 to 5000"), "{e}");
        }
        // 2.0 is a float in JSON, not a whole number.
        assert!(d.validate(&json!(2.0)).is_err());
    }

    #[test]
    fn durations_are_seconds_in_range() {
        let d = def("push.repush_after_seconds");
        assert_eq!(d.validate(&json!(0)), Ok(()), "zero turns it off");
        assert!(d.validate(&json!(-1)).is_err());
        assert!(d.validate(&json!(2_592_001)).is_err());
        assert!(def("auth.cache_ttl_seconds").validate(&json!(0)).is_err());
    }

    #[test]
    fn strings_are_checked_for_shape() {
        let d = def("push.apns_url");
        assert_eq!(d.validate(&json!("https://api.sandbox.push.apple.com")), Ok(()));
        assert!(d.validate(&json!("ftp://x")).unwrap_err().contains("https://"));
        let h = def("device.cert_header");
        assert_eq!(h.validate(&json!("X-Client-Cert")), Ok(()));
        for bad in [json!("bad header"), json!("x:y"), json!("")] {
            assert!(h.validate(&bad).is_err(), "{bad}");
        }
        assert!(h.validate(&json!("a b")).unwrap_err().contains("letters, digits and hyphens"));
        assert!(d.validate(&json!("")).is_err());
        assert!(d.validate(&json!(5)).is_err());
        assert!(d.validate(&json!(format!("https://{}", "a".repeat(3000)))).is_err());
    }

    #[test]
    fn mtls_is_known_but_not_available() {
        let d = def("device.cert_source");
        assert_eq!(d.validate(&json!("signature")), Ok(()));
        assert_eq!(d.validate(&json!("header")), Ok(()));
        let e = d.validate(&json!("mtls")).unwrap_err();
        assert!(e.contains("device.cert_source") && e.contains("not available yet") && e.contains("signature, header"), "{e}");
        assert!(!d.allowed.contains(&"mtls"));
    }

    #[test]
    fn push_can_be_turned_off_and_the_url_is_live() {
        let s = Settings::build(&Config::default(), &[]);
        assert!(s.push_enabled());
        assert_eq!(s.cert_header(), "X-Client-Cert");
        let s = Settings::build(&Config::default(), &[stored("push.enabled", json!(false)), stored("push.apns_url", json!("http://127.0.0.1:2197/"))]);
        assert!(!s.push_enabled());
        assert_eq!(s.apns_url(), "http://127.0.0.1:2197");
        assert!(!def("push.apns_url").restart_required);
        assert!(def("log.format").restart_required);
    }

    #[test]
    fn bools_are_bools() {
        let d = SettingDef::base("x", SettingType::Bool, DefaultValue::Bool(false), "x");
        assert_eq!(d.validate(&json!(true)), Ok(()));
        assert!(d.validate(&json!("true")).is_err());
        assert!(d.validate(&json!(0)).is_err());
    }

    #[test]
    fn a_long_bad_value_is_cut_in_the_message() {
        let e = def("push.batch").validate(&json!("x".repeat(500))).unwrap_err();
        assert!(e.len() < 200, "{e}");
    }

    fn stored(key: &str, v: Value) -> StoredSetting {
        StoredSetting { key: key.into(), value: v, updated_at: OffsetDateTime::UNIX_EPOCH, updated_by: "t".into() }
    }

    #[test]
    fn defaults_come_from_config_and_stored_values_win() {
        let s = Settings::build(&Config::default(), &[]);
        assert_eq!(s.duplicate_certificates, CertPolicy::Review);
        assert_eq!(s.missing_certificate, CertPolicy::Review);
        assert_eq!((s.push_batch, s.push_max_attempts), (500, 5));
        assert_eq!(s.push_repush_after, Duration::from_secs(3600));
        assert_eq!(s.event_retention, Duration::from_secs(7 * 86_400));
        assert_eq!(s.apns_url(), "https://api.push.apple.com");
        assert_eq!(s.cert_source(), "signature");
        assert_eq!(s.get_i64("push.batch"), Some(500));

        let cfg = Config { allow_retroactive: true, push_lease: Duration::from_millis(400), push_batch: 40, ..Config::default() };
        let s = Settings::build(&cfg, &[]);
        assert_eq!(s.missing_certificate, CertPolicy::Allow, "allow_retroactive is the initial default of auth.missing_certificate");
        assert_eq!(s.push_lease, Duration::from_millis(400), "Config keeps sub-second values");
        assert_eq!(s.push_batch, 40);

        let s = Settings::build(
            &cfg,
            &[stored("push.batch", json!(7)), stored("push.lease_seconds", json!(9)), stored("auth.missing_certificate", json!("refuse"))],
        );
        assert_eq!((s.push_batch, s.push_lease, s.missing_certificate), (7, Duration::from_secs(9), CertPolicy::Refuse));
        assert_eq!(s.get("push.batch"), Some(&json!(7)));
    }

    #[test]
    fn a_stored_value_that_is_invalid_or_unknown_is_ignored() {
        let s = Settings::build(&Config::default(), &[stored("push.batch", json!(0)), stored("nope", json!(1)), stored("auth.duplicate_certificates", json!("x"))]);
        assert_eq!(s.push_batch, 500);
        assert_eq!(s.duplicate_certificates, CertPolicy::Review);
        assert!(s.get("nope").is_none());
    }

    #[test]
    fn listing_filters_by_prefix_and_shows_what_is_stored() {
        let cfg = Config::default();
        let all = infos(&cfg, &[], "");
        assert_eq!(all.len(), DEFINITIONS.len());
        assert!(all.iter().all(|i| i.is_default && i.updated_at.is_none() && i.value == i.default));
        let push = infos(&cfg, &[stored("push.batch", json!(9))], "push.");
        assert!(push.iter().all(|i| i.key.starts_with("push.")));
        let batch = push.iter().find(|i| i.key == "push.batch").unwrap();
        assert_eq!((&batch.value, &batch.default, batch.is_default, batch.updated_by.as_str()), (&json!(9), &json!(500), false, "t"));
        assert!(push.iter().all(|i| !i.restart_required));
    }
}
