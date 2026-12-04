//! The migration format: what `fleetcore migrate-from` reads. A file of JSON Lines (one JSON object per line, UTF-8,
//! `\n` between lines) that an exporter on the other system writes, so that no Rust code connects to that system's database.
//!
//! ```text
//! {"type":"header","format":"fleetcore-migration/1","source":"fleetcore-go","exported_at":"2026-12-04T10:00:00Z"}
//! {"type":"enrollment","id":"00008030-...","kind":"device","serial_number":"C02...","topic":"com.apple.mgmt.External.<uuid>","push_token":"<base64>","push_magic":"<uuid>","unlock_token":"<base64>","bootstrap_token":"<base64>","enabled":true,"model":"Mac14,3","os_version":"15.1","device_name":"Front desk","authenticate_at":"2025-11-01T08:00:00Z","last_seen_at":"2026-12-03T22:10:00Z"}
//! {"type":"certificate","enrollment_id":"00008030-...","sha256":"<64 hex characters>"}
//! {"type":"command","uuid":"6F0E...","request_type":"InstallProfile","payload":"<base64 of the command plist>"}
//! {"type":"queue","enrollment_id":"00008030-...","command_uuid":"6F0E...","state":"queued","queued_at":"2026-12-03T22:00:00Z"}
//! {"type":"trailer","counts":{"enrollment":1200,"certificate":1200,"command":14,"queue":31}}
//! ```
//!
//! The records come in this order: header, enrollments (a device before its user channels), certificates, commands, queue
//! rows, trailer. A record out of order is an error with its line number: the loader works in batches and a batch must be
//! able to rely on what an earlier one stored. Unknown fields are ignored, so a later version of the format can add some.
//! Secrets (`push_token` and the like) are plain base64 in the file, which is itself a secret; the loader seals them before
//! they are stored. Everything else that cannot be migrated is in the README.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::Deserialize;
use std::collections::BTreeMap;

pub const FORMAT: &str = "fleetcore-migration/1";

/// The most bytes of one line: a command plist is the largest thing a line holds.
pub const MAX_LINE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Record {
    Header { format: String, #[serde(default)] source: String, #[serde(default)] exported_at: Option<String> },
    Enrollment(Box<EnrollmentRecord>),
    Certificate { enrollment_id: String, sha256: String },
    Command { uuid: String, request_type: String, payload: String },
    Queue { enrollment_id: String, command_uuid: String, state: String, #[serde(default)] queued_at: Option<String> },
    Trailer { #[serde(default)] counts: BTreeMap<String, u64> },
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct EnrollmentRecord {
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub parent: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub serial_number: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub os_version: Option<String>,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub topic: Option<String>,
    #[serde(default)]
    pub push_token: Option<String>,
    #[serde(default)]
    pub push_magic: Option<String>,
    #[serde(default)]
    pub unlock_token: Option<String>,
    #[serde(default)]
    pub bootstrap_token: Option<String>,
    #[serde(default)]
    pub authenticate_at: Option<String>,
    #[serde(default)]
    pub last_seen_at: Option<String>,
}

fn yes() -> bool {
    true
}

/// A line that cannot be loaded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {message}")]
pub struct LineError {
    pub line: u64,
    pub message: String,
}

fn bad(line: u64, message: impl Into<String>) -> LineError {
    LineError { line, message: message.into() }
}

/// The kind of a record, in the order they must come.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Section {
    Header,
    Enrollment,
    Certificate,
    Command,
    Queue,
    Trailer,
}

impl Section {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Enrollment => "enrollment",
            Self::Certificate => "certificate",
            Self::Command => "command",
            Self::Queue => "queue",
            Self::Trailer => "trailer",
        }
    }
}

impl Record {
    pub fn section(&self) -> Section {
        match self {
            Self::Header { .. } => Section::Header,
            Self::Enrollment(_) => Section::Enrollment,
            Self::Certificate { .. } => Section::Certificate,
            Self::Command { .. } => Section::Command,
            Self::Queue { .. } => Section::Queue,
            Self::Trailer { .. } => Section::Trailer,
        }
    }
}

/// A base64 field, decoded; `None` when it is absent or empty.
pub fn decode_b64(line: u64, field: &str, v: Option<&str>) -> Result<Option<Vec<u8>>, LineError> {
    match v.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => STANDARD.decode(s).map(Some).map_err(|_| bad(line, format!("{field} is not base64"))),
    }
}

fn check_time(line: u64, field: &str, v: &Option<String>) -> Result<(), LineError> {
    if let Some(s) = v.as_deref().filter(|s| !s.is_empty()) {
        time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).map_err(|_| bad(line, format!("{field} is not an RFC 3339 time")))?;
    }
    Ok(())
}

/// Reads one line and checks it on its own (not against the others). `line` is its number, for messages.
pub fn parse_line(line: u64, text: &str) -> Result<Record, LineError> {
    if text.len() > MAX_LINE_BYTES {
        return Err(bad(line, "the line is too long"));
    }
    let rec: Record = serde_json::from_str(text).map_err(|e| bad(line, format!("not a record of this format: {e}")))?;
    match &rec {
        Record::Header { format, .. } => {
            if format != FORMAT {
                return Err(bad(line, format!("the format is {format:?}; this version reads {FORMAT:?}")));
            }
        }
        Record::Enrollment(e) => {
            if e.id.is_empty() || e.id.len() > 256 || e.id.chars().any(char::is_control) {
                return Err(bad(line, "an enrollment needs an id of 1 to 256 characters"));
            }
            let kind = crate::EnrollmentKind::parse(&e.kind).ok_or_else(|| bad(line, format!("kind {:?} is not one of device, user, user_enrollment_device, user_enrollment, shared_ipad", e.kind)))?;
            if kind.is_device_channel() != e.parent.is_none() {
                return Err(bad(line, if kind.is_device_channel() { "a device channel has no parent" } else { "a user channel names the device it belongs to (parent)" }));
            }
            for (field, v) in [("push_token", &e.push_token), ("unlock_token", &e.unlock_token), ("bootstrap_token", &e.bootstrap_token)] {
                decode_b64(line, field, v.as_deref())?;
            }
            check_time(line, "authenticate_at", &e.authenticate_at)?;
            check_time(line, "last_seen_at", &e.last_seen_at)?;
        }
        Record::Certificate { enrollment_id, sha256 } => {
            if enrollment_id.is_empty() {
                return Err(bad(line, "a certificate names its enrollment"));
            }
            if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(bad(line, "sha256 is 64 hexadecimal characters: the hash of the certificate's DER"));
            }
        }
        Record::Command { uuid, request_type, payload } => {
            if uuid.is_empty() || uuid.len() > 128 || request_type.is_empty() || request_type.len() > 128 {
                return Err(bad(line, "a command needs a uuid and a request_type"));
            }
            if decode_b64(line, "payload", Some(payload))?.is_none() {
                return Err(bad(line, "a command needs its plist as payload"));
            }
        }
        Record::Queue { enrollment_id, command_uuid, state, queued_at } => {
            if enrollment_id.is_empty() || command_uuid.is_empty() {
                return Err(bad(line, "a queue row names an enrollment and a command"));
            }
            if !matches!(state.as_str(), "queued" | "not_now") {
                return Err(bad(line, format!("state {state:?}: only pending commands (queued, not_now) are migrated; leave finished ones out")));
            }
            check_time(line, "queued_at", queued_at)?;
        }
        Record::Trailer { .. } => {}
    }
    Ok(rec)
}

/// Tracks the order of a file's records.
#[derive(Debug, Default)]
pub struct OrderCheck {
    last: Option<Section>,
    saw_header: bool,
}

impl OrderCheck {
    pub fn check(&mut self, line: u64, rec: &Record) -> Result<(), LineError> {
        let s = rec.section();
        if !self.saw_header && s != Section::Header {
            return Err(bad(line, "the first record is the header"));
        }
        if s == Section::Header && self.saw_header {
            return Err(bad(line, "a second header"));
        }
        if let Some(prev) = self.last {
            if s < prev {
                return Err(bad(line, format!("a {} record after a {} record: enrollments, certificates, commands, queue rows, in that order", s.as_str(), prev.as_str())));
            }
        }
        self.saw_header = true;
        self.last = Some(s);
        Ok(())
    }

    pub fn finished(&self) -> bool {
        self.saw_header
    }
}

/// Compares the trailer's counts with what was read, so a truncated file is noticed. Returns what differs.
pub fn count_mismatches(trailer: &BTreeMap<String, u64>, read: &BTreeMap<&'static str, u64>) -> Vec<String> {
    trailer
        .iter()
        .filter_map(|(k, want)| {
            let got = read.iter().find(|(name, _)| **name == k.as_str()).map_or(0, |(_, n)| *n);
            (got != *want).then(|| format!("the trailer says {want} {k} records and the file has {got}"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = r#"{"type":"header","format":"fleetcore-migration/1","source":"fleetcore-go"}"#;

    #[test]
    fn every_record_kind_is_read() {
        assert!(matches!(parse_line(1, HEADER).unwrap(), Record::Header { .. }));
        let e = parse_line(2, r#"{"type":"enrollment","id":"U1","kind":"device","serial_number":"C02X","push_token":"AAEC","push_magic":"m","topic":"t","future_field":1}"#).unwrap();
        let Record::Enrollment(e) = e else { panic!() };
        assert!((e.enabled, e.serial_number.as_deref()) == (true, Some("C02X")), "enabled defaults to true; unknown fields are ignored");
        assert!(matches!(parse_line(3, &format!(r#"{{"type":"certificate","enrollment_id":"U1","sha256":"{}"}}"#, "ab".repeat(32))).unwrap(), Record::Certificate { .. }));
        assert!(matches!(parse_line(4, r#"{"type":"command","uuid":"C1","request_type":"DeviceInformation","payload":"PD94bWw="}"#).unwrap(), Record::Command { .. }));
        assert!(matches!(parse_line(5, r#"{"type":"queue","enrollment_id":"U1","command_uuid":"C1","state":"queued","queued_at":"2026-12-03T22:00:00Z"}"#).unwrap(), Record::Queue { .. }));
        assert!(matches!(parse_line(6, r#"{"type":"trailer","counts":{"enrollment":1}}"#).unwrap(), Record::Trailer { .. }));
    }

    #[test]
    fn a_bad_line_says_which_and_why() {
        let err = |text: &str| parse_line(7, text).unwrap_err().to_string();
        assert!(err("not json").starts_with("line 7: not a record"));
        assert!(err(r#"{"type":"mystery"}"#).starts_with("line 7:"));
        assert!(err(r#"{"type":"header","format":"fleetcore-migration/2"}"#).contains("this version reads"));
        assert!(err(r#"{"type":"enrollment","id":"","kind":"device"}"#).contains("id of 1 to 256"));
        assert!(err(r#"{"type":"enrollment","id":"U","kind":"phone"}"#).contains("kind"));
        assert!(err(r#"{"type":"enrollment","id":"U:x","kind":"user"}"#).contains("names the device"));
        assert!(err(r#"{"type":"enrollment","id":"U","kind":"device","parent":"V"}"#).contains("no parent"));
        assert!(err(r#"{"type":"enrollment","id":"U","kind":"device","push_token":"***"}"#).contains("push_token is not base64"));
        assert!(err(r#"{"type":"enrollment","id":"U","kind":"device","last_seen_at":"yesterday"}"#).contains("RFC 3339"));
        assert!(err(r#"{"type":"certificate","enrollment_id":"U","sha256":"abc"}"#).contains("64 hexadecimal"));
        assert!(err(r#"{"type":"command","uuid":"C","request_type":"X","payload":""}"#).contains("plist as payload"));
        assert!(err(r#"{"type":"queue","enrollment_id":"U","command_uuid":"C","state":"acknowledged"}"#).contains("only pending commands"));
    }

    #[test]
    fn records_must_come_in_order() {
        let mut o = OrderCheck::default();
        let rec = |t: &str| parse_line(1, t).unwrap();
        assert!(o.check(1, &rec(r#"{"type":"enrollment","id":"U","kind":"device"}"#)).is_err(), "the header comes first");
        let mut o = OrderCheck::default();
        o.check(1, &rec(HEADER)).unwrap();
        o.check(2, &rec(r#"{"type":"enrollment","id":"U","kind":"device"}"#)).unwrap();
        o.check(3, &rec(r#"{"type":"enrollment","id":"V","kind":"device"}"#)).unwrap();
        o.check(4, &rec(r#"{"type":"command","uuid":"C","request_type":"X","payload":"AA=="}"#)).unwrap();
        let e = o.check(5, &rec(r#"{"type":"certificate","enrollment_id":"U","sha256":"00000000000000000000000000000000000000000000000000000000000000ff"}"#)).unwrap_err();
        assert!(e.to_string().contains("line 5") && e.to_string().contains("certificate record after a command"), "{e}");
        assert!(o.check(6, &rec(HEADER)).is_err(), "one header");
        assert!(o.finished());
    }

    #[test]
    fn a_truncated_file_is_noticed_by_its_trailer() {
        let trailer: BTreeMap<String, u64> = [("enrollment".to_string(), 3), ("queue".to_string(), 1)].into_iter().collect();
        let read: BTreeMap<&'static str, u64> = [("enrollment", 2), ("queue", 1)].into_iter().collect();
        assert_eq!(count_mismatches(&trailer, &read), vec!["the trailer says 3 enrollment records and the file has 2".to_string()]);
        assert!(count_mismatches(&trailer, &[("enrollment", 3), ("queue", 1)].into_iter().collect()).is_empty());
    }
}
