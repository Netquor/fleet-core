//! Apple's catalogs behind `fc-app`'s port: the device-management schemas from GitHub, and the operating-system release
//! feeds. Glue in the binary crate, like the other adapters: it fetches and parses Apple's repository; what the data means
//! and when to fetch it is `fc-domain`'s and `fc-app`'s.
//!
//! Nothing here runs at start-up. `fc-app`'s catalog worker calls it, under a lease, on an interval; a failure is its
//! error, never a reason for the server to stop.

use async_trait::async_trait;
use fc_app::ports::CatalogSource;
use fc_domain::schema::{DeclarationDef, KeyDef, OsInfo, ProfileDef, SchemaSet, StatusItemDef};
use serde_yaml::Value;
use std::collections::BTreeMap;
use std::io::Read;
use std::time::Duration;

/// The repository the schemas come from.
const REPO: &str = "apple/device-management";
/// The most of a download that is read: the archive is a few megabytes; more than this is not it.
const MAX_ARCHIVE: usize = 256 << 20;
const MAX_FEED: usize = 32 << 20;
const MAX_YAML: u64 = 8 << 20;

/// A source that never reaches Apple: every call fails. For tests and for an instance that must not make requests.
pub struct Offline;

#[async_trait]
impl CatalogSource for Offline {
    async fn schemas_commit(&self, _: &str, _: &str) -> Result<String, String> {
        Err("this instance does not fetch Apple's catalogs".into())
    }
    async fn fetch_schemas(&self, _: &str, _: &str) -> Result<SchemaSet, String> {
        Err("this instance does not fetch Apple's catalogs".into())
    }
    async fn release_feed(&self, _: &str) -> Result<String, String> {
        Err("this instance does not fetch Apple's catalogs".into())
    }
    async fn gdmf(&self, _: &str) -> Result<String, String> {
        Err("this instance does not fetch Apple's catalogs".into())
    }
}

/// The real source: HTTPS to GitHub and to Apple.
pub struct HttpCatalogSource {
    http: reqwest::Client,
}

impl HttpCatalogSource {
    pub fn new() -> Self {
        let http = reqwest::Client::builder().timeout(Duration::from_secs(120)).user_agent("fleetcore").build().expect("an HTTP client with default settings builds");
        Self { http }
    }

    async fn get_limited(&self, url: &str, max: usize, accept: &str) -> Result<Vec<u8>, String> {
        let mut resp = self.http.get(url).header("Accept", accept).send().await.map_err(|e| format!("{url}: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("{url}: HTTP {}", resp.status().as_u16()));
        }
        let mut out = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| format!("{url}: {e}"))? {
            if out.len() + chunk.len() > max {
                return Err(format!("{url}: the answer is larger than {max} bytes"));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }
}

impl Default for HttpCatalogSource {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl CatalogSource for HttpCatalogSource {
    async fn schemas_commit(&self, api_url: &str, reference: &str) -> Result<String, String> {
        // A full commit id needs no lookup.
        if reference.len() == 40 && reference.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(reference.to_ascii_lowercase());
        }
        let url = format!("{}/repos/{REPO}/commits/{reference}", api_url.trim_end_matches('/'));
        let body = self.get_limited(&url, 1 << 20, "application/vnd.github+json").await?;
        let v: serde_json::Value = serde_json::from_slice(&body).map_err(|e| format!("{url}: {e}"))?;
        v.get("sha").and_then(|s| s.as_str()).filter(|s| !s.is_empty()).map(str::to_owned).ok_or_else(|| format!("{url}: no commit in the answer"))
    }

    async fn fetch_schemas(&self, download_url: &str, commit: &str) -> Result<SchemaSet, String> {
        let url = format!("{}/{REPO}/tar.gz/{commit}", download_url.trim_end_matches('/'));
        let body = self.get_limited(&url, MAX_ARCHIVE, "application/gzip").await?;
        let commit = commit.to_owned();
        // Parsing a few thousand YAML files takes a moment of CPU: not on the async threads.
        tokio::task::spawn_blocking(move || parse_archive(&body[..], &commit)).await.map_err(|e| e.to_string())?
    }

    async fn release_feed(&self, url: &str) -> Result<String, String> {
        let body = self.get_limited(url, MAX_FEED, "application/rss+xml, application/xml, text/xml").await?;
        String::from_utf8(body).map_err(|e| format!("{url}: {e}"))
    }

    async fn gdmf(&self, url: &str) -> Result<String, String> {
        let body = self.get_limited(url, MAX_FEED, "application/json").await?;
        String::from_utf8(body).map_err(|e| format!("{url}: {e}"))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Apple's repository as a schema set
// ---------------------------------------------------------------------------------------------------------------

fn text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_sequence).map(|s| s.iter().map(|e| text(Some(e))).collect()).unwrap_or_default()
}

fn os_of(v: Option<&Value>) -> BTreeMap<String, OsInfo> {
    let mut out = BTreeMap::new();
    for (name, info) in v.and_then(Value::as_mapping).into_iter().flatten() {
        let info = Some(info);
        let g = |k: &str| info.and_then(|i| i.get(k));
        out.insert(
            text(Some(name)),
            OsInfo {
                introduced: text(g("introduced")),
                deprecated: text(g("deprecated")),
                removed: text(g("removed")),
                user_enrollment: text(g("userenrollment").and_then(|u| u.get("mode"))),
                allowed_enrollments: strings(g("allowed-enrollments")),
                allowed_scopes: strings(g("allowed-scopes")),
            },
        );
    }
    out
}

/// The keys of a payload, with the keys inside them. A structure deeper than eight levels is not followed (Apple's
/// schemas that refer to themselves stop there instead of running away).
fn keys_of(v: Option<&Value>, depth: usize) -> Vec<KeyDef> {
    let Some(list) = v.and_then(Value::as_sequence) else { return Vec::new() };
    list.iter()
        .map(|k| {
            let ty = text(k.get("type")).trim_matches(|c| c == '<' || c == '>').to_owned();
            let sub = if depth < 8 { keys_of(k.get("subkeys"), depth + 1) } else { Vec::new() };
            KeyDef {
                key: text(k.get("key")),
                ty: if ty.is_empty() { "any".into() } else { ty },
                required: text(k.get("presence")) == "required",
                os: os_of(k.get("supportedOS")),
                recursive: depth >= 8 && k.get("subkeys").is_some(),
                keys: sub,
            }
        })
        .collect()
}

/// Adds one definition file of the repository to the set. `kind` is the directory it came from.
fn add_document(set: &mut SchemaSet, kind: &str, data: &str) -> Result<(), String> {
    let doc: Value = serde_yaml::from_str(data).map_err(|e| e.to_string())?;
    let payload = doc.get("payload");
    let p = |k: &str| payload.and_then(|p| p.get(k));
    let title = text(doc.get("title"));
    match kind {
        "profiles" => {
            let ty = text(p("payloadtype"));
            if !ty.is_empty() {
                set.profiles.push(ProfileDef { payload_type: ty, os: os_of(p("supportedOS")), keys: keys_of(doc.get("payloadkeys"), 0) });
            }
        }
        "configuration" | "activation" | "asset" | "management" => {
            let ty = text(p("declarationtype"));
            if !ty.is_empty() {
                set.declarations.push(DeclarationDef { ty, kind: kind.to_owned(), title, apply: text(p("apply")), os: os_of(p("supportedOS")), keys: keys_of(doc.get("payloadkeys"), 0) });
            }
        }
        "status" => {
            let name = text(p("statusitemtype"));
            if !name.is_empty() {
                set.status_items.push(StatusItemDef { name, os: os_of(p("supportedOS")) });
            }
        }
        _ => {}
    }
    Ok(())
}

/// The directory of the repository a file is in, as the kind of definition it holds; `None` for any other file.
fn kind_of(path: &str) -> Option<&'static str> {
    const DIRS: [(&str, &str); 7] = [
        ("/mdm/profiles/", "profiles"),
        ("/declarative/declarations/configurations/", "configuration"),
        ("/declarative/declarations/activations/", "activation"),
        ("/declarative/declarations/assets/", "asset"),
        ("/declarative/declarations/management/", "management"),
        ("/declarative/status/", "status"),
        // Credentials are assets in a directory of their own, and are not judged by desired state.
        ("/declarative/declarations/assets/credentials/", ""),
    ];
    let mut found = None;
    for (marker, kind) in DIRS {
        if let Some((_, rest)) = path.split_once(marker) {
            // Only the files directly in the directory.
            if !rest.contains('/') && path.ends_with(".yaml") {
                found = Some(kind).filter(|k| !k.is_empty());
            }
        }
    }
    found
}

/// Reads the archive GitHub serves for a commit. A file that does not parse is left out and counted; the caller's
/// plausibility check (`SchemaSet::check_against`) refuses a set that lost too much.
pub fn parse_archive<R: Read>(archive: R, commit: &str) -> Result<SchemaSet, String> {
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(archive));
    let mut set = SchemaSet::empty(commit, &time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default());
    let mut skipped = 0usize;
    for entry in tar.entries().map_err(|e| format!("the archive is not readable: {e}"))? {
        let entry = entry.map_err(|e| format!("the archive is not readable: {e}"))?;
        let path = entry.path().map_err(|e| e.to_string())?.to_string_lossy().into_owned();
        let Some(kind) = kind_of(&format!("/{path}")) else { continue };
        let mut text = String::new();
        if entry.take(MAX_YAML).read_to_string(&mut text).is_err() || add_document(&mut set, kind, &text).is_err() {
            skipped += 1;
        }
    }
    if skipped > 0 {
        tracing::warn!(skipped, "some definition files in Apple's repository were not understood and are left out");
    }
    if set.declarations.is_empty() && set.profiles.is_empty() {
        return Err("the archive holds no device-management definitions".into());
    }
    set.index();
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const PASSCODE: &str = r#"
title: Passcode
payload:
  declarationtype: com.apple.configuration.passcode.settings
  apply: single
  supportedOS:
    iOS:
      introduced: '15.0'
      allowed-enrollments: [supervised, device, user]
    macOS:
      introduced: '13.0'
      allowed-scopes: [system, user]
payloadkeys:
- key: RequireAlphanumericPasscode
  type: <boolean>
  presence: optional
  supportedOS:
    iOS:
      introduced: '16.0'
- key: Nested
  type: <dictionary>
  subkeys:
  - key: Inner
    type: <string>
    presence: required
"#;

    const DOCK: &str = r#"
title: Dock
payload:
  payloadtype: com.apple.dock
  supportedOS:
    iOS:
      introduced: n/a
    macOS:
      introduced: '10.7'
      userenrollment:
        mode: forbidden
payloadkeys:
- key: autohide
  type: <boolean>
"#;

    const STATUS: &str = r#"
payload:
  statusitemtype: device.operating-system.version
  supportedOS:
    iOS:
      introduced: '16.0'
      allowed-enrollments: [supervised, device]
"#;

    fn archive(files: &[(&str, &str)]) -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        for (path, body) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(body.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            tar.append_data(&mut h, path, body.as_bytes()).unwrap();
        }
        let raw = tar.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&raw).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn apples_repository_becomes_a_schema_set() {
        let a = archive(&[
            ("device-management-abc/declarative/declarations/configurations/passcode.settings.yaml", PASSCODE),
            ("device-management-abc/mdm/profiles/dock.yaml", DOCK),
            ("device-management-abc/declarative/status/device.operating-system.version.yaml", STATUS),
            ("device-management-abc/mdm/commands/something.yaml", "payload:\n  requesttype: X\n"),
            ("device-management-abc/declarative/declarations/assets/credentials/c.yaml", "payload:\n  declarationtype: com.apple.asset.credential.x\n"),
            ("device-management-abc/declarative/declarations/configurations/broken.yaml", "payload: [unclosed"),
            ("device-management-abc/README.md", "hello"),
        ]);
        let set = parse_archive(&a[..], "abc123").unwrap();
        assert_eq!(set.reference, "abc123");
        assert_eq!((set.declarations.len(), set.profiles.len(), set.status_items.len()), (1, 1, 1), "commands and credentials are not read; a broken file is left out");
        let d = set.declaration("com.apple.configuration.passcode.settings").unwrap();
        assert_eq!((d.kind.as_str(), d.apply.as_str(), d.title.as_str()), ("configuration", "single", "Passcode"));
        assert_eq!(d.os["iOS"].allowed_enrollments, ["supervised", "device", "user"]);
        assert_eq!(d.os["macOS"].allowed_scopes, ["system", "user"]);
        let keys = &d.keys;
        assert_eq!(keys[0].key, "RequireAlphanumericPasscode");
        assert_eq!(keys[0].ty, "boolean");
        assert_eq!(keys[0].os["iOS"].introduced, "16.0");
        assert_eq!(keys[1].keys[0].key, "Inner");
        assert!(keys[1].keys[0].required);
        let p = set.profile("com.apple.dock").unwrap();
        assert!(p.os["iOS"].unsupported());
        assert_eq!(p.os["macOS"].user_enrollment, "forbidden");
        assert_eq!(set.status_item("device.operating-system.version").unwrap().os["iOS"].allowed_enrollments, ["supervised", "device"]);
        assert!(!set.fetched_at.is_empty());
    }

    #[test]
    fn what_is_not_an_archive_or_holds_nothing_is_refused() {
        assert!(parse_archive(&b"not gzip"[..], "x").is_err());
        let empty = archive(&[("x/README.md", "hi")]);
        assert!(parse_archive(&empty[..], "x").unwrap_err().contains("no device-management definitions"));
    }

    #[test]
    fn files_are_sorted_by_the_directory_they_are_in() {
        assert_eq!(kind_of("/r/mdm/profiles/a.yaml"), Some("profiles"));
        assert_eq!(kind_of("/r/declarative/declarations/assets/a.yaml"), Some("asset"));
        assert_eq!(kind_of("/r/declarative/declarations/assets/credentials/a.yaml"), None);
        assert_eq!(kind_of("/r/mdm/profiles/sub/a.yaml"), None);
        assert_eq!(kind_of("/r/mdm/profiles/a.txt"), None);
        assert_eq!(kind_of("/r/mdm/commands/a.yaml"), None);
    }
}
