//! The newest shipping version of each Apple operating system, from Apple's public releases feed and from GDMF (the
//! service Apple's declarative-management documentation names as the source of what an update enforcement may target).
//! Betas and release candidates are ignored. This module parses what the catalog worker fetched and answers questions;
//! it fetches nothing.

use crate::platform::{version_num, Platform};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// One shipping release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub platform: Platform,
    pub version: String,
    pub build: String,
    pub major: i64,
    pub num: i64,
    /// Unix seconds; 0 when unknown.
    pub published_at: i64,
    /// When Apple stops offering it (GDMF only); 0 when unknown.
    pub expires_at: i64,
    /// The hardware it supports: model identifiers for iOS, iPadOS and visionOS (GDMF); board IDs for macOS, which a
    /// model identifier cannot be matched to, so macOS hardware is not judged. Empty when unknown.
    pub devices: Vec<String>,
    /// `rss` or `gdmf`.
    pub source: String,
}

impl Release {
    pub fn key(&self) -> String {
        format!("{}|{}", self.platform.schema_os_key(), self.version)
    }
}

impl Platform {
    /// iPadOS and iOS share releases, so the two share a key.
    fn schema_os_key(self) -> &'static str {
        self.schema_os()
    }
}

/// What is known about releases, newest first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Catalog {
    releases: Vec<Release>,
    /// What GDMF offers right now (platform|version), once it has been read. Apple only enforces an update that GDMF
    /// lists; until it has been read, every release known from the feed counts as on offer.
    offered: Option<BTreeSet<String>>,
}

fn fallback(p: Platform) -> Option<Platform> {
    (p == Platform::IpadOs).then_some(Platform::Ios)
}

impl Catalog {
    pub fn new(mut releases: Vec<Release>, offered: Option<BTreeSet<String>>) -> Self {
        releases.sort_by(|a, b| b.num.cmp(&a.num).then_with(|| a.platform.cmp(&b.platform)));
        Self { releases, offered }
    }

    pub fn all(&self) -> &[Release] {
        &self.releases
    }

    pub fn offered_keys(&self) -> Option<&BTreeSet<String>> {
        self.offered.as_ref()
    }

    pub fn is_empty(&self) -> bool {
        self.releases.is_empty()
    }

    /// Whether Apple currently offers the release.
    pub fn available(&self, platform: Platform, version: &str) -> bool {
        match &self.offered {
            None => true,
            Some(o) => o.contains(&format!("{}|{version}", platform.schema_os())),
        }
    }

    fn find(&self, platform: Platform, keep: impl Fn(&Release) -> bool) -> Option<&Release> {
        [Some(platform), fallback(platform)].into_iter().flatten().find_map(|p| self.releases.iter().find(|r| r.platform == p && keep(r)))
    }

    /// The newest release for a platform (iPadOS falls back to iOS's).
    pub fn latest(&self, platform: Platform) -> Option<&Release> {
        self.find(platform, |_| true)
    }

    /// The newest release of one major version: what a device that cannot move up should reach.
    pub fn latest_in_major(&self, platform: Platform, major: i64) -> Option<&Release> {
        self.find(platform, |r| r.major == major)
    }

    /// The newest release a device can be moved to: offered by Apple now, and (where Apple lists supported hardware as
    /// model identifiers) supporting the device's model. `major` restricts it to that major version (0: any).
    pub fn best_for(&self, platform: Platform, model: Option<&str>, major: i64) -> Option<&Release> {
        self.find(platform, |r| {
            if major > 0 && r.major != major {
                return false;
            }
            if !self.available(r.platform, &r.version) {
                return false;
            }
            match model {
                Some(m) if platform != Platform::MacOs && !r.devices.is_empty() => r.devices.iter().any(|d| d == m),
                _ => true,
            }
        })
    }

    /// How a device compares with the catalog; `None` when the version or platform is unknown.
    pub fn compare(&self, platform: Platform, version: &str) -> Option<Standing> {
        let num = version_num(version)?;
        let latest = self.latest(platform)?;
        let target = self.latest_in_major(platform, num / 1_000_000);
        let behind_minor = target.is_some_and(|t| num < t.num);
        Some(Standing { current: target.is_some() && !behind_minor, behind_in_major: behind_minor, newer_major_exists: num / 1_000_000 < latest.major, target: target.map(|t| t.version.clone()) })
    }

    /// The catalog with `fresh` merged in: a release already known keeps what GDMF said about it; a new one is added.
    /// Returns the new catalog and how many releases were new.
    pub fn merged(&self, fresh: &[Release]) -> (Catalog, usize) {
        let mut all = self.releases.clone();
        let mut added = 0;
        for f in fresh {
            match all.iter_mut().find(|r| r.key() == f.key()) {
                Some(r) if f.source == "gdmf" => {
                    // GDMF knows more than the feed does: hardware, expiry and a precise date.
                    r.devices = f.devices.clone();
                    r.expires_at = f.expires_at;
                    r.source = "gdmf".into();
                    if f.published_at > 0 {
                        r.published_at = f.published_at;
                    }
                    if r.build.is_empty() {
                        r.build = f.build.clone();
                    }
                }
                Some(_) => {}
                None => {
                    all.push(f.clone());
                    added += 1;
                }
            }
        }
        (Catalog::new(all, self.offered.clone()), added)
    }

    pub fn with_offered(&self, offered: BTreeSet<String>) -> Catalog {
        Catalog::new(self.releases.clone(), Some(offered))
    }
}

/// How far behind a device is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    pub current: bool,
    pub behind_in_major: bool,
    pub newer_major_exists: bool,
    pub target: Option<String>,
}

fn skip_title(low: &str) -> bool {
    low.contains("beta") || low.contains("release candidate") || low.contains(" rc") || low.contains("gm seed") || low.contains(" seed")
}

/// `macOS 15.1 (24B83)` as (platform, version, build). `None` for anything else.
pub fn parse_title(title: &str) -> Option<(Platform, String, String)> {
    let t = title.trim();
    let (name, rest) = t.split_once(char::is_whitespace)?;
    let platform = Platform::parse(name)?;
    let rest = rest.trim();
    let (version, build) = rest.split_once(char::is_whitespace)?;
    let build = build.trim().strip_prefix('(')?.strip_suffix(')')?;
    let dots = version.split('.').count();
    if !(2..=3).contains(&dots) || version_num(version).is_none() || build.is_empty() || !build.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    Some((platform, version.to_owned(), build.to_owned()))
}

fn unescape(s: &str) -> String {
    let s = s.trim();
    let s = s.strip_prefix("<![CDATA[").and_then(|x| x.strip_suffix("]]>")).unwrap_or(s);
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

fn tag<'a>(item: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = item.find(&open)? + open.len();
    let end = item[start..].find(&close)? + start;
    Some(&item[start..end])
}

/// A feed date such as `Tue, 14 Oct 2025 10:00:00 PDT`, as unix seconds; 0 when it cannot be read. The zone is an
/// abbreviation (PDT, PST, EDT, EST, GMT, UTC) or a numeric offset.
pub fn parse_feed_date(s: &str) -> i64 {
    let parts: Vec<&str> = s.split_whitespace().collect();
    let parts: Vec<&str> = if parts.first().is_some_and(|p| p.ends_with(',')) { parts[1..].to_vec() } else { parts };
    if parts.len() < 5 {
        return 0;
    }
    let (Ok(day), Ok(year)) = (parts[0].parse::<u8>(), parts[2].parse::<i32>()) else { return 0 };
    let month = match parts[1].to_ascii_lowercase().get(..3) {
        Some("jan") => time::Month::January,
        Some("feb") => time::Month::February,
        Some("mar") => time::Month::March,
        Some("apr") => time::Month::April,
        Some("may") => time::Month::May,
        Some("jun") => time::Month::June,
        Some("jul") => time::Month::July,
        Some("aug") => time::Month::August,
        Some("sep") => time::Month::September,
        Some("oct") => time::Month::October,
        Some("nov") => time::Month::November,
        Some("dec") => time::Month::December,
        _ => return 0,
    };
    let hms: Vec<u8> = parts[3].split(':').filter_map(|x| x.parse().ok()).collect();
    if hms.len() != 3 {
        return 0;
    }
    let offset_secs: i64 = match parts[4] {
        "PDT" => -7 * 3600,
        "PST" => -8 * 3600,
        "EDT" => -4 * 3600,
        "EST" => -5 * 3600,
        "GMT" | "UTC" | "Z" => 0,
        z if (z.starts_with('+') || z.starts_with('-')) && z.len() == 5 => {
            let sign = if z.starts_with('-') { -1 } else { 1 };
            let (h, m) = (z[1..3].parse::<i64>().unwrap_or(0), z[3..5].parse::<i64>().unwrap_or(0));
            sign * (h * 3600 + m * 60)
        }
        _ => return 0,
    };
    let (Ok(date), Ok(t)) = (time::Date::from_calendar_date(year, month, day), time::Time::from_hms(hms[0], hms[1], hms[2])) else { return 0 };
    time::PrimitiveDateTime::new(date, t).assume_utc().unix_timestamp() - offset_secs
}

/// Reads Apple's releases RSS feed: shipping releases only.
pub fn parse_rss(xml: &str) -> Vec<Release> {
    let mut out = Vec::new();
    for chunk in xml.split("<item>").skip(1) {
        let item = chunk.split("</item>").next().unwrap_or(chunk);
        let Some(title) = tag(item, "title").map(unescape) else { continue };
        if skip_title(&title.to_ascii_lowercase()) {
            continue;
        }
        let Some((platform, version, build)) = parse_title(&title) else { continue };
        let Some(num) = version_num(&version) else { continue };
        out.push(Release {
            platform,
            version,
            build,
            major: num / 1_000_000,
            num,
            published_at: tag(item, "pubDate").map(|d| parse_feed_date(&unescape(d))).unwrap_or(0),
            expires_at: 0,
            devices: Vec::new(),
            source: "rss".into(),
        });
    }
    out
}

#[derive(Deserialize)]
struct GdmfEntry {
    #[serde(rename = "ProductVersion", default)]
    product_version: String,
    #[serde(rename = "Build", default)]
    build: String,
    #[serde(rename = "PostingDate", default)]
    posting_date: String,
    #[serde(rename = "ExpirationDate", default)]
    expiration_date: String,
    #[serde(rename = "SupportedDevices", default)]
    supported_devices: Vec<String>,
}

#[derive(Deserialize)]
struct GdmfDoc {
    #[serde(rename = "PublicAssetSets", default)]
    public: std::collections::BTreeMap<String, Vec<GdmfEntry>>,
    #[serde(rename = "AssetSets", default)]
    assets: std::collections::BTreeMap<String, Vec<GdmfEntry>>,
}

fn gdmf_date(s: &str) -> i64 {
    let mut it = s.split('-');
    let (Some(y), Some(m), Some(d)) = (it.next(), it.next(), it.next()) else { return 0 };
    let (Ok(y), Ok(m), Ok(d)) = (y.parse::<i32>(), m.parse::<u8>(), d.parse::<u8>()) else { return 0 };
    let Ok(month) = time::Month::try_from(m) else { return 0 };
    time::Date::from_calendar_date(y, month, d).map(|d| d.midnight().assume_utc().unix_timestamp()).unwrap_or(0)
}

fn gdmf_releases(sets: &std::collections::BTreeMap<String, Vec<GdmfEntry>>) -> Vec<Release> {
    let mut out: Vec<Release> = Vec::new();
    for (name, entries) in sets {
        let Some(platform) = Platform::parse(name) else { continue };
        for e in entries {
            let Some(num) = version_num(&e.product_version) else { continue };
            let (published, expires) = (gdmf_date(&e.posting_date), gdmf_date(&e.expiration_date));
            // GDMF lists one version several times, once per group of hardware (with its own build): a release is the union.
            if let Some(r) = out.iter_mut().find(|r| r.platform == platform && r.version == e.product_version) {
                for d in &e.supported_devices {
                    if !r.devices.contains(d) {
                        r.devices.push(d.clone());
                    }
                }
                if published > 0 && (r.published_at == 0 || published < r.published_at) {
                    r.published_at = published;
                }
                r.expires_at = r.expires_at.max(expires);
                continue;
            }
            out.push(Release { platform, version: e.product_version.clone(), build: e.build.clone(), major: num / 1_000_000, num, published_at: published, expires_at: expires, devices: e.supported_devices.clone(), source: "gdmf".into() });
        }
    }
    out
}

/// Reads GDMF's answer: the public releases, and the keys (`platform|version`) of everything on offer right now.
pub fn parse_gdmf(json: &str) -> Result<(Vec<Release>, BTreeSet<String>), String> {
    let doc: GdmfDoc = serde_json::from_str(json).map_err(|e| format!("GDMF: {e}"))?;
    let public = gdmf_releases(&doc.public);
    if public.is_empty() {
        return Err("GDMF: no public releases found (the format may have changed)".into());
    }
    let mut offered: BTreeSet<String> = gdmf_releases(&doc.assets).iter().chain(public.iter()).map(Release::key).collect();
    offered.extend(public.iter().map(Release::key));
    Ok((public, offered))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(p: Platform, v: &str, devices: &[&str]) -> Release {
        let num = version_num(v).unwrap();
        Release { platform: p, version: v.into(), build: "B".into(), major: num / 1_000_000, num, published_at: 1_700_000_000, expires_at: 0, devices: devices.iter().map(|s| s.to_string()).collect(), source: "rss".into() }
    }

    fn cat() -> Catalog {
        Catalog::new(
            vec![
                rel(Platform::MacOs, "26.0.1", &[]),
                rel(Platform::MacOs, "15.7.1", &[]),
                rel(Platform::MacOs, "15.6", &[]),
                rel(Platform::Ios, "26.0", &["iPhone17,1"]),
                rel(Platform::Ios, "18.7", &["iPhone12,1", "iPhone17,1"]),
            ],
            None,
        )
    }

    #[test]
    fn it_answers_latest_and_latest_in_major() {
        let c = cat();
        assert_eq!(c.latest(Platform::MacOs).unwrap().version, "26.0.1");
        assert_eq!(c.latest_in_major(Platform::MacOs, 15).unwrap().version, "15.7.1");
        assert_eq!(c.latest(Platform::IpadOs).unwrap().version, "26.0", "iPadOS falls back to iOS's releases");
        assert!(c.latest(Platform::TvOs).is_none());
    }

    #[test]
    fn best_for_respects_hardware_and_what_apple_offers() {
        let c = cat();
        assert_eq!(c.best_for(Platform::Ios, Some("iPhone12,1"), 0).unwrap().version, "18.7", "an old phone cannot take 26");
        assert_eq!(c.best_for(Platform::Ios, Some("iPhone17,1"), 0).unwrap().version, "26.0");
        assert_eq!(c.best_for(Platform::Ios, Some("iPhone17,1"), 18).unwrap().version, "18.7");
        assert_eq!(c.best_for(Platform::MacOs, Some("Mac14,3"), 0).unwrap().version, "26.0.1", "macOS hardware is not judged");
        let offered: BTreeSet<String> = ["macOS|15.7.1".to_string()].into();
        let only = c.with_offered(offered);
        assert_eq!(only.best_for(Platform::MacOs, None, 0).unwrap().version, "15.7.1");
        assert!(!only.available(Platform::MacOs, "26.0.1") && only.available(Platform::MacOs, "15.7.1"));
        assert!(c.available(Platform::MacOs, "26.0.1"), "before GDMF is read everything counts as on offer");
    }

    #[test]
    fn compare_says_how_far_behind() {
        let c = cat();
        let s = c.compare(Platform::MacOs, "15.6").unwrap();
        assert!(s.behind_in_major && !s.current && s.newer_major_exists);
        assert_eq!(s.target.as_deref(), Some("15.7.1"));
        let s = c.compare(Platform::MacOs, "26.0.1").unwrap();
        assert!(s.current && !s.newer_major_exists);
        assert!(c.compare(Platform::MacOs, "nope").is_none());
        assert!(c.compare(Platform::TvOs, "18.0").is_none());
    }

    #[test]
    fn titles_are_read_and_betas_skipped() {
        assert_eq!(parse_title("macOS 15.1 (24B83)"), Some((Platform::MacOs, "15.1".into(), "24B83".into())));
        assert_eq!(parse_title("iPadOS 18.0.1 (22A3370)").unwrap().0, Platform::IpadOs);
        for bad in ["Xcode 16 (16A242)", "macOS 15 (24A335)", "macOS 15.1", "tvOS 18.1 beta (22J5)", ""] {
            assert_eq!(parse_title(bad), None, "{bad}");
        }
    }

    #[test]
    fn dates_in_the_feeds_zone_abbreviations_are_read() {
        // 2025-10-14 10:00 PDT is 17:00 UTC.
        assert_eq!(parse_feed_date("Tue, 14 Oct 2025 10:00:00 PDT"), 1_760_461_200);
        assert_eq!(parse_feed_date("Tue, 14 Oct 2025 17:00:00 GMT"), 1_760_461_200);
        assert_eq!(parse_feed_date("Tue, 14 Oct 2025 10:00:00 -0700"), 1_760_461_200);
        assert_eq!(parse_feed_date("garbage"), 0);
        assert_eq!(parse_feed_date("Tue, 14 Foo 2025 10:00:00 PDT"), 0);
    }

    #[test]
    fn the_feed_is_parsed_without_a_fetch() {
        let xml = r#"<?xml version="1.0"?><rss><channel>
          <item><title>macOS 15.7.1 (24G231)</title><pubDate>Tue, 14 Oct 2025 10:00:00 PDT</pubDate></item>
          <item><title>macOS 26.1 beta 2 (25B5042k)</title><pubDate>Tue, 14 Oct 2025 10:00:00 PDT</pubDate></item>
          <item><title><![CDATA[iOS 18.7.1 (22H31)]]></title><pubDate>Mon, 13 Oct 2025 10:00:00 PDT</pubDate></item>
          <item><title>Xcode 16.4 (16F6)</title><pubDate>Mon, 13 Oct 2025 10:00:00 PDT</pubDate></item>
          <item><title>iOS 26.0.1 release candidate (23A355)</title></item>
        </channel></rss>"#;
        let r = parse_rss(xml);
        assert_eq!(r.len(), 2, "{r:?}");
        assert_eq!((r[0].platform, r[0].version.as_str(), r[0].published_at), (Platform::MacOs, "15.7.1", 1_760_461_200));
        assert_eq!(r[1].version, "18.7.1");
        assert_eq!(r[1].major, 18);
    }

    #[test]
    fn gdmf_is_the_union_of_its_hardware_groups() {
        let json = r#"{"PublicAssetSets":{"iOS":[
            {"ProductVersion":"18.7","Build":"22H20","PostingDate":"2025-09-15","ExpirationDate":"2025-12-15","SupportedDevices":["iPhone12,1"]},
            {"ProductVersion":"18.7","Build":"22H20","PostingDate":"2025-09-14","ExpirationDate":"2026-01-01","SupportedDevices":["iPhone17,1","iPhone12,1"]}],
          "macOS":[{"ProductVersion":"15.7","Build":"24G222","PostingDate":"2025-09-15","ExpirationDate":"2025-12-15","SupportedDevices":["J274AP"]}]},
          "AssetSets":{"iOS":[{"ProductVersion":"18.6","Build":"x","PostingDate":"2025-07-01","ExpirationDate":"2025-10-01","SupportedDevices":[]}]}}"#;
        let (public, offered) = parse_gdmf(json).unwrap();
        assert_eq!(public.len(), 2);
        let ios = public.iter().find(|r| r.platform == Platform::Ios).unwrap();
        assert_eq!(ios.devices, ["iPhone12,1", "iPhone17,1"]);
        assert_eq!(ios.published_at, gdmf_date("2025-09-14"));
        assert_eq!(ios.expires_at, gdmf_date("2026-01-01"));
        assert!(offered.contains("iOS|18.6") && offered.contains("iOS|18.7") && offered.contains("macOS|15.7"));
        assert!(parse_gdmf("{}").is_err() && parse_gdmf("x").is_err());
    }

    #[test]
    fn merging_keeps_what_gdmf_said_and_counts_new_releases() {
        let base = cat();
        let mut g = rel(Platform::MacOs, "15.7.1", &["J1"]);
        g.source = "gdmf".into();
        g.expires_at = 5;
        g.published_at = 1_800_000_000;
        let fresh = rel(Platform::MacOs, "26.1", &[]);
        let (m, added) = base.merged(&[g, fresh, rel(Platform::MacOs, "26.0.1", &[])]);
        assert_eq!(added, 1);
        let r = m.all().iter().find(|r| r.version == "15.7.1").unwrap();
        assert_eq!((r.devices.clone(), r.expires_at, r.published_at, r.source.as_str()), (vec!["J1".to_string()], 5, 1_800_000_000, "gdmf"));
        assert_eq!(m.latest(Platform::MacOs).unwrap().version, "26.1");
    }
}
