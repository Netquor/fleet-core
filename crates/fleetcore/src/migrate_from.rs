//! `fleetcore migrate-from <file>`: loads what another fleetcore exported (the format is `fc_domain::migrate`, a file of JSON Lines)
//! so that enrolled devices keep working without enrolling again.
//!
//! Nothing here connects to the other system's database: its exporter writes the file and this reads it. The file is read
//! twice, as a stream (a million enrollments are not held in memory): once to check every line, its order and the trailer's
//! counts, so a mistake is found before anything is written; then to load it, a batch of rows a transaction, each batch a few
//! set-based statements. Loading is repeatable: what is already here is left alone, so a file can be loaded again after a
//! failure, or after more devices enrolled on the old system.

use anyhow::Context;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use fc_app::ports::Sealer;
use fc_domain::migrate::{decode_b64, parse_line, EnrollmentRecord, OrderCheck, Record, Section, MAX_LINE_BYTES};
use fc_store::import::{self, EnrollmentRow, Loaded, QueueRow};
use fc_store::PgPool;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

#[derive(Debug, Clone)]
pub struct Options {
    /// Check the file and report what it holds; write nothing.
    pub dry_run: bool,
    /// Rows a transaction.
    pub batch: usize,
    /// Queue a wake-up for every enrollment that got pending commands, so its devices fetch them once the server runs.
    pub wake: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self { dry_run: false, batch: 5000, wake: true }
    }
}

/// What a run read and loaded.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Report {
    pub source: String,
    /// Records of each kind in the file.
    pub read: BTreeMap<&'static str, u64>,
    /// Rows written, by kind.
    pub inserted: BTreeMap<&'static str, u64>,
    /// Rows left out: already here, or naming something that was not loaded.
    pub skipped: BTreeMap<&'static str, u64>,
    pub dry_run: bool,
    pub seconds: f64,
}

impl Report {
    /// What is printed: one line a kind, then the facts that matter.
    pub fn text(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!("{} from {}\n", if self.dry_run { "checked (nothing was written)" } else { "loaded" }, if self.source.is_empty() { "an unnamed source" } else { &self.source }));
        for kind in ["enrollment", "certificate", "command", "queue"] {
            let read = self.read.get(kind).copied().unwrap_or(0);
            let inserted = self.inserted.get(kind).copied().unwrap_or(0);
            let skipped = self.skipped.get(kind).copied().unwrap_or(0);
            if self.dry_run {
                s.push_str(&format!("  {kind:<12} {read} read\n"));
            } else {
                s.push_str(&format!("  {kind:<12} {read} read, {inserted} written, {skipped} left out (already here, or naming what is not)\n"));
            }
        }
        s.push_str(&format!("{:.1} s\n", self.seconds));
        s
    }
}

fn time_of(s: &Option<String>) -> Option<OffsetDateTime> {
    s.as_deref().filter(|s| !s.is_empty()).and_then(|s| OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok())
}

fn enrollment_row(line: u64, e: &EnrollmentRecord, sealer: &dyn Sealer) -> anyhow::Result<EnrollmentRow> {
    let bytes = |field: &str, v: &Option<String>| decode_b64(line, field, v.as_deref()).map_err(|e| anyhow::anyhow!("{e}"));
    let model = e.model.clone().filter(|m| !m.is_empty());
    Ok(EnrollmentRow {
        id: e.id.clone(),
        kind: e.kind.clone(),
        parent: e.parent.clone(),
        enabled: e.enabled,
        serial_number: e.serial_number.clone().filter(|s| !s.is_empty()),
        platform: model.as_deref().and_then(fc_domain::platform::Platform::of_model).map(|p| p.as_str().to_owned()),
        os_num: e.os_version.as_deref().and_then(fc_domain::platform::version_num),
        model,
        os_version: e.os_version.clone().filter(|v| !v.is_empty()),
        device_name: e.device_name.clone().filter(|v| !v.is_empty()),
        topic: e.topic.clone().filter(|v| !v.is_empty()),
        push_token: bytes("push_token", &e.push_token)?,
        push_magic: e.push_magic.clone().filter(|v| !v.is_empty()),
        unlock_token_sealed: bytes("unlock_token", &e.unlock_token)?.map(|t| sealer.seal(&t)),
        bootstrap_token_sealed: bytes("bootstrap_token", &e.bootstrap_token)?.map(|t| sealer.seal(&t)),
        authenticate_at: time_of(&e.authenticate_at),
        last_seen_at: time_of(&e.last_seen_at),
    })
}

/// Reads the next line (without its newline), at most [`MAX_LINE_BYTES`] of it. `None` at the end of the file.
async fn next_line<R: tokio::io::AsyncBufRead + Unpin>(r: &mut R, buf: &mut Vec<u8>) -> anyhow::Result<Option<usize>> {
    buf.clear();
    let n = (&mut *r).take(MAX_LINE_BYTES as u64 + 1).read_until(b'\n', buf).await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    } else if n > MAX_LINE_BYTES {
        anyhow::bail!("a line is longer than {MAX_LINE_BYTES} bytes");
    }
    Ok(Some(n))
}

/// Checks the whole file: every line, the order, the trailer. Returns the header's source and the counts.
async fn check(path: &Path) -> anyhow::Result<(String, BTreeMap<&'static str, u64>)> {
    let mut r = BufReader::new(tokio::fs::File::open(path).await.with_context(|| format!("cannot open {}", path.display()))?);
    let (mut order, mut counts, mut source, mut trailer) = (OrderCheck::default(), BTreeMap::<&'static str, u64>::new(), String::new(), None);
    let (mut buf, mut line) = (Vec::new(), 0u64);
    while next_line(&mut r, &mut buf).await?.is_some() {
        line += 1;
        if buf.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let text = std::str::from_utf8(&buf).map_err(|_| anyhow::anyhow!("line {line}: not UTF-8"))?;
        let rec = parse_line(line, text)?;
        order.check(line, &rec)?;
        *counts.entry(rec.section().as_str()).or_default() += 1;
        match rec {
            Record::Header { source: s, .. } => source = s,
            Record::Trailer { counts: t } => trailer = Some(t),
            _ => {}
        }
    }
    if !order.finished() {
        anyhow::bail!("the file is empty: it needs a header");
    }
    match trailer {
        Some(t) => {
            let problems = fc_domain::migrate::count_mismatches(&t, &counts);
            if !problems.is_empty() {
                anyhow::bail!("the file is incomplete: {}", problems.join("; "));
            }
        }
        None => anyhow::bail!("the file has no trailer: an export that stopped early is not loaded (the exporter writes the trailer last)"),
    }
    Ok((source, counts))
}

/// Writes what a batch holds, one transaction, and clears it.
#[derive(Default)]
struct Pending {
    enrollments: Vec<EnrollmentRow>,
    certificates: Vec<(String, Vec<u8>)>,
    commands: Vec<(String, String, Vec<u8>)>,
    queue: Vec<QueueRow>,
}

impl Pending {
    fn len(&self) -> usize {
        self.enrollments.len() + self.certificates.len() + self.commands.len() + self.queue.len()
    }

    async fn flush(&mut self, pool: &PgPool, wake: bool, report: &mut Report) -> anyhow::Result<()> {
        if self.len() == 0 {
            return Ok(());
        }
        let mut tx = pool.begin().await?;
        let mut add = |kind: &'static str, offered: usize, l: Loaded| {
            *report.inserted.entry(kind).or_default() += l.inserted;
            *report.skipped.entry(kind).or_default() += (offered as u64).saturating_sub(l.inserted);
        };
        let e = std::mem::take(&mut self.enrollments);
        add("enrollment", e.len(), import::enrollments(&mut tx, &e).await?);
        let c = std::mem::take(&mut self.certificates);
        add("certificate", c.len(), import::certificates(&mut tx, &c).await?);
        let k = std::mem::take(&mut self.commands);
        add("command", k.len(), import::commands(&mut tx, &k).await?);
        let q = std::mem::take(&mut self.queue);
        add("queue", q.len(), import::queue(&mut tx, &q, wake).await?);
        tx.commit().await?;
        Ok(())
    }
}

/// Loads a file. See the module's comment.
pub async fn run(pool: &PgPool, sealer: &dyn Sealer, path: &Path, opts: &Options) -> anyhow::Result<Report> {
    let started = Instant::now();
    let (source, read) = check(path).await.with_context(|| format!("{} is not a file this version can load; nothing was written", path.display()))?;
    let mut report = Report { source, read, dry_run: opts.dry_run, ..Default::default() };
    if opts.dry_run {
        report.seconds = started.elapsed().as_secs_f64();
        return Ok(report);
    }
    let mut r = BufReader::new(tokio::fs::File::open(path).await?);
    let (mut buf, mut line) = (Vec::new(), 0u64);
    let mut pending = Pending::default();
    let batch = opts.batch.max(100);
    let mut section = Section::Header;
    while next_line(&mut r, &mut buf).await?.is_some() {
        line += 1;
        if buf.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let rec = parse_line(line, std::str::from_utf8(&buf)?)?;
        // A change of kind is a batch boundary, so what the next kind needs (a device before its certificates) is committed.
        if rec.section() != section {
            pending.flush(pool, opts.wake, &mut report).await?;
            section = rec.section();
        }
        match rec {
            Record::Header { .. } | Record::Trailer { .. } => {}
            Record::Enrollment(e) => pending.enrollments.push(enrollment_row(line, &e, sealer)?),
            Record::Certificate { enrollment_id, sha256 } => {
                let hash = (0..32).map(|i| u8::from_str_radix(&sha256[i * 2..i * 2 + 2], 16)).collect::<Result<Vec<u8>, _>>().map_err(|_| anyhow::anyhow!("line {line}: sha256 is not hexadecimal"))?;
                pending.certificates.push((enrollment_id, hash));
            }
            Record::Command { uuid, request_type, payload } => pending.commands.push((uuid, request_type, STANDARD.decode(payload.trim()).map_err(|_| anyhow::anyhow!("line {line}: payload is not base64"))?)),
            Record::Queue { enrollment_id, command_uuid, state, queued_at } => pending.queue.push(QueueRow { enrollment_id, command_uuid, state, queued_at: time_of(&queued_at) }),
        }
        if pending.len() >= batch {
            pending.flush(pool, opts.wake, &mut report).await?;
        }
    }
    pending.flush(pool, opts.wake, &mut report).await?;
    // One event says it happened (the counts, not the devices).
    let mut tx = pool.begin().await?;
    let payload = serde_json::json!({ "source": report.source, "read": report.read, "inserted": report.inserted, "skipped": report.skipped });
    fc_store::events::append(&mut tx, &fc_domain::Event { kind: fc_domain::EventKind::MigrationImported, enrollment_id: fc_domain::EnrollmentId(String::new()), payload, raw: None }).await?;
    tx.commit().await?;
    report.seconds = started.elapsed().as_secs_f64();
    Ok(report)
}
