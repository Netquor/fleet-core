//! The event log (transactional outbox) and its readers. See ARCHITECTURE.md, "The event feed".

use crate::{Result, StoreError};
use fc_domain::event::shard_of;
use fc_domain::{EnrollmentId, Event, EventKind};
use sqlx::{Connection, PgConnection, Row};
use time::{Date, Duration, OffsetDateTime, Time, UtcOffset};

/// The channel `append` notifies; the payload is the shard number.
pub const NOTIFY_CHANNEL: &str = "fleetcore_events";

/// A place in the feed: `(timeline, txid, seq)`, compared in that order (the derived `Ord` follows the field order).
///
/// The timeline is the PostgreSQL timeline the event was committed on. A promotion starts a new one, and the new
/// primary hands out again the transaction ids the old history lost, so a transaction id alone cannot say which event
/// came first; ordering by timeline first puts everything of the new history after everything of the old one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cursor {
    /// 0 means "not known": a cursor from before timelines were recorded, or one a consumer dropped the field of.
    pub timeline: i32,
    pub txid: u64,
    pub seq: i64,
}

impl Cursor {
    /// Before every event (events have timeline 1 or more and sequence numbers from 1).
    pub const START: Cursor = Cursor { timeline: 0, txid: 0, seq: 0 };
    /// After every event that can exist.
    pub const END: Cursor = Cursor { timeline: i32::MAX, txid: i64::MAX as u64, seq: i64::MAX };
}

/// A transaction id as the text an `xid8` accepts (they are 63-bit).
fn xid_text(txid: u64) -> String {
    txid.min(i64::MAX as u64).to_string()
}

#[derive(Debug, Clone, PartialEq)]
pub struct StoredEvent {
    pub shard: u16,
    /// The timeline the event was committed on, the transaction id and the sequence number: together the cursor.
    pub timeline: i32,
    pub txid: u64,
    pub seq: i64,
    pub kind: EventKind,
    pub enrollment_id: EnrollmentId,
    pub payload: serde_json::Value,
    pub raw: Option<Vec<u8>>,
    pub at: OffsetDateTime,
}

impl StoredEvent {
    pub fn cursor(&self) -> Cursor {
        Cursor { timeline: self.timeline, txid: self.txid, seq: self.seq }
    }
}

fn parse_txid(s: &str) -> Result<u64> {
    s.parse().map_err(|_| StoreError::Corrupt(format!("txid {s:?}")))
}

/// Writes an event in the caller's transaction and notifies the readers when it commits.
/// Returns `(txid, seq)`.
pub async fn append(conn: &mut PgConnection, e: &Event) -> Result<(u64, i64)> {
    let shard = shard_of(&e.enrollment_id) as i16;
    let row = sqlx::query(
        "WITH e AS (
             INSERT INTO events (shard, kind, enrollment_id, payload, raw) VALUES ($1, $2, $3, $4, $5)
             RETURNING txid::text AS txid, seq
         ), n AS (SELECT pg_notify('fleetcore_events', $1::text))
         SELECT e.txid, e.seq FROM e, n",
    )
    .bind(shard)
    .bind(e.kind.as_str())
    .bind(e.enrollment_id.as_str())
    .bind(&e.payload)
    .bind(e.raw.as_deref())
    .fetch_one(conn)
    .await?;
    let txid: String = row.try_get("txid")?;
    Ok((parse_txid(&txid)?, row.try_get("seq")?))
}

/// Writes an event in the caller's transaction and sends no notification. Returns `(txid, seq)`.
///
/// `pg_notify` inside a transaction makes PostgreSQL take a database-wide lock when the transaction commits and hold it
/// until the commit is durable, so every transaction that notifies commits one after another. Under load that is the
/// bottleneck of the whole system (every device request that writes an event waits in the queue for it). A caller that
/// writes many events uses this and tells the readers itself, once for many events, with [`notify_shards`].
pub async fn append_quiet(conn: &mut PgConnection, e: &Event) -> Result<(u64, i64)> {
    let shard = shard_of(&e.enrollment_id) as i16;
    let row = sqlx::query(
        "INSERT INTO events (shard, kind, enrollment_id, payload, raw) VALUES ($1, $2, $3, $4, $5) RETURNING txid::text AS txid, seq",
    )
    .bind(shard)
    .bind(e.kind.as_str())
    .bind(e.enrollment_id.as_str())
    .bind(&e.payload)
    .bind(e.raw.as_deref())
    .fetch_one(conn)
    .await?;
    let txid: String = row.try_get("txid")?;
    Ok((parse_txid(&txid)?, row.try_get("seq")?))
}

/// Writes many events in the caller's transaction in one statement and sends no notification (see [`append_quiet`]).
/// Returns the shards written, for [`notify_shards`]. An empty slice writes nothing.
pub async fn append_many_quiet(conn: &mut PgConnection, events: &[Event]) -> Result<Vec<i16>> {
    if events.is_empty() {
        return Ok(Vec::new());
    }
    let shards: Vec<i16> = events.iter().map(|e| shard_of(&e.enrollment_id) as i16).collect();
    let kinds: Vec<&str> = events.iter().map(|e| e.kind.as_str()).collect();
    let ids: Vec<&str> = events.iter().map(|e| e.enrollment_id.as_str()).collect();
    let payloads: Vec<&serde_json::Value> = events.iter().map(|e| &e.payload).collect();
    // `WITH ORDINALITY` keeps the input order: sequence numbers follow it, so one device's events stay in order.
    sqlx::query(
        "INSERT INTO events (shard, kind, enrollment_id, payload)
         SELECT shard, kind, enrollment_id, payload
         FROM unnest($1::int2[], $2::text[], $3::text[], $4::jsonb[]) WITH ORDINALITY AS t(shard, kind, enrollment_id, payload, n)
         ORDER BY n",
    )
    .bind(&shards)
    .bind(&kinds)
    .bind(&ids)
    .bind(&payloads)
    .execute(conn)
    .await?;
    let mut written = shards;
    written.sort_unstable();
    written.dedup();
    Ok(written)
}

/// Notifies the readers of these shards (one notification each) in a statement of its own.
pub async fn notify_shards(conn: &mut PgConnection, shards: &[i16]) -> Result<()> {
    if shards.is_empty() {
        return Ok(());
    }
    sqlx::query("SELECT pg_notify('fleetcore_events', s::text) FROM unnest($1::smallint[]) AS s").bind(shards).execute(conn).await?;
    Ok(())
}

/// The visibility rule of the feed, as SQL: an event is readable when its transaction finished before the oldest one
/// still running, or when it is of an older timeline than the one the database writes on (everything of an older
/// timeline that exists was replayed from the WAL, so it is committed and finished). On a standby `fc_timeline()` is 0
/// and only the first rule applies. The scalar sub-selects are evaluated once per statement, not per row.
const VISIBLE: &str = "(timeline < (SELECT fc_timeline()) OR txid < pg_snapshot_xmin(pg_current_snapshot()))";

/// Every column of `events`, named, so moving rows between partitions does not depend on the order columns were added in.
const COLUMNS: &str = "seq, txid, shard, kind, enrollment_id, payload, raw, at, timeline";

/// Events of one shard after the cursor, in `(timeline, txid, seq)` order, only the readable ones (see [`VISIBLE`]),
/// so a transaction that commits late is never skipped. An empty `kinds` means all kinds.
///
/// The transaction id is returned as text (`txid_text`), and the name must never be the column's own: in PostgreSQL an
/// `ORDER BY` name that matches an output column sorts by that output column, so `txid::text AS txid` made the feed
/// order by the TEXT of the id, and "9999996" came after "10000019". It went unnoticed until the ids passed ten million
/// (7 digits to 8). Delivery then went out of order, a page's last row could be numerically behind the rest (the next read
/// sent them again), and a row could be left behind the cursor for good. `ORDER BY` names the table's columns.
pub async fn read(conn: &mut PgConnection, shard: u16, after: Option<Cursor>, limit: i64, kinds: &[EventKind]) -> Result<Vec<StoredEvent>> {
    let after = after.unwrap_or(Cursor::START);
    let kinds: Vec<&str> = kinds.iter().map(|k| k.as_str()).collect();
    let rows = sqlx::query(&format!(
        "SELECT seq, timeline, txid::text AS txid_text, kind, enrollment_id, payload, raw, at
         FROM events
         WHERE shard = $1
           AND (timeline, txid, seq) > ($2::int4, $3::text::xid8, $4::int8)
           AND {VISIBLE}
           AND (cardinality($6::text[]) = 0 OR kind = ANY($6))
         ORDER BY events.timeline, events.txid, events.seq
         LIMIT $5"
    ))
    .bind(shard as i16)
    .bind(after.timeline)
    .bind(xid_text(after.txid))
    .bind(after.seq)
    .bind(limit)
    .bind(kinds)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            let kind: String = r.try_get("kind")?;
            let txid: String = r.try_get("txid_text")?;
            Ok(StoredEvent {
                shard,
                timeline: r.try_get("timeline")?,
                txid: parse_txid(&txid)?,
                seq: r.try_get("seq")?,
                kind: EventKind::parse(&kind).ok_or_else(|| StoreError::Corrupt(format!("event kind {kind:?}")))?,
                enrollment_id: EnrollmentId(r.try_get("enrollment_id")?),
                payload: r.try_get("payload")?,
                raw: r.try_get("raw")?,
                at: r.try_get("at")?,
            })
        })
        .collect()
}

/// How far behind a reader of `shard` is whose cursor is `after`: the age in seconds of the first event it has not
/// been sent (`None` when it is caught up) and how many events it has not been sent, counted up to `count_limit`
/// (so a very long backlog costs a bounded scan). Unlike [`read`] this does not hold back events of transactions
/// that are still running: a reader held back by one is behind, and the age says so.
pub async fn lag(conn: &mut PgConnection, shard: u16, after: Option<Cursor>, count_limit: i64) -> Result<(Option<f64>, u64)> {
    let after = after.unwrap_or(Cursor::START);
    let row = sqlx::query(
        "SELECT (SELECT extract(epoch FROM now() - at)::float8 FROM events
                 WHERE shard = $1 AND (timeline, txid, seq) > ($2::int4, $3::text::xid8, $4::int8) ORDER BY events.timeline, events.txid, events.seq LIMIT 1) AS oldest,
                (SELECT count(*) FROM (SELECT 1 FROM events WHERE shard = $1 AND (timeline, txid, seq) > ($2::int4, $3::text::xid8, $4::int8) LIMIT $5) s) AS behind",
    )
    .bind(shard as i16)
    .bind(after.timeline)
    .bind(xid_text(after.txid))
    .bind(after.seq)
    .bind(count_limit)
    .fetch_one(conn)
    .await?;
    let behind: i64 = row.try_get("behind")?;
    Ok((row.try_get("oldest")?, behind as u64))
}

pub async fn get_cursor(conn: &mut PgConnection, consumer: &str, shard: u16) -> Result<Option<Cursor>> {
    let row = sqlx::query("SELECT timeline, txid::text AS txid, seq FROM event_cursors WHERE consumer = $1 AND shard = $2")
        .bind(consumer)
        .bind(shard as i16)
        .fetch_optional(conn)
        .await?;
    row.map(|r| {
        let txid: String = r.try_get("txid")?;
        Ok(Cursor { timeline: r.try_get("timeline")?, txid: parse_txid(&txid)?, seq: r.try_get("seq")? })
    })
    .transpose()
}

/// Stores the cursor, with the timeline it carries (the one of the event it names).
pub async fn set_cursor(conn: &mut PgConnection, consumer: &str, shard: u16, cursor: Cursor) -> Result<()> {
    sqlx::query(
        "INSERT INTO event_cursors (consumer, shard, txid, seq, timeline) VALUES ($1, $2, $3::text::xid8, $4, $5)
         ON CONFLICT (consumer, shard) DO UPDATE SET txid = EXCLUDED.txid, seq = EXCLUDED.seq, timeline = EXCLUDED.timeline, updated_at = now()",
    )
    .bind(consumer)
    .bind(shard as i16)
    .bind(xid_text(cursor.txid))
    .bind(cursor.seq)
    .bind(cursor.timeline)
    .execute(conn)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// A cursor that names a position this database does not have
// ---------------------------------------------------------------------------------------------------------------

/// Where this database's history stands: what a cursor is compared with. One cheap statement, run once per batch a
/// reader reads (never per event).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeedState {
    /// The PostgreSQL timeline the database writes on (0: unknown, a standby).
    pub timeline: i32,
    /// The next transaction id this database will hand out. Every event it has ever committed has a smaller one.
    pub next_xid: u64,
    /// The oldest transaction still running (or `next_xid` when none is): events below it are all readable.
    pub horizon: u64,
}

pub async fn feed_state(conn: &mut PgConnection) -> Result<FeedState> {
    let row = sqlx::query(
        "SELECT fc_timeline() AS timeline, pg_snapshot_xmax(pg_current_snapshot())::text AS next_xid,
                pg_snapshot_xmin(pg_current_snapshot())::text AS horizon",
    )
    .fetch_one(conn)
    .await?;
    let (next, horizon): (String, String) = (row.try_get("next_xid")?, row.try_get("horizon")?);
    Ok(FeedState { timeline: row.try_get("timeline")?, next_xid: parse_txid(&next)?, horizon: parse_txid(&horizon)? })
}

/// Why a consumer is told its cursor names a position this database does not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rewind {
    /// The cursor is past everything this database has: its timeline is ahead of the database's, or it is on the
    /// database's timeline with a transaction id this database has not handed out. The consumer saw a history this
    /// database does not contain (a different database, or a restore from before the consumer's position).
    AheadOfDatabase,
    /// The cursor is on an older timeline and the event it names is not in this database: the database was promoted
    /// from a copy that did not have it (or retention removed it). What the consumer saw after the last event the
    /// database has may be gone.
    OtherTimeline,
}

impl Rewind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AheadOfDatabase => "ahead_of_database",
            Self::OtherTimeline => "other_timeline",
        }
    }
}

/// What can be decided about a cursor from the database's state alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The position can exist and nothing more needs asking.
    Sound,
    /// The position cannot exist in this database.
    Ahead,
    /// It may or may not: the exact event has to be looked up (the cursor's timeline differs from the database's, or
    /// it does not say one).
    Lookup,
}

/// Judges a cursor against the database's state without touching a table. A cursor that has seen nothing (transaction
/// id 0) is always fine.
///
/// Soundness: events are committed with `txid < next_xid`, so a cursor on the database's own timeline at or past
/// `next_xid` cannot come from this history, and a cursor on a later timeline than the database's certainly cannot. A
/// cursor on an older timeline is not decidable by number: a promotion keeps a prefix of the old history, the
/// cursor lies inside it or beyond it, and only looking up the exact event says which. On the database's own timeline
/// the history is the same one the consumer read, because a node writes one timeline for as long as it runs. A
/// standby cannot say its timeline (0): then only the transaction id can be compared.
pub fn judge(c: Cursor, now: &FeedState) -> Verdict {
    if c.txid == 0 {
        return Verdict::Sound;
    }
    let past_ids = c.txid >= now.next_xid;
    if now.timeline == 0 {
        return if past_ids { Verdict::Ahead } else { Verdict::Sound };
    }
    if c.timeline == 0 {
        return if past_ids { Verdict::Ahead } else { Verdict::Lookup };
    }
    match c.timeline.cmp(&now.timeline) {
        std::cmp::Ordering::Greater => Verdict::Ahead,
        std::cmp::Ordering::Equal if past_ids => Verdict::Ahead,
        std::cmp::Ordering::Equal => Verdict::Sound,
        std::cmp::Ordering::Less => Verdict::Lookup,
    }
}

/// The outcome of [`check_cursor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checked {
    /// Read on after this cursor (its timeline filled in when the consumer did not say one).
    Sound(Cursor),
    /// The consumer must be told. `resume` is the last readable event at or before `was` that this database has (or
    /// [`Cursor::START`] when it has none): every event that exists after it is after the cursor in the feed's order,
    /// so reading on from it skips nothing that exists and repeats nothing.
    Rewound { reason: Rewind, was: Cursor, resume: Cursor },
}

async fn event_exists(conn: &mut PgConnection, shard: u16, c: Cursor) -> Result<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM events WHERE shard = $1 AND timeline = $2 AND txid = $3::text::xid8 AND seq = $4)")
        .bind(shard as i16)
        .bind(c.timeline)
        .bind(xid_text(c.txid))
        .bind(c.seq)
        .fetch_one(conn)
        .await?)
}

/// The timeline of the event a cursor that does not say one names. One exact probe per timeline up to the database's.
async fn timeline_of(conn: &mut PgConnection, shard: u16, txid: u64, seq: i64, up_to: i32) -> Result<Option<i32>> {
    let candidates: Vec<i32> = (1..=up_to.clamp(1, 1000)).collect();
    Ok(sqlx::query_scalar("SELECT timeline FROM events WHERE shard = $1 AND timeline = ANY($2) AND txid = $3::text::xid8 AND seq = $4 ORDER BY timeline LIMIT 1")
        .bind(shard as i16)
        .bind(&candidates)
        .bind(xid_text(txid))
        .bind(seq)
        .fetch_optional(conn)
        .await?)
}

/// The last readable event of `shard` at or before `at`, or [`Cursor::START`] when there is none.
pub async fn last_readable_at_or_before(conn: &mut PgConnection, shard: u16, at: Cursor) -> Result<Cursor> {
    let row = sqlx::query(&format!(
        "SELECT timeline, txid::text AS txid_text, seq FROM events
         WHERE shard = $1 AND (timeline, txid, seq) <= ($2::int4, $3::text::xid8, $4::int8) AND {VISIBLE}
         ORDER BY events.timeline DESC, events.txid DESC, events.seq DESC LIMIT 1"
    ))
    .bind(shard as i16)
    .bind(at.timeline)
    .bind(xid_text(at.txid))
    .bind(at.seq)
    .fetch_optional(conn)
    .await?;
    match row {
        None => Ok(Cursor::START),
        Some(r) => {
            let txid: String = r.try_get("txid_text")?;
            Ok(Cursor { timeline: r.try_get("timeline")?, txid: parse_txid(&txid)?, seq: r.try_get("seq")? })
        }
    }
}

/// Checks a consumer's cursor against the database `now`. Cheap on the steady path: a cursor on the database's own
/// timeline costs nothing beyond the state read; one on an older timeline costs one indexed lookup of its exact event.
///
/// A promotion that lost nothing the consumer saw leaves the cursor's event in the database, and that is `Sound`: the
/// consumer is not told anything and the feed carries on in order (the rest of the old timeline, then the new one).
/// When the event is gone, the consumer saw something this database does not have, and it is told once.
///
/// Known gap: transactions commit in WAL order, the feed reads in transaction-id order. A consumer's cursor can be an
/// event that survived while an event with a smaller transaction id, which the consumer also saw, committed after it
/// in the WAL and was cut off by the promotion. Nothing in the database says so afterwards, so that case is not told.
pub async fn check_cursor(conn: &mut PgConnection, shard: u16, c: Cursor, now: &FeedState) -> Result<Checked> {
    match judge(c, now) {
        Verdict::Sound => Ok(Checked::Sound(c)),
        Verdict::Ahead => Ok(Checked::Rewound { reason: Rewind::AheadOfDatabase, was: c, resume: last_readable_at_or_before(conn, shard, Cursor::END).await? }),
        Verdict::Lookup => {
            let known = if c.timeline == 0 {
                timeline_of(conn, shard, c.txid, c.seq, now.timeline).await?.map(|timeline| Cursor { timeline, ..c })
            } else if event_exists(conn, shard, c).await? {
                Some(c)
            } else {
                None
            };
            match known {
                Some(found) => Ok(Checked::Sound(found)),
                None => {
                    let probe = if c.timeline == 0 { Cursor { timeline: now.timeline, ..c } } else { c };
                    Ok(Checked::Rewound { reason: Rewind::OtherTimeline, was: c, resume: last_readable_at_or_before(conn, shard, probe).await? })
                }
            }
        }
    }
}

/// What a consumer that keeps its cursor in `event_cursors` finds when it asks where to resume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resume {
    /// No cursor stored: start from the oldest event kept.
    Fresh,
    /// Resume after this cursor.
    At(Cursor),
    /// The stored cursor names a position this database does not have. The stored row has been moved to `resume` (so
    /// this is reported once); the consumer must resync its state, then read on from `resume`.
    Rewound { reason: Rewind, was: Cursor, resume: Cursor },
}

/// Reads the stored cursor of `consumer` for `shard` and checks it against the database's history. On a notice it
/// rewrites the stored cursor to the position to resume from, in the caller's transaction.
pub async fn resume_from_stored(conn: &mut PgConnection, consumer: &str, shard: u16) -> Result<Resume> {
    let now = feed_state(&mut *conn).await?;
    resume_from_stored_in(conn, consumer, shard, &now).await
}

/// [`resume_from_stored`] against a database state the caller already has (or, in a test, makes up).
pub async fn resume_from_stored_in(conn: &mut PgConnection, consumer: &str, shard: u16, now: &FeedState) -> Result<Resume> {
    let row = sqlx::query("SELECT timeline, txid::text AS txid, seq FROM event_cursors WHERE consumer = $1 AND shard = $2 FOR UPDATE")
        .bind(consumer)
        .bind(shard as i16)
        .fetch_optional(&mut *conn)
        .await?;
    let Some(r) = row else { return Ok(Resume::Fresh) };
    let txid: String = r.try_get("txid")?;
    let stored = Cursor { timeline: r.try_get("timeline")?, txid: parse_txid(&txid)?, seq: r.try_get("seq")? };
    match check_cursor(&mut *conn, shard, stored, now).await? {
        Checked::Sound(c) => {
            if c != stored {
                // A cursor that did not say its timeline is stamped now that it is known, so it is ordered right from here on.
                set_cursor(&mut *conn, consumer, shard, c).await?;
            }
            Ok(Resume::At(c))
        }
        Checked::Rewound { reason, was, resume } => {
            set_cursor(&mut *conn, consumer, shard, resume).await?;
            Ok(Resume::Rewound { reason, was, resume })
        }
    }
}

async fn run_all(tx: &mut PgConnection, statements: &[String]) -> std::result::Result<(), sqlx::Error> {
    for s in statements {
        sqlx::query(s).execute(&mut *tx).await?;
    }
    Ok(())
}

fn partition_name(d: Date) -> String {
    format!("events_{:04}{:02}{:02}", d.year(), d.month() as u8, d.day())
}

fn partition_date(name: &str) -> Option<Date> {
    let digits = name.strip_prefix("events_")?;
    if digits.len() != 8 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (y, m, d) = (digits[..4].parse().ok()?, digits[4..6].parse::<u8>().ok()?, digits[6..].parse().ok()?);
    Date::from_calendar_date(y, m.try_into().ok()?, d).ok()
}

fn midnight(d: Date) -> OffsetDateTime {
    d.with_time(Time::MIDNIGHT).assume_utc()
}

/// Serializes partition DDL across instances (and across callers on one instance).
async fn ddl_lock(tx: &mut PgConnection) -> Result<()> {
    sqlx::query("SELECT set_config('lock_timeout', '5s', true)").execute(&mut *tx).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('fleetcore.events.partitions'))").execute(&mut *tx).await?;
    Ok(())
}

/// Creates the day partitions (UTC days) for the day of `now` and `days_ahead` days after it, and returns the names
/// it created. Safe when several instances race: DDL is serialized by an advisory lock and a partition that already
/// exists is left alone. Rows for a day that already sit in `events_default` (written before the day had a
/// partition) are moved into the new partition in the same transaction, keeping their sequence and transaction
/// numbers, so the feed's order and every stored cursor still hold and retention can drop the day later. It gives
/// up after 5 seconds rather than stall behind a long transaction. Attaching locks `events_default` either way.
pub async fn ensure_partitions(conn: &mut PgConnection, now: OffsetDateTime, days_ahead: u32) -> Result<Vec<String>> {
    let today = now.to_offset(UtcOffset::UTC).date();
    let mut created = Vec::new();
    for i in 0..=days_ahead as i64 {
        let day = today + Duration::days(i);
        let name = partition_name(day);
        let mut tx = conn.begin().await?;
        ddl_lock(&mut tx).await?;
        let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL").bind(&name).fetch_one(&mut *tx).await?;
        if exists {
            tx.commit().await?;
            continue;
        }
        // The partition is built apart and attached, which does not block writers to `events` the way
        // CREATE TABLE ... PARTITION OF does. The CHECK lets ATTACH skip scanning the new table.
        // Names and dates are built from integers here, never from input.
        let (from, to) = (format!("{day} 00:00:00+00"), format!("{} 00:00:00+00", day + Duration::days(1)));
        let ddl = [
            "LOCK TABLE events_default IN ACCESS EXCLUSIVE MODE".to_string(),
            format!("CREATE TABLE {name} (LIKE events INCLUDING DEFAULTS)"),
            format!("ALTER TABLE {name} ADD CONSTRAINT {name}_bounds CHECK (at >= '{from}' AND at < '{to}')"),
            format!(
                "WITH moved AS (DELETE FROM events_default WHERE at >= '{from}' AND at < '{to}' RETURNING {COLUMNS})
                 INSERT INTO {name} ({COLUMNS}) SELECT {COLUMNS} FROM moved"
            ),
            format!("ALTER TABLE events ATTACH PARTITION {name} FOR VALUES FROM ('{from}') TO ('{to}')"),
            format!("ALTER TABLE {name} DROP CONSTRAINT {name}_bounds"),
        ];
        run_all(&mut tx, &ddl).await?;
        tx.commit().await?;
        created.push(name);
    }
    Ok(created)
}

/// Drops the day partitions whose whole day ended at or before `cutoff` and returns their names.
pub async fn drop_partitions_older_than(conn: &mut PgConnection, cutoff: OffsetDateTime) -> Result<Vec<String>> {
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
         WHERE i.inhparent = 'events'::regclass ORDER BY c.relname",
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut dropped = Vec::new();
    for name in names {
        let Some(day) = partition_date(&name) else { continue };
        if midnight(day + Duration::days(1)) > cutoff {
            continue;
        }
        let mut tx = conn.begin().await?;
        ddl_lock(&mut tx).await?;
        sqlx::query(&format!("DROP TABLE IF EXISTS {name}")).execute(&mut *tx).await?;
        tx.commit().await?;
        dropped.push(name);
    }
    Ok(dropped)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now(timeline: i32, next_xid: u64) -> FeedState {
        FeedState { timeline, next_xid, horizon: next_xid.saturating_sub(3) }
    }

    fn c(timeline: i32, txid: u64, seq: i64) -> Cursor {
        Cursor { timeline, txid, seq }
    }

    #[test]
    fn the_feed_orders_by_timeline_first_so_reused_transaction_ids_sort_after_the_old_history() {
        assert!(c(2, 5, 1) > c(1, 9_000_000, 99), "a new-timeline event with a low id is after every old-timeline event");
        assert!(c(1, 6, 1) > c(1, 5, 99), "within a timeline, the transaction id decides");
        assert!(c(1, 5, 2) > c(1, 5, 1), "and then the sequence number");
        assert!(Cursor::START < c(1, 1, 1));
        assert!(Cursor::END > c(i32::MAX - 1, u64::MAX >> 1, i64::MAX - 1));
        let mut v = vec![c(2, 3, 1), c(1, 11, 5), c(2, 1, 9), c(1, 10, 7), c(1, 10, 2)];
        v.sort();
        assert_eq!(v, vec![c(1, 10, 2), c(1, 10, 7), c(1, 11, 5), c(2, 1, 9), c(2, 3, 1)]);
    }

    #[test]
    fn a_cursor_on_the_databases_timeline_is_ahead_only_when_its_transaction_id_is_not_handed_out_yet() {
        assert_eq!(judge(c(1, 1000, 1), &now(1, 1000)), Verdict::Ahead, "the next id has not been handed out");
        assert_eq!(judge(c(1, 5000, 1), &now(1, 1000)), Verdict::Ahead);
        assert_eq!(judge(c(1, 999, 1), &now(1, 1000)), Verdict::Sound, "the last id handed out is behind");
    }

    #[test]
    fn a_cursor_on_a_later_timeline_than_the_databases_is_ahead_whatever_its_number() {
        assert_eq!(judge(c(3, 5, 1), &now(2, 9000)), Verdict::Ahead);
    }

    #[test]
    fn a_cursor_on_an_older_timeline_needs_its_event_looked_up_even_when_its_number_is_small() {
        assert_eq!(judge(c(1, 500, 1), &now(2, 9000)), Verdict::Lookup);
        assert_eq!(judge(c(1, 50_000, 1), &now(2, 9000)), Verdict::Lookup, "an old-timeline id may be past the new counter; the lookup says it is gone");
    }

    #[test]
    fn a_cursor_that_does_not_say_its_timeline_is_looked_up_unless_it_is_past_the_ids() {
        assert_eq!(judge(c(0, 500, 1), &now(2, 9000)), Verdict::Lookup);
        assert_eq!(judge(c(0, 9000, 1), &now(2, 9000)), Verdict::Ahead);
    }

    #[test]
    fn a_standby_cannot_say_its_timeline_so_only_the_transaction_id_is_compared() {
        assert_eq!(judge(c(1, 500, 1), &now(0, 9000)), Verdict::Sound);
        assert_eq!(judge(c(1, 9000, 1), &now(0, 9000)), Verdict::Ahead);
    }

    #[test]
    fn a_cursor_that_has_seen_nothing_is_never_flagged() {
        assert_eq!(judge(Cursor::START, &now(7, 10)), Verdict::Sound);
        assert_eq!(judge(c(9, 0, 0), &now(1, 0)), Verdict::Sound);
    }

    #[test]
    fn reasons_have_stable_names() {
        assert_eq!(Rewind::AheadOfDatabase.as_str(), "ahead_of_database");
        assert_eq!(Rewind::OtherTimeline.as_str(), "other_timeline");
    }

    #[test]
    fn a_transaction_id_past_the_xid8_range_is_clamped_not_rejected() {
        assert_eq!(xid_text(u64::MAX), i64::MAX.to_string());
        assert_eq!(xid_text(7), "7");
    }
}
