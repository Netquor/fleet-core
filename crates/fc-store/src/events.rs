//! The event log (transactional outbox) and its readers. See ARCHITECTURE.md, "The event feed".

use crate::{Result, StoreError};
use fc_domain::event::shard_of;
use fc_domain::{EnrollmentId, Event, EventKind};
use sqlx::{Connection, PgConnection, Row};
use time::{Date, Duration, OffsetDateTime, Time, UtcOffset};

/// The channel `append` notifies; the payload is the shard number.
pub const NOTIFY_CHANNEL: &str = "fleetcore_events";

#[derive(Debug, Clone, PartialEq)]
pub struct StoredEvent {
    pub shard: u16,
    /// Transaction id and sequence number: together the cursor.
    pub txid: u64,
    pub seq: i64,
    pub kind: EventKind,
    pub enrollment_id: EnrollmentId,
    pub payload: serde_json::Value,
    pub raw: Option<Vec<u8>>,
    pub at: OffsetDateTime,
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

/// Events of one shard after the cursor, in `(txid, seq)` order, only from transactions that finished before the
/// oldest one still running, so a transaction that commits late is never skipped. An empty `kinds` means all kinds.
pub async fn read(
    conn: &mut PgConnection,
    shard: u16,
    after: Option<(u64, i64)>,
    limit: i64,
    kinds: &[EventKind],
) -> Result<Vec<StoredEvent>> {
    let (txid, seq) = after.unwrap_or((0, i64::MIN));
    let kinds: Vec<&str> = kinds.iter().map(|k| k.as_str()).collect();
    let rows = sqlx::query(
        "SELECT seq, txid::text AS txid, kind, enrollment_id, payload, raw, at
         FROM events
         WHERE shard = $1
           AND (txid, seq) > ($2::text::xid8, $3)
           AND txid < pg_snapshot_xmin(pg_current_snapshot())
           AND (cardinality($5::text[]) = 0 OR kind = ANY($5))
         ORDER BY txid, seq
         LIMIT $4",
    )
    .bind(shard as i16)
    .bind(txid.to_string())
    .bind(seq)
    .bind(limit)
    .bind(kinds)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            let kind: String = r.try_get("kind")?;
            let txid: String = r.try_get("txid")?;
            Ok(StoredEvent {
                shard,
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
pub async fn lag(conn: &mut PgConnection, shard: u16, after: Option<(u64, i64)>, count_limit: i64) -> Result<(Option<f64>, u64)> {
    let (txid, seq) = after.unwrap_or((0, i64::MIN));
    let row = sqlx::query(
        "SELECT (SELECT extract(epoch FROM now() - at)::float8 FROM events
                 WHERE shard = $1 AND (txid, seq) > ($2::text::xid8, $3) ORDER BY txid, seq LIMIT 1) AS oldest,
                (SELECT count(*) FROM (SELECT 1 FROM events WHERE shard = $1 AND (txid, seq) > ($2::text::xid8, $3) LIMIT $4) s) AS behind",
    )
    .bind(shard as i16)
    .bind(txid.to_string())
    .bind(seq)
    .bind(count_limit)
    .fetch_one(conn)
    .await?;
    let behind: i64 = row.try_get("behind")?;
    Ok((row.try_get("oldest")?, behind as u64))
}

pub async fn get_cursor(conn: &mut PgConnection, consumer: &str, shard: u16) -> Result<Option<(u64, i64)>> {
    let row = sqlx::query("SELECT txid::text AS txid, seq FROM event_cursors WHERE consumer = $1 AND shard = $2")
        .bind(consumer)
        .bind(shard as i16)
        .fetch_optional(conn)
        .await?;
    row.map(|r| {
        let txid: String = r.try_get("txid")?;
        Ok((parse_txid(&txid)?, r.try_get("seq")?))
    })
    .transpose()
}

/// Stores the cursor, stamped with the timeline the database is on now. A consumer that stores its cursor in a
/// different transaction from the one that read the batch should use [`set_cursor_on`] with the timeline the batch
/// was read on: a failover between the two would otherwise stamp a cursor from the old history with the new one.
pub async fn set_cursor(conn: &mut PgConnection, consumer: &str, shard: u16, cursor: (u64, i64)) -> Result<()> {
    sqlx::query(
        "INSERT INTO event_cursors (consumer, shard, txid, seq, timeline) VALUES ($1, $2, $3::text::xid8, $4, fc_timeline())
         ON CONFLICT (consumer, shard) DO UPDATE SET txid = EXCLUDED.txid, seq = EXCLUDED.seq, timeline = EXCLUDED.timeline, updated_at = now()",
    )
    .bind(consumer)
    .bind(shard as i16)
    .bind(cursor.0.to_string())
    .bind(cursor.1)
    .execute(conn)
    .await?;
    Ok(())
}

/// Like [`set_cursor`], stamping the cursor with `timeline` (0: unknown).
pub async fn set_cursor_on(conn: &mut PgConnection, consumer: &str, shard: u16, cursor: (u64, i64), timeline: i32) -> Result<()> {
    sqlx::query(
        "INSERT INTO event_cursors (consumer, shard, txid, seq, timeline) VALUES ($1, $2, $3::text::xid8, $4, $5)
         ON CONFLICT (consumer, shard) DO UPDATE SET txid = EXCLUDED.txid, seq = EXCLUDED.seq, timeline = EXCLUDED.timeline, updated_at = now()",
    )
    .bind(consumer)
    .bind(shard as i16)
    .bind(cursor.0.to_string())
    .bind(cursor.1)
    .bind(timeline)
    .execute(conn)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// A cursor that the database's history no longer contains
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

/// Why a cursor cannot be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rewind {
    /// The cursor's transaction id has not been handed out by this database yet: the database lost transactions the
    /// consumer had seen (a promoted replica that was behind), or is a different database altogether.
    AheadOfDatabase,
    /// The cursor was issued on another timeline: the database was promoted since. Transaction ids handed out after
    /// the promotion reuse numbers of the old history, so the cursor may sit past events the consumer never saw, even
    /// though its number is below the next one.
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

/// Whether a consumer's cursor `(txid, timeline)` can be resumed from on a database in state `now`. `timeline` 0 means
/// the cursor does not say (a consumer older than this check, or a cursor stored before migration 0009): then only
/// the transaction id can be compared. A cursor that has seen nothing (txid 0) is always fine.
///
/// Soundness: events are committed with `txid < next_xid`, so a cursor at or past `next_xid` cannot come from this
/// history. That alone is not enough, because after a promotion the counter catches up with a cursor that is
/// still from the lost history, and from then on it looks valid; the timeline closes that gap. The cost is that a
/// promotion that lost nothing is flagged too: a cursor does not say whether the events it passed were replicated.
pub fn rewound(txid: u64, timeline: i32, now: &FeedState) -> Option<Rewind> {
    if txid == 0 {
        return None;
    }
    if txid >= now.next_xid {
        return Some(Rewind::AheadOfDatabase);
    }
    if timeline != 0 && now.timeline != 0 && timeline != now.timeline {
        return Some(Rewind::OtherTimeline);
    }
    None
}

/// Where a reader resumes after a rewind: just before everything that is still to commit. Every event that exists
/// now is before it, so the consumer must resync from the current state (it was told to); every event committed after
/// is after it.
pub fn resume_position(now: &FeedState) -> (u64, i64) {
    (now.horizon.saturating_sub(1), i64::MAX)
}

/// A cursor held in `event_cursors`, with the timeline it was written on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredCursor {
    pub txid: u64,
    pub seq: i64,
    pub timeline: i32,
}

/// What a consumer that keeps its cursor in `event_cursors` finds when it asks where to resume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resume {
    /// No cursor stored: start from the oldest event kept.
    Fresh,
    /// Resume after this cursor.
    At((u64, i64)),
    /// The stored cursor is not from this database's history. The stored row has been moved to `resume` (so this is
    /// reported once); the consumer must resync its state, then read on from `resume`.
    Rewound { reason: Rewind, was: (u64, i64), resume: (u64, i64) },
}

/// Reads the stored cursor of `consumer` for `shard` and checks it against the database's history. On a rewind it
/// rewrites the stored cursor to the safe position, in the caller's transaction.
pub async fn resume_from_stored(conn: &mut PgConnection, consumer: &str, shard: u16) -> Result<Resume> {
    let row = sqlx::query("SELECT txid::text AS txid, seq, timeline FROM event_cursors WHERE consumer = $1 AND shard = $2 FOR UPDATE")
        .bind(consumer)
        .bind(shard as i16)
        .fetch_optional(&mut *conn)
        .await?;
    let Some(r) = row else { return Ok(Resume::Fresh) };
    let txid: String = r.try_get("txid")?;
    let stored = StoredCursor { txid: parse_txid(&txid)?, seq: r.try_get("seq")?, timeline: r.try_get("timeline")? };
    let now = feed_state(&mut *conn).await?;
    match rewound(stored.txid, stored.timeline, &now) {
        None => {
            if stored.timeline == 0 && now.timeline != 0 {
                // An unstamped cursor that is sound by its transaction id is stamped now, so the next promotion is caught.
                set_cursor_on(&mut *conn, consumer, shard, (stored.txid, stored.seq), now.timeline).await?;
            }
            Ok(Resume::At((stored.txid, stored.seq)))
        }
        Some(reason) => {
            let resume = resume_position(&now);
            set_cursor_on(&mut *conn, consumer, shard, resume, now.timeline).await?;
            Ok(Resume::Rewound { reason, was: (stored.txid, stored.seq), resume })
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
                "WITH moved AS (DELETE FROM events_default WHERE at >= '{from}' AND at < '{to}' RETURNING *)
                 INSERT INTO {name} SELECT * FROM moved"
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

    fn at(timeline: i32, next_xid: u64) -> FeedState {
        FeedState { timeline, next_xid, horizon: next_xid.saturating_sub(3) }
    }

    #[test]
    fn a_cursor_past_the_next_transaction_id_is_ahead_of_the_database() {
        assert_eq!(rewound(1000, 1, &at(1, 1000)), Some(Rewind::AheadOfDatabase), "the next id has not been handed out");
        assert_eq!(rewound(5000, 1, &at(1, 1000)), Some(Rewind::AheadOfDatabase));
        assert_eq!(rewound(5000, 0, &at(1, 1000)), Some(Rewind::AheadOfDatabase), "an unstamped cursor is compared by id too");
        assert_eq!(rewound(999, 1, &at(1, 1000)), None, "the last id handed out is behind");
    }

    #[test]
    fn a_cursor_from_another_timeline_is_flagged_even_after_ids_caught_up() {
        // The promoted copy's counter has passed the number the consumer holds: it looks valid by number alone.
        assert_eq!(rewound(500, 1, &at(2, 9000)), Some(Rewind::OtherTimeline));
        assert_eq!(rewound(500, 2, &at(2, 9000)), None);
    }

    #[test]
    fn an_unknown_timeline_on_either_side_is_not_a_mismatch() {
        assert_eq!(rewound(500, 0, &at(2, 9000)), None, "a cursor that does not say (an older consumer)");
        assert_eq!(rewound(500, 1, &at(0, 9000)), None, "a standby cannot say");
    }

    #[test]
    fn a_cursor_that_has_seen_nothing_is_never_a_rewind() {
        assert_eq!(rewound(0, 1, &at(7, 10)), None);
        assert_eq!(rewound(0, 0, &at(0, 0)), None);
    }

    #[test]
    fn the_resume_position_is_just_before_everything_still_to_commit() {
        let s = FeedState { timeline: 2, next_xid: 100, horizon: 90 };
        assert_eq!(resume_position(&s), (89, i64::MAX));
        assert_eq!(resume_position(&FeedState { timeline: 2, next_xid: 0, horizon: 0 }), (0, i64::MAX));
    }

    #[test]
    fn reasons_have_stable_names() {
        assert_eq!(Rewind::AheadOfDatabase.as_str(), "ahead_of_database");
        assert_eq!(Rewind::OtherTimeline.as_str(), "other_timeline");
    }
}
