-- The event feed is ordered by (timeline, txid, seq) (see ARCHITECTURE.md, "The event feed").
--
-- Every event row records the PostgreSQL timeline it was committed on. After a promotion the new primary hands out again
-- the transaction ids the old history lost; ordering by timeline first puts everything of the new history after
-- everything of the old one, so a consumer that resumes from an old cursor is sent every event that exists, once.
--
-- The column is added with a constant default (the timeline the rows were written on, which is the current one when the
-- migration runs): PostgreSQL stores it in the catalog and does not rewrite the table or its partitions. The default is
-- then replaced by fc_timeline(), which only applies to rows inserted from now on; the rows that exist keep the
-- constant. fc_timeline() (migration 0009) is exact and cheap on a primary: the timeline of the WAL being written,
-- from the current WAL file name, changes the moment a promotion completes (unlike pg_control_checkpoint(), which
-- reports the last checkpoint's and lags).
DO $$
BEGIN
    EXECUTE format('ALTER TABLE events ADD COLUMN timeline integer NOT NULL DEFAULT %s', greatest(fc_timeline(), 1));
END
$$;
ALTER TABLE events ALTER COLUMN timeline SET DEFAULT fc_timeline();

-- The feed's index follows its order. (Building it reads the table once; nothing else here does.)
DROP INDEX events_feed;
CREATE INDEX events_feed ON events (shard, timeline, txid, seq);
