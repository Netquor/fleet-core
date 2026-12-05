-- Failover hardening (see ARCHITECTURE.md, "Failover and replication").
--
-- The identity of the database's history is its PostgreSQL timeline. Promoting a standby starts a new timeline, so a
-- cursor stamped with the timeline it was read on tells whether the history it points into is still the one this
-- database is on. On a primary the timeline of the WAL being written is exact and changes the moment a promotion
-- finishes (unlike pg_control_checkpoint(), which lags until the end-of-recovery checkpoint). A standby (a read-only
-- database) answers 0, "unknown", which the readers treat as "cannot tell", never as a mismatch.
CREATE FUNCTION fc_timeline() RETURNS integer LANGUAGE sql VOLATILE AS $$
    SELECT CASE WHEN pg_is_in_recovery()
                THEN 0
                ELSE ('x' || substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8))::bit(32)::integer
           END
$$;

-- The timeline a stored cursor was written on; 0 for the cursors written before this migration (unknown).
ALTER TABLE event_cursors ADD COLUMN timeline integer NOT NULL DEFAULT 0;
