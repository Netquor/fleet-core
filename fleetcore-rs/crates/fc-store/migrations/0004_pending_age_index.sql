-- The age of the oldest pending command is a metric (fleetcore_commands_oldest_pending_age_seconds), read every few
-- seconds by every instance. The existing partial index on pending rows is ordered by enrollment, so "oldest" would
-- have to read all of them; this one is ordered by queue time and holds the same rows, so it is one index probe per
-- partition. Rows leave it when they are answered, like the other.
CREATE INDEX command_queue_pending_age ON command_queue (queued_at) WHERE state IN ('queued', 'not_now');
