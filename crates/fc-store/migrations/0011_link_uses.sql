-- No shared row is updated by a device's request (see ARCHITECTURE.md, "Enrollment links and shared rows").
--
-- An enrollment link counted its uses on its own row: every device that enrolled through it updated that row, and a row lock is
-- held until the commit is durable, which with synchronous replication is a network round trip. One link then admitted one
-- enrollment per round trip. A link with a large limit now counts uses in this table instead, one row per use, which no two
-- requests wait for; a worker folds the rows into the link's counter (fc-store, links::roll_up_uses). A link with a small
-- limit keeps counting on its row, so its limit stays exact.
CREATE TABLE enrollment_link_uses (
    link_id text NOT NULL,
    at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX enrollment_link_uses_link ON enrollment_link_uses (link_id);

-- A foreign key makes every insert of a row that names the link lock the link's row (shared, so inserts do not queue, but
-- many lockers of one row make PostgreSQL build ever larger multi-transaction lock records). Challenges and grants are
-- removed with their link by revoke and by the pruning of links, as the key did.
ALTER TABLE scep_challenges DROP CONSTRAINT IF EXISTS scep_challenges_link_id_fkey;
ALTER TABLE acme_grants DROP CONSTRAINT IF EXISTS acme_grants_link_id_fkey;
