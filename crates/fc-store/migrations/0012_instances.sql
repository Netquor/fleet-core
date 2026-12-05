-- The instances that are running, one row each, refreshed every few seconds by the instance itself (see
-- ARCHITECTURE.md, "Pacing wake-ups"). A cluster-wide limit is divided by the number of rows that are recent. One write
-- per instance per interval: no row is written per device.
CREATE TABLE instances (
    holder  text PRIMARY KEY,
    seen_at timestamptz NOT NULL DEFAULT now()
);
