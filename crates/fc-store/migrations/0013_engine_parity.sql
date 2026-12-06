-- Engine parity: a blueprint's scope rule and staged rollout, the revision history it keeps, and a group's rule.
--
-- A blueprint reaches the devices its scope rule matches besides the groups and enrollments it is assigned to; NULL
-- scope is an assigned blueprint only, and '{}' reaches every device. `rings` is a staged rollout ([{name, percent,
-- after_seconds}]); `ring_due_at` is the next moment a ring becomes due, so the reconciler can look at the devices again
-- without a scan on every pass.
ALTER TABLE blueprints ADD COLUMN scope jsonb;
ALTER TABLE blueprints ADD COLUMN rings jsonb NOT NULL DEFAULT '[]';
ALTER TABLE blueprints ADD COLUMN ring_due_at timestamptz;
CREATE INDEX blueprints_ring_due ON blueprints (ring_due_at) WHERE ring_due_at IS NOT NULL;

-- Every saved document of a blueprint, so one past revision can be read whole and rolled back to. It has no foreign key:
-- the history outlives the blueprint (a deleted blueprint's revisions are still readable).
CREATE TABLE blueprint_revisions (
    blueprint_id text NOT NULL,
    revision     bigint NOT NULL,
    doc          jsonb NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    created_by   text NOT NULL DEFAULT '',
    PRIMARY KEY (blueprint_id, revision)
);

-- A group's rule, kept for the product that computes its membership. fleetcore stores it and does not evaluate it: the
-- membership itself is pushed through ChangeMembers, which is the one path that keeps groups right for a million devices.
ALTER TABLE groups ADD COLUMN rule jsonb;
