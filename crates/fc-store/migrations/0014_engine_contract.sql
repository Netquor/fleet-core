-- The contract the product consumes from the engine: the caller's correlation id on a command, dynamic group
-- membership, and inventory freshness. Forward-only.

-- A command's caller reason (for example "inventory" or "deployment:<id>"), opaque to the engine. It is stored with the
-- command and echoed on its result, so a consumer does not need a second table to know why the command was sent.
ALTER TABLE commands ADD COLUMN correlation_id text NOT NULL DEFAULT '';

-- Dynamic groups: an enrollment whose facts (or group memberships) changed is looked at again so the groups its rules
-- match follow. One row per enrollment, claimed by one instance and deleted by the batch that handled it; a claim that is
-- not finished expires and is taken by another.
CREATE TABLE group_recompute (
    enrollment_id text PRIMARY KEY REFERENCES enrollments (id) ON DELETE CASCADE,
    queued_at     timestamptz NOT NULL DEFAULT now(),
    claimed_until timestamptz
);
CREATE INDEX group_recompute_due ON group_recompute (queued_at) WHERE claimed_until IS NULL;

-- Inventory freshness: when a device's inventory was last asked for and last answered, and when it is due again. The
-- engine sends the inventory commands for a device whose next_due_at has passed, and not while one is still pending; an
-- answer moves next_due_at on. A device with no row is due.
CREATE TABLE inventory_state (
    enrollment_id    text PRIMARY KEY REFERENCES enrollments (id) ON DELETE CASCADE,
    last_queued_at   timestamptz,
    last_answered_at timestamptz,
    next_due_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX inventory_state_due ON inventory_state (next_due_at);
