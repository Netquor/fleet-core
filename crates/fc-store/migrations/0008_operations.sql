-- Operations: workflows, the vault, Apps and Books. (Typed commands need no table of their own: a command is a row of
-- `commands` and one `command_queue` row per enrollment, as before.)

-- ---------------------------------------------------------------------------------------------------------------
-- Workflows: an ordered list of command steps for one device, advanced by the answers and by time.
-- ---------------------------------------------------------------------------------------------------------------
CREATE TABLE workflows (
    id            text PRIMARY KEY,                    -- a UUID as text; it is in the step's command UUID
    kind          text NOT NULL,                       -- fc_domain::workflow: a built-in name or custom:<name>
    enrollment_id text NOT NULL REFERENCES enrollments (id) ON DELETE CASCADE,
    state         text NOT NULL DEFAULT 'running',     -- running | succeeded | failed | timed_out | canceled
    steps         jsonb NOT NULL,                      -- [fc_domain::workflow::StepSpec]; no secret in it, only placeholders
    step          integer NOT NULL DEFAULT 0,          -- the current step; steps.length once it has ended
    phase         text NOT NULL DEFAULT 'ready',       -- ready | sent | answered (fc_domain::workflow::Phase)
    step_uuid     text,                                -- the command of the current step, once sent
    answer        text,                                -- acknowledged | failed, once answered
    deadline_at   timestamptz,                         -- when the current step times out (set when it is sent)
    due_at        timestamptz NOT NULL DEFAULT now(),  -- when a worker next needs to look: now, or the deadline
    outcomes      jsonb NOT NULL DEFAULT '[]',         -- [{step, name, result, at, detail}] of the steps that ended
    sealed        bytea,                               -- sealed JSON object of the secrets the steps hold by name
    rev           bigint NOT NULL DEFAULT 0,           -- bumped by every change, so a worker's write finds a newer answer
    holder        text,
    lease_until   timestamptz,
    requested_by  text NOT NULL DEFAULT '',
    error         text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    finished_at   timestamptz
);
-- What a worker takes: running workflows that are due and not held. Small, because finished ones leave it.
CREATE INDEX workflows_due ON workflows (due_at) WHERE state = 'running';
-- One workflow of a kind runs on a device at a time (a second FileVault rotation would fight the first).
CREATE UNIQUE INDEX workflows_one_running ON workflows (enrollment_id, kind) WHERE state = 'running';
-- The answer to a workflow's command finds its workflow.
CREATE INDEX workflows_by_step ON workflows (enrollment_id, step_uuid) WHERE state = 'running';
CREATE INDEX workflows_by_enrollment ON workflows (enrollment_id, created_at DESC);

-- ---------------------------------------------------------------------------------------------------------------
-- The vault. Keyed by the device id, with no foreign key: the secret outlives the enrollment (a Mac that was unenrolled is
-- still encrypted, and its recovery key is still needed).
-- ---------------------------------------------------------------------------------------------------------------
-- One row per (device, kind): the last version number given, so concurrent writers take turns on a row lock.
CREATE TABLE vault_heads (
    device  text NOT NULL,
    kind    text NOT NULL,                            -- fc_domain::vault::SecretKind
    version integer NOT NULL DEFAULT 0,
    PRIMARY KEY (device, kind)
);

CREATE TABLE vault_secrets (
    device     text NOT NULL,
    kind       text NOT NULL,
    version    integer NOT NULL,
    state      text NOT NULL,                         -- current | superseded | unconfirmed
    sealed     bytea NOT NULL,                        -- the value, sealed with the master key
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by text NOT NULL DEFAULT '',
    source     text NOT NULL DEFAULT '',              -- the workflow that filed it, or api
    PRIMARY KEY (device, kind, version)
);
-- "The current secret of this device and kind" is one row.
CREATE UNIQUE INDEX vault_secrets_current ON vault_secrets (device, kind) WHERE state = 'current';

-- Who looked at what, and why. Written in the transaction that reveals, before the value is read: no record, no secret.
CREATE TABLE vault_audit (
    seq     bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    device  text NOT NULL,
    kind    text NOT NULL,
    version integer,
    action  text NOT NULL,                            -- stored | revealed | deleted
    who     text NOT NULL,
    reason  text NOT NULL DEFAULT '',
    at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX vault_audit_by_device ON vault_audit (device, seq DESC);

-- ---------------------------------------------------------------------------------------------------------------
-- Apps and Books
-- ---------------------------------------------------------------------------------------------------------------
CREATE TABLE vpp_tokens (
    id                 text PRIMARY KEY,
    name               text NOT NULL UNIQUE,
    token_sealed       bytea NOT NULL,                -- the service token as downloaded, sealed
    org_name           text NOT NULL DEFAULT '',
    location_name      text NOT NULL DEFAULT '',
    country            text NOT NULL DEFAULT '',
    expires_at         timestamptz,
    max_batch          integer NOT NULL DEFAULT 1000, -- Apple's maxBatchAssociateSize for the location
    sync_state         text NOT NULL DEFAULT 'never', -- never | ok | token_rejected | unavailable | error
    sync_message       text NOT NULL DEFAULT '',
    sync_requested_at  timestamptz,
    sync_started_at    timestamptz,
    synced_at          timestamptz,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE vpp_assets (
    token_id            text NOT NULL REFERENCES vpp_tokens (id) ON DELETE CASCADE,
    adam_id             text NOT NULL,
    pricing_param       text NOT NULL DEFAULT 'STDQ',
    product_type        text NOT NULL DEFAULT '',
    device_assignable   boolean NOT NULL DEFAULT false,
    revocable           boolean NOT NULL DEFAULT false,
    supported_platforms text[] NOT NULL DEFAULT '{}',
    total               bigint NOT NULL DEFAULT 0,
    assigned            bigint NOT NULL DEFAULT 0,
    retired             bigint NOT NULL DEFAULT 0,
    available           bigint NOT NULL DEFAULT 0,
    seen_at             timestamptz NOT NULL DEFAULT now(), -- the sync that last listed it; older ones are gone from Apple
    PRIMARY KEY (token_id, adam_id)
);

-- One row per license wanted: what we want (desired), where Apple stands (state), and the event of the call in flight.
CREATE TABLE vpp_assignments (
    token_id        text NOT NULL REFERENCES vpp_tokens (id) ON DELETE CASCADE,
    adam_id         text NOT NULL,
    serial_number   text NOT NULL,
    desired         text NOT NULL,                    -- assigned | revoked (fc_domain::vpp::Want)
    state           text NOT NULL DEFAULT 'requested', -- requested | pending | assigned | revoked | failed
    event_id        text,
    error           text NOT NULL DEFAULT '',
    attempts        integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    claimed_until   timestamptz,
    requested_by   text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (token_id, adam_id, serial_number)
);
-- The license worker takes rows that are not in step: a small index, because settled rows leave it.
CREATE INDEX vpp_assignments_work ON vpp_assignments (next_attempt_at) WHERE state <> desired;
CREATE INDEX vpp_assignments_events ON vpp_assignments (token_id, event_id) WHERE state = 'pending';
-- "Which apps does this device hold": what the reconciler asks for every device it looks at.
CREATE INDEX vpp_assignments_by_serial ON vpp_assignments (serial_number) WHERE state = 'assigned';
