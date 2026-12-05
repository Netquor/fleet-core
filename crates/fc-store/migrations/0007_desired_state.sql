-- Desired state: groups, blueprints, assignments, what each device should have (precomputed), what it reported, the
-- reconciler's work, and the catalogs (Apple's schemas, operating-system releases, applicability overrides).
-- Nothing here is written on the device request path except `device_status` (a status report) and nothing is read on it
-- that is not one indexed lookup.

-- What the desired-state rules know about a device channel besides what Authenticate stored.
ALTER TABLE enrollments ADD COLUMN platform text;     -- fc_domain::Platform, from the model identifier or told by a product
ALTER TABLE enrollments ADD COLUMN os_num bigint;     -- fc_domain::platform::version_num of os_version
ALTER TABLE enrollments ADD COLUMN supervised boolean; -- null until known

-- A change of any input of the rules gets a new number, so a slow reconcile can never overwrite a newer one.
CREATE SEQUENCE desired_epoch;

CREATE TABLE groups (
    id           text PRIMARY KEY,                 -- UUID version 7 as text
    name         text NOT NULL UNIQUE,
    description  text NOT NULL DEFAULT '',
    kind         text NOT NULL DEFAULT 'static',   -- fc_domain::group::GroupKind
    external_ref text NOT NULL DEFAULT '',         -- a computed group's name in the product that computes it
    member_count bigint NOT NULL DEFAULT 0,        -- kept exact by the triggers below, whatever deletes a member
    created_at   timestamptz NOT NULL DEFAULT now(),
    created_by   text NOT NULL DEFAULT '',
    updated_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE group_members (
    group_id      text NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    enrollment_id text NOT NULL REFERENCES enrollments (id) ON DELETE CASCADE,
    added_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, enrollment_id)
);
-- "Which groups is this device in": what the reconciler asks for every device it looks at.
CREATE INDEX group_members_by_enrollment ON group_members (enrollment_id, group_id);

-- One statement over a thousand members is one update of the group row, not a thousand.
CREATE FUNCTION group_members_added() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE groups g SET member_count = g.member_count + c.n, updated_at = now()
    FROM (SELECT group_id, count(*) AS n FROM new_rows GROUP BY group_id) c WHERE g.id = c.group_id;
    RETURN NULL;
END $$;
CREATE FUNCTION group_members_removed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE groups g SET member_count = g.member_count - c.n, updated_at = now()
    FROM (SELECT group_id, count(*) AS n FROM old_rows GROUP BY group_id) c WHERE g.id = c.group_id;
    RETURN NULL;
END $$;
CREATE TRIGGER group_members_after_insert AFTER INSERT ON group_members REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION group_members_added();
CREATE TRIGGER group_members_after_delete AFTER DELETE ON group_members REFERENCING OLD TABLE AS old_rows
    FOR EACH STATEMENT EXECUTE FUNCTION group_members_removed();

CREATE TABLE blueprints (
    id            text PRIMARY KEY,                -- UUID version 7 as text; it is in declaration identifiers
    name          text NOT NULL UNIQUE,
    description   text NOT NULL DEFAULT '',
    enabled       boolean NOT NULL DEFAULT true,
    priority      integer NOT NULL DEFAULT 0,
    revision      bigint NOT NULL DEFAULT 1,
    items         jsonb NOT NULL DEFAULT '[]',     -- [fc_domain::blueprint::Item]
    status_items  jsonb NOT NULL DEFAULT '[]',
    keep_on_leave boolean NOT NULL DEFAULT false,
    rollout_at    timestamptz NOT NULL DEFAULT now(), -- when the items last changed
    created_at    timestamptz NOT NULL DEFAULT now(),
    created_by    text NOT NULL DEFAULT '',
    updated_at    timestamptz NOT NULL DEFAULT now(),
    updated_by    text NOT NULL DEFAULT ''
);

-- A blueprint goes to a group (every member) or to one enrollment.
CREATE TABLE assignments (
    blueprint_id text NOT NULL REFERENCES blueprints (id) ON DELETE CASCADE,
    target_kind  text NOT NULL CHECK (target_kind IN ('group', 'enrollment')),
    target_id    text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    created_by   text NOT NULL DEFAULT '',
    PRIMARY KEY (blueprint_id, target_kind, target_id)
);
CREATE INDEX assignments_by_target ON assignments (target_kind, target_id, blueprint_id);

-- What each device channel should have, computed by the reconciler. The device endpoints read this row and nothing
-- else: `token` and `token_at` answer `tokens`, `manifest` answers `declaration-items`, and a manifest entry's token
-- names the body in `declaration_bodies`.
CREATE TABLE device_state (
    enrollment_id text PRIMARY KEY REFERENCES enrollments (id) ON DELETE CASCADE,
    token         text NOT NULL,                   -- the DeclarationsToken
    token_at      timestamptz NOT NULL DEFAULT now(), -- when it last changed
    manifest      jsonb NOT NULL DEFAULT '[]',     -- [fc_domain::ddm::ManifestItem]
    items         jsonb NOT NULL DEFAULT '[]',     -- [fc_domain::desired::ItemOutcome]: what became of each item
    applied       jsonb NOT NULL DEFAULT '{}',     -- fc_domain::desired::Applied: classic commands sent for the device
    blueprints    jsonb NOT NULL DEFAULT '[]',     -- ids of the blueprints in force
    epoch         bigint NOT NULL DEFAULT 0,       -- the generation of the inputs it was computed from
    updated_at    timestamptz NOT NULL DEFAULT now()
);

-- Declarations are stored once however many devices have them, under their server token (a hash of the content).
-- `body` is what the device receives: Type, Identifier, ServerToken, Payload.
CREATE TABLE declaration_bodies (
    token      text PRIMARY KEY,
    kind       text NOT NULL,
    ty         text NOT NULL,
    identifier text NOT NULL,
    body       jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX declaration_bodies_age ON declaration_bodies (created_at);

-- The latest status report of each device: the whole of it as documents, the fields that are filtered on as columns.
CREATE TABLE device_status (
    enrollment_id      text PRIMARY KEY REFERENCES enrollments (id) ON DELETE CASCADE,
    reported_at        timestamptz NOT NULL DEFAULT now(),
    reports            bigint NOT NULL DEFAULT 0,
    declarations       jsonb NOT NULL DEFAULT '{}', -- identifier -> fc_domain::ddm::DeclarationStatus
    items              jsonb NOT NULL DEFAULT '{}', -- status item name -> its latest value
    errors             jsonb NOT NULL DEFAULT '[]',
    installed_profiles jsonb,                       -- PayloadIdentifiers, when a ProfileList answer is known
    installed_at       timestamptz,
    os_version         text,
    model              text,
    serial_number      text,
    update_state       text                         -- softwareupdate.install-state
);
CREATE INDEX device_status_update_state ON device_status (update_state) WHERE update_state IS NOT NULL;

-- The reconciler's work. A job names what changed (groups, a blueprint's directly assigned enrollments, everything) and
-- is expanded in batches by keyset, so it holds no list of devices and can resume from `cursor` after a crash. It is
-- run under a lease: `holder` and `lease_until`, renewed by every batch's transaction.
CREATE TABLE reconcile_jobs (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    reason       text NOT NULL,
    requested_by text NOT NULL DEFAULT '',
    targets      jsonb NOT NULL,                  -- [fc_app::desired::Target]
    retry_failed boolean NOT NULL DEFAULT false,
    epoch        bigint NOT NULL,
    state        text NOT NULL DEFAULT 'queued',  -- queued | running | done | failed
    target_index integer NOT NULL DEFAULT 0,
    cursor       text NOT NULL DEFAULT '',
    estimate     bigint,                          -- devices it expects to look at, when known
    processed    bigint NOT NULL DEFAULT 0,
    changed      bigint NOT NULL DEFAULT 0,
    commands     bigint NOT NULL DEFAULT 0,
    batches      bigint NOT NULL DEFAULT 0,
    holder       text,
    lease_until  timestamptz,
    error        text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    started_at   timestamptz,
    finished_at  timestamptz
);
CREATE INDEX reconcile_jobs_open ON reconcile_jobs (id) WHERE state IN ('queued', 'running');

-- Individual enrollments to look at again (a membership changed, a device reported a new OS version). Instances claim
-- them with FOR UPDATE SKIP LOCKED; a claim that is not finished expires and another instance takes it.
CREATE TABLE reconcile_dirty (
    enrollment_id text PRIMARY KEY,
    epoch         bigint NOT NULL,
    queued_at     timestamptz NOT NULL DEFAULT now(),
    claimed_until timestamptz
);
CREATE INDEX reconcile_dirty_due ON reconcile_dirty (queued_at);

-- Per blueprint, how many devices are in each state, as of the last roll-up (see fc-app, `compliance_round`).
CREATE TABLE compliance_counts (
    blueprint_id text NOT NULL,
    state        text NOT NULL,
    n            bigint NOT NULL,
    PRIMARY KEY (blueprint_id, state)
);
CREATE TABLE compliance_rollup (
    id             integer PRIMARY KEY CHECK (id = 1),
    as_of          timestamptz,                    -- when the last complete roll-up finished
    scanned        bigint NOT NULL DEFAULT 0,      -- device channels it looked at
    duration_ms    bigint NOT NULL DEFAULT 0,
    run_started_at timestamptz,                    -- the roll-up in progress, if any
    run_cursor     text NOT NULL DEFAULT '',
    run_scanned    bigint NOT NULL DEFAULT 0,
    run_counts     jsonb NOT NULL DEFAULT '{}',
    requested_at   timestamptz
);
INSERT INTO compliance_rollup (id) VALUES (1);

-- Catalogs. Every instance loads them at start and when they change; one instance fetches.
CREATE TABLE schema_sets (
    id         integer PRIMARY KEY CHECK (id = 1),
    ref        text NOT NULL,
    fetched_at timestamptz NOT NULL,
    doc        jsonb NOT NULL
);
CREATE TABLE os_releases (
    platform   text NOT NULL,
    version    text NOT NULL,
    release    jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (platform, version)
);
CREATE TABLE applicability_overrides (
    id         text PRIMARY KEY,
    match      text NOT NULL,
    platforms  jsonb NOT NULL,
    note       text NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by text NOT NULL DEFAULT ''
);
-- Small facts about the catalogs: when each was last checked and what went wrong, what GDMF offers, a version that
-- other instances compare with the one they hold.
CREATE TABLE catalog_meta (
    key        text PRIMARY KEY,
    value      jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
