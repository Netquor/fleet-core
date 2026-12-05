-- fleetcore on Postgres: one instance, one organization, one database. There are no tenant columns.
-- Sized for a million devices: the tables written on every device request are hash-partitioned so indexes stay
-- small and vacuum works a slice at a time; the event log is partitioned by day so retention is a DROP.

-- One row per enrollment (a device channel or a user channel).
CREATE TABLE enrollments (
    id              text PRIMARY KEY,
    kind            text NOT NULL,                 -- fc_domain::EnrollmentKind
    parent_id       text REFERENCES enrollments (id) ON DELETE CASCADE,
    enabled         boolean NOT NULL DEFAULT false, -- true between the first TokenUpdate and CheckOut
    serial_number   text,
    model           text,
    os_version      text,
    device_name     text,
    topic           text,
    push_token      bytea,
    push_magic      text,
    push_invalid    boolean NOT NULL DEFAULT false, -- APNs refused the token; cleared by the next TokenUpdate
    unlock_token    bytea,                          -- sealed
    bootstrap_token bytea,                          -- sealed
    token_update_tally integer NOT NULL DEFAULT 0,
    authenticate_at timestamptz,
    last_seen_at    timestamptz,                    -- written in batches, not on every request
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX enrollments_parent ON enrollments (parent_id) WHERE parent_id IS NOT NULL;
CREATE INDEX enrollments_serial ON enrollments (serial_number) WHERE serial_number IS NOT NULL;

-- Which certificate an enrollment authenticated with: a request is accepted only from the certificate on record.
CREATE TABLE cert_auth (
    enrollment_id text NOT NULL REFERENCES enrollments (id) ON DELETE CASCADE,
    cert_sha256   bytea NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (enrollment_id, cert_sha256)
);
CREATE INDEX cert_auth_hash ON cert_auth (cert_sha256);

-- A command, stored once however many enrollments it is queued for.
CREATE TABLE commands (
    uuid         text PRIMARY KEY,
    request_type text NOT NULL,
    payload      bytea NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);

-- One command for one enrollment. `seq` orders the queue. Pending rows are the hot set and have their own index.
CREATE TABLE command_queue (
    enrollment_id text NOT NULL,
    seq           bigint GENERATED ALWAYS AS IDENTITY,
    command_uuid  text NOT NULL,
    state         text NOT NULL DEFAULT 'queued',   -- fc_domain::QueueState
    result        bytea,                            -- the device's report plist
    queued_at     timestamptz NOT NULL DEFAULT now(),
    sent_at       timestamptz,                      -- last time it was handed to the device
    answered_at   timestamptz,
    PRIMARY KEY (enrollment_id, command_uuid)
) PARTITION BY HASH (enrollment_id);

DO $$
BEGIN
    FOR i IN 0..63 LOOP
        EXECUTE format('CREATE TABLE command_queue_p%s PARTITION OF command_queue FOR VALUES WITH (MODULUS 64, REMAINDER %s)', lpad(i::text, 2, '0'), i);
    END LOOP;
END $$;

CREATE INDEX command_queue_pending ON command_queue (enrollment_id, seq) WHERE state IN ('queued', 'not_now');
CREATE INDEX command_queue_by_command ON command_queue (command_uuid);
CREATE INDEX command_queue_history ON command_queue (enrollment_id, seq DESC);

-- The event log (outbox). Written in the same transaction as the change it reports.
-- A consumer reads one shard in (txid, seq) order and only rows whose txid is below the oldest transaction still
-- running, so a transaction that commits late can never slip in behind a cursor that has already moved past it.
CREATE TABLE events (
    seq           bigint GENERATED ALWAYS AS IDENTITY,
    txid          xid8 NOT NULL DEFAULT pg_current_xact_id(),
    shard         smallint NOT NULL,                -- fc_domain::event::shard_of
    kind          text NOT NULL,                    -- fc_domain::EventKind
    enrollment_id text NOT NULL,
    payload       jsonb NOT NULL DEFAULT '{}',
    raw           bytea,
    at            timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (at, seq)
) PARTITION BY RANGE (at);
CREATE INDEX events_feed ON events (shard, txid, seq);

-- Day partitions are made ahead of time and dropped after the retention period by fc-store's housekeeping.
CREATE TABLE events_default PARTITION OF events DEFAULT;

-- Where each named consumer has got to, per shard. A consumer may instead keep its cursor itself (Fleet does,
-- in its own database, in the transaction that handles the events).
CREATE TABLE event_cursors (
    consumer   text NOT NULL,
    shard      smallint NOT NULL,
    txid       xid8 NOT NULL,
    seq        bigint NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (consumer, shard)
);

-- Wake-ups waiting to be sent. Any instance claims a batch with FOR UPDATE SKIP LOCKED, so instances share the
-- work without a leader and a crashed instance's rows are simply claimed again.
CREATE TABLE push_queue (
    enrollment_id text PRIMARY KEY,
    not_before    timestamptz NOT NULL DEFAULT now(),
    attempts      integer NOT NULL DEFAULT 0,
    queued_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX push_queue_due ON push_queue (not_before);

-- The APNs certificate for a topic. The key is sealed.
CREATE TABLE push_certs (
    topic      text PRIMARY KEY,
    cert_pem   text NOT NULL,
    key_sealed bytea NOT NULL,
    not_after  timestamptz NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Named leases for the few jobs that must run in one place at a time (partition housekeeping, Apple syncs).
CREATE TABLE leases (
    name       text PRIMARY KEY,
    holder     text NOT NULL,
    expires_at timestamptz NOT NULL
);

-- Idempotency keys of management calls, so a retried call does not queue a command twice.
CREATE TABLE idempotency (
    key        text PRIMARY KEY,
    response   jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
