-- Settings live in the database and are changed through the management API, never through environment files.
-- Only what the process needs before it can reach the database (the database URL, the master key, the listen
-- address, the first API key) stays in the environment. A key that is absent here has its built-in default.
CREATE TABLE settings (
    key        text PRIMARY KEY,
    value      jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by text NOT NULL DEFAULT ''
);

-- A device asked for something the certificate rules refuse (its certificate already serves another device, or
-- it is enrolled with no certificate on record). The request is kept here so a person can approve or deny it,
-- one at a time or many at once. An approval is used by the device's next attempt.
CREATE TABLE cert_exceptions (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    enrollment_id text NOT NULL,
    cert_sha256   bytea NOT NULL,
    cert_subject  text NOT NULL DEFAULT '',
    reason        text NOT NULL,                  -- 'certificate_in_use' | 'no_certificate_on_record'
    conflicts     text[] NOT NULL DEFAULT '{}',   -- the enrollments the certificate already serves
    state         text NOT NULL DEFAULT 'pending', -- 'pending' | 'approved' | 'denied'
    attempts      integer NOT NULL DEFAULT 1,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    decided_at    timestamptz,
    decided_by    text NOT NULL DEFAULT '',
    note          text NOT NULL DEFAULT '',
    UNIQUE (enrollment_id, cert_sha256)
);
CREATE INDEX cert_exceptions_state ON cert_exceptions (state, id);
