-- The certificate authority, enrollment links (codes), SCEP challenges and the certificates the authority issued.

-- The one certificate authority of this instance. `id = 1` is the whole key: a second insert cannot succeed, so
-- however many instances start together exactly one authority exists. The key is sealed with the master key.
CREATE TABLE authority (
    id         smallint PRIMARY KEY CHECK (id = 1),
    cert_der   bytea NOT NULL,
    key_sealed bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by text NOT NULL DEFAULT ''
);

-- An enrollment code. Only a hash of the code is stored; the code itself is shown once, when it is minted.
-- `id` is a UUID version 7 as text, so it sorts in the order links were minted.
CREATE TABLE enrollment_links (
    id         text PRIMARY KEY,
    code_hash  bytea NOT NULL UNIQUE,
    mode       jsonb NOT NULL,                 -- fc_domain::EnrollmentMode
    params     jsonb NOT NULL DEFAULT '{}',    -- string to string, carried into the profile's URLs
    max_uses   integer NOT NULL CHECK (max_uses >= 1),
    uses       integer NOT NULL DEFAULT 0,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    revoked_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by text NOT NULL DEFAULT '',
    note       text NOT NULL DEFAULT ''
);
CREATE INDEX enrollment_links_expiry ON enrollment_links (expires_at);

-- A one-use SCEP challenge. Only its hash is stored. A row exists until it is used (deleted by the use), revoked
-- with its link, or pruned after it expires. `link_id` is null for an open enrollment.
CREATE TABLE scep_challenges (
    hash       bytea PRIMARY KEY,
    link_id    text REFERENCES enrollment_links (id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX scep_challenges_expiry ON scep_challenges (expires_at);
CREATE INDEX scep_challenges_link ON scep_challenges (link_id) WHERE link_id IS NOT NULL;

-- Every certificate the authority issued. `enrollment_id` is the device the certificate was bound to by its first
-- Authenticate (or inherited from the certificate it renewed). No foreign keys: a forgotten enrollment or a pruned
-- link does not erase the history of what was issued.
CREATE TABLE issued_certs (
    seq          bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    sha256       bytea PRIMARY KEY,
    serial       text NOT NULL UNIQUE,         -- uppercase hex
    subject      text NOT NULL,
    common_name  text NOT NULL DEFAULT '',
    not_after    timestamptz NOT NULL,
    issued_at    timestamptz NOT NULL DEFAULT now(),
    link_id      text,
    enrollment_id text,
    renewed_from text,
    revoked_at   timestamptz,
    revoked_by   text NOT NULL DEFAULT '',
    revoke_note  text NOT NULL DEFAULT ''
);
CREATE INDEX issued_certs_link ON issued_certs (link_id) WHERE link_id IS NOT NULL;
CREATE INDEX issued_certs_enrollment ON issued_certs (enrollment_id) WHERE enrollment_id IS NOT NULL;
CREATE INDEX issued_certs_revoked ON issued_certs (seq) WHERE revoked_at IS NOT NULL;
