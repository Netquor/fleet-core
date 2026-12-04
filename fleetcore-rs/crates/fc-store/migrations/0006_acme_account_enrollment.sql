-- ACME with device attestation, and account-driven enrollment (User Enrollment and account-driven device enrollment).

-- Which way a device gets its identity certificate, where the choice is made for one link or one Apple Business profile.
-- Null: the `enroll.identity_source` setting decides.
ALTER TABLE enrollment_links ADD COLUMN identity_source text;
ALTER TABLE ade_profiles ADD COLUMN identity_source text;

-- How a certificate came to be, and how the enrollment it serves came in.
--   issued_via  'scep' or 'acme'
--   attested    what Apple's attestation vouched for (serial number, UDID, versions); null: not attested
--   origin      {"source": "link" | "open" | "ade" | "account", ...}: which link, Apple Business profile or grant
ALTER TABLE issued_certs ADD COLUMN issued_via text NOT NULL DEFAULT 'scep';
ALTER TABLE issued_certs ADD COLUMN attested jsonb;
ALTER TABLE issued_certs ADD COLUMN origin jsonb NOT NULL DEFAULT '{}';

-- A SCEP challenge made for an account-driven enrollment says where it came from, as a link's challenge does by its link.
ALTER TABLE scep_challenges ADD COLUMN origin jsonb NOT NULL DEFAULT '{}';

-- The one-use grant an ACME order is opened with: the profile's ClientIdentifier. Like a SCEP challenge it is kept only as a
-- hash, is spent by being used (DELETE ... RETURNING, inside the transaction that opens the order) and is removed with its
-- link. `expected` is what the device must turn out to be (an Apple Business device's serial number).
CREATE TABLE acme_grants (
    hash       bytea PRIMARY KEY,
    link_id    text REFERENCES enrollment_links (id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    mode       text NOT NULL DEFAULT 'device',         -- 'device' | 'user_enrollment'
    params     jsonb NOT NULL DEFAULT '{}',
    origin     jsonb NOT NULL DEFAULT '{}',
    expected   jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX acme_grants_expiry ON acme_grants (expires_at);
CREATE INDEX acme_grants_link ON acme_grants (link_id) WHERE link_id IS NOT NULL;

-- ACME accounts: one per device key, named by the key's RFC 7638 thumbprint. Made by anyone who can reach the server, so
-- they are cheap (one small row) and pruned when they have no orders.
CREATE TABLE acme_accounts (
    id         text PRIMARY KEY,
    jwk        text NOT NULL,                          -- the key, canonical JSON
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX acme_accounts_created ON acme_accounts (created_at);

-- Nonces that were used. A nonce is issued with no row (it is the authenticated encryption of a random id and an expiry
-- under the master key), so issuing costs no write; using one inserts its id, and the primary key is what refuses a second
-- use, on any instance. A row is useless once the nonce has expired and is pruned then.
CREATE TABLE acme_nonces (
    id         bytea PRIMARY KEY,
    expires_at timestamptz NOT NULL
);
CREATE INDEX acme_nonces_expiry ON acme_nonces (expires_at);

-- An order, with its one authorization and one challenge (there is one identifier, the grant).
CREATE TABLE acme_orders (
    id               text PRIMARY KEY,
    account_id       text NOT NULL,
    identifier       text NOT NULL,                    -- what the device sent as its identifier: the grant, now spent
    identifier_hash  bytea NOT NULL,
    status           text NOT NULL,                    -- fc_domain::acme::OrderStatus
    policy           text NOT NULL,                    -- fc_domain::acme::AttestationPolicy, as it was when the order was opened
    mode             text NOT NULL DEFAULT 'device',
    token            text NOT NULL,                    -- the device-attest-01 challenge token
    link_id          text,
    params           jsonb NOT NULL DEFAULT '{}',
    origin           jsonb NOT NULL DEFAULT '{}',
    expected         jsonb NOT NULL DEFAULT '{}',
    attestation      text NOT NULL DEFAULT 'none',     -- 'none' | 'verified' | 'absent' | 'refused'
    attested         jsonb,
    attested_key     bytea,                            -- the attested key (DER SubjectPublicKeyInfo)
    error            text NOT NULL DEFAULT '',
    cert_sha256      bytea,
    cert_der         bytea,                            -- what GET certificate returns; kept until the order is pruned
    created_at       timestamptz NOT NULL DEFAULT now(),
    expires_at       timestamptz NOT NULL,
    done_at          timestamptz                       -- when it became valid or invalid
);
-- A device that repeats new-order (its answer was lost) gets its order back instead of spending a second grant.
CREATE UNIQUE INDEX acme_orders_identifier ON acme_orders (account_id, identifier_hash);
CREATE INDEX acme_orders_expiry ON acme_orders (expires_at);
CREATE INDEX acme_orders_done ON acme_orders (done_at) WHERE done_at IS NOT NULL;

-- A person's right to enroll through account sign-in. The product that authenticated the person mints it (with the person's
-- Managed Apple Account); the browser hands it back to fleetcore, which exchanges it once for the access token the device
-- keeps. Both are kept only as hashes.
CREATE TABLE account_grants (
    id               text PRIMARY KEY,                 -- UUID version 7 as text
    grant_hash       bytea NOT NULL UNIQUE,
    token_hash       bytea UNIQUE,                     -- set when the grant is redeemed
    user_identifier  text NOT NULL,                    -- what the person typed at sign-in (user@domain)
    managed_apple_id text NOT NULL,
    mode             text NOT NULL,                    -- 'byod' | 'adde'
    identity_source  text,
    params           jsonb NOT NULL DEFAULT '{}',
    note             text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    created_by       text NOT NULL DEFAULT '',
    expires_at       timestamptz NOT NULL,             -- the grant must be redeemed before this
    redeemed_at      timestamptz,
    token_expires_at timestamptz,
    profile_uses     integer NOT NULL DEFAULT 0,
    revoked_at       timestamptz,
    revoked_by       text NOT NULL DEFAULT ''
);
CREATE INDEX account_grants_user ON account_grants (user_identifier, id);
CREATE INDEX account_grants_expiry ON account_grants (expires_at);
