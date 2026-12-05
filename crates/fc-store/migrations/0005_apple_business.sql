-- Apple Business (Automated Device Enrollment): server tokens, the devices Apple lists for them, and the enrollment
-- profiles assigned to those devices. One instance may hold several tokens (one per Apple Business "MDM server").

-- A server token. A row starts as a key pair (`token_sealed` null) whose certificate the operator uploads to Apple
-- Business; the encrypted token Apple then offers for download is decrypted with that key and stored sealed.
CREATE TABLE ade_tokens (
    id                  text PRIMARY KEY,                 -- UUID version 7 as text
    name                text NOT NULL UNIQUE,
    cert_der            bytea NOT NULL,                   -- the public certificate uploaded to Apple Business
    key_sealed          bytea NOT NULL,                   -- its private key, sealed with the master key
    next_cert_der       bytea,                            -- a replacement key pair, until a token encrypted to it arrives
    next_key_sealed     bytea,
    token_sealed        bytea,                            -- the decrypted server token, sealed
    token_version       bigint NOT NULL DEFAULT 0,        -- grows whenever the token changes, so clients are rebuilt
    token_expires_at    timestamptz,
    account             jsonb NOT NULL DEFAULT '{}',      -- organization and server details from Apple's account call
    account_checked_at  timestamptz,
    default_profile_id  text,                             -- assigned to newly synced devices when auto_assign is true
    auto_assign         boolean NOT NULL DEFAULT false,
    cursor              text,                             -- Apple's cursor; stored with the devices it covers
    epoch               bigint NOT NULL DEFAULT 0,        -- grows when a full list is fetched again (see ade_devices.epoch)
    sweep_pending       boolean NOT NULL DEFAULT false,   -- a full fetch is under way whose end removes devices it did not list
    sync_state          text NOT NULL DEFAULT 'never',    -- fc_domain::ade::SyncState
    sync_message        text NOT NULL DEFAULT '',
    last_sync_started_at timestamptz,
    last_sync_at        timestamptz,                      -- the last run that ended, well or not
    last_sync_ok_at     timestamptz,
    last_sync_changes   bigint NOT NULL DEFAULT 0,        -- devices written by the last successful run
    sync_requested_at   timestamptz,                      -- "sync now"
    expiry_notified_at  timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now(),
    created_by          text NOT NULL DEFAULT '',
    updated_at          timestamptz NOT NULL DEFAULT now()
);

-- An enrollment profile: the settings Apple's "Define a Profile" call takes. Apple has no call to change or delete a
-- profile, so changing one means defining a new one (a new `apple_uuid`) and assigning it again.
CREATE TABLE ade_profiles (
    id                  text PRIMARY KEY,                 -- UUID version 7; it is in the URL the device is sent to
    token_id            text NOT NULL REFERENCES ade_tokens (id) ON DELETE CASCADE,
    name                text NOT NULL,
    settings            jsonb NOT NULL,                   -- fc_domain::ade::AdeProfileSettings
    apple_uuid          text,
    define_state        text NOT NULL DEFAULT 'pending',  -- fc_domain::ade::DefineState
    define_attempts     integer NOT NULL DEFAULT 0,
    define_attempted_at timestamptz,
    define_message      text NOT NULL DEFAULT '',
    created_at          timestamptz NOT NULL DEFAULT now(),
    created_by          text NOT NULL DEFAULT '',
    updated_at          timestamptz NOT NULL DEFAULT now(),
    UNIQUE (token_id, name)
);

-- The devices Apple Business lists for a token. `serial` sorts bytewise (collation "C") so a serial prefix is a range.
CREATE TABLE ade_devices (
    token_id             text NOT NULL REFERENCES ade_tokens (id) ON DELETE CASCADE,
    serial               text COLLATE "C" NOT NULL,
    model                text,
    description          text,
    color                text,
    asset_tag            text,
    device_family        text,
    os                   text,
    profile_status       text,                            -- empty | assigned | pushed | removed (Apple's word)
    profile_uuid         text,                            -- Apple's uuid of the profile on the device
    profile_assigned_at  timestamptz,
    profile_pushed_at    timestamptz,
    device_assigned_at   timestamptz,
    device_assigned_by   text,
    op_type              text,                            -- added | modified | deleted; null after a fetch
    op_date              timestamptz,
    epoch                bigint NOT NULL DEFAULT 0,       -- the token's epoch when this row was last delivered
    -- What fleetcore wants and what happened when it asked Apple. `desired_profile_id` is an ade_profiles id.
    desired_profile_id   text,
    assign_state         text NOT NULL DEFAULT '',        -- '' | pending | success | throttled | failed | not_accessible | removed
    assign_message       text NOT NULL DEFAULT '',
    assign_at            timestamptz,
    assign_retry_at      timestamptz,
    first_seen_at        timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (token_id, serial)
);
CREATE INDEX ade_devices_serial ON ade_devices (serial);
CREATE INDEX ade_devices_status ON ade_devices (token_id, profile_status, serial);
-- What the assignment pass looks for: a small set however many devices there are.
CREATE INDEX ade_devices_to_assign ON ade_devices (token_id, serial) WHERE assign_state IN ('pending', 'throttled');

-- A challenge made for an Automated Device Enrollment profile carries what the profile's URLs carry (the token, the
-- profile and the serial number), so the certificate it buys can say where it came from.
ALTER TABLE scep_challenges ADD COLUMN params jsonb NOT NULL DEFAULT '{}';
