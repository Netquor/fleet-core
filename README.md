# fleetcore

Status: all four milestones of the rewrite are built: the MDM core (1), enrollment with the certificate authority, SCEP, Apple Business, ACME device attestation and account-driven enrollment (2), desired state with groups, blueprints and declarative management (3), and operations with typed commands, workflows, the vault, Apps and Books and `migrate-from` (4). It has not been run against real Apple devices or Apple's services. The Go predecessor has been removed from the tree and is in the history at the tag `last-with-go`; `fleetcore migrate-from` moves an existing Go deployment across.

fleetcore is an Apple MDM server in one binary, on one PostgreSQL database. One instance is one organization. Every instance is the same and holds no state of its own, so one process or many behind a load balancer work the same way. See `ARCHITECTURE.md` for the design and the rules that keep it that way.

## Crates

| Crate | Role |
| --- | --- |
| `fc-domain` | Entities and rules as pure functions; no I/O |
| `fc-store` | SQL on PostgreSQL (sqlx, runtime queries) |
| `fc-app` | Use cases and ports (`Pusher`, `Clock`, `Sealer`, `Authority`, `AcmeCrypto`, `AppleBusiness`, `EscrowCrypto`, `AppsAndBooks`) |
| `fc-apple` | Apple wire formats: plists, `Mdm-Signature`, certificates |
| `fc-pki` | The certificate authority's cryptography: CA, issuing (RSA, P-256 and P-384 subject keys), SCEP, CMS, ACME's JWS and Apple's device attestation (pure functions); `ACME-NOTES.md` has the sources and what is unconfirmed |
| `fc-push` | APNs client, implements `fc-app::ports::Pusher` |
| `fc-dep` | Apple Business (Automated Device Enrollment) HTTP client; the binary adapts it to `fc-app::ports::AppleBusiness` |
| `fc-api` | Code generated from `proto/fleetcore/v1` for Rust (Connect) |
| `fc-http` | Device endpoints (axum) and the Connect management API |
| `fleetcore` | The binary; wires the crates together |

## Build and test

Builds run on the build VM, never on a laptop:

```sh
scripts/remote.sh main cargo test --workspace
```

`scripts/remote.sh <name>` copies the workspace to the build VM, creates an empty database for the run, and runs the command there. Use a different name per person or agent.

## Running on replicated PostgreSQL

fleetcore needs one TCP endpoint that always leads to the writable primary (HAProxy in front of Patroni, for example). It survives the primary being replaced: connections that died or met a read-only server are retired, a device is answered 503 with `Retry-After` while the database is away, the workers and the `LISTEN` connection start over on their own, and `/readyz` says `database is read-only` or `database unavailable` until the endpoint leads to a writable server again. No restart is needed. Event consumers must handle a `rewound` batch (see "The event stream"). The failover tests that need real clusters run with `scripts/ha-tests.sh`. See "Failover and replication" in `ARCHITECTURE.md`.

## Run with Docker Compose

The image is built from `Dockerfile` (multi-stage; the runtime image runs as a non-root user). `deploy/compose.yaml` starts PostgreSQL 16 and fleetcore.

```sh
cd deploy
cp .env.example .env
# Edit .env: replace all three values, as the comments in the file say.
docker compose run --rm fleetcore keygen    # prints a master key to paste into .env
docker compose up -d --build
curl -fsS http://127.0.0.1:9000/readyz
docker compose down        # stops the stack and keeps the data
docker compose down -v     # stops the stack and deletes the database volume
```

Push is on by default. For a local trial without an Apple push certificate, turn it off once the stack is up (wake-ups then wait in the queue and are sent when you turn it back on):

```sh
curl -sS -X POST http://127.0.0.1:9000/fleetcore.v1.SettingsService/Update \
  -H "Authorization: Bearer $FLEETCORE_API_KEY" -H "Content-Type: application/json" \
  -d '{"changes":[{"key":"push.enabled","valueJson":"false"}]}'
```

Everything else is a setting stored in the database and changed through the management API.

PostgreSQL is not published on the host. Only port 9000 is.

## Endpoints

Device endpoints (called by enrolled devices):

| Path | Purpose |
| --- | --- |
| `PUT` or `POST /mdm` | MDM check-in and command responses |
| `PUT` or `POST /checkin` | MDM check-in (Authenticate, TokenUpdate, CheckOut, DeclarativeManagement) |
| `GET /enroll?code=...` | The enrollment profile for a code (no API key; the code is the authorization). 404 for an unknown, expired, used-up or revoked code |
| `POST /enroll/ade/{profile}` | What a device in Setup Assistant posts (its machine info, signed by its Apple-issued certificate); answers the MDM enrollment profile. Every refusal is 400. See "Apple Business" below |
| `GET` or `POST /scep` | SCEP (`operation=GetCACaps`, `GetCACert`, `PKIOperation`): how a device gets its certificate |
| `/acme/...` | ACME (RFC 8555) with `device-attest-01`: `directory`, `new-nonce`, `new-account`, `new-order`, `account/{id}`, `order/{id}` (and `/finalize`), `authz/{id}`, `chall/{id}`, `cert/{id}`. Authorized by the request's JWS and the profile's one-use grant, not the API key. Errors are RFC 8555 problem documents. See "ACME and account-driven enrollment" |
| `GET /.well-known/com.apple.remotemanagement` | Service discovery for account-driven enrollment (404 unless `account.enrollment_types` offers one) |
| `GET /enroll/account/authenticate` | The device's web sign-in: redirects to the product's page (`account.login_url`), and, back with `?grant=`, answers 308 to Apple's callback scheme with the access token |
| `POST /enroll/account/byod`, `POST /enroll/account/adde` | The device asks for its enrollment profile: **401** with `WWW-Authenticate: Bearer method="apple-as-web", url="..."` until it has a good bearer token, then the profile with its Managed Apple Account in it. The only 401 a device is ever answered |
| `GET /healthz` | Liveness: the process is up |
| `GET /readyz` | Readiness: 200 when the database answers and accepts writes and the notification listener is connected; otherwise 503 with `database unavailable`, `database is read-only` (a standby, or a primary that was demoted while the endpoint still leads to it) or `notification listener not connected`. It is ready again by itself when the database is |
| `GET /metrics` | Prometheus text format. Needs the API key (Bearer or Basic) unless the setting `metrics.public` is on. See "Metrics" below |

A device whose certificate is missing, not on record or refused is answered **400, never 401**. In the MDM protocol a 401 has meaning and may make a device unenroll, so fleetcore answers 400 here. (The management API is different: a missing or wrong API key is 401 / `unauthenticated`.)

Management API: Connect, served at `/fleetcore.v1.<Service>/<Method>`, with the contract in `proto/fleetcore/v1/fleetcore.proto`. Send the API key (`FLEETCORE_API_KEY`) as the HTTP Basic password or as `Authorization: Bearer <key>`. Example, calling `SystemService/Version` on a running instance:

```sh
curl -sS -X POST http://127.0.0.1:9000/fleetcore.v1.SystemService/Version \
  -H "Authorization: Bearer $FLEETCORE_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{}'
```

## Enrolling a device

fleetcore is its own certificate authority. On first start the instance makes it (RSA **4096** bits, always: there is no setting for the size, and a stored authority with a smaller key is refused at start), which takes a few seconds, and `/readyz` is 503 until it exists. A device enrolls with a code you mint:

```sh
KEY="Authorization: Bearer $FLEETCORE_API_KEY"; JSON="Content-Type: application/json"; B=http://127.0.0.1:9000
call() { curl -fsS -X POST "$B/fleetcore.v1.$1" -H "$KEY" -H "$JSON" -H "X-Actor: alice" -d "$2"; }

# 1. Once: the push certificate (PEM certificate and key) and the address devices use.
call PushCertService/Put '{"certPem":"-----BEGIN CERTIFICATE-----\n...","keyPem":"-----BEGIN PRIVATE KEY-----\n..."}'
call SettingsService/Update '{"changes":[{"key":"server.public_url","valueJson":"\"https://mdm.example.com\""}]}'
# Optional: enroll.organization, enroll.profile_identifier (default: derived from the host), enroll.sign_profiles (true).

# 2. A code: one hour and one use unless you say otherwise, with parameters that come back on the device's events.
call EnrollmentLinkService/Mint '{"paramsJson":"{\"team\":\"ops\"}","expiresInSeconds":3600,"maxUses":1}'
#    -> {"link":{"id":"...","state":"ENROLLMENT_LINK_STATE_ACTIVE",...},"code":"<shown once>","enrollUrl":"https://mdm.example.com/enroll?code=<code>"}

#    A code with fewer than 100 uses never admits more than maxUses. A code with 100 or more counts uses without a lock
#    (so thousands of devices can enroll through one at once) and may admit a few more than maxUses when requests race:
#    fewer than the number of profile requests for that code in flight at the same moment.

# 3. The device opens the URL and installs the profile (signed by the authority). Or fetch the same profile yourself:
curl -fsS "$B/enroll?code=<code>" -o enroll.mobileconfig
call EnrollmentLinkService/Profile '{"code":"<code>"}'      # the same bytes in "profile" (counts as the use)

# 4. The device gets its certificate from /scep with the one-use challenge in the profile, then enrolls. Everything
#    it sends from then on carries ?team=ops, and its first token_update event has "url_params":{"team":"ops"}.

# What there is to manage.
call EnrollmentLinkService/List '{"state":"ENROLLMENT_LINK_STATE_ACTIVE"}'
call EnrollmentLinkService/Revoke '{"id":"<link id>"}'
call AuthorityService/Get '{}'                               # the authority's certificate (PEM) and fingerprints
call AuthorityService/ListCertificates '{"enrollmentId":"<udid>"}'    # or "linkId", "state"
call AuthorityService/RevokeCertificates '{"serial":"<serial>","note":"lost"}'   # or "enrollmentId" or "linkId"
```

By default an Authenticate is accepted only from a certificate this authority issued (`auth.require_own_certificates`, true), so a self-signed certificate cannot re-Authenticate a known device. A revoked certificate is refused on every instance within moments. With `enroll.open` true `GET /enroll` works without a code (open enrollment); leave it off unless the network is the access control. See "Enrollment" in `ARCHITECTURE.md` for how SCEP decides, what binds a certificate to a device, and how the setting works with the certificate-exception review below.

`crates/fleetcore/tests/interop/enroll.sh` does the walkthrough with `curl` and Go's reference SCEP client against the built binary (`scripts/remote.sh <name> bash crates/fleetcore/tests/interop/enroll.sh`).

## ACME and account-driven enrollment

A profile gets its identity certificate over ACME, with Apple's device attestation, when `enroll.identity_source` is `acme`, or a link (`identitySource`), an Apple Business profile or a grant says so for itself. The profile then carries an ACME payload (`ECSECPrimeRandom` 384, `HardwareBound`, `Attest` by policy) whose `ClientIdentifier` is a one-use grant. Everything about it is in `ARCHITECTURE.md` ("ACME with device attestation"); the sources, and every assumption about Apple's behavior that no device has confirmed, are in `crates/fc-pki/ACME-NOTES.md`.

```sh
# A link that enrolls over ACME whatever the default is (identitySource: "scep", "acme", or empty for the setting).
call() { curl -sS -X POST "http://127.0.0.1:9000/fleetcore.v1.$1" -H "Authorization: Bearer $FLEETCORE_API_KEY" -H "Content-Type: application/json" -d "$2"; }
call EnrollmentLinkService/Mint '{"identitySource":"acme","paramsJson":"{\"team\":\"ops\"}"}'

# How hard attestation is asked: require (the default for devices), prefer (the default for User Enrollment), off.
call SettingsService/Update '{"changes":[{"key":"acme.attestation","valueJson":"\"require\""}]}'

# How each enrollment came in: link, Apple Business or account sign-in; SCEP or ACME; attested or not; and what was attested.
call EnrollmentOriginService/Get '{"enrollmentId":"<udid>"}'
call EnrollmentOriginService/List '{"source":"ENROLLMENT_SOURCE_LINK","identityVia":"IDENTITY_VIA_ACME"}'
```

Account-driven enrollment (Apple's account sign-in: `mdm-byod`, a User Enrollment, and `mdm-adde`, an account-driven device enrollment) is off until `account.enrollment_types` says otherwise. fleetcore does not own user identity: the product authenticates the person on its own page (`account.login_url`) and mints a one-use, short-lived grant for them; the person's browser brings it back; fleetcore hands the device its access token and then its profile.

```sh
call SettingsService/Update '{"changes":[{"key":"account.enrollment_types","valueJson":"\"byod\""},{"key":"account.login_url","valueJson":"\"https://login.example.com/sign-in\""}]}'
# The device's web sign-in lands on login.example.com/sign-in?user-identifier=...&return_url=https://mdm.example.com/enroll/account/authenticate.
# The product signs the person in, mints a grant, and sends the browser to return_url?grant=<secret> (authenticateUrl has it ready):
call AccountEnrollmentService/MintGrant '{"userIdentifier":"alex@example.com","managedAppleId":"alex@appleid.example.com","mode":"ACCOUNT_ENROLLMENT_MODE_BYOD","paramsJson":"{\"dept\":\"eng\"}"}'
call AccountEnrollmentService/ListGrants '{"userIdentifier":"alex@example.com"}'
call AccountEnrollmentService/RevokeGrant '{"id":"<grant id>"}'
```

A User Enrollment may be sent only the commands and queries Apple gives the organization on a person's own device: `CommandService/Enqueue` refuses the others with `invalid_argument` naming the command, the enrollment and the reason, and queues nothing (`fc_domain::restrict`). There is no setting to turn that off.

| Setting | Default | Meaning |
| --- | --- | --- |
| `enroll.identity_source` | `scep` | `scep` or `acme`: how a profile gets the identity certificate unless a link, an Apple Business profile or a grant chooses |
| `acme.attestation` | `require` | `require`, `prefer` or `off`, for device enrollments (see the architecture notes for what each does) |
| `acme.user_enrollment_attestation` | `prefer` | The same for User Enrollment, whose attestation has no serial number or UDID |
| `acme.match` | `enforce` | Whether the attested serial number and UDID must be the order's (an Apple Business device's) and the Authenticate's |
| `acme.order_seconds`, `acme.nonce_seconds` | 3600, 600 | How long an order lives and a replay nonce works |
| `acme.retention_seconds` | 86400 | How long finished or expired orders (and accounts with none) are kept before housekeeping deletes them |
| `acme.trust_roots_pem` | empty | PEM roots an attestation must chain to; empty is Apple's Enterprise Attestation Root CA, built in. For tests with an attestation authority of your own |
| `account.enrollment_types` | `off` | `off`, `byod`, `adde` or `both` (discovery answers one type: `byod`, unless the request says `?type=adde`) |
| `account.base_url` | empty | Where the discovery document sends the device; empty is `server.public_url` |
| `account.login_url` | empty | The product's sign-in page; empty means account-driven enrollment answers 503 |
| `account.grant_seconds`, `account.token_seconds` | 300, 900 | How long a minted grant can be redeemed (at most an hour), and how long the device's access token works |

What ACME enrollment costs (build VM, release build, one machine for PostgreSQL, both instances and the load generator, a 2048-bit test authority; `cargo test -p fleetcore --release --test acme_e2e -- --ignored --nocapture`): 400 devices, 32 in flight through two instances, seven requests each, about 570 enrollments a second, per device p50 49 ms and p95 77 ms. The production authority's 4096-bit signature costs about six times the 2048-bit one used here.

## Apple Business (Automated Device Enrollment)

A device the organization bought, assigned to this server in Apple Business, enrolls itself in Setup Assistant. One instance may hold several server tokens (one for each Apple Business "MDM server"), each with a name; `AppleBusinessService` manages them. Nothing here needs configuration beyond `server.public_url`, the push certificate and a token.

```sh
# 1. A key pair. Upload the returned certificatePem to Apple Business (Preferences, your MDM server), and download the
#    server token it offers: a .p7m file.
call AppleBusinessService/CreateToken '{"name":"School district"}'      # -> {"id":"...","certificatePem":"-----BEGIN CERTIFICATE-----..."}
# 2. Store the file (base64 in JSON). It is opened with the token's key, checked, and stored sealed. A sync starts at once.
call AppleBusinessService/PutToken "{\"tokenId\":\"<id>\",\"file\":\"$(base64 < token.p7m | tr -d '\n')\"}"
call AppleBusinessService/ListTokens '{}'    # expiry, the organization Apple says it belongs to, the sync state and what to do about it
# 3. A profile: what Setup Assistant does, and (through server.public_url) where the device enrolls. Apple has no call
#    to change a profile: RedefineProfile with new settings makes a new one on Apple's side.
call AppleBusinessService/CreateProfile '{"tokenId":"<id>","name":"Lab Macs","settingsJson":"{\"is_supervised\":true,\"await_device_configured\":true,\"skip_setup_items\":[\"Passcode\"]}"}'
call AppleBusinessService/AssignProfile '{"profileId":"<profile>","serials":["C02XYZ123"]}'      # 1000 to a call at Apple; a result for each serial
call AppleBusinessService/SetDefaultProfile '{"tokenId":"<id>","profileId":"<profile>","autoAssign":true}'   # for devices newly listed with none
call AppleBusinessService/ListDevices '{"tokenId":"<id>","serialPrefix":"C02","profileStatus":"empty"}'     # keyset-paged
call AppleBusinessService/SyncNow '{"tokenId":"<id>"}'     # returns at once; an instance syncs within seconds
# Renewing needs nothing special (store the new .p7m); replacing the key does: RotateToken, upload nextCertificatePem, PutToken.
```

The sync runs on every instance under a lease for each token, so one instance syncs a token at a time and a crashed one's work is taken over from the last stored cursor. The first run fetches the whole list, later ones fetch what changed; a page is written, with its events and the cursor, in one transaction and a fixed number of statements (`unnest`), however large the page. When Apple gives up on a cursor (it keeps them seven days) the run fetches the whole list again and marks what is no longer listed as deleted. Events (see `ARCHITECTURE.md`, "Apple Business"): `ade_device_added`, `ade_device_modified`, `ade_device_deleted` (the serial number is the event's `enrollment_id`), `ade_sync_state`, `ade_token_*`, `ade_profile_defined`, `ade_profiles_assigned`, `ade_enrollment_started`.

A sync that cannot go on says why in the token's `syncState` and `syncAdvice` (`terms_not_signed`: "Apple's terms and conditions need accepting"; `token_rejected`: upload a new token), not as "unauthorized".

Settings (`SettingsService`, prefix `ade.`):

| Setting | Default | What it does |
| --- | --- | --- |
| `ade.sync_interval_seconds` | 900 | How often each token is synced (30 s to a day; Apple keeps cursors for seven days) |
| `ade.page_size` | 1000 | Devices per page asked of Apple (1 to 1000) |
| `ade.auto_assign` | true | Master switch over every token's default profile |
| `ade.unknown_serials` | `refuse` | A device in Setup Assistant whose serial number the token's list does not hold: `refuse` (400) or `allow` |
| `ade.expiry_warning_days` | 30 | A token expiring within this is announced with `ade_token_expiring`, daily, until replaced |
| `ade.api_url` | `https://mdmenrollment.apple.com` | Apple's API; change it only to reach a test server |
| `ade.rate_limit_per_second` | 1 | Calls per second to Apple per token (burst of five first). Apple documents no limit |
| `ade.trust_roots_pem` | empty | PEM roots the device certificate must chain to; empty is Apple's root, built in. For tests with devices that are not Apple's |

### What enrollment costs

Measured on the build VM (16 cores, release build, PostgreSQL on the same machine, the real RSA 4096 authority; `cargo test -p fleetcore --release -- --ignored --nocapture load_two_instances`, 2,000 devices, 64 requests in flight, every request to one instance, the device's own cryptography outside the clock):

| | Result |
| --- | --- |
| Making the 4096-bit authority | 0.9 to 4.7 s (five samples of the key search; random) |
| One private-key operation, 4096 bit | 6.3 ms (2048: 1.0 ms) |
| `GET /enroll` (code, challenge, signed profile) | about 860 per second on one instance |
| SCEP enrollments (PKIOperation: open, decide, issue, record, reply) | about 530 per second on one instance (p50 117 ms, p99 202 ms at 64 in flight) |
| The rest of the load test (Authenticate, TokenUpdate, Idle, Acknowledged) over two instances | about 930 and 1,020 requests per second |

## Desired state: groups, blueprints, declarative management

A blueprint is a named, versioned bundle of what devices should have (declarations, classic configuration profiles, an operating-system update, one-shot commands). It is assigned to groups and to single enrollments; fleetcore keeps every enrollment in scope true to it: it works out, per device, what applies (platform, OS version, supervision, kind of enrollment, Apple's schemas), stores that, and queues only what changed. The design, the reconciler's batching and the drift counts are in "Desired state" in `ARCHITECTURE.md`.

```sh
# A group, and members: one call adds and removes any number (up to 50,000 ids), in one transaction. A product that computes a
# smart group pushes its membership through the same call (kind GROUP_KIND_COMPUTED, externalRef naming it in the product).
call GroupService/Create '{"name":"Engineering"}'                       # -> {"id":"<group id>", ...}
call GroupService/ChangeMembers '{"id":"<group id>","addEnrollmentIds":["<udid>","<udid>"],"removeEnrollmentIds":[]}'

# A blueprint. A declaration's payload is Apple's JSON; a profile is a .mobileconfig (base64 in JSON); a command is any MDM command.
call BlueprintService/Create '{"name":"Baseline","enabled":true,"items":[
  {"id":"passcode","kind":"BLUEPRINT_ITEM_KIND_DECLARATION","declarationType":"com.apple.configuration.passcode.settings","payloadJson":"{\"MinimumLength\":8}"},
  {"id":"update","kind":"BLUEPRINT_ITEM_KIND_OS_UPDATE","target":"latest-in-major","deadlineDays":7,"deadlineHour":17}]}'

# Before assigning: how many enrollments would it touch? (upperBound is instant; exact is counted when it can be, within seconds.)
call BlueprintService/DryRun '{"kind":"DRY_RUN_KIND_ASSIGN","blueprintId":"<id>","groupIds":["<group id>"]}'
call BlueprintService/Assign '{"blueprintId":"<id>","groupIds":["<group id>"]}'      # -> {"reconcileJobId":"1", ...}

# What the reconciler is doing: jobs (progress, how many looked at and changed), and what is waiting.
call ReconcileService/GetJob '{"id":1}'
call ReconcileService/Status '{}'

# Drift. One enrollment, now (per blueprint and per item, with the reason an item does not apply or is not confirmed):
call ComplianceService/GetEnrollment '{"enrollmentId":"<udid>"}'
# Counts per blueprint and state, from the last complete roll-up (it says when; it never scans devices):
call ComplianceService/GetCounts '{"blueprintId":"<id>"}'

# What fleetcore cannot learn from a device is told to it (a product reads IsSupervised from DeviceInformation): it changes what applies.
call ReconcileService/SetEnrollmentFacts '{"enrollmentId":"<udid>","hasSupervised":true,"supervised":true}'

# Apple's schemas and releases, and what overrides what Apple cannot know:
call CatalogService/GetSchemaStatus '{}'      # the commit in use, whether it is the one built in, the last check and its error
call CatalogService/GetReleaseStatus '{}'
call CatalogService/Refresh '{"schemas":true,"releases":true}'
call CatalogService/PutOverride '{"rule":{"id":"slack","pattern":"com.tinyspeck.slackmacgap*","platforms":["macOS"]}}'
```

A device that is a member of a group with a blueprint gets a `DeclarativeManagement` command (and a wake-up); it asks for `tokens`, then `declaration-items`, then each declaration whose server token it lacks, and reports `status`: all served by the `/mdm` and `/checkin` endpoints from one indexed statement each. An edit of a blueprint changes the token of every device in scope, and the server token of only the declarations that changed. A User Enrollment is never sent what Apple does not allow on it (see "What each kind of enrollment may be sent").

Catalogs are fetched on intervals (`catalog.schemas_refresh_hours` 24, `catalog.releases_refresh_hours` 6; 0 turns each off), never at start-up, and the server judges with the snapshot built into the binary until it has fetched or loaded a newer one.

| Setting | Default | What |
| --- | --- | --- |
| `desired.reconcile_batch` | 2000 | Enrollments one reconcile transaction covers (a fixed number of statements however many; the rows it holds locked are about four times this) |
| `desired.lease_seconds` | 60 | How long a reconcile job is held without a renewal; every batch renews it. A holder that stops is replaced after this |
| `desired.poll_interval_ms` | 2000 | How long the reconcile workers sleep when idle (a change made on the same instance wakes them at once) |
| `desired.compliance_interval_seconds` | 60 | How often the compliance counts are recomputed (a complete pass in batches) |
| `desired.compliance_batch` | 2000 | Devices the roll-up reads per statement |
| `desired.job_retention_seconds`, `desired.body_retention_seconds` | 7 days | How long finished jobs, and the declarations of deleted blueprints, are kept |
| `catalog.schemas_refresh_hours`, `catalog.releases_refresh_hours` | 24, 6 | How often Apple's schemas and release catalogs are checked |
| `catalog.schemas_ref` | `release` | The branch, tag or commit of `apple/device-management` the schemas follow |
| `catalog.github_api_url`, `catalog.github_download_url`, `catalog.releases_feed_url`, `catalog.gdmf_url` | Apple's and GitHub's | Where each is fetched from; change them only to reach a test server |

### What a change to a hundred thousand devices costs

(Measured before milestone 4 added a lock per batch to keep two overlapping batches in order; the same run afterwards: reconcile 31.1 s, 614 statements, 12.3 a batch, same rows written.)

`cargo test -p fc-app --release --test desired_scale -- --ignored --nocapture` (`SCALE_DEVICES`, `SCALE_BATCH` change the size). Measured once on the build VM (release build, **PostgreSQL, the test process and its pool all on the one machine**, stock PostgreSQL configuration, the VM's shared disk; the devices are rows made in SQL, no HTTP, no APNs), one blueprint of three items (a declaration, a profile, a command) assigned to a group of 100,000 enrollments, batches of 2,000:

| | Result |
| --- | --- |
| The change itself (`Assign`: the assignment, the job) | 3 ms, 7 statements, whatever the size of the group |
| The reconcile: 100,000 devices looked at, rewritten, and told | **35.1 s** (2,846 devices a second), 50 batches |
| Commands queued | 300,000 (`DeclarativeManagement`, `InstallProfile` and the command, for each device; two stored once each, the install per device shared) |
| Statements | 564 for the whole job: **11.3 a batch** (the 11 of a batch, and the 14 of a job's start and end spread over 50 batches) |
| Rows written by the largest batch (one transaction) | **12,009** (six for each of 2,000 devices: its state, three queue rows, a wake-up, an event); never a million, and the same at 10 million devices |
| A second pass over the converged fleet | 8.8 s, 100,000 looked at, **0 rewritten, 0 commands**, 322 statements (6.4 a batch) |
| `tokens` for a device | 0.12 ms, one statement, on a warm connection |
| `device_state` | 208 MB for 100,000 devices (2.1 KB a device, with the manifest and the outcome of every item) |
| The compliance roll-up over the fleet | 4.8 s, 51 batches (the counts after it: 100,000 pending, since no device reported) |

Everything shares one machine, so these are what the VM did, not a deployment: the disk's flush is what a batch's commit waits for, and the reconciler's own CPU shared cores with PostgreSQL. Two instances do not make one job faster (a job is held by one instance), but do take different jobs and different dirty enrollments.

Events a product reads: `group_changed`, `blueprint_changed`, `assignment_changed`, `desired_state_changed` (one for each device whose state was rewritten), `reconcile_finished`, `catalog_updated`, `ddm_status` (a device's report).

## Operations: typed commands, workflows, the vault, Apps and Books, migration

```sh
call() { curl -sS -X POST "http://127.0.0.1:9000/fleetcore.v1.$1" -H "Authorization: Bearer $FLEETCORE_API_KEY" -H "Content-Type: application/json" -H "X-Actor: alice" -d "$2"; }

# The typed commands: names, where each may go, whether its answer is a secret, and an example of each.
call CommandService/ListTypedCommands '{}'

# One command for enrollments, or for every member of a group, in one statement however many (commands.bulk_max bounds it).
# The call says who it left out: ids that are no enrollments, and enrollments the command may not go to (Lost Mode needs a
# supervised iPhone, Apple's table; what is not known is not held against a device).
call CommandService/EnqueueTyped '{"commandJson":"{\"type\":\"device_information\",\"queries\":[\"OSVersion\",\"IsSupervised\"]}","groupId":"<group id>"}'
call CommandService/EnqueueTyped '{"commandJson":"{\"type\":\"device_lock\",\"pin\":\"123456\",\"message\":\"Call the help desk\"}","enrollmentIds":["<udid>"],"idempotencyKey":"lock-17"}'
```

A command with a PIN or a password is stored sealed and emptied once answered; one whose *answer* is a secret (`rotate_file_vault_key`, `activation_lock_bypass_code`) is refused here and sent by a workflow. The answers to the common commands appear in the `command_result` event as `result` (`device_information`, `installed_application_list`, `profile_list`, `certificate_list`, `security_info`, `device_location`, `available_os_updates`, `os_update_status`) or `error`; `commands.typed_results` turns that off.

**Workflows** run steps in order, one command after the answer to the one before, each with a time limit; many devices or a group at once:

```sh
call WorkflowService/Start '{"kind":"lost_mode","message":"Call 555 0100","enrollmentIds":["<udid>"]}'          # enable, then locate
call WorkflowService/Start '{"kind":"inventory","groupId":"<group id>"}'                                           # four queries, none stops the rest
call WorkflowService/Start '{"kind":"custom","name":"survey","stepsJson":"[{\"name\":\"facts\",\"command\":{\"type\":\"device_information\",\"queries\":[\"OSVersion\"]},\"timeout_secs\":600},{\"name\":\"apps\",\"command\":{\"type\":\"installed_application_list\"},\"on_failure\":\"continue\"}]","enrollmentIds":["<udid>"]}'
call WorkflowService/List '{"enrollmentId":"<udid>","state":"running"}'
call WorkflowService/Cancel '{"id":"<workflow id>"}'
```

Kinds: `inventory`, `lost_mode`, `filevault_rotate`, `recovery_lock`, `firmware_password`, `activation_lock_bypass`, `device_lock`, `custom`. Each workflow's steps, outcomes (result, error, typed result) and state are in `WorkflowService/Get`. A step that gets no answer in its time limit is `timed_out`; `on_failure` says whether that, or an error answer, ends the workflow (`abort`, the default) or passes over the step (`continue`).

**The vault** files what a device sends back, sealed, with its history, and shows it only to a named person who says why. `X-Actor` is required; the reason is at least 8 characters; the audit row is written in the statement that reads the value:

```sh
call VaultService/Rotate '{"device":"<udid>","kind":"filevault_recovery_key"}'      # the unlock password: the key in the vault, or "password":"..."
call VaultService/Rotate '{"device":"<udid>","kind":"recovery_lock_password"}'      # the server makes the password ("newPassword" to choose, "clear":true to remove)
call VaultService/List '{"device":"<udid>"}'                                          # kinds, versions, who and when: never a value
call VaultService/Reveal '{"device":"<udid>","kind":"filevault_recovery_key","reason":"ticket 4411: the owner forgot their password"}'
call VaultService/Reveal '{"device":"<udid>","kind":"filevault_recovery_key","version":1,"reason":"ticket 4411: the one before the rotation"}'
call VaultService/Audit '{"device":"<udid>"}'                                         # who revealed what, and why
```

A value the server gave a device that never answered is kept as `unconfirmed`, never as the current one.

**Apps and Books** (`AppsAndBooksService`): the service token is the file Apps and Books issues, checked with Apple and sealed. An app in a blueprint (`BLUEPRINT_ITEM_KIND_APP`: `adamId`, `appToken`, `bundleId`, `configurationJson`, `attributesJson`) gets its license assigned to each device by serial number and then `InstallApplication`; when the item goes the app is removed and the license taken back.

```sh
call AppsAndBooksService/PutToken '{"name":"main","serviceToken":"<the file, unchanged>"}'
call AppsAndBooksService/ListAssets '{"token":"main"}'                                  # the apps owned and the licenses left
call AppsAndBooksService/RequestLicenses '{"adamIds":["361309726"],"serialNumbers":["C02XYZ"],"want":"assigned"}'   # or enrollmentIds, or groupId
call AppsAndBooksService/ListLicenses '{"token":"main","state":"failed"}'
call AppsAndBooksService/SyncNow '{"token":"main"}'
```

Settings: `commands.bulk_max` (most targets of one call, default 1,000,000), `commands.typed_results`, `workflows.batch` (500), `workflows.lease_seconds`, `workflows.poll_interval_ms`, `workflows.retention_seconds`, `apps.sync_interval_seconds` (an hour), `apps.api_url`, `apps.rate_limit_per_second`, `apps.license_batch`, `apps.poll_interval_ms`, `apps.event_poll_seconds`, `apps.sync_assignments`. No environment variable was added.

### What operations cost

`cargo test -p fc-app --release --test operations_scale -- --ignored --nocapture` (`SCALE_ENROLLMENTS`, `SCALE_WORKFLOWS`). Measured once on the build VM (release build; **PostgreSQL, the test process and its pool all on the one machine**, stock PostgreSQL configuration, the VM's shared disk; two `App` instances in one process for the workflows):

| | Result |
| --- | --- |
| One command to 100,000 enrollments, as a list of ids | **2.65 s** (37,700 a second), **4 statements**, 100,000 queue rows and wake-ups, the command stored once |
| The same, as a group of 100,000 (no list crosses the wire) | **5.77 s** (17,300 a second), 5 statements |
| 10,000 workflows started (one statement) | 0.59 s |
| 10,000 workflows advanced one step by two instances (500 a round) | **4.6 to 5.5 s** (1,800 to 2,200 a second), 20 rounds, **5 to 7 statements a round** |
| The devices' answers to those commands, through the device path | 10,000 in 1.3 to 2.5 s (4,000 to 7,700 a second, 48 at once) |
| 10,000 workflows through three steps and to their end | 10,000 of 10,000 succeeded; 20.0 s of worker time, 81 rounds, about 2,000 workflow-steps a second |

The numbers are what one shared machine did, not a deployment. The group call is slower than the list because the statement joins the members to the enrollments to read their facts; the cost that matters is that neither grows in statements with the number of targets.

### Migrating from the Go fleetcore

`fleetcore migrate-from <file>` loads an export so that enrolled devices keep working without enrolling again. Nothing in Rust connects to the other system's database: its exporter writes a **JSON Lines** file (UTF-8, one object per line, in the order header, enrollments, certificates, commands, queue rows, trailer; the format is `crates/fc-domain/src/migrate.rs` and `ARCHITECTURE.md`, "Migration from the Go fleetcore"):

```
{"type":"header","format":"fleetcore-migration/1","source":"fleetcore-go","exported_at":"2026-12-04T10:00:00Z"}
{"type":"enrollment","id":"<udid>","kind":"device","serial_number":"C02...","model":"Mac14,3","os_version":"15.1","topic":"com.apple.mgmt.External.<uuid>","push_token":"<base64>","push_magic":"<uuid>","unlock_token":"<base64>","bootstrap_token":"<base64>","enabled":true}
{"type":"certificate","enrollment_id":"<udid>","sha256":"<64 hex: the hash of the certificate's DER>"}
{"type":"command","uuid":"<uuid>","request_type":"InstallProfile","payload":"<base64 of the command plist>"}
{"type":"queue","enrollment_id":"<udid>","command_uuid":"<uuid>","state":"queued"}
{"type":"trailer","counts":{"enrollment":1,"certificate":1,"command":1,"queue":1}}
```

```sh
export DATABASE_URL=... FLEETCORE_MASTER_KEY=...        # the key the server runs with: the tokens are sealed with it
fleetcore migrate-from export.jsonl --dry-run           # checks every line, the order and the trailer; writes nothing
fleetcore migrate-from export.jsonl                     # loads it: a batch a transaction; loading again adds nothing
```

Then upload **the same push certificate** (`PushCertService/Put`; the device tokens belong to its topic), set `server.public_url`, and start the server. A device is accepted with the certificate whose hash is on record, is woken with its imported token, and is handed what was pending. **What cannot be migrated** (see `ARCHITECTURE.md` for the reasons): the push certificate itself, the old certificate authority and its issuing (devices keep their certificates until they expire and then enroll again; with `auth.require_own_certificates` on, only an Authenticate is judged, so devices already enrolled are not), Apple Business and Apps and Books tokens, the vault's contents, blueprints and profiles, finished commands and the event history. Tokens in the file are secrets in plain base64: treat the file like a key and delete it.

## Metrics

`GET /metrics` serves Prometheus' text format on the main listener. It needs the API key, as a Bearer token or as the Basic password, like the management API:

```sh
curl -sS -H "Authorization: Bearer $FLEETCORE_API_KEY" http://127.0.0.1:9000/metrics
```

For a scraper inside a private network that cannot send a key, turn the key off for this endpoint only: `metrics.public` true (default false). A Prometheus scrape job with the key looks like:

```yaml
scrape_configs:
  - job_name: fleetcore
    authorization: { type: Bearer, credentials: "<the API key>" }   # or credentials_file
    static_configs: [{ targets: ["mdm-1:9000", "mdm-2:9000"] }]
```

Every instance has its own numbers; scrape each (the gauges of shared state agree on all of them). The library is `prometheus-client` (0.26): each instance owns a registry, there is no global recorder, so two instances in one process (the tests do this) keep separate numbers and `fc-domain` and `fc-store` record nothing. Label values are bounded: endpoints, outcomes, message types, event kinds and Connect codes are fixed sets; request types, consumer names and method names are cleaned and capped (128, 32 and 256 distinct values, then `other`). Nothing is labeled by device, enrollment, certificate or connection.

| Metric (all prefixed `fleetcore_`) | Meaning |
| --- | --- |
| `device_requests_total{endpoint,outcome}`, `device_request_duration_seconds{endpoint,outcome}` | Device requests. `endpoint`: `checkin`, `command`, `enroll`, `enroll_ade`, `scep`. `endpoint` also: `acme_directory`, `acme_nonce`, `acme_account`, `acme_new_order`, `acme_fetch`, `acme_challenge`, `acme_finalize`, `account_discovery`, `account_authenticate`, `account_enroll`. `outcome`: `ok` (2xx), `refused` (4xx: malformed, certificate not accepted), `unavailable` (503: no connection in time, too many in flight, not set up), `error` (other 5xx). Buckets: 1 ms to 10 s |
| `checkin_messages_total{message_type,outcome}`, `checkin_duration_seconds{message_type}` | Check-ins by Apple's `MessageType` |
| `device_refusals_total{endpoint,reason}`, `device_requests_in_flight`, `device_requests_in_flight_limit` | Requests turned away at the door (`reason="in_flight"`), and the in-flight count against its limit |
| `management_calls_total{service,method,code}`, `management_call_duration_seconds{service,method}`, `management_auth_failures_total` | Management API calls by Connect code (`ok` on success). A stream's duration is the time to its first response |
| `db_pool_connections`, `db_pool_idle_connections`, `db_pool_in_use_connections`, `db_pool_max_connections` | The pool: held, idle, checked out, limit |
| `db_acquire_wait_seconds{class}`, `db_acquire_timeouts_total{class}` | Time spent waiting for a connection, and waits that ran out of their budget. `class`: `device`, `api`, `background` |
| `commands_pending`, `commands_oldest_pending_age_seconds` | Queue rows waiting for a device, and the age of the oldest. **Read from the database** (the partial indexes on pending rows) by the sampler, never counted in memory |
| `commands_queued_total{request_type}`, `commands_handed_out_total{request_type}`, `commands_answered_total{request_type,status}` | The command flow (`status`: Acknowledged, Error, CommandFormatError, NotNow) |
| `push_queue_depth`, `push_oldest_due_age_seconds` | Wake-ups waiting, and how long the oldest due one has been due (from the database) |
| `push_wakeups_total{outcome}`, `push_apns_duration_seconds` | Wake-ups by outcome (`sent`, `invalid`, `retrying`, `dropped`), and the time APNs took per batch |
| `push_window`, `push_outstanding`, `push_rate_ceiling_per_second`, `push_instances` | Wake-up pacing on this instance: the most wake-ups it lets be outstanding (sent, device not seen yet), how many are, its share of `push.max_per_second` (0: no ceiling) and the instances it counts. Wake-ups waiting and the age of the oldest are `push_queue_depth` and `push_oldest_due_age_seconds` |
| `push_rate_decreases_total{kind}` | Times the window was cut, by reason: `refusal` (device requests were refused), `slow_acquire` (they waited long for a connection), `saturated` (the pool was full and requests queued behind it) |
| `events_appended_total{kind}` | Events written to the outbox by this instance (counted when written) |
| `event_streams_open`, `events_sent_total{consumer}`, `event_batches_sent_total{consumer}`, `event_batch_size`, `event_heartbeats_total` | The event streams open on this instance and what they sent |
| `event_shard_lag_seconds{shard,consumer}`, `event_shard_lag_events{shard,consumer}` | For every open stream: the age of the oldest event it has not been sent, and how many events it has not been sent (exact to 100,000, then "at least") |
| `event_lag_seconds{consumer}`, `event_lag_events{consumer}` | The same per consumer: the maximum age and the total count over its shards. **Alert on this** |
| `ade_tokens`, `ade_token_expiry_seconds` | Apple Business server tokens stored, and the seconds until the soonest expires (negative once one has; 0 when there is none, so read `ade_tokens` with it). **Read from the database.** `ade_token_expiry_announcements_total` counts the `ade_token_expiring` events this instance wrote |
| `ade_sync_runs_total{outcome}`, `ade_sync_duration_seconds` | Sync runs of a server token by outcome: `ok`, `busy` (another instance or task holds the token's lease), `token_rejected`, `terms_not_signed`, `access_denied`, `unavailable` (Apple not reached), `error` |
| `ade_sync_pages_total{phase}`, `ade_devices_written_total{change}`, `ade_cursor_restarts_total` | Pages received (`fetch` or `sync`), devices written (`added`, `modified`, `deleted`), and syncs that started over because Apple gave up on the cursor |
| `ade_assignments_total{outcome}`, `ade_profile_defines_total{outcome}`, `ade_enrollments_total{outcome}` | Devices an assign call settled (`success`, `failed`, `not_accessible`, `throttled`, `removed`, `not_found`); attempts to define a profile with Apple (`defined`, `unknown`, `refused`, `failed`); requests of devices in Setup Assistant (`issued`, `unknown_serial`, `invalid`) |
| `acme_orders_total{outcome}`, `acme_attestations_total{outcome}`, `acme_certificates_total{outcome}`, `acme_nonces_total{outcome}`, `acme_pruned_total{kind}` | ACME: orders (`opened`, `repeated`, `refused`); answers to `device-attest-01` (`verified`, `absent`, `refused_chain`, `refused_freshness`, `refused_malformed`, `refused_key`, `refused_mismatch`); certificates issued (`attested`, `unattested`); nonces (`issued`, `used`, `replayed`, `expired`, `invalid`); rows housekeeping deleted. No device, order or account is a label |
| `account_grants_total{outcome}`, `account_enrollments_total{outcome}` | Account-driven enrollment: grants (`minted`, `redeemed`, `revoked`, `refused`); device requests (`challenged`, `issued`, `not_offered`) |
| `reconcile_devices_total{outcome}`, `reconcile_commands_total{kind}`, `reconcile_batches_total{kind}`, `reconcile_batch_seconds` | What the reconciler did: devices rewritten, unchanged or superseded; commands queued; batches of jobs and of dirty enrollments; how long a batch took |
| `reconcile_jobs_open{outcome}`, `reconcile_dirty` | Jobs queued and running, and enrollments waiting to be looked at again. Read from the database |
| `ddm_requests_total{kind}`, `ddm_status_reports_total{outcome}`, `catalog_refreshes_total{outcome}` | Declarative management requests from devices; status reports; checks of Apple's catalogs |
| `typed_commands_total{outcome}`, `typed_results_total{kind}` | Typed commands queued or refused; answers read into a typed result (`kind` is the result's type) |
| `workflows_started_total{kind}`, `workflow_steps_total{outcome}`, `workflows_finished_total{outcome}` | Workflows started (a built-in's name, or `custom`); steps ended (`ok`, `failed`, `timed_out`); workflows ended (`succeeded`, `failed`, `timed_out`, `canceled`) |
| `workflows_running`, `workflows_due`, `workflow_oldest_due_age_seconds` | Workflows running, those a worker should look at now, and how long the longest-waiting has been due. Read from the database: **alert on the age** |
| `vault_secrets_stored_total{kind}`, `vault_reveals_total{outcome}`, `vault_secrets_total`, `vault_secrets_unconfirmed` | Secrets filed by kind; reveals (`revealed`, `refused`, `not_found`); the vault's size, and the values a device may or may not have taken |
| `apps_tokens`, `apps_syncs_total{outcome}`, `apps_api_calls_total{call,outcome}` | Apps and Books tokens; syncs (`ok`, `busy`, `token_rejected`, `unavailable`, `error`); calls to Apple by call and outcome (`ok`, `rate_limited`, `rejected`, `unavailable`, `failed`) |
| `apps_licenses_total{outcome}`, `apps_license_rows{outcome}` | License rows the workers settled (`assigned`, `revoked`, `failed`); license rows by state (read from the database) |
| `listener_connected`, `listener_reconnects_total` | The `LISTEN` connection (the certificate cache is used only while it is up) |
| `db_writable`, `db_faults_total{kind}`, `db_retries_total`, `db_timeline` | Failover: 1 when the last readiness probe found the database accepting writes; faults a failover produces (`connection`, `shutdown`, `read_only`); statements retried once on a fresh connection; the PostgreSQL timeline the last event read saw (a change means a promotion) |
| `event_feed_rewinds_total{kind}` | Event readers whose cursor named a position this database does not have (`ahead_of_database`, `other_timeline`); each was told once to resync |
| `auth_cache_hits_total`, `auth_cache_misses_total`, `auth_cache_entries` | The certificate authorization cache |
| `settings_reloads_total` | Settings snapshot reloads |
| `build_info{version,commit,built}` | Always 1; says which build this is |
| `uptime_seconds`, `tokio_workers`, `tokio_alive_tasks`, `tokio_global_queue_depth`, `sampler_errors_total` | The process and its runtime |

The gauges of shared state (queues, event lag) are read by a sampler every `metrics.sample_seconds` (default 15) on every instance, with no lease: the values describe state all instances share, so any instance gives the same answer. The lag of an event stream is measured from the cursor of the last batch handed to the client, so a client that reads slowly shows lag once the transport's buffers are full. A stream that closes takes its series with it; to notice a consumer that has gone away, alert on `event_lag_seconds` or on its series disappearing.

## Build identity

The binary knows which commit and time it was built from: `fleetcore --version` prints `fleetcore 0.1.0 (commit abc1234, built 2026-12-04T12:00:00Z)`, `SystemService/Version` returns `version`, `commit` and `built`, the start-up log line carries them, and `fleetcore_build_info` exports them. `crates/fleetcore/build.rs` takes them from `FLEETCORE_BUILD_COMMIT` and `FLEETCORE_BUILD_TIME` when set, otherwise from `git` (a short hash, plus `-dirty` when the tree has uncommitted changes) and the clock, and falls back to `unknown`. A build without `.git` (the Docker build, the build VM's copy) must be given them: `scripts/remote.sh` computes the commit locally and passes it, and the Dockerfile takes build arguments:

```sh
docker build --build-arg FLEETCORE_BUILD_COMMIT=$(git rev-parse --short HEAD) \
             --build-arg FLEETCORE_BUILD_TIME=$(date -u +%Y-%m-%dT%H:%M:%SZ) .
# or, with Compose: FLEETCORE_BUILD_COMMIT=$(git rev-parse --short HEAD) docker compose up -d --build
```

## Overload

An instance protects itself instead of queuing work it cannot do. These settings are live (no restart):

| Setting | Default | What it does |
| --- | --- | --- |
| `device.db_wait_ms` | 1000 | The longest a device request waits for a database connection. Past it: 503 with `Retry-After` of 15 to 45 seconds (a different value each time, so refused devices do not return together) |
| `api.db_wait_ms` | 2000 | The same for a management call; past it the call fails with Connect code `unavailable` |
| `device.request_timeout_ms` | 30000 | The longest one device request may take in all. A request still waiting on the database after it (a connection that went half open when a server vanished) is answered 503 with `Retry-After`, and the connections opened before are retired |
| `device.max_in_flight` | 0 | The most device requests one instance serves at once; past it a request is answered 503 with `Retry-After` before its body is read. 0 means 512 times the pool; it guards memory, and `device.db_wait_ms` is what protects the database |

A refused request has done no work and holds nothing; refusals are counted (`device_refusals_total`, `db_acquire_timeouts_total`, `device_requests_total{outcome="unavailable"}`). See "Overload" in `ARCHITECTURE.md` for what is refused, when and why.

## The 10,000-device run

`crates/fleetcore/tests/e2e.rs` has an ignored test, `load_ten_thousand_devices`, that runs 10,000 simulated devices against two instances sharing one PostgreSQL database and judges the result by four marks: the oldest event the product has not handled is younger than 120 s; a command's round trip (from the API call to the product having handled its `command_result` event) has a p95 under 30 s; a device's Idle request has a p99 under 3 s; the error rate is near zero. It enrolls the devices the real way (a code, `/enroll`, SCEP against a 2048-bit test authority from the `test-util` feature, pre-generated device keys, then Authenticate and TokenUpdate), then runs these phases against a consumer that reads all 64 shards in parallel with a cost per event:

1. **steady**: every device checks in every 30 s and is sent a command about once a minute (through the API, then push, then the device answers);
2. **reconnect storm**: every device drops and comes back within 60 s, on a new connection (TokenUpdate and Idle);
3. **calm**;
4. **consumer stall**: the consumer stops reading for 60 s, then resumes;
5. **recovery**, to see how fast the backlog drains.

```sh
scripts/remote.sh obs cargo test -p fleetcore --release -- --ignored --nocapture load_ten_thousand_devices
```

It takes about fifteen minutes. The result of the run on the build VM, what it found and what was changed because of it are in `ARCHITECTURE.md`, "Overload", "Measured: 10,000 devices". Tune it with environment variables placed before `cargo` in the command: `LOAD_DEVICES` (10000), `LOAD_CHECKIN_SECONDS` (30), `LOAD_COMMAND_SECONDS` (60), `LOAD_EVENT_COST_MS` (3), `LOAD_STEADY_SECONDS` (300), `LOAD_STORM_SECONDS` (60), `LOAD_CALM_SECONDS` (45), `LOAD_STALL_SECONDS` (60), `LOAD_RECOVERY_SECONDS` (90), `LOAD_NODE_THREADS` (8), `LOAD_NODE_CONNECTIONS` (30). The run raises the open-file limit itself and uses about 80 of PostgreSQL's connections (the default limit is 100).

How to read the report:

- The **per-phase table** is what the simulated devices saw: requests, requests per second, latency percentiles of all requests and the p99 of Idle, then `503` (requests refused for overload) and `errors` (anything that is not 200 or 503, and connection failures).
- **COMMANDS** shows the round trip by the phase the command was enqueued in. Commands enqueued during the stall wait for the product by construction, so they are shown but not judged.
- **EVENTS** shows, per phase, the age of the oldest event the product had not yet handled (sampled every 2 s from the database against the product's own stored cursors, so it counts events that were sent but not yet handled) and the backlog. After the stall it says how long the product took to catch up.
- **THE MACHINE** gives CPU seconds per phase (the load generator, each instance, PostgreSQL) and PostgreSQL's own counters. Everything runs on one machine, so the load generator, both instances and PostgreSQL compete for the same cores: read the CPU table before blaming or crediting a latency. Client-side latencies include the load generator's own scheduling delay.
- **THE SERVER'S OWN VIEW** is read from the instances' `/metrics`: peak pool use, peak in-flight requests, histogram percentiles measured inside the server, and the queue gauges.
- **PASS MARKS** lists each mark as PASS or FAIL, and the test fails if one does.

## Configuration

Only what the process needs before it can reach the database is an environment variable:

| Variable | Meaning |
| --- | --- |
| `DATABASE_URL` | PostgreSQL connection string. Direct or session-mode: the server uses `LISTEN`, which does not work through PgBouncer in transaction mode. |
| `FLEETCORE_DB_MAX_CONNECTIONS` | Connections for requests and workers (default 20). One more is opened for `LISTEN`. |
| `FLEETCORE_LISTEN` | Address to listen on (default `0.0.0.0:9000`). |
| `FLEETCORE_API_KEY` | Management API key, at least 32 characters. |
| `FLEETCORE_MASTER_KEY` | Base64 of 32 bytes; seals stored secrets (`fleetcore keygen`). |
| `RUST_LOG` | Log level and filters (default `info`). |

Everything else is a setting: a row in the database with a built-in default, read and changed through `SettingsService`, and effective on every instance within moments, without a restart (unless the setting says `restart_required`). `List` shows each setting with its value, default, allowed values and description. Send who is asking in the `X-Actor` header; it is recorded with the change.

```sh
# See the settings (add "prefix":"push." to narrow the list).
curl -sS -X POST http://127.0.0.1:9000/fleetcore.v1.SettingsService/List \
  -H "Authorization: Bearer $FLEETCORE_API_KEY" -H "Content-Type: application/json" -d '{}'

# Change one. valueJson is JSON, so a string needs its quotes inside the string. All or nothing.
curl -sS -X POST http://127.0.0.1:9000/fleetcore.v1.SettingsService/Update \
  -H "Authorization: Bearer $FLEETCORE_API_KEY" -H "Content-Type: application/json" -H "X-Actor: alice" \
  -d '{"changes":[{"key":"auth.duplicate_certificates","valueJson":"\"allow\""}]}'
```

`SettingsService/Reset` with `{"keys":["..."]}` puts settings back to their defaults. The settings include `device.cert_source` (`signature` or `header`), `device.cert_header`, `device.max_body_bytes`, `push.enabled`, `push.apns_url`, `push.max_per_second` (cluster-wide ceiling on wake-ups a second; 0, the default, means none: each instance paces itself), `push.adaptive` (default true: the pacing described in ARCHITECTURE.md, "Pacing wake-ups"), `auth.require_own_certificates`, `auth.duplicate_certificates` and `auth.missing_certificate`, `server.public_url`, `enroll.organization`, `enroll.profile_identifier`, `enroll.sign_profiles`, `enroll.open`, `enroll.challenge_seconds`, `ca.common_name`, `ca.organization` (the last two are used once, when the authority is created), `ca.device_cert_days`, `device.db_wait_ms`, `device.request_timeout_ms`, `api.db_wait_ms`, `device.max_in_flight`, `metrics.public`, `metrics.sample_seconds` (the last five are described under "Metrics" and "Overload" below), and `log.format` (read once at start: logs are text until the settings are loaded).

### Certificate exceptions

By default a certificate serves one device. (With `auth.require_own_certificates` on, only certificates this server issued reach these rules; with it off they cover certificates from elsewhere.) A request that breaks that (a certificate that already serves another device, or an enrolled device with no certificate on record) is answered 400 and kept for review, once per device and certificate. `CertExceptionService/List` shows them (pending, approved, denied; the certificate subject, the devices in conflict, how many times it was seen); `Decide` approves or denies one, several or all pending. The device's next attempt after an approval is accepted. `auth.duplicate_certificates` and `auth.missing_certificate` are `refuse`, `review` (the default) or `allow`.

```sh
# What is waiting.
curl -sS -X POST http://127.0.0.1:9000/fleetcore.v1.CertExceptionService/List \
  -H "Authorization: Bearer $FLEETCORE_API_KEY" -H "Content-Type: application/json" \
  -d '{"state":"CERT_EXCEPTION_STATE_PENDING"}'

# Approve one (use "allPending":true instead of ids to decide every pending request).
curl -sS -X POST http://127.0.0.1:9000/fleetcore.v1.CertExceptionService/Decide \
  -H "Authorization: Bearer $FLEETCORE_API_KEY" -H "Content-Type: application/json" -H "X-Actor: alice" \
  -d '{"ids":["12"],"decision":"CERT_EXCEPTION_STATE_APPROVED","note":"restored from backup"}'
```

### The event stream

`EventService/Stream` stays open and sends batches of events. A batch may be empty: while nothing happens the server sends a heartbeat every 15 seconds, an `EventBatch` with no events and the cursor to resume from. Clients must accept it (it keeps load balancers from closing an idle connection) and may store its cursor.

**After a failover the feed carries on in order.** Events are ordered by `(timeline, txid, seq)`: a promotion starts a new PostgreSQL timeline, and the transaction numbers the new primary reuses sort after everything of the old one. A consumer that resumes from an old cursor is sent the events of the old timeline after it that survived, then every event of the new timeline, each once, and is told nothing when its cursor's event is still in the database. When it is not (the promoted copy never had it), the server sends one notice, a batch with `rewound = true`, `rewound_from` (the cursor it could not trust), `rewound_reason` (`ahead_of_database` or `other_timeline`), no events, and in `cursor` the last event the database has before it; every event that exists after that is sent next. A consumer must store the whole cursor (`timeline` too) and send it back unchanged, and on a `rewound` batch must treat state built from events after `rewound_from` as possibly gone and resync from the management API. See "Failover and replication" in `ARCHITECTURE.md`.

Name your consumer in `StreamEventsRequest.consumer` (a short name such as `fleet`: letters, digits, `.`, `-`, `_`; empty means `anonymous`). Every stream of one consumer shares the name, one per shard, and the metrics report how far behind each is (see "Metrics"). Name the consumer, never the connection.

See the "Settings" and "Certificate exceptions" sections of `ARCHITECTURE.md`.

## Acknowledgments

fleetcore's Go predecessor was built on NanoMDM, and this rewrite keeps wire and identifier compatibility with it. Its design and protocol handling also learned from NanoDEP and MicroMDM's SCEP server. All three are MIT-licensed open-source projects; our thanks to their authors. No code from them is included in this Rust workspace. NanoMDM's notice, which covers the Go code in this repository's history, is reproduced here:

> Copyright 2021 Jesse Peterson
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
