# fleetcore (Rust)

Status: milestone 1 of a rewrite, plus enrollment (certificate authority, SCEP, enrollment codes and profiles; milestone 2a). It has not been run against real Apple devices. The Go code in the parent directory is still the reference for behavior until each piece here replaces it.

fleetcore is an Apple MDM server in one binary, on one PostgreSQL database. One instance is one organization. Every instance is the same and holds no state of its own, so one process or many behind a load balancer work the same way. See `ARCHITECTURE.md` for the design and the rules that keep it that way.

## Crates

| Crate | Role |
| --- | --- |
| `fc-domain` | Entities and rules as pure functions; no I/O |
| `fc-store` | SQL on PostgreSQL (sqlx, runtime queries) |
| `fc-app` | Use cases and ports (`Pusher`, `Clock`, `Sealer`) |
| `fc-apple` | Apple wire formats: plists, `Mdm-Signature`, certificates |
| `fc-pki` | The certificate authority's cryptography: CA, issuing, SCEP, CMS (pure functions) |
| `fc-push` | APNs client, implements `fc-app::ports::Pusher` |
| `fc-api` | Code generated from `proto/fleetcore/v1` for Rust (Connect) |
| `fc-http` | Device endpoints (axum) and the Connect management API |
| `fleetcore` | The binary; wires the crates together |

## Build and test

Builds run on the build VM, never on a laptop:

```sh
scripts/remote.sh main cargo test --workspace
```

`scripts/remote.sh <name>` copies the workspace to the build VM, creates an empty database for the run, and runs the command there. Use a different name per person or agent.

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
| `PUT` or `POST /checkin` | MDM check-in (Authenticate, TokenUpdate, CheckOut) |
| `GET /enroll?code=...` | The enrollment profile for a code (no API key; the code is the authorization). 404 for an unknown, expired, used-up or revoked code |
| `GET` or `POST /scep` | SCEP (`operation=GetCACaps`, `GetCACert`, `PKIOperation`): how a device gets its certificate |
| `GET /healthz` | Liveness: the process is up |
| `GET /readyz` | Readiness: 200 when the database answers and the notification listener is connected; otherwise 503 with `database unavailable` or `notification listener not connected` |

A device whose certificate is missing, not on record or refused is answered **400, never 401**. In the MDM protocol a 401 has meaning and may make a device unenroll, so NanoMDM answers 400 here and so do we. (The management API is different: a missing or wrong API key is 401 / `unauthenticated`.)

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

### What enrollment costs

Measured on the build VM (16 cores, release build, PostgreSQL on the same machine, the real RSA 4096 authority; `cargo test -p fleetcore --release -- --ignored --nocapture load_two_instances`, 2,000 devices, 64 requests in flight, every request to one instance, the device's own cryptography outside the clock):

| | Result |
| --- | --- |
| Making the 4096-bit authority | 0.9 to 4.7 s (five samples of the key search; random) |
| One private-key operation, 4096 bit | 6.3 ms (2048: 1.0 ms) |
| `GET /enroll` (code, challenge, signed profile) | about 860 per second on one instance |
| SCEP enrollments (PKIOperation: open, decide, issue, record, reply) | about 530 per second on one instance (p50 117 ms, p99 202 ms at 64 in flight) |
| The rest of the load test (Authenticate, TokenUpdate, Idle, Acknowledged) over two instances | about 930 and 1,020 requests per second |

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

`SettingsService/Reset` with `{"keys":["..."]}` puts settings back to their defaults. The settings include `device.cert_source` (`signature` or `header`), `device.cert_header`, `device.max_body_bytes`, `push.enabled`, `push.apns_url`, `auth.require_own_certificates`, `auth.duplicate_certificates` and `auth.missing_certificate`, `server.public_url`, `enroll.organization`, `enroll.profile_identifier`, `enroll.sign_profiles`, `enroll.open`, `enroll.challenge_seconds`, `ca.common_name`, `ca.organization` (the last two are used once, when the authority is created), `ca.device_cert_days`, and `log.format` (read once at start: logs are text until the settings are loaded).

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

See the "Settings" and "Certificate exceptions" sections of `ARCHITECTURE.md`.
