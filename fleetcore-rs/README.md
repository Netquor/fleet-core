# fleetcore (Rust)

Status: milestone 1 of a rewrite. It has not been run against real Apple devices. The Go code in the parent directory is still the reference for behavior until each piece here replaces it.

fleetcore is an Apple MDM server in one binary, on one PostgreSQL database. One instance is one organization. Every instance is the same and holds no state of its own, so one process or many behind a load balancer work the same way. See `ARCHITECTURE.md` for the design and the rules that keep it that way.

## Crates

| Crate | Role |
| --- | --- |
| `fc-domain` | Entities and rules as pure functions; no I/O |
| `fc-store` | SQL on PostgreSQL (sqlx, runtime queries) |
| `fc-app` | Use cases and ports (`Pusher`, `Clock`, `Sealer`) |
| `fc-apple` | Apple wire formats: plists, `Mdm-Signature`, certificates |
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

The compose file sets `FLEETCORE_APNS_URL=disabled`, so no real Apple push is sent. Remove that line for real use. Everything else is a setting stored in the database and changed through the management API.

PostgreSQL is not published on the host. Only port 9000 is.

## Endpoints

Device endpoints (called by enrolled devices):

| Path | Purpose |
| --- | --- |
| `PUT` or `POST /mdm` | MDM check-in and command responses |
| `PUT` or `POST /checkin` | MDM check-in (Authenticate, TokenUpdate, CheckOut) |
| `GET /healthz` | Liveness: the process is up |
| `GET /readyz` | Readiness: the database answers |

Management API: Connect, served at `/fleetcore.v1.<Service>/<Method>`, with the contract in `proto/fleetcore/v1/fleetcore.proto`. Send the API key (`FLEETCORE_API_KEY`) as the HTTP Basic password or as `Authorization: Bearer <key>`. Example, calling `SystemService/Version` on a running instance:

```sh
curl -sS -X POST http://127.0.0.1:9000/fleetcore.v1.SystemService/Version \
  -H "Authorization: Bearer $FLEETCORE_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{}'
```

## Configuration

Only what the process needs before it can reach the database is an environment variable: `DATABASE_URL`, `FLEETCORE_API_KEY`, `FLEETCORE_MASTER_KEY`, `FLEETCORE_LISTEN`, and the optional `FLEETCORE_APNS_URL`, `FLEETCORE_CERT_SOURCE`, `FLEETCORE_LOG` and `FLEETCORE_DB_MAX_CONNECTIONS`, all read by `crates/fleetcore/src/config.rs`. The other settings are rows in the database, read and changed through `SettingsService`; see the "Settings" section of `ARCHITECTURE.md`.
