# fleetcore in Rust: architecture

fleetcore is a whole Apple MDM in one binary on one PostgreSQL database. This directory is its rewrite in Rust. The Go code beside it (NanoMDM and `fleetcore/`) stays the reference for behavior until each piece here replaces it.

## Decisions

| Decision | Why |
| --- | --- |
| One instance is one organization. No tenant ids anywhere. | One organization has one push certificate and one database. A hosting product runs one instance per customer. |
| PostgreSQL only, used directly. No storage port, no second backend. | Postgres is the product's primary database. A port for one implementation costs more than it buys. |
| No broker required. Events are an outbox table read over a Connect stream. | A Postgres commit and a broker publish cannot be made atomic, so the outbox is needed anyway, and it is enough for one consumer. |
| Management API is protobuf over Connect (`proto/fleetcore/v1`). | One contract, generated for Rust and TypeScript; streaming with backpressure. |
| Every instance is the same and holds no state of its own. | Run one process on a laptop or twenty behind a load balancer; nothing changes but the count. |
| Builds and tests run on the build VM (`scripts/remote.sh`), never on a laptop, and never in GitHub Actions. | Owner's rule. |

## The circles

Source dependencies point inward only. Cargo enforces it: a crate cannot use what is not in its `Cargo.toml`.

```
fleetcore (bin: main wires everything)
  ├── fc-http   device endpoints (axum) and the Connect management API
  │     └── fc-api    generated protobuf and Connect code
  ├── fc-push   APNs client            implements fc-app::ports::Pusher
  ├── fc-apple  plists, Mdm-Signature, certificates   (Apple's wire formats to and from domain types)
  ├── fc-app    use cases and ports
  │     └── fc-store  SQL on Postgres (the one detail the use cases use directly)
  └── fc-domain entities and rules: no I/O, no other fleetcore crate
```

| Crate | May depend on | Must never depend on |
| --- | --- | --- |
| `fc-domain` | `serde`, `serde_json`, `time`, `thiserror` | anything that does I/O; any other `fc-*` crate |
| `fc-store` | `fc-domain`, `sqlx` | `fc-app`, `fc-http`, `fc-apple`, `fc-api`, `axum`, `plist` |
| `fc-app` | `fc-domain`, `fc-store` | `axum`, `plist`, protobuf types, `reqwest`, `fc-http`, `fc-apple`, `fc-push`, `fc-api` |
| `fc-apple` | `fc-domain`, `plist`, `cms`, `x509-cert` | `sqlx`, `axum`, `fc-app`, `fc-store` |
| `fc-push` | `fc-domain`, `fc-app` (for the port), an HTTP client | `sqlx`, `axum` |
| `fc-api` | generated code only | every other `fc-*` crate |
| `fc-http` | all of the above | nothing depends on it but the binary |
| `fleetcore` | everything | |

Rules that keep it honest:

- **Rules live in `fc-domain` as pure functions.** A use case loads rows, calls a domain function, and stores what it returns. If a decision can be made without the database, it is made in `fc-domain` and tested there without one.
- **Use cases speak domain types.** No plist, protobuf, HTTP or APNs type appears in an `fc-app` signature. `fc-http` and `fc-apple` translate at the edge.
- **`fc-store` is SQL and nothing else.** It takes and returns domain types, never decides anything, and exposes plain async functions over a `PgPool` or a transaction. It uses runtime queries (`sqlx::query`, `query_as`, `query_scalar`), not the compile-time macros, so the workspace builds without a database.
- **Ports exist only where a fake is needed:** `Pusher` (APNs), `Clock`, `Sealer`, and later Apple Business, Apps and Books and attestation. They are defined in `fc-app::ports`.
- **`main` is the only place that constructs concrete things.**
- **fleetcore knows nothing about Fleet.** It publishes events; whoever wants them reads the stream.

## Running as one, running as many

Every request can be answered by any instance. What makes that true:

- **No leader on the request path.** A device request reads and writes Postgres and nothing else.
- **Shared work is claimed, not assigned.** Background work (wake-ups in `push_queue`, later the reconciler) is taken in batches with `SELECT ... FOR UPDATE SKIP LOCKED`. Two instances never take the same row, and a crashed instance's rows are taken by another.
- **The few single-runner jobs use a lease** (`leases` table): partition housekeeping and Apple syncs. With one instance it always holds the lease.
- **Instances wake each other with `LISTEN/NOTIFY`**, over one `LISTEN` connection per process that `fc-app` owns (see "Staying in step across instances"). A missed notification costs a poll interval, never correctness.
- **In-process caches hold only what is safe to be stale for a moment** (certificate hash to enrollment, push certificate), each with a short lifetime.

A single native binary needs `DATABASE_URL` and nothing else; it runs its own migrations at start.

## Sized for a million devices

- **The command queue is hash-partitioned by enrollment (64 partitions)** with a partial index on pending rows only, so "next command for this device" is one small index lookup however long history grows.
- **A command is stored once.** Queuing it for 500,000 enrollments is one row in `commands` and one set-based `INSERT ... SELECT unnest($1::text[])` into `command_queue`.
- **`last_seen_at` is written in batches.** Each instance collects the enrollments it saw and flushes them every few seconds in one statement, so a check-in storm is not a write storm.
- **Wake-ups go through `push_queue`**, drained with bounded concurrency over a pool of HTTP/2 connections to APNs, with jitter after an outage so a recovering system is not hit by everyone at once.
- **The event log is partitioned by day.** Retention is dropping a partition. It is split into 64 shards by device, so a consumer handles shards in parallel while one device's events stay in order.
- **Connections are bounded.** Each instance has a fixed pool (`FLEETCORE_DB_MAX_CONNECTIONS` for requests and workers, plus the one connection the process holds for `LISTEN`). With many instances put a pooler in front for requests, but note that `LISTEN` needs a session that lasts: the listener must reach PostgreSQL directly or through a pooler in session mode, never PgBouncer in transaction mode.

## Settings

Only what the process needs before it can reach the database comes from the environment: `DATABASE_URL`, `FLEETCORE_DB_MAX_CONNECTIONS`, `FLEETCORE_LISTEN`, `FLEETCORE_API_KEY`, `FLEETCORE_MASTER_KEY` (and `RUST_LOG`, read by the logger). Everything else is a setting: a row in `settings`, read and changed through `SettingsService`, with a built-in default when no row exists. There is no settings file.

- Each setting is defined once in `fc-app` (key, type, default, description, allowed values, whether a restart is needed). Validation is a pure function. An update is all or nothing.
- Every instance holds a snapshot of the settings in memory. A change sends `NOTIFY fleetcore_settings`; every instance reloads within moments. Use cases and workers read the snapshot, never the table, so a setting costs nothing on the request path.
- Changes record who made them (the `X-Actor` header of the management call).
- The binary reads the settings before it serves anything. The device endpoints read `device.cert_source`, `device.cert_header` and `device.max_body_bytes` from the snapshot on every request, so a change applies on the next request. The APNs client is built from `push.apns_url` and rebuilt when it changes; `push.enabled` false makes the push worker claim nothing, so wake-ups stay queued and go out when it is true again.
- `log.format` lives in the database but logging starts before the database is reached, so the process logs text to stderr until the settings are loaded and then installs the configured format. It is read once, at start (`restart_required`).
- `device.cert_source` offers `signature` and `header`. `mtls` is a known name that is refused as not available yet.

## Staying in step across instances

Each process holds one `LISTEN` connection, owned by `fc-app`'s listener task; the HTTP edge does not open another. The listener hears `fleetcore_invalidate`, `fleetcore_settings`, `fleetcore_events` (it wakes the open event streams of that shard through `App::event_signals`) and a periodic heartbeat that tells a quiet connection from a dead one. `/readyz` is 503 while this listener is not connected (and while the database does not answer), and says which. `LISTEN` needs a session that lasts, so the connection must reach PostgreSQL directly or through a pooler in session mode, not through PgBouncer in transaction mode.

Anything an instance caches from the database is dropped by notification, not left to expire. A transaction that revokes something (forgetting an enrollment, a check-out, a new Authenticate, a decision on a certificate exception) sends `NOTIFY fleetcore_invalidate` with the enrollment id; Postgres delivers it to every instance when the transaction commits, and each drops its cached entries for that enrollment. While an instance's listener connection is down it does not use the cache at all, and when the connection comes back it empties the cache and reloads settings. So the cache never decides anything the database would not, and a lost notification cannot leave a revoked device accepted. No broker is involved: Postgres is already the one thing every instance shares.

## Certificate exceptions

By default one certificate serves one device, and a device is only accepted with a certificate on record for it. Two situations break that: a certificate that already serves another device (a shared identity in a hand-made profile, a device restored from another's backup, a migration), and an enrolled device with no certificate on record (enrollments imported from another server). What happens is a setting for each (`auth.duplicate_certificates`, `auth.missing_certificate`): `refuse`, `review` (the default) or `allow`.

A refused request is answered 400, not 401: a 401 has meaning in the MDM protocol and may make a device unenroll, so NanoMDM answers 400 for a missing or refused certificate and so does fleetcore. With `review` the request is refused and recorded in `cert_exceptions`, once per device and certificate, with a count and the devices in conflict. `CertExceptionService` lists them and approves or denies one, several or all pending. The device's next attempt after an approval is accepted and the certificate is put on record, so it is not asked again. Recording is throttled so a device that retries in a loop is not a write per request. The edge passes the certificate's subject with the request (`fc_app::DeviceCert`), taken from the certificate it already parsed to verify the request, and it is stored with the exception so a person can tell what they are deciding.

## The event feed

Events are rows in `events`, written in the same transaction as the change they describe (the transactional outbox). Nothing is published anywhere else, so an event exists if and only if its change committed.

Reading it correctly with many writers needs one trick. Sequence numbers are handed out before commit, so a reader that simply asks for `seq > cursor` can skip an event whose transaction commits late. Each row therefore records its transaction id (`txid`), and a reader only takes rows whose `txid` is below the oldest transaction still running:

```sql
SELECT seq, txid::text, kind, enrollment_id, payload, raw, at
FROM events
WHERE shard = $1
  AND (txid, seq) > ($2::text::xid8, $3)
  AND txid < pg_snapshot_xmin(pg_current_snapshot())
ORDER BY txid, seq
LIMIT $4
```

The cursor is the pair `(txid, seq)`. A stream that has nothing to send emits a heartbeat batch every 15 seconds: no events, and the cursor to resume from. Consumers must accept an empty batch. Delivery is at least once; a consumer stores the cursor in the same transaction in which it handles a batch, which makes handling effectively exactly once.

`sqlx` has no `xid8` type: read it as `txid::text` and parse to `u64`; bind it as text and cast `::text::xid8`.

Day partitions must exist before rows arrive (rows that land in `events_default` block creating the partition that should have held them). Housekeeping creates today's and the next two days' partitions at start and hourly, and drops partitions older than the retention period (7 days by default).

## Device authentication

A device request carries the device's identity certificate one of two ways, chosen by the `device.cert_source` setting: `signature` (the `Mdm-Signature` header, a detached CMS signature over the body; the default, and what works behind any proxy) or `header` (a proxy passes the client certificate in the header named by `device.cert_header`). `mtls` (fleetcore ends TLS itself) is not available yet. On Authenticate the certificate's SHA-256 is recorded for the enrollment (`cert_auth`); every later request must come from a certificate on record for that enrollment. A missing, invalid or refused certificate is answered 400 (see "Certificate exceptions"). Whether the certificate chains to fleetcore's own authority is checked once the SCEP authority exists (milestone 2).

## Milestones

1. **The MDM core** (this milestone, replaces NanoMDM): check-in, command queue, reports, wake-ups, the push certificate, the event feed, the management API, on Postgres. Done when a simulated device can enroll, receive a command and answer it against two instances sharing one database.
2. **Identity:** certificate authority, SCEP, enrollment profiles, ACME with attestation, Apple Business (ADE), account-driven enrollment.
3. **Desired state:** groups, blueprints and the reconciler, declarative management, applicability, Apple's schemas and releases.
4. **Operations:** the JSON command API, workflows and the vault, Apps and Books, metrics, migration from the Go fleetcore.

## Building and testing

```sh
scripts/remote.sh main cargo test --workspace
```

`scripts/remote.sh <name> <command>` copies the workspace to the build VM under `build/<name>`, makes an empty database `fleetcore_<name>`, sets `DATABASE_URL`, and runs the command there. Use a different name per person or agent so builds do not wait on each other. Tests that need Postgres read `DATABASE_URL` and run the migrations themselves.
