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
  ├── fc-dep    Apple Business HTTP client   (no fleetcore dependency; the binary adapts it to fc-app::ports::AppleBusiness)
  ├── fc-pki    certificate authority, SCEP, CMS   (pure functions; the binary adapts it to fc-app::ports::Authority)
  ├── fc-apple  plists, Mdm-Signature, certificates   (Apple's wire formats to and from domain types)
  ├── fc-app    use cases and ports
  │     └── fc-store  SQL on Postgres (the one detail the use cases use directly)
  └── fc-domain entities and rules: no I/O, no other fleetcore crate
```

| Crate | May depend on | Must never depend on |
| --- | --- | --- |
| `fc-domain` | `serde`, `serde_json`, `time`, `thiserror` | anything that does I/O; any other `fc-*` crate |
| `fc-store` | `fc-domain`, `sqlx` | `fc-app`, `fc-http`, `fc-apple`, `fc-api`, `axum`, `plist` |
| `fc-app` | `fc-domain`, `fc-store`, `prometheus-client` (a data structure, no I/O) | `axum`, `plist`, protobuf types, `reqwest`, `fc-http`, `fc-apple`, `fc-push`, `fc-dep`, `fc-api` |
| `fc-apple` | `fc-domain`, `plist`, `cms`, `x509-cert` | `sqlx`, `axum`, `fc-app`, `fc-store` |
| `fc-push` | `fc-domain`, `fc-app` (for the port), an HTTP client | `sqlx`, `axum` |
| `fc-dep` | an HTTP client, `serde`, `time` | every other `fc-*` crate, `sqlx`, `axum` |
| `fc-pki` | RustCrypto crates (`p256`, `p384`, `rsa`, `x509-cert`, `cms`), `ciborium` (the attestation object is CBOR) | any other `fc-*` crate, `sqlx`, `axum`, async code |
| `fc-api` | generated code only | every other `fc-*` crate |
| `fc-http` | all of the above | nothing depends on it but the binary |
| `fleetcore` | everything | |

Rules that keep it honest:

- **Rules live in `fc-domain` as pure functions.** A use case loads rows, calls a domain function, and stores what it returns. If a decision can be made without the database, it is made in `fc-domain` and tested there without one.
- **Use cases speak domain types.** No plist, protobuf, HTTP or APNs type appears in an `fc-app` signature. `fc-http` and `fc-apple` translate at the edge.
- **`fc-store` is SQL and nothing else.** It takes and returns domain types, never decides anything, and exposes plain async functions over a `PgPool` or a transaction. It uses runtime queries (`sqlx::query`, `query_as`, `query_scalar`), not the compile-time macros, so the workspace builds without a database.
- **Ports exist only where a fake is needed:** `Pusher` (APNs), `Clock`, `Sealer`, `AuthorityFactory` and `Authority` (the certificate authority's cryptography), `AcmeCrypto` (ACME's request signatures, certificate requests and Apple's device attestation), `AppleBusinessFactory` and `AppleBusiness` (the Apple Business HTTP client, and the key pair and file of a server token), and later Apps and Books. They are defined in `fc-app::ports`.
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
- **The hot paths have a budget of statements, and a test holds them to it.** A TCP proxy between a test instance and PostgreSQL counts what the instance sends on the wire (`the_hot_paths_stay_within_their_statement_budget` in `crates/fleetcore/tests/e2e.rs`; it fails if a path grows). Measured on warm connections, per device request:

  | Path | Statements | `BEGIN` + `COMMIT` | Round trips | Writes a commit |
  | --- | --- | --- | --- | --- |
  | An authorized Idle, nothing queued, no event due | **1** | 0 | 2 | no |
  | An Idle that is handed a command | **1** | 0 | 2 | no |
  | An Acknowledged that is handed the next command | **4** (lock the queue row, record the answer, write the event, take the next command) | 2 | 7 | yes |

  Every statement is prepared once per connection (the test asserts zero `Parse`s). A round trip is a `Sync` or a simple query: each path costs one more than its statements and transaction control, because sqlx checks a connection each time it goes back to the pool and sqlx 0.8 has no switch for that. The pool used to ping a connection each time it handed one out as well (a third round trip on the one-statement paths); it now does so only for a connection that sat idle for 10 s. Three more rules came out of the 10,000-device run (see "Overload"): handing a command out is a read (`sent_at` is written in batches, like `last_seen_at`), so an Idle that is handed a command is not a commit; events do not `NOTIFY` from inside the transaction that writes them (a notifying transaction takes a database-wide lock at commit and holds it until its commit is durable, so every transaction that wrote an event committed one after another: it was 73% of what PostgreSQL's busy backends waited on); the instance announces new events once every 100 ms for all shards written meanwhile; and a stream of wake-ups is sent in batches (50 ms after the first), so a command costs about two commits (queue it, answer it) instead of five.
- **Connections are bounded.** Each instance has a fixed pool (`FLEETCORE_DB_MAX_CONNECTIONS` for requests and workers, plus the one connection the process holds for `LISTEN`). With many instances put a pooler in front for requests, but note that `LISTEN` needs a session that lasts: the listener must reach PostgreSQL directly or through a pooler in session mode, never PgBouncer in transaction mode.

## Observability

`GET /metrics` (Prometheus text format, needs the API key unless `metrics.public`) is served by `fc-http` from `App::render_metrics`. The metrics library is **`prometheus-client`** (0.26, the current release when this was written), with **one registry per `App`**, not the `metrics` facade with a global recorder. Why: a global recorder is one per process, and the end-to-end tests (and the 10,000-device run) put two instances in one process and read each one's numbers separately; a per-instance registry also keeps the recording calls ordinary method calls on a struct that `fc-app` owns, with no hidden global state. Where recording happens:

- **`fc-domain`** records nothing. It stays pure.
- **`fc-store`** records nothing. It gained four read-only functions the sampler calls (`commands::pending_stats`, `push::queue_stats`, `events::lag`) and migration `0004`, a second partial index on pending queue rows ordered by queue time, so "age of the oldest pending command" is one index probe per partition (`min` over the existing index, ordered by enrollment, would read every pending row).
- **`fc-app`** owns `Metrics` (`metrics.rs`) and records what only a use case knows: commands queued, handed out and answered, events appended, wake-ups by outcome, cache hits, settings reloads, the wait for a database connection.
- **`fc-http`** records what only the edge knows: device requests by endpoint and outcome, check-ins by message type, management calls by service, method and Connect code, refusals at the door, and each open event stream's cursor (a stream registers with `Metrics::open_stream` and leaves it when dropped).

Gauges that describe **shared state** are read from the database by a sampler on every instance every `metrics.sample_seconds`, under no lease: the pending-command count and the age of the oldest (from the partial indexes), the wake-up queue's depth and oldest due age, and, for every stream open on that instance, the lag of that consumer on that shard: the age of the first event after the stream's cursor and the count after it. A counter held in memory can drift (the previous system's queue gauge read 47,211 and never came down); a value read from the table cannot. Gauges of **this process** (pool, cache, listener, uptime) are read at scrape time.

The build's identity (`fleetcore_build_info`, `SystemService/Version`, `--version`, the start-up log line) comes from `crates/fleetcore/build.rs`: the environment (`FLEETCORE_BUILD_COMMIT`, `FLEETCORE_BUILD_TIME`), otherwise `git`, otherwise `unknown`.

## Overload

An instance has a fixed number of database connections and a bounded amount of memory, so under more load than it can serve it must say no early and cheaply, to a caller that can try again later, instead of letting work pile up until everything is slow. The rules:

| What | When | What the caller gets | Why |
| --- | --- | --- | --- |
| A device request | `device.max_in_flight` requests are already being served by this instance (default: 512 times the pool) | 503, `Retry-After` of 15 to 45 s (jittered), before the body is read | A storm waits at the load balancer or on the devices, not as tasks, buffers and half-read bodies in this process. Nothing was checked, parsed or fetched |
| A device request | No database connection came free within `device.db_wait_ms` (default 1 s) | 503, `Retry-After` of 15 to 45 s | A device request is a single-digit number of milliseconds of database work. If a connection is not free within a few of those, the pool is saturated and waiting makes it worse. The wait is bounded at the use case, so a request that is refused has done nothing and holds nothing |
| A management call | No connection within `api.db_wait_ms` (default 2 s) | Connect `unavailable` (HTTP 503) | A person or a product can wait longer than a device, but not forever |
| A wake-up, a worker, the sampler | Wait up to 10 s for a connection | They try again on their own schedule | Background work never competes by failing: it is the work that gives way |

Not refused: event streams (a slow consumer is held back by backpressure, one batch at a time, and costs the server a cursor), `/healthz`, `/readyz` and `/metrics` (the last needs no database to answer).

How it is built. Every use case takes its connection through `App::acquire` / `App::begin`, which wraps `pool.acquire()` in a timeout: the budget is the caller's class (`DbClass::Device`, `Api`, `Background`), so the same use case serves a device with a 1 s budget and the API with 2 s. `fc-http` serves device requests with `App::for_devices()`, a clone of the app whose class is `Device`; `fc-app` stays free of HTTP, and there is no second pool. The in-flight limit is a counter at the edge compared with the setting on every request, so a change applies at once. `Retry-After` is jittered so that devices refused together do not return together.

Why 503: Apple's MDM client treats a 503 with `Retry-After` as "come back later" and does not unenroll; a 4xx may be read as the server rejecting the device (see "Certificate exceptions" for why a refused certificate is 400, never 401).

What to watch: `fleetcore_db_acquire_timeouts_total` and `fleetcore_device_refusals_total` rising mean the instance is turning devices away; `fleetcore_db_pool_in_use_connections` at `fleetcore_db_pool_max_connections` and `fleetcore_db_acquire_wait_seconds` growing say why. The fix is more instances or a bigger pool (and PostgreSQL's own connection limit), not a longer wait.

The pool also stopped checking every connection it hands out: sqlx pings an idle connection on each `acquire` by default, one extra round trip per request, which on a one-statement path doubled its cost. A connection is now pinged only if it was idle for 10 s or more (a connection that went bad while in use fails its own query and is dropped).

### Measured: 10,000 devices

`load_ten_thousand_devices` (README, "The 10,000-device run") on the build VM: 24 vCPUs, 40 GB, release build, **the load generator, both instances and PostgreSQL 16 on that one machine** (stock PostgreSQL configuration: `shared_buffers` 128 MB, `synchronous_commit` on, WAL on the VM's ext4 disk, which other people's builds share). That is not a production layout: the three programs compete for the same cores and the same disk, so the latencies are the simulated device's, measured on the same machine, and the disk's `fdatasync` (p50 2 ms, p99 350 to 400 ms, worst 0.9 to 1.3 s in the runs, probed ten times a second and printed in the report) is what a commit waits for. Load: each device checks in every 30 s and is sent a command about every 60 s (through the API, push, the device, the product), about 670 device requests a second plus 170 commands a second through the API; the product reads 64 shards in parallel at 3 ms per event and stores its cursor.

Why the defaults are what they are. The first defaults were an in-flight limit of eight times the pool and a 250 ms wait. A 10,000-device run driven by the device simulator (one instance, a pool of 20, everything on one machine) refused 3.5% of steady requests and 48% of a reconnect storm with those, while the instance was nearly idle: at most 11 of its 20 connections were in use at any sample, and 13,681 of the refusals were the in-flight limit against 189 for the connection wait. Devices woken together arrive together, and a few hundred requests of a millisecond each are a short queue, not an overload. With the in-flight limit at 512 times the pool and the wait at 1 s the same run had 0 errors in 250,885 requests, the storm included (in-flight peaked at 1,009, storm p99 852 ms), command round trip p95 4.0 s and idle p99 295 ms. The in-flight limit is therefore a guard on memory, and the connection wait is the signal that the database cannot keep up.

The run in full (default phases, two instances of 8 threads and 30 connections each, `device.db_wait_ms` 250, the default at the time):

| Phase | Requests/s | Request p50 / p95 / p99 | Idle p99 | 503 | Errors | Oldest unhandled event | Peak backlog |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Enrollment (20,000 check-ins at 64 in flight) | 1,092 | | | | | | |
| Steady, 300 s | 667 | 0.9 / 123 / 285 ms | 252 ms | 4,512 | 0 | 2.5 s | 206 |
| Reconnect storm, 60 s (every device on a new connection) | 1,000 | 1.7 / 109 / 252 ms | 252 ms | 1,297 | 0 | 1.1 s | 125 |
| Calm, 45 s | 667 | 1.0 / 3.3 / 251 ms | 251 ms | 254 | 0 | 1.5 s | 56 |
| Consumer stall, 60 s | 667 | 0.9 / 2.7 / 69 ms | 41 ms | 23 | 0 | 59.4 s | 12,471 |
| Recovery, 90 s | 704 | 0.9 / 3.3 / 188 ms | 172 ms | 287 | 0 | 1.3 s | 38 |

Enrollment through `/enroll`, SCEP (a 2048-bit test authority; device keys pre-generated, shared by 8; the device's own cryptography is not timed) and Authenticate and TokenUpdate ran at 669, 1,867 and 1,092 a second. The product caught up 1 s after the stall ended (backlog under 200 and the oldest unhandled event under 5 s); the backlog peak was 12,471 events. Command round trip (enqueue to the product having handled the `command_result` event): p50 271 ms, p95 1.04 s in the steady state, 0.70 s in the storm.

| Pass mark | Result |
| --- | --- |
| Oldest undelivered event younger than 120 s | **pass**: 59.4 s at its worst, which is the 60 s stall; 2.5 s or less otherwise |
| Command round trip p95 under 30 s | **pass**: 0.99 s (steady state and storm) |
| Device Idle request p99 under 3 s | **pass**: 252 ms |
| Error rate near zero | **0 errors, but not met as strictly counted**: 6,373 of 393,507 requests (1.6%) were refused with 503 and `Retry-After` because no connection came free in 250 ms. Those are the instance doing what "Overload" says; a device tries again 15 to 45 s later. They come in waves that line up with `fdatasync` stalls of the disk (worst 880 ms in this run): PostgreSQL's busy backends spent 81% of their time waiting on the WAL write lock. The same load with `device.db_wait_ms` 1000 refused 0.29% (and Idle p99 was 0.72 s). Two more runs of the same configuration refused 1.1% and 0.5%: how often depends on how the shared disk behaved that minute |

What the first run found and what changed (the same run, before; the rest of this table is in the order the causes were found):

| Finding | Evidence | Change | Effect |
| --- | --- | --- | --- |
| Every transaction that wrote an event waited in line for a database-wide lock | 72.7% of PostgreSQL's busy backends waiting on `Lock:object` (the lock `NOTIFY` takes at commit and holds until the commit is durable); 4.4% of requests refused | Events are written without `NOTIFY`; the instance announces the shards written every 100 ms in one statement of its own | `Lock:object` 73% to under 2%. (Alone it did not cut the refusals: the commits then queued on the log's write lock, 90% of the busy backends' wait, which is what the next two rows reduce) |
| Three commits for each command that did not have to be | One flush of the log per `Idle` that handed out a command (`sent_at`), two per wake-up (a round for every enqueue) | `sent_at` is written in batches like `last_seen_at` (handing out is a read); the push worker waits 50 ms after being woken so one round covers many | About two commits a command (queue, answer) instead of five |
| Cold pool | The first burst of requests got 503 while connections were still being opened | The pool opens 8 connections at start | |
| Streams ended by a busy database | The product reconnected 156 times in a run | A stream waits and retries on `unavailable` instead of ending | 0 reconnects |

Before and after, the same steady state, 10,000 devices: requests refused 4.41% to 1.62%; the pool's wait for a connection at p99 416 ms to 272 ms (p95 128 ms to 4.7 ms); the oldest pending command (peak) 87 s to 56 s; command round trip max in the steady state 56 s to 59 s (a command whose wake-up was refused waits for the device's next check-in). The disk is the limit now: PostgreSQL's log on this VM sustains roughly 1,000 flushes a second, the run asks for about 500 to 800 and stalls for up to a second now and then.

What this does not show: a real disk (NVMe or a battery-backed controller) should not stall like this one, and with the instances, the load generator and PostgreSQL on separate machines the CPU numbers would look different; both instances used about 0.1 core each (26 CPU-seconds in 300 s) and PostgreSQL about 0.9 core, so CPU was not the limit.

## Settings

Only what the process needs before it can reach the database comes from the environment: `DATABASE_URL`, `FLEETCORE_DB_MAX_CONNECTIONS`, `FLEETCORE_LISTEN`, `FLEETCORE_API_KEY`, `FLEETCORE_MASTER_KEY` (and `RUST_LOG`, read by the logger). Everything else is a setting: a row in `settings`, read and changed through `SettingsService`, with a built-in default when no row exists. There is no settings file.

- Each setting is defined once in `fc-app` (key, type, default, description, allowed values, whether a restart is needed). Validation is a pure function. An update is all or nothing.
- Every instance holds a snapshot of the settings in memory. A change sends `NOTIFY fleetcore_settings`; every instance reloads within moments. Use cases and workers read the snapshot, never the table, so a setting costs nothing on the request path.
- Changes record who made them (the `X-Actor` header of the management call).
- The binary reads the settings before it serves anything. The device endpoints read `device.cert_source`, `device.cert_header` and `device.max_body_bytes` from the snapshot on every request, so a change applies on the next request. The APNs client is built from `push.apns_url` and rebuilt when it changes; `push.enabled` false makes the push worker claim nothing, so wake-ups stay queued and go out when it is true again.
- `log.format` lives in the database but logging starts before the database is reached, so the process logs text to stderr until the settings are loaded and then installs the configured format. It is read once, at start (`restart_required`).
- `device.cert_source` offers `signature` and `header`. `mtls` is a known name that is refused as not available yet.

## Staying in step across instances

Each process holds one `LISTEN` connection, owned by `fc-app`'s listener task; the HTTP edge does not open another. The listener hears `fleetcore_invalidate`, `fleetcore_settings`, `fleetcore_authority` (the certificate authority was replaced: reload it), `fleetcore_events` (it wakes the open event streams of that shard through `App::event_signals`; the instances that write events send it from a worker, coalesced, not from inside the writing transaction) and a periodic heartbeat that tells a quiet connection from a dead one. `/readyz` is 503 while this listener is not connected (and while the database does not answer), and says which. `LISTEN` needs a session that lasts, so the connection must reach PostgreSQL directly or through a pooler in session mode, not through PgBouncer in transaction mode.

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

A device request carries the device's identity certificate one of two ways, chosen by the `device.cert_source` setting: `signature` (the `Mdm-Signature` header, a detached CMS signature over the body; the default, and what works behind any proxy) or `header` (a proxy passes the client certificate in the header named by `device.cert_header`). `mtls` (fleetcore ends TLS itself) is not available yet. On Authenticate the certificate's SHA-256 is recorded for the enrollment (`cert_auth`); every later request must come from a certificate on record for that enrollment. A missing, invalid or refused certificate is answered 400 (see "Certificate exceptions"). With `auth.require_own_certificates` (the default) an Authenticate is accepted only from a certificate fleetcore's own authority issued: see "Enrollment" below and "How the two certificate settings interact".


## Enrollment

fleetcore enrolls devices itself: a certificate authority, SCEP and the enrollment profile are part of the binary, on the same database.

**The authority.** Each instance holds the authority in memory. On start, an instance that finds none makes it: it takes a database advisory lock, so however many instances start together exactly one generates the key and the rest wait and load it; the certificate and the key sealed with the master key go into the `authority` table (one row, `id = 1`) and an `authority_created` event is written. The key is generated on a blocking thread (RSA, a few seconds), and `/readyz` is 503 ("certificate authority not ready") and nothing is served until the authority exists. **The key is always RSA 4096 bits.** There is no setting, flag, environment variable or API for it: `fc-pki`'s `generate_ca` takes no size, and loading a stored authority whose key is smaller is refused with an error, so a weaker authority cannot be slipped in through the database. (Only test builds, through a `test-util` cargo feature that no server build enables, can make or load a small one.) The name comes from the settings `ca.common_name` and `ca.organization`, used once, at creation. A change to the stored authority sends `NOTIFY fleetcore_authority` and every instance reloads it. Devices get 2048-bit keys, Apple's SCEP payload default. At 4096 bits one enrollment costs the authority two private-key operations (unwrapping the request, signing the certificate) and signing the reply; see the README for measured numbers.

**Codes.** `EnrollmentLinkService/Mint` makes a code: random, shown once, stored only as a SHA-256 hash, with an expiry (one hour unless asked, 30 days at most), a number of uses (one unless asked) and free-form parameters (a small JSON object). `Revoke` stops a code and deletes its unused challenges; `List` shows each as active, expired, used up or revoked. Expired codes and challenges are pruned by the housekeeping worker.

**The profile.** `GET /enroll?code=...` (no API key) counts one use of the code and makes a one-use SCEP challenge (or, for a link that chooses ACME, an ACME grant: see below) for it in one statement, so two requests for the last use cannot both get a profile (the second waits for the row and finds none left). An unknown, expired, used-up or revoked code answers the same bare 404. What the server still lacks (`server.public_url`, a push certificate, an authority) is checked first and answered 503 with the reason, without spending the code. The profile is built from `server.public_url` (the MDM and check-in URLs, with the code's parameters as query parameters, and `<public>/scep`), the topic of the stored push certificate, the authority's SHA-1 fingerprint as `CAFingerprint`, and `enroll.organization`; encoded by `fc-apple`, signed with the authority (CMS) unless `enroll.sign_profiles` is false. `EnrollmentLinkService/Profile` returns the same bytes for a code (and counts the use), so a product can serve the profile itself. With `enroll.open` true, `GET /enroll` works without a code: an open enrollment, whose challenges belong to no code. User Enrollment and account-driven modes can be stored on a code, but a code does not hand out their profile (a person enrolls through account sign-in, below): the use is given back.

**Parameters.** The code's parameters ride in the query of the profile's `ServerURL` and `CheckInURL`, so every request the device makes carries them. The edge reads them (bounded) and every event the request produces has them as `url_params` in its payload: the first `token_update` of an enrollment tells a product which code, and so which parameters, it came from. The `certificate_issued` event carries the parameters as well, and the `authenticate` event the `link_id`.

**SCEP.** `/scep` (GET and POST; `GetCACaps`, `GetCACert`, `PKIOperation` with the message in the POST body or base64 in the `message` parameter) opens the message with the authority (`fc-pki`), then `fc-app` decides:

- A PKCSReq needs a challenge that exists, has not expired and is unused. It is consumed with `DELETE ... RETURNING` inside the transaction that records the certificate, so two devices presenting one challenge cannot both win, and a certificate that cannot be made gives the challenge back.
- A RenewalReq needs no challenge. Its signer must be a certificate this authority issued, on record, not revoked and not expired, and the request must keep the certificate's common name. The renewed certificate inherits the code and the device, and is put on that device's record at once, so the device needs no new Authenticate.
- Every refusal is a failure CertRep (HTTP 200) with the failInfo that fits (badRequest for a challenge, badCertId for a signer that is not ours or was revoked, badTime for an expired one); only what is not SCEP at all is an HTTP error. The reply is signed with SHA-256 and its outer SignedData carries the issued certificate and the authority's, as the Go server's does (DER sorts the set, so the order is not the Go server's). The challenge and the message are never logged.
- The certificate is valid for `ca.device_cert_days` (365) and recorded in `issued_certs` (serial, SHA-256, subject, common name, expiry, the code, the device it is bound to, the certificate it renewed, and revocation); a `certificate_issued` event is written.

**What binds a certificate to a device.** The rule is the Go server's, plus one thing. The certificate must chain to this authority and be one it issued (`issued_by`, checked once, at Authenticate). The first Authenticate that passes records its SHA-256 for the device in `cert_auth` (every later request must come from a certificate on record for the enrollment, as before) and binds the certificate to the device in `issued_certs.enrollment_id`. One certificate serves one device: another device presenting it is "a certificate that already serves another device", and the duplicate rule decides (refuse, review, allow), even after the first device checked out and its `cert_auth` rows are gone, because the binding in `issued_certs` stays until the enrollment is forgotten. The common name is not what binds it (a device puts its UDID there, but the Go server does not check it either, and a UDID is not available to every enrollment type); it is only a hint in events. Revoking a certificate marks it revoked in `issued_certs` and deletes it from `cert_auth` in one statement, and the same statement sends `fleetcore_invalidate` for each device, so every instance drops its cached acceptance when the transaction commits (the instance that revoked it at once); a revoked certificate is refused on every later request and on Authenticate, whatever `auth.missing_certificate` and `auth.duplicate_certificates` say.

**Management.** `AuthorityService` (`Get`: the certificate as PEM, its subject and its SHA-256 and SHA-1 fingerprints; `ListCertificates`, paged, filtered by state, device or code; `RevokeCertificates` by serial, device enrollment or code) and `EnrollmentLinkService` run behind the API key, with `X-Actor` as the actor. Events: `authority_created`, `enrollment_link_minted` (never the code), `enrollment_link_revoked`, `certificate_issued`, `certificate_revoked`.

**Tables** (migration 0003): `authority`, `enrollment_links`, `scep_challenges`, `issued_certs`. (Migration 0005 adds `params` to `scep_challenges`, below; migration 0006 adds the ACME and account-driven tables and the identity-source and origin columns, see "ACME with device attestation".)

### ACME with device attestation

A profile can ask for the identity certificate over ACME (RFC 8555) instead of SCEP, with Apple's Managed Device Attestation: the key is made in the Secure Enclave, Apple's attestation servers vouch for the device and the key, and the server checks that evidence before it issues anything. The sources, and every assumption about Apple's behavior that no device has confirmed, are in `crates/fc-pki/ACME-NOTES.md`.

**Choosing it.** `enroll.identity_source` (`scep`, the default, or `acme`) is the default for every profile fleetcore hands out. An enrollment link (`MintEnrollmentLinkRequest.identity_source`), an Apple Business profile (`CreateAdeProfileRequest` and `RedefineAdeProfileRequest.identity_source`) and an account-driven grant (`MintAccountGrantRequest.identity_source`) each override it for themselves; the most specific wins (`fc_domain::IdentityKind::resolve`). The ACME payload is `ECSECPrimeRandom` 384, `HardwareBound` always, `Attest` as the policy says, `DirectoryURL` `<server.public_url>/acme/directory`, and `ClientIdentifier`: a one-use grant.

**The one-use grant.** What a SCEP challenge is to SCEP, the profile's `ClientIdentifier` is to ACME: a random secret stored only as a hash (`acme_grants`), made in the same statement that counts a use of the link (`links::take_use`; a link's use produces a challenge or a grant by its identity source), for an open enrollment, for an Apple Business request, or for an account-driven profile. The device names it as the one identifier (`permanent-identifier`) of its order; it is spent by `DELETE ... RETURNING` in the transaction that creates the order, so two orders cannot share it, and revoking the link deletes the unspent ones. It carries the link, the parameters the profile's URLs carry, how the enrollment came in (`origin`) and what the device must turn out to be (`expected`: an Apple Business device's serial number and UDID, from its Setup Assistant request). A device that repeats `new-order` gets its order back.

**The server** (`fc-pki` for the protocol and the crypto, `fc-app/src/acme.rs` for the rules, `fc-http/src/acme.rs` for HTTP): `GET /acme/directory`, `HEAD`/`GET /acme/new-nonce`, and POST `new-account`, `new-order`, `account/{id}` (and `/orders`), `order/{id}`, `order/{id}/finalize`, `authz/{id}`, `chall/{id}`, `cert/{id}`. Requests are flattened JWS (ES256, ES384 or RS256); every answer, an error too, carries a `Replay-Nonce`, and an error is a problem document with RFC 8555's type and status (`orderNotReady` is 403). A request's `url` header must be the address the server believes it is at (`server.public_url`), and an account may read only its own orders. The device-facing endpoints use the device class of connections and the in-flight limit like the rest.

**Nonces.** A nonce is the sealed pair (expiry, random id): issuing one writes nothing, any instance can check one, and using one inserts its id, whose primary key refuses a second use on every instance. The reasoning for a million devices is in the notes: a table of *issued* nonces is a write per response; this is one small write per request, the least RFC 8555 6.5 allows. Used ids are pruned after `acme.nonce_seconds`.

**The challenge** is `device-attest-01`: `{"attObj": <base64url CBOR>}` with `fmt: "apple"` and `attStmt.x5c: [leaf, intermediate]`. `fc-pki::verify_attestation` checks the chain to Apple's Enterprise Attestation Root CA (embedded; `acme.trust_roots_pem` replaces it, as `ade.trust_roots_pem` does for Apple Business; the validity of every certificate; each issuer a CA), the freshness code (the SHA-256 of the challenge's token) and that the attested key is a P-256 or P-384 key, and returns the key and the device's properties (serial number, UDID, versions, security posture). `fc-app` then compares what it says with the order (`fc_domain::acme::check_expected`) and, for an Apple Business order, with the token's device list. The outcome is decided inside the request: the challenge is `valid` or `invalid` when the answer returns, and the order with it.

**Policy** (settings): `acme.attestation` for device enrollments, `acme.user_enrollment_attestation` for User Enrollments (Apple omits the serial number and UDID there, so the attestation can vouch for the key, not for which device it is). `require` (default for devices): the profile asks, and nothing is issued without evidence that holds, whose serial number is the expected one; a response with no evidence is not an answer and the order stays open. `prefer` (default for User Enrollment): the profile asks, evidence that is sent must hold, a device that sends none is served and recorded as not attested. `off`: the profile does not ask (`Attest` false; the key stays hardware bound), the order is ready at once and the grant is the only proof. `acme.match` (`enforce`, default) switches the comparison with the order and with the Authenticate.

**Finalize** locks the order row (`SELECT ... FOR UPDATE`), checks the CSR's key against the attested key (`badCSR` otherwise; the order stays ready), issues through the `Authority` port (`issue_for_csr`: the request's subject and key, nothing else; an EC key gets `digitalSignature` only), records the certificate and marks the order valid in one transaction. A second `finalize`, concurrent or later, waits on the row, finds the order valid and gets `orderNotReady`. The authority's own key is unchanged: RSA 4096, signing certificates for RSA or EC (P-256, P-384) subject keys.

**What is recorded.** `issued_certs` gained `issued_via` (`scep` or `acme`), `attested` (what the attestation vouched for, as `jsonb`) and `origin` (how the enrollment came in: `{"source": "link" | "open" | "ade" | "account", ...}`); the certificate is subject to the same revocation and own-certificate checks. The `certificate_issued` event carries them, and the link's or Apple Business request's parameters as it does for SCEP, so the first `token_update` says where the enrollment came from. At Authenticate, a certificate whose key was attested must belong to the device the attestation names (serial number and UDID against the message's), under `acme.match`. `EnrollmentOriginService` reads how each enrollment came in from its newest certificate. Events: `acme_order_created` and `acme_attestation` (with the outcome and the facts) beside `certificate_issued`.

**Housekeeping** (`acme_store::prune`, under the housekeeping lease, in batches of 5,000 with at most 100 batches a round): used nonces past their expiry, expired grants, orders finished or expired more than `acme.retention_seconds` ago (a day by default), accounts older than that with no order. The certificate stays on record in `issued_certs`; the DER the order keeps for `GET cert/{id}` goes with the order. A million enrollments leave no more dead rows than a day's worth.

**Metrics** (no device, order or account in a label): `acme_orders_total{outcome}` (`opened`, `repeated`, `refused`), `acme_attestations_total{outcome}` (`verified`, `absent`, `refused_chain`, `refused_freshness`, `refused_malformed`, `refused_key`, `refused_mismatch`), `acme_certificates_total{outcome}` (`attested`, `unattested`), `acme_nonces_total{outcome}` (`issued`, `used`, `replayed`, `expired`, `invalid`), `acme_pruned_total{kind}`; and the ACME endpoints in `device_requests_total{endpoint}` (`acme_directory`, `acme_nonce`, `acme_account`, `acme_new_order`, `acme_fetch`, `acme_challenge`, `acme_finalize`).

**Measured** (build VM, release build, PostgreSQL and both instances on the one machine, a 2048-bit test authority, `acme_enrollment_throughput`): 400 devices, 32 in flight through two instances, the whole exchange of a device (account, order, authorization, attestation, finalize, certificate: seven requests): about 570 enrollments a second, per device p50 49 ms, p95 77 ms. Attestation is verified with ECDSA (three P-384 verifications of the chain and the leaf), cheap beside the authority's signature; the production authority's 4096-bit signature costs about six times the 2048-bit one measured here (6.3 ms against 1.0 ms), so the figure is an upper bound.

### Account-driven enrollment

Apple's account sign-in (Settings, "Sign in with Managed Apple Account"): the device finds the server from the domain of the person's account, authenticates the person through a web sign-in, and is given an enrollment profile with the Managed Apple Account in it. `mdm-byod` is a User Enrollment (a person's own device; `EnrollmentMode` `BYOD`, no `AccessRights`, identified by `EnrollmentID`), `mdm-adde` an account-driven device enrollment (`ADDE`, full rights, identified by UDID). One instance serves one organization; the settings are `account.enrollment_types` (`off`, `byod`, `adde`, `both`), `account.base_url` (default `server.public_url`) and `account.login_url`.

**The flow**, from Apple's documentation (the sources and what it does not say are in the notes): (1) `GET /.well-known/com.apple.remotemanagement` answers `{"Servers": [{"Version": "mdm-byod", "BaseURL": ".../enroll/account/byod"}]}` (one entry; with `both` the answer is `mdm-byod` unless the request says `?type=adde`, which a product that decides per person puts on the redirect it answers the discovery URL with). (2) The device POSTs its signed machine info (`LANGUAGE`, `PRODUCT`, `VERSION`) to `BaseURL`; with no good bearer token the answer is **401** with `WWW-Authenticate: Bearer method="apple-as-web", url=".../enroll/account/authenticate"`: the one 401 a device is ever answered, because Apple requires it; everything else refused is 400, 403, 404 or 503. (3) The device's web sign-in opens that address; (4) the browser is sent on to the product's sign-in page (`account.login_url`) with `user-identifier` and `return_url`; (5) the product authenticates the person its own way and mints a grant (`AccountEnrollmentService/MintGrant`); (6) the browser comes back to `return_url` with `&grant=...`; fleetcore exchanges the grant once for an access token and answers 308 to `apple-remotemanagement-user-login://authentication-results?access-token=...`; (7) the device POSTs again with `Authorization: Bearer <token>` and is given its profile, with `AssignedManagedAppleID`, an identity payload (SCEP or ACME, by the same choice as above) and the one-use credential for it, made in the transaction that counts the fetch (a token fetches the profile up to five times). The URLs of the profile carry the product's parameters, `account_grant` and `account_mode`, so the device's first events say where it came from.

**fleetcore does not own user identity**, so step (4) to (6) is the port `AccountAuthenticator` (`fc-app/src/account.rs`): `authenticate` (the web sign-in request: where to send the browser, or the access token) and `authorize` (is this bearer token good for this kind of enrollment, and for whom; it runs inside the transaction that makes the profile, so what it spends is given back if the profile cannot be made). The adapter that ships is `GrantAuthenticator`: the product authenticates the person and the grant is its word for it; a grant is one-use, lasts minutes (`account.grant_seconds`, at most an hour), is stored as a hash, and is exchanged for an access token that lasts `account.token_seconds` and is also a hash. A grant can be revoked until the token has fetched the profile.

**An OpenID Connect adapter** would implement the same port, not build on the grant: `authenticate` redirects the browser to the identity provider's authorization endpoint (state and PKCE kept in a table like `account_grants`) and, when the browser returns with a code, exchanges it, maps the ID token's claims to the person's Managed Apple Account, and answers `Complete` with the access token (the provider's own, or one it mints for it); `authorize` validates the bearer (the signature against the provider's keys, or token introspection) and returns who it stands for. `App::set_account_authenticator` swaps it in; nothing else changes. It is not built.

**Management API**: `AccountEnrollmentService` (`MintGrant`, `ListGrants`, `RevokeGrant`). Events `account_grant_minted`, `account_grant_revoked`, `account_enrollment_started` (never the grant or a token). Metrics `account_grants_total{outcome}` and `account_enrollments_total{outcome}`.

### What each kind of enrollment may be sent

A User Enrollment gives the organization only a fixed set of commands and queries; the device answers the rest with an error, so queuing them only fills a person's queue with failures. `fc_domain::restrict::check_command` says which are allowed per `EnrollmentKind` (the table is Apple's, `apple/device-management` `userenrollment.mode` per command and per `DeviceInformation` query; a command Apple lists nowhere is refused), and `App::enqueue` applies it inside its transaction: one statement finds the restricted enrollments among the ids, and a command that any of them may not be sent refuses the whole call with `invalid_argument` naming the command, the enrollment and the rule (nothing is queued, not even the command). There is no setting to turn the check off. The edge reads `Queries` out of a `DeviceInformation` plist (`Command.queries`). Other kinds (device, user channel, Shared iPad) have no restrictions.

**How an enrollment came in** is read, not stored twice: `EnrollmentOriginService` joins an enrollment to its newest certificate (`issued_certs.enrollment_id`, bound by Authenticate) and reports the source (link, open, Apple Business, account sign-in; none for an enrollment with no certificate of this authority), SCEP or ACME, whether the key was attested, and what the attestation said.

### Apple Business (Automated Device Enrollment)

A device the organization bought and assigned to this server in Apple Business enrolls itself in Setup Assistant, with no code. `AppleBusinessService` manages it; the use cases are in `fc-app/src/ade.rs`, the pure rules in `fc-domain/src/ade.rs`, the SQL in `fc-store/src/ade.rs` (migration `0005`).

**Tokens.** One instance may hold several server tokens (one for each Apple Business "MDM server"), each with a unique name. `CreateToken` makes a key pair (RSA, on a blocking thread; the private key is stored sealed) and returns the public certificate to upload to Apple Business. Apple then offers an encrypted server token, a `.p7m` file: `PutToken` opens it with that key (or with a replacement key made by `RotateToken`, which then becomes the token's key), checks that it parses and has not expired, and stores the decrypted token sealed with the master key. A token that was renewed against the same certificate needs nothing but a new `PutToken`. `ListTokens` shows each token's expiry, the organization and MDM server Apple says it belongs to (its account call), the default profile and the sync state. `DeleteToken` removes the token with its profiles and devices (not at Apple). Expiry is a metric (`fleetcore_ade_token_expiry_seconds`, the soonest, read from the database) and an `ade_token_expiring` event for each token within `ade.expiry_warning_days`, repeated daily until it is replaced (one instance announces, under a lease and an `UPDATE ... RETURNING` claim).

**The sync.** Every instance runs a worker; for each token that is due (`ade.sync_interval_seconds` since its last sync started, or a `SyncNow` since) it takes the lease `ade-sync:<token id>` (two minutes, renewed for every page and released at the end), so one instance syncs a token at a time and an instance that dies mid-run is replaced by another within two minutes, resuming from the cursor stored with the last page. A process also keeps a set of tokens it is syncing, because a lease alone would let the same process start a second sync of one token. Each token's sync is a task of its own, so a large first sync does not hold up another token.

A run asks Apple for a *fetch* from the stored cursor; Apple answers `EXHAUSTED_CURSOR` when that cursor had already finished a fetch, and the run goes on with a *sync* from it. A finished fetch goes straight on to one sync. `EXPIRED_CURSOR` or `INVALID_CURSOR` clears the stored cursor and fetches the whole list again; because devices Apple dropped in the meantime are not in that list, the token's `epoch` is increased and, when that fetch ends, devices of an older epoch are marked deleted (and announced). The decisions are pure functions (`fc_domain::ade::decide`), tested with no database.

A page is one transaction: the devices in one `INSERT ... ON CONFLICT` over `unnest`ed arrays (a record older than what is stored, by `op_date`, is dropped; an identical one is written but not announced), their events in one more statement (`events::append_many_quiet`), the default-profile marking in one, the cursor in one, plus `BEGIN`, `COMMIT` and the lease: **the same statements for ten devices and for a thousand** (`a_page_costs_the_same_statements_whatever_its_size` counts them with the `sqlx::query` events). A crash between the transaction and the next call repeats at most that page.

**What a person sees.** The token's `sync_state`: `ok`, `never`, `token_rejected`, `terms_not_signed`, `access_denied`, `unavailable` (Apple not reached; tried again), `error`, with `sync_message` and `sync_advice` ("Apple's terms and conditions need accepting..."). The distinction comes from `fc-dep`: a refused sign-in used to become `Unauthorized` whatever Apple said; `T_C_NOT_SIGNED` is now `TermsNotSigned`, `ACCESS_DENIED` is `AccessDenied`, a refusal about the request itself (404, 405, 406, 415, `USER_AGENT_*`) stays a client error, and the rest is a rejected token. A change of state is an `ade_sync_state` event.

**Devices.** `ade_devices` holds what Apple lists (serial number, model, description, color, asset tag, family, OS, profile status and uuid, the assigned, pushed and assigned-to-us times, and the last operation and its date) with what fleetcore wants and what happened when it asked: `desired_profile_id`, `assign_state` (`pending`, `success`, `throttled`, `failed`, `not_accessible`, `removed`), message and retry time. Events `ade_device_added`, `ade_device_modified`, `ade_device_deleted` are written in the transaction of the change; **the serial number is the event's `enrollment_id`** (the device has no enrollment yet, and it fixes the shard), and the payload holds the facts and the token. `ListDevices` filters by token, profile status and serial prefix (a range on a bytewise-sorted column, so it uses the index) and pages by `(token, serial)` keyset.

**Profiles.** A profile is the settings Apple's "Define a Profile" call takes (`fc_domain::ade::AdeProfileSettings`, checked against Apple's documented limits before a call), stored per token; fleetcore sets the profile's `url` to `<server.public_url>/enroll/ade/<profile id>`, so the profile's id is in the path the device posts to. Defining is `AppleBusiness::define_profile`, which is not repeatable: a timeout or 5xx comes back as an **unknown outcome**, recorded as `define_state = unknown` (with the old uuid kept, if any). Nothing in Apple's API lists profiles, so the only reconciliation is the next attempt, which defines the profile again and records the uuid it gets back; the earlier attempt may leave an unused duplicate on Apple's side. An assignment does not go ahead with a profile that is not defined. Apple refusing a definition (a 4xx) is an error and the profile is not kept; any other failure keeps it as `pending` for `RedefineProfile`. `AssignProfile` sends serial numbers to Apple 1000 at a time and records Apple's answer for each (`THROTTLED` with its `retry_after_seconds` is recorded and offered again by the next sync pass when due); a serial the token's list does not hold is `not_found` and is not sent. `RemoveProfile` clears the assignment at Apple. A token's **default profile** (`SetDefaultProfile`, with `auto_assign`) is marked wanted, in the same transaction as the page, for devices that are new to fleetcore and have no profile; the assignment pass at the end of each run sends them. `ade.auto_assign` is the master switch over every token.

**The device in Setup Assistant.** `POST /enroll/ade/{profile}` reads the body (a CMS message that carries the machine info, signed by the device's own Apple-issued certificate), verifies the signature (`fc-apple::decode_ade_message`), then that the signer chains to Apple's root (the Apple Root CA certificate is built in; `ade.trust_roots_pem` replaces it, for tests), then asks `fc-app` (`ade_handout`): the profile must exist, and the serial number must be one the profile's token lists and has not deleted, unless `ade.unknown_serials` is `allow` (the event then says `"listed": false`). It then goes through the same path as an enrollment link: a one-use SCEP challenge, the same profile (`HandoutContext::profile`), signed by the authority. The profile's MDM and check-in URLs carry `ade_token`, `ade_profile` and `ade_serial` as query parameters, as a link's parameters ride, so every request of the device has them as `url_params` in its events, including the first `token_update`; the challenge stores the same parameters (`scep_challenges.params`), so the `certificate_issued` event has them as `params`. An `ade_enrollment_started` event records the handout. **Every refusal is 400, never 401**: an unreadable or unsigned body, a certificate that does not chain to the root, an unknown profile or serial.

**Metrics** (see the README): `ade_tokens`, `ade_token_expiry_seconds`, `ade_sync_runs_total`, `ade_sync_pages_total`, `ade_devices_written_total`, `ade_cursor_restarts_total`, `ade_assignments_total`, `ade_profile_defines_total`, `ade_enrollments_total`, `ade_sync_duration_seconds`, `ade_token_expiry_announcements_total`. No label names a token, a device or a profile. **Settings:** `ade.sync_interval_seconds`, `ade.page_size`, `ade.auto_assign`, `ade.unknown_serials`, `ade.expiry_warning_days`, `ade.api_url`, `ade.rate_limit_per_second`, `ade.trust_roots_pem`. **Events:** `ade_token_created`, `ade_token_stored`, `ade_token_deleted`, `ade_token_expiring`, `ade_sync_state`, `ade_device_added`, `ade_device_modified`, `ade_device_deleted`, `ade_profile_defined`, `ade_profiles_assigned`, `ade_enrollment_started`. **Tables** (migration 0005): `ade_tokens`, `ade_profiles`, `ade_devices`.

What has never run against Apple (it needs an Apple Business account with a server token): see `crates/fc-dep/APPLE-API.md` for the client, and the report of this milestone for what fleetcore itself assumes: that Apple accepts the self-signed certificate `fc-pki` makes for the token key, that it posts to a profile's `url` with its path intact, that the device certificate chains to the Apple Root CA by the intermediates the message carries, and that sign-in refusals read as described above.

### How the two certificate settings interact

`auth.require_own_certificates` (default true) and the certificate-exception settings (`auth.duplicate_certificates`, `auth.missing_certificate`) answer different questions, and the first is asked first:

1. *Is this certificate ours?* With the setting on, an Authenticate whose certificate the authority did not issue, or that is not on record, or was revoked, is refused 400 and **nothing is recorded**: no enrollment, no event, no exception. This closes the gap where any self-signed certificate could re-Authenticate a known device. Only Authenticate is checked this way; later requests are matched against `cert_auth`, which only an accepted Authenticate writes.
2. *Whose is it?* A certificate that passes (1) goes on to the exception rules: a certificate already serving another device follows `auth.duplicate_certificates`, and an enrolled device with no certificate on record follows `auth.missing_certificate`; `review` keeps the request for a person to approve or deny, exactly as before. A revoked certificate is refused in either case and never recorded.

With the setting **off**, step (1) is skipped and the exception flow covers what it always covered: certificates from elsewhere (a hand-made profile, another authority, enrollments imported from another server). The default is on; turn it off to migrate devices whose identity came from another authority, and on again when they have re-enrolled.

## Milestones

1. **The MDM core** (this milestone, replaces NanoMDM): check-in, command queue, reports, wake-ups, the push certificate, the event feed, the management API, on Postgres. Done when a simulated device can enroll, receive a command and answer it against two instances sharing one database.
2. **Identity**, in two parts:
   - **2a:** certificate authority, SCEP, enrollment codes and profiles, the own-certificate rule, certificate revocation, and Apple Business (Automated Device Enrollment): server tokens, the device sync, enrollment profiles and the device in Setup Assistant (done: see "Enrollment" and "Apple Business"; never run against Apple itself).
   - **2b:** ACME with Apple's device attestation, and account-driven enrollment (User Enrollment, account-driven device enrollment), with the restricted command set of a User Enrollment (done: see "ACME with device attestation", "Account-driven enrollment" and "What each kind of enrollment may be sent"; never run against a real device).
3. **Desired state:** groups, blueprints and the reconciler, declarative management, applicability, Apple's schemas and releases.
4. **Operations:** the JSON command API, workflows and the vault, Apps and Books, migration from the Go fleetcore. (Metrics and overload behavior are done: see "Observability" and "Overload".)

## Building and testing

```sh
scripts/remote.sh main cargo test --workspace
```

`scripts/remote.sh <name> <command>` copies the workspace to the build VM under `build/<name>`, makes an empty database `fleetcore_<name>`, sets `DATABASE_URL`, and runs the command there. Use a different name per person or agent so builds do not wait on each other. Tests that need Postgres read `DATABASE_URL` and run the migrations themselves.
