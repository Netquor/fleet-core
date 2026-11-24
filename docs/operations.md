# Operating fleetcore

What to set before real devices enroll, what to watch, and what to do about keys, certificates, backups and upgrades. The endpoints are in [api-reference.md](api-reference.md), the options in [fleetcore.md](fleetcore.md#configuration), the day-to-day calls in [operations-guide.md](operations-guide.md). Things this repository could not prove (they need a real device or Apple's services) are marked **unverified**.

## Before the first real device

| Set | Why |
| --- | --- |
| `FLEETCORE_URL` = the public **https** address devices use | the enrollment profile sends devices there; the server logs a warning for a plain `http` address |
| `FLEETCORE_MASTER_KEY` (from `fleetcore keygen`) or, per tenant, `FLEETCORE_TENANT_KEYS` | seals every secret and the CA's private key. **Without one the server refuses to start**; `FLEETCORE_ALLOW_UNSEALED=1` exists for development only. Keep the master key offline and a copy in a second place: without it, sealed data cannot be recovered |
| `FLEETCORE_API_KEY` (at least 16 characters) or named keys in `FLEETCORE_API_KEYS=name:key,...`, or `FLEETCORE_ADMIN_CA` | the management API; the server refuses a shorter key. Every key is a full administrator: there are no scopes or read-only keys |
| `FLEETCORE_ENROLL_SECRET` (random, 16 characters or more), or `FLEETCORE_ENROLL_AUTH_URL`, or enrollment links | enrollment is closed unless one is set. `FLEETCORE_ENROLL_OPEN=1` lets anyone who can reach the server download a profile; do not use it on the internet |
| `FLEETCORE_METRICS_TOKEN` (16 characters or more) | lets Prometheus scrape `/metrics` without the management key |
| `FLEETCORE_CERT_SOURCE` | `tls` when this process ends TLS (`FLEETCORE_TLS_CERT` and `FLEETCORE_TLS_KEY`, or `FLEETCORE_AUTOCERT`); `signature` when a proxy or CDN does (the profile then makes devices sign each request); `header` when a proxy passes the client certificate. Anything but `tls` with a server reachable directly lets a caller choose what the header says: put the server only behind the proxy |
| `FLEETCORE_TRUST_FORWARDED_FOR=1` behind a reverse proxy | the per-address limit on wrong enrollment codes then counts the client, not the proxy. Never set it when clients can reach the server directly |
| `FLEETCORE_COMMAND_RETENTION` (for example `2160h`) | without it every command and every result is kept for ever (see [Data growth](#data-growth)) |
| a MongoDB replica set | transactions need one; use `FLEETCORE_MONGO_CERT` and `FLEETCORE_MONGO_CA` (certificate login, no password) and one database per tenant for the cluster to keep tenants apart |

Switches take `1`, `true`, `yes`, `on`, `0`, `false`, `no`, `off` or nothing; any other value stops the start with a message. (Earlier versions treated any non-empty value as on, so `FLEETCORE_ENROLL_OPEN=false` opened enrollment.) A number or a duration that does not parse also stops the start.

What the server refuses or warns about at start: no key (refuses), `-api-key` or `-metrics-token` under 16 characters (refuses), a named key under 16 characters (refuses), `-command-retention` under 24 hours (refuses), an enrollment secret under 16 characters (warns), a base URL that is not https (warns), enrollment closed (says so).

Then upload the push certificate: `PUT /v1/pushcert` ([below](#certificates-and-tokens)). Enrollment answers `503` until one exists.

## Running

- **One process or several.** Several processes of one tenant can run against the same database: devices and API calls reach any of them; the reconciler, the event relay, the webhook delivery and the DEP syncers are shared through leases in the database, so one process does each at a time and another takes over within about 30 seconds when it stops.
- **Probes.** `GET /healthz` is liveness (the process is up). `GET /readyz` is readiness (answers `503` when MongoDB's primary does not answer within 3 seconds); point a load balancer at it. The image has no shell or `curl` (distroless), so use the orchestrator's HTTP probes.
- **Shutdown.** On `SIGTERM` or `SIGINT` the server stops taking connections, lets requests in flight finish for up to 25 seconds, waits up to 10 more for the reconciler, the webhook delivery and the syncers to stop, then closes the database connections. Give the container a stop grace period of at least 40 seconds.
- **Timeouts and limits** (what one slow or hostile client can hold):

  | | |
  | --- | --- |
  | request headers | 15 seconds to arrive, 64 KiB |
  | whole request body | 5 minutes (there is no write timeout: the event stream is a long response) |
  | idle keep-alive connection | 2 minutes |
  | device check-in and command report body | 16 MiB, then `413` (**unverified** that no real device message is larger; the largest are application and certificate inventories) |
  | management API bodies | 1 MiB for most, 4 MiB for commands and raw enqueue, 32 MiB for blueprint imports; the push certificate 1 MiB |
  | SCEP request | 2 MiB (the library's limit) |
  | pages | 100 rows by default, at most 1000 |
  | APNs | each request 30 seconds; a failure that may pass (APNs closed the connection, 429, 500, 503) is tried again twice (after 0.2 and 0.8 seconds); a refused device token or certificate, or APNs being unreachable, is not |
  | webhook delivery | each attempt 15 seconds; retry after 1 second, doubling to 2 minutes |

- **Rate limiting.** Three per-address limits, each kept in memory per process (a restart or a second instance starts counting again): ten wrong enrollment codes in a minute close the enrollment page to that address for the rest of the minute; thirty wrong management logins in a minute close the management API to it (the right key included) for the rest of that minute; `FLEETCORE_SCEP_RATE_LIMIT` SCEP requests a minute (default 600, `-scep-rate-limit -1` for none). All answer `429` with `Retry-After`. Devices that enroll with the right code are not counted against the code limit, so an office of Macs behind one address is not slowed; the 600 a minute is a guess at what such an office needs (**unverified** with real devices), so raise it if a large site enrolls at once. Behind a reverse proxy set `FLEETCORE_TRUST_FORWARDED_FOR=1`, or every client counts as the proxy. ACME, the open enrollment mode and the device check-in endpoints have no limit here (check-in is authenticated by the device certificate and a per-address cap would punish offices): put one at the proxy. Management keys are only as strong as they are long: use `openssl rand -hex 24`.
- **Logs** go to standard error, one `key=value` line each, including one per request (address, method, path, user agent) and one per management call (who, method, path). Query strings, bodies, keys, tokens and certificates are not logged. One exception remains: when a device's check-in or command report cannot be parsed, the raw message is logged to help find the cause, and it can hold device data. Webhook errors, stored and logged, leave out the receiver's path and query.

## Certificates and tokens

Everything the server depends on that expires is in `fleetcore_certificate_expires_in_seconds{kind,name}` and `fleetcore_certificate_expiry_timestamp_seconds`, read from the certificate or token itself. `deploy/fleetcore/prometheus-rules.yaml` warns 30 days ahead and pages 7 days ahead.

| What | Lifetime | Renewal |
| --- | --- | --- |
| **APNs push certificate** (`apns_push_certificate`) | Apple issues it for about a year | Renew it in Apple's Push Certificates Portal (the same Apple ID, the same certificate, so the topic stays) and `PUT /v1/pushcert` the new certificate with its key. The topic must be the same: a certificate for another topic becomes the active one and new enrollments get it, but devices already enrolled keep pushing to the old topic and stop answering if the old certificate lapses. The server **refuses a certificate that has already expired** (`400`). `GET /v1/pushcert` shows `not_after`; `?topic=` shows one of several |
| **DEP token** (`dep_access_token`) | about a year (**unverified**: the metric reads the expiry Apple put in the token) | Download a new server token in Apple Business Manager and `PUT` it to `/v1/dep/tokenpki/{name}` (or `PUT /v1/dep/tokens/{name}`); see the DEP section of the API reference |
| **Apps and Books token** (`vpp_content_token`) | read from the token | Download a new one in Apple Business Manager and `PUT /v1/vpp/tokens/{name}` it again |
| **Device identity CA** (`device_identity_ca`) | 10 years from the first start | **No rotation procedure exists.** Every device identity chains to it. Plan to enroll devices again under a new CA before it lapses; the expiry is on the alert rules |
| **Device identity certificates** | 365 days (`FLEETCORE_SCEP_VALIDITY_DAYS`) | **There is no renewal flow.** The server verifies each certificate's validity, so a device whose certificate has expired is refused at its next request. `fleetcore_identity_certificates_expiring{within}` counts them. How a Mac behaves then, and whether pushing a fresh enrollment profile through the MDM channel replaces its identity, was **not tested** here. Until a renewal flow exists, set `FLEETCORE_SCEP_VALIDITY_DAYS` to the period you are prepared to re-enroll at (for example 1825 for five years) **before** the first devices enroll |
| **Management API keys** | until you change them | See [Rotating keys](#rotating-keys) |
| **TLS certificate** (`FLEETCORE_TLS_CERT`) | yours | The file is read at start: restart to load a new one. With `FLEETCORE_AUTOCERT` it renews itself |

## Rotating keys

- **Management API key.** Keys are compared in constant time and each named key is logged under its name. To rotate with no downtime, add the new key to `FLEETCORE_API_KEYS` next to the old one and restart; move the callers; remove the old one and restart. Revoking one name does not touch the others. The environment is read at start, so a change needs a restart.
- **Metrics token, enrollment secret, webhook HMAC key.** Change the variable and restart; the webhook receiver must accept the new key at the same time (there is no overlap for the HMAC key).
- **Master key** (the key that seals secrets):
  1. `fleetcore keygen` makes a new one. Put it **first** and the old one second in `FLEETCORE_MASTER_KEY` (comma separated), or give each tenant's server `fleetcore tenant-key` output with the new key first.
  2. Restart every process. The CA key moves to the new key at start.
  3. Run `fleetcore -rekey` against the same configuration. It re-seals the MDM storage, blueprints, declarations and assets, DEP, the vault, Apps and Books tokens, event subscription secrets and in-flight workflows, and prints how many documents each changed. Run it again until every line says `0 changed`.
  4. Only then remove the old key and restart. A value still under a removed key cannot be opened: the vault's recovery keys and the CA key are among them. Webhook outbox events are sealed too, but they are transient (delivered within minutes, or dropped after seven days).
  Back the new key up before step 3.
- **Database certificate** (`FLEETCORE_MONGO_CERT`): issue a new one with the same subject, point the variable at it, restart.
- **Event subscription secrets**: delete and create the subscription; the secret is shown once.

## Monitoring

`/metrics` (Prometheus; `Authorization: Bearer $FLEETCORE_METRICS_TOKEN`, or the management login) has the HTTP, MDM, push, reconcile, event and database gauges listed in [api-reference.md](api-reference.md#metrics). The database gauges are read at most every 15 seconds and each collector has a 10 second timeout; `fleetcore_scrape_collector_success{collector}` is 0 for one that failed. Alert on these first:

| Alert | Metric | Means |
| --- | --- | --- |
| a certificate or token expires | `fleetcore_certificate_expires_in_seconds` | see the table above |
| the server is down or not ready | `up`, `/readyz` | |
| the push certificate is missing | `absent(fleetcore_certificate_expires_in_seconds{kind="apns_push_certificate"})` | enrollment answers 503 and pushes go nowhere |
| webhook receiver not taking events | `fleetcore_webhook_outbox_oldest_age_seconds`, `GET /v1/webhook/status` | events wait (kept seven days) |
| events refused for good | `fleetcore_webhook_dead_events` | `GET /v1/webhook/dead`, fix the receiver, `POST /v1/webhook/dead/requeue` |
| commands waiting too long | `fleetcore_command_queue_oldest_unanswered_age_seconds` | devices are not checking in or pushes fail (`fleetcore_push_notifications_total` by result) |
| a database collector failing | `fleetcore_scrape_collector_success == 0` | MongoDB slow or the collection very large |
| event subscriptions failing or paused | the subscription state gauges | `GET /v1/event-subscriptions` |

**Cost of the database gauges.** Several read whole collections (devices, enrollments, the command history, applications, issued certificates): the count of commands by type scans every command ever stored. They are cached 15 seconds. On a very large installation raise the scrape interval and set a command retention.

## Backup and restore

- **What holds state:** MongoDB (everything: devices, queue and results, blueprints, the CA and its sealed key, issued certificates, push certificates and their sealed keys, DEP and Apps and Books tokens, events, the outbox) and, with `-store=postgres`, the vault in PostgreSQL. Nothing is kept on disk (autocert's cache directory excepted).
- **Back up** both consistently (`mongodump --oplog` on a replica set, a filesystem snapshot of a secondary, or your cloud's snapshot; `pg_dump` for the vault). The sealed values are useless without the key, so back the **master key up separately and offline**; the database backup alone does not let anyone read secrets, and the key alone recovers nothing.
- **Restore** into a replica set, start the same version with the same key, and check `/readyz`, `GET /v1/pushcert` and a device check-in. The CA is in the database: a restore brings back the identity every enrolled device chains to. A restore that loses the CA means every device must enroll again.
- **Test it.** Restore a backup into a scratch database and start a server on it with `FLEETCORE_NO_FEEDS=1` and a different `FLEETCORE_LISTEN`. Never point it at the live push certificate's devices: both servers would answer them.
- **After a restore** devices that checked in since the backup are unknown to the old state; they re-appear at their next check-in (the Authenticate and TokenUpdate messages).

## Upgrading

- One binary. Build or pull the new one, stop the old (it drains), start the new. With several processes, replace them one at a time; the leases move the shared work.
- **Indexes are created at start** and are idempotent. The first start after an upgrade that adds one (this release adds indexes for the device listing, the user-channel lookup, issued-certificate counts and the pending-command gauges) builds it before the server answers; on a collection with millions of documents expect that start to take a while. Build them beforehand with `mongosh` if the pause matters.
- **Downgrading needs the database from before the upgrade.** The CA's private key is sealed with the tenant's key from this release on, which an older binary cannot open.
- Read the release notes for changed defaults. Environment switches are checked strictly now (see above).
- Apple's feeds (schemas, OS releases) refresh by themselves; `FLEETCORE_NO_FEEDS=1` pins the snapshot built into the binary, which is what to run on a network with no outbound HTTPS.

## Data growth

| Collection | Kept | Grows with |
| --- | --- | --- |
| `commands`, `enrollment_queue` (commands and results) | **for ever**, unless `FLEETCORE_COMMAND_RETENTION` is set: then answered commands older than that go (waiting and NotNow ones never) | every command and result; inventories are large |
| `pki_certs` | for ever | one document per identity certificate issued |
| `cert_revoked` | for ever | one small document per identity certificate of a deleted device |
| `relay_events` | 7 days | events |
| `relay_deliveries` | 3 days | subscription deliveries |
| `webhook_outbox` | until delivered, at most 7 days | check-ins and reports while the receiver is down |
| `webhook_dead` | 30 days | events the receiver refused for good |
| `wf_commands` | 30 days | workflows |
| `pki_challenges` | 24 hours (`FLEETCORE_CHALLENGE_TTL`) | each profile download |
| `enroll_links` | a week after expiry | links |
| `ua_nonces`, `ua_tokens`, ACME and BYOD sessions | minutes to days | handshakes |
| `docs_vault_audit` | for ever | every secret reveal |

## Known gaps

These are real, found by reading and running the code, and not fixed here because each needs a decision or a device:

- **No identity certificate renewal, no CA rotation** (above). The first anniversary is the first outage if nothing is done.
- **Revocation covers deleted devices only.** `DELETE /v1/devices/{id}` records the hashes of the identity certificates that device was associated with as revoked (`cert_revoked`), and every device request is checked against that list (one indexed lookup; a lookup that fails refuses the request, with `400` as for other certificate failures). There is no call to revoke a certificate of a device that is still enrolled, and certificates of devices deleted by an earlier version are not on the list. The behavior of a real Mac that is deleted while still enrolled (it keeps sending check-ins and is refused) is **unverified** on a device.
- **API keys have no scopes.** Every key and certificate is a full administrator; the actor header is trusted from any of them.
- **No rate limit** on ACME, the open enrollment mode or the device check-in endpoints. Use the proxy.
- **Command history is unbounded by default.**
- **APNs stale tokens** (`Unregistered`, `BadDeviceToken`) are reported to the caller but not acted on; the reconciler asks again after an hour (`PendingTimeout`).
