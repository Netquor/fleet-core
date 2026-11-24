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
| `FLEETCORE_SCEP_VALIDITY_DAYS` (optional) | how long a device identity certificate lives: 1 to 3650 days, **1825 (five years) when unset**. Nothing renews a certificate by itself, so this is how long a device can run before it must be enrolled again ([Renewing device identity certificates](#renewing-device-identity-certificates)). A value outside the range stops the start. It applies to certificates issued from then on; earlier ones keep the lifetime they were issued with (365 days before this default changed) |
| `FLEETCORE_COMMAND_RETENTION` (for example `2160h`) | **off by default**: unset (or `0`), every command and every result is kept for ever and the server logs a notice at start. With a value (24h or more), answered commands older than that are deleted (see [Data growth](#data-growth)) |
| a MongoDB replica set | transactions need one; use `FLEETCORE_MONGO_CERT` and `FLEETCORE_MONGO_CA` (certificate login, no password) and one database per tenant for the cluster to keep tenants apart |

Switches take `1`, `true`, `yes`, `on`, `0`, `false`, `no`, `off` or nothing; any other value stops the start with a message. (Earlier versions treated any non-empty value as on, so `FLEETCORE_ENROLL_OPEN=false` opened enrollment.) A number or a duration that does not parse also stops the start.

What the server refuses or warns about at start: no key (refuses), `-api-key` or `-metrics-token` under 16 characters (refuses), a named key under 16 characters (refuses), `-command-retention` under 24 hours (refuses), `-scep-validity-days` outside 1 to 3650 (refuses), command retention off (says so), a new identity certificate that would outlive the CA (warns), an enrollment secret under 16 characters (warns), a base URL that is not https (warns), enrollment closed (says so).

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
| **Device identity certificates** | 1825 days by default (`FLEETCORE_SCEP_VALIDITY_DAYS`; 365 before this default changed) | **Nothing renews them.** The server verifies each certificate's validity, so a device whose certificate has expired is refused at its next request. Watch for it: `GET /v1/certificates/expiring`, `fleetcore_certificate_expires_in_seconds{kind="device_identity"}`, and `identity_certificate` on each device. Renewal is a manual procedure whose server side is tested and whose effect on a real Mac is **unverified**: [Renewing device identity certificates](#renewing-device-identity-certificates) |
| **Management API keys** | until you change them | See [Rotating keys](#rotating-keys) |
| **TLS certificate** (`FLEETCORE_TLS_CERT`) | yours | The file is read at start: restart to load a new one. With `FLEETCORE_AUTOCERT` it renews itself |

## Renewing device identity certificates

A Mac proves who it is with the identity certificate it got from the SCEP service when it enrolled. The certificate has a fixed lifetime (`FLEETCORE_SCEP_VALIDITY_DAYS`, 1825 days unless set) and fleetcore has no automatic renewal: a certificate that passes its end date is refused at the device's next request, and the device is cut off until it is enrolled again. This section says how to see it coming and what the manual renewal is. Each step is marked **tested** (the code and a test in this repository, no Apple device involved) or **unverified** (needs a real Mac).

### See it coming

- `GET /v1/certificates/expiring?within=720h` lists the devices whose current identity certificate expires within the period (default 720 hours, thirty days; at most 87600h), or has expired already, soonest first, with `total`, the certificate's `not_after`, `expires_in_seconds` (negative once expired) and the device (`id`, `serial`, `name`). `limit` (1 to 1000, default 100) caps the rows; `total` still counts them all. **Tested.**
- `GET /v1/devices/{id}` and the device lists carry `identity_certificate` (`serial`, `common_name`, `not_before`, `not_after`, `expires_in_seconds`, `expired`) for a device that has one. **Tested.**
- A device's *current* certificate is the one that expires last among those it was enrolled with. A certificate that a newer one replaced is not reported, and neither is one that was issued but never used by an enrolled device (an abandoned enrollment). A revoked certificate does not count.
- Metric: `fleetcore_certificate_expires_in_seconds{kind="device_identity",name="soonest"}` (and `fleetcore_certificate_expiry_timestamp_seconds`) is the time left on the soonest current certificate among those still valid; it is absent when no enrolled device has one. The shipped alert `FleetcoreCertificateExpiresSoon` (30 days) and `FleetcoreCertificateExpiresVerySoon` (7 days) in `deploy/fleetcore/prometheus-rules.yaml` already cover it. `fleetcore_identity_certificates_expiring{within}` counts certificates, **including ones a newer certificate replaced**, so after a renewal it can stay above zero until the old certificates lapse; use the soonest-expiry gauge or the endpoint to decide whether anything needs doing. **Tested.**
- Pick the lifetime for the period you accept between enrollments. Five years leaves months of warning; the shorter it is, the more often every Mac must be renewed by hand.

### Renew a device (manual)

1. Find the devices: `curl -u fleetcore:$API_KEY "$HOST/v1/certificates/expiring?within=2160h"`.
2. Get the device a fresh enrollment profile. Every download of `/enroll` (with the enrollment code, or an enrollment link from `POST /v1/enrollment-links`) mints a new SCEP challenge, valid for `FLEETCORE_CHALLENGE_TTL` (24 hours) and good once. **Tested.**
3. The device installs the profile and asks SCEP for a new identity with it. The server issues a new certificate for the same name (it does not refuse a device that enrolls again), and the old certificate stays valid until its own end date. **Tested** (a fake Mac does exactly this: `tools/fakemac` and the test `TestIdentityCertificateExpiry`).
4. The device must present the new certificate in an **Authenticate** check-in. The server ties a certificate to a device only at Authenticate; a device that uses a new certificate for TokenUpdate or an Idle poll without having presented it in an Authenticate is refused. This is deliberate: anyone holding an enrollment challenge can ask SCEP for a certificate with any name, so the name alone must never make a certificate the device's. **Tested.**
5. From then on `GET /v1/devices/{id}` shows the new `not_after`, and the device is no longer listed for the old certificate. **Tested.**

What is **unverified** because it needs a real Mac, and must be tried on one before the first certificate runs out:

- How to deliver the fresh profile. The two candidates are asking the person to install it again (a re-enrollment) and sending it through the MDM channel with an `InstallProfile` command (`POST /v1/commands`, or the raw command API). Whether macOS accepts an enrollment profile that way, whether it keeps the enrollment, and whether it sends a new Authenticate with the new identity (step 4: without that the server refuses the new certificate) has not been tried. ACME renewal (`-acme-for-enrollment`, macOS 13.1 or later) is the other candidate and is untried too.
- What a Mac does once its certificate has expired: whether it can still reach `/enroll` and be enrolled again without being erased, and how long it takes to notice. Plan on the worst case: a device that lapses is cut off until someone with the profile reaches it.
- Whether a profile re-sent over MDM replaces the old identity on the device or leaves both installed.
- A **CA rotation** has no procedure and is not covered here: every identity chains to the CA (10 years, `device_identity_ca` in the table above).

To rehearse the server's side without a Mac: run the server with `FLEETCORE_SCEP_VALIDITY_DAYS=1`, run `go run ./tools/fakemac -base URL -code CODE -expect-expiry-within 48h` (it stops with an error if the certificate it was given is not that short), then type `identity` and `renew` on its standard input and watch `GET /v1/certificates/expiring`.

## Stale APNs tokens

When APNs refuses a push because the device token is not usable (`410` or `Unregistered`, or `BadDeviceToken`), the server records it on the enrollment and carries on: it does not stop sending, and does not delete anything by itself. `GET /v1/enrollments/{id}/push-token` says whether the enrollment has a token (`has_token`, the first eight hex characters in `token`, never the push magic), whether the last push was refused (`stale`, `failure` with the status, reason and time), and when an administrator cleared it. The enrollment list (`GET /v1/enrollments`) carries the same `push_failure` on the rows that have one.

`DELETE /v1/enrollments/{id}/push-token` forgets the token and push magic (`204`; `404` for an unknown enrollment). Nothing is pushed to that enrollment until the device sends a new token with a TokenUpdate, which also ends the record. The enrollment itself stays. A record also ends when a later push to the enrollment is accepted.

Clear a token only when you know it is dead. `BadDeviceToken` is also what APNs says for a token from the other APNs environment or a malformed token, and a device whose token is cleared while it is perfectly healthy cannot be woken by a push until it next sends a TokenUpdate (when a real Mac does that is unverified). That is why nothing clears tokens automatically. **Tested** against the server and a fake APNs error; what real APNs sends for a real retired device, and how soon a real Mac sends a fresh token, is **unverified**.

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
| a certificate or token expires | `fleetcore_certificate_expires_in_seconds` | see the table above; `kind="device_identity"` is the soonest device identity certificate (`GET /v1/certificates/expiring` lists the devices) |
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
| `commands`, `enrollment_queue` (commands and results) | **for ever by default** (`FLEETCORE_COMMAND_RETENTION` unset or `0`: nothing is deleted, and the server logs a notice at start). Set it to 24 hours or more (for example `2160h`, ninety days) and answered commands older than that, with their results, are deleted in batches while the server runs; waiting and NotNow commands are never deleted, whatever their age; a value under 24 hours stops the start | every command and result; inventories are large |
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

- **No automatic identity certificate renewal, no CA rotation** ([above](#renewing-device-identity-certificates)). Expiry is visible and the server side of a manual renewal is tested, but how a real Mac takes a renewed identity is unverified. The lifetime defaults to five years, so the first outage is the fifth anniversary if nothing is done.
- **Revocation covers deleted devices only.** `DELETE /v1/devices/{id}` records the hashes of the identity certificates that device was associated with as revoked (`cert_revoked`), and every device request is checked against that list (one indexed lookup; a lookup that fails refuses the request, with `400` as for other certificate failures). There is no call to revoke a certificate of a device that is still enrolled, and certificates of devices deleted by an earlier version are not on the list. The behavior of a real Mac that is deleted while still enrolled (it keeps sending check-ins and is refused) is **unverified** on a device.
- **API keys have no scopes.** Every key and certificate is a full administrator; the actor header is trusted from any of them.
- **No rate limit** on ACME, the open enrollment mode or the device check-in endpoints. Use the proxy.
- **Command history is unbounded by default** (`FLEETCORE_COMMAND_RETENTION` is off until set).
- **APNs stale tokens** (`Unregistered`, `BadDeviceToken`) are recorded and can be cleared by hand ([above](#stale-apns-tokens)), but are never cleared automatically; the reconciler asks again after an hour (`PendingTimeout`).
