# Calling fleetcore from Fleet

What Fleet's API needs from fleetcore as its only MDM engine, with exact requests and responses. Everything is under the management API unless it says otherwise. The rest of the API (blueprints, groups, DDM, DEP, VPP, events) is in [api-reference.md](api-reference.md); this page is the part Fleet drives for devices, commands, enrollment and events.

## Conventions

| | |
| --- | --- |
| Base URL | the tenant's fleetcore, for example `http://fleetcore:9000` inside the stack, `https://mdm.acme.example.com` outside. Paths below start with `/v1` except where stated. |
| Auth | HTTP Basic. The user name is ignored (Fleet sends its actor name); the password is `FLEETCORE_API_KEY`. Wrong or missing: `401` with `WWW-Authenticate`. |
| Audit | `X-Actor: <person>` on any call is logged and audited as `api key (<person>)`. Send it on every call that acts for a person. |
| Errors | JSON `{"error": "message"}` with the status. Exceptions are noted (`/v1/enqueue`, `/v1/push` answer the APIResult below). |
| Paging | `?limit=` (default 100, at most 1000) and `?cursor=`; the answer carries `"next"` (empty on the last page). A page never skips or repeats rows while data changes. |
| Times | RFC 3339, UTC. |
| IDs | An *enrollment ID* is the device's UDID for the device channel, `UDID:GUID` for a macOS or Shared iPad user channel, and Apple's EnrollmentID for a User Enrollment device. A *device ID* (`/v1/devices/{id}`) is the device channel's enrollment ID. |

`GET /version` (no auth): `{"version": "v1.2.3"}`.

## Push certificate

The APNs topic lives in the push certificate. Upload it and everything works; there is nothing to configure and no restart.

### `PUT /v1/pushcert`

Body: the certificate PEM and the **unencrypted** private key PEM, concatenated (any content type). Response `200`:

```json
{"topic": "com.apple.mgmt.External.4d3e…", "not_after": "2027-11-02T10:11:12Z", "subject": "UID=com.apple.mgmt.External.4d3e…,CN=APSP:4d3e…"}
```

`400` `{"error": …}` for an encrypted key, a key that is not the certificate's, a certificate with no `com.apple.mgmt` topic, or anything that is not PEM. From the response on, `/enroll`, `/enroll/ade` and `/enroll/byod` carry this topic; before the first upload they answer `503` ("there is no push certificate yet"). A second upload for the same topic replaces the certificate; one for a new topic becomes the active one (the older stays until deleted, so enrolled devices can still be pushed to).

### `GET /v1/pushcert[?topic=…]`

`200` with the same three fields for the active certificate (or the named topic). `404` when there is none. The key is never returned.

### `DELETE /v1/pushcert[?topic=…]`

`204` always (deleting what is not there is not an error). Removes the active certificate and its key (or the named topic).

## Commands and push

### `PUT /v1/enqueue/{id}[?nopush=1]`

Queues a raw command plist for the enrollment (a comma-separated list of IDs queues it for each). `POST` works too. Body: the full command plist with `CommandUUID` and `Command.RequestType`. `nopush` with any value skips the APNs wake-up. Response (also `207` when some enrollments failed, `500` when the call or all enrollments failed):

```json
{"status": {"<id>": {"push_result": "<apns-id>"}},
 "command_uuid": "6B2F…", "request_type": "InstallProfile"}
```

Per-enrollment `status.<id>` may carry `command_error` or `push_error` (strings). A call-level `command_error` or `push_error` string appears at the top. With `nopush`, `"no_push": true` and no `push_result`. A push that fails because the device is offline or the push certificate is missing is a `push_error`, not a failed enqueue: the command waits in the queue. The call is logged and audited with `X-Actor`.

### `GET /v1/push/{id[,id…]}`

Wakes enrollments (`PUT` and `POST` also work). Same APIResult without `command_uuid`: `{"status": {"<id>": {"push_result": "<apns-id>"} }}` with `push_error` per enrollment on failure; `207` or `500` when some or all failed.

### `POST /v1/commands`

The validated JSON command API (builds the plist from Apple's schema). See [api-reference.md](api-reference.md#commands-listings-workflows-apps-push-and-the-push-certificate); `GET /v1/commands/{uuid}` returns what each device did with a command.

## Queue and results

### `GET /v1/enrollments/{id}/queue`

Query: `status` (`pending`, `acknowledged`, `error`, `notnow`), `type` (a request type), `include=result`, `limit`, `cursor`. Oldest first. Response:

```json
{"queue": [{
   "id": "00008103-001234567890001E",
   "command_uuid": "6B2F…",
   "request_type": "SecurityInfo",
   "status": "Acknowledged",
   "active": true, "priority": 0,
   "queued_at": "2026-11-18T09:00:00Z",
   "result_at": "2026-11-18T09:00:07Z",
   "not_now_tally": 0,
   "result_plist": "<?xml version=\"1.0\" …>…</plist>"
 }],
 "next": ""}
```

`status` is `Queued` while the device has not answered, then `Acknowledged`, `Error`, `CommandFormatError` or `NotNow`. `result_at` is absent until it answers. `result_plist` is the exact XML plist the device sent, present only with `include=result` and only once it answered (it can hold secrets: ask for it only when you ingest it). `request_type` is always present.

### `GET /v1/queue`

The same across enrollments, with `id=` to filter one enrollment and `command=` one command UUID. `GET /v1/queue?status=pending` is the pending list.

### `GET /v1/queue/summary`

Counts without paging. Query: `id` (one enrollment; default all), `older_than` (a Go duration such as `30m` or `2h`; default `1h`), `limit` (how many IDs to list, default 1000, at most 10000). `400` for a bad duration.

```json
{"pending": 12, "stale_pending": 3, "stale_ids": ["00008103-001234567890001E", "…"]}
```

`pending` counts commands with no answer yet (a `NotNow` answer is not pending); `stale_pending` those queued more than `older_than` ago; `stale_ids` the enrollments that have one (sorted, deduplicated, capped at `limit`).

## Enrollments and devices

### `GET /v1/enrollments[?device=<UDID>&type=&enabled=&limit=&cursor=]`

```json
{"enrollments": [{"id": "UDID", "device_id": "UDID", "user_id": "GUID", "type": "Device",
                  "topic": "com.apple.mgmt.External.…", "enabled": true,
                  "last_seen_at": "…", "enrolled_at": "…"}],
 "next": ""}
```

`type` is `Device`, `User`, `User Enrollment (Device)`, `User Enrollment` or `Shared iPad`. `device=` lists a device's channels. `GET /v1/enrollments/{id}` returns one row, `404` if unknown.

### `GET /v1/devices[?platform=&model=&serial=&name=&dep_name=&enroll_type=&user=&tag=&group=&os_version_lt=&limit=&cursor=]`

```json
{"devices": [{"id": "UDID", "udid": "UDID", "serial": "C02…", "name": "kim-mbp", "platform": "macOS", "model": "Mac15,6",
              "os_version": "15.1", "enroll_type": "Device", "tags": [], "groups": ["eng"], "supervised": true,
              "enrolled_at": "…", "last_seen": "…", "active": true}],
 "next": "<last id>"}
```

`active` is false after the device checked out. `GET /v1/devices/{id}` returns `{"device": {…}, "applications": […], "os_status": {…}}`, `404` if unknown. `PUT /v1/devices/{id}/tags` and `/groups` take `{"values": ["…"]}` and answer `204`.

### `DELETE /v1/devices/{id}`

Removes the device and everything kept for it: all its enrollments (device and user channels), the command queue and results, certificate associations, the inventory record (which takes it out of every static group and removes its tags), what blueprints applied to it, declarations and status, workflow records and its vault secrets (the vault's audit trail stays and notes the removal). Answers `204` with no body, **also for an ID that is not there**, so Fleet can repeat it. Audited with `X-Actor`.

## Enrollment

### Profiles

`GET /enroll` (no management auth; access is by enrollment link or the configured secret) returns the enrollment profile, `application/x-apple-aspen-config`, with a fresh **one-use SCEP challenge** in it (a challenge works once, and expires after `FLEETCORE_CHALLENGE_TTL`, 24 hours by default). The profile's SCEP URL is `<base>/scep` (fleetcore is its own CA: there is no SCEP container), the MDM server URL is `<base>/mdm`, and the topic is the push certificate's. `503` until a push certificate is uploaded; `403` when no valid code is given and enrollment is closed.

Also: `GET /enroll/ade` (Apple's signed request, from the device), `GET /enroll/byod` with `Authorization: Bearer <OIDC token>` (account-driven User Enrollment; only when fleetcore is started with `-byod-issuer`), and `GET /.well-known/com.apple.remotemanagement` for discovery. `GET /ca.pem` is the device-identity CA.

### `POST /v1/enrollment-links`

Mints an enrollment URL for a person or invitation.

```json
{"user": "kim@example.com",
 "url_params": {"invite": "q7Xk2c"},
 "ttl_seconds": 86400,
 "single_use": false}
```

All fields are optional. `ttl_seconds` is 0 (7 days) to 7776000 (90 days), else `422`. `url_params` keys and values are short strings (key ≤ 64, value ≤ 512 characters). `201`:

```json
{"id": "5c1f0a8e2b7d4e90",
 "code": "Y3JhY2tsZS1ub3QtYS1yZWFsLWNvZGU",
 "url": "https://mdm.acme.example.com/enroll?code=Y3JhY2tsZS1ub3QtYS1yZWFsLWNvZGU",
 "user": "kim@example.com", "url_params": {"invite": "q7Xk2c"}, "single_use": false, "uses": 0,
 "created_at": "…", "created_by": "api key (Jay)", "expires_at": "…"}
```

Send the `url` to the person. Downloading the profile with `?code=` works while enrollment is otherwise closed, and the profile's check-in and command URLs become `https://mdm.acme.example.com/mdm?invite=q7Xk2c`, so every request of the enrolled device carries `invite=q7Xk2c` and each webhook event returns it in `url_params` (`{"invite": "q7Xk2c"}`). `code` is shown once; only a hash is stored. The same `code` appended to `/enroll/byod` adds the same parameters to a User Enrollment profile (the person still signs in).

`GET /v1/enrollment-links/{id}` returns the record without `code` (`uses`, `used_at`, `expires_at`), `404` if unknown or expired and cleaned up. `DELETE /v1/enrollment-links/{id}` revokes it (`204`, repeatable). A single-use link works once; any other code works until it expires or is revoked.

## Webhook events

fleetcore posts one event per check-in and per command report to `FLEETCORE_WEBHOOK_URL` (set it to Fleet's `/webhook`).

| | |
| --- | --- |
| Request | `POST`, `Content-Type: application/json; charset=utf-8` |
| Signature | `X-Hmac-Signature: base64(HMAC-SHA256(body, FLEETCORE_WEBHOOK_HMAC_KEY))` over the exact body bytes |
| Answer | Any `2xx` (`200` or `204`) means taken. Anything else, or no answer within 15 seconds, is a failure and the same event is sent again |
| Order | oldest first, one at a time (a failure holds later events back until it is delivered) |
| Delivery | at least once. Events are stored first (sealed, in MongoDB) and survive fleetcore restarts and a receiver that is down; retried after 1 s, 2 s, 4 s… up to 2 minutes; kept 7 days. Skip an `event_id` you have already handled |
| Status | `GET /v1/webhook/status`: `{"url", "pending", "oldest_at", "head_attempts", "last_delivered_at", "last_error", "last_error_at"}` |

Envelope (a check-in has `checkin_event`, a command report has `acknowledge_event`, never both):

```json
{"topic": "mdm.TokenUpdate",
 "event_id": "9f3a1c2b44d05e71",
 "created_at": "2026-11-18T09:00:00.123456Z",
 "checkin_event": {
    "udid": "00008103-001234567890001E",
    "enrollment_id": "…",
    "ids": {"id": "00008103-001234567890001E", "type": "Device"},
    "url_params": {"invite": "q7Xk2c"},
    "token_update_tally": 1,
    "raw_payload": "<base64 of the exact plist the device sent>"}}
```

```json
{"topic": "mdm.Connect",
 "event_id": "…", "created_at": "…",
 "acknowledge_event": {
    "udid": "…", "enrollment_id": "…",
    "ids": {"id": "UDID:GUID", "parent_id": "UDID", "type": "User"},
    "url_params": {},
    "status": "Acknowledged",
    "command_uuid": "6B2F…",
    "raw_payload": "<base64 of the device's plist>"}}
```

Fields: `ids.id` is the normalized enrollment ID (the device's UDID; `UDID:GUID` for a user channel; the EnrollmentID for a User Enrollment) and is what to use for the enrollment; `ids.parent_id` is the device's UDID on a user channel; `ids.type` is `Device`, `User`, `User Enrollment (Device)`, `User Enrollment` or `Shared iPad`. `udid` and `enrollment_id` are what the device's message itself carried (either can be absent). `url_params` is the query of the request URL (the invite token; absent when there is none). `raw_payload` is base64 of the plist exactly as the device sent it (parse it for `SecurityInfo`, `DeviceInformation`, inventory answers).

| Fleet's `EngineEvent.kind` | `topic` | Details |
| --- | --- | --- |
| `authenticate` | `mdm.Authenticate` | `checkin_event`; the invite is in `url_params` |
| `token_update` | `mdm.TokenUpdate` | `checkin_event.token_update_tally`: `1` for the first TokenUpdate of an enrollment (a new enrollment), more for later ones; `url_params` |
| `checkout` | `mdm.CheckOut` | `checkin_event` |
| `checkin_other` | `mdm.UserAuthenticate`, `mdm.SetBootstrapToken`, `mdm.GetBootstrapToken`, `mdm.GetToken`, `mdm.DeclarativeManagement` | `checkin_event` |
| `command_result` | `mdm.Connect` | `acknowledge_event.status` is `Acknowledged`, `Error`, `CommandFormatError` or `NotNow`; `command_uuid` is set |
| `idle` | `mdm.Connect` | `acknowledge_event.status` is `Idle`, no `command_uuid`: the device checked in with nothing to report |

## Blueprints for the console

What the console needs on top of the blueprint CRUD. Errors are `{"error": "message"}`.

### `GET /v1/blueprints/{id}/revisions[?limit=]` and `GET /v1/blueprints/{id}/revisions/{n}`

The listing is `{"revisions": [{"revision": 3, "updated_at": "…", "updated_by": "api key (Jay)", "items": 2}]}`, newest first (`limit` default 50, at most 1000). One revision is the whole blueprint document as it was saved, the same JSON as `GET /v1/blueprints/{id}` (items with their `payload` bytes, base64):

```json
{"id": "mac-baseline", "name": "Mac baseline", "enabled": true, "priority": 0,
 "scope": {"field": "platform", "op": "eq", "value": "macOS"},
 "items": [{"id": "pw", "kind": "declaration", "declaration_type": "com.apple.configuration.passcode.settings",
            "declaration": {"RequirePasscode": true, "MinimumLength": 6}}],
 "revision": 2, "updated_at": "2026-11-18T09:00:00Z", "updated_by": "api key (Jay)", "rollout_at": "2026-11-18T09:00:00Z"}
```

`400` when `n` is not a number of 1 or more; `404` for a revision that does not exist. It works after the blueprint was deleted (the history is kept). `POST /v1/blueprints/{id}/rollback?revision=N` restores one.

### `POST /v1/blueprints/preview`

Who an unsaved draft would reach; no writes. Request (`scope` and `rings` are checked like a save; `id` is optional and seeds the rings' device buckets, so pass the id of the blueprint being edited to match what the saved blueprint reaches; `items` are accepted and ignored):

```json
{"id": "mac-baseline",
 "scope": {"field": "platform", "op": "eq", "value": "macOS"},
 "rings": [{"name": "pilot", "percent": 10, "after_seconds": 0}, {"name": "everyone", "percent": 100, "after_seconds": 86400}],
 "items": []}
```

`200`, the same as `GET /v1/blueprints/{id}/preview`:

```json
{"devices_in_scope": 120,
 "sample": [{"id": "00008103-001234567890001E", "serial": "C02…", "name": "kim-mbp", "platform": "macOS", "os_version": "15.1", "active": true}],
 "rollout": {"immediately": 12, "after 24h0m0s": 108}}
```

`sample` is up to 20 devices (an empty list, never null); `rollout` counts active devices (the first 10,000 in scope) by `immediately`, `after <duration>` or `not reached`. `400` for a body that is not JSON; `422` for a scope that does not validate or expand, or rings that do not (percent 1 to 100, no two rings ending at the same percent, no negative delay).

### `GET /v1/blueprints/{id}/applications` and `GET /v1/applications`

Per-device item states, paged, so Fleet need not scan every device. One row is one item on one device:

```
GET /v1/blueprints/{id}/applications?state=&q=&limit=&cursor=
GET /v1/applications?state=failed[&blueprint=&q=&limit=&cursor=]
```

`state` is `pending`, `applied`, `failed`, `removing`, `not_applicable` or `licensing`. `q` is literal text, case-insensitive, matched in the device ID, item ID, identifier, error and note. The fleet-wide route requires `state` (`422` without it) so that it is always answered by an index; `blueprint=` narrows it. `limit` is 100 by default, at most 1000. Rows are ordered by blueprint, device, item, and a page never skips or repeats rows while data changes.

```json
{"applications": [{
   "device": "00008103-001234567890001E", "device_name": "kim-mbp", "serial": "C02XL1ABJ1WK",
   "blueprint": "mac-baseline", "item": "wifi", "kind": "profile", "identifier": "com.example.wifi",
   "hash": "9d1c0b7f3a52e4118c0d77aa", "delivery": "profile", "state": "failed",
   "context": "macOS 15.1", "command_uuid": "6B2F…", "attempts": 3, "error": "payload rejected",
   "updated_at": "2026-11-18T09:00:07Z"}],
 "next": "WyJtYWMtYmFzZWxpbmUi…"}
```

`delivery` is `profile` or `declarative`; `note` says what was left out or why the item does not apply; `device_name` and `serial` come from the inventory and are absent for a device that is gone. `next` is an opaque cursor (empty on the last page): send it back as `cursor=`. `400` for a cursor this server did not give; `404` (per blueprint) for an unknown blueprint; `422` for an unknown state. The counts by state stay at `GET /v1/blueprints/{id}/status`.

### Declaration items need their object

An item of kind `declaration` must carry its `declaration` object. A missing, `null` or empty one is refused on create (`POST`) and save (`PUT`) with `422` `{"error": "item pw: a declaration needs its declaration object, the configuration's keys"}`, and nothing is stored, no revision either. Keys are then checked against Apple's schema as before.

### `GET /v1/blueprints/presets`

The Platform SSO presets for `platform_sso` items, by name, with a JSON Schema for each one's parameters:

```json
{"presets": [
  {"name": "entra", "title": "Microsoft Entra ID (Company Portal single sign-on extension)", "note": "…",
   "parameters": {"type": "object", "properties": {}, "required": []}},
  {"name": "okta", "title": "Okta (Okta Verify single sign-on extension)", "note": "…",
   "parameters": {"type": "object", "properties": {"domain": {"type": "string", "minLength": 1}}, "required": ["domain"]}}
]}
```

An item names one: `{"kind": "platform_sso", "preset": "okta", "parameters": {"domain": "example.okta.com"}}`; a missing parameter or an unknown preset is a `422` on save. Every parameter is a required string. `presets` and `preview` are route names and cannot be blueprint ids.

### `GET /v1/vpp/tokens`

The stored Apps and Books tokens, for the `vpp_token` field of `app` items. Never the secret:

```json
{"tokens": [{"name": "hq", "org_name": "Acme Inc", "location_name": "HQ", "expires": "2027-06-01T00:00:00Z", "added_at": "2026-11-01T10:00:00Z"}]}
```

Exactly these five fields, ordered by name; `PUT /v1/vpp/tokens/{name}` takes `{"token": "<file from Apple Business Manager>"}` and answers the same five fields.

## The rest of the API Fleet uses

Unchanged and documented in [api-reference.md](api-reference.md): `GET|POST|PUT|DELETE /v1/blueprints[/{id}]` (profiles, declarations and assets are items of blueprints), `/v1/blueprints/{id}/rollback`, `/preview`, `/status`, `/v1/groups`, `/v1/ddm/*`, `/v1/dep/*`, `/v1/vpp/*`, `/v1/events`, `/v1/devices/{id}/…` workflows (lost mode, secrets, recovery lock).

A blueprint id can be used again after the blueprint was deleted: its revision numbers carry on from the old history (`POST` answers `201`).

### Activation Lock bypass

`POST /v1/escrowkeyunlock` (form body `serial`, `productType`, `escrowKey`, `orgName`, `guid`, `imei`, `imei2`, `meid` and `topic`, `application/x-www-form-urlencoded`). fleetcore signs the call to Apple with the push certificate it holds; the private key never leaves fleetcore. Apple's answer is passed through with its status. The `topic` is the one returned by `GET /v1/pushcert`.

## Quick check

```sh
H=http://127.0.0.1:9000; K=the-api-key
cat push.pem push.key | curl -su x:$K -X PUT --data-binary @- $H/v1/pushcert
curl -su x:$K -H 'X-Actor: Jay' -X POST -d '{"user":"kim","url_params":{"invite":"abc"}}' $H/v1/enrollment-links
curl -su x:$K "$H/v1/queue/summary?older_than=30m"
curl -su x:$K -X DELETE $H/v1/devices/00008103-001234567890001E -w '%{http_code}\n'
```
