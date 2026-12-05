# Apple's Device Enrollment API as documented, and where `fc-dep` relies on more

Authority: Apple's own pages, read on **2026-12-04**. Every page below is at
`https://developer.apple.com/documentation/devicemanagement/<slug>`; its text was read as JSON from
`https://developer.apple.com/tutorials/data/documentation/devicemanagement/<slug>.json`. Base URL of the service:
`https://mdmenrollment.apple.com`. The client has never been run against Apple (that needs an Apple Business or Apple School
Manager account with a server token); "not documented" below means the pages above say nothing, not that the opposite is known.

## What the pages do not say (and what the client does about it)

| Subject | Apple's pages | The client |
| --- | --- | --- |
| Rate limits (requests per second or minute, per token) | Not documented anywhere in this service's pages. The `limit` objects in the account answer are page sizes, not rate limits. | A token bucket in front of every request, default burst 5 then 1 per second, configurable (`DepConfig::rate_limit`). A guess, chosen to be slow enough that a sync loop never bursts. |
| HTTP 429 and `Retry-After` | Neither is mentioned. The only throttle described is per device in an assign answer (see Assign a Profile). | Handled by the generic HTTP rule (RFC 9110): `Retry-After` in seconds or as an HTTP date is honored; without it, exponential backoff. |
| 5xx | No 5xx is listed for any call. | Retried with backoff and full jitter. |
| Error body format | Each call lists error codes under its 400 (and a 404 for assign) as bare names such as `INVALID_CURSOR`. No JSON envelope, quoting, content type or field name is stated. | The body is searched for a documented code; a bare code, a JSON string and a JSON object with a `code`-like member are all read. Unknown shapes still produce `DepError::Http` with the status and an excerpt. |
| Clock skew of the OAuth timestamp | Only "a timestamp (in seconds since January 1, 1970 00:00:00 GMT)" and a nonce "unique for all requests made with a given timestamp". How an out-of-range timestamp is refused is not stated. | A refused sign-in (any 4xx) is compared with Apple's `Date` response header; if the host clock differs from it by more than 60 s, one repeat is made with the offset corrected, remembered for the client's life, and logged at warn level. There is no distinct "bad timestamp" error because Apple documents no distinct signal. |
| 403 `FORBIDDEN` for an unknown session | Only "If the request doesn't have a valid `X-ADM-Auth-Session` header, or the auth token has expired, the server returns an `HTTP 401 Unauthorized` error" is documented. | A 403 with body `FORBIDDEN` is treated like a 401 (sign in once more, repeat once). Reason: older clients saw it, so it costs nothing to accept; it is not documented. |
| Content-Type and Accept of requests | Not documented. Apple's example `/session` answer is `Content-Type: application/json;charset=UTF8`. | Requests with a body send `application/json;charset=UTF8`; `Accept` is the same. |
| Contents of `X-Server-Protocol-Version` | No page defines the header, its default or its range. It is named in field descriptions ("valid in X-Server-Protocol-Version 2 / 3 / 7 / 8 / 9 / 10 and later"). The highest number anywhere is 10. | Sent on every request, default `10`, configurable (`DepConfig::protocol_version`). Version 10 adds device identifiers, `retry_after_seconds`, `GET /device/replacementDetails`. |
| Max serials per call | "limit requests to 1000 devices at a time" is stated for assign only. Device details and remove state no number. | 1000 for all three (a conservative reading). |
| Idempotence and retry rules | Not documented for any call. | Define profile is treated as not repeatable (it creates a profile per call); everything else is treated as safe to repeat. See "Retries" below. |
| Date format | "A time stamp in ISO 8601 format" (device keys), "A date stamp ... in ISO 8601 format" (`fetched_until`). No example value is printed. | Parsed leniently (RFC 3339 with or without fractions and offsets, a space for `T`, `+hhmm`, the basic format, a bare date; no offset means UTC). Written as RFC 3339. |

## Authentication

### `GET /session`
Page: <https://developer.apple.com/documentation/devicemanagement/authenticating-for-automated-device-enrollment> (and
<https://developer.apple.com/documentation/devicemanagement/examining-server-tokens>), read 2026-12-04.

* Request headers: `Authorization: OAuth realm="ADM", oauth_consumer_key, oauth_token, oauth_signature_method="HMAC-SHA1",
  oauth_signature, oauth_timestamp, oauth_nonce, oauth_version="1.0"` (documented example; the realm is documented, and the
  client now sends it). Signing per OAuth 1.0a (RFC 5849), HMAC-SHA1. `X-Server-Protocol-Version`: not documented for this call; sent.
* Request body: none.
* Response 200: JSON with the single key `auth_session_token`, "the new `X-ADM-Auth-Session` token". Example answer headers:
  `Content-Type: application/json;charset=UTF8`.
* Errors: not documented (an expired or invalid session on other calls is 401).
* Every other call must carry `X-ADM-Auth-Session`. "After a period of time, the token expires and the service returns a
  `401` error code. When this happens, you must request a new session token." "The service periodically issues a new
  `X-ADM-Auth-Session` in its response to other service calls. Use this new header value in subsequent calls."
* The token file: four items (`consumer_key`, `consumer_secret`, `access_token`, `access_secret`) plus `access_token_expiry`
  (example `2015-01-14T21:27:41Z`), delivered S/MIME encrypted. Apple's decrypted sample breaks lines inside the string values;
  the client's parser removes line breaks before parsing.

## Account

### `GET /account` (Get Account Detail)
Page: <https://developer.apple.com/documentation/devicemanagement/account-detail>, type
<https://developer.apple.com/documentation/devicemanagement/accountdetail>, read 2026-12-04.

* Headers: `X-ADM-Auth-Session`. Request keys: none. Response 200 keys (`AccountDetail`): `server_name`, `server_uuid`,
  `admin_id`, `facilitator_id` (deprecated), `org_name`, `org_email`, `org_phone`, `org_address`, `org_id` and `org_id_hash`
  and `org_type` (`edu`, `org`, `tvprovider`) and `org_version` (`v1`, `v2`) (protocol 3 and later), `urls` (protocol 3 and later;
  each `uri`, `http_method` of GET/POST/PUT/DELETE, `limit` with `default` and `maximum`).
* Errors: 400 with no code listed.

## Devices

### `POST /server/devices` (Get a List of Devices)
Page: <https://developer.apple.com/documentation/devicemanagement/fetch-devices>, types `fetchdevicerequest`,
`fetchdeviceresponse`, `device`, read 2026-12-04.

* Request keys: `cursor` (string, "a hex string", up to 1000 characters, omitted on the first request), `limit` (int32,
  default 100, maximum 1000).
* Response 200 keys: `cursor`, `devices` (array of `Device`, "sorted in chronological order by the time stamp of the operation"),
  `fetched_until`, `more_to_follow` ("the MDM server should immediately make another request (starting from the newly returned cursor)").
* Errors (400): `INVALID_CURSOR`, `EXHAUSTED_CURSOR` ("the cursor had returned all devices in previous calls"),
  `USER_AGENT_INVALID`, `USER_AGENT_MISSING`.
* Documented purpose: "loading an initial list of devices"; use Sync afterwards.

### `POST /devices/sync` (Sync the List of Devices)
Page: <https://developer.apple.com/documentation/devicemanagement/sync-devices>, type `syncdevicerequest`, read 2026-12-04.

* Request keys: `cursor` (required, up to 1000 characters), `limit` (default 100, maximum 1000).
* Response 200: same `FetchDeviceResponse` as above; devices carry `op_type` (`added`, `modified`, `deleted`) and `op_date`.
* Errors (400): `CURSOR_REQUIRED`, `INVALID_CURSOR`, `EXHAUSTED_CURSOR`, `EXPIRED_CURSOR` ("older than 7 days"),
  `USER_AGENT_INVALID`, `USER_AGENT_MISSING`.
* "This service may return the same device more than once. You must resolve duplicates by matching on the device serial
  number and the `op_type` and `op_date` fields. The record with the latest `op_date` indicates the last known state."

### `POST /devices` (Get Device Details)
Page: <https://developer.apple.com/documentation/devicemanagement/device-details>, types `devicelistrequest`,
`devicelistresponse`, read 2026-12-04.

* Request keys: `devices` (array of serial numbers). Response 200: `devices`, an object keyed by serial number whose values are
  `Device`. (Apple does not document the `NOT_ACCESSIBLE` entry for an unknown serial; the code tolerates a record that has only
  `response_status`, as older answers did.)
* Errors (400): `DEVICE_ID_REQUIRED`, `USER_AGENT_INVALID`, `USER_AGENT_MISSING`.

### The `Device` object
Type page: <https://developer.apple.com/documentation/devicemanagement/device>, read 2026-12-04. Keys: `serial_number`, `model`,
`description`, `color`, `asset_tag`, `profile_status` (`empty`, `assigned`, `pushed`, `removed`), `profile_uuid`,
`profile_assign_time`, `profile_push_time`, `device_assigned_date`, `device_assigned_by`, `os` (`iOS`, `iPadOS`, `OSX`, `tvOS`,
`visionOS`; iPad is `iPadOS` from protocol 7), `device_family` (`iPad`, `iPhone`, `iPod`, `Mac`, `AppleTV`, `Vision`; protocol 2),
`op_type`, `op_date` (sync only), `mdm_migration_deadline` (protocol 8), and, protocol 10: `bluetooth_mac_address`,
`wifi_mac_address`, `ethernet_mac_address`, `eid`, `imei` (array), `meid` (array), `is_replacement_device`,
`released_by_replacement` (sync, `op_type` `deleted` only). Every one is typed in `fc_dep::Device`.

## Profiles

### `POST /profile` (Define a Profile)
Page: <https://developer.apple.com/documentation/devicemanagement/define-profile>, type `profile`, read 2026-12-04.

* Request keys (`Profile`): `profile_name`, `url`, `allow_pairing` (deprecated in iOS 13; default true), `is_supervised`,
  `is_multi_user`, `is_mandatory`, `await_device_configured`, `is_mdm_removable` (default true; false only when `is_supervised`
  is true), `is_return_to_service`, `do_not_use_profile_from_backup`, `support_phone_number`, `support_email_address`,
  `org_magic`, `anchor_certs`, `supervising_host_certs` (arrays of base64 DER), `skip_setup_items`, `department`, `language`,
  `region`, `auto_advance_setup`, `configuration_web_url`, `devices` (array of serials, may be empty).
* Response 200 (`DefineProfileResponse`): `profile_uuid`, `devices` (object, serial to string).
* Errors (400): `CONFIG_NAME_INVALID` (empty or over 125 UTF-8 characters), `CONFIG_NAME_REQUIRED`, `CONFIG_URL_INVALID` (empty or
  over 2000 URL-encoded characters), `CONFIG_URL_REQUIRED`, `DEPARTMENT_INVALID` (over 125), `FLAGS_INVALID`, `LOCALE_INVALID`,
  `MAGIC_INVALID` (over 256), `SUPPORT_EMAIL_INVALID` (over 250), `SUPPORT_PHONE_INVALID` (over 50), `USER_AGENT_INVALID`,
  `USER_AGENT_MISSING`.
* "This service defines a profile with Apple's servers that can then be assigned to specific devices." Whether defining the same
  profile twice creates two profiles is not documented; the client assumes it does.

### `GET /profile?profile_uuid=` (Get a Profile)
Page: <https://developer.apple.com/documentation/devicemanagement/fetch-profile>, read 2026-12-04.

* Query: `profile_uuid` (required). Response 200: `Profile`.
* Errors (400): `PROFILE_UUID_REQUIRED`, `NOT_FOUND` ("the requested profile UUID doesn't match a known profile"; a 400, not a 404),
  `USER_AGENT_INVALID`, `USER_AGENT_MISSING`.

### `POST /profile/devices` (Assign a Profile)
Page: <https://developer.apple.com/documentation/devicemanagement/assign-profile>, types `profileservicerequest`,
`assignprofileresponse`, read 2026-12-04.

* **Method: POST.** (Older clients sent PUT; Apple's current page documents POST only.)
* Request keys: `profile_uuid`, `devices` (serials; "limit requests to 1000 devices at a time").
* Response 200: `profile_uuid`, `devices` (object, serial to string), `retry_after_seconds` (integer).
* Throttling: "With X-Server-Protocol-Version 9 and later, the server may throttle profile assignment on a per-device basis. When
  the server throttles a device, its value in the `devices` dictionary is `THROTTLED` instead of `SUCCESS`. With
  X-Server-Protocol-Version 10 and later, the response also includes `retry_after_seconds` when at least one device is throttled.
  Clients should wait for at least the indicated number of seconds before retrying assignment for the throttled devices."
* Errors: 400 `DEVICE_ID_REQUIRED`, `PROFILE_UUID_REQUIRED`, `USER_AGENT_INVALID`, `USER_AGENT_MISSING`; 404 "the profile with
  the specified UUID could not be found" (no code).

### `DELETE /profile/devices` (Remove a Profile)
Page: <https://developer.apple.com/documentation/devicemanagement/clear-device-profile>, types `clearprofilerequest`,
`clearprofileresponse`, read 2026-12-04.

* Request keys: `devices`, `profile_uuid` (both listed on the type; the page does not say what `profile_uuid` does or that it is
  required). Response 200: `devices` (object, serial to string).
* Errors (400): `DEVICE_ID_REQUIRED`, `USER_AGENT_INVALID`, `USER_AGENT_MISSING`.
* "After this call, the devices in the list will have no profiles associated with them. However, if those devices have already
  obtained the profile, this has no effect until the device is wiped and activated again."

## Calls the client does not offer

`POST /devices/disown` ("Disown Devices", irreversible), `POST /device/activationlock`, `GET /device/replacementDetails`
(protocol 10), the account-driven enrollment service discovery calls, and "Get Beta Enrollment Tokens". All are in the Device
Assignment index, <https://developer.apple.com/documentation/devicemanagement/device-assignment>.

## Where the code and the documentation disagreed, and what was done

| Point | Before | Documentation | Now |
| --- | --- | --- | --- |
| Assign method | `PUT` default, `assign_with_post` switch | `POST` | `POST` by default; on 405 only, one repeat with `PUT`, remembered for the client's life, logged at warn. A 404 never switches (Apple documents it as "profile not found"). `assign_with_post` removed; `assign_method` (`Auto`, `Post`, `Put`) pins one. |
| Protocol version header | `7` ("the latest ... when it was written") | Pages describe versions up to 10 | `10` by default, configurable. |
| OAuth realm | not sent | `realm="ADM"` in the example | sent (not part of the signature, RFC 5849 3.4.1.3.1). |
| Throttled assignment | `THROTTLED` unknown, `retry_after_seconds` dropped into `extra` | typed and described | `DeviceResult::Throttled`, `ProfileResult::retry_after_seconds`; assign waits as told and repeats only the throttled serials. |
| `is_mdm_removable` | documented in a comment as "always sent false by the reference implementation" | default true; false only with `is_supervised` | comment corrected; nothing is sent unless set. |
| Get profile "not found" | the test mock answered 404 | 400 `NOT_FOUND` | the mock follows the page; the client reports both as `DepError::Http`. |
| Device keys | protocol 10 keys landed in `extra` | typed | typed (`imei`, `meid`, `eid`, the three MAC addresses, `is_replacement_device`, `released_by_replacement`). |
| Remove profile | no `profile_uuid` sent | listed on the request type, effect not stated | unchanged: not sent. |
| Sample payloads | none | the device and profile pages print no examples; only the authentication pages do | verbatim examples are in `tests/fixtures/apple-docs/`; the rest of the fixtures are built from the key tables and say so in the README there. |
| Refused sign-in | every 4xx of `/session` (after the clock check) became `Unauthorized` | Apple documents no error for `/session` | `T_C_NOT_SIGNED` (any status) is `TermsNotSigned`, `ACCESS_DENIED` is `AccessDenied`; a 404, 405, 406, 415 or a `USER_AGENT_*` code stays `Http` (the request is wrong, not the token); any other 4xx (401, 403, a 400 with no recognized code) is `Unauthorized`. That last rule is a reading, not a documented fact: Apple never says how it refuses a bad signature or an expired token (`error::sign_in_refusal`). |
