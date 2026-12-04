# Fixtures taken from Apple's documentation

Read on 2026-12-04 from the pages under `https://developer.apple.com/documentation/devicemanagement/` (their JSON form is
`https://developer.apple.com/tutorials/data/documentation/devicemanagement/<page>.json`). `../../../APPLE-API.md` lists every page.

## Verbatim from Apple's pages

Apple's pages for the device and profile calls carry **no sample requests or responses**. The only examples Apple publishes for
this service are on two authentication pages, and they are reproduced here byte for byte (line endings normalized to LF):

| File | Source page |
| --- | --- |
| `session_request.txt` | `authenticating-for-automated-device-enrollment`, the `GET /session` request |
| `session_response.txt` | the same page, the answer with `auth_session_token` |
| `server_token_decrypted.txt` | `examining-server-tokens`, "The decrypted server token in plain text" (it breaks its lines inside the string values; the parser removes the breaks) |

## Constructed from Apple's documented key tables

Everything else is written from the documented request and response types, so that each fixture uses every documented key of its
type and no key Apple does not document. The values are invented. A test checks that no key of these fixtures falls into a
struct's `extra` map, which proves the types model every documented key.

| File | Type documented on |
| --- | --- |
| `fetch_request_first.json`, `fetch_request_next.json` | `fetchdevicerequest` (page `fetch-devices`) |
| `fetch_response.json` | `fetchdeviceresponse`, `device` (protocol 10 keys included) |
| `sync_request.json` | `syncdevicerequest` (page `sync-devices`) |
| `sync_response.json` | `fetchdeviceresponse`, `device` (`op_type`, `op_date`, `released_by_replacement`) |
| `device_details_request.json`, `device_details_response.json` | `devicelistrequest`, `devicelistresponse` (page `device-details`) |
| `define_profile_request.json` | `profile` (page `define-profile`) |
| `define_profile_response.json` | `defineprofileresponse` |
| `get_profile_response.json` | `profile` (page `fetch-profile`) |
| `assign_request.json` | `profileservicerequest` (page `assign-profile`) |
| `assign_response.json`, `assign_response_throttled.json` | `assignprofileresponse` (`THROTTLED` and `retry_after_seconds` are described on the page, protocol 9 and 10) |
| `clear_request.json`, `clear_response.json` | `clearprofilerequest` minus its undocumented-in-effect `profile_uuid`, `clearprofileresponse` (page `clear-device-profile`) |
| `account_detail_response.json` | `accountdetail` (page `account-detail`) |
