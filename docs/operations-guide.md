# Operations Guide

How to run fleetcore and the endpoints for waking devices and queueing raw commands. Running it in production (checklist, rotation, backup, upgrade, monitoring, limits): [operations.md](operations.md). Configuration (flags and environment variables) is in [fleetcore.md](fleetcore.md#configuration); every endpoint is in [api-reference.md](api-reference.md); what Fleet calls is in [fleet-integration.md](fleet-integration.md).

## Enrollment IDs

Enrollment IDs are how commands, pushes and queue rows name an enrollment.

Generally speaking in Apple MDM there are two types of MDM "channels" — the device channel and user channel. The device channel has different styles of enrollment. For example a traditional MDM device enrollment which would use the `UDID` field or a User Enrollment (for BYOD) which use the `EnrollmentID` field. Then, for the user channel there's an optional `UserID` field. This field changes context if it's a Shared iPad enrollment.

fleetcore reduces this complexity by collapsing these various identifiers into a single "enrollment ID" which is a single string that identifies unique enrollments. This same enrollment ID is used for targeting commands and pushes to devices. In the code we ["resolve"](../mdm/type.go) the various identifiers to their channel- and enrollment-types and then the core service ["normalizes"](../service/mdmservice/service.go) the resolved IDs into enrollment IDs. The enrollment IDs look a bit like this:

| Type    | Platform | ID Normalized | ID Example |
| ------- | -------- | ------------- | ------- |
| Device  | macOS    | `UUID`        | `470E005B-17C1-4537-BBB3-0EBC340D432A` |
| User    | macOS    | `UUID:UUID` | `470E005B-17C1-4537-BBB3-0EBC340D432A:F151140B-3988-45A9-9471-E96B49F27D93` |
| Device  | iOS      | `UUID`        | `8b3b8ba3783e9ade1dae4fbb944ab3afc0ce5b69` |
| User Enrollment (Device) | iOS | `UUID` | `b318edb72b556059a013368e3150050c5f74a2c6` |
| Shared iPad | iOS  | `UUID:ShortName` | `68656c6c6f776f726c6468656c6c6f776f726c64:appleid@example.com` |

## Running

`bin/fleetcore -url https://mdm.example.com -mongo 'mongodb://…' -api-key …` (flags and `FLEETCORE_*` environment variables are the same options; flags win). `-version` prints the build. `-debug` logs more. Check the process with `GET /healthz` (plain `ok`) and `GET /version` (`{"version": "…"}`), neither of which needs a login. `/metrics` is for Prometheus.

The push certificate is uploaded to the running server, not configured:

```sh
cat push.pem push.key | curl -u x:$API_KEY -T - $HOST/v1/pushcert     # {"topic", "not_after", "subject"}
curl -u x:$API_KEY $HOST/v1/pushcert                                     # the active one, never the key
curl -u x:$API_KEY -X DELETE $HOST/v1/pushcert                           # 204
```

The topic is read from the certificate and applies to the next enrollment profile; enrollment endpoints answer 503 until a certificate exists. Replacing a certificate (a yearly renewal) keeps the same topic and takes effect for pushes at once.

## Waking devices

```sh
curl -u x:$API_KEY $HOST/v1/push/99385AF6-44CB-5621-A678-A321F4D9A2C8
curl -u x:$API_KEY $HOST/v1/push/99385AF6-44CB-5621-A678-A321F4D9A2C8,E9085AF6-DCCB-5661-A678-BCE8F4D9A2C8
```

Several IDs are comma separated. The answer lists `push_result` (Apple's `apns-id`) or `push_error` per ID; `207` when some failed and `500` when all did.

## Queueing a raw command

```sh
tools/cmdr.py -r | curl -u x:$API_KEY -T - $HOST/v1/enqueue/E9085AF6-DCCB-5661-A678-BCE8F4D9A2C8
tools/cmdr.py -r | curl -u x:$API_KEY -T - "$HOST/v1/enqueue/ID1,ID2?nopush=1"
```

The body is a command plist. `nopush` with any value queues without waking the device (it picks the command up at its next check-in). For commands built and checked from Apple's schemas use `POST /v1/commands`. The queue is read with `GET /v1/enrollments/{id}/queue?include=result`.

## Webhook

`-webhook-url` and `-webhook-hmac-key` send every check-in and command report to a receiver as a signed JSON event. Events are stored first and retried until the receiver answers 200; see [Webhook events](fleetcore.md#webhook-events). `GET /v1/webhook/status` says how many are waiting and why.

## Activation Lock bypass

`POST /v1/escrowkeyunlock` with form fields `serial`, `productType`, `escrowKey`, `orgName`, `guid`, `imei`, `imei2`, `meid` and `topic` calls Apple with the push certificate stored here (the key never leaves fleetcore) and passes Apple's answer through.

## Backups and keys

Back up MongoDB and, separately, the master key; see [Operating in fleetcore.md](fleetcore.md#operating).
