# One tenant, one stack

Each tenant of the platform runs a dedicated stack of four containers: **mongo**, **fleetcore**, **postgres** and **fleet-api**. fleetcore is the only MDM engine; it has its own certificate authority, serves SCEP at `/scep` and the enrollment profiles at `/enroll*`, so there is no SCEP container. Fleet keeps its own data in Postgres; fleetcore keeps the MDM's in MongoDB.

```
devices ──https──> proxy ──> fleetcore :9000 ──> mongo
                               ▲   │ webhook (signed, retried)
              management API   │   ▼
                            fleet-api :8111 ──> postgres
```

## Build the image

The image holds a binary built on the host, so the build never needs the container to reach the Go module proxy:

```sh
make image                 # bin/fleetcore-linux (host Go toolchain), then docker build -f Dockerfile.fleetcore
```

`IMAGE=registry/fleetcore:1.0 make image` names it; `GOARCH_IMAGE=amd64` builds for another architecture.

## Start the MDM half

```sh
cp deploy/fleetcore/tenant.env.example deploy/fleetcore/tenant.env     # fill in the URL, API key, master key and webhook settings
make tenant-up TENANT=acme                                              # compose project fleetcore-acme: mongo + fleetcore
make tenant-down TENANT=acme
```

`deploy/fleetcore/compose.tenant.yaml` is the file behind it. Its settings:

| Variable | |
| --- | --- |
| `FLEETCORE_URL` | the public https name devices use |
| `FLEETCORE_API_KEY` | the management API key Fleet sends |
| `FLEETCORE_MASTER_KEY` | `bin/fleetcore keygen` (or `FLEETCORE_TENANT_KEYS`) |
| `FLEETCORE_WEBHOOK_URL`, `FLEETCORE_WEBHOOK_HMAC_KEY` | Fleet's `/webhook` as fleetcore reaches it, and the secret Fleet verifies `X-Hmac-Signature` with |

Run the Fleet half (postgres and fleet-api) in the same compose project network, or put them in your own compose file and attach it to `fleetcore-<tenant>_default`, so `http://fleetcore:9000` and `http://fleet-api:8111` resolve. Then upload the push certificate with `PUT /v1/pushcert`; the APNs topic comes from it and takes effect at once.

The stack's devices reach fleetcore through a proxy that ends TLS (`FLEETCORE_CERT_SOURCE=signature`: devices sign their requests). To end TLS in fleetcore instead, see [fleetcore.md](fleetcore.md#run-it).

What Fleet calls and receives: [fleet-integration.md](fleet-integration.md).
