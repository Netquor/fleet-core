# fleetcore

fleetcore is a complete [Apple MDM](https://developer.apple.com/documentation/devicemanagement) in one Go binary, on MongoDB. It needs a MongoDB replica set, an Apple push certificate and a public HTTPS name, and nothing else. Any product can manage it through its HTTP API; it is the MDM engine of Netquor Fleet.

- **Enrollment:** a SCEP certificate authority, enrollment profiles, TLS (or a proxy in front), Automated Device Enrollment (ADE/DEP) with signed device requests and await-configuration, account-driven User Enrollment (BYOD) with `GetToken`, and hardware-bound identities by ACME with Apple device attestation.
- **Configuration:** blueprints (desired state with scope rules, groups and staged rollouts), declarative device management first (configurations, activations, assets, predicates, status, software update enforcement) with profiles as the fallback, platform- and OS-aware payloads that follow Apple's published schemas and OS releases as they change, and a translator from profiles to declarations (with a coverage report).
- **Operations:** a JSON command API over all of Apple's commands, device, enrollment and command-queue listings with cursors, workflows (Lost Mode, Activation Lock bypass, FileVault key rotation, recovery lock, bootstrap token) with an audited secret vault, Apps and Books (VPP) licensing and `InstallApplication`, Platform SSO items, `UserAuthenticate` for network and mobile users, an event log with signed, replayable subscriptions and NATS and webhook sinks, a Prometheus metrics endpoint, and device import from other MDMs.
- **Security and tenancy:** per-tenant sealing of secrets with tenant-held keys, certificate login to MongoDB with one database per tenant identity, a mutual-TLS management API, and a build-time and runtime check that every query on a shared collection is scoped to its tenant.

```sh
make image                                  # builds bin/fleetcore-linux with the host Go toolchain, then the image
docker run --rm fleetcore:dev keygen        # a master key; keep it somewhere safe
FLEETCORE_URL=https://mdm.example.com \
FLEETCORE_API_KEY=$(openssl rand -hex 32) \
FLEETCORE_MASTER_KEY=<the key> \
FLEETCORE_ENROLL_SECRET=<a code> \
FLEETCORE_IMAGE=fleetcore:dev \
docker compose -f deploy/fleetcore/compose.yaml up
```

Upload the push certificate with `PUT /v1/pushcert` (the APNs topic comes from it, with no restart), then enroll a device. `make fleetcore` builds `bin/fleetcore`; `make test` builds, vets and tests.

## Documentation

- [docs/fleetcore.md](docs/fleetcore.md): running it, configuration, tenancy, every feature.
- [docs/api-reference.md](docs/api-reference.md) and [docs/openapi.yaml](docs/openapi.yaml): every endpoint.
- [docs/fleet-integration.md](docs/fleet-integration.md): exactly what Netquor Fleet calls and receives.
- [docs/tenant-stack.md](docs/tenant-stack.md): one tenant, one stack.
- [docs/quickstart.md](docs/quickstart.md), [docs/operations-guide.md](docs/operations-guide.md), [docs/storage-backends.md](docs/storage-backends.md), [docs/mongodb-tenancy.md](docs/mongodb-tenancy.md), [docs/fleetcore-roadmap.md](docs/fleetcore-roadmap.md).

Nothing in fleetcore has yet been run against real devices, Apple Business Manager or the App Store.

## Architecture

The service layer is a composable interface for processing MDM requests (`service`): the protocol service, certificate authorization, the blueprint observer and the webhook run side by side on every check-in. Storage sits behind interfaces (`storage`; MongoDB is the adapter in use, and features stored through the document port, `docstore`, run on MongoDB or PostgreSQL). HTTP handlers (`http`, `fleetcore/server`) are thin; `cmd/fleetcore` is the composition root.

## License and credits

MIT, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
