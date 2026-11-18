# Storage backends

fleetcore keeps its features' documents behind one generic port (`docstore`), with a MongoDB adapter and a PostgreSQL (`jsonb`) adapter that pass the same conformance suite. A feature package defines what it needs in its own terms, an adapter in a sub-package implements that over `docstore.Collection`, and the composition root (`cmd/fleetcore`, `fleetcore/server`) picks the database by configuration. Feature code imports no database driver. Details of the port and the adapters: [`docstore/README.md`](../docstore/README.md).

## Choosing

| Setting | Meaning |
| --- | --- |
| `FLEETCORE_STORE=mongo` (default), `-store` | Ported features live in the same MongoDB database as the rest (`-mongo`, `-db`), in collections named `docs_<name>`. Nothing changes for an existing deployment. |
| `FLEETCORE_STORE=postgres`, `FLEETCORE_PG_URL`, `-pg-url` | Ported features live in PostgreSQL, in tables `docs_<name>` of the connection's default schema. The tables and indexes are created at start. |

MongoDB stays required either way: only the packages listed below are ported. Starting with `-store=postgres` and no URL, or any other value, exits with an error.

## What is ported

| Package | Port | Collections |
| --- | --- | --- |
| `fleetcore/vault` | `vault.Repository` (`SaveSecret`, `LoadSecret`, `LatestVersion`, `ListSecrets`, `AppendAccess`, `ListAccess`), adapter `fleetcore/vault/docstorage` | `vault_secrets`, `vault_audit`, `vault_state` |

Sealing stays above the storage: the vault seals a value with the tenant's key before it reaches the repository, and opens it after. The database only ever holds sealed values, on either backend.

## Tenants

A repository is bound to one tenant when it is made, and the adapters put the tenant in front of every index and every query. A deployment without a tenant id (`FLEETCORE_TENANT` empty) is stored under the tenant `_`.

## Moving an existing MongoDB deployment

Earlier versions kept the vault in the collections `vault_secrets` and `vault_audit`. With the default `-store=mongo`, the server copies them into `docs_vault_secrets` and `docs_vault_audit` the first time it starts (values stay sealed, the old collections are left untouched, a marker in `docs_vault_state` makes it run once). The copied audit entries do not raise `vault.access` events. Changing an existing deployment to `-store=postgres` does not carry data over: a vault on Postgres starts empty.

## Limits while only the vault is ported

- The `vault.access` event and the `fleetcore_vault_secrets` and `fleetcore_vault_access_24h` metrics read MongoDB (change stream, aggregation). With the vault on Postgres they stay silent and read zero until the relay and the metrics are ported.
- There are no cross-database transactions: nothing in the port needs one. A secret version is one document and a new version either takes its number or fails with a duplicate, which `Put` retries.
