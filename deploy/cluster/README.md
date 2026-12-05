# Test cluster: fleetcore on Patroni PostgreSQL behind HAProxy

A highly available test environment on seven Ubuntu 24.04 VMs. Everything is scripts here; nothing is configured by hand.
Run the scripts from a machine whose key is authorized on every VM (the laptop). They use `ssh` and `curl` only, and are
safe to run again.

| VM | Address | Runs |
| --- | --- | --- |
| fc-pg-01, fc-pg-02 | 192.168.0.246, .247 | PostgreSQL 16 under Patroni, one etcd member each, node exporter |
| fc-lb-01 | 192.168.0.251 | HAProxy, the third etcd member, node exporter |
| fc-app-01 .. 03 | 192.168.0.248 .. 250 | fleetcore (systemd), node exporter |
| fleetcore-build-01 | 192.168.0.245 | Builds the binary; load generator (not configured by these scripts, except `failover.sh` borrows it for probes) |

Hosts, ports and sizes are in `cluster.env`. Patroni, etcd and HAProxy come from the Ubuntu archive (etcd 3.4, Patroni 3.2,
HAProxy 2.8, PostgreSQL 16).

## Endpoints

| Address | What |
| --- | --- |
| `192.168.0.251:5432` | PostgreSQL, the current Patroni primary only (health check `GET /primary` on :8008). Sessions of a demoted primary are cut. |
| `192.168.0.251:5433` | PostgreSQL replicas (`/replica`), for later |
| `http://192.168.0.251:8080` | The three fleetcores, `leastconn`, health check `GET /readyz` |
| `http://192.168.0.251:8404/` | HAProxy statistics; `/metrics` there is HAProxy's Prometheus endpoint |
| `http://<pg>:8008/cluster` | Patroni REST API (unauthenticated: a test cluster on a private network) |
| `http://<vm>:9100/metrics` | node exporter on every cluster VM |
| `http://<app>:9000/metrics` | each fleetcore's own metrics (needs the API key) |

## Order

```sh
# 1. Build the binary (from the repository root; the build VM compiles, never the laptop)
scripts/remote.sh cluster "cargo build --release --locked -p fleetcore"
# 2. Build the cluster
deploy/cluster/10-etcd.sh      # three etcd members
deploy/cluster/20-patroni.sh   # PostgreSQL + Patroni, the fleetcore database and role
deploy/cluster/30-haproxy.sh   # load balancer, sysctls, node exporter
deploy/cluster/40-fleetcore.sh # binary, environment file, systemd unit, one instance at a time
# 3. Use it
deploy/cluster/status.sh       # health of everything; exit status 1 if not healthy
deploy/cluster/sample.sh 5     # one line per 5 s while a test runs
deploy/cluster/failover.sh switchover | kill | both
deploy/cluster/reset-db.sh     # drop and recreate the fleetcore database, restart the fleetcores
```

`40-fleetcore.sh` copies the binary from the build VM to this machine and on to each app VM, and restarts an instance only
when the binary, the environment file or the unit changed.

## Secrets

Generated on first use into `deploy/cluster/.secrets/` (mode 700, git-ignored): `pg_superuser`, `pg_replication`,
`pg_rewind`, `pg_fleetcore`, `fleetcore_api_key`, `fleetcore_master_key` (made by `fleetcore keygen` on the build VM), plus
the cached binary and failover run logs. On the VMs they are in root-only or service-user files: `/etc/patroni/config.yml`
(postgres, 0600) and `/etc/fleetcore/fleetcore.env` (root:fleetcore, 0640). The master key and API key are the same on all
three fleetcores. Delete a file in `.secrets/` and run the script again to rotate it only if you also understand the
consequence: a new master key cannot open secrets already stored in the database (`reset-db.sh` first).

## What is configured

- **etcd** (client port 2379, plain HTTP, no authentication): three members, so one can fail. Data in `/var/lib/etcd/fleetcore`.
- **Patroni**: `ttl 30`, `loop_wait 5`, `retry_timeout 10`, `synchronous_mode: true` (not strict, so a lone primary keeps
  accepting writes), `use_pg_rewind`, `use_slots`, data checksums, replication user and slots. PostgreSQL parameters are in
  `templates/patroni-dcs.json.tpl` (3 GB shared_buffers, 8 GB effective_cache_size, 16 GB max_wal_size, 15 min checkpoints,
  `max_connections 500`, `max_locks_per_transaction 256`, eager autovacuum, TCP keepalives). They are applied through Patroni's
  `/config`, so a re-run of `20-patroni.sh` updates them; a parameter that needs a restart shows "pending restart" in Patroni.
- **HAProxy**: `templates/haproxy.cfg.tpl`. `maxconn 200000` globally, `LimitNOFILE=1048576`, 24 h timeouts and TCP keepalives
  on the PostgreSQL side (fleetcore holds a `LISTEN` connection for good). The VM has 2 GB, so the connection count that
  memory allows is far below `maxconn`.
- **Kernel** (lb and app VMs): `somaxconn`, `tcp_max_syn_backlog`, `ip_local_port_range`, `tcp_tw_reuse`, keepalive timers, file limits.
- **fleetcore**: bootstrap variables only (`DATABASE_URL` to `192.168.0.251:5432`, `FLEETCORE_LISTEN`, the two keys,
  `FLEETCORE_DB_MAX_CONNECTIONS=100`), `LimitNOFILE=400000`, `Restart=always`. All tuning goes through `SettingsService`.

## Calling the management API

```sh
KEY=$(cat deploy/cluster/.secrets/fleetcore_api_key)
curl -sS -X POST http://192.168.0.251:8080/fleetcore.v1.SystemService/Version \
  -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' -d '{}'
```

## Failover tests

`failover.sh` runs a writer on the build VM (an INSERT through `:5432` about every 50 ms, a new connection each time) and a
poller (each fleetcore's `/readyz` directly and a management call through `:8080`, four times a second), then does either a
Patroni switchover or `kill -9` of the primary's postmaster. It reports the seconds writes failed, the seconds each
readiness was not 200, the listener counters before and after, whether any fleetcore restarted, and the cluster afterwards.
The raw logs go to `.secrets/failover-<mode>-<time>/`.

## Sampling during a load test

`sample.sh [seconds]` prints one line per interval: per fleetcore `fl` (requests in flight), `ref` (refusals, all
reasons), `pool` (connections in use), `lag` (worst event lag in seconds, `-` if no stream is open) and `lis` (listener
connected); then each Patroni node as `name:role:lag` (L leader, sync standby, R replica; lag in bytes); then CPU percent
and load1 of every VM from the node exporters. Run it from this machine or the build VM (it needs `curl`, `jq` and `awk`).

## Limits

No TLS anywhere, no etcd or Patroni REST authentication, one HAProxy (the balancer is a single point of failure), and
the build VM's PostgreSQL is not part of the cluster. This is a test cluster.
