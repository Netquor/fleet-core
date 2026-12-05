#!/usr/bin/env bash
# The failover tests that need real PostgreSQL clusters: a primary, a base backup of it that falls behind, the copy promoted,
# and the engine's endpoint pointed at it (crates/fleetcore/tests/ha.rs, the test marked #[ignore]).
#
# usage: scripts/ha-tests.sh [workdir-name]        (from the laptop; default name "ha")
#
# On the laptop it hands itself to scripts/remote.sh, so everything runs on the build VM. There it starts throwaway
# PostgreSQL 16 clusters under /tmp/fc-ha-* on ports 55432 (the primary) and 55433 (the copy, which the test makes with
# pg_basebackup); the second test makes its own pair on 55435 and 55434, the third a replicating pair on 55437 and 55436, and everything is removed on exit. The VM's own PostgreSQL on 5432 is not touched.
#
# FLEETCORE_HA_OUTAGE_SECONDS is how long the test keeps the database unreachable before the copy is promoted (default 60).
set -euo pipefail

if [ -z "${FC_HA_INNER:-}" ]; then
  cd "$(dirname "$0")/.."
  exec scripts/remote.sh "${1:-ha}" env FC_HA_INNER=1 "FLEETCORE_HA_OUTAGE_SECONDS=${FLEETCORE_HA_OUTAGE_SECONDS:-60}" bash scripts/ha-tests.sh
fi

BIN=/usr/lib/postgresql/16/bin
PRIMARY_PORT=55432
COPY_PORT=55433
DIR="$(mktemp -d /tmp/fc-ha-XXXXXX)"

cleanup() {
  rc=$?
  if [ "$rc" -ne 0 ]; then
    for l in "$DIR"/*.log; do [ -f "$l" ] && { echo "---- $l"; tail -n 25 "$l"; }; done
  fi
  for d in "$DIR"/*/; do
    if [ -f "$d/PG_VERSION" ]; then "$BIN/pg_ctl" -D "$d" -m immediate stop >/dev/null 2>&1 || true; fi
  done
  rm -rf "$DIR"
}
trap cleanup EXIT

"$BIN/initdb" -D "$DIR/primary" -U postgres -A trust --no-sync >/dev/null
"$BIN/pg_ctl" -D "$DIR/primary" -l "$DIR/primary.log" -w start \
  -o "-p $PRIMARY_PORT -c listen_addresses=127.0.0.1 -c unix_socket_directories=$DIR -c max_wal_senders=5 -c wal_level=replica" >/dev/null
"$BIN/psql" -h 127.0.0.1 -p "$PRIMARY_PORT" -U postgres -qc 'CREATE DATABASE fleetcore_ha_a' >/dev/null

export FLEETCORE_HA_PGBIN="$BIN"
export FLEETCORE_HA_DIR="$DIR"
export FLEETCORE_HA_PRIMARY_PORT="$PRIMARY_PORT"
export FLEETCORE_HA_COPY_PORT="$COPY_PORT"
export FLEETCORE_HA_STANDBY_PORT=55434   # the standby test makes its own primary (55435) and standby (55434)
export FLEETCORE_HA_PRIMARY2_PORT=55435
export FLEETCORE_HA_STANDBY3_PORT=55436   # the replication test makes its own primary (55437) and a standby that follows it (55436)
export FLEETCORE_HA_PRIMARY3_PORT=55437
export FLEETCORE_HA_PRIMARY_URL="postgres://postgres@127.0.0.1:$PRIMARY_PORT/fleetcore_ha_a"
export FLEETCORE_HA_OUTAGE_SECONDS="${FLEETCORE_HA_OUTAGE_SECONDS:-60}"

# One cargo test: the ignored test only. (The others run in `cargo test --workspace`.)
cargo test -p fleetcore --test ha --locked -- --ignored --nocapture --test-threads=1
