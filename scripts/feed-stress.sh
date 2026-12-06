#!/usr/bin/env bash
# The event feed under concurrent writers, on a real PostgreSQL 16 primary with a synchronous standby, with the
# transaction ids started just below ten million so the run crosses from seven digits to eight.
# (crates/fc-store/tests/feed_stress.rs, the test marked #[ignore].)
#
# usage: scripts/feed-stress.sh [workdir-name]        (from the laptop; default name "feed")
#
# On the laptop it hands itself to scripts/remote.sh, so everything runs on the build VM. There it starts throwaway
# clusters under /tmp/fc-feed-* on ports 55440 (primary) and 55441 (standby) and removes them on exit. The VM's own
# PostgreSQL on 5432 is not touched.
set -euo pipefail

if [ -z "${FC_FEED_INNER:-}" ]; then
  cd "$(dirname "$0")/.."
  exec scripts/remote.sh "${1:-feed}" env FC_FEED_INNER=1 "START_XID=${START_XID:-9990000}" bash scripts/feed-stress.sh
fi

BIN=/usr/lib/postgresql/16/bin
PORT=55440
STANDBY=55441
START_XID=${START_XID:-9990000}
DIR="$(mktemp -d /tmp/fc-feed-XXXXXX)"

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
"$BIN/pg_resetwal" -f -x "$START_XID" "$DIR/primary" >/dev/null
# pg_resetwal does not make the commit-status file the new counter lives in (256 kB per segment, 1,048,576 ids each).
SEG=$(printf '%04X' $((START_XID / 1048576)))
dd if=/dev/zero of="$DIR/primary/pg_xact/$SEG" bs=262144 count=1 status=none
echo "host replication all 127.0.0.1/32 trust" >> "$DIR/primary/pg_hba.conf"
"$BIN/pg_ctl" -D "$DIR/primary" -l "$DIR/primary.log" -w start \
  -o "-p $PORT -c listen_addresses=127.0.0.1 -c unix_socket_directories=$DIR -c max_wal_senders=5 -c wal_level=replica -c max_connections=200 -c fsync=on" >/dev/null
"$BIN/pg_basebackup" -h 127.0.0.1 -p "$PORT" -U postgres -D "$DIR/standby" -R -X stream >/dev/null
"$BIN/pg_ctl" -D "$DIR/standby" -l "$DIR/standby.log" -w start \
  -o "-p $STANDBY -c listen_addresses=127.0.0.1 -c unix_socket_directories=$DIR -c hot_standby=on -c max_connections=200" >/dev/null
"$BIN/psql" -h 127.0.0.1 -p "$PORT" -U postgres -qc "ALTER SYSTEM SET synchronous_standby_names = '*'" -c "SELECT pg_reload_conf()" >/dev/null
"$BIN/psql" -h 127.0.0.1 -p "$PORT" -U postgres -qc 'CREATE DATABASE fleetcore_feed' >/dev/null
sleep 1
"$BIN/psql" -h 127.0.0.1 -p "$PORT" -U postgres -Atc "SELECT application_name, sync_state FROM pg_stat_replication; SELECT pg_current_xact_id()"

export DATABASE_URL="postgres://postgres@127.0.0.1:$PORT/fleetcore_feed"
# One cargo test: the ignored test only.
cargo test -p fc-store --test feed_stress --locked -- --ignored --nocapture --test-threads=1
