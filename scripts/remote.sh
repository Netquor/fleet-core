#!/usr/bin/env bash
# Build and test on the build VM, never on the laptop.
# usage: scripts/remote.sh <workdir-name> <command...>
#   scripts/remote.sh store cargo test -p fc-store
# Each workdir name gets its own copy of the workspace, its own target dir and its own Postgres database
# (fleetcore_<name>, recreated empty on every run), so several people or agents can build at once.
set -euo pipefail
HOST="${FLEETCORE_BUILD_HOST:-jay@192.168.0.245}"
NAME="$1"; shift
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DB="fleetcore_$(echo "$NAME" | tr -c 'a-z0-9\n' '_')"
# The copy on the build VM has no .git, so the binary's build identity is worked out here and passed in
# (crates/fleetcore/build.rs reads FLEETCORE_BUILD_COMMIT). The build time is left to build.rs: passing a new one on
# every run would rebuild the binary's crate every time.
COMMIT="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
if [ "$COMMIT" != unknown ] && [ -n "$(git -C "$ROOT" status --porcelain -- . 2>/dev/null)" ]; then COMMIT="$COMMIT-dirty"; fi
ssh -o BatchMode=yes "$HOST" "mkdir -p build/$NAME"
rsync -az --delete --exclude target --exclude .git "$ROOT/" "$HOST:build/$NAME/"
# shellcheck disable=SC2029
ssh -o BatchMode=yes "$HOST" "set -e; cd build/$NAME
  export PATH=\$HOME/.cargo/bin:\$PATH PGPASSWORD=fleetcore
  psql -q -h 127.0.0.1 -U postgres -c 'DROP DATABASE IF EXISTS $DB WITH (FORCE)' -c 'CREATE DATABASE $DB' >/dev/null
  export DATABASE_URL=postgres://postgres:fleetcore@127.0.0.1/$DB
  export FLEETCORE_BUILD_COMMIT='$COMMIT'
  export RUSTFLAGS='-C link-arg=-fuse-ld=mold' CARGO_TERM_COLOR=never
  $*"
