#!/usr/bin/env bash
# One line per interval while a test runs. Run from this machine or the build VM (needs curl, jq, awk).
#   ./sample.sh [interval-seconds]        stop with Ctrl-C
# Per fleetcore: in-flight requests, refusals, DB pool in use, worst event lag (seconds), listener (1 = connected).
# Patroni: each node's role and replication lag (bytes behind the primary). CPU percent and load1 for every VM.
source "$(dirname "$0")/00-common.sh"
INTERVAL="${1:-5}"
KEY="$(cat "$SECRETS_DIR/fleetcore_api_key")"
STATE="$(mktemp -d)"; trap 'rm -rf "$STATE"' EXIT

# cpu_load IP -> "cpu% load1"; CPU is measured between two samples of the same VM.
cpu_load() {
  local ip="$1" m; m="$(curl -s -m 2 "http://$ip:9100/metrics" || true)"
  [ -z "$m" ] && { echo "- -"; return; }
  echo "$m" | awk -v f="$STATE/$ip" '
    /^node_cpu_seconds_total/ { t += $2; if ($0 ~ /mode="idle"/) i += $2 }
    /^node_load1 / { l = $2 }
    END {
      p = "-"
      if ((getline line < f) > 0) { split(line, a, " "); dt = t - a[1]; di = i - a[2]; if (dt > 0) p = sprintf("%.0f", 100 * (1 - di / dt)) }
      close(f); print t, i > f
      print p, l
    }'
}

app_line() {
  local name="$1" ip="$2" m
  m="$(curl -s -m 2 -H "Authorization: Bearer $KEY" "http://$ip:$FLEETCORE_PORT/metrics" || true)"
  if [ -z "$m" ]; then echo "$name down"; return; fi
  echo "$m" | awk -v n="$name" '
    $1=="fleetcore_device_requests_in_flight" { inflight = $2 }
    $1 ~ /^fleetcore_device_refusals_total/ { ref += $2 }
    $1=="fleetcore_db_pool_in_use_connections" { pool = $2 }
    $1 ~ /^fleetcore_event_lag_seconds/ { if ($2 + 0 > lag) lag = $2 + 0; seen = 1 }
    $1=="fleetcore_listener_connected" { lis = $2 }
    END { printf "%s fl=%s ref=%d pool=%s lag=%s lis=%s", n, inflight, ref, pool, (seen ? lag : "-"), lis }'
}

while true; do
  out="$(date +%H:%M:%S)"
  for i in "${!APP_IPS[@]}"; do out+=" | $(app_line "${APP_NAMES[$i]#fc-}" "${APP_IPS[$i]}")"; done
  cluster=""
  for ip in "${PG_IPS[@]}"; do cluster="$(curl -fs -m 2 "http://$ip:$PATRONI_PORT/cluster" || true)"; [ -n "$cluster" ] && break; done
  if [ -n "$cluster" ]; then
    out+=" | PG $(echo "$cluster" | jq -r '[.members[] | "\(.name|sub("fc-";"")):\(.role|sub("sync_standby";"sync")|sub("leader";"L")|sub("replica";"R")):\(.lag // 0)"] | join(" ")')"
  else out+=" | PG none"; fi
  out+=" | cpu/load"
  names=("${PG_NAMES[@]}" "$LB_NAME" "${APP_NAMES[@]}")
  for i in "${!ALL_HOSTS[@]}"; do
    read -r c l <<<"$(cpu_load "${ALL_HOSTS[$i]}")"
    out+=" ${names[$i]#fc-}=${c}%/${l}"
  done
  echo "$out"
  sleep "$INTERVAL"
done
