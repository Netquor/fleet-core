#!/usr/bin/env bash
# Failover tests with measurements.
#   ./failover.sh switchover     planned switchover to the standby (Patroni REST /switchover)
#   ./failover.sh kill           kill -9 the primary's postmaster (a crash)
#   ./failover.sh crash          kill -9 the primary's Patroni and postmaster together (the node loses its manager): the leader
#                                key must expire (ttl 30 s) and the standby is promoted; Patroni is then started again on
#                                the old primary, which must pg_rewind and rejoin as a replica
#   ./failover.sh both           switchover and kill, one after the other, with a settle in between
# While it runs, the build VM writes through :5432 every ~50 ms and polls each fleetcore's /readyz and a management
# call through :8080 (probe.sh). The report says how long writes failed, how long each readiness was not 200, whether
# the fleetcores' listeners reconnected without a restart, and whether the old primary came back as a replica.
source "$(dirname "$0")/00-common.sh"
MODE="${1:-}"
KEY="$(cat "$SECRETS_DIR/fleetcore_api_key")"

if [ "$MODE" = both ]; then "$0" switchover; echo; echo "settling 30 s"; sleep 30; "$0" kill; exit; fi
case "$MODE" in switchover|kill|crash) ;; *) die "usage: failover.sh switchover|kill|crash|both";; esac

OUT="$SECRETS_DIR/failover-$MODE-$(date +%Y%m%d-%H%M%S)"; mkdir -p "$OUT"

cluster_json() { local ip c; for ip in "${PG_IPS[@]}"; do c="$(curl -fs -m 2 "http://$ip:$PATRONI_PORT/cluster" || true)"; [ -n "$c" ] && { echo "$c"; return 0; }; done; return 1; }
healthy() {  # one leader and one streaming sync standby
  cluster_json | jq -e '([.members[]|select(.role=="leader" and .state=="running")]|length==1) and ([.members[]|select(.role=="sync_standby" and .state=="streaming")]|length==1)' >/dev/null
}
app_metric() { curl -s -m 2 -H "Authorization: Bearer $KEY" "http://$1:$FLEETCORE_PORT/metrics" | awk -v m="$2" '$1==m{print $2}'; }
listener_state() {
  for i in "${!APP_IPS[@]}"; do
    printf '  %s listener_connected=%s reconnects=%s\n' "${APP_NAMES[$i]}" "$(app_metric "${APP_IPS[$i]}" fleetcore_listener_connected)" "$(app_metric "${APP_IPS[$i]}" fleetcore_listener_reconnects_total)"
  done
}
active_since() { for i in "${!APP_IPS[@]}"; do printf '  %s %s\n' "${APP_NAMES[$i]}" "$(rs "${APP_IPS[$i]}" "systemctl show fleetcore -p ActiveEnterTimestamp --value")"; done; }

until_ok 120 "a healthy cluster before the test" healthy
LEADER_IP="$(pg_leader_ip)"
for i in "${!PG_IPS[@]}"; do if [ "${PG_IPS[$i]}" = "$LEADER_IP" ]; then LEADER="${PG_NAMES[$i]}"; else OTHER="${PG_NAMES[$i]}"; fi; done
echo "== $MODE: primary is $LEADER ($LEADER_IP), standby $OTHER"
echo "-- listeners before"; listener_state | tee "$OUT/listeners-before.txt"
active_since >"$OUT/active-since-before.txt"

APPS=""; for i in "${!APP_IPS[@]}"; do APPS+="${APPS:+ }${APP_NAMES[$i]}=${APP_IPS[$i]}:$FLEETCORE_PORT"; done
rs "$BUILD_IP" "umask 077; cat >/tmp/fc-probe.env" <<ENV
DB_PASSWORD='$(cat "$SECRETS_DIR/pg_fleetcore")'
DB_ROLE='$DB_ROLE'
LB_IP='$LB_IP'
LB_HTTP_PORT='$LB_HTTP_PORT'
API_KEY='$KEY'
APPS='$APPS'
ENV
rs "$BUILD_IP" "cat >/tmp/fc-probe.sh" <"$CLUSTER_DIR/probe.sh"
rs "$BUILD_IP" "rm -f /tmp/fc-probe.stop; nohup bash /tmp/fc-probe.sh >/tmp/fc-probe.out 2>&1 </dev/null & disown"
sleep 8   # a quiet baseline
rs "$BUILD_IP" "wc -l /tmp/fc-probe-writes.log /tmp/fc-probe-ready.log | head -2" | sed 's/^/  baseline lines: /'

T0="$(rs "$BUILD_IP" 'date +%s.%N')"
case "$MODE" in
  switchover)
    echo "-- POST /switchover ($LEADER -> $OTHER)"
    curl -sS -m 30 -X POST "http://$LEADER_IP:$PATRONI_PORT/switchover" -H 'Content-Type: application/json' \
      -d "{\"leader\":\"$LEADER\",\"candidate\":\"$OTHER\"}" ;;
  kill)
    echo "-- kill -9 the postmaster on $LEADER"
    rs "$LEADER_IP" 'sudo kill -9 "$(sudo head -1 /var/lib/postgresql/'"$PG_VERSION"'/fleetcore/postmaster.pid)"' ;;
  crash)
    echo "-- kill -9 Patroni and the postmaster on $LEADER"
    # Patroni's unit restarts it on failure; for this test it must stay dead (a temporary runtime drop-in, removed below).
    rs "$LEADER_IP" 'sudo mkdir -p /run/systemd/system/patroni.service.d; printf "[Service]\nRestart=no\n" | sudo tee /run/systemd/system/patroni.service.d/norestart.conf >/dev/null; sudo systemctl daemon-reload; sudo systemctl kill -s KILL --kill-whom=main patroni; sudo kill -9 "$(sudo head -1 /var/lib/postgresql/'"$PG_VERSION"'/fleetcore/postmaster.pid)"' || true
    new_leader() { [ "$(pg_leader_ip)" = "$OTHER_IP" ]; }
    for i in "${!PG_IPS[@]}"; do [ "${PG_NAMES[$i]}" = "$OTHER" ] && OTHER_IP="${PG_IPS[$i]}"; done
    until_ok 120 "the standby to be promoted" new_leader
    T_PROMOTED="$(rs "$BUILD_IP" 'date +%s.%N')"
    echo "   $OTHER promoted $(awk -v a="$T0" -v b="$T_PROMOTED" 'BEGIN{printf "%.1f", b-a}') s after the action; starting Patroni on $LEADER again"
    rs "$LEADER_IP" "sudo rm -f /run/systemd/system/patroni.service.d/norestart.conf; sudo systemctl daemon-reload; sudo systemctl start patroni" ;;
esac
echo; echo "-- waiting for the cluster to settle (a leader plus a streaming synchronous standby)"
sleep 3
until_ok 240 "the cluster to be healthy again" healthy
T1="$(rs "$BUILD_IP" 'date +%s.%N')"
echo "   cluster healthy again $(awk -v a="$T0" -v b="$T1" 'BEGIN{printf "%.1f", b-a}') s after the action"
sleep 15    # keep probing a while after, to see errors that persist
rs "$BUILD_IP" "touch /tmp/fc-probe.stop"; sleep 3
rs "$BUILD_IP" "cat /tmp/fc-probe-writes.log" >"$OUT/writes.log"
rs "$BUILD_IP" "cat /tmp/fc-probe-ready.log | sort -n" >"$OUT/ready.log"

echo "== results"
echo "-- writes through :$LB_PG_PRIMARY_PORT"
awk -v t0="$T0" '
  { ts=$1; ok=($2=="ok"); n++
    if (ok) { if (failing && !done) { first_ok_after=ts; done=1 } if (!failing) last_ok_before=ts; okc++ }
    else { fail++; if (!failing) { failing=1; first_fail=ts } last_fail=ts } }
  END {
    if (!fail) { print "  no failed write"; exit }
    printf "  attempts %d, failed %d\n", n, fail
    printf "  first failure %.2f s after the action; last failure %.2f s after\n", first_fail-t0, last_fail-t0
    printf "  writes unavailable: %.2f s (last good write to the first good write after); at least %.2f s (first failure to first good write)\n", first_ok_after-last_ok_before, first_ok_after-first_fail
  }' "$OUT/writes.log"
echo "-- readiness (HTTP code per probe, ~4 per second per target)"
for t in "${APP_NAMES[@]}" lb-api; do
  awk -v t0="$T0" -v name="$t" '$2==name { n++; if ($3!="200") { bad++; if (!f) f=$1; l=$1 } else if (f && !r) r=$1; codes[$3]++ }
    END { s=""; for (c in codes) s=s c"x"codes[c]" "
      if (!bad) printf "  %-10s always 200 (%s)\n", name, s
      else printf "  %-10s not 200 for %d probes: first %.2f s after the action, last non-200 %.2f s after; codes: %s\n", name, bad, f-t0, l-t0, s }' "$OUT/ready.log"
done
echo "-- listeners after"; listener_state | tee "$OUT/listeners-after.txt"
active_since >"$OUT/active-since-after.txt"
if diff -q "$OUT/active-since-before.txt" "$OUT/active-since-after.txt" >/dev/null; then echo "  no fleetcore restarted (same ActiveEnterTimestamp)"; else echo "  A FLEETCORE RESTARTED:"; cat "$OUT/active-since-after.txt"; fi
echo "-- cluster now"
cluster_json | jq -r '.members[] | "  \(.name)\t\(.role)\t\(.state)\ttimeline \(.timeline)\tlag \(.lag // "-")"'
for ip in "${PG_IPS[@]}"; do
  rs "$ip" "sudo journalctl -u patroni --since '-4 min' --no-pager 2>/dev/null | grep -iE 'rewind|demot|promot|secondary|leader lock|failed to|crash' | tail -12" >"$OUT/patroni-$ip.log" || true
done
for i in "${!APP_IPS[@]}"; do
  rs "${APP_IPS[$i]}" "sudo journalctl -u fleetcore --since '-4 min' --no-pager 2>/dev/null | grep -viE ' INFO ' | tail -40" >"$OUT/fleetcore-${APP_NAMES[$i]}.log" || true
  echo "-- ${APP_NAMES[$i]}: $(wc -l <"$OUT/fleetcore-${APP_NAMES[$i]}.log" | tr -d ' ') non-INFO log lines since the action (see $OUT)"
done
echo "logs: $OUT"
