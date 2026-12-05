#!/usr/bin/env bash
# One-screen health of the whole cluster. Exit status 1 when something is wrong.
source "$(dirname "$0")/00-common.sh"
BAD=0
bad() { BAD=1; printf '  PROBLEM: %s\n' "$*"; }
KEY="$(cat "$SECRETS_DIR/fleetcore_api_key" 2>/dev/null || true)"

echo "== etcd"
ENDPOINTS=""; for ip in "${PG_IPS[@]}" "$LB_IP"; do ENDPOINTS+="${ENDPOINTS:+,}http://$ip:$ETCD_CLIENT_PORT"; done
rs "$LB_IP" "ETCDCTL_API=3 etcdctl --endpoints=$ENDPOINTS endpoint health 2>&1" | sed 's/^/  /' || bad "etcd unhealthy"
[ "$(rs "$LB_IP" "ETCDCTL_API=3 etcdctl --endpoints=$ENDPOINTS endpoint health 2>&1 | grep -c 'is healthy'")" = 3 ] || bad "fewer than 3 healthy etcd members"

echo "== Patroni"
CLUSTER=""
for ip in "${PG_IPS[@]}"; do CLUSTER="$(curl -fs -m 3 "http://$ip:$PATRONI_PORT/cluster" || true)"; [ -n "$CLUSTER" ] && break; done
if [ -z "$CLUSTER" ]; then bad "no Patroni answers"; else
  echo "$CLUSTER" | jq -r '.members[] | "  \(.name)\t\(.role)\t\(.state)\ttimeline \(.timeline)\tlag \(.lag // "-")"'
  [ "$(echo "$CLUSTER" | jq '[.members[]|select(.role=="leader")]|length')" = 1 ] || bad "no single leader"
  [ "$(echo "$CLUSTER" | jq '[.members[]|select(.role=="sync_standby" and .state=="streaming")]|length')" = 1 ] || bad "no streaming sync standby"
fi

echo "== HAProxy ($LB_IP)"
CSV="$(curl -fs -m 3 "http://$LB_IP:$LB_STATS_PORT/;csv" || true)"
if [ -z "$CSV" ]; then bad "HAProxy stats not reachable"; else
  echo "$CSV" | awk -F, 'NR>1 && $2!="FRONTEND" && $1 ~ /^be_/ {printf "  %-16s %-10s %s\n",$1,$2,$18}'
  echo "$CSV" | awk -F, '$1=="be_pg_primary" && $2!="BACKEND" && $18=="UP"' | grep -q . || bad "no primary behind :$LB_PG_PRIMARY_PORT"
fi

echo "== fleetcore (direct, then through http://$LB_IP:$LB_HTTP_PORT)"
for i in "${!APP_IPS[@]}"; do
  ip="${APP_IPS[$i]}"
  code="$(curl -s -o /dev/null -m 3 -w '%{http_code}' "http://$ip:$FLEETCORE_PORT/readyz" || true)"
  m="$(curl -s -m 3 -H "Authorization: Bearer $KEY" "http://$ip:$FLEETCORE_PORT/metrics" || true)"
  lc="$(echo "$m" | awk '$1=="fleetcore_listener_connected"{print $2}')"; rc="$(echo "$m" | awk '$1=="fleetcore_listener_reconnects_total"{print $2}')"
  printf '  %-10s readyz=%s listener_connected=%s reconnects=%s\n' "${APP_NAMES[$i]}" "$code" "${lc:--}" "${rc:--}"
  [ "$code" = 200 ] || bad "${APP_NAMES[$i]} not ready"
done
code="$(curl -s -o /dev/null -m 3 -w '%{http_code}' "http://$LB_IP:$LB_HTTP_PORT/readyz" || true)"
echo "  balancer /readyz = $code"; [ "$code" = 200 ] || bad "balancer /readyz is $code"
if [ -n "$KEY" ]; then
  echo -n "  management API through the balancer: "
  curl -fsS -m 5 -X POST "http://$LB_IP:$LB_HTTP_PORT/fleetcore.v1.SystemService/Version" -H "Authorization: Bearer $KEY" \
    -H 'Content-Type: application/json' -d '{}' || bad "management API call failed"
  echo
fi
echo "== node exporters"
for ip in "${ALL_HOSTS[@]}"; do curl -fs -m 2 "http://$ip:9100/metrics" >/dev/null || bad "node exporter on $ip"; done
[ "$BAD" = 0 ] && echo "ALL GOOD" || echo "NOT HEALTHY"
exit "$BAD"
