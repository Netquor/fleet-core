#!/usr/bin/env bash
# HAProxy on the load balancer VM: :5432 primary, :5433 replicas, :8080 fleetcore, :8404 stats. Idempotent.
source "$(dirname "$0")/00-common.sh"

PG_SERVERS=""; for i in "${!PG_IPS[@]}"; do PG_SERVERS+="    server ${PG_NAMES[$i]} ${PG_IPS[$i]}:$PG_PORT"$'\n'; done
PG_SERVERS="${PG_SERVERS%$'\n'}"
APP_SERVERS=""; for i in "${!APP_IPS[@]}"; do APP_SERVERS+="    server ${APP_NAMES[$i]} ${APP_IPS[$i]}:$FLEETCORE_PORT"$'\n'; done
APP_SERVERS="${APP_SERVERS%$'\n'}"

apt_update "$LB_IP"
apt_install "$LB_IP" haproxy
apply_net_sysctl "$LB_IP"
node_exporter "$LB_IP"
put "$LB_IP" /etc/systemd/system/haproxy.service.d/override.conf 644 root:root < "$TEMPLATES/haproxy-override.conf"
[ "$CHANGED" = 1 ] && rs "$LB_IP" "sudo systemctl daemon-reload"
OVR="$CHANGED"

# The server lists contain newlines, so they are substituted separately.
CFG="$(render "$TEMPLATES/haproxy.cfg.tpl" LB_PG_PRIMARY_PORT LB_PG_REPLICA_PORT LB_HTTP_PORT LB_STATS_PORT PATRONI_PORT)"
printf '%s\n' "$CFG" | python3 -I -c '
import sys
pg, app = sys.argv[1], sys.argv[2]
t = sys.stdin.read()
t = t.replace("@@PG_SERVERS@@", pg, 2).replace("@@APP_SERVERS@@", app)
sys.stdout.write(t)' "$PG_SERVERS" "$APP_SERVERS" >"$SECRETS_DIR/.haproxy.cfg"
put "$LB_IP" /etc/haproxy/haproxy.cfg 644 root:root < "$SECRETS_DIR/.haproxy.cfg"
rm -f "$SECRETS_DIR/.haproxy.cfg"
rs "$LB_IP" "sudo haproxy -c -f /etc/haproxy/haproxy.cfg" >/dev/null
rs "$LB_IP" "sudo systemctl enable haproxy >/dev/null 2>&1"
if [ "$CHANGED" = 1 ] || [ "$OVR" = 1 ] || ! rs "$LB_IP" "sudo systemctl is-active --quiet haproxy"; then
  rs "$LB_IP" "sudo systemctl restart haproxy"
fi
until_ok 20 "HAProxy stats" curl -fs -m 2 "http://$LB_IP:$LB_STATS_PORT/;csv"
log "HAProxy is up: http://$LB_IP:$LB_STATS_PORT/"
