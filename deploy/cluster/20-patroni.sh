#!/usr/bin/env bash
# PostgreSQL 16 under Patroni on the two database VMs: one primary, one synchronous standby. Idempotent.
# Requires 10-etcd.sh to have run.
source "$(dirname "$0")/00-common.sh"

PG_SUPERUSER_PASSWORD="$(secret pg_superuser)"
PG_REPLICATION_PASSWORD="$(secret pg_replication)"
PG_REWIND_PASSWORD="$(secret pg_rewind)"
PG_FLEETCORE_PASSWORD="$(secret pg_fleetcore)"
ETCD_HOSTS="$LB_IP:$ETCD_CLIENT_PORT"; for ip in "${PG_IPS[@]}"; do ETCD_HOSTS+=",$ip:$ETCD_CLIENT_PORT"; done
DCS_JSON="$(render "$TEMPLATES/patroni-dcs.json.tpl" PG_MAX_CONNECTIONS PG_SHARED_BUFFERS PG_EFFECTIVE_CACHE_SIZE \
  PG_MAINTENANCE_WORK_MEM PG_WORK_MEM PG_MAX_WAL_SIZE PG_MIN_WAL_SIZE | jq -c .)"

PG_SYSCTL="vm.swappiness = 1
vm.dirty_background_bytes = 268435456
vm.dirty_bytes = 1073741824
vm.overcommit_memory = 2
vm.overcommit_ratio = 95
net.ipv4.tcp_keepalive_time = 60
net.ipv4.tcp_keepalive_intvl = 10
net.ipv4.tcp_keepalive_probes = 6"

install_node() {
  local IP="$1" NAME="" i
  for i in "${!PG_IPS[@]}"; do [ "${PG_IPS[$i]}" = "$IP" ] && NAME="${PG_NAMES[$i]}"; done
  apt_update "$IP"
  apt_install "$IP" "postgresql-$PG_VERSION" postgresql-client-common patroni jq
  rsudo "$IP" <<REMOTE
set -e
systemctl disable --now postgresql >/dev/null 2>&1 || true
systemctl disable --now patroni >/dev/null 2>&1 || true
# The package's own default cluster is not used.
if pg_lsclusters -h | grep -q '^$PG_VERSION main'; then pg_dropcluster --stop $PG_VERSION main; fi
install -d -m 700 -o postgres -g postgres /var/lib/postgresql/$PG_VERSION
install -d -m 750 -o postgres -g postgres /etc/patroni
REMOTE
  put "$IP" /etc/sysctl.d/91-fleetcore-pg.conf 644 root:root < <(printf '%s\n' "$PG_SYSCTL")
  [ "$CHANGED" = 1 ] && rs "$IP" "sudo sysctl --system >/dev/null"
  put "$IP" /etc/patroni/config.yml 600 postgres:postgres < <(render "$TEMPLATES/patroni.yml.tpl" \
    PATRONI_SCOPE NAME ETCD_HOSTS PATRONI_PORT IP DCS_JSON PG_PORT PG_VERSION NET_CIDR \
    PG_SUPERUSER_PASSWORD PG_REPLICATION_PASSWORD PG_REWIND_PASSWORD)
  local cfg_changed="$CHANGED"
  put "$IP" /etc/systemd/system/patroni.service 644 root:root < <(cat "$TEMPLATES/patroni.service.tpl")
  [ "$CHANGED" = 1 ] && rs "$IP" "sudo systemctl daemon-reload"
  rs "$IP" "sudo systemctl enable patroni >/dev/null 2>&1"
  if rs "$IP" "sudo systemctl is-active --quiet patroni"; then
    [ "$cfg_changed" = 1 ] && rs "$IP" "sudo systemctl reload patroni"
  fi
}
pfor install_node "${PG_IPS[@]}"
pfor node_exporter "${PG_IPS[@]}"

# Start the nodes one at a time: the first bootstraps the cluster, the second clones it.
start_node() {
  local IP="$1"
  rs "$IP" "sudo systemctl is-active --quiet patroni || sudo systemctl start patroni"
  until_ok 180 "Patroni on $IP" curl -fs -m 2 "http://$IP:$PATRONI_PORT/health"
}
for ip in "${PG_IPS[@]}"; do start_node "$ip"; done
until_ok 180 "a primary" pg_leader_ip
LEADER="$(pg_leader_ip)"
log "primary is $LEADER"

# Cluster-wide settings (idempotent): the same document the bootstrap used.
curl -fsS -X PATCH -m 10 "http://$LEADER:$PATRONI_PORT/config" -H 'Content-Type: application/json' -d "$DCS_JSON" >/dev/null

# The database and the role, created on the primary through its local socket.
rs "$LEADER" "sudo -u postgres psql -X -q -v ON_ERROR_STOP=1 -v pw='$PG_FLEETCORE_PASSWORD' -v role='$DB_ROLE' -v db='$DB_NAME'" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', :'role', :'pw') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'role')\gexec
SELECT format('ALTER ROLE %I PASSWORD %L', :'role', :'pw')\gexec
SELECT format('CREATE DATABASE %I OWNER %I', :'db', :'role') WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'db')\gexec
SELECT format('CREATE DATABASE %I OWNER %I', 'fc_probe', :'role') WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'fc_probe')\gexec
SQL

# Wait for the standby to be streaming and synchronous.
sync_ok() { curl -fs -m 3 "http://$LEADER:$PATRONI_PORT/cluster" | jq -e '[.members[] | select(.role=="sync_standby" and .state=="streaming")] | length == 1'; }
until_ok 120 "a synchronous standby" sync_ok
log "Patroni is up; run ./status.sh"
