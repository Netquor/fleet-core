#!/usr/bin/env bash
# Drop and recreate the fleetcore database on the Patroni primary, then restart the fleetcores (they migrate and make
# the certificate authority on start; the first starts alone so the three do not race to create it).
source "$(dirname "$0")/00-common.sh"
LEADER="$(pg_leader_ip)" || die "no Patroni primary"
log "primary is $LEADER; stopping the fleetcores"
for ip in "${APP_IPS[@]}"; do rs "$ip" "sudo systemctl stop fleetcore"; done
rs "$LEADER" "sudo -u postgres psql -X -q -v ON_ERROR_STOP=1 -v role='$DB_ROLE' -v db='$DB_NAME'" <<'SQL'
SELECT format('DROP DATABASE IF EXISTS %I WITH (FORCE)', :'db')\gexec
SELECT format('CREATE DATABASE %I OWNER %I', :'db', :'role')\gexec
SQL
for i in "${!APP_IPS[@]}"; do
  rs "${APP_IPS[$i]}" "sudo systemctl start fleetcore"
  until_ok 120 "fleetcore on ${APP_IPS[$i]}" curl -fs -m 2 "http://${APP_IPS[$i]}:$FLEETCORE_PORT/readyz"
  log "${APP_NAMES[$i]} ready"
done
log "database recreated"
