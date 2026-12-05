#!/usr/bin/env bash
# fleetcore as a systemd service on the app VMs. Idempotent. Build the binary first:
#   scripts/remote.sh cluster "cargo build --release --locked -p fleetcore"      (from the repository root)
# The binary is copied from the build VM through this machine (the build VM's key is not authorized on the app VMs).
source "$(dirname "$0")/00-common.sh"

PG_FLEETCORE_PASSWORD="$(secret pg_fleetcore)"
FLEETCORE_API_KEY="$(secret fleetcore_api_key openssl rand -hex 32)"
# The same master key on every instance: it seals the secrets stored in the database.
FLEETCORE_MASTER_KEY="$(secret fleetcore_master_key rs "$BUILD_IP" "$BUILD_BINARY keygen")"

BIN="$SECRETS_DIR/fleetcore.bin"
log "fetching the binary from the build VM"
scp "${SSH_OPTS[@]}" "$SSH_USER@$BUILD_IP:${BUILD_BINARY/#\~/\/home\/$SSH_USER}" "$BIN" >/dev/null
BIN_SHA="$(shasum -a 256 <"$BIN" | cut -d' ' -f1)"

install_app() {
  local IP="$1"
  apply_net_sysctl "$IP"
  rsudo "$IP" <<'REMOTE'
id fleetcore >/dev/null 2>&1 || useradd --system --home-dir /var/lib/fleetcore --create-home --shell /usr/sbin/nologin fleetcore
install -d -m 755 /opt/fleetcore
install -d -m 750 -o root -g fleetcore /etc/fleetcore
REMOTE
  local have; have="$(rs "$IP" "sudo sha256sum /opt/fleetcore/fleetcore 2>/dev/null | cut -d' ' -f1" || true)"
  BIN_CHANGED=0
  if [ "$have" != "$BIN_SHA" ]; then
    rs "$IP" "sudo install -m 755 -o root -g root /dev/stdin /opt/fleetcore/fleetcore.new && sudo mv /opt/fleetcore/fleetcore.new /opt/fleetcore/fleetcore" <"$BIN"
    BIN_CHANGED=1
  fi
  put "$IP" /etc/fleetcore/fleetcore.env 640 root:fleetcore < <(render "$TEMPLATES/fleetcore.env.tpl" \
    DB_ROLE PG_FLEETCORE_PASSWORD LB_IP LB_PG_PRIMARY_PORT DB_NAME FLEETCORE_PORT FLEETCORE_API_KEY \
    FLEETCORE_MASTER_KEY FLEETCORE_DB_MAX_CONNECTIONS)
  local env_changed="$CHANGED"
  put "$IP" /etc/systemd/system/fleetcore.service 644 root:root < <(render "$TEMPLATES/fleetcore.service.tpl" FLEETCORE_NOFILE)
  [ "$CHANGED" = 1 ] && rs "$IP" "sudo systemctl daemon-reload"
  rs "$IP" "sudo systemctl enable fleetcore >/dev/null 2>&1"
  node_exporter "$IP"
  if [ "$BIN_CHANGED" = 1 ] || [ "$env_changed" = 1 ] || [ "$CHANGED" = 1 ]; then NEED_RESTART=1; fi
  rs "$IP" "sudo systemctl is-active --quiet fleetcore" || NEED_RESTART=1
  return 0
}

# One at a time: the first instance on an empty database creates the certificate authority (a few seconds, readiness
# is 503 until then), and starting all three at once would make them race to do it.
for i in "${!APP_IPS[@]}"; do
  ip="${APP_IPS[$i]}"
  NEED_RESTART=0
  install_app "$ip"
  [ "$NEED_RESTART" = 1 ] && rs "$ip" "sudo systemctl restart fleetcore"
  until_ok 120 "fleetcore /readyz on $ip" curl -fs -m 2 "http://$ip:$FLEETCORE_PORT/readyz"
  log "${APP_NAMES[$i]} ready"
done
log "fleetcore is up behind http://$LB_IP:$LB_HTTP_PORT"
