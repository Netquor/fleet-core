#!/usr/bin/env bash
# Three-member etcd on pg-01, pg-02 and lb-01 (the third gives the quorum). Idempotent.
source "$(dirname "$0")/00-common.sh"

ETCD_NAMES=("${PG_NAMES[@]}" "$LB_NAME")
ETCD_IPS=("${PG_IPS[@]}" "$LB_IP")
INITIAL_CLUSTER=""
for i in "${!ETCD_NAMES[@]}"; do
  INITIAL_CLUSTER+="${INITIAL_CLUSTER:+,}${ETCD_NAMES[$i]}=http://${ETCD_IPS[$i]}:$ETCD_PEER_PORT"
done

setup_member() {
  local IP="$1" NAME="" i
  for i in "${!ETCD_IPS[@]}"; do [ "${ETCD_IPS[$i]}" = "$IP" ] && NAME="${ETCD_NAMES[$i]}"; done
  apt_update "$IP"
  apt_install "$IP" etcd-server etcd-client
  put "$IP" /etc/default/etcd 644 root:root \
    < <(render "$TEMPLATES/etcd.default.tpl" NAME IP INITIAL_CLUSTER ETCD_PEER_PORT ETCD_CLIENT_PORT)
  # The package starts a default single-node etcd. Only a member that has never run with our data directory is reset:
  # a member that has one keeps it, and a changed configuration (a timeout, say) is applied by a restart. Wiping a
  # member that already belongs to the cluster costs the cluster its quorum and Patroni its state.
  if ! rs "$IP" "sudo test -d /var/lib/etcd/fleetcore"; then
    log "$NAME: first run, removing the package's default data"
    rs "$IP" "sudo systemctl stop etcd; sudo rm -rf /var/lib/etcd/default.etcd"
  elif [ "$CHANGED" = 1 ]; then
    log "$NAME: configuration changed, restarting the member (data kept)"
    rs "$IP" "sudo systemctl restart etcd"
  fi
  rs "$IP" "sudo systemctl enable etcd >/dev/null 2>&1; sudo systemctl is-active --quiet etcd || sudo systemctl start --no-block etcd"
}
pfor setup_member "${ETCD_IPS[@]}"
pfor node_exporter "${ETCD_IPS[@]}"

ENDPOINTS=""; for ip in "${ETCD_IPS[@]}"; do ENDPOINTS+="${ENDPOINTS:+,}http://$ip:$ETCD_CLIENT_PORT"; done
until_ok 60 "etcd quorum" rs "$LB_IP" "ETCDCTL_API=3 etcdctl --endpoints=$ENDPOINTS endpoint health"
rs "$LB_IP" "ETCDCTL_API=3 etcdctl --endpoints=$ENDPOINTS endpoint status -w table"
log "etcd is up: $ENDPOINTS"
