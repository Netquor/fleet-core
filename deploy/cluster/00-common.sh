#!/usr/bin/env bash
# Shared helpers. Source this; it does nothing by itself.
# Works with the bash 3.2 that macOS ships (no associative arrays, no mapfile).
set -euo pipefail

CLUSTER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$CLUSTER_DIR/cluster.env"
SECRETS_DIR="$CLUSTER_DIR/.secrets"
TEMPLATES="$CLUSTER_DIR/templates"
mkdir -p "$SECRETS_DIR"; chmod 700 "$SECRETS_DIR"

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=8 -o ServerAliveInterval=10)

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

# rs HOST CMD...      run a command on HOST as the ssh user.
rs() { local h="$1"; shift; ssh "${SSH_OPTS[@]}" "$SSH_USER@$h" "$@"; }
# rsudo HOST          run the script on stdin as root on HOST.
rsudo() { local h="$1"; ssh "${SSH_OPTS[@]}" "$SSH_USER@$h" 'sudo bash -s'; }

# secret NAME [generator...]   print the secret, creating .secrets/NAME (mode 600) on first use.
secret() {
  local f="$SECRETS_DIR/$1"; shift
  if [ ! -s "$f" ]; then
    local v
    if [ $# -gt 0 ]; then v="$("$@")"; else v="$(openssl rand -hex 24)"; fi
    ( umask 077; printf '%s' "$v" >"$f" )
  fi
  cat "$f"
}

# render TEMPLATE VAR...   print the template with @@VAR@@ replaced by the value of the shell variable VAR.
render() {
  local t="$1"; shift
  local args=() v val
  for v in "$@"; do
    val="${!v}"
    val="${val//\\/\\\\}"; val="${val//|/\\|}"; val="${val//&/\\&}"
    args+=(-e "s|@@$v@@|$val|g")
  done
  sed "${args[@]}" "$t"
}

# put HOST DEST MODE OWNER:GROUP   install stdin as DEST on HOST if it differs. Sets CHANGED=1 or 0.
# Call it as  put ... < <(render ...)  so CHANGED is set in the calling shell (not in a pipeline subshell).
put() {
  local h="$1" dest="$2" mode="$3" own="$4" tmp
  tmp="$(mktemp)"; cat >"$tmp"
  local want have
  want="$(shasum -a 256 <"$tmp" | cut -d' ' -f1)"
  have="$(rs "$h" "sudo sha256sum '$dest' 2>/dev/null | cut -d' ' -f1" || true)"
  if [ "$want" = "$have" ]; then CHANGED=0; else
    rs "$h" "sudo install -D -m $mode -o ${own%%:*} -g ${own##*:} /dev/stdin '$dest'" <"$tmp"
    CHANGED=1
  fi
  rm -f "$tmp"
}

# apt_install HOST PKG...
apt_install() {
  local h="$1"; shift
  rs "$h" "out=\$(sudo env DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get install -y -qq -o Dpkg::Options::=--force-confold $* 2>&1) || { echo \"\$out\"; exit 1; }"
}
apt_update() { rs "$1" "out=\$(sudo env DEBIAN_FRONTEND=noninteractive apt-get update -qq 2>&1) || { echo \"\$out\"; exit 1; }"; }

# pfor FUNC ARG...   run FUNC with each ARG in parallel; fail if any fails. Output is prefixed by ARG.
pfor() {
  local fn="$1"; shift
  local pids=() a rc=0 p
  for a in "$@"; do
    ( "$fn" "$a" 2>&1 | sed "s|^|[$a] |" ; exit "${PIPESTATUS[0]}" ) &
    pids+=($!)
  done
  for p in "${pids[@]}"; do wait "$p" || rc=1; done
  return $rc
}

# until_ok SECONDS DESCRIPTION CMD...   retry CMD every second.
until_ok() {
  local n="$1" what="$2"; shift 2
  local i
  for ((i = 0; i < n; i++)); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
  die "timed out waiting for $what"
}

ALL_HOSTS=("${PG_IPS[@]}" "$LB_IP" "${APP_IPS[@]}")

# Kernel settings for the load balancer and the app VMs (many thousands of device connections).
SYSCTL_NET="net.core.somaxconn = 65535
net.ipv4.tcp_max_syn_backlog = 65535
net.core.netdev_max_backlog = 16384
net.ipv4.ip_local_port_range = 1024 65535
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_keepalive_time = 60
net.ipv4.tcp_keepalive_intvl = 10
net.ipv4.tcp_keepalive_probes = 6
fs.file-max = 2097152
fs.nr_open = 2097152"
apply_net_sysctl() {
  local h="$1"
  put "$h" /etc/sysctl.d/90-fleetcore-net.conf 644 root:root < <(printf '%s\n' "$SYSCTL_NET")
  [ "$CHANGED" = 1 ] && rs "$h" "sudo sysctl --system >/dev/null" || true
}

# Node exporter on every VM.
node_exporter() {
  apt_install "$1" prometheus-node-exporter
  rs "$1" "sudo systemctl enable --now prometheus-node-exporter >/dev/null 2>&1"
}

# Current Patroni primary IP (empty if none).
pg_leader_ip() {
  local ip
  for ip in "${PG_IPS[@]}"; do
    if [ "$(curl -s -o /dev/null -m 2 -w '%{http_code}' "http://$ip:$PATRONI_PORT/primary" || true)" = 200 ]; then echo "$ip"; return 0; fi
  done
  return 1
}
