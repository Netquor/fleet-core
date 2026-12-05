# Managed by deploy/cluster/30-haproxy.sh
global
    log /dev/log local0
    log /dev/log local1 notice
    chroot /var/lib/haproxy
    stats socket /run/haproxy/admin.sock mode 660 level admin
    stats timeout 30s
    user haproxy
    group haproxy
    daemon
    maxconn 200000
    nbthread 4
    tune.bufsize 16384

defaults
    log global
    mode tcp
    option dontlognull
    timeout connect 5s
    timeout client 1m
    timeout server 1m

# PostgreSQL, the current Patroni primary only. Connections to a demoted primary are cut at once.
# fleetcore holds a LISTEN connection open for good, so the timeouts are long and TCP keepalives are on.
frontend pg_primary
    bind *:@@LB_PG_PRIMARY_PORT@@
    mode tcp
    option clitcpka
    timeout client 24h
    maxconn 4000
    default_backend be_pg_primary

backend be_pg_primary
    mode tcp
    # A connection that is still being set up when its server goes down is sent to another server, not retried on the
    # one that is going away (which may come back as a read-only replica within a second).
    retries 3
    option redispatch 1
    timeout queue 10s
    option srvtcpka
    timeout server 24h
    timeout connect 3s
    option httpchk
    http-check send meth GET uri /primary
    http-check expect status 200
    default-server check port @@PATRONI_PORT@@ inter 1s fastinter 500ms downinter 1s fall 2 rise 2 on-marked-down shutdown-sessions
@@PG_SERVERS@@

# Replicas, for later.
frontend pg_replicas
    bind *:@@LB_PG_REPLICA_PORT@@
    mode tcp
    option clitcpka
    timeout client 24h
    maxconn 4000
    default_backend be_pg_replicas

backend be_pg_replicas
    mode tcp
    balance leastconn
    option srvtcpka
    timeout server 24h
    timeout connect 3s
    option httpchk
    http-check send meth GET uri /replica
    http-check expect status 200
    default-server check port @@PATRONI_PORT@@ inter 2s fall 2 rise 2 on-marked-down shutdown-sessions
@@PG_SERVERS@@

# fleetcore: devices and the management API.
frontend fleetcore_http
    bind *:@@LB_HTTP_PORT@@ backlog 65535
    mode http
    maxconn 150000
    option http-keep-alive
    option forwardfor
    timeout client 5m
    timeout http-request 30s
    timeout http-keep-alive 5m
    default_backend be_fleetcore

backend be_fleetcore
    mode http
    balance leastconn
    option http-keep-alive
    http-reuse safe
    option httpchk
    http-check send meth GET uri /readyz
    http-check expect status 200
    timeout server 5m
    timeout tunnel 1h
    timeout queue 30s
    timeout connect 5s
    default-server check inter 2s fall 2 rise 2 maxconn 50000
@@APP_SERVERS@@

# Statistics and a Prometheus endpoint.
frontend stats
    bind *:@@LB_STATS_PORT@@
    mode http
    timeout client 30s
    http-request use-service prometheus-exporter if { path /metrics }
    stats enable
    stats uri /
    stats refresh 5s
    stats show-legends
