# Managed by deploy/cluster/20-patroni.sh. Holds passwords: root-owned in spirit, readable by postgres only.
scope: @@PATRONI_SCOPE@@
name: @@NAME@@

etcd3:
  hosts: @@ETCD_HOSTS@@

restapi:
  listen: 0.0.0.0:@@PATRONI_PORT@@
  connect_address: @@IP@@:@@PATRONI_PORT@@

log:
  level: INFO

bootstrap:
  dcs: @@DCS_JSON@@
  initdb:
    - data-checksums
    - encoding: UTF8
    - locale: C.UTF-8
    - auth-host: scram-sha-256
    - auth-local: peer

postgresql:
  listen: 0.0.0.0:@@PG_PORT@@
  connect_address: @@IP@@:@@PG_PORT@@
  data_dir: /var/lib/postgresql/@@PG_VERSION@@/fleetcore
  bin_dir: /usr/lib/postgresql/@@PG_VERSION@@/bin
  pgpass: /var/lib/postgresql/.pgpass-patroni
  authentication:
    superuser:
      username: postgres
      password: "@@PG_SUPERUSER_PASSWORD@@"
    replication:
      username: replicator
      password: "@@PG_REPLICATION_PASSWORD@@"
    rewind:
      username: rewind_user
      password: "@@PG_REWIND_PASSWORD@@"
  pg_hba:
    - local all postgres peer
    - local all all scram-sha-256
    - host all all 127.0.0.1/32 scram-sha-256
    - host replication replicator 127.0.0.1/32 scram-sha-256
    - host replication replicator @@NET_CIDR@@ scram-sha-256
    - host all all @@NET_CIDR@@ scram-sha-256

tags:
  nofailover: false
  noloadbalance: false
  clonefrom: false
  nosync: false
