#!/usr/bin/env bash
# Runs on the build VM during failover.sh (copied there; needs psql and curl). Two loops, until /tmp/fc-probe.stop exists:
#   writes:  an INSERT through the balancer's :5432, every ~50 ms, one new connection each:   "<epoch> ok|fail"
#   ready:   GET /readyz on each fleetcore directly, and a management call through :8080:     "<epoch> <name> <http code>"
# Settings arrive in /tmp/fc-probe.env (mode 600), which failover.sh writes.
set -u
. /tmp/fc-probe.env
rm -f /tmp/fc-probe.stop /tmp/fc-probe-writes.log /tmp/fc-probe-ready.log
export PGPASSWORD="$DB_PASSWORD" PGCONNECT_TIMEOUT=2 PGOPTIONS='-c statement_timeout=3000'
until psql -X -q -h "$LB_IP" -p 5432 -U "$DB_ROLE" -d fc_probe -c 'CREATE TABLE IF NOT EXISTS probe(ts timestamptz)' >/dev/null 2>&1; do sleep 1; done
(
  while [ ! -e /tmp/fc-probe.stop ]; do
    if psql -X -q -h "$LB_IP" -p 5432 -U "$DB_ROLE" -d fc_probe -c 'INSERT INTO probe VALUES (now())' >/dev/null 2>&1; then r=ok; else r=fail; fi
    echo "$(date +%s.%N) $r" >>/tmp/fc-probe-writes.log
    sleep 0.05
  done
) &
(
  while [ ! -e /tmp/fc-probe.stop ]; do
    for t in $APPS; do
      n="${t%%=*}"; u="${t#*=}"
      echo "$(date +%s.%N) $n $(curl -s -o /dev/null -m 1 -w '%{http_code}' "http://$u/readyz")" >>/tmp/fc-probe-ready.log &
    done
    echo "$(date +%s.%N) lb-api $(curl -s -o /dev/null -m 2 -w '%{http_code}' -X POST "http://$LB_IP:$LB_HTTP_PORT/fleetcore.v1.SettingsService/List" -H "Authorization: Bearer $API_KEY" -H 'Content-Type: application/json' -d '{"prefix":"push."}')" >>/tmp/fc-probe-ready.log &
    sleep 0.25
  done
) &
wait
