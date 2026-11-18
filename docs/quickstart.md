# Quickstart

A local fleetcore, enough to enroll one Mac and send it a command. Not a production setup: it uses plain HTTP behind a tunnel and development secrets.

## You need

- Go (to build) and Docker (for MongoDB), or a MongoDB 6+ replica set you already run.
- An Apple MDM push certificate and its private key (`push.pem` and `push.key`).
- A public HTTPS name that reaches your machine, for example from `ngrok http 9000`. Use its address as `FLEETCORE_URL`.

## Run it

```sh
docker run -d --name mongo -p 27017:27017 mongo:7 --replSet rs0
docker exec mongo mongosh --quiet --eval 'rs.initiate({_id:"rs0",members:[{_id:0,host:"127.0.0.1:27017"}]})'

make fleetcore
export FLEETCORE_URL=https://example.ngrok.app FLEETCORE_API_KEY=devkey-devkey-devkey FLEETCORE_ENROLL_SECRET=letmein
export FLEETCORE_MONGO_URI='mongodb://127.0.0.1:27017/?replicaSet=rs0&directConnection=true'
export FLEETCORE_CERT_SOURCE=signature     # TLS ends at the tunnel; devices sign their requests
bin/fleetcore
```

## Push certificate

```sh
cat push.pem push.key | curl -u x:$FLEETCORE_API_KEY -T - http://127.0.0.1:9000/v1/pushcert
```

The answer has the topic, which is now in effect: no restart, no flag.

## Enroll a Mac

Open `$FLEETCORE_URL/enroll?code=letmein` on the Mac, or mint a link for a person: `curl -u x:$FLEETCORE_API_KEY -d '{"user":"kim"}' http://127.0.0.1:9000/v1/enrollment-links`. Install the profile. The Mac gets its identity certificate from fleetcore's own SCEP service and checks in; `GET /v1/enrollments` lists it.

## Send a command

```sh
UDID=...   # from /v1/enrollments
curl -u x:$FLEETCORE_API_KEY -X POST http://127.0.0.1:9000/v1/commands -d '{"request_type":"DeviceInformation","params":{"Queries":["SerialNumber"]},"devices":["'$UDID'"]}'
curl -u x:$FLEETCORE_API_KEY "http://127.0.0.1:9000/v1/enrollments/$UDID/queue?include=result"
```

`tools/cmdr.py -r | curl -u x:$FLEETCORE_API_KEY -T - http://127.0.0.1:9000/v1/enqueue/$UDID` queues a raw plist command instead.

Next: [fleetcore.md](fleetcore.md) for configuration, TLS and tenants, and [tenant-stack.md](tenant-stack.md) for the containerized stack.
