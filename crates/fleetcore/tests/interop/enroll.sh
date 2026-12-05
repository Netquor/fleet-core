#!/usr/bin/env bash
# Acceptance test of the whole enrollment path against the real binary, with the reference SCEP client (`scepclient`
# v2.3.0, installed at ~/go/bin by crates/fc-pki/tests/interop/scepclient.sh).
#
#   scripts/remote.sh enroll bash crates/fleetcore/tests/interop/enroll.sh
#
# It starts the built `fleetcore` binary on a fresh database, then does only what an operator and a device do:
# stores a push certificate and sets server.public_url through the management API (curl), mints a code, fetches the
# profile with curl, checks its signature, takes the challenge out of it, runs scepclient against /scep, and checks with
# openssl that the issued certificate chains to the authority AuthorityService/Get returns. Then it renews, checks that
# a spent challenge and a revoked certificate are refused, and that the parameters of the code are in the profile's URLs.
set -euo pipefail
cd "$(dirname "$0")/../../../.."
export PATH="$HOME/.cargo/bin:$HOME/go/bin:/usr/local/go/bin:$PATH"
command -v scepclient >/dev/null || { echo "scepclient is not installed: run crates/fc-pki/tests/interop/scepclient.sh first"; exit 2; }

export PGPASSWORD="${PGPASSWORD:-fleetcore}"
DB="fleetcore_interop_$$"
psql -q -h 127.0.0.1 -U postgres -c "DROP DATABASE IF EXISTS $DB WITH (FORCE)" -c "CREATE DATABASE $DB" >/dev/null

cargo build -q -p fleetcore
BIN="$PWD/target/debug/fleetcore"
W="$(mktemp -d)"
PORT="$(shuf -i 20000-40000 -n 1)"
BASE="http://127.0.0.1:$PORT"
API_KEY="interop-api-key-$(head -c 24 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9')"
SERVER_PID=""
cleanup() {
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
  [ -n "$SERVER_PID" ] && wait "$SERVER_PID" 2>/dev/null || true
  psql -q -h 127.0.0.1 -U postgres -c "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null 2>&1 || true
  rm -rf "$W"
}
trap cleanup EXIT

call() { # call Service/Method 'json' [actor]
  curl -fsS -X POST "$BASE/fleetcore.v1.$1" -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" -H "X-Actor: ${3:-interop}" -d "$2"
}
json_field() { sed -n "s/.*\"$1\":\"\\([^\"]*\\)\".*/\\1/p" | head -1; }
unescape() { sed 's/\\n/\n/g'; }

echo "== start the binary on a fresh database (the authority is made now: RSA 4096)"
T0=$(date +%s)
DATABASE_URL="postgres://postgres:$PGPASSWORD@127.0.0.1/$DB" FLEETCORE_API_KEY="$API_KEY" FLEETCORE_MASTER_KEY="$("$BIN" keygen)" \
  FLEETCORE_LISTEN="127.0.0.1:$PORT" RUST_LOG=info "$BIN" serve >"$W/server.log" 2>&1 &
SERVER_PID=$!
for i in $(seq 1 240); do
  if curl -fsS "$BASE/readyz" >/dev/null 2>&1; then break; fi
  kill -0 "$SERVER_PID" 2>/dev/null || { echo "the binary exited"; cat "$W/server.log"; exit 1; }
  sleep 0.5
done
curl -fsS "$BASE/readyz"; echo " after $(( $(date +%s) - T0 )) s"

echo "== enrollment refuses until it is set up"
code=$(curl -s -o "$W/refusal.txt" -w '%{http_code}' "$BASE/enroll?code=nothing")
[ "$code" = 503 ] && grep -q "server.public_url" "$W/refusal.txt" && echo "503: $(cat "$W/refusal.txt")"

echo "== store a push certificate and set server.public_url"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -keyout "$W/push.key" -out "$W/push.crt" \
  -subj "/UID=com.apple.mgmt.External.interop/CN=APSP:interop" 2>/dev/null
CERT_JSON=$(sed ':a;N;$!ba;s/\n/\\n/g' "$W/push.crt"); KEY_JSON=$(sed ':a;N;$!ba;s/\n/\\n/g' "$W/push.key")
call PushCertService/Put "{\"certPem\":\"$CERT_JSON\",\"keyPem\":\"$KEY_JSON\"}" | json_field topic
call SettingsService/Update "{\"changes\":[{\"key\":\"server.public_url\",\"valueJson\":\"\\\"$BASE\\\"\"}]}" >/dev/null

echo "== the authority"
AUTH=$(call AuthorityService/Get '{}')
printf '%s' "$AUTH" | json_field certPem | unescape > "$W/ca.pem"
openssl x509 -in "$W/ca.pem" -noout -subject -issuer -dates
openssl x509 -in "$W/ca.pem" -noout -text | grep -q "Public-Key: (4096 bit)" && echo "the authority key is RSA 4096"
SHA256=$(printf '%s' "$AUTH" | json_field fingerprintSha256); SHA1=$(printf '%s' "$AUTH" | json_field fingerprintSha1)
[ "$SHA256" = "$(openssl x509 -in "$W/ca.pem" -noout -fingerprint -sha256 | sed 's/.*=//;s/://g' | tr 'A-F' 'a-f')" ]
[ "$SHA1" = "$(openssl x509 -in "$W/ca.pem" -noout -fingerprint -sha1 | sed 's/.*=//;s/://g' | tr 'A-F' 'a-f')" ]
echo "the fingerprints match openssl's"

echo "== mint a code (with parameters) and fetch the profile"
MINT=$(call EnrollmentLinkService/Mint '{"paramsJson":"{\"team\":\"ops\",\"batch\":7}","maxUses":3,"note":"interop"}')
CODE=$(printf '%s' "$MINT" | json_field code)
LINK=$(printf '%s' "$MINT" | sed -n 's/.*"link":{"id":"\([^"]*\)".*/\1/p')
[ -n "$CODE" ] && [ -n "$LINK" ]
curl -fsS -D "$W/headers.txt" -o "$W/profile.der" "$BASE/enroll?code=$CODE"
grep -qi '^content-type: application/x-apple-aspen-config' "$W/headers.txt"
openssl cms -verify -inform DER -in "$W/profile.der" -CAfile "$W/ca.pem" -purpose any -out "$W/profile.xml"
echo "the profile is signed by the authority"
grep -A1 '<key>ServerURL</key>' "$W/profile.xml" | grep -q "mdm?batch=7&amp;team=ops" && echo "the parameters are in the MDM URL"
grep -A1 '<key>CheckInURL</key>' "$W/profile.xml" | grep -q "checkin?batch=7&amp;team=ops" && echo "and in the check-in URL"
grep -A1 '<key>Topic</key>' "$W/profile.xml" | grep -q "com.apple.mgmt.External.interop"
grep -A1 '<key>URL</key>' "$W/profile.xml" | grep -q "$BASE/scep"
# The profile pins the authority: CAFingerprint is the SHA-1 of its certificate (base64 in the plist, maybe wrapped).
PROFILE_FP=$(sed -n '/<key>CAFingerprint<\/key>/,/<\/data>/p' "$W/profile.xml" | tr -d '\n\t ' | sed 's/.*<data>//;s/<\/data>.*//' | base64 -d | od -An -tx1 | tr -d ' \n')
if [ "$PROFILE_FP" != "$SHA1" ]; then echo "FAIL: CAFingerprint $PROFILE_FP is not $SHA1"; exit 1; fi
echo "the profile pins the authority (CAFingerprint)"
CHALLENGE=$(grep -A1 '<key>Challenge</key>' "$W/profile.xml" | sed -n 's/.*<string>\(.*\)<\/string>.*/\1/p')
[ -n "$CHALLENGE" ]

echo "== enroll with scepclient (PKCSReq)"
mkdir -p "$W/c1" "$W/c2" "$W/c3"
scepclient -server-url "$BASE/scep" -challenge "$CHALLENGE" -private-key "$W/c1/key.pem" -certificate "$W/c1/cert.pem" -cn DEVICE-UDID-0001 -keySize 2048
openssl x509 -in "$W/c1/cert.pem" -noout -subject -issuer -serial -dates -ext keyUsage,extendedKeyUsage,basicConstraints
openssl verify -CAfile "$W/ca.pem" -purpose sslclient "$W/c1/cert.pem"
[ "$(openssl x509 -in "$W/c1/cert.pem" -noout -pubkey)" = "$(openssl pkey -in "$W/c1/key.pem" -pubout)" ]
echo "the issued certificate chains to the authority and holds the device's key"

echo "== the same challenge cannot be used again"
if scepclient -server-url "$BASE/scep" -challenge "$CHALLENGE" -private-key "$W/c3/key.pem" -certificate "$W/c3/cert.pem" -cn DEVICE-UDID-0002 -keySize 2048; then
  echo "FAIL: a spent challenge enrolled a device"; exit 1
fi
[ ! -e "$W/c3/cert.pem" ]
echo "refused, no certificate written"

echo "== renew with the issued certificate (RenewalReq): no valid challenge needed"
cp "$W/c1/key.pem" "$W/c2/key.pem"; cp "$W/c1/cert.pem" "$W/c2/cert.pem"
scepclient -server-url "$BASE/scep" -challenge "not-a-challenge" -private-key "$W/c2/key.pem" -certificate "$W/c2/cert.pem" -cn DEVICE-UDID-0001 -keySize 2048
openssl verify -CAfile "$W/ca.pem" -purpose sslclient "$W/c2/cert.pem"
[ "$(openssl x509 -in "$W/c1/cert.pem" -noout -serial)" != "$(openssl x509 -in "$W/c2/cert.pem" -noout -serial)" ]
echo "the renewed certificate has a new serial and chains to the authority"

echo "== the authority lists both, by code"
LIST=$(call AuthorityService/ListCertificates "{\"linkId\":\"$LINK\"}")
[ "$(printf '%s' "$LIST" | grep -o '"serial"' | wc -l)" = 2 ]
echo "$LIST" | head -c 600; echo

echo "== revoke the first certificate: it can no longer renew"
SERIAL1=$(openssl x509 -in "$W/c1/cert.pem" -noout -serial | sed 's/serial=//')
call AuthorityService/RevokeCertificates "{\"serial\":\"$SERIAL1\",\"note\":\"interop\"}"; echo
cp "$W/c1/key.pem" "$W/c3/key.pem"; cp "$W/c1/cert.pem" "$W/c3/cert.pem"
if scepclient -server-url "$BASE/scep" -challenge "x" -private-key "$W/c3/key.pem" -certificate "$W/c3/cert.pem" -cn DEVICE-UDID-0001 -keySize 2048; then
  echo "FAIL: a revoked certificate renewed"; exit 1
fi
echo "refused"

echo "== the code and what it spent"
call EnrollmentLinkService/List '{}' | head -c 400; echo
echo "== server log (no challenge, no code)"
if grep -q "$CHALLENGE\|$CODE" "$W/server.log"; then echo "FAIL: a secret is in the log"; exit 1; fi
tail -n 15 "$W/server.log"
echo "INTEROP OK"
