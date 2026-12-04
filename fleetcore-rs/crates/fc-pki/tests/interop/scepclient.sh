#!/usr/bin/env bash
# Acceptance test: the reference SCEP client the Go fleetcore depends on (micromdm/scep scepclient v2.3.0)
# enrolls against examples/scep_server.rs, which is nothing but fc-pki's public API behind tiny_http.
#
#   scripts/remote.sh pki bash crates/fc-pki/tests/interop/scepclient.sh
#
# Installs Go (apt) and builds scepclient when they are missing; needs sudo for apt and network for `go install`.
# Checks, with openssl, that the certificate the client wrote chains to the CA, then runs a renewal (the client
# sends RenewalReq when its certificate file exists) and a wrong-challenge enrollment that must fail.
set -euo pipefail
cd "$(dirname "$0")/../../../.."
export PATH="$HOME/.cargo/bin:$HOME/go/bin:/usr/local/go/bin:$PATH"

if ! command -v go >/dev/null; then
  sudo apt-get install -y golang-go >/dev/null
fi
go version
if ! command -v scepclient >/dev/null; then
  GOBIN="$HOME/go/bin" go install github.com/micromdm/scep/v2/cmd/scepclient@v2.3.0
fi
echo "scepclient: $(scepclient -version 2>&1 | head -1)"

cargo build -q -p fc-pki --example scep_server
SERVER="$PWD/target/debug/examples/scep_server"
W="$(mktemp -d)"
mkdir -p "$W/req" "$W/c1" "$W/c2"
SERVER_PID=""
cleanup() { [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true; }
trap cleanup EXIT

mkfifo "$W/out"
"$SERVER" --port 0 --challenge SECRET --ca-dir "$W/ca" --dump-dir "$W/req" >"$W/out" 2>"$W/server.log" &
SERVER_PID=$!
read -r _ PORT <"$W/out"
URL="http://127.0.0.1:$PORT/scep"
echo "server on $URL"

echo "== enroll (PKCSReq)"
scepclient -server-url "$URL" -challenge SECRET -private-key "$W/c1/key.pem" -certificate "$W/c1/cert.pem" -cn device-0001 -keySize 2048
openssl x509 -in "$W/c1/cert.pem" -noout -subject -issuer -serial -dates -ext keyUsage,extendedKeyUsage,basicConstraints
openssl verify -CAfile "$W/ca/ca.pem" -purpose sslclient "$W/c1/cert.pem"
# The certificate carries the client's key, not the CA's.
[ "$(openssl x509 -in "$W/c1/cert.pem" -noout -pubkey)" = "$(openssl pkey -in "$W/c1/key.pem" -pubout)" ]
echo "the certificate holds the client's public key"

echo "== renew (RenewalReq, signed with the certificate just issued)"
cp "$W/c1/key.pem" "$W/c2/key.pem"; cp "$W/c1/cert.pem" "$W/c2/cert.pem"
scepclient -server-url "$URL" -challenge SECRET -private-key "$W/c2/key.pem" -certificate "$W/c2/cert.pem" -cn device-0001 -keySize 2048
openssl verify -CAfile "$W/ca/ca.pem" -purpose sslclient "$W/c2/cert.pem"
[ "$(openssl x509 -in "$W/c1/cert.pem" -noout -serial)" != "$(openssl x509 -in "$W/c2/cert.pem" -noout -serial)" ]
echo "the renewed certificate has a new serial and chains to the CA"

echo "== wrong challenge must fail"
mkdir -p "$W/c3"
if scepclient -server-url "$URL" -challenge WRONG -private-key "$W/c3/key.pem" -certificate "$W/c3/cert.pem" -cn device-0002 -keySize 2048; then
  echo "FAIL: the wrong challenge enrolled"; exit 1
fi
[ ! -e "$W/c3/cert.pem" ]
echo "refused, no certificate written"

echo "== server log"
cat "$W/server.log"
if [ -n "${KEEP_REQUESTS:-}" ]; then mkdir -p "$KEEP_REQUESTS" && cp "$W"/req/* "$W/ca/ca.der" "$KEEP_REQUESTS"/; fi
echo "INTEROP OK"
