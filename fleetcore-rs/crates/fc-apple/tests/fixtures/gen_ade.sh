#!/usr/bin/env bash
# Regenerates the Automated Device Enrollment fixtures with OpenSSL and prints them as "### name" + base64 blocks.
# usage: scripts/remote.sh profile bash crates/fc-apple/tests/fixtures/gen_ade.sh > /tmp/ade_fixtures.txt
# Messages are signed with `-nodetach`: the plist is inside the SignedData, as a device sends it. The keys are
# throwaway test keys; the "Test Device Root" stands in for Apple's root.
set -euo pipefail
d=$(mktemp -d); cd "$d"
openssl version >&2
cat > ade_body.plist <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>IMEI</key><string>12 345678 901234 5</string>
<key>LANGUAGE</key><string>en</string>
<key>MEID</key><string>A1000000000000</string>
<key>PRODUCT</key><string>iPad8,1</string>
<key>SERIAL</key><string>C02XJ0AAAAAA</string>
<key>SUPPORTED_LANGUAGES</key><array><string>en</string><string>fr</string></array>
<key>UDID</key><string>00008027-001234567890002E</string>
<key>VERSION</key><string>21A5248v</string>
</dict></plist>
PLIST

# A three-level chain: root, device CA, device.
openssl req -x509 -newkey rsa:2048 -nodes -keyout root_key.pem -out root.pem -subj "/CN=Test Device Root" -days 3650 \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout ca_key.pem -out ca.csr -subj "/CN=Test Device CA" 2>/dev/null
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > ca.ext
openssl x509 -req -in ca.csr -CA root.pem -CAkey root_key.pem -CAcreateserial -out ca.pem -days 3650 -extfile ca.ext 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout leaf_key.pem -out leaf.csr -subj "/CN=Test Device" 2>/dev/null
printf 'basicConstraints=CA:FALSE\n' > leaf.ext
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca_key.pem -CAcreateserial -out leaf.pem -days 3650 -extfile leaf.ext 2>/dev/null
# A CA that is unrelated, and a leaf signed by the device CA's key but whose issuer is not a CA.
openssl req -x509 -newkey rsa:2048 -nodes -keyout other_key.pem -out other_root.pem -subj "/CN=Other Root" -days 3650 \
  -addext basicConstraints=critical,CA:TRUE 2>/dev/null
# A self-signed EC device.
openssl ecparam -name prime256v1 -genkey -noout -out ec_key.pem
openssl req -x509 -new -key ec_key.pem -out ec_cert.pem -subj /CN=ec-device -days 3650

sign() { openssl cms -sign -nodetach -binary -in ade_body.plist -outform DER "$@" | base64 -w0; echo; }
sign -signer leaf.pem -inkey leaf_key.pem -certfile ca.pem > ade_chain.b64
sign -signer leaf.pem -inkey leaf_key.pem -certfile ca.pem -stream > ade_chain_stream.b64
sign -signer leaf.pem -inkey leaf_key.pem -certfile ca.pem -md sha1 -noattr > ade_chain_sha1_noattr.b64
sign -signer ec_cert.pem -inkey ec_key.pem > ade_ec.b64

for f in ade_body.plist root.pem ca.pem leaf.pem other_root.pem ec_cert.pem; do echo "### $f"; base64 -w0 "$f"; echo; done
for f in ade_chain ade_chain_stream ade_chain_sha1_noattr ade_ec; do echo "### $f.b64"; cat "$f.b64"; done
# Whether -stream produced indefinite lengths (0x80 after a constructed tag), for the test's expectations.
base64 -d ade_chain_stream.b64 | xxd -l 8 >&2
