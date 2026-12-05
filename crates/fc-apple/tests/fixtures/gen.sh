#!/usr/bin/env bash
# Regenerates the test fixtures with OpenSSL and prints them to stdout as "### name" + base64 blocks.
# usage: scripts/remote.sh apple bash crates/fc-apple/tests/fixtures/gen.sh > /tmp/fixtures.txt
# The keys are throwaway test keys. Real devices sign with SHA-1 or SHA-256 and signed attributes, which is
# what `openssl cms -sign` produces by default.
set -euo pipefail
d=$(mktemp -d); cd "$d"
openssl version >&2
printf '<?xml version="1.0"?><plist version="1.0"><dict><key>MessageType</key><string>Authenticate</string></dict></plist>' > body.bin
openssl req -x509 -newkey rsa:2048 -nodes -keyout rsa_key.pem -out rsa_cert.pem -subj /CN=device -days 3650 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out ec_key.pem
openssl req -x509 -new -key ec_key.pem -out ec_cert.pem -subj /CN=ec-device -days 3650
sign() { openssl cms -sign -binary -in body.bin -signer "$1" -inkey "$2" -outform DER "${@:3}" | base64 -w0; echo; }
sign rsa_cert.pem rsa_key.pem > rsa_sha256_attrs.b64
sign rsa_cert.pem rsa_key.pem -md sha1 > rsa_sha1_attrs.b64
sign rsa_cert.pem rsa_key.pem -noattr > rsa_sha256_noattr.b64
sign ec_cert.pem ec_key.pem > ec_sha256_attrs.b64
# A push certificate shaped like Apple's: the topic is the subject UID.
openssl req -x509 -newkey rsa:2048 -nodes -keyout push_key_pkcs8.pem -out push_cert.pem \
  -subj "/UID=com.apple.mgmt.External.0a1b2c3d/CN=APSP:0a1b2c3d/O=Test Org" -days 365 2>/dev/null
openssl rsa -in push_key_pkcs8.pem -traditional -out push_key_pkcs1.pem 2>/dev/null
for f in body.bin rsa_cert.pem ec_cert.pem push_cert.pem push_key_pkcs8.pem push_key_pkcs1.pem; do echo "### $f"; base64 -w0 "$f"; echo; done
for f in rsa_sha256_attrs rsa_sha1_attrs rsa_sha256_noattr ec_sha256_attrs; do echo "### $f.b64"; cat $f.b64; done
openssl asn1parse -inform DER -in <(base64 -d rsa_sha256_attrs.b64) 2>/dev/null | grep -E "rsaEncryption|sha256WithRSA|sha1" | head -5 >&2 || true
