#!/usr/bin/env bash
# Regenerates the OpenSSL-made fixtures the tests read. Run on the build VM from the workspace root:
#   scripts/remote.sh pki bash crates/fc-pki/tests/fixtures/gen.sh
# then copy crates/fc-pki/tests/fixtures/* back from build/pki on the VM (remote.sh syncs one way).
# Everything is made with the `openssl` command line, so these are bytes an encoder that is not ours wrote.
set -euo pipefail
cd "$(dirname "$0")"
openssl version
printf 'fixture plaintext: the quick brown fox jumps over the lazy dog\n' > plain.txt

# The recipient / signer: an RSA-2048 certificate (self-signed, CA:FALSE, key encipherment) and its PKCS#8 key.
openssl req -x509 -newkey rsa:2048 -nodes -keyout rcpt_key.pem -out rcpt_cert.pem -days 36500 \
  -subj "/O=fixtures/CN=recipient" -addext "keyUsage=digitalSignature,keyEncipherment" 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in rcpt_key.pem -outform DER -out rcpt_key.pk8.der
openssl x509 -in rcpt_cert.pem -outform DER -out rcpt_cert.der
rm rcpt_key.pem

# EnvelopedData, RSA PKCS#1 v1.5 key transport, DER and streamed BER.
openssl cms -encrypt -binary -aes-256-cbc -outform DER -in plain.txt -out enc_aes256.der rcpt_cert.pem
openssl cms -encrypt -binary -aes-128-cbc -outform DER -in plain.txt -out enc_aes128.der rcpt_cert.pem
openssl cms -encrypt -binary -des3 -outform DER -in plain.txt -out enc_des3.der rcpt_cert.pem
openssl cms -encrypt -binary -aes-256-cbc -stream -outform DER -in plain.txt -out enc_aes256_stream.der rcpt_cert.pem
# The S/MIME text form Apple Business uses for the server token download.
openssl cms -encrypt -binary -aes-256-cbc -outform SMIME -in plain.txt -out enc_aes256.p7m rcpt_cert.pem

# SignedData made by OpenSSL, attached, DER and streamed BER.
openssl cms -sign -binary -nodetach -signer rcpt_cert.pem -inkey <(openssl pkcs8 -nocrypt -inform DER -in rcpt_key.pk8.der) \
  -md sha256 -outform DER -in plain.txt -out signed_attached.der
openssl cms -sign -binary -nodetach -stream -signer rcpt_cert.pem -inkey <(openssl pkcs8 -nocrypt -inform DER -in rcpt_key.pk8.der) \
  -md sha256 -outform DER -in plain.txt -out signed_stream.der
openssl cms -sign -signer rcpt_cert.pem -inkey <(openssl pkcs8 -nocrypt -inform DER -in rcpt_key.pk8.der) \
  -md sha1 -binary -outform DER -in plain.txt -out signed_detached_sha1.der
ls -l
