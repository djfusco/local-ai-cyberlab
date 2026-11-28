#!/usr/bin/env bash
# Generate a lab-local CA and a Splunk server certificate.
# The CA is trusted ONLY by this project's clients (MCP server, ingest and
# smoke-test scripts) via an explicit CA bundle path. Nothing is added to the
# macOS keychain and TLS verification is never disabled.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=certs
mkdir -p "$OUT"
if [[ -f "$OUT/splunk-server.pem" && "${FORCE:-0}" != "1" ]]; then
  echo "certs already exist in $OUT/ (FORCE=1 to regenerate)"; exit 0
fi
umask 077
openssl req -x509 -newkey rsa:3072 -nodes -days 825 -sha256 \
  -subj "/CN=local-ai-cyberlab Lab CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -keyout "$OUT/ca.key" -out "$OUT/ca.pem" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -sha256 -subj "/CN=splunk" \
  -keyout "$OUT/splunk.key" -out "$OUT/splunk.csr" 2>/dev/null
cat > "$OUT/ext.cnf" <<EXT
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:splunk,DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
EXT
openssl x509 -req -in "$OUT/splunk.csr" -CA "$OUT/ca.pem" -CAkey "$OUT/ca.key" \
  -CAcreateserial -days 825 -sha256 -extfile "$OUT/ext.cnf" -out "$OUT/splunk.crt" 2>/dev/null
# Splunk expects server cert + private key + CA chain in one PEM.
cat "$OUT/splunk.crt" "$OUT/splunk.key" "$OUT/ca.pem" > "$OUT/splunk-server.pem"
rm -f "$OUT/splunk.csr" "$OUT/ext.cnf" "$OUT/ca.srl"
# Splunk runs as uid 41812 inside the container and must read these files.
chmod 644 "$OUT/ca.pem" "$OUT/splunk-server.pem" "$OUT/splunk.crt"
chmod 600 "$OUT/ca.key" "$OUT/splunk.key"
echo "Generated lab CA and Splunk certificate in $OUT/"
