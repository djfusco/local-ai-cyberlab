#!/usr/bin/env bash
# Create .env from .env.example with freshly generated random secrets.
# Never overwrites an existing .env.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -f .env ]]; then echo ".env already exists - leaving it untouched"; exit 0; fi
rand() { openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c "${1:-32}"; }
uuid() { python3 -c 'import uuid; print(uuid.uuid4())'; }
umask 077
sed -e "s|^SPLUNK_ADMIN_PASSWORD=.*|SPLUNK_ADMIN_PASSWORD=$(rand 24)|" \
    -e "s|^SPLUNK_MCP_PASSWORD=.*|SPLUNK_MCP_PASSWORD=$(rand 24)|" \
    -e "s|^SPLUNK_HEC_TOKEN=.*|SPLUNK_HEC_TOKEN=$(uuid)|" \
    -e "s|^MCP_AUTH_TOKEN=.*|MCP_AUTH_TOKEN=$(rand 40)|" \
    -e "s|^WEBUI_SECRET_KEY=.*|WEBUI_SECRET_KEY=$(rand 48)|" \
    -e "s|^WEBUI_ADMIN_PASSWORD=.*|WEBUI_ADMIN_PASSWORD=$(rand 20)|" \
    .env.example > .env
if [[ "${ACCEPT_SPLUNK_TERMS:-0}" == "1" ]]; then
  sed -i '' -e 's|^SPLUNK_START_ARGS=$|SPLUNK_START_ARGS=--accept-license|' \
            -e 's|^SPLUNK_GENERAL_TERMS=$|SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com|' .env
  echo "Splunk licence/terms acceptance recorded in .env (ACCEPT_SPLUNK_TERMS=1)"
else
  echo "NOTE: edit .env and set SPLUNK_START_ARGS / SPLUNK_GENERAL_TERMS after accepting the Splunk terms."
fi
echo "Created .env with random secrets (mode 600)."
