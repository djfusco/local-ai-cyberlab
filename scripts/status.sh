#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")/.."
echo "== Containers"
docker compose ps --format 'table {{.Name}}\t{{.Status}}\t{{.Ports}}'
echo "== Endpoints"
chk() { printf "  %-28s %s\n" "$1" "$2"; }
chk "Open WebUI" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/health) http://localhost:3000"
chk "Splunk Web" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:8000/en-US/account/login) http://localhost:8000"
chk "Splunk REST (TLS, lab CA)" "$(curl -s -m 5 --cacert certs/ca.pem -o /dev/null -w '%{http_code}' https://localhost:8089/services/server/health/splunkd) https://localhost:8089 (401 = up, auth required)"
chk "Splunk HEC (TLS, lab CA)" "$(curl -s -m 5 --cacert certs/ca.pem https://localhost:8088/services/collector/health | jq -r .text 2>/dev/null)"
chk "MCP server" "$(curl -s -m 5 http://127.0.0.1:8001/healthz | jq -r .status 2>/dev/null) http://localhost:8001/mcp (bearer token)"
PROVIDER=$(grep -E '^AI_PROVIDER=' .env 2>/dev/null | cut -d= -f2- | tr '[:upper:]' '[:lower:]'); PROVIDER=${PROVIDER:-ollama}
if [[ "$PROVIDER" == ollama ]]; then
  chk "Ollama (host)" "$(curl -s -m 5 http://127.0.0.1:11434/api/version | jq -r .version 2>/dev/null || echo unreachable)"
else
  chk "AI provider" "$PROVIDER ($(grep -E '^DEFAULT_MODEL=' .env | cut -d= -f2-))"
fi
echo "== Indexed data"
python3 scripts/ingest.py --status 2>/dev/null || echo "  (Splunk not reachable)"
