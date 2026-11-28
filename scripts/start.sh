#!/usr/bin/env bash
# Start (or resume) the lab. Indexed data and chats persist in Docker volumes.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ -f .env ]] || { echo "Run 'make setup' first."; exit 1; }
curl -s -m 3 http://127.0.0.1:11434/api/version >/dev/null || echo "WARNING: Ollama is not reachable on 127.0.0.1:11434 - start the Ollama app (the lab never starts/stops it)."
mkdir -p logs
docker compose up -d splunk
printf "Waiting for Splunk (first start can take several minutes under emulation) "
for i in $(seq 1 180); do
  s=$(docker inspect -f '{{.State.Health.Status}}' cyberlab-splunk 2>/dev/null || echo missing)
  [[ "$s" == healthy ]] && break
  [[ "$s" == unhealthy || "$s" == missing ]] && { echo; echo "Splunk is $s - see 'make logs'"; exit 1; }
  printf "."; sleep 5
done; echo " $s"
python3 scripts/bootstrap_splunk.py
docker compose up -d mcp-server open-webui
printf "Waiting for Open WebUI "
for i in $(seq 1 120); do
  [[ "$(docker inspect -f '{{.State.Health.Status}}' cyberlab-open-webui 2>/dev/null)" == healthy ]] && break
  printf "."; sleep 3
done; echo
python3 scripts/configure_openwebui.py
./scripts/status.sh
