#!/usr/bin/env bash
# One-time setup. Safe to re-run (idempotent). Does not touch Ollama or other containers.
set -euo pipefail
cd "$(dirname "$0")/.."
./scripts/preflight.sh

if [[ ! -f .env ]]; then
  echo
  echo "Splunk Enterprise requires accepting the Splunk General Terms and licence:"
  echo "  https://www.splunk.com/en_us/legal/splunk-general-terms.html"
  read -r -p "Have you read and do you accept them? [y/N] " a
  if [[ "$a" =~ ^[Yy]$ ]]; then ACCEPT_SPLUNK_TERMS=1 ./scripts/init-env.sh; else ./scripts/init-env.sh; echo "Set the acceptance values in .env, then re-run make setup."; exit 1; fi
fi
grep -q '^SPLUNK_START_ARGS=--accept-license' .env || { echo "SPLUNK_START_ARGS not set in .env (licence not accepted)"; exit 1; }

./scripts/gen-certs.sh
mkdir -p logs state
if [[ ! -x .venv/bin/python ]]; then
  PY=$(command -v python3.14 || command -v python3.13 || command -v python3)
  "$PY" -m venv .venv
fi
.venv/bin/pip install -q --disable-pip-version-check -r requirements-dev.txt

docker compose pull splunk open-webui
docker compose build mcp-server
./scripts/start.sh
python3 datasets/generate.py
echo
echo "Setup complete. Next: 'make ingest' to load the primary scenario, then open http://localhost:3000"
