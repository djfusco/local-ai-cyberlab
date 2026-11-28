#!/usr/bin/env bash
# Stop only this project's containers. Data volumes are kept. Ollama is not touched.
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose stop
echo "Lab stopped (data kept). Ollama and other containers were not touched."
