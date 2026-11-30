#!/usr/bin/env bash
# Create .env (random secrets) after asking you to accept the Splunk terms.
# Never overwrites an existing .env. Run by `make env` and by `make setup`.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -f .env ]]; then echo ".env already exists - leaving it untouched"; exit 0; fi
echo "Splunk Enterprise requires accepting the Splunk General Terms and licence:"
echo "  https://www.splunk.com/en_us/legal/splunk-general-terms.html"
read -r -p "Have you read and do you accept them? [y/N] " a
if [[ "$a" =~ ^[Yy]$ ]]; then
  ACCEPT_SPLUNK_TERMS=1 ./scripts/init-env.sh
else
  ./scripts/init-env.sh
  echo "Set the acceptance values in .env, then re-run make setup."
  exit 1
fi
echo "AI provider in .env: AI_PROVIDER=ollama. To use OpenRouter instead, edit .env now (see README), then run make setup."
