#!/usr/bin/env bash
# Delete ALL events in the lab's dedicated 'cyberlab' index (and only that index).
#
# Uses Splunk's documented 'splunk clean eventdata -index <name>' which requires
# splunkd to be stopped; the container itself keeps running. Nothing else is
# touched: other indexes, users, Open WebUI chats, Ollama and unrelated
# containers are unaffected.
set -euo pipefail
cd "$(dirname "$0")/.."
INDEX=cyberlab

if ! docker inspect -f '{{.State.Running}}' cyberlab-splunk 2>/dev/null | grep -q true; then
  echo "cyberlab-splunk is not running - start the lab first (make start)."; exit 1
fi

if [[ "${CONFIRM:-}" != "$INDEX" ]]; then
  echo "This permanently deletes every event in Splunk index '$INDEX'."
  read -r -p "Type the index name ($INDEX) to confirm: " answer
  [[ "$answer" == "$INDEX" ]] || { echo "Aborted - nothing deleted."; exit 1; }
fi

SPL=(docker exec -u splunk cyberlab-splunk /opt/splunk/bin/splunk)
echo "[reset] stopping splunkd inside the container ..."
"${SPL[@]}" stop >/dev/null
echo "[reset] cleaning index '$INDEX' ..."
"${SPL[@]}" clean eventdata -index "$INDEX" -f
echo "[reset] starting splunkd ..."
"${SPL[@]}" start --answer-yes --no-prompt --accept-license >/dev/null
python3 scripts/ingest.py --status
echo "[reset] done."
