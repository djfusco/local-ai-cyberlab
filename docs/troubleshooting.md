# Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `make start` waits forever for Splunk; `docker logs cyberlab-splunk` shows `FAILED - RETRYING: Update Splunk directory owner` | A read-only bind mount under `/opt/splunk` | Keep the compose mounts as shipped (the app mount must be writable; certificates are mounted at `/mnt/cyberlab-certs`) |
| Splunk exits right away, and the log mentions the licence or General Terms | Acceptance values missing | Set `SPLUNK_START_ARGS=--accept-license` and `SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com` in `.env` after accepting the terms |
| Splunk is very slow, or containers crash with `exec format error` | Emulation not available | Enable Rosetta in Docker Desktop and re-run `make preflight` |
| Ansible fails with `HTTP Input data endpoint server cannot be started` | The HEC certificate changed on an existing install (port-rebind race) | `docker compose restart splunk`. If it persists: `make stop && docker volume rm cyberlab_splunk-etc` (loses Splunk config only), then `make start` |
| Python scripts fail with `CERTIFICATE_VERIFY_FAILED ... Missing Authority Key Identifier` | Certificate from an old generator | `FORCE=1 scripts/gen-certs.sh && docker compose restart splunk` |
| `TLS verification against certs/ca.pem failed` | `certs/` regenerated but Splunk still serves the old certificate | `docker compose restart splunk` |
| `[ingest] REFUSED: index already contains other dataset(s)` | Mixing-scenario protection | `make reset`, then `make ingest SCENARIO=...` (or `--allow-mixed`) |
| `[ingest] SKIP ... already indexed` | Duplicate protection | Expected. Use `make reset` to reload |
| The model answers without using tools | Wrong model selected, or tools not enabled | Choose **Cyberlab SOC Analyst**. For other models, enable *Splunk (cyberlab)* under **+ → Tools** in the chat |
| "Failed to connect to MCP server 'splunk'" in chat | MCP container down or token mismatch | `make status`; `docker logs cyberlab-mcp`. The token in Open WebUI must equal `MCP_AUTH_TOKEN` (Admin → Settings → Integrations) |
| Tool results say `splunk_unavailable` | Splunk stopped or restarting | `make status`; wait for `healthy` |
| Tool results say `repeated_query` | The model repeated the same query 3 times in 2 minutes | Expected loop protection. Ask the model to continue with the results it already has |
| An answer ends with "Tool-call iteration limit reached" and no text | 25-turn cap (`CHAT_RESPONSE_MAX_TOOL_CALL_ITERATIONS`) | Ask a narrower follow-up question, or raise the value in `docker-compose.yml` |
| Open WebUI shows no models | Ollama not running | Start the Ollama app; check `curl localhost:11434/api/version` |
| `bootstrap: WARNING: Splunk Free licence active` | The trial expired | See the licence notes in `docs/environment-assessment.md`. RBAC isn't enforced in Free |
| Port already in use | Another service holds 3000/8000/8001/8088/8089 | Stop that service, or change the host port on the left side of the `ports:` entries in `docker-compose.yml` (keep `127.0.0.1:`) |

Useful commands:

```bash
make status
docker compose logs -f mcp-server
tail -f logs/mcp-audit.jsonl | jq .
docker exec -u splunk cyberlab-splunk /opt/splunk/bin/splunk btool authorize list role_cyberlab_mcp --debug
.venv/bin/python scripts/smoke-test.py --with-llm
```
