# Architecture

```text
 Browser (you)                         macOS host (Apple Silicon)
 http://localhost:3000                 ┌──────────────────────────────────────────┐
        │                              │  Ollama (native, existing install)       │
        ▼                              │  127.0.0.1:11434                         │
 ┌──────────────────────────── Docker Desktop VM (project "cyberlab", network "cyberlab") ─┐
 │                                                                                          │
 │  cyberlab-open-webui  (ghcr.io/open-webui/open-webui:v0.13.3, arm64)  127.0.0.1:3000      │
 │     │  ① chat + tool definitions ──────────── http://host.docker.internal:11434 ───────────┼──► Ollama
 │     │  ② MCP Streamable HTTP, Bearer token                                                │
 │     ▼                                                                                     │
 │  cyberlab-mcp  (Python 3.14, mcp 2.3.0 MCPServer)                     127.0.0.1:8001      │
 │     │  ③ HTTPS + Basic auth as cyberlab_mcp, TLS verified with lab CA                      │
 │     ▼                                                                                     │
 │  cyberlab-splunk  (splunk/splunk:10.6.1, amd64 under Rosetta)                             │
 │     8089 REST (TLS) · 8000 Web · 8088 HEC (TLS)                  127.0.0.1:8000/8088/8089 │
 │     index "cyberlab"  ◄── ④ scripts/ingest.py (HEC, host)                                 │
 └──────────────────────────────────────────────────────────────────────────────────────────┘
```

## Request flow for one question

1. You pick **Cyberlab SOC Analyst** in Open WebUI and ask a question. Open WebUI sends three things to Ollama via `host.docker.internal:11434`: the system prompt ([prompts/soc-analyst.md](../prompts/soc-analyst.md)), the conversation, and the JSON schemas of the five MCP tools. The schemas come from the server via MCP `tools/list` and are exposed as `splunk_list_indexes`, `splunk_search_splunk` and so on. Built-in Open WebUI tools are switched off for this preset, so the model sees only the Splunk tools.
2. The model (`qwen3-coder-next:q4_K_M`) replies with a **native tool call**, for example `splunk_search_splunk({"query": "...", "earliest_time": "..."})`.
3. Open WebUI's backend executes the call against the MCP server (`http://mcp-server:8001/mcp`, Streamable HTTP, stateless JSON responses) with the shared bearer token.
4. The MCP server validates the request (SPL allowlist, index, time window, limits), writes an audit record, and creates a Splunk search job via the REST API as the least-privilege `cyberlab_mcp` account. It polls the job, fetches JSON results, deletes the job and returns a structured result. Results are labelled as untrusted data.
5. Open WebUI appends the tool result to the conversation and calls the model again. Steps 2–5 repeat until the model writes its answer, capped at **25 tool turns** (`CHAT_RESPONSE_MAX_TOOL_CALL_ITERATIONS`).
6. The answer and the complete tool-call trace (arguments and outputs) are stored in the chat, so you can expand each tool call in the UI.

## Components

| Component | Role | Key configuration |
|---|---|---|
| **Open WebUI** | Chat UI, MCP client, agentic tool loop | `TOOL_SERVER_CONNECTIONS` (MCP, bearer), `OLLAMA_BASE_URL=http://host.docker.internal:11434`, `ENABLE_OPENAI_API=False`, `OFFLINE_MODE=True`, sign-up disabled, admin from `.env`, preset model created with `POST /api/v1/models/import` |
| **Ollama** | Local inference. Not managed by the lab | Unchanged. The lab never starts, stops or reconfigures it |
| **MCP server** | Tool surface and security boundary | `mcp-server/server.py` (tools), `security.py` (validation), `splunk_client.py` (REST), `config.py` (env limits) |
| **Splunk** | SIEM | App `splunk/apps/cyberlab` (index, sourcetype extractions, role), `splunk/default.yml` (HEC certificate), lab CA certificates |

## Trust boundaries and controls

```text
 untrusted ──► LLM output (tool arguments) ──► MCP server validation ──► Splunk RBAC ──► data
 untrusted ◄── log content (attacker-controlled fields) ◄── returned verbatim, labelled untrusted
```

| Layer | Control |
|---|---|
| Network | Every published port binds to `127.0.0.1`. Containers talk over the private `cyberlab` bridge network. Nothing listens on LAN interfaces |
| MCP transport | Bearer token (constant-time compare), DNS-rebinding protection (Host/Origin allowlist), stateless sessions, 401 for missing or invalid tokens. `/healthz` is the only unauthenticated path |
| MCP tools | Read-only by construction. No tool accepts file paths, shell commands, URLs or admin operations. MCP tool annotations: `readOnlyHint=true`, `destructiveHint=false` |
| SPL validation | Allowlist of read-only commands (unknown commands fail closed). Backtick macros rejected. Subsearches validated recursively (max depth 2). Every `index=`/`index IN` must name an allowed index (no wildcards or negation); queries without an index are scoped to `cyberlab`. Inline `earliest=`/`latest=` rejected. Length, control-character and pipeline-length limits apply |
| Limits | `max_results` ≤ 500 (default 100). Time window ≤ 400 days. Splunk job `max_time` = 60 s plus client-side cancel. Values truncated at 2,000 chars and responses at 60,000 chars (with `truncated: true`). Identical queries repeated within 2 minutes return cached results, and the 3rd repeat is refused. Per-answer tool budget: Open WebUI sends `X-Cyberlab-Message-Id` (`{{MESSAGE_ID}}`); from call 12 results carry a wrap-up note, and after 18 calls tools refuse, so the model answers before Open WebUI's 25-turn cap |
| Splunk RBAC | `role_cyberlab_mcp`: imports no roles. `srchIndexesAllowed=cyberlab`. Capabilities: `search` only, with `run_collect`, `run_mcollect`, `schedule_rtsearch`, `edit_own_objects` and `list_all_objects` explicitly disabled. `srchMaxTime=120s`, `srchJobsQuota=4`, no real-time searches, `srchTimeWin` 400 days. It has no `can_delete`, so Splunk itself refuses `| delete` |
| Credentials | All secrets are generated randomly into the git-ignored `.env` (mode 600) and passed via environment variables. Not logged or returned by tools. The admin account is used only by setup/ingest scripts, never by the MCP server |
| TLS | A lab-local CA (`certs/`, git-ignored) signs the Splunk certificate (SAN: `splunk`, `localhost`, `127.0.0.1`). Clients verify against that CA bundle, and **verification is never disabled**. The macOS keychain is not modified |
| Audit | Every tool call, validated query, result summary, rejection and authentication failure is written as JSON lines to `logs/mcp-audit.jsonl` |
| Prompt injection | The server never interprets result content. Results carry a `data_handling` notice, the system prompt forbids following instructions found in data, and the synthetic data contains an injection attempt for testing |

## Data flow for ingestion and reset

* `datasets/generate.py` writes HEC-ready JSON lines (`datasets/generated/<scenario>/events.jsonl`) and a separate answer key (`datasets/ground-truth/<scenario>.json`). Ground truth is **never** indexed or exposed through MCP. The MCP container doesn't mount the `datasets/` directory at all.
* `scripts/ingest.py` posts to HEC `/services/collector/event` over TLS. The HEC token is restricted to `index=cyberlab`. Each event carries its original `time`, `host` and `sourcetype`, plus indexed fields `event_id` and `lab_dataset`. Before sending, the script checks Splunk for an existing `lab_dataset` to prevent duplicates.
* `scripts/reset-lab.sh` asks you to type `cyberlab`, then runs `splunk clean eventdata -index cyberlab` (splunkd is stopped inside the container while it runs). No other index or service is affected.

## Persistence

| Volume | Content |
|---|---|
| `cyberlab_splunk-var` | Splunk indexes and logs |
| `cyberlab_splunk-etc` | Splunk configuration, users (incl. `cyberlab_mcp`) |
| `cyberlab_open-webui-data` | Open WebUI database (admin account, chats, model preset, tool server config) |

`make stop` / `make start` keep all volumes. Nothing is configured to start automatically at login (`restart: "no"`).
