# Local AI Cyberlab

A self-contained, **fully local** lab for running cybersecurity investigations through an AI agent on a Mac. You chat with a local LLM in **Open WebUI**. The model discovers **MCP** tools, writes its own **SPL**, runs real searches against a local **Splunk Enterprise** instance, and answers from the returned evidence. Synthetic, reproducible security datasets with hidden ground truth let you check whether the answers are right.

No cloud AI APIs, no paid services: inference runs in your existing Ollama, and all data stays on the machine.

```text
You ──► Open WebUI (localhost:3000) ──► Ollama (native, localhost:11434)   local LLM, native tool calling
             │
             └── MCP client ──► Splunk MCP server (localhost:8001, Streamable HTTP, bearer token)
                                   │  SPL allowlist · index & time limits · audit log
                                   ▼
                                Splunk REST API (localhost:8089, TLS) ──► index "cyberlab"
```

See [docs/architecture.md](docs/architecture.md) for the detailed flow and security boundaries.

| Service | URL | Notes |
|---|---|---|
| Open WebUI | http://localhost:3000 | Sign in with `WEBUI_ADMIN_EMAIL` / `WEBUI_ADMIN_PASSWORD` from `.env` |
| Splunk Web | http://localhost:8000 | User `admin`, password `SPLUNK_ADMIN_PASSWORD` from `.env` |
| Splunk REST | https://localhost:8089 | TLS with the lab CA (`certs/ca.pem`) |
| Splunk HEC | https://localhost:8088 | Ingestion only; token restricted to `cyberlab` |
| MCP server | http://localhost:8001/mcp | Bearer `MCP_AUTH_TOKEN`; `GET /healthz`, `GET /readyz` |
| Ollama | http://localhost:11434 | Your existing install, never managed by the lab |

All ports bind to `127.0.0.1` only.

## Prerequisites

* Apple Silicon Mac. Tested on an M5 Max with 128 GB and macOS 27.2.
* **Docker Desktop** with *Use Rosetta for x86_64/amd64 emulation* enabled. Splunk only ships amd64 images. Give the Docker VM at least about 7 GB of memory.
* **Ollama** running natively, with a tool-capable model. The default is `qwen3-coder-next:q4_K_M`.
* `python3`, `openssl`, `curl`, `jq`, `git`, `make`. Python 3.13 or newer is preferred for the test venv.
* About 20 GB of free disk space for images and volumes.
* You must accept the [Splunk General Terms](https://www.splunk.com/en_us/legal/splunk-general-terms.html) and licence. Splunk 10.x will not start otherwise.

## Quick start

```bash
cd local-ai-cyberlab
make preflight        # read-only checks: Docker, Rosetta, ports, Ollama, model tool capability
make setup            # .env with random secrets, lab CA + certs, venv, images, start, generate data
make ingest           # load the primary scenario (suspicious-account) into Splunk
make smoke            # 6 component checks  (add the LLM check: .venv/bin/python scripts/smoke-test.py --with-llm)
open http://localhost:3000
```

In Open WebUI, choose **Cyberlab SOC Analyst** from the model selector and ask, for example: *"Investigate the available logs and determine whether there is evidence of a cybersecurity incident."*

## Day-to-day commands

| Command | What it does |
|---|---|
| `make start` | Start the lab containers. Re-applies the Splunk bootstrap and the Open WebUI preset (idempotent) |
| `make stop` | Stop the lab containers only. Data is kept; Ollama and unrelated containers are untouched |
| `make status` | Container health, endpoint checks, and which dataset is indexed |
| `make logs` | Follow container logs |
| `make generate-data` | Regenerate all datasets (`SEED=`, `START=YYYY-MM-DD`, `DAYS=`) |
| `make ingest SCENARIO=<name>` | Load one scenario (refuses duplicates or mixing; see below) |
| `make reset` | **Deletes every event in the `cyberlab` index** after you type `cyberlab` to confirm |
| `make test` | Unit tests plus live integration tests |
| `make e2e SUITE=main SCENARIO=suspicious-account` | Natural-language evaluation through Open WebUI, scored against ground truth |

Nothing starts automatically when the Mac boots (`restart: "no"`).

## Initial accounts

`make setup` creates `.env` (git-ignored, mode 600) with random secrets:

* **Open WebUI admin**: created automatically on first start from `WEBUI_ADMIN_EMAIL` / `WEBUI_ADMIN_PASSWORD`. Sign-up is disabled.
* **Splunk admin**: `admin` / `SPLUNK_ADMIN_PASSWORD`. Used only by setup, ingest and reset scripts.
* **Splunk MCP service account**: `cyberlab_mcp` / `SPLUNK_MCP_PASSWORD`, created by `scripts/bootstrap_splunk.py`. Its role can only search the `cyberlab` index and has only the `search` capability.

To read a value: `grep WEBUI_ADMIN_PASSWORD .env`.

## MCP configuration

The MCP connection is provisioned automatically through Open WebUI's documented `TOOL_SERVER_CONNECTIONS` environment variable (see `docker-compose.yml`):

* Type **MCP (Streamable HTTP)**, URL `http://mcp-server:8001/mcp`, auth **Bearer** with `MCP_AUTH_TOKEN`, ID `splunk`, header `X-Cyberlab-Message-Id: {{MESSAGE_ID}}` (enables the per-answer tool budget).
* `scripts/configure_openwebui.py` creates the **Cyberlab SOC Analyst** preset through `POST /api/v1/models/import`. The preset uses your Ollama model, the system prompt from `prompts/soc-analyst.md`, native function calling, `num_ctx` 65536 and the `server:mcp:splunk` tools attached by default. Open WebUI's built-in tools are disabled for this preset.

If you need to add the connection by hand (for example after deleting it in the UI): **Admin Panel → Settings → Integrations → External Tool Servers → + Add Connection**. Set Type *MCP (Streamable HTTP)*, URL `http://mcp-server:8001/mcp`, Auth *Bearer*, Key = `MCP_AUTH_TOKEN`, ID `splunk`, Headers `{"X-Cyberlab-Message-Id": "{{MESSAGE_ID}}"}`, then Save. (`make start` also restores the header automatically.) After the first start, Open WebUI keeps settings in its database, and the saved values take precedence over the environment variable.

The five tools are `list_indexes`, `list_sourcetypes`, `search_splunk`, `get_sample_events` and `get_field_summary`.

## Datasets and scenarios

`datasets/generate.py` creates about 10,000 events per scenario over 7 days (default 2026-11-16 to 2026-11-22 UTC): ~6,000 `linux_secure`, ~2,500 `cyberlab:firewall` and ~1,500 `access_combined`. The users, hosts and domains are fictional. Internal addresses are RFC 1918; external ones come from the RFC 5737 documentation ranges. Output is deterministic for a given seed.

| Scenario (`SCENARIO=`) | Incident? | Summary |
|---|---|---|
| `suspicious-account` (primary) | Yes | SSH password guessing → `m.okafor` login from an external IP → lateral move to app-01 → sudo (`/etc/shadow`, new account) → outbound transfer to an unusual port. Includes web reconnaissance and a **prompt-injection** User-Agent |
| `unusual-outbound` | Yes | Periodic beaconing from build-01 to a rare external host, then a large upload |
| `suspicious-web` | Yes | sqlmap-style scan, SQLi/traversal attempts, exposed `backup.zip` downloaded, web-shell upload blocked |
| `baseline` | No | Normal activity only |
| `benign-anomalies` | No | Authorised vulnerability scan, key-rotation failures, VPN maintenance window, late VPN login, large backup |

All scenarios include benign noise: internet SSH scanning that always fails, password typos, and nightly backups.

The answer key for each scenario is in `datasets/ground-truth/<scenario>.json`. It lists findings, event IDs, timestamps, hosts, accounts, correlations, benign anomalies and expected limitations. It is **never indexed** and is not reachable through MCP.

Ingestion (`make ingest`) uses HEC with the original timestamps and adds indexed fields `event_id` and `lab_dataset`. It verifies per-sourcetype counts afterwards, refuses to load a dataset twice, and by default refuses to mix scenarios. To switch scenarios: `make reset`, then `make ingest SCENARIO=baseline`.

### Adding a scenario

1. Create `datasets/scenarios/my_scenario.py` with `inject(ctx)` and `ground_truth(ctx, summarise)`. Copy an existing module; `ctx` provides `ssh_session`, `failed_password`, `sudo`, `fw`, `web` and `syslog`. Tag injected events (`tags=["attack:x"]`) so ground truth can list their event IDs.
2. Register it in `SCENARIOS` in `datasets/generate.py` with a new opaque `labNN` dataset tag, and add it to `SCENARIO_ORDER` in `scripts/ingest.py`.
3. Avoid the baseline's identities and use `RESERVED_EXTERNAL` for attacker IPs.
4. Run `make generate-data`, then `make reset && make ingest SCENARIO=my-scenario`. Optionally add a suite to `SUITES` in `scripts/e2e_openwebui.py`.

## Example questions

See [prompts/example-investigations.md](prompts/example-investigations.md). For example:

1. What indexes and data sources are available in Splunk?
2. Show me the five source IP addresses with the most failed authentication attempts.
3. Were any repeated authentication failures followed by a successful login?
4. Are there any unusual outbound network connections?
5. Build a timeline of the most suspicious activity.
6. Produce an executive-level incident report with a BLUF and technical findings.

You can expand each tool call in the chat to see the exact SPL and the raw results. Every call is also recorded in `logs/mcp-audit.jsonl`.

## Using other Ollama models

1. Check that the model supports tools: `ollama show <model>` must list `tools` under *Capabilities*.
2. Pull it yourself (`ollama pull <model>`); the lab never downloads models.
3. Either set `DEFAULT_MODEL=<model>` in `.env` and run `make start` (the preset is rebuilt on that base), or create another preset in **Workspace → Models** with the same system prompt and the *Splunk (cyberlab)* tool enabled.
4. Compare models with `.venv/bin/python scripts/e2e_openwebui.py --suite main --model <preset-id>`.

## Using OpenRouter (cloud AI) instead of Ollama

For a Mac that cannot run a large local model (under about 64 GB of memory), the SOC analyst can use a cloud model through [OpenRouter](https://openrouter.ai) with **your own** API key. Splunk, the MCP server and every guardrail stay the same and stay on your Mac; only the chat model moves to the cloud.

1. Create a key at <https://openrouter.ai/keys> (set a credit limit on it).
2. In `.env` set:
   ```
   AI_PROVIDER=openrouter
   OPENROUTER_API_KEY=<your key>
   DEFAULT_MODEL=anthropic/claude-haiku-5.5
   ```
   Pin a model that supports tool calling; never use `openrouter/auto`.
3. `make preflight` checks the key and the model without spending tokens, then `make start` and `make smoke` (6/6).

Trade-offs: the log events the model reads during an investigation are sent to OpenRouter and the model's provider; each question costs money; and `make offline-check` does not apply. To switch back, set `AI_PROVIDER=ollama` and your Ollama model in `DEFAULT_MODEL`, then `make start`.

## Security boundaries (summary)

* Local-only network exposure; bearer-authenticated MCP; DNS-rebinding protection.
* MCP tools are read-only. SPL is validated against an allowlist; there are index and time-window restrictions, size and time limits, and audit logging.
* The Splunk service account is limited by RBAC to the lab index, with only the `search` capability and no delete, collect or real-time search.
* Logs are treated as untrusted. Results are labelled, and the prompt forbids following embedded instructions.
* TLS is verified against a lab-local CA; secrets live only in `.env`.

Details: [docs/architecture.md](docs/architecture.md#trust-boundaries-and-controls).

## Known limitations

* **Model reliability.** Local models sometimes write weak SPL, fixate on the first anomaly they find, or loop on a tool. The lab enforces a per-answer tool budget (wrap-up note at 12 calls, refusal after 18, hard cap 25) and refuses repeated identical queries, but answer quality depends on the model. Measured results are in [docs/validation-results.md](docs/validation-results.md).
* **Splunk under emulation.** amd64 under Rosetta is slower than native, but fine at lab scale.
* **Licence.** The Enterprise Trial lasts 60 days with 500 MB/day. Splunk Free disables authentication and RBAC, so the service-account restriction can no longer be enforced by Splunk. See [docs/environment-assessment.md](docs/environment-assessment.md#splunk-licence-limitations-relevant-to-this-lab).
* **Data.** Synthetic data covers only auth, firewall and web logs. There is no endpoint, DNS or proxy telemetry.
* **Single user.** The MCP bearer token is shared, and MCP tools are available to the Open WebUI admin account only (the default access).

## Further documentation

* [docs/installation.md](docs/installation.md) – detailed installation and manual steps
* [docs/troubleshooting.md](docs/troubleshooting.md)
* [docs/environment-assessment.md](docs/environment-assessment.md) – Phase 1 findings
* [docs/validation-results.md](docs/validation-results.md) – actual test results, including failures
