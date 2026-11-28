# Installation

## 1. Prerequisites check

```bash
make preflight
```

This is read-only. It checks macOS/arm64, Docker and the Docker VM memory, amd64 emulation and Rosetta, the five lab ports, that Ollama is reachable, and that the configured model has the `tools` capability.

If **Rosetta** is reported missing: Docker Desktop → Settings → General → enable *Use Rosetta for x86_64/amd64 emulation on Apple Silicon* → Apply & restart.

## 2. Setup

```bash
make setup
```

What it does, step by step (each step is idempotent):

1. Runs preflight.
2. If `.env` doesn't exist, it shows the Splunk General Terms URL and asks whether you accept them. It then creates `.env` from `.env.example` with random secrets. If you answer *no*, the acceptance fields stay empty and Splunk will refuse to start until you fill them in:
   ```
   SPLUNK_START_ARGS=--accept-license
   SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com
   ```
3. `scripts/gen-certs.sh` creates a lab-local CA and a Splunk server certificate in `certs/`. Nothing is added to the macOS keychain.
4. Creates `.venv` (Python 3.14 if available) with the MCP SDK and test dependencies.
5. Pulls `splunk/splunk:10.6.1` (~1.9 GB, amd64) and `ghcr.io/open-webui/open-webui:v0.13.3`, then builds `cyberlab-mcp-server:local`.
6. `scripts/start.sh` starts Splunk and waits for it to be healthy (~80 s on first boot under Rosetta). It then runs `scripts/bootstrap_splunk.py`, which:
   * verifies the `cyberlab` index and the `cyberlab_mcp` role (both defined in `splunk/apps/cyberlab`);
   * creates or updates the `cyberlab_mcp` user;
   * restricts the HEC token to `index=cyberlab`;
   * proves the service account can search and **cannot** see other indexes.

   Next it starts the MCP server and Open WebUI. Finally it runs `scripts/configure_openwebui.py` to create the *Cyberlab SOC Analyst* preset.
7. Generates the datasets.

## 3. Load data and test

```bash
make ingest                      # primary scenario
make smoke                       # component checks
make test                        # unit + integration tests
```

## 4. First chat

1. Open http://localhost:3000. Sign in with `WEBUI_ADMIN_EMAIL` and `WEBUI_ADMIN_PASSWORD` from `.env`.
2. Select **Cyberlab SOC Analyst** in the model picker. The Splunk tools are attached to this preset by default; you'll see the tool icon in the input bar.
3. Ask: *"What indexes and data sources are available in Splunk?"* Expand the tool-call blocks to see the MCP calls and results.

### Manual steps that cannot be automated

None are required for a fresh install. You may need to act manually if:

* **You deleted the MCP connection in the UI.** Re-add it (see README → MCP configuration). After first start, Open WebUI keeps tool-server settings in its database, and those override `TOOL_SERVER_CONNECTIONS`.
* **You want to use the plain base model instead of the preset.** In the chat input, click **+ → Tools** and enable *Splunk (cyberlab)*, then paste the contents of `prompts/soc-analyst.md` as the chat's system prompt.

## 5. Uninstall

```bash
make stop
docker compose down -v          # removes lab containers, network and ALL lab volumes (Splunk data, chats)
docker image rm splunk/splunk:10.6.1 ghcr.io/open-webui/open-webui:v0.13.3 cyberlab-mcp-server:local
```

Ollama and its models are never touched.
