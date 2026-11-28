# Environment assessment (Phase 1)

Assessed on 2026-11-28 by inspecting the live machine and the current upstream documentation and source code. Re-run `make preflight` to repeat the host checks.

## 1. Host hardware and OS

| Item | Finding |
|---|---|
| Machine | Apple **M5 Max** (the brief said M4 Max; the machine reports M5 Max), 18 CPU cores |
| Memory | 128 GB unified memory |
| OS | macOS 27.2.1 (build 26B131), arm64 |
| Disk | 1.8 TB volume, ~1.5 TB free |
| Tooling | git, make, jq, curl, openssl, Homebrew Python 3.12 / 3.14 / 3.15 (default `python3` = 3.15.2). `uv` is not installed and isn't needed |

## 2. Docker

| Item | Finding |
|---|---|
| Engine | Docker Desktop, server 29.9.3, `linux/arm64`, Compose v5.7.0 |
| VM resources | 18 CPUs, **~7.7 GiB memory** allocated to the Docker VM |
| x86 emulation | Both **Rosetta** (`/proc/sys/fs/binfmt_misc/rosetta`, enabled) and QEMU (`qemu-x86_64`) handlers are registered. `docker run --platform linux/amd64 alpine uname -m` returns `x86_64` |

The 7.7 GiB VM limit is enough for this lab. Splunk is capped at 4 GB, the MCP server at 512 MB, and Open WebUI uses about 1 GB. The model runs natively in Ollama on the host, outside the VM. If you run other heavy containers at the same time, raise the limit in Docker Desktop → Settings → Resources.

## 3. Running containers (pre-existing, left untouched)

`hxp-tester`, `hxp-control` (127.0.0.1:4100), `hxp-minio`, `hxp-minio-init` (exited), `hxp-postgres`, `hxp-traefik` (127.0.0.1:8090). The lab uses its own Compose project (`cyberlab`), its own network (`cyberlab`) and container names prefixed `cyberlab-`. `make stop` only stops the lab's containers.

## 4. Port conflicts

| Port | Purpose | Status before deployment |
|---|---|---|
| 3000 | Open WebUI | free |
| 8000 | Splunk Web | free |
| 8001 | MCP server | free |
| 8088 | Splunk HEC (ingestion) | free |
| 8089 | Splunk REST | free |
| 11434 | Ollama | in use by native Ollama, bound to **127.0.0.1 only** |

No LiteLLM process or configuration was found running. Nothing related to LiteLLM was touched.

## 5–7. Ollama and the model

* Ollama **0.40.16** runs natively and listens on `127.0.0.1:11434`.
* Installed models: `qwen3-coder-next:q4_K_M` (= `:latest`, 51 GB, 79.7B params, qwen3next MoE, 262k context), `qwen3-vl:30b`, `gemma3:27b`, `llama3.2-vision:90b`, `minicpm-v:8b`, `llava:latest`.
* `ollama show` reports `capabilities: ["completion", "tools"]` for `qwen3-coder-next:q4_K_M`.
* **Native tool-calling test:** a direct `/api/chat` call with a `tools` definition returned a structured `message.tool_calls` entry (`search_splunk` with JSON arguments), not text. The first load took about 13 s.
* Docker-to-host networking: a container can reach `http://host.docker.internal:11434` even though Ollama binds only to loopback, because Docker Desktop proxies host-gateway traffic. **No Ollama configuration change is needed.**

The model's real multi-step tool-use reliability is measured end-to-end in [validation-results.md](validation-results.md).

## 8. Splunk on Apple Silicon (the potential blocker, investigated first)

* Docker Hub `splunk/splunk` publishes **`linux/amd64` only**. There is no arm64 image for any current tag (10.0, 10.2, 10.4.x, 10.6.x).
* Docker Desktop's **Rosetta** emulation is enabled, so the amd64 image runs under Rosetta rather than the much slower QEMU.
* **Validated:** `splunk/splunk:10.6.1` (Splunk 10.6.1.1, build b2ae2962645c, pushed 2026-10-20) provisioned and became healthy in **76–81 s** on a fresh volume and **~65 s** on restart. KV store status was `ready`, and REST, search jobs and HEC all worked (see validation results).
* The image reports `cpu_arch: x86_64`, which confirms it runs under emulation.
* Splunk 10.x requires **two** acceptance flags: `SPLUNK_START_ARGS=--accept-license` and `SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com`. The user explicitly accepted the terms for this deployment. They are stored in the git-ignored `.env`, not hard-coded.

Issues found and resolved during validation:

1. **Read-only bind mounts under `/opt/splunk` break provisioning.** splunk-ansible runs a recursive `chown` over `/opt/splunk` and retries for minutes when it fails. Fix: the app is bind-mounted writable (the documented docker-splunk approach), and TLS material is mounted read-only at `/mnt/cyberlab-certs`, outside `SPLUNK_HOME`.
2. **HEC certificate.** splunk-ansible writes `serverCert =` into `splunk_httpinput/local/inputs.conf`, which overrides app defaults. Fix: the documented `default.yml` key `splunk.hec.cert`, merged by splunk-ansible over its defaults. Changing the HEC cert on an *already-provisioned* instance failed once with "Cannot set up accepts without binding ports first". Fresh installs and restarts with an unchanged config are fine.
3. **Default role capabilities.** Splunk's `[default]` role stanza grants `run_collect`, `run_mcollect`, `schedule_rtsearch`, `edit_own_objects` and `list_all_objects` to every role. These are now explicitly disabled for `role_cyberlab_mcp`.
4. **Python 3.13+ strict X.509 verification** rejected a certificate without an Authority Key Identifier. The lab CA now issues certificates with SKI/AKI.

No alternative SIEM was needed.

### Splunk licence limitations (relevant to this lab)

* A new install runs the **Enterprise Trial** licence: `type=download-trial`, quota **500 MB/day**, **60 days**. This deployment's trial expires at epoch 1801064540 (≈ 2027-01-27). The lab ingests about 3.6 MB per scenario.
* When the trial expires, Splunk can be switched to **Splunk Free** (500 MB/day). Free **disables authentication and role-based access control**: there are no users or roles, and every REST/UI session runs with admin rights. The REST API keeps working, but the dedicated `cyberlab_mcp` account and its index restriction **can no longer be enforced by Splunk**. The MCP server's own controls (SPL allowlist, index allowlist, time window, result limits) still apply, but defence in depth is lost. `bootstrap_splunk.py` warns if `isFree` is true.
* Options after the trial: request a Splunk developer/personal licence, use a licence you hold, or accept the Free-mode limitation for a throwaway lab. Do not rely on re-installing to restart a trial.

## 9. Open WebUI MCP support

* Current release **v0.13.5** (2026-11-25). The lab pins **v0.13.3** (2026-11-08) to avoid a days-old release; the image is multi-arch (arm64 native).
* Native MCP over **Streamable HTTP** has been supported since v0.6.31 and is configured as an *External Tool Server* of type **MCP (Streamable HTTP)**. It is admin-only by design.
* Open WebUI connects to servers on protocol revision `2026-07-28` and older.
* The documented `TOOL_SERVER_CONNECTIONS` env var (a ConfigVar) can pre-provision the connection. Field shape was verified in the v0.13.3 source (`type: "mcp"`, `url`, `auth_type`, `key`, `config.enable`, `info.id`).
* **Native** function calling is the default and only supported mode. "Legacy" prompt-based calling is deprecated.
* `WEBUI_ADMIN_EMAIL` / `WEBUI_ADMIN_PASSWORD` create the admin headlessly on first start and disable sign-up.
* Models are created with the documented `POST /api/v1/models/import`. No database edits are needed.
* `CHAT_RESPONSE_MAX_TOOL_CALL_ITERATIONS` (default 1024) caps agentic tool turns per answer.

## 10. MCP Python SDK

* Current official SDK: **`mcp` 2.3.0** (Python ≥ 3.10).
* In SDK 2.x, **`FastMCP` was renamed `MCPServer`** (`from mcp.server.mcpserver import MCPServer`). `mcp.server.fastmcp` now raises an error pointing to the migration guide. The lab uses `MCPServer`, the official successor of FastMCP, rather than pinning the obsolete 1.x API.
* Streamable HTTP is provided by `MCPServer.streamable_http_app(...)`, with built-in DNS-rebinding protection (`TransportSecuritySettings`).
* The official `splunk-sdk` is 3.0.1 (Python ≥ 3.13, synchronous). The MCP server uses the **documented Splunk REST endpoints** (`/services/search/v2/jobs…`) with an async HTTP client instead. This keeps the event loop non-blocking and gives explicit TLS and timeout control.

## Decisions requiring approval

| Decision | Outcome |
|---|---|
| Accept Splunk General Terms and licence | Approved by user |
| Major system software | None installed (Docker, Ollama, Python already present) |
| Large model downloads | None. The existing model passed the tool-calling checks |
| Architecture changes | None. Splunk works under Rosetta |
