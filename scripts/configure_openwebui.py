#!/usr/bin/env python3
"""Configure Open WebUI through its documented REST API (idempotent).

* Signs in as the admin created from WEBUI_ADMIN_EMAIL / WEBUI_ADMIN_PASSWORD.
* Verifies the Splunk MCP tool server (from TOOL_SERVER_CONNECTIONS) exists.
* Upserts a workspace model "Cyberlab SOC Analyst" (POST /api/v1/models/import):
    base model     DEFAULT_MODEL (your existing Ollama model)
    system prompt  prompts/soc-analyst.md
    tools          server:mcp:splunk (attached by default)
    function calling native; Open WebUI built-in tools disabled so the model
    only sees the five Splunk tools.
No Open WebUI database is modified directly.
"""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from splunklab import OPENROUTER_API, ROOT, ai_provider, load_env  # noqa: E402

BASE = "http://localhost:3000"
MODEL_ID = "cyberlab-soc-analyst"
TOOL_ID = "server:mcp:splunk"


def call(method: str, path: str, token: str | None = None, body: dict | None = None, timeout: float = 60):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read().decode()
        return json.loads(raw) if raw.strip() else None


def signin(env: dict) -> str:
    deadline = time.time() + 300
    while True:
        try:
            return call("POST", "/api/v1/auths/signin", body={"email": env["WEBUI_ADMIN_EMAIL"], "password": env["WEBUI_ADMIN_PASSWORD"]})["token"]
        except (urllib.error.URLError, ConnectionError) as e:
            if time.time() > deadline:
                raise SystemExit(f"Open WebUI not reachable / sign-in failed: {e}")
            time.sleep(5)


def model_definition(env: dict) -> dict:
    system = (ROOT / "prompts" / "soc-analyst.md").read_text()
    base = env.get("DEFAULT_MODEL") or "qwen3-coder-next:q4_K_M"
    params = {"system": system, "function_calling": "native", "temperature": 0.2}
    if ai_provider(env) == "ollama":
        params["num_ctx"] = int(env.get("MODEL_NUM_CTX", "65536"))
    return {
        "id": MODEL_ID,
        "base_model_id": base,
        "name": "Cyberlab SOC Analyst",
        "meta": {
            "description": f"SOC analyst persona on {base} with read-only Splunk MCP tools (cyberlab index).",
            "toolIds": [TOOL_ID],
            "capabilities": {"builtin_tools": False, "vision": False, "file_upload": False, "web_search": False,
                             "image_generation": False, "code_interpreter": False, "citations": True},
            "suggestion_prompts": [
                {"content": "What indexes and data sources are available in Splunk?"},
                {"content": "Investigate the available logs and determine whether there is evidence of a cybersecurity incident."},
                {"content": "Were any repeated authentication failures followed by a successful login?"},
            ],
        },
        "params": params,
        "access_grants": [],
        "is_active": True,
    }


def configure_provider(env: dict, token: str) -> None:
    """Point Open WebUI at exactly one AI provider.

    Open WebUI keeps connection settings in its database after first start, so
    the compose environment alone cannot switch providers; this uses the admin
    API (POST /ollama/config/update, /openai/config/update) on every start.
    OpenRouter is limited to the one pinned DEFAULT_MODEL (never openrouter/auto).
    """
    provider = ai_provider(env)
    use_openrouter = provider == "openrouter"
    ollama = call("GET", "/ollama/config", token)
    ollama["ENABLE_OLLAMA_API"] = not use_openrouter
    call("POST", "/ollama/config/update", token, ollama)
    openai = {"ENABLE_OPENAI_API": use_openrouter, "OPENAI_API_BASE_URLS": [], "OPENAI_API_KEYS": [], "OPENAI_API_CONFIGS": {}}
    if use_openrouter:
        openai.update({"OPENAI_API_BASE_URLS": [OPENROUTER_API], "OPENAI_API_KEYS": [env["OPENROUTER_API_KEY"]],
                       "OPENAI_API_CONFIGS": {"0": {"enable": True, "model_ids": [env["DEFAULT_MODEL"]]}}})
    call("POST", "/openai/config/update", token, openai)
    print(f"[openwebui] AI provider: {provider} (model {env.get('DEFAULT_MODEL')})")


def main() -> int:
    env = load_env()
    token = signin(env)
    print("[openwebui] signed in as admin")
    configure_provider(env, token)
    ts = call("GET", "/api/v1/configs/tool_servers", token)
    mcp = [c for c in ts.get("TOOL_SERVER_CONNECTIONS", []) if c.get("type") == "mcp" and (c.get("info") or {}).get("id") == "splunk"]
    if not mcp:
        raise SystemExit("[openwebui] ERROR: Splunk MCP tool server not configured (TOOL_SERVER_CONNECTIONS). See docs/troubleshooting.md")
    want = {"X-Cyberlab-Message-Id": "{{MESSAGE_ID}}"}
    if (mcp[0].get("headers") or {}) != {**(mcp[0].get("headers") or {}), **want}:
        # Open WebUI keeps tool-server config in its DB after first start, so update it
        # through the documented admin API (POST /api/v1/configs/tool_servers).
        conns = ts["TOOL_SERVER_CONNECTIONS"]
        for conn in conns:
            if conn is mcp[0] or ((conn.get("info") or {}).get("id") == "splunk" and conn.get("type") == "mcp"):
                conn["headers"] = {**(conn.get("headers") or {}), **want}
        call("POST", "/api/v1/configs/tool_servers", token, {"TOOL_SERVER_CONNECTIONS": conns})
        print("[openwebui] added X-Cyberlab-Message-Id header (per-answer tool budget) to the MCP connection")
    print(f"[openwebui] MCP tool server present: {mcp[0]['url']} (auth={mcp[0].get('auth_type')}, enabled={mcp[0]['config'].get('enable')})")
    models = {m["id"] for m in call("GET", "/api/models", token)["data"]}
    base = env.get("DEFAULT_MODEL") or "qwen3-coder-next:q4_K_M"
    if base not in models:
        hint = ("check OPENROUTER_API_KEY and that DEFAULT_MODEL is an OpenRouter model id"
                if ai_provider(env) == "openrouter" else "is Ollama running and the model pulled (ollama list)?")
        raise SystemExit(f"[openwebui] ERROR: base model {base} not visible from Open WebUI - {hint}")
    call("POST", "/api/v1/models/import", token, {"models": [model_definition(env)]})
    # Listing models refreshes Open WebUI's in-memory model cache so the new
    # preset is immediately usable by /api/chat/completions.
    if MODEL_ID not in {x["id"] for x in call("GET", "/api/models", token)["data"]}:
        raise SystemExit("[openwebui] ERROR: preset not visible after import")
    # Make the preset the default (pre-selected) and pinned model for new chats
    # via the documented admin config API.
    cfg = call("GET", "/api/v1/configs/models", token)
    cfg.update({"DEFAULT_MODELS": MODEL_ID, "DEFAULT_PINNED_MODELS": MODEL_ID})
    call("POST", "/api/v1/configs/models", token, cfg)
    print(f"[openwebui] default + pinned model for new chats: {MODEL_ID}")
    m = call("GET", f"/api/v1/models/model?id={MODEL_ID}", token)
    print(f"[openwebui] model '{m['name']}' ({MODEL_ID}) -> base {m['base_model_id']}, tools {m['meta'].get('toolIds')}, "
          f"function_calling={m['params'].get('function_calling')}, num_ctx={m['params'].get('num_ctx')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
