#!/usr/bin/env python3
"""Fast end-to-end health check of every component.  make smoke  [--with-llm]

Checks (each prints PASS/FAIL):
  1. AI provider: Ollama reachable on the host and the configured model has
     'tools' capability (AI_PROVIDER=ollama), or the OpenRouter key is valid and
     the pinned model supports tools (AI_PROVIDER=openrouter; no tokens spent)
  2. Splunk REST API over verified TLS; MCP service account authenticates
  3. HEC healthy over verified TLS
  4. MCP server: rejects missing token, lists 5 tools, runs a real search,
     rejects a prohibited command
  5. Open WebUI healthy, sees Ollama models, has the Splunk MCP tool server
     and the Cyberlab SOC Analyst preset
  6. Open WebUI container can reach its AI provider (host Ollama via
     host.docker.internal, or openrouter.ai)
  7. (--with-llm) one natural-language question through Open WebUI that must
     produce a real MCP tool call
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import time
import urllib.request
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from splunklab import OPENROUTER_API, Splunk, ai_provider, load_env, public_ssl_ctx, ssl_ctx  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name, fn):
    try:
        detail = fn() or ""
        RESULTS.append((name, True, str(detail)))
        print(f"  PASS  {name}  {detail}")
    except Exception as e:  # noqa: BLE001
        RESULTS.append((name, False, f"{type(e).__name__}: {e}"))
        print(f"  FAIL  {name}  {type(e).__name__}: {e}")


def get_json(url, headers=None, timeout=15, ctx=None, data=None, method=None):
    req = urllib.request.Request(url, headers=headers or {}, data=data, method=method)
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        return json.loads(r.read().decode() or "null")


def main() -> int:
    env = load_env()
    model = env.get("DEFAULT_MODEL", "qwen3-coder-next:q4_K_M")
    with_llm = "--with-llm" in sys.argv
    provider = ai_provider(env)

    def openrouter():
        ctx = public_ssl_ctx()
        key = get_json(f"{OPENROUTER_API}/key", headers={"Authorization": f"Bearer {env['OPENROUTER_API_KEY']}"}, ctx=ctx)["data"]
        found = [m for m in get_json(f"{OPENROUTER_API}/models", ctx=ctx)["data"] if m["id"] == model]
        assert found, f"{model} is not an OpenRouter model id"
        assert "tools" in (found[0].get("supported_parameters") or []), f"{model} lacks tool calling"
        return f"key valid (limit_remaining={key.get('limit_remaining')}), {model} supports tools"

    def ollama():
        v = get_json("http://127.0.0.1:11434/api/version")["version"]
        show = get_json("http://127.0.0.1:11434/api/show", data=json.dumps({"model": model}).encode(), method="POST", timeout=30)
        assert "tools" in show.get("capabilities", []), f"{model} lacks tools capability"
        return f"Ollama {v}, {model} capabilities={show['capabilities']}"
    if provider == "openrouter":
        check("openrouter", openrouter)
    else:
        check("ollama", ollama)

    def splunk():
        m = Splunk(env["SPLUNK_MCP_USER"], env["SPLUNK_MCP_PASSWORD"])
        me = m.request("GET", "/services/authentication/current-context")["entry"][0]["content"]
        n = m.search("| tstats count where index=cyberlab", earliest="-400d")[0]["count"]
        return f"user={me['username']} roles={me['roles']} cyberlab events={n}"
    check("splunk-rest-tls", splunk)

    check("splunk-hec-tls", lambda: get_json("https://localhost:8088/services/collector/health", ctx=ssl_ctx())["text"])

    async def mcp_checks():
        import httpx2
        from mcp.client.session import ClientSession
        from mcp.client.streamable_http import streamable_http_client
        r = await httpx2.AsyncClient().post("http://127.0.0.1:8001/mcp", json={})
        assert r.status_code == 401, f"no-token request returned {r.status_code}"
        async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {env['MCP_AUTH_TOKEN']}"}, timeout=60) as hc:
            async with streamable_http_client("http://127.0.0.1:8001/mcp", http_client=hc) as st:
                async with ClientSession(st[0], st[1]) as s:
                    await s.initialize()
                    names = sorted(t.name for t in (await s.list_tools()).tools)
                    assert len(names) == 5, names
                    r1 = (await s.call_tool("search_splunk", {"query": "| tstats count where index=cyberlab by sourcetype", "earliest_time": "-400d"})).structured_content
                    assert r1["ok"] and r1["executed"], r1
                    r2 = (await s.call_tool("search_splunk", {"query": "index=cyberlab | delete", "earliest_time": "-1d"})).structured_content
                    assert r2["ok"] is False and r2["error"]["code"] == "command_prohibited", r2
        return f"auth enforced, tools={names}, search sid={r1['search_id']}, '| delete' rejected"
    check("mcp-server", lambda: asyncio.run(mcp_checks()))

    from configure_openwebui import MODEL_ID, TOOL_ID, call, signin
    token = {}

    def owui():
        token["t"] = signin(env)
        ids = {m["id"] for m in call("GET", "/api/models", token["t"])["data"]}
        assert model in ids and MODEL_ID in ids, f"models missing: {model in ids=} {MODEL_ID in ids=}"
        tools = {t["id"] for t in call("GET", "/api/v1/tools/", token["t"])}
        assert TOOL_ID in tools, tools
        return f"{len(ids)} models incl. {MODEL_ID}; tool {TOOL_ID} registered"
    check("open-webui", owui)

    def docker_to_ollama():
        out = subprocess.run(["docker", "exec", "cyberlab-open-webui", "python3", "-c",
                              "import urllib.request;print(urllib.request.urlopen('http://host.docker.internal:11434/api/version',timeout=5).read().decode())"],
                             capture_output=True, text=True, timeout=30)
        assert out.returncode == 0, out.stderr[-300:]
        return out.stdout.strip()
    def docker_to_openrouter():
        out = subprocess.run(["docker", "exec", "cyberlab-open-webui", "python3", "-c",
                              f"import urllib.request;print(urllib.request.urlopen('{OPENROUTER_API}/models',timeout=15).status)"],
                             capture_output=True, text=True, timeout=30)
        assert out.returncode == 0, out.stderr[-300:]
        return f"openrouter.ai reachable from the container (HTTP {out.stdout.strip()})"
    if provider == "openrouter":
        check("docker->openrouter", docker_to_openrouter)
    else:
        check("docker->host ollama", docker_to_ollama)

    if with_llm:
        def llm():
            t = token.get("t") or signin(env)
            q = "Using your tools, how many events are in the cyberlab index? Answer with the number."
            u, a, ts = str(uuid.uuid4()), str(uuid.uuid4()), int(time.time())
            um = {"id": u, "role": "user", "content": q, "timestamp": ts, "models": [MODEL_ID], "childrenIds": [a], "parentId": None}
            am = {"id": a, "role": "assistant", "content": "", "parentId": u, "childrenIds": [], "model": MODEL_ID, "done": False, "timestamp": ts + 1}
            cid = call("POST", "/api/v1/chats/new", t, {"chat": {"title": "smoke", "models": [MODEL_ID], "history": {"currentId": a, "messages": {u: um, a: am}}}})["id"]
            call("POST", "/api/chat/completions", t, {"model": MODEL_ID, "messages": [{"role": "user", "content": q}], "stream": True, "chat_id": cid, "id": a,
                                                      "user_message": um, "tool_ids": [TOOL_ID], "background_tasks": {"title_generation": False, "tags_generation": False, "follow_up_generation": False}}, timeout=900)
            m = call("GET", f"/api/v1/chats/{cid}", t)["chat"]["history"]["messages"][a]
            calls = [o["name"] for o in (m.get("output") or []) if o.get("type") == "function_call"]
            call("DELETE", f"/api/v1/chats/{cid}", t)
            assert calls, "model answered without calling any tool"
            return f"tool calls={calls}; answer: {m.get('content', '')[:120]!r}"
        check("llm->mcp via open-webui", llm)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
