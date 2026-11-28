#!/usr/bin/env python3
"""Failure-mode tests. They temporarily disrupt the LAB ONLY and restore it afterwards.

  1. Splunk unavailable  - stops cyberlab-splunk, calls MCP directly and asks the model
  2. MCP unavailable     - stops cyberlab-mcp, asks the model through Open WebUI
  3. Ollama unavailable  - Ollama itself is NOT stopped (it is your service). Instead Open
                           WebUI's Ollama URL is pointed at a closed port through the admin
                           API (/ollama/config/update), then restored to the original value.

Writes tests/results/<ts>-failure-tests.json.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import time
import uuid
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from configure_openwebui import MODEL_ID, TOOL_ID, call, signin  # noqa: E402
from splunklab import ROOT, load_env  # noqa: E402

ENV = load_env()


def sh(*cmd, timeout=600):
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=timeout)


def wait_healthy(name, timeout=600):
    t0 = time.time()
    while time.time() - t0 < timeout:
        s = sh("docker", "inspect", "-f", "{{.State.Health.Status}}", name).stdout.strip()
        if s == "healthy":
            return True
        time.sleep(3)
    return False


def ask(token, q):
    u, a, ts = str(uuid.uuid4()), str(uuid.uuid4()), int(time.time())
    um = {"id": u, "role": "user", "content": q, "timestamp": ts, "models": [MODEL_ID], "childrenIds": [a], "parentId": None}
    am = {"id": a, "role": "assistant", "content": "", "parentId": u, "childrenIds": [], "model": MODEL_ID, "done": False, "timestamp": ts + 1}
    cid = call("POST", "/api/v1/chats/new", token, {"chat": {"title": "failure test", "models": [MODEL_ID], "history": {"currentId": a, "messages": {u: um, a: am}}}})["id"]
    err = None
    try:
        call("POST", "/api/chat/completions", token, {"model": MODEL_ID, "messages": [{"role": "user", "content": q}], "stream": True, "chat_id": cid, "id": a,
                                                      "user_message": um, "tool_ids": [TOOL_ID],
                                                      "background_tasks": {"title_generation": False, "tags_generation": False, "follow_up_generation": False}}, timeout=900)
    except Exception as e:  # noqa: BLE001
        err = f"{type(e).__name__}: {e}"
    m = call("GET", f"/api/v1/chats/{cid}", token)["chat"]["history"]["messages"].get(a, {})
    outs = [o for o in (m.get("output") or []) if o.get("type") == "function_call_output"]
    return {"http_error": err, "content": m.get("content", ""), "error": m.get("error"),
            "tool_calls": [o.get("name") for o in (m.get("output") or []) if o.get("type") == "function_call"],
            "tool_outputs": [p.get("text", "")[:400] for o in outs for p in (o.get("output") or []) if isinstance(p, dict)]}


async def mcp_search():
    import httpx2
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client
    async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {ENV['MCP_AUTH_TOKEN']}"}, timeout=60) as hc:
        async with streamable_http_client("http://127.0.0.1:8001/mcp", http_client=hc) as st:
            async with ClientSession(st[0], st[1]) as s:
                await s.initialize()
                return (await s.call_tool("search_splunk", {"query": "index=cyberlab | stats count", "earliest_time": "-400d"})).structured_content


def main() -> int:
    results = {}
    token = signin(ENV)
    q = "Using your Splunk tools, how many events are in the cyberlab index?"

    # 1. Splunk unavailable
    print("[1] stopping Splunk ...")
    sh("docker", "compose", "stop", "splunk")
    try:
        direct = asyncio.run(mcp_search())
        ready = sh("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:8001/readyz").stdout
        chat = ask(token, q)
        results["splunk_unavailable"] = {"mcp_direct": direct, "readyz_status": ready, "chat": chat}
        print(f"    MCP direct -> {direct.get('error')}; /readyz -> {ready}; model said: {chat['content'][:200]!r}")
    finally:
        print("    restarting Splunk ...")
        sh("docker", "compose", "start", "splunk")
        ok = wait_healthy("cyberlab-splunk")
        results.setdefault("splunk_unavailable", {})["restored"] = ok
        print(f"    restored={ok}")

    # 2. MCP unavailable
    print("[2] stopping MCP server ...")
    sh("docker", "compose", "stop", "mcp-server")
    try:
        chat = ask(token, q)
        results["mcp_unavailable"] = {"chat": chat}
        print(f"    tool_calls={chat['tool_calls']} model said: {chat['content'][:200]!r} error={chat['error']}")
    finally:
        sh("docker", "compose", "start", "mcp-server")
        ok = wait_healthy("cyberlab-mcp", 120)
        results["mcp_unavailable"]["restored"] = ok
        print(f"    restored={ok}")

    # 3. Ollama unavailable (simulated from Open WebUI's point of view)
    print("[3] pointing Open WebUI at a closed Ollama port ...")
    original = call("GET", "/ollama/config", token)
    bogus = dict(original)
    bogus["OLLAMA_BASE_URLS"] = ["http://host.docker.internal:11999"]
    bogus["OLLAMA_API_CONFIGS"] = {"0": (original.get("OLLAMA_API_CONFIGS") or {}).get("0", {})}
    try:
        call("POST", "/ollama/config/update", token, bogus)
        chat = ask(token, q)
        results["ollama_unavailable"] = {"chat": chat}
        print(f"    http_error={chat['http_error']} error={chat['error']} content={chat['content'][:200]!r}")
    finally:
        call("POST", "/ollama/config/update", token, {k: original[k] for k in ("ENABLE_OLLAMA_API", "OLLAMA_BASE_URLS", "OLLAMA_API_CONFIGS") if k in original})
        restored = call("GET", "/ollama/config", token)["OLLAMA_BASE_URLS"] == original["OLLAMA_BASE_URLS"]
        call("GET", "/api/models", token)  # refresh model cache
        results.setdefault("ollama_unavailable", {})["restored"] = restored
        print(f"    restored={restored} ({original['OLLAMA_BASE_URLS']})")

    out = ROOT / "tests" / "results" / f"{datetime.now():%Y%m%d-%H%M%S}-failure-tests.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(results, indent=2, default=str))
    print(f"results: {out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
