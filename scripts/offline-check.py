#!/usr/bin/env python3
"""Hop-by-hop offline check. Run it with Wi-Fi OFF:   make offline-check

Each hop is tested separately with a timeout and timed, so a hang shows up as
the first slow or failing hop instead of a frozen chat. Results are printed and
also saved to logs/offline-check-<timestamp>.log so they can be reviewed later.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from splunklab import ROOT, Splunk, ai_provider, load_env, ssl_ctx  # noqa: E402

ENV = load_env()
LOG = ROOT / "logs" / f"offline-check-{datetime.now():%Y%m%d-%H%M%S}.log"
LINES: list[str] = []


def out(s: str) -> None:
    print(s, flush=True)
    LINES.append(s)


def hop(name: str, fn, slow_s: float = 5.0) -> bool:
    t = time.time()
    try:
        detail = fn()
        dt = time.time() - t
        flag = "SLOW" if dt > slow_s else "OK  "
        out(f"{flag} {dt:6.1f}s  {name}  {str(detail)[:110]}")
        return True
    except Exception as e:  # noqa: BLE001
        out(f"FAIL {time.time() - t:6.1f}s  {name}  {type(e).__name__}: {str(e)[:160]}")
        return False


def http(url: str, timeout: float = 10, data: bytes | None = None, ctx=None) -> str:
    req = urllib.request.Request(url, data=data, method="POST" if data else "GET",
                                 headers={"Content-Type": "application/json"} if data else {})
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        return r.read().decode()[:200]


def in_container(container: str, code: str, timeout: float = 30) -> str:
    p = subprocess.run(["docker", "exec", container, "python3", "-c", code], capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip()[-200:])
    return p.stdout.strip()


def main() -> int:
    if ai_provider(ENV) != "ollama":
        print("offline-check only applies to AI_PROVIDER=ollama: a cloud provider needs the internet.")
        return 2
    model = ENV.get("DEFAULT_MODEL", "qwen3-coder-next:q4_K_M")
    out(f"offline-check {datetime.now().isoformat(timespec='seconds')}")
    p = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True)
    out("host default route: " + ("NONE (offline)" if p.returncode != 0 else
        next((ln.strip() for ln in p.stdout.splitlines() if "interface" in ln), "present")))

    out("\n-- host side")
    hop("docker daemon", lambda: subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=20).stdout.strip())
    hop("ollama /api/version (127.0.0.1:11434)", lambda: http("http://127.0.0.1:11434/api/version"))
    hop(f"ollama tiny generation ({model})", lambda: _gen(model)["response"], slow_s=60)
    hop("open-webui /health (127.0.0.1:3000)", lambda: http("http://127.0.0.1:3000/health"))
    hop("mcp /healthz (127.0.0.1:8001)", lambda: http("http://127.0.0.1:8001/healthz"))
    hop("splunk REST TLS (localhost:8089)", lambda: Splunk(ENV["SPLUNK_MCP_USER"], ENV["SPLUNK_MCP_PASSWORD"], timeout=15).request("GET", "/services/server/info")["entry"][0]["content"]["version"])
    hop("splunk HEC TLS (localhost:8088)", lambda: http("https://localhost:8088/services/collector/health", ctx=ssl_ctx()))

    out("\n-- inside Docker (container -> container / container -> host)")
    dns = ("import socket,time\n"
           "for h in ['mcp-server','splunk','host.docker.internal']:\n"
           "    t=time.time(); a=socket.getaddrinfo(h,80)[0][4][0]; print(f'{h}={a} {time.time()-t:.2f}s', end='; ')")
    hop("open-webui DNS for lab names", lambda: in_container("cyberlab-open-webui", dns))
    hop("open-webui -> host Ollama (host.docker.internal:11434)", lambda: in_container(
        "cyberlab-open-webui", "import urllib.request;print(urllib.request.urlopen('http://host.docker.internal:11434/api/version',timeout=10).read().decode())"))
    hop("open-webui -> mcp-server:8001", lambda: in_container(
        "cyberlab-open-webui", "import urllib.request;print(urllib.request.urlopen('http://mcp-server:8001/healthz',timeout=10).read().decode())"))
    hop("mcp-server -> splunk:8089 (TLS)", lambda: in_container(
        "cyberlab-mcp", "import ssl,urllib.request,urllib.error\n"
        "ctx=ssl.create_default_context(cafile='/certs/ca.pem')\n"
        "try: urllib.request.urlopen('https://splunk:8089/services/server/info',timeout=10,context=ctx)\n"
        "except urllib.error.HTTPError as e: print('HTTP',e.code,'(reachable, auth required)')"))

    out("\n-- end to end")
    hop("smoke test incl. LLM -> MCP -> Splunk via Open WebUI", lambda: _smoke(), slow_s=120)

    LOG.parent.mkdir(exist_ok=True)
    LOG.write_text("\n".join(LINES) + "\n")
    out(f"\nsaved: {LOG.relative_to(ROOT)}")
    return 0


def _gen(model: str) -> dict:
    body = json.dumps({"model": model, "prompt": "Reply with OK.", "stream": False, "options": {"num_predict": 5}}).encode()
    req = urllib.request.Request("http://127.0.0.1:11434/api/generate", data=body, method="POST", headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as r:
        return json.loads(r.read().decode())


def _smoke() -> str:
    p = subprocess.run([str(ROOT / ".venv" / "bin" / "python"), str(ROOT / "scripts" / "smoke-test.py"), "--with-llm"],
                       capture_output=True, text=True, timeout=600)
    last = [ln for ln in p.stdout.splitlines() if ln.strip()]
    fails = [ln.strip() for ln in last if ln.strip().startswith("FAIL")]
    if p.returncode != 0:
        raise RuntimeError("; ".join(fails) or (last[-1] if last else p.stderr[-200:]))
    return last[-1]


if __name__ == "__main__":
    sys.exit(main())
