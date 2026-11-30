"""Shared helpers for lab scripts (stdlib only - no extra installs needed).

All HTTPS calls verify TLS against the lab CA (certs/ca.pem). Credentials are
read from .env; nothing is printed except non-secret status.
"""

from __future__ import annotations

import base64
import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CA = ROOT / "certs" / "ca.pem"


def load_env() -> dict[str, str]:
    env: dict[str, str] = {}
    p = ROOT / ".env"
    if not p.exists():
        raise SystemExit("ERROR: .env not found - run 'make setup' first.")
    for line in p.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    # Real environment overrides .env
    env.update({k: v for k, v in os.environ.items() if k in env})
    return env


OPENROUTER_API = "https://openrouter.ai/api/v1"
PROVIDERS = ("ollama", "openrouter")


def public_ssl_ctx() -> ssl.SSLContext:
    """TLS context for public HTTPS (openrouter.ai), always verified.

    python.org builds of Python on macOS ship without root certificates, so
    the default context fails with CERTIFICATE_VERIFY_FAILED. certifi's CA
    bundle (installed with httpx) is used when present.
    """
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def ai_provider(env: dict[str, str]) -> str:
    """The AI provider from .env (AI_PROVIDER); a .env without it means ollama."""
    p = (env.get("AI_PROVIDER") or "ollama").strip().lower()
    if p not in PROVIDERS:
        raise SystemExit(f"ERROR: AI_PROVIDER={p!r} in .env - use one of {', '.join(PROVIDERS)}")
    if p == "openrouter" and not env.get("OPENROUTER_API_KEY"):
        raise SystemExit("ERROR: AI_PROVIDER=openrouter but OPENROUTER_API_KEY is empty in .env")
    return p


def ssl_ctx() -> ssl.SSLContext:
    if not CA.exists():
        raise SystemExit("ERROR: certs/ca.pem missing - run 'make setup'.")
    ctx = ssl.create_default_context(cafile=str(CA))  # verification ON, hostname check ON
    return ctx


class HTTPError(Exception):
    def __init__(self, status: int, body: str):
        super().__init__(f"HTTP {status}: {body[:300]}")
        self.status = status
        self.body = body


class Splunk:
    def __init__(self, username: str, password: str, host: str = "localhost", port: int = 8089, timeout: float = 30):
        self.base = f"https://{host}:{port}"
        self.auth = "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()
        self.ctx = ssl_ctx()
        self.timeout = timeout

    def request(self, method: str, path: str, params: dict | None = None, data: dict | None = None) -> dict:
        url = self.base + path
        q = {"output_mode": "json", **(params or {})}
        url += "?" + urllib.parse.urlencode(q)
        body = urllib.parse.urlencode(data, doseq=True).encode() if data is not None else None
        req = urllib.request.Request(url, data=body, method=method, headers={"Authorization": self.auth})
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=self.timeout) as r:
                raw = r.read().decode()
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as e:
            raise HTTPError(e.code, e.read().decode(errors="replace")) from None

    def search(self, spl: str, earliest: str = "0", latest: str = "now", count: int = 1000, timeout_s: float = 120) -> list[dict]:
        if not spl.lstrip().startswith(("|", "search ")):
            spl = "search " + spl
        job = self.request("POST", "/services/search/v2/jobs", data={"search": spl, "earliest_time": earliest, "latest_time": latest, "exec_mode": "normal"})
        sid = job["sid"]
        deadline = time.time() + timeout_s
        while True:
            st = self.request("GET", f"/services/search/v2/jobs/{sid}")["entry"][0]["content"]
            if st.get("isDone"):
                break
            if time.time() > deadline:
                self.request("POST", f"/services/search/v2/jobs/{sid}/control", data={"action": "cancel"})
                raise TimeoutError(f"search timed out: {spl}")
            time.sleep(0.5)
        if st.get("isFailed"):
            raise RuntimeError(f"search failed: {st.get('messages')}")
        res = self.request("GET", f"/services/search/v2/jobs/{sid}/results", params={"count": count})
        try:
            self.request("DELETE", f"/services/search/v2/jobs/{sid}")
        except HTTPError:
            pass
        return res.get("results", [])


def admin(env: dict | None = None) -> Splunk:
    env = env or load_env()
    return Splunk("admin", env["SPLUNK_ADMIN_PASSWORD"])


def wait_for_splunk(env: dict, timeout_s: int = 900) -> None:
    s = admin(env)
    deadline = time.time() + timeout_s
    last = None
    while time.time() < deadline:
        try:
            s.request("GET", "/services/server/info")
            return
        except urllib.error.URLError as e:
            if isinstance(e.reason, ssl.SSLError):
                raise SystemExit(f"TLS verification against certs/ca.pem failed: {e.reason}") from None
            last = e
            time.sleep(5)
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(5)
    raise SystemExit(f"Splunk did not become ready: {last}")


def dataset_counts(s: Splunk, index: str = "cyberlab") -> dict[str, int]:
    rows = s.search(f"| tstats count where index={index} by lab_dataset")
    return {r.get("lab_dataset", "?"): int(r["count"]) for r in rows}


def sourcetype_counts(s: Splunk, index: str = "cyberlab", dataset: str | None = None) -> dict[str, int]:
    where = f"index={index}" + (f" lab_dataset={dataset}" if dataset else "")
    rows = s.search(f"| tstats count where {where} by sourcetype")
    return {r["sourcetype"]: int(r["count"]) for r in rows}
