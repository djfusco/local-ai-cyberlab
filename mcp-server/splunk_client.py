"""Minimal async client for documented Splunk REST API endpoints.

Endpoints used (all documented in the Splunk REST API reference):
  POST   /services/search/v2/jobs                 create a search job
  GET    /services/search/v2/jobs/{sid}           job status
  GET    /services/search/v2/jobs/{sid}/results   job results (JSON)
  POST   /services/search/v2/jobs/{sid}/control   cancel a job
  DELETE /services/search/v2/jobs/{sid}           delete job artifacts
  GET    /services/server/info                    connectivity check

The official splunk-sdk is synchronous; an async httpx client keeps the MCP
server's event loop responsive while searches run and gives explicit control
over TLS verification (always on, against the lab CA bundle) and timeouts.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any

import httpx


class SplunkError(Exception):
    def __init__(self, code: str, message: str, status: int | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


@dataclass
class SearchOutcome:
    sid: str
    status: str
    duration_s: float
    results: list[dict[str, Any]]
    result_count: int
    truncated: bool
    messages: list[dict[str, str]] = field(default_factory=list)
    scan_count: int | None = None
    event_count: int | None = None


class SplunkClient:
    def __init__(
        self,
        base_url: str,
        username: str,
        password: str,
        ca_bundle: str | None,
        request_timeout: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        verify: Any = ca_bundle if ca_bundle else True  # never False
        self._client = httpx.AsyncClient(
            base_url=base_url,
            auth=(username, password),
            verify=verify,
            timeout=httpx.Timeout(request_timeout, connect=10.0),
            transport=transport,
            headers={"User-Agent": "cyberlab-mcp/1.0"},
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _request(self, method: str, url: str, **kw) -> httpx.Response:
        try:
            r = await self._client.request(method, url, **kw)
        except httpx.ConnectError as e:
            raise SplunkError("splunk_unavailable", f"Cannot connect to Splunk: {e.__class__.__name__}") from None
        except httpx.TimeoutException:
            raise SplunkError("splunk_timeout", "Timed out talking to Splunk.") from None
        except httpx.HTTPError as e:
            raise SplunkError("splunk_transport_error", f"Splunk transport error: {e.__class__.__name__}") from None
        if r.status_code == 401:
            raise SplunkError("splunk_auth_failed", "Splunk rejected the MCP service account credentials.", 401)
        if r.status_code == 403:
            raise SplunkError("splunk_forbidden", "Splunk denied this operation for the MCP service account.", 403)
        if r.status_code >= 400:
            raise SplunkError("splunk_http_error", f"Splunk returned HTTP {r.status_code}: {_extract_messages(r)}", r.status_code)
        return r

    async def server_info(self) -> dict[str, Any]:
        r = await self._request("GET", "/services/server/info", params={"output_mode": "json"})
        content = r.json()["entry"][0]["content"]
        return {k: content.get(k) for k in ("serverName", "version", "build", "os_name", "cpu_arch", "activeLicenseGroup", "isFree", "isTrial")}

    async def run_search(
        self,
        spl: str,
        earliest_epoch: float,
        latest_epoch: float,
        max_results: int,
        timeout_s: float,
        poll_interval: float = 0.5,
    ) -> SearchOutcome:
        started = time.monotonic()
        r = await self._request(
            "POST",
            "/services/search/v2/jobs",
            data={
                "search": spl,
                "earliest_time": f"{earliest_epoch:.3f}",
                "latest_time": f"{latest_epoch:.3f}",
                "exec_mode": "normal",
                # Splunk finalises the job itself after max_time seconds.
                "max_time": str(int(timeout_s)),
                # Short artifact TTL; we also delete the job explicitly.
                "timeout": "120",
                "max_count": str(max_results + 1),
                "output_mode": "json",
            },
        )
        sid = r.json().get("sid")
        if not sid:
            raise SplunkError("splunk_bad_response", "Splunk did not return a search id.")

        status = "UNKNOWN"
        content: dict[str, Any] = {}
        try:
            while True:
                jr = await self._request("GET", f"/services/search/v2/jobs/{sid}", params={"output_mode": "json"})
                content = jr.json()["entry"][0]["content"]
                status = content.get("dispatchState", "UNKNOWN")
                if content.get("isDone") or status in ("DONE", "FAILED"):
                    break
                if time.monotonic() - started > timeout_s + 5:
                    await self._cancel(sid)
                    raise SplunkError("search_timeout", f"Search exceeded the {timeout_s:.0f}s timeout and was cancelled (sid={sid}).")
                await asyncio.sleep(poll_interval)

            messages = _job_messages(content)
            if status == "FAILED" or content.get("isFailed"):
                detail = "; ".join(m["text"] for m in messages if m["type"] in ("FATAL", "ERROR")) or "search failed"
                raise SplunkError("search_failed", f"Splunk search failed: {detail}")

            rr = await self._request(
                "GET",
                f"/services/search/v2/jobs/{sid}/results",
                params={"output_mode": "json", "count": str(max_results + 1), "offset": "0"},
            )
            body = rr.json() if rr.content else {}
            rows = body.get("results", []) or []
            messages += [
                {"type": str(m.get("type", "")), "text": str(m.get("text", ""))[:500]}
                for m in body.get("messages", []) or []
            ]
            total = int(content.get("resultCount") or len(rows))
            truncated = len(rows) > max_results or total > max_results or bool(content.get("isFinalized"))
            rows = rows[:max_results]
            return SearchOutcome(
                sid=sid,
                status="FINALIZED" if content.get("isFinalized") else status,
                duration_s=round(time.monotonic() - started, 3),
                results=rows,
                result_count=total,
                truncated=truncated,
                messages=_dedupe(messages),
                scan_count=_int(content.get("scanCount")),
                event_count=_int(content.get("eventCount")),
            )
        finally:
            await self._delete(sid)

    async def _cancel(self, sid: str) -> None:
        try:
            await self._client.post(f"/services/search/v2/jobs/{sid}/control", data={"action": "cancel"})
        except httpx.HTTPError:
            pass

    async def _delete(self, sid: str) -> None:
        try:
            await self._client.delete(f"/services/search/v2/jobs/{sid}")
        except httpx.HTTPError:
            pass


def _int(v) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _job_messages(content: dict[str, Any]) -> list[dict[str, str]]:
    out = []
    for m in content.get("messages", []) or []:
        if isinstance(m, dict):
            out.append({"type": str(m.get("type", "")), "text": str(m.get("text", ""))[:500]})
    return out


def _dedupe(msgs: list[dict[str, str]]) -> list[dict[str, str]]:
    seen, out = set(), []
    for m in msgs:
        k = (m["type"], m["text"])
        if k not in seen:
            seen.add(k)
            out.append(m)
    return out


def _extract_messages(r: httpx.Response) -> str:
    try:
        msgs = r.json().get("messages", [])
        return "; ".join(str(m.get("text", ""))[:300] for m in msgs) or r.reason_phrase
    except Exception:
        return r.reason_phrase
