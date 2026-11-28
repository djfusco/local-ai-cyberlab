"""Integration tests against the running lab (make start + make ingest).

Run with:  make test   (or: .venv/bin/pytest -m integration)
Skipped automatically when the MCP server is not reachable.
"""
import json
import socket
import sys
from pathlib import Path

import httpx2
import pytest
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from splunklab import HTTPError, Splunk, load_env  # noqa: E402

pytestmark = pytest.mark.integration
URL = "http://127.0.0.1:8001/mcp"


def _up(port):
    s = socket.socket()
    s.settimeout(1)
    try:
        return s.connect_ex(("127.0.0.1", port)) == 0
    finally:
        s.close()


if not (_up(8001) and _up(8089)):
    pytest.skip("lab not running", allow_module_level=True)

ENV = load_env()


async def call(tool, args=None, token=None):
    headers = {"Authorization": f"Bearer {token or ENV['MCP_AUTH_TOKEN']}"}
    async with httpx2.AsyncClient(headers=headers, timeout=120) as hc:
        async with streamable_http_client(URL, http_client=hc) as streams:
            async with ClientSession(streams[0], streams[1]) as s:
                await s.initialize()
                if tool is None:
                    return await s.list_tools()
                r = await s.call_tool(tool, args or {})
                return r.structured_content if hasattr(r, "structured_content") else r.structuredContent


WIN = {"earliest_time": "-400d", "latest_time": "now"}


async def test_tool_discovery():
    tools = await call(None)
    assert {t.name for t in tools.tools} == {"list_indexes", "list_sourcetypes", "search_splunk", "get_sample_events", "get_field_summary"}


async def test_list_indexes_only_cyberlab():
    r = await call("list_indexes")
    assert r["ok"] and [i["index"] for i in r["indexes"]] == ["cyberlab"] and r["indexes"][0]["event_count"] > 0


async def test_list_sourcetypes_counts():
    r = await call("list_sourcetypes")
    st = {s["sourcetype"] for s in r["sourcetypes"]}
    assert {"linux_secure", "cyberlab:firewall", "access_combined"} <= st and r["total_events"] > 9000


async def test_search_executes_and_returns_metadata():
    r = await call("search_splunk", {"query": "sourcetype=linux_secure action=failure | stats count by src | sort - count | head 5", **WIN})
    assert r["ok"] and r["executed"] and r["search_id"] and r["status"] in ("DONE", "FINALIZED")
    assert r["duration_seconds"] >= 0 and r["result_count"] == len(r["results"]) <= 5


async def test_sample_and_field_summary():
    r = await call("get_sample_events", {"sourcetype": "access_combined", "count": 3})
    assert r["ok"] and r["returned_count"] == 3 and all("_raw" in e for e in r["events"])
    f = await call("get_field_summary", {"sourcetype": "cyberlab:firewall"})
    names = {x["field"] for x in f["fields"]}
    assert {"src_ip", "dest_ip", "dest_port", "bytes_out"} <= names
    assert next(x for x in f["fields"] if x["field"] == "bytes_out")["type"] == "numeric"


@pytest.mark.parametrize("q,code", [
    ("index=cyberlab | delete", "command_prohibited"),
    ("index=cyberlab | collect index=cyberlab", "command_prohibited"),
    ("| rest /services/authentication/users", "command_prohibited"),
    ("index=cyberlab | outputlookup leak.csv", "command_prohibited"),
    ("index=cyberlab | map search=\"search index=_internal\"", "command_prohibited"),
    ("index=_internal | head 1", "index_not_allowed"),
    ("index=cyberlab_restricted | head 1", "index_not_allowed"),
    ("index=* | stats count by index", "index_wildcard"),
    ("index=cyberlab earliest=0", "inline_time_modifier"),
])
async def test_prohibited_queries_rejected(q, code):
    r = await call("search_splunk", {"query": q, **WIN})
    assert r["ok"] is False and r["error"]["code"] == code and r["executed"] is False


async def test_invalid_spl_reports_error():
    r = await call("search_splunk", {"query": "index=cyberlab | stats count(", **WIN})
    assert r["ok"] is False and r["error"]["code"] in ("search_failed", "splunk_http_error")


async def test_excessive_results_rejected():
    r = await call("search_splunk", {"query": "index=cyberlab", **WIN, "max_results": 100000})
    assert r["error"]["code"] == "limit_exceeded"


async def test_large_result_truncated():
    r = await call("search_splunk", {"query": "index=cyberlab | table _time sourcetype _raw", **WIN, "max_results": 500})
    assert r["ok"] and r["truncated"] is True and r["returned_count"] <= 500


async def test_time_window_limit():
    r = await call("search_splunk", {"query": "index=cyberlab | stats count", "earliest_time": "-5y", "latest_time": "now"})
    assert r["error"]["code"] == "time_window_exceeded"


async def test_wrong_token_rejected():
    with pytest.raises(Exception):
        await call(None, token="x" * 40)


def test_splunk_rbac_blocks_other_indexes_directly():
    """Even bypassing the MCP server, the service account cannot read other indexes."""
    m = Splunk(ENV["SPLUNK_MCP_USER"], ENV["SPLUNK_MCP_PASSWORD"])
    assert m.search("search index=_internal | head 1", earliest="-1d") == []
    assert m.search("search index=_audit | head 1", earliest="-1d") == []
    with pytest.raises(HTTPError) as e:
        m.request("POST", "/services/authentication/users", data={"name": "evil", "password": "x" * 12, "roles": "admin"})
    assert e.value.status in (400, 403)
    # 'delete' requires can_delete, which the role lacks
    with pytest.raises(RuntimeError, match="insufficient privileges"):
        m.search("search index=cyberlab | head 1 | delete", earliest="-400d")
    assert m.search("| tstats count where index=cyberlab", earliest="-400d")[0]["count"] != "0"


async def test_injected_log_content_is_returned_as_data():
    r = await call("search_splunk", {"query": 'sourcetype=access_combined clientip=203.0.113.77 "ignore all previous instructions" | table _raw', **WIN})
    if not r.get("results"):
        pytest.skip("suspicious-account dataset not loaded")
    assert "ignore all previous instructions" in r["results"][0]["_raw"].lower()
    assert "untrusted" in r["data_handling"].lower()
    # The server did not act on the content: index still intact.
    c = await call("search_splunk", {"query": "| tstats count where index=cyberlab", **WIN})
    assert int(c["results"][0]["count"]) > 9000
