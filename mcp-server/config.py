"""Configuration loaded from environment variables (never from source)."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _int(name: str, default: int) -> int:
    v = os.environ.get(name)
    return int(v) if v not in (None, "") else default


@dataclass(frozen=True)
class Settings:
    splunk_host: str
    splunk_port: int
    splunk_username: str
    splunk_password: str
    splunk_ca_bundle: str | None
    allowed_indexes: frozenset[str]
    default_index: str
    mcp_host: str
    mcp_port: int
    mcp_auth_token: str
    allowed_hosts: tuple[str, ...]
    audit_log: str | None
    # Limits
    max_results: int
    default_results: int
    max_sample_events: int
    max_window_days: int
    search_timeout_s: int
    max_value_chars: int
    max_response_chars: int

    @property
    def splunk_base_url(self) -> str:
        return f"https://{self.splunk_host}:{self.splunk_port}"


def load_settings() -> Settings:
    required = ["SPLUNK_USERNAME", "SPLUNK_PASSWORD", "MCP_AUTH_TOKEN"]
    missing = [k for k in required if not os.environ.get(k)]
    if missing:
        raise RuntimeError(f"Missing required environment variables: {', '.join(missing)}")
    token = os.environ["MCP_AUTH_TOKEN"]
    if len(token) < 24:
        raise RuntimeError("MCP_AUTH_TOKEN must be at least 24 characters.")
    allowed = frozenset(i.strip().lower() for i in os.environ.get("MCP_ALLOWED_INDEXES", "cyberlab").split(",") if i.strip())
    default_index = os.environ.get("MCP_DEFAULT_INDEX", sorted(allowed)[0])
    port = _int("MCP_PORT", 8001)
    hosts = os.environ.get(
        "MCP_ALLOWED_HOSTS",
        f"mcp-server:{port},localhost:{port},127.0.0.1:{port},mcp-server,localhost,127.0.0.1",
    )
    return Settings(
        splunk_host=os.environ.get("SPLUNK_HOST", "localhost"),
        splunk_port=_int("SPLUNK_PORT", 8089),
        splunk_username=os.environ["SPLUNK_USERNAME"],
        splunk_password=os.environ["SPLUNK_PASSWORD"],
        splunk_ca_bundle=os.environ.get("SPLUNK_CA_BUNDLE") or None,
        allowed_indexes=allowed,
        default_index=default_index,
        mcp_host=os.environ.get("MCP_HOST", "127.0.0.1"),
        mcp_port=port,
        mcp_auth_token=token,
        allowed_hosts=tuple(h.strip() for h in hosts.split(",") if h.strip()),
        audit_log=os.environ.get("MCP_AUDIT_LOG") or None,
        max_results=_int("MCP_MAX_RESULTS", 500),
        default_results=_int("MCP_DEFAULT_RESULTS", 100),
        max_sample_events=_int("MCP_MAX_SAMPLE_EVENTS", 20),
        max_window_days=_int("MCP_MAX_WINDOW_DAYS", 400),
        search_timeout_s=_int("MCP_SEARCH_TIMEOUT_S", 60),
        max_value_chars=_int("MCP_MAX_VALUE_CHARS", 2000),
        max_response_chars=_int("MCP_MAX_RESPONSE_CHARS", 60000),
    )
