#!/usr/bin/env python3
"""Idempotent Splunk bootstrap (run by 'make setup' / 'make start').

1. Waits for splunkd.
2. Verifies the cyberlab index and the cyberlab_mcp role (from the bundled app).
3. Creates/updates the MCP service account (role cyberlab_mcp only).
4. Restricts the HEC token to the cyberlab index.
5. Verifies the MCP account can authenticate, create a search job and read
   results, and that it CANNOT search other indexes.
"""

from __future__ import annotations

import sys

from splunklab import HTTPError, Splunk, admin, load_env, wait_for_splunk


def main() -> int:
    env = load_env()
    print("[bootstrap] waiting for Splunk management API ...")
    wait_for_splunk(env)
    a = admin(env)
    info = a.request("GET", "/services/server/info")["entry"][0]["content"]
    print(f"[bootstrap] Splunk {info['version']} ({info.get('cpu_arch')}), licence group: {info.get('activeLicenseGroup')}")
    if info.get("isFree"):
        print("[bootstrap] WARNING: Splunk Free licence active - authentication/RBAC are disabled in Free; "
              "the MCP account restriction cannot be enforced by Splunk. See docs/installation.md.")

    # index + role come from splunk/apps/cyberlab
    a.request("GET", "/services/data/indexes/cyberlab")
    role = a.request("GET", "/services/authorization/roles/cyberlab_mcp")["entry"][0]["content"]
    assert role["srchIndexesAllowed"] == ["cyberlab"], role["srchIndexesAllowed"]
    assert role["imported_roles"] == [], role["imported_roles"]
    print(f"[bootstrap] role cyberlab_mcp: indexes={role['srchIndexesAllowed']} capabilities={role['capabilities']}")

    user, pw = env["SPLUNK_MCP_USER"], env["SPLUNK_MCP_PASSWORD"]
    try:
        a.request("GET", f"/services/authentication/users/{user}")
        a.request("POST", f"/services/authentication/users/{user}", data={"password": pw, "roles": "cyberlab_mcp", "force-change-pass": "0"})
        print(f"[bootstrap] updated service account '{user}'")
    except HTTPError as e:
        if e.status != 404:
            raise
        a.request("POST", "/services/authentication/users", data={"name": user, "password": pw, "roles": "cyberlab_mcp", "force-change-pass": "0", "realname": "Cyberlab MCP service account"})
        print(f"[bootstrap] created service account '{user}'")

    a.request("POST", "/servicesNS/nobody/splunk_httpinput/data/inputs/http/splunk_hec_token", data={"index": "cyberlab", "indexes": "cyberlab"})
    print("[bootstrap] HEC token restricted to index=cyberlab")

    m = Splunk(user, pw)
    me = m.request("GET", "/services/authentication/current-context")["entry"][0]["content"]
    assert me["roles"] == ["cyberlab_mcp"], me["roles"]
    rows = m.search("| makeresults | eval ok=1")
    assert rows and rows[0].get("ok") == "1"
    blocked = m.search("| eventcount summarize=false index=* | table index")
    visible = sorted({r["index"] for r in blocked})
    if any(i != "cyberlab" for i in visible):
        print(f"[bootstrap] ERROR: MCP account can see indexes {visible}")
        return 1
    internal = m.search("search index=_internal | head 1")
    if internal:
        print("[bootstrap] ERROR: MCP account can read _internal")
        return 1
    print(f"[bootstrap] MCP account OK: roles={me['roles']} searchable indexes={visible or ['cyberlab (empty)']} _internal blocked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
