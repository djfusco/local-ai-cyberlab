#!/usr/bin/env python3
"""Load generated datasets into Splunk via the HTTP Event Collector (HEC).

  python scripts/ingest.py                         # loads the primary scenario (suspicious-account)
  python scripts/ingest.py --scenario baseline
  python scripts/ingest.py --scenario all --allow-mixed
  python scripts/ingest.py --status

Uses the documented HEC /services/collector/event endpoint over TLS (verified
against the lab CA). Each event carries its original timestamp ("time"),
host, sourcetype, and two indexed fields: event_id and lab_dataset.

Duplicate protection: before sending, the script asks Splunk which
lab_dataset values are already indexed and refuses to load a dataset twice.
By default it also refuses to mix scenarios in the index (each scenario is
meant to be investigated on its own); use 'make reset' to switch scenarios.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from splunklab import ROOT, admin, dataset_counts, load_env, sourcetype_counts, ssl_ctx  # noqa: E402

GEN = ROOT / "datasets" / "generated"
SCENARIO_ORDER = ["baseline", "suspicious-account", "unusual-outbound", "suspicious-web", "benign-anomalies"]
BATCH = 500


def manifest(scenario: str) -> dict:
    p = GEN / scenario / "manifest.json"
    if not p.exists():
        raise SystemExit(f"ERROR: {p} not found - run 'make generate-data' first.")
    return json.loads(p.read_text())


def send_batch(token: str, lines: list[str]) -> None:
    body = "\n".join(lines).encode()
    req = urllib.request.Request("https://localhost:8088/services/collector/event", data=body, method="POST",
                                 headers={"Authorization": f"Splunk {token}", "Content-Type": "application/json"})
    for attempt in range(5):
        try:
            with urllib.request.urlopen(req, context=ssl_ctx(), timeout=60) as r:
                resp = json.loads(r.read().decode())
                if resp.get("code") != 0:
                    raise SystemExit(f"HEC error: {resp}")
                return
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")
            if e.code in (503, 429) and attempt < 4:
                time.sleep(2 ** attempt)
                continue
            raise SystemExit(f"HEC HTTP {e.code}: {detail[:300]}") from None


def ingest(scenario: str, env: dict, allow_mixed: bool) -> bool:
    m = manifest(scenario)
    ds = m["lab_dataset"]
    a = admin(env)
    present = dataset_counts(a)
    if present.get(ds):
        print(f"[ingest] SKIP {scenario}: lab_dataset={ds} already indexed ({present[ds]} events). Use 'make reset' to reload.")
        return True
    others = {k: v for k, v in present.items() if k != ds}
    if others and not allow_mixed:
        raise SystemExit(f"[ingest] REFUSED: index already contains other dataset(s) {others}. "
                         "Run 'make reset' first, or pass --allow-mixed to combine scenarios.")

    path = GEN / scenario / "events.jsonl"
    lines = [ln for ln in path.read_text().splitlines() if ln.strip()]
    for ln in lines[:1]:
        e = json.loads(ln)
        assert e["index"] == "cyberlab" and e["fields"]["lab_dataset"] == ds
    t0 = time.time()
    for i in range(0, len(lines), BATCH):
        send_batch(env["SPLUNK_HEC_TOKEN"], lines[i : i + BATCH])
    print(f"[ingest] sent {len(lines)} events for {scenario} ({ds}) in {time.time() - t0:.1f}s; verifying ...")

    expected = {k: v for k, v in m["counts"].items() if k != "total"}
    deadline = time.time() + 180
    got: dict[str, int] = {}
    while time.time() < deadline:
        got = sourcetype_counts(a, dataset=ds)
        if got == expected:
            break
        time.sleep(3)
    ok = got == expected
    print(f"[ingest] {'OK ' if ok else 'MISMATCH'} {scenario}: expected {expected} indexed {got}")
    return ok


def status(env: dict) -> None:
    a = admin(env)
    present = dataset_counts(a)
    names = {manifest(s)["lab_dataset"]: s for s in SCENARIO_ORDER if (GEN / s / "manifest.json").exists()}
    if not present:
        print("[status] index cyberlab is empty")
    for ds, n in sorted(present.items()):
        print(f"[status] {ds} ({names.get(ds, '?')}): {n} events  {sourcetype_counts(a, dataset=ds)}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scenario", default="suspicious-account", choices=["all", *SCENARIO_ORDER])
    ap.add_argument("--allow-mixed", action="store_true", help="allow several scenarios in the index at once")
    ap.add_argument("--status", action="store_true", help="show what is currently indexed")
    a = ap.parse_args()
    env = load_env()
    if a.status:
        status(env)
        return 0
    names = SCENARIO_ORDER if a.scenario == "all" else [a.scenario]
    if len(names) > 1 and not a.allow_mixed:
        ap.error("--scenario all requires --allow-mixed")
    ok = all([ingest(n, env, a.allow_mixed) for n in names])
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
