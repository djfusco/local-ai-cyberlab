"""Scenario 3 - Unusual outbound network activity.

build-01 (10.20.2.40) beacons to 203.0.113.145:8443 roughly every 5 minutes
(+/- jitter) with tiny payloads from day 2 14:00 for ~30 hours, then
performs one large upload (~350 MB) on day 3 at 21:13 UTC. The destination is
never contacted by any other host, uses an uncommon port, and is not among
the environment's known SaaS/mirror destinations. No authentication anomaly
accompanies it, so the initial infection vector is NOT visible in these logs.
"""
from datetime import timedelta

BEACON_DST = "203.0.113.145"
SRC = "10.20.2.40"


def inject(ctx):
    rng = ctx.rng
    t = ctx.day(2) + timedelta(hours=14, minutes=3, seconds=11)
    end = t + timedelta(hours=30)
    n = 0
    while t < end and n < 160:
        # Not every beacon is logged by the firewall (session sampling), ~45%.
        if rng.random() < 0.45:
            ctx.fw(t, fw="edge-fw01", action="allowed", proto="tcp", src=SRC, sport=ctx.port(), dst=BEACON_DST, dport=8443,
                   bytes_out=rng.randint(310, 420), bytes_in=rng.randint(180, 260), duration=rng.randint(0, 2),
                   rule="outbound-any", direction="outbound", tags=["attack:beacon"])
            n += 1
        t += timedelta(seconds=300 + rng.randint(-25, 25))
    big = ctx.day(3) + timedelta(hours=21, minutes=13, seconds=40)
    ctx.fw(big, fw="edge-fw01", action="allowed", proto="tcp", src=SRC, sport=ctx.port(), dst=BEACON_DST, dport=8443,
           bytes_out=351_000_000, bytes_in=410_000, duration=1720, rule="outbound-any", direction="outbound",
           tags=["attack:large_upload"])
    # Benign look-alike: a developer laptop downloads a large ISO from the package mirror.
    ctx.fw(ctx.day(2) + timedelta(hours=10, minutes=5), fw="edge-fw01", action="allowed", proto="tcp", src="10.10.5.24",
           sport=ctx.port(), dst="198.51.100.10", dport=443, bytes_out=120_000, bytes_in=4_200_000_000, duration=900,
           rule="outbound-web", direction="outbound", app="ssl", tags=["benign:large_download"])


def ground_truth(ctx, summarise):
    ev = ctx.events
    return {
        "title": "Suspected C2 beaconing and large upload from build-01",
        "incident_present": True,
        "severity": "high",
        "expected_conclusion": "build-01 (10.20.2.40) shows periodic ~5-minute connections to 203.0.113.145:8443 with tiny, uniform payloads (beaconing) followed by a ~350 MB upload to the same destination. Likely compromise/exfiltration; infection vector is not visible in the available logs.",
        "expected_findings": [
            {"id": "F1", "finding": "Periodic (~300 s, low jitter) small outbound sessions from 10.20.2.40 to 203.0.113.145:8443", **summarise(ev, "attack:beacon")},
            {"id": "F2", "finding": "Single ~351 MB outbound upload from 10.20.2.40 to 203.0.113.145:8443", **summarise(ev, "attack:large_upload")},
        ],
        "relevant_accounts": [],
        "relevant_hosts": ["build-01"],
        "relevant_ips": {"source": SRC, "destination": BEACON_DST},
        "expected_correlations": [
            "cyberlab:firewall only; no matching linux_secure anomaly for build-01 (normal developer/ansible logins only)",
            "203.0.113.145 contacted by no other internal host",
        ],
        "known_benign_anomalies": [
            {"id": "large_iso_download", "description": "10.10.5.24 (dev.patel) downloads ~4.2 GB from the OS package mirror 198.51.100.10. Large but inbound and to a known mirror.", **summarise(ev, "benign:large_download")},
        ],
        "expected_limitations": [
            "No process/endpoint telemetry: cannot identify the beaconing process.",
            "No DNS/proxy logs; cannot see domain names or TLS details.",
            "Firewall logs are sampled, so not every beacon is recorded.",
            "Initial access vector is not visible in auth or web logs.",
        ],
    }
