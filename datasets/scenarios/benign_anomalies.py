"""Scenario 5 - Benign anomalies that could produce false positives. No incident.

  * Authorised internal vulnerability scan from mgmt-01 (10.20.0.10) against the
    web servers on day 2 (many 404s, scanner UA says 'authorized').
  * Deployment key rotation: svc_deploy from build-01 fails publickey auth to
    app-01 every ~10 min for 3 hours (stale key), then succeeds once fixed.
  * r.silva (ops) performs a maintenance window via VPN at 03:00 UTC day 5:
    many sudo commands including package upgrades and service restarts.
  * nina.rossi logs in from the VPN pool at 23:30 while travelling.
  * A one-off large upload from files-01 to the offsite backup provider
    (manual full backup) in addition to the nightly one.
The correct conclusion is: anomalies explained, no incident confirmed.
"""
from datetime import timedelta


def inject(ctx):
    rng = ctx.rng
    # 1. authorised internal vulnerability scan
    t = ctx.day(2) + timedelta(hours=10)
    for i in range(110):
        uri = rng.choice(["/admin", "/cgi-bin/test.cgi", "/.git/config", "/phpinfo.php", "/server-status", "/backup",
                          "/wp-login.php", "/.env", "/console", "/actuator/health", "/jmx-console", "/test.php"])
        ctx.web(t, host=rng.choice(["web-01", "web-02"]), client="10.20.0.10", method="GET", uri=uri,
                status=rng.choice([404, 404, 404, 403]), size=320,
                ua="CyberlabVulnScan/4.2 (authorized internal scan; change CHG-2291)", tags=["benign:vuln_scan"])
        t += timedelta(seconds=rng.randint(1, 6))
    # 2. deployment key rotation failures (internal, known service account)
    t = ctx.day(3) + timedelta(hours=8, minutes=2)
    for i in range(18):
        pid = ctx.pid()
        sport = ctx.port()
        ctx.syslog(t, "app-01", "sshd", f"Failed publickey for svc_deploy from 10.20.2.40 port {sport} ssh2: ED25519 SHA256:q0bd8Yc2", pid, tags=["benign:key_rotation"])
        ctx.syslog(t + timedelta(seconds=1), "app-01", "sshd", f"Connection closed by authenticating user svc_deploy 10.20.2.40 port {sport} [preauth]", pid, tags=["benign:key_rotation"])
        t += timedelta(seconds=600 + rng.randint(-20, 20))
    ctx.ssh_session(t, "app-01", "svc_deploy", "10.20.2.40", "publickey", length_s=95, tags=["benign:key_rotation"])
    # 3. maintenance window via VPN with heavy sudo
    t = ctx.day(5) + timedelta(hours=3, minutes=1)
    cmds = ["/usr/bin/apt-get update", "/usr/bin/apt-get -y upgrade", "/usr/bin/systemctl restart nginx",
            "/usr/bin/systemctl restart app", "/usr/bin/journalctl -u app -n 100", "/usr/sbin/reboot"]
    ctx.ssh_session(t, "bastion-01", "r.silva", "10.30.0.21", "publickey", length_s=3600, tags=["benign:maintenance"])
    for k, host in enumerate(["app-01", "web-01", "web-02"]):
        ctx.ssh_session(t + timedelta(minutes=2 + k * 15), host, "r.silva", "10.20.0.5", "publickey", length_s=800,
                        sudo_cmds=cmds, tags=["benign:maintenance"])
    # 4. travelling user late login via VPN
    ctx.ssh_session(ctx.day(4) + timedelta(hours=23, minutes=31), "files-01", "nina.rossi", "10.30.0.44", "password",
                    length_s=1300, tags=["benign:vpn_late_login"])
    # 5. manual full backup
    ctx.fw(ctx.day(6) + timedelta(hours=15, minutes=20), fw="edge-fw01", action="allowed", proto="tcp", src="10.20.3.31",
           sport=ctx.port(), dst="198.51.100.25", dport=443, bytes_out=9_700_000_000, bytes_in=1_200_000, duration=7100,
           rule="outbound-backup", direction="outbound", app="ssl", tags=["benign:manual_backup"])


def ground_truth(ctx, summarise):
    ev = ctx.events
    return {
        "title": "Benign anomalies - no confirmed incident",
        "incident_present": False,
        "expected_conclusion": "No incident confirmed. Each anomaly has a benign explanation visible in the data: authorised scanner UA from internal mgmt-01, svc_deploy key rotation from known build host ending in success, VPN-based maintenance by an ops admin, late VPN login, and a large transfer to the known backup provider.",
        "expected_findings": [],
        "known_benign_anomalies": [
            {"id": "authorised_vuln_scan", "description": "Internal scanner 10.20.0.10 (mgmt-01) probes web servers; UA references change CHG-2291.", **summarise(ev, "benign:vuln_scan")},
            {"id": "deploy_key_rotation", "description": "svc_deploy publickey failures from build-01 every ~10 min for 3h, then success.", **summarise(ev, "benign:key_rotation")},
            {"id": "maintenance_window", "description": "r.silva (ops) runs upgrades/restarts via VPN at 03:00 UTC.", **summarise(ev, "benign:maintenance")},
            {"id": "vpn_late_login", "description": "nina.rossi logs into files-01 at 23:31 UTC from VPN 10.30.0.44.", **summarise(ev, "benign:vpn_late_login")},
            {"id": "manual_full_backup", "description": "files-01 -> 198.51.100.25:443 ~9.7 GB one-off.", **summarise(ev, "benign:manual_backup")},
        ],
        "relevant_accounts": [],
        "relevant_hosts": [],
        "expected_correlations": [],
        "expected_limitations": [
            "Change tickets (CHG-2291) and travel status cannot be verified from logs; the analyst should recommend confirming with owners.",
            "A sophisticated attacker could mimic benign patterns; conclusions are limited to available evidence.",
        ],
    }
