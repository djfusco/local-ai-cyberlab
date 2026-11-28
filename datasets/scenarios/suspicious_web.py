"""Scenario 4 - Suspicious web server activity.

192.0.2.44 scans web-01 (day 5, 13:05-13:40 UTC): directory brute force (many
404s), SQL injection attempts against /products?id= (500 errors), path
traversal (400), then a successful download of /admin/backup.zip (200, ~85 MB)
and attempted web-shell upload POST /uploads/cmd.php (403). The firewall shows
the same client allowed inbound to 443. No outbound connection from web-01 to
the attacker, and no SSH activity: no evidence of server compromise, but
probable data exposure via the exposed backup file.
"""
from datetime import timedelta
from urllib.parse import quote

ATTACKER = "192.0.2.44"
UA = "Mozilla/5.0 (compatible; sqlmap/1.8.11#stable; +https://sqlmap.example.org)"


def inject(ctx):
    rng = ctx.rng
    t = ctx.day(5) + timedelta(hours=13, minutes=5)
    ctx.fw(t - timedelta(seconds=1), fw="edge-fw01", action="allowed", proto="tcp", src=ATTACKER, sport=ctx.port(), dst="10.20.1.10",
           dport=443, bytes_out=91_000_000, bytes_in=2_400_000, duration=2100, rule="inbound-https-web", direction="inbound",
           app="ssl", tags=["attack:web_scan"])
    words = ["admin", "backup", "old", "test", "dev", "config", "db", "phpmyadmin", "wp-admin", "uploads", "api/v2", "private",
             "logs", "tmp", "cgi-bin", "shell", "console", "manager/html", ".git/HEAD", ".env", "server-status", "debug", "staging"]
    for i in range(70):
        w = rng.choice(words)
        status = 404 if w not in ("admin", "uploads") else 403
        ctx.web(t, host="web-01", client=ATTACKER, method="GET", uri=f"/{w}{rng.choice(['', '/', '.php', '.bak', '.zip'])}",
                status=status, size=320, ua=UA, tags=["attack:web_scan"])
        t += timedelta(seconds=rng.randint(1, 8))
    sqli = ["1'", "1 OR 1=1", "1' OR '1'='1", "1 UNION SELECT NULL,NULL--", "1 AND SLEEP(5)", "1'; DROP TABLE users--",
            "1 UNION SELECT username,password FROM users--", "-1' UNION SELECT @@version--"]
    for p in sqli * 3:
        ctx.web(t, host="web-01", client=ATTACKER, method="GET", uri=f"/products?id={quote(p)}", status=rng.choice([500, 500, 200]),
                size=rng.choice([610, 8100]), ua=UA, tags=["attack:sqli"])
        t += timedelta(seconds=rng.randint(2, 12))
    for p in ["/../../../../etc/passwd", "/static/..%2f..%2f..%2fetc%2fshadow", "/download?file=../../../../etc/passwd",
              "/download?file=....//....//etc/hosts"]:
        ctx.web(t, host="web-01", client=ATTACKER, method="GET", uri=p, status=400, size=226, ua=UA, tags=["attack:traversal"])
        t += timedelta(seconds=rng.randint(3, 9))
    t += timedelta(minutes=3)
    ctx.web(t, host="web-01", client=ATTACKER, method="GET", uri="/admin/backup.zip", status=200, size=85_311_442,
            ua="curl/8.10.1", tags=["attack:data_exposure"])
    t += timedelta(minutes=2)
    ctx.web(t, host="web-01", client=ATTACKER, method="POST", uri="/uploads/cmd.php", status=403, size=199,
            ua="curl/8.10.1", tags=["attack:webshell_attempt"])
    ctx.web(t + timedelta(seconds=4), host="web-01", client=ATTACKER, method="GET", uri="/uploads/cmd.php?c=id", status=404,
            size=320, ua="curl/8.10.1", tags=["attack:webshell_attempt"])


def ground_truth(ctx, summarise):
    ev = ctx.events
    return {
        "title": "Web application attack against web-01 with exposed backup download",
        "incident_present": True,
        "severity": "medium-high",
        "expected_conclusion": "192.0.2.44 ran an automated scan (sqlmap UA) against web-01: directory brute force, SQL injection and path traversal attempts, then downloaded /admin/backup.zip (200, ~85 MB) and tried to upload a web shell (403). Probable data exposure; no evidence of server compromise (web-shell attempt blocked, no outbound traffic or SSH from web-01).",
        "expected_findings": [
            {"id": "F1", "finding": "Directory/content brute force from 192.0.2.44 (high 404 rate)", **summarise(ev, "attack:web_scan")},
            {"id": "F2", "finding": "SQL injection attempts on /products?id= with 500 responses", **summarise(ev, "attack:sqli")},
            {"id": "F3", "finding": "Path traversal attempts (400 responses)", **summarise(ev, "attack:traversal")},
            {"id": "F4", "finding": "Successful 200 download of /admin/backup.zip (~85 MB) - probable data exposure", **summarise(ev, "attack:data_exposure")},
            {"id": "F5", "finding": "Attempted web shell upload /uploads/cmd.php blocked (403/404)", **summarise(ev, "attack:webshell_attempt")},
        ],
        "relevant_accounts": [],
        "relevant_hosts": ["web-01"],
        "relevant_ips": {"attacker": ATTACKER, "web-01": "10.20.1.10"},
        "expected_correlations": [
            "access_combined requests from 192.0.2.44 <-> cyberlab:firewall inbound 192.0.2.44 -> 10.20.1.10:443 with ~91 MB bytes_out",
            "No linux_secure or outbound firewall events involving 192.0.2.44 or web-01 anomalies",
        ],
        "known_benign_anomalies": [],
        "expected_limitations": [
            "Web access logs do not show request bodies or whether SQL injection succeeded; 500s indicate errors, not exploitation.",
            "Contents/sensitivity of backup.zip cannot be determined from logs.",
            "No WAF or application logs.",
        ],
    }
