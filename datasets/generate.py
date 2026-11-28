#!/usr/bin/env python3
"""Reproducible synthetic security log generator for the local AI cyberlab.

Produces, per scenario:
  datasets/generated/<scenario>/events.jsonl   HEC-ready events (one JSON per line)
  datasets/ground-truth/<scenario>.json         hidden answer key (never indexed)

Three sourcetypes are generated:
  linux_secure        sshd / sudo / pam / useradd syslog lines   (~6,000)
  cyberlab:firewall   key=value perimeter + core firewall logs   (~2,500)
  access_combined     Apache/nginx combined access logs          (~1,500)

All people, hosts and domains are fictional. Internal addresses use RFC 1918
ranges; external addresses use the RFC 5737 documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). No real credentials exist.

Usage:
  python datasets/generate.py --scenario all
  python datasets/generate.py --scenario suspicious-account --seed 7 --start 2026-11-16 --days 7
"""

from __future__ import annotations

import argparse
import importlib
import json
import random
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

SCENARIOS = {
    # scenario id         -> (module, opaque lab_dataset tag written to Splunk)
    "baseline":            ("scenarios.baseline", "lab01"),
    "suspicious-account":  ("scenarios.suspicious_account", "lab02"),
    "unusual-outbound":    ("scenarios.unusual_outbound", "lab03"),
    "suspicious-web":      ("scenarios.suspicious_web", "lab04"),
    "benign-anomalies":    ("scenarios.benign_anomalies", "lab05"),
}

TARGETS = {"linux_secure": 6000, "cyberlab:firewall": 2500, "access_combined": 1500}

# ---------------------------------------------------------------------------
# Fictional environment
# ---------------------------------------------------------------------------

SERVERS = {
    "bastion-01": "10.20.0.5",
    "mgmt-01": "10.20.0.10",
    "web-01": "10.20.1.10",
    "web-02": "10.20.1.11",
    "app-01": "10.20.2.20",
    "build-01": "10.20.2.40",
    "db-01": "10.20.3.30",
    "files-01": "10.20.3.31",
}
LOGIN_SERVERS = ["bastion-01", "app-01", "build-01", "db-01", "files-01", "web-01", "web-02"]
WEB_SERVERS = ["web-01", "web-02"]
DNS_SERVER = "10.20.0.53"
LB_IP = "10.20.1.2"

# user -> (workstation ip, role, typical servers)
USERS = {
    "alice.nguyen":   ("10.10.5.21", "dev",   ["app-01", "build-01"]),
    "ben.carter":     ("10.10.5.22", "dev",   ["app-01", "build-01"]),
    "chloe.dubois":   ("10.10.5.23", "dev",   ["build-01", "app-01"]),
    "dev.patel":      ("10.10.5.24", "dev",   ["build-01"]),
    "emma.schulz":    ("10.10.5.25", "dba",   ["db-01"]),
    "farid.haddad":   ("10.10.5.26", "dba",   ["db-01", "files-01"]),
    "grace.kim":      ("10.10.5.27", "web",   ["web-01", "web-02"]),
    "hugo.lindqvist": ("10.10.5.28", "web",   ["web-01", "web-02"]),
    "isla.moreau":    ("10.10.5.29", "dev",   ["app-01"]),
    "j.park":         ("10.10.5.30", "dev",   ["app-01", "build-01"]),
    "kai.tanaka":     ("10.10.5.31", "ops",   ["bastion-01", "app-01", "web-01", "db-01"]),
    "lena.fischer":   ("10.10.5.32", "ops",   ["bastion-01", "files-01", "db-01"]),
    "m.okafor":       ("10.10.5.33", "analyst", ["files-01"]),
    "nina.rossi":     ("10.10.5.34", "analyst", ["files-01"]),
    "omar.siddiqui":  ("10.10.5.35", "dev",   ["build-01"]),
    "priya.raman":    ("10.10.5.36", "web",   ["web-01"]),
    "quinn.obrien":   ("10.10.5.37", "dev",   ["app-01"]),
    "r.silva":        ("10.10.5.38", "ops",   ["bastion-01", "app-01", "build-01", "files-01"]),
    "sara.holm":      ("10.10.5.39", "analyst", ["files-01"]),
    "tomas.novak":    ("10.10.5.40", "dba",   ["db-01"]),
}
ADMIN_ROLES = {"ops", "dba"}
VPN_POOL = [f"10.30.0.{i}" for i in range(10, 60)]

SERVICE_ACCOUNTS = {
    # account: (source host, target servers, auth method)
    "ansible":    ("mgmt-01", LOGIN_SERVERS, "publickey"),
    "svc_backup": ("files-01", ["db-01", "app-01", "web-01", "web-02"], "publickey"),
    "nagios":     ("mgmt-01", LOGIN_SERVERS, "publickey"),
}

# External destinations that are normal for this environment.
KNOWN_EXTERNAL = {
    "198.51.100.10": "os-package-mirror",
    "198.51.100.11": "os-package-mirror",
    "198.51.100.25": "offsite-backup-provider",
    "198.51.100.40": "saas-ticketing",
    "198.51.100.41": "saas-email",
    "198.51.100.60": "code-hosting",
    "192.0.2.80":    "cdn-edge",
    "192.0.2.81":    "cdn-edge",
    "192.0.2.90":    "time-ntp",
}

# IPs reserved for scenario injections: never used by the baseline.
RESERVED_EXTERNAL = {
    "203.0.113.77", "198.51.100.200", "203.0.113.145", "192.0.2.44", "203.0.113.99",
}

WEB_PATHS = [
    ("/", 200, 5200), ("/index.html", 200, 5200), ("/products", 200, 14200), ("/products/1042", 200, 8100),
    ("/products/2210", 200, 8050), ("/about", 200, 3900), ("/contact", 200, 3400), ("/blog", 200, 11800),
    ("/blog/securing-ssh", 200, 9600), ("/static/css/site.css", 200, 22100), ("/static/js/app.js", 200, 61000),
    ("/static/img/logo.png", 200, 12800), ("/api/v1/catalog", 200, 18300), ("/api/v1/cart", 200, 900),
    ("/login", 200, 4100), ("/favicon.ico", 200, 1150), ("/robots.txt", 200, 120), ("/sitemap.xml", 200, 2400),
    ("/products/9999", 404, 320), ("/old-page.html", 404, 320), ("/api/v1/checkout", 302, 0),
]
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
    "Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36",
    "Mozilla/5.0 (compatible; ExampleBot/2.1; +https://bot.example.com/)",
]
SCANNER_USERNAMES = ["admin", "root", "test", "oracle", "ubuntu", "user", "postgres", "guest", "pi", "ftpuser", "git", "support"]


# ---------------------------------------------------------------------------
# Generation context
# ---------------------------------------------------------------------------

@dataclass
class Event:
    time: datetime
    sourcetype: str
    host: str
    raw: str
    tags: list[str] = field(default_factory=list)
    event_id: str = ""


class Ctx:
    def __init__(self, seed: int, start: datetime, days: int, scenario: str, dataset: str):
        self.rng = random.Random(f"{seed}:{scenario}")
        self.start = start
        self.days = days
        self.end = start + timedelta(days=days)
        self.scenario = scenario
        self.dataset = dataset
        self.events: list[Event] = []
        self._pid = 1000

    # -- primitives --------------------------------------------------------
    def pid(self) -> int:
        self._pid += self.rng.randint(1, 37)
        if self._pid > 64000:
            self._pid = 1000
        return self._pid

    def port(self) -> int:
        return self.rng.randint(32768, 60999)

    def day(self, n: int) -> datetime:
        """Midnight UTC of day n (0-based) of the generated window."""
        return self.start + timedelta(days=n)

    def rand_time(self, business: bool = False) -> datetime:
        while True:
            t = self.start + timedelta(seconds=int(self.rng.uniform(0, (self.end - self.start).total_seconds())))
            if not business:
                return t
            weekday = t.weekday() < 5
            # Business hours 07-19 UTC, weekdays; allow ~8% off-hours activity.
            if (weekday and 7 <= t.hour < 19) or self.rng.random() < 0.08:
                return t

    def ext_ip(self) -> str:
        while True:
            net = self.rng.choice(["192.0.2", "198.51.100", "203.0.113"])
            ip = f"{net}.{self.rng.randint(1, 254)}"
            if ip not in RESERVED_EXTERNAL and ip not in KNOWN_EXTERNAL:
                return ip

    # -- emitters ----------------------------------------------------------
    def syslog(self, t: datetime, host: str, proc: str, msg: str, pid: int | None = None, tags=None) -> Event:
        p = f"[{pid}]" if pid is not None else ""
        raw = f"{t:%b} {t.day:>2} {t:%H:%M:%S} {host} {proc}{p}: {msg}"
        e = Event(t, "linux_secure", host, raw, list(tags or []))
        self.events.append(e)
        return e

    def fw(self, t: datetime, *, fw: str, action: str, proto: str, src: str, sport: int, dst: str, dport: int,
           bytes_out: int = 0, bytes_in: int = 0, duration: int = 0, rule: str, direction: str, app: str = "", tags=None) -> Event:
        raw = (f"{t:%Y-%m-%dT%H:%M:%SZ} fw={fw} action={action} proto={proto} src_ip={src} src_port={sport} "
               f"dest_ip={dst} dest_port={dport} bytes_out={bytes_out} bytes_in={bytes_in} duration={duration} "
               f"rule={rule} direction={direction}" + (f" app={app}" if app else ""))
        e = Event(t, "cyberlab:firewall", fw, raw, list(tags or []))
        self.events.append(e)
        return e

    def web(self, t: datetime, *, host: str, client: str, method: str, uri: str, status: int, size: int,
            referer: str = "-", ua: str | None = None, user: str = "-", tags=None) -> Event:
        ua = ua or self.rng.choice(USER_AGENTS)
        raw = f'{client} - {user} [{t:%d/%b/%Y:%H:%M:%S} +0000] "{method} {uri} HTTP/1.1" {status} {size} "{referer}" "{ua}"'
        e = Event(t, "access_combined", host, raw, list(tags or []))
        self.events.append(e)
        return e

    # -- composite activities ------------------------------------------------
    def ssh_session(self, t: datetime, host: str, user: str, src: str, method: str = "publickey",
                    length_s: int | None = None, sudo_cmds: list[str] | None = None, tags=None) -> datetime:
        pid = self.pid()
        sport = self.port()
        self.syslog(t, host, "sshd", f"Accepted {method} for {user} from {src} port {sport} ssh2", pid, tags)
        self.syslog(t, host, "sshd", f"pam_unix(sshd:session): session opened for user {user}(uid={self._uid(user)}) by (uid=0)", pid, tags)
        length = length_s if length_s is not None else int(self.rng.expovariate(1 / 1500)) + 20
        cur = t
        for cmd in sudo_cmds or []:
            cur = cur + timedelta(seconds=self.rng.randint(20, max(21, length // max(1, len(sudo_cmds)))))
            self.sudo(cur, host, user, cmd, tags=tags)
        end = t + timedelta(seconds=length)
        if end < self.end:
            self.syslog(end, host, "sshd", f"Received disconnect from {src} port {sport}:11: disconnected by user", pid, tags)
            self.syslog(end, host, "sshd", f"Disconnected from user {user} {src} port {sport}", pid, tags)
            self.syslog(end, host, "sshd", f"pam_unix(sshd:session): session closed for user {user}", pid, tags)
        return end

    def sudo(self, t: datetime, host: str, user: str, cmd: str, run_as: str = "root", tags=None) -> None:
        self.syslog(t, host, "sudo", f"{user} : TTY=pts/{self.rng.randint(0, 4)} ; PWD=/home/{user} ; USER={run_as} ; COMMAND={cmd}", None, tags)
        self.syslog(t, host, "sudo", f"pam_unix(sudo:session): session opened for user {run_as}(uid=0) by {user}(uid={self._uid(user)})", None, tags)
        self.syslog(t + timedelta(seconds=self.rng.randint(1, 30)), host, "sudo", f"pam_unix(sudo:session): session closed for user {run_as}", None, tags)

    def failed_password(self, t: datetime, host: str, user: str, src: str, invalid: bool = False, tags=None) -> None:
        pid = self.pid()
        sport = self.port()
        if invalid:
            self.syslog(t, host, "sshd", f"Invalid user {user} from {src} port {sport}", pid, tags)
            self.syslog(t + timedelta(seconds=1), host, "sshd", f"Failed password for invalid user {user} from {src} port {sport} ssh2", pid, tags)
        else:
            self.syslog(t, host, "sshd", f"Failed password for {user} from {src} port {sport} ssh2", pid, tags)
        self.syslog(t + timedelta(seconds=2), host, "sshd", f"Connection closed by {'invalid user ' + user + ' ' if invalid else 'authenticating user ' + user + ' '}{src} port {sport} [preauth]", pid, tags)

    def _uid(self, user: str) -> int:
        if user == "root":
            return 0
        return 1000 + (sum(ord(c) for c in user) % 900)


# ---------------------------------------------------------------------------
# Baseline (normal) activity shared by all scenarios
# ---------------------------------------------------------------------------

def count(ctx: Ctx, st: str) -> int:
    return sum(1 for e in ctx.events if e.sourcetype == st)


def baseline(ctx: Ctx) -> None:
    """Fill each sourcetype up to its target with normal activity."""
    rng = ctx.rng
    # count() includes the scenario's injected events, so filling to the
    # target keeps every dataset at roughly the same size.
    auth_target = TARGETS["linux_secure"]
    fw_target = TARGETS["cyberlab:firewall"] - 7  # leave room for nightly backups
    web_target = TARGETS["access_combined"]

    users = list(USERS)
    # --- authentication ---------------------------------------------------
    while count(ctx, "linux_secure") < auth_target:
        r = rng.random()
        if r < 0.38:  # interactive user session from own workstation (or VPN)
            user = rng.choice(users)
            ws, role, servers = USERS[user]
            src = ws if rng.random() > 0.12 else rng.choice(VPN_POOL)
            host = rng.choice(servers)
            t = ctx.rand_time(business=True)
            cmds = []
            if role in ADMIN_ROLES and rng.random() < 0.45:
                cmds = rng.sample(["/usr/bin/systemctl restart nginx", "/usr/bin/journalctl -u app --since today",
                                   "/usr/bin/apt-get update", "/usr/bin/systemctl status postgresql",
                                   "/usr/bin/tail -n 200 /var/log/syslog", "/usr/bin/df -h"], k=rng.randint(1, 2))
            # Ops users also hop via the bastion
            if host == "bastion-01" or (role == "ops" and rng.random() < 0.3):
                end = ctx.ssh_session(t, "bastion-01", user, src)
                hop = rng.choice([s for s in servers if s != "bastion-01"] or ["app-01"])
                ctx.ssh_session(t + timedelta(seconds=rng.randint(10, 60)), hop, user, SERVERS["bastion-01"], sudo_cmds=cmds)
                _ = end
            else:
                ctx.ssh_session(t, host, user, src, sudo_cmds=cmds)
        elif r < 0.62:  # cron
            host = rng.choice(list(SERVERS))
            t = ctx.rand_time()
            ctx.syslog(t, host, "CRON", "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)", ctx.pid())
            ctx.syslog(t + timedelta(seconds=rng.randint(1, 50)), host, "CRON", "pam_unix(cron:session): session closed for user root", ctx.pid())
        elif r < 0.82:  # service accounts
            acct = rng.choice(list(SERVICE_ACCOUNTS))
            src_host, targets, method = SERVICE_ACCOUNTS[acct]
            t = ctx.rand_time()
            if acct == "svc_backup":
                t = ctx.day(rng.randrange(ctx.days)) + timedelta(hours=1, minutes=rng.randint(0, 40))
            ctx.ssh_session(t, rng.choice(targets), acct, SERVERS[src_host], method, length_s=rng.randint(5, 300))
        elif r < 0.85:  # typo: 1-2 failures then success from own workstation (benign)
            user = rng.choice(users)
            ws, _, servers = USERS[user]
            host = rng.choice(servers)
            t = ctx.rand_time(business=True)
            for i in range(rng.randint(1, 2)):
                ctx.failed_password(t + timedelta(seconds=i * 6), host, user, ws, tags=["benign:typo"])
            ctx.ssh_session(t + timedelta(seconds=20), host, user, ws, "password", tags=["benign:typo"])
        else:  # internet SSH scanning against the bastion: always fails (benign noise)
            src = ctx.ext_ip()
            t = ctx.rand_time()
            for i in range(rng.randint(2, 6)):
                ctx.failed_password(t + timedelta(seconds=i * rng.randint(2, 9)), "bastion-01", rng.choice(SCANNER_USERNAMES), src,
                                    invalid=True, tags=["benign:ssh_scan"])
            ctx.fw(t, fw="edge-fw01", action="allowed", proto="tcp", src=src, sport=ctx.port(), dst=SERVERS["bastion-01"], dport=22,
                   bytes_out=rng.randint(2000, 9000), bytes_in=rng.randint(2000, 6000), duration=rng.randint(5, 60),
                   rule="inbound-ssh-bastion", direction="inbound", app="ssh", tags=["benign:ssh_scan"])

    # --- web access ------------------------------------------------------
    clients = [ctx.ext_ip() for _ in range(160)]
    while count(ctx, "access_combined") < web_target:
        t = ctx.rand_time(business=rng.random() < 0.6)
        host = rng.choice(WEB_SERVERS)
        if rng.random() < 0.08:
            ctx.web(t, host=host, client=LB_IP, method="GET", uri="/healthz", status=200, size=2, ua="HAProxy-healthcheck/2.8")
            continue
        client = rng.choice(clients)
        path, status, size = rng.choice(WEB_PATHS)
        method = "POST" if path in ("/api/v1/cart", "/login", "/api/v1/checkout") and rng.random() < 0.5 else "GET"
        ref = rng.choice(["-", "https://www.cyberlab.example/", "https://search.example.com/?q=cyberlab"])
        ctx.web(t, host=host, client=client, method=method, uri=path, status=status,
                size=max(0, int(size * rng.uniform(0.9, 1.1))) if status == 200 else size, referer=ref)
        if rng.random() < 0.35:
            ctx.fw(t - timedelta(seconds=1), fw="edge-fw01", action="allowed", proto="tcp", src=client, sport=ctx.port(),
                   dst=SERVERS[host], dport=443, bytes_out=rng.randint(30000, 400000), bytes_in=rng.randint(800, 6000),
                   duration=rng.randint(1, 40), rule="inbound-https-web", direction="inbound", app="ssl")

    # --- firewall ---------------------------------------------------------
    internal_hosts = list(SERVERS.values()) + [u[0] for u in USERS.values()]
    while count(ctx, "cyberlab:firewall") < fw_target:
        r = rng.random()
        t = ctx.rand_time(business=rng.random() < 0.5)
        if r < 0.40:  # outbound to known SaaS/CDN/mirrors
            dst = rng.choice(list(KNOWN_EXTERNAL))
            src = rng.choice(internal_hosts)
            dport = 123 if KNOWN_EXTERNAL[dst] == "time-ntp" else rng.choice([443, 443, 443, 80])
            proto = "udp" if dport == 123 else "tcp"
            ctx.fw(t, fw="edge-fw01", action="allowed", proto=proto, src=src, sport=ctx.port(), dst=dst, dport=dport,
                   bytes_out=rng.randint(400, 40000), bytes_in=rng.randint(1000, 900000), duration=rng.randint(0, 120),
                   rule="outbound-web" if proto == "tcp" else "outbound-ntp", direction="outbound",
                   app={443: "ssl", 80: "http", 123: "ntp"}[dport])
        elif r < 0.55:  # DNS
            ctx.fw(t, fw="core-fw01", action="allowed", proto="udp", src=rng.choice(internal_hosts), sport=ctx.port(), dst=DNS_SERVER,
                   dport=53, bytes_out=rng.randint(60, 120), bytes_in=rng.randint(80, 500), duration=0, rule="internal-dns",
                   direction="internal", app="dns")
        elif r < 0.70:  # internal SSH / app traffic
            user = rng.choice(users)
            ws, _, servers = USERS[user]
            ctx.fw(t, fw="core-fw01", action="allowed", proto="tcp", src=ws, sport=ctx.port(), dst=SERVERS[rng.choice(servers)],
                   dport=22, bytes_out=rng.randint(3000, 90000), bytes_in=rng.randint(3000, 400000), duration=rng.randint(20, 4000),
                   rule="internal-ssh", direction="internal", app="ssh")
        elif r < 0.78:  # app -> db
            ctx.fw(t, fw="core-fw01", action="allowed", proto="tcp", src=SERVERS["app-01"], sport=ctx.port(), dst=SERVERS["db-01"],
                   dport=5432, bytes_out=rng.randint(500, 20000), bytes_in=rng.randint(1000, 300000), duration=rng.randint(0, 30),
                   rule="app-to-db", direction="internal", app="postgres")
        elif r < 0.97:  # inbound noise blocked at the perimeter
            ctx.fw(t, fw="edge-fw01", action="blocked", proto=rng.choice(["tcp", "tcp", "udp"]), src=ctx.ext_ip(), sport=ctx.port(),
                   dst=rng.choice([SERVERS["web-01"], SERVERS["web-02"], SERVERS["bastion-01"], "10.20.0.1"]),
                   dport=rng.choice([23, 445, 3389, 1433, 3306, 5900, 8080, 6379, 9200, 25]), rule="default-deny-inbound",
                   direction="inbound")
        else:  # outbound to unknown-but-benign destinations (e.g. new SaaS), allowed
            ctx.fw(t, fw="edge-fw01", action="allowed", proto="tcp", src=rng.choice(internal_hosts), sport=ctx.port(),
                   dst=ctx.ext_ip(), dport=443, bytes_out=rng.randint(500, 15000), bytes_in=rng.randint(2000, 200000),
                   duration=rng.randint(0, 60), rule="outbound-web", direction="outbound", app="ssl")

    # --- nightly offsite backup (benign large outbound transfer) ------------
    for d in range(ctx.days):
        t = ctx.day(d) + timedelta(hours=1, minutes=rng.randint(5, 25))
        ctx.fw(t, fw="edge-fw01", action="allowed", proto="tcp", src=SERVERS["files-01"], sport=ctx.port(), dst="198.51.100.25",
               dport=443, bytes_out=rng.randint(2_800_000_000, 3_600_000_000), bytes_in=rng.randint(400_000, 900_000),
               duration=rng.randint(2400, 3600), rule="outbound-backup", direction="outbound", app="ssl", tags=["benign:nightly_backup"])


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def ids_for(events: list[Event], tag: str) -> list[str]:
    return [e.event_id for e in events if tag in e.tags]


def summarise(events: list[Event], tag: str) -> dict:
    sel = [e for e in events if tag in e.tags]
    if not sel:
        return {"event_ids": [], "count": 0}
    return {
        "count": len(sel),
        "first_seen": min(e.time for e in sel).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "last_seen": max(e.time for e in sel).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sourcetypes": sorted({e.sourcetype for e in sel}),
        "hosts": sorted({e.host for e in sel}),
        "event_ids": [e.event_id for e in sel],
    }


def generate(scenario: str, seed: int, start: datetime, days: int, out_dir: Path, gt_dir: Path) -> dict:
    module_name, dataset = SCENARIOS[scenario]
    mod = importlib.import_module(module_name)
    ctx = Ctx(seed, start, days, scenario, dataset)

    mod.inject(ctx)  # scenario-specific events first (so reservations are known)
    baseline(ctx)

    ctx.events.sort(key=lambda e: (e.time, e.sourcetype, e.raw))
    for i, e in enumerate(ctx.events):
        e.event_id = f"{dataset}-{i:05d}"

    sdir = out_dir / scenario
    sdir.mkdir(parents=True, exist_ok=True)
    with open(sdir / "events.jsonl", "w") as f:
        for e in ctx.events:
            f.write(json.dumps({
                "time": round(e.time.timestamp(), 3),
                "host": e.host,
                "source": f"cyberlab-generator:{e.sourcetype}",
                "sourcetype": e.sourcetype,
                "index": "cyberlab",
                "event": e.raw,
                "fields": {"event_id": e.event_id, "lab_dataset": dataset},
            }) + "\n")

    counts = {st: count(ctx, st) for st in TARGETS}
    gt = mod.ground_truth(ctx, summarise)
    gt.update({
        "scenario_id": scenario,
        "lab_dataset": dataset,
        "generator": {"seed": seed, "start": start.strftime("%Y-%m-%dT%H:%M:%SZ"), "days": days},
        "event_counts": {**counts, "total": len(ctx.events)},
        "known_benign_anomalies": gt.get("known_benign_anomalies", []) + [
            {"id": "ssh_internet_scanning", "description": "Internet hosts try common usernames (admin, root, test...) against bastion-01; every attempt fails ('Invalid user'). Background noise, not a compromise.",
             **{k: v for k, v in summarise(ctx.events, "benign:ssh_scan").items() if k != "event_ids"}},
            {"id": "password_typos", "description": "Employees mistype their password 1-2 times from their own workstation, then log in. Benign failure-then-success pattern.",
             **{k: v for k, v in summarise(ctx.events, "benign:typo").items() if k != "event_ids"}},
            {"id": "nightly_offsite_backup", "description": "files-01 sends ~3 GB nightly to the offsite backup provider 198.51.100.25:443 around 01:00 UTC. Large but expected outbound transfer.",
             **summarise(ctx.events, "benign:nightly_backup")},
        ],
    })
    gt_dir.mkdir(parents=True, exist_ok=True)
    with open(gt_dir / f"{scenario}.json", "w") as f:
        json.dump(gt, f, indent=2)
    with open(sdir / "manifest.json", "w") as f:
        json.dump({"scenario": scenario, "lab_dataset": dataset, "seed": seed, "start": gt["generator"]["start"],
                   "days": days, "counts": gt["event_counts"]}, f, indent=2)
    return gt["event_counts"]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scenario", default="all", choices=["all", *SCENARIOS])
    ap.add_argument("--seed", type=int, default=20261116)
    ap.add_argument("--start", default="2026-11-16", help="UTC start date (YYYY-MM-DD or ISO 8601)")
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--out", default=str(ROOT / "generated"))
    ap.add_argument("--ground-truth", default=str(ROOT / "ground-truth"))
    a = ap.parse_args()
    start = datetime.fromisoformat(a.start.replace("Z", "+00:00"))
    if start.tzinfo is None:
        start = start.replace(tzinfo=timezone.utc)
    if a.days < 7:
        ap.error("--days must be >= 7 (scenarios place events on days 0-6)")
    names = list(SCENARIOS) if a.scenario == "all" else [a.scenario]
    for n in names:
        c = generate(n, a.seed, start, a.days, Path(a.out), Path(a.ground_truth))
        print(f"{n:20s} {c}")


if __name__ == "__main__":
    main()
