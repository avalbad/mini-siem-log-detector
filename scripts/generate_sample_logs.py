#!/usr/bin/env python3
"""Generate deterministic, synthetic sample logs for the demo.

All IP addresses come from the documentation ranges reserved by RFC 5737
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), so no real hosts appear.

Scenario (one day, 2026-12-11, host "web01"):
  203.0.113.50  port scan (08:05) -> SSH brute force (08:14) -> successful login (08:17)
  203.0.113.77  sqlmap against /products?id=
  203.0.113.88  gobuster-style directory brute force
  198.51.100.99 XSS + path traversal probes
  203.0.113.200 HTTP request flood
  198.51.100.23 low-and-slow SSH guessing (should NOT alert)
  192.0.2.x     normal users
"""
import random
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote

rng = random.Random(42)
DAY = datetime(2026, 12, 11)
HOST = "web01"
OUT = Path(__file__).resolve().parent.parent / "sample_logs"


def at(h, m, s=0.0):
    return DAY + timedelta(hours=h, minutes=m, seconds=s)


def iso(ts):
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond:06d}+00:00"


def syslog(ts):
    return f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S}"


def nginx_ts(ts):
    return ts.strftime("%d/%b/%Y:%H:%M:%S +0000")


# ----------------------------------------------------------------- auth.log
def build_auth():
    rows = []

    def add(ts, msg):
        rows.append((ts, f"{iso(ts)} {HOST} {msg}"))

    pid = lambda: rng.randint(1500, 30000)  # noqa: E731

    for ts in (at(7, 55), at(12, 30), at(17, 45)):
        add(ts, f"sshd[{pid()}]: Accepted publickey for deploy from 192.0.2.10 "
                f"port {rng.randint(40000, 60000)} ssh2: RSA SHA256:Xq3e8zT1mP0kRrV2")
    for sec, port in ((10, 40011), (22, 40012)):
        add(at(12, 29, sec), f"sshd[{pid()}]: Failed password for deploy from 192.0.2.10 "
                             f"port {port} ssh2")
    for h in range(0, 24, 3):
        add(at(h, 17), f"CRON[{pid()}]: pam_unix(cron:session): session opened for root")

    # low and slow: 3 attempts over 16 hours -> must not alert
    for ts in (at(3, 10), at(11, 42), at(19, 5)):
        add(ts, f"sshd[{pid()}]: Failed password for invalid user admin from 198.51.100.23 "
                f"port {rng.randint(40000, 60000)} ssh2")

    # brute force from 203.0.113.50
    users = ["root"] * 8 + ["admin", "ubuntu", "test", "oracle", "postgres", "user", "git",
                            "ftpuser", "pi", "support", "guest", "deploy"]
    valid = {"root", "ubuntu", "deploy"}
    for i in range(120):
        ts = at(8, 14, i * 1.3)
        user = rng.choice(users)
        who = user if user in valid else f"invalid user {user}"
        add(ts, f"sshd[{pid()}]: Failed password for {who} from 203.0.113.50 "
                f"port {rng.randint(40000, 60000)} ssh2")
    add(at(8, 17, 10),
        f"sshd[{pid()}]: Accepted password for ubuntu from 203.0.113.50 port 51999 ssh2")
    rows.sort(key=lambda r: r[0])
    return [r[1] for r in rows]


# ----------------------------------------------------------------- ufw.log
def build_ufw():
    rows = []
    blocked = [21, 23, 25, 53, 110, 111, 135, 139, 143, 445, 993, 995, 1723, 3306, 3389,
               5432, 5900, 6379, 8080, 8443, 9200, 11211, 27017, 5000, 5001, 7001]

    def add(ts, src, dport):
        stamp = 1234.5 + (ts - DAY).total_seconds()
        rows.append((ts, (
            f"{syslog(ts)} {HOST} kernel: [{stamp:12.6f}] [UFW BLOCK] IN=eth0 OUT= "
            f"MAC=aa:bb:cc:dd:ee:ff:11:22:33:44:55:66:08:00 SRC={src} DST=10.0.0.5 LEN=44 "
            f"TOS=0x00 PREC=0x00 TTL=52 ID={rng.randint(1000, 65000)} PROTO=TCP "
            f"SPT={rng.randint(30000, 60000)} DPT={dport} WINDOW=1024 RES=0x00 SYN URGP=0")))

    for i, port in enumerate(blocked):
        add(at(8, 5, i * 0.8), "203.0.113.50", port)
    for _ in range(12):  # background noise, one or two hits per source
        add(at(rng.randint(0, 23), rng.randint(0, 59), rng.randint(0, 59)),
            f"198.51.100.{rng.randint(100, 250)}", rng.choice([23, 3389, 5900, 8080]))
    rows.sort(key=lambda r: r[0])
    return [r[1] for r in rows]


# ------------------------------------------------------------ access.log
BROWSERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_1) AppleWebKit/605.1.15 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
]
PAGES = ["/", "/products", "/products?id=3", "/products?id=7", "/about", "/login",
         "/static/app.js", "/static/style.css", "/api/items", "/contact", "/search?q=docker"]


def build_web():
    rows = []

    def add(ts, ip, path, status, size, ua, method="GET"):
        rows.append((ts, f'{ip} - - [{nginx_ts(ts)}] "{method} {path} HTTP/1.1" '
                         f'{status} {size} "-" "{ua}"'))

    for _ in range(450):
        ts = at(0, 0) + timedelta(seconds=rng.randint(0, 86399))
        status = rng.choices([200, 304, 404, 500], weights=[85, 8, 5, 2])[0]
        path = rng.choice(["/favicon.ico", "/old-page"]) if status == 404 else rng.choice(PAGES)
        add(ts, f"192.0.2.{rng.randint(20, 80)}", path, status, rng.randint(200, 9000),
            rng.choice(BROWSERS))

    # sqlmap
    payloads = ["1' OR '1'='1", "1 UNION SELECT NULL,NULL,NULL--", "1' AND SLEEP(5)--",
                "1 AND 1=1", "1' UNION ALL SELECT username,password FROM users--",
                "1; DROP TABLE users--",
                "1' AND (SELECT 1 FROM information_schema.tables)--"]
    ua = "sqlmap/1.7.2#stable (https://sqlmap.org)"
    for i in range(40):
        status = rng.choice([200, 200, 500, 500, 403])
        add(at(9, 2, i * 1.5), "203.0.113.77", f"/products?id={quote(rng.choice(payloads))}",
            status, rng.randint(300, 4000), ua)

    # gobuster
    words = ["admin", "backup", ".git/config", "wp-login.php", "phpmyadmin", "config.php",
             "db.sql", "uploads", "test", "old", "dev", "api/v1", "console", "server-status"]
    for i in range(60):
        word = words[i % len(words)] + ("" if i < len(words) else f"{i}")
        status = 403 if word == "server-status" else 404
        add(at(11, 30, i * 0.5), "203.0.113.88", f"/{word}", status, 153, "gobuster/3.6")

    # XSS + traversal
    ua = "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0"
    add(at(14, 20, 0), "198.51.100.99", "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", 200,
        1204, ua)
    add(at(14, 20, 30), "198.51.100.99", "/download?file=../../../../etc/passwd", 200, 1847, ua)
    add(at(14, 21, 5), "198.51.100.99", "/download?file=..%2f..%2f..%2fetc%2fshadow", 403, 153, ua)

    # request flood
    for i in range(300):
        status = 200 if i < 240 else 503
        add(at(16, 40, i * 0.1), "203.0.113.200", "/", status, 612 if status == 200 else 197,
            "python-requests/2.31.0")

    rows.sort(key=lambda r: r[0])
    return [r[1] for r in rows]


def main():
    OUT.mkdir(exist_ok=True)
    for name, builder in (("auth.log", build_auth), ("ufw.log", build_ufw),
                          ("access.log", build_web)):
        lines = builder()
        (OUT / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"wrote {OUT / name} ({len(lines)} lines)")


if __name__ == "__main__":
    main()
