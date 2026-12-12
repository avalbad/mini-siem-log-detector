"""Detection rules. Each rule maps to a MITRE ATT&CK technique."""
import re
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional
from urllib.parse import unquote_plus

from .mitre import TECHNIQUES
from .models import SEVERITY_ORDER, Alert, Event


@dataclass
class Config:
    """Detection thresholds (window values are in seconds)."""

    ssh_fail_threshold: int = 5
    ssh_window: int = 300
    spray_users: int = 5
    spray_window: int = 300
    web_404_threshold: int = 15
    web_404_window: int = 60
    flood_threshold: int = 100
    flood_window: int = 60
    portscan_ports: int = 10
    portscan_window: int = 60


RULE_META: Dict[str, Dict[str, str]] = {
    "SSH-001": {
        "title": "SSH brute force",
        "severity": "high",
        "mitre": "T1110.001",
        "description": "Many failed SSH logins from one source within a short window.",
        "recommendation": "Block the source IP, enforce key-only auth, deploy fail2ban.",
    },
    "SSH-002": {
        "title": "SSH username enumeration / password spraying",
        "severity": "high",
        "mitre": "T1110.003",
        "description": "One source tried many different usernames within a short window.",
        "recommendation": "Block the source IP and disable password authentication.",
    },
    "SSH-003": {
        "title": "Successful SSH login after brute force",
        "severity": "critical",
        "mitre": "T1078",
        "description": "The same source that was brute forcing SSH logged in successfully.",
        "recommendation": "Treat the account as compromised: disable it, kill sessions, "
                          "rotate credentials and review activity after the login.",
    },
    "WEB-001": {
        "title": "SQL injection attempt",
        "severity": "high",
        "mitre": "T1190",
        "description": "Requests containing SQL injection payloads.",
        "recommendation": "Review the targeted endpoints, use parameterized queries, "
                          "add WAF rules and block the source.",
    },
    "WEB-002": {
        "title": "Cross-site scripting (XSS) attempt",
        "severity": "medium",
        "mitre": "T1190",
        "description": "Requests containing XSS payloads.",
        "recommendation": "Verify output encoding and Content-Security-Policy on the endpoint.",
    },
    "WEB-003": {
        "title": "Path traversal attempt",
        "severity": "high",
        "mitre": "T1190",
        "description": "Requests trying to read files outside the web root.",
        "recommendation": "Validate file parameters; check whether any request returned 200.",
    },
    "WEB-004": {
        "title": "Known scanner / attack tool user-agent",
        "severity": "medium",
        "mitre": "T1595.002",
        "description": "User-agent matches a known vulnerability scanner or attack tool.",
        "recommendation": "Block the source unless this is an authorized security test.",
    },
    "WEB-005": {
        "title": "Directory / file brute forcing (404 flood)",
        "severity": "medium",
        "mitre": "T1595.003",
        "description": "A burst of 404 responses to one source, typical of wordlist scanning.",
        "recommendation": "Rate-limit or block the source; check for any 200/403 hits.",
    },
    "WEB-006": {
        "title": "HTTP request flood",
        "severity": "high",
        "mitre": "T1499",
        "description": "Abnormally high request rate from a single source.",
        "recommendation": "Apply rate limiting (limit_req), consider a CDN/WAF, block the source.",
    },
    "NET-001": {
        "title": "Port scan",
        "severity": "medium",
        "mitre": "T1595.001",
        "description": "One source hit many different closed ports in a short window.",
        "recommendation": "Block the source and watch for follow-up attacks from the same IP.",
    },
}

SQLI = re.compile(
    r"(\bunion\b\s+(all\s+)?\bselect\b|\bor\b\s+1\s*=\s*1|'\s*or\s*'|\bsleep\s*\(\s*\d+"
    r"|\bbenchmark\s*\(|information_schema|\bselect\b.+\bfrom\b|;\s*drop\s+table)",
    re.IGNORECASE,
)
XSS = re.compile(
    r"(<\s*script|javascript:|\bonerror\s*=|\bonload\s*=|<\s*img[^>]+src\s*=)", re.IGNORECASE
)
TRAVERSAL = re.compile(
    r"(\.\./|\.\.\\|%2e%2e|/etc/passwd|/etc/shadow|boot\.ini)", re.IGNORECASE
)
SCANNER_UA = re.compile(
    r"(sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wfuzz|ffuf|nuclei|acunetix|nessus|zgrab)",
    re.IGNORECASE,
)


def severity_rank(severity: str) -> int:
    return SEVERITY_ORDER.get(severity, 0)


def find_burst(
    events: List[Event],
    window: int,
    threshold: int,
    distinct: Optional[Callable[[Event], object]] = None,
) -> Optional[List[Event]]:
    """Return the first sliding window that reaches the threshold, else None.

    `events` must be sorted by time. With `distinct`, the threshold applies to
    the number of distinct values (e.g. usernames or ports) inside the window.
    """
    win: deque = deque()
    counts: Counter = Counter()
    for ev in events:
        win.append(ev)
        if distinct:
            counts[distinct(ev)] += 1
        while (ev.timestamp - win[0].timestamp).total_seconds() > window:
            old = win.popleft()
            if distinct:
                key = distinct(old)
                counts[key] -= 1
                if counts[key] == 0:
                    del counts[key]
        size = len(counts) if distinct else len(win)
        if size >= threshold:
            return list(win)
    return None


def _by_ip(events: Iterable[Event]) -> Dict[str, List[Event]]:
    groups: Dict[str, List[Event]] = defaultdict(list)
    for ev in sorted(events, key=lambda e: e.timestamp):
        groups[ev.ip].append(ev)
    return groups


def _build(rule_id: str, ip: str, events: List[Event], details: dict,
           burst: Optional[List[Event]] = None) -> Alert:
    meta = RULE_META[rule_id]
    name, tactic = TECHNIQUES[meta["mitre"]]
    first = burst[0].timestamp if burst else events[0].timestamp
    return Alert(
        rule_id=rule_id, title=meta["title"], severity=meta["severity"],
        mitre_id=meta["mitre"], mitre_name=name, tactic=tactic, src_ip=ip,
        first_seen=first, last_seen=events[-1].timestamp, count=len(events),
        description=meta["description"], recommendation=meta["recommendation"],
        details=details,
    )


def detect_ssh(events: Iterable[Event], cfg: Config) -> List[Alert]:
    events = list(events)
    failed = [e for e in events if e.kind == "ssh_failed"]
    accepted = _by_ip(e for e in events if e.kind == "ssh_accepted")
    alerts: List[Alert] = []

    for ip, evs in _by_ip(failed).items():
        users = Counter(e.user for e in evs)
        brute = find_burst(evs, cfg.ssh_window, cfg.ssh_fail_threshold)
        spray = find_burst(evs, cfg.spray_window, cfg.spray_users, distinct=lambda e: e.user)

        if brute:
            alerts.append(_build("SSH-001", ip, evs, {
                "failed_attempts": len(evs),
                "distinct_users": len(users),
                "top_targeted_users": [u for u, _ in users.most_common(5)],
                "window_seconds": cfg.ssh_window,
            }, brute))

        if spray:
            window_users = sorted({e.user for e in spray})
            alerts.append(_build("SSH-002", ip, evs, {
                "distinct_users_in_window": len(window_users),
                "sample_users": window_users[:8],
                "window_seconds": cfg.spray_window,
            }, spray))

        flagged = brute or spray
        if flagged:
            start = flagged[0].timestamp
            wins = [a for a in accepted.get(ip, []) if a.timestamp >= start]
            if wins:
                before = sum(1 for e in evs if e.timestamp <= wins[0].timestamp)
                alerts.append(_build("SSH-003", ip, wins, {
                    "accounts": sorted({w.user for w in wins}),
                    "methods": sorted({w.data.get("method", "?") for w in wins}),
                    "failed_attempts_before_success": before,
                }, wins))
    return alerts


def _matches(pattern: re.Pattern, path: str) -> bool:
    once = unquote_plus(path)
    twice = unquote_plus(once)
    return any(pattern.search(candidate) for candidate in (path, once, twice))


def _truncate(text: str, limit: int = 160) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def detect_web(events: Iterable[Event], cfg: Config) -> List[Alert]:
    http = [e for e in events if e.kind == "http"]
    alerts: List[Alert] = []
    content_rules = (("WEB-001", SQLI), ("WEB-002", XSS), ("WEB-003", TRAVERSAL))

    for ip, evs in _by_ip(http).items():
        for rule_id, pattern in content_rules:
            hits = [e for e in evs if _matches(pattern, e.data["path"])]
            if hits:
                statuses = Counter(str(h.data["status"]) for h in hits)
                unique_paths = list(dict.fromkeys(_truncate(h.data["path"]) for h in hits))
                alerts.append(_build(rule_id, ip, hits, {
                    "requests": len(hits),
                    "status_codes": dict(statuses),
                    # HTTP 200 only means the server answered; it does not prove the
                    # attack worked. Analysts must verify the response manually.
                    "returned_200": any(h.data["status"] == 200 for h in hits),
                    "samples": unique_paths[:3],
                }, hits))

        tool_hits = [e for e in evs if SCANNER_UA.search(e.data.get("ua", ""))]
        if tool_hits:
            agents = sorted({_truncate(h.data["ua"], 80) for h in tool_hits})
            alerts.append(_build("WEB-004", ip, tool_hits, {
                "requests": len(tool_hits),
                "user_agents": agents[:3],
            }, tool_hits))

        not_found = [e for e in evs if e.data["status"] == 404]
        burst = find_burst(not_found, cfg.web_404_window, cfg.web_404_threshold)
        if burst:
            other = [e for e in evs if e.data["status"] != 404 and
                     burst[0].timestamp <= e.timestamp <= burst[-1].timestamp]
            alerts.append(_build("WEB-005", ip, not_found, {
                "not_found_responses": len(not_found),
                "window_seconds": cfg.web_404_window,
                "non_404_in_burst": sorted({f'{e.data["status"]} {_truncate(e.data["path"], 60)}'
                                            for e in other})[:5],
            }, burst))

        flood = find_burst(evs, cfg.flood_window, cfg.flood_threshold)
        if flood:
            alerts.append(_build("WEB-006", ip, evs, {
                "total_requests": len(evs),
                "requests_in_window": len(flood),
                "window_seconds": cfg.flood_window,
            }, flood))
    return alerts


def detect_firewall(events: Iterable[Event], cfg: Config) -> List[Alert]:
    blocks = [e for e in events if e.kind == "fw_block"]
    alerts: List[Alert] = []
    for ip, evs in _by_ip(blocks).items():
        burst = find_burst(evs, cfg.portscan_window, cfg.portscan_ports,
                           distinct=lambda e: e.data["dport"])
        if burst:
            ports = sorted({e.data["dport"] for e in burst})
            alerts.append(_build("NET-001", ip, evs, {
                "distinct_ports_in_window": len(ports),
                "sample_ports": ports[:15],
                "window_seconds": cfg.portscan_window,
            }, burst))
    return alerts


def detect_all(events: Iterable[Event], cfg: Optional[Config] = None) -> List[Alert]:
    """Run every rule and return alerts sorted by severity, then time."""
    cfg = cfg or Config()
    events = list(events)
    alerts = detect_ssh(events, cfg) + detect_web(events, cfg) + detect_firewall(events, cfg)
    alerts.sort(key=lambda a: (-severity_rank(a.severity), a.first_seen, a.rule_id))
    return alerts
