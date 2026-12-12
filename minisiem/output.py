"""Alert output: JSON, console table, Markdown report and Telegram notifications."""
import json
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Sequence

from .models import SEVERITY_ORDER, Alert


def write_json(alerts: Sequence[Alert], path: str) -> None:
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "alert_count": len(alerts),
        "alerts": [a.to_dict() for a in alerts],
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def console_summary(alerts: Sequence[Alert]) -> str:
    """ASCII-only table (safe for Windows consoles)."""
    if not alerts:
        return "No alerts."
    header = ("SEVERITY", "RULE", "SOURCE IP", "MITRE", "EVENTS", "TITLE")
    rows = [(a.severity.upper(), a.rule_id, a.src_ip, a.mitre_id, str(a.count), a.title)
            for a in alerts]
    widths = [max(len(str(r[i])) for r in [header] + rows) for i in range(len(header))]
    line = "  ".join("{:<%d}" % w for w in widths)
    out = [line.format(*header), line.format(*("-" * w for w in widths))]
    out += [line.format(*r) for r in rows]
    counts = Counter(a.severity for a in alerts)
    summary = ", ".join(f"{counts[s]} {s}" for s in sorted(counts, key=SEVERITY_ORDER.get,
                                                           reverse=True))
    out.append("")
    out.append(f"Total: {len(alerts)} alerts ({summary})")
    return "\n".join(out)


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def markdown_report(alerts: Sequence[Alert], sources: Iterable[str] = ()) -> str:
    lines: List[str] = ["# Detection Report", ""]
    lines.append(f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    sources = list(sources)
    if sources:
        lines.append(f"Sources: {', '.join(f'`{s}`' for s in sources)}")
    lines += ["", "## Summary", ""]
    counts = Counter(a.severity for a in alerts)
    lines += ["| Severity | Alerts |", "|---|---|"]
    for sev in sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.get, reverse=True):
        if counts[sev]:
            lines.append(f"| {sev} | {counts[sev]} |")
    lines.append(f"| **total** | **{len(alerts)}** |")

    lines += ["", "## Alerts", "",
              "| Severity | Rule | Source IP | MITRE | Events | First seen (UTC) | Title |",
              "|---|---|---|---|---|---|---|"]
    for a in alerts:
        lines.append(
            f"| {a.severity} | {a.rule_id} | {a.src_ip} | {a.mitre_id} | {a.count} | "
            f"{a.first_seen.strftime('%Y-%m-%d %H:%M:%S')} | {_cell(a.title)} |"
        )

    by_ip: Dict[str, List[Alert]] = defaultdict(list)
    for a in alerts:
        by_ip[a.src_ip].append(a)
    lines += ["", "## Activity timeline by source IP", ""]
    for ip, group in sorted(by_ip.items(), key=lambda kv: min(a.first_seen for a in kv[1])):
        group.sort(key=lambda a: a.first_seen)
        tactics = {a.tactic for a in group}
        flag = " (multi-stage activity)" if len(tactics) > 1 else ""
        lines.append(f"### {ip}{flag}")
        lines.append("")
        for a in group:
            lines.append(f"- `{a.first_seen.strftime('%H:%M:%S')}` **{a.rule_id}** "
                         f"{a.title} - {a.mitre_id} ({a.tactic}), {a.count} event(s)")
        lines.append("")

    lines += ["## MITRE ATT&CK coverage", "",
              "| Tactic | Technique | Alerts |", "|---|---|---|"]
    techniques = Counter((a.tactic, f"{a.mitre_id} {a.mitre_name}") for a in alerts)
    for (tactic, tech), n in sorted(techniques.items()):
        lines.append(f"| {tactic} | {tech} | {n} |")

    lines += ["", "## Alert details", ""]
    for a in alerts:
        lines.append(f"### {a.rule_id} - {a.title} ({a.src_ip})")
        lines.append("")
        lines.append(f"- Severity: **{a.severity}**")
        lines.append(f"- MITRE: {a.mitre_id} {a.mitre_name} ({a.tactic})")
        lines.append(f"- Window: {a.first_seen.isoformat()} -> {a.last_seen.isoformat()}")
        lines.append(f"- Description: {a.description}")
        for key, value in a.details.items():
            lines.append(f"- {key}: `{value}`")
        lines.append(f"- Recommendation: {a.recommendation}")
        lines.append("")
    return "\n".join(lines)


def format_telegram(alert: Alert) -> str:
    icon = {"critical": "\U0001F6A8", "high": "\U0001F534", "medium": "\U0001F7E0"}.get(
        alert.severity, "\U0001F7E1")
    return (
        f"{icon} [{alert.severity.upper()}] {alert.title}\n"
        f"Rule: {alert.rule_id}  |  MITRE: {alert.mitre_id}\n"
        f"Source IP: {alert.src_ip}\n"
        f"Events: {alert.count}\n"
        f"First seen: {alert.first_seen.strftime('%Y-%m-%d %H:%M:%S')} UTC\n"
        f"Action: {alert.recommendation}"
    )


def send_telegram(alerts: Sequence[Alert], token: str, chat_id: str,
                  min_severity: str = "high", timeout: int = 10) -> int:
    """Send alerts at or above `min_severity`. Returns how many were sent."""
    threshold = SEVERITY_ORDER.get(min_severity, 3)
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    sent = 0
    for alert in alerts:
        if SEVERITY_ORDER.get(alert.severity, 0) < threshold:
            continue
        data = urllib.parse.urlencode(
            {"chat_id": chat_id, "text": format_telegram(alert)}).encode()
        try:
            with urllib.request.urlopen(urllib.request.Request(url, data=data),
                                        timeout=timeout):
                sent += 1
        except (urllib.error.URLError, OSError):
            # Never print the URL: it contains the bot token.
            print("warning: could not deliver a Telegram message")
    return sent
