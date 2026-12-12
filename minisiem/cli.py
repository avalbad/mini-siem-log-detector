"""Command line interface."""
import argparse
import os
import sys
from datetime import datetime
from typing import List, Optional

from . import __version__
from .models import SEVERITY_ORDER, Event
from .output import console_summary, markdown_report, send_telegram, write_json
from .parsers import parse_auth_log, parse_ufw_log, parse_web_log, read_lines
from .rules import Config, detect_all


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="minisiem",
        description="Detect attacks in SSH, web server and firewall logs "
                    "and map them to MITRE ATT&CK.",
    )
    p.add_argument("--auth", nargs="+", metavar="FILE", help="auth.log file(s) (sshd)")
    p.add_argument("--web", nargs="+", metavar="FILE", help="nginx/apache access log(s)")
    p.add_argument("--ufw", nargs="+", metavar="FILE", help="ufw / kern.log file(s)")
    p.add_argument("--year", type=int, default=datetime.now().year,
                   help="year for logs with classic syslog timestamps (default: current year)")
    p.add_argument("--out", default="alerts.json", help="JSON output file (default: alerts.json)")
    p.add_argument("--report", metavar="FILE", help="also write a Markdown report")
    p.add_argument("--telegram", action="store_true",
                   help="send alerts via Telegram (env: TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID)")
    p.add_argument("--min-severity", default="high", choices=list(SEVERITY_ORDER),
                   help="minimum severity for Telegram notifications (default: high)")
    p.add_argument("--fail-on", choices=list(SEVERITY_ORDER),
                   help="exit with code 2 if an alert at/above this severity exists")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not (args.auth or args.web or args.ufw):
        parser.error("provide at least one of --auth, --web, --ufw")

    events: List[Event] = []
    sources: List[str] = []
    for path in args.auth or []:
        events += list(parse_auth_log(read_lines(path), args.year))
        sources.append(path)
    for path in args.web or []:
        events += list(parse_web_log(read_lines(path)))
        sources.append(path)
    for path in args.ufw or []:
        events += list(parse_ufw_log(read_lines(path), args.year))
        sources.append(path)

    alerts = detect_all(events, Config())
    print(f"Parsed {len(events)} relevant events from {len(sources)} file(s).\n")
    print(console_summary(alerts))

    write_json(alerts, args.out)
    print(f"\nJSON alerts written to {args.out}")
    if args.report:
        with open(args.report, "w", encoding="utf-8") as handle:
            handle.write(markdown_report(alerts, sources))
        print(f"Markdown report written to {args.report}")

    if args.telegram:
        token = os.environ.get("TELEGRAM_BOT_TOKEN")
        chat_id = os.environ.get("TELEGRAM_CHAT_ID")
        if not token or not chat_id:
            print("error: set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID", file=sys.stderr)
            return 1
        sent = send_telegram(alerts, token, chat_id, args.min_severity)
        print(f"Telegram: {sent} message(s) sent")

    if args.fail_on:
        limit = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[a.severity] >= limit for a in alerts):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
