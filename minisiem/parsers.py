"""Parsers that turn raw log lines into normalized Event objects.

Supported formats:
  * Linux auth.log (sshd) in both ISO-8601 (Ubuntu 22.04+) and traditional
    syslog timestamps
  * Nginx / Apache "combined" access log
  * UFW firewall log lines ([UFW BLOCK]) in kern.log / ufw.log
"""
import re
from datetime import datetime, timezone
from typing import Iterable, Iterator, Optional, Tuple

from .models import Event

_ISO = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s+\S+\s+(?P<msg>.*)$"
)
_TRAD = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+(?P<msg>.*)$"
)

_SSH_FAILED = re.compile(
    r"sshd(?:\[\d+\])?: Failed (?P<method>password|publickey) for "
    r"(?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_SSH_ACCEPTED = re.compile(
    r"sshd(?:\[\d+\])?: Accepted (?P<method>\S+) for (?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)

_NGINX = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)(?: [^"]*)?" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)

_UFW = re.compile(
    r"\[UFW BLOCK\].*?SRC=(?P<ip>\S+).*?PROTO=(?P<proto>\S+)(?:.*?DPT=(?P<dpt>\d+))?"
)


def _to_naive_utc(dt: datetime) -> datetime:
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def split_syslog(line: str, year: int) -> Optional[Tuple[datetime, str]]:
    """Split a syslog-style line into (timestamp, message)."""
    line = line.rstrip("\r\n")
    m = _ISO.match(line)
    if m:
        try:
            return _to_naive_utc(datetime.fromisoformat(m["ts"])), m["msg"]
        except ValueError:
            return None
    m = _TRAD.match(line)
    if m:
        stamp = " ".join(m["ts"].split())
        try:
            ts = datetime.strptime(f"{year} {stamp}", "%Y %b %d %H:%M:%S")
        except ValueError:
            return None
        return ts, m["msg"]
    return None


def read_lines(path: str) -> Iterator[str]:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            yield line


def parse_auth_log(lines: Iterable[str], year: Optional[int] = None) -> Iterator[Event]:
    year = year or datetime.now().year
    for line in lines:
        parsed = split_syslog(line, year)
        if not parsed:
            continue
        ts, msg = parsed
        m = _SSH_FAILED.search(msg)
        if m:
            yield Event(
                timestamp=ts, source="auth", kind="ssh_failed", ip=m["ip"], user=m["user"],
                data={"method": m["method"], "invalid_user": bool(m["invalid"]),
                      "port": int(m["port"])},
                raw=line.rstrip("\r\n"),
            )
            continue
        m = _SSH_ACCEPTED.search(msg)
        if m:
            yield Event(
                timestamp=ts, source="auth", kind="ssh_accepted", ip=m["ip"], user=m["user"],
                data={"method": m["method"], "port": int(m["port"])},
                raw=line.rstrip("\r\n"),
            )


def parse_web_log(lines: Iterable[str]) -> Iterator[Event]:
    for line in lines:
        m = _NGINX.match(line)
        if not m:
            continue
        try:
            ts = _to_naive_utc(datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z"))
        except ValueError:
            continue
        yield Event(
            timestamp=ts, source="web", kind="http", ip=m["ip"],
            data={"method": m["method"], "path": m["path"], "status": int(m["status"]),
                  "ua": m["ua"] or ""},
            raw=line.rstrip("\r\n"),
        )


def parse_ufw_log(lines: Iterable[str], year: Optional[int] = None) -> Iterator[Event]:
    year = year or datetime.now().year
    for line in lines:
        parsed = split_syslog(line, year)
        if not parsed:
            continue
        ts, msg = parsed
        m = _UFW.search(msg)
        if m and m["dpt"]:
            yield Event(
                timestamp=ts, source="ufw", kind="fw_block", ip=m["ip"],
                data={"proto": m["proto"], "dport": int(m["dpt"])},
                raw=line.rstrip("\r\n"),
            )
