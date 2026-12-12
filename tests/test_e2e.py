import json
from collections import defaultdict
from pathlib import Path

from minisiem.cli import main
from minisiem.parsers import parse_auth_log, parse_ufw_log, parse_web_log, read_lines
from minisiem.rules import detect_all

SAMPLES = Path(__file__).resolve().parent.parent / "sample_logs"
ARGS = ["--auth", str(SAMPLES / "auth.log"), "--web", str(SAMPLES / "access.log"),
        "--ufw", str(SAMPLES / "ufw.log"), "--year", "2026"]


def load_alerts():
    events = list(parse_auth_log(read_lines(str(SAMPLES / "auth.log")), 2026))
    events += list(parse_web_log(read_lines(str(SAMPLES / "access.log"))))
    events += list(parse_ufw_log(read_lines(str(SAMPLES / "ufw.log")), 2026))
    return detect_all(events)


def test_sample_logs_expected_detections():
    by_ip = defaultdict(set)
    for alert in load_alerts():
        by_ip[alert.src_ip].add(alert.rule_id)
    assert by_ip == {
        "203.0.113.50": {"NET-001", "SSH-001", "SSH-002", "SSH-003"},
        "203.0.113.77": {"WEB-001", "WEB-004"},
        "203.0.113.88": {"WEB-004", "WEB-005"},
        "198.51.100.99": {"WEB-002", "WEB-003"},
        "203.0.113.200": {"WEB-006"},
    }


def test_no_false_positives_for_normal_and_low_and_slow_sources():
    ips = {a.src_ip for a in load_alerts()}
    assert "198.51.100.23" not in ips  # low-and-slow guessing stays below thresholds
    assert not any(ip.startswith("192.0.2.") for ip in ips)  # normal users


def test_cli_writes_json_and_report(tmp_path, capsys):
    out, report = tmp_path / "alerts.json", tmp_path / "report.md"
    assert main(ARGS + ["--out", str(out), "--report", str(report)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["alert_count"] == 11
    assert data["alerts"][0]["rule_id"] == "SSH-003"
    text = report.read_text(encoding="utf-8")
    assert "multi-stage activity" in text and "MITRE ATT&CK coverage" in text
    assert "SSH-003" in capsys.readouterr().out


def test_cli_fail_on_exit_codes(tmp_path):
    out = str(tmp_path / "a.json")
    assert main(ARGS + ["--out", out, "--fail-on", "critical"]) == 2
    quiet = ["--web", str(SAMPLES / "access.log"), "--out", out, "--fail-on", "critical"]
    assert main(quiet) == 0  # web-only logs contain no critical alert
