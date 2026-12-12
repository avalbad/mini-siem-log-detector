import urllib.request
from datetime import datetime

import pytest

from minisiem import output
from minisiem.cli import main
from minisiem.models import Alert


def make_alert(severity="critical"):
    t = datetime(2026, 12, 11, 8, 17, 10)
    return Alert("SSH-003", "Successful SSH login after brute force", severity, "T1078",
                 "Valid Accounts", "Initial Access", "203.0.113.50", t, t, 1,
                 "desc", "Disable the account.")


def test_format_telegram_contains_key_fields():
    text = output.format_telegram(make_alert())
    for part in ("CRITICAL", "SSH-003", "T1078", "203.0.113.50", "Disable the account."):
        assert part in text


def test_send_telegram_filters_by_severity(monkeypatch):
    calls = []

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(request, timeout=0):
        calls.append(request.full_url)
        return Resp()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    alerts = [make_alert("critical"), make_alert("medium"), make_alert("low")]
    assert output.send_telegram(alerts, "TOKEN", "42", min_severity="high") == 1
    assert output.send_telegram(alerts, "TOKEN", "42", min_severity="low") == 3
    assert calls[0].startswith("https://api.telegram.org/botTOKEN/")


def test_telegram_failure_does_not_leak_token(monkeypatch, capsys):
    def boom(request, timeout=0):
        raise OSError("network down")

    monkeypatch.setattr(urllib.request, "urlopen", boom)
    assert output.send_telegram([make_alert()], "SECRET-TOKEN", "42") == 0
    assert "SECRET-TOKEN" not in capsys.readouterr().out


def test_cli_requires_telegram_env(tmp_path, monkeypatch):
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    monkeypatch.delenv("TELEGRAM_CHAT_ID", raising=False)
    log = tmp_path / "access.log"
    log.write_text("", encoding="utf-8")
    assert main(["--web", str(log), "--out", str(tmp_path / "o.json"), "--telegram"]) == 1


def test_cli_needs_a_source():
    with pytest.raises(SystemExit):
        main([])


def test_console_summary_is_ascii_and_handles_empty():
    assert output.console_summary([]) == "No alerts."
    assert output.console_summary([make_alert()]).isascii()
