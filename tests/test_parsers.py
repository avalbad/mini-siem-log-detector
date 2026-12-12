from datetime import datetime

from minisiem.parsers import parse_auth_log, parse_ufw_log, parse_web_log


def test_auth_iso_failed_invalid_user():
    line = ("2026-12-11T08:14:00.123456+00:00 web01 sshd[2101]: Failed password for "
            "invalid user admin from 203.0.113.50 port 51512 ssh2")
    (ev,) = list(parse_auth_log([line]))
    assert ev.kind == "ssh_failed"
    assert ev.ip == "203.0.113.50"
    assert ev.user == "admin"
    assert ev.data["invalid_user"] is True
    assert ev.timestamp == datetime(2026, 12, 11, 8, 14, 0, 123456)


def test_auth_iso_timezone_converted_to_utc():
    line = ("2026-12-11T10:00:00+03:30 web01 sshd[1]: Failed password for root "
            "from 203.0.113.9 port 22 ssh2")
    (ev,) = list(parse_auth_log([line]))
    assert ev.timestamp == datetime(2026, 12, 11, 6, 30, 0)


def test_auth_traditional_syslog_with_year_and_padded_day():
    line = ("Dec  5 03:04:05 web01 sshd[9]: Failed password for root "
            "from 198.51.100.7 port 2222 ssh2")
    (ev,) = list(parse_auth_log([line], year=2026))
    assert ev.timestamp == datetime(2026, 12, 5, 3, 4, 5)
    assert ev.data["invalid_user"] is False


def test_auth_accepted_and_noise_ignored():
    lines = [
        "2026-12-11T08:17:10.000000+00:00 web01 sshd[5]: Accepted password for ubuntu "
        "from 203.0.113.50 port 51999 ssh2",
        "2026-12-11T08:18:00.000000+00:00 web01 CRON[7]: session opened for user root",
        "garbage line",
    ]
    events = list(parse_auth_log(lines))
    assert [e.kind for e in events] == ["ssh_accepted"]
    assert events[0].user == "ubuntu"


def test_web_parser_fields_and_timezone():
    line = ('203.0.113.77 - - [11/Dec/2026:09:02:11 +0330] "GET /products?id=1%27%20OR%201%3D1-- '
            'HTTP/1.1" 200 512 "-" "sqlmap/1.7.2"')
    (ev,) = list(parse_web_log([line]))
    assert ev.ip == "203.0.113.77"
    assert ev.data["status"] == 200
    assert ev.data["ua"] == "sqlmap/1.7.2"
    assert ev.timestamp == datetime(2026, 12, 11, 5, 32, 11)


def test_web_parser_skips_malformed():
    assert list(parse_web_log(['1.2.3.4 - - [bad] "-" 400 0'])) == []


def test_ufw_parser():
    line = ("Dec 11 08:05:02 web01 kernel: [ 1234.567] [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.50 "
            "DST=10.0.0.5 LEN=44 PROTO=TCP SPT=44321 DPT=3306 WINDOW=1024 SYN")
    (ev,) = list(parse_ufw_log([line], year=2026))
    assert ev.kind == "fw_block"
    assert ev.ip == "203.0.113.50"
    assert ev.data["dport"] == 3306
