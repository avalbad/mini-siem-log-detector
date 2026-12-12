from datetime import datetime, timedelta

from minisiem.models import Event
from minisiem.rules import Config, detect_all, find_burst

T0 = datetime(2026, 12, 11, 8, 0, 0)


def ssh_fail(sec, ip="203.0.113.5", user="root"):
    return Event(T0 + timedelta(seconds=sec), "auth", "ssh_failed", ip, user,
                 {"method": "password", "invalid_user": False})


def ssh_ok(sec, ip="203.0.113.5", user="ubuntu"):
    return Event(T0 + timedelta(seconds=sec), "auth", "ssh_accepted", ip, user,
                 {"method": "password"})


def http(sec, path="/", status=200, ip="203.0.113.9", ua="Mozilla/5.0"):
    return Event(T0 + timedelta(seconds=sec), "web", "http", ip,
                 data={"method": "GET", "path": path, "status": status, "ua": ua})


def fw(sec, port, ip="203.0.113.5"):
    return Event(T0 + timedelta(seconds=sec), "ufw", "fw_block", ip,
                 data={"proto": "TCP", "dport": port})


def rule_ids(alerts):
    return sorted(a.rule_id for a in alerts)


def test_find_burst_respects_window():
    evs = [ssh_fail(i * 100) for i in range(5)]  # 400s apart overall
    assert find_burst(evs, window=300, threshold=5) is None
    assert find_burst(evs, window=500, threshold=5) is not None


def test_ssh_below_threshold_no_alert():
    assert detect_all([ssh_fail(i) for i in range(4)]) == []


def test_ssh_bruteforce_alert_and_mitre():
    alerts = detect_all([ssh_fail(i) for i in range(5)])
    assert rule_ids(alerts) == ["SSH-001"]
    assert alerts[0].mitre_id == "T1110.001"
    assert alerts[0].tactic == "Credential Access"


def test_ssh_spray_needs_distinct_users():
    same = [ssh_fail(i, user="root") for i in range(6)]
    assert "SSH-002" not in rule_ids(detect_all(same))
    many = [ssh_fail(i, user=f"user{i}") for i in range(6)]
    assert "SSH-002" in rule_ids(detect_all(many))


def test_ssh_success_after_bruteforce_is_critical():
    events = [ssh_fail(i) for i in range(6)] + [ssh_ok(60)]
    alerts = detect_all(events)
    assert alerts[0].rule_id == "SSH-003"
    assert alerts[0].severity == "critical"
    assert alerts[0].details["accounts"] == ["ubuntu"]


def test_ssh_success_from_other_ip_not_flagged():
    events = [ssh_fail(i) for i in range(6)] + [ssh_ok(60, ip="192.0.2.10")]
    assert "SSH-003" not in rule_ids(detect_all(events))


def test_sources_are_grouped_per_ip():
    events = [ssh_fail(i, ip=f"203.0.113.{i}") for i in range(10)]
    assert detect_all(events) == []


def test_sqli_encoded_and_double_encoded():
    events = [
        http(0, "/p?id=1%27%20UNION%20SELECT%20NULL--"),
        http(1, "/p?id=1%2527%2520OR%25201%253D1"),
    ]
    alerts = detect_all(events)
    assert rule_ids(alerts) == ["WEB-001"]
    assert alerts[0].count == 2


def test_clean_requests_do_not_alert():
    events = [http(i, p) for i, p in enumerate(
        ["/", "/products?id=3", "/search?q=docker", "/about", "/static/app.js"])]
    assert detect_all(events) == []


def test_xss_and_traversal_and_possible_success_flag():
    events = [
        http(0, "/s?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"),
        http(1, "/dl?file=../../../../etc/passwd", status=200),
    ]
    alerts = detect_all(events)
    assert rule_ids(alerts) == ["WEB-002", "WEB-003"]
    traversal = next(a for a in alerts if a.rule_id == "WEB-003")
    assert traversal.details["returned_200"] is True


def test_scanner_user_agent():
    alerts = detect_all([http(0, ua="sqlmap/1.7.2#stable"), http(1, ua="Mozilla/5.0")])
    assert rule_ids(alerts) == ["WEB-004"]


def test_404_flood():
    events = [http(i, f"/x{i}", status=404) for i in range(15)]
    assert rule_ids(detect_all(events)) == ["WEB-005"]
    assert detect_all(events[:14]) == []


def test_request_flood_is_configurable():
    events = [http(i * 0.1) for i in range(30)]
    assert detect_all(events) == []
    alerts = detect_all(events, Config(flood_threshold=30))
    assert rule_ids(alerts) == ["WEB-006"]
    assert alerts[0].mitre_id == "T1499"


def test_port_scan_counts_distinct_ports():
    repeated = [fw(i, 3306) for i in range(20)]
    assert detect_all(repeated) == []
    scan = [fw(i, 1000 + i) for i in range(10)]
    alerts = detect_all(scan)
    assert rule_ids(alerts) == ["NET-001"]
    assert alerts[0].mitre_id == "T1595.001"


def test_alerts_sorted_by_severity():
    events = [fw(i, 1000 + i) for i in range(10)] + \
             [ssh_fail(i) for i in range(5)] + [ssh_ok(30)]
    severities = [a.severity for a in detect_all(events)]
    assert severities == ["critical", "high", "medium"]


def test_sqli_samples_are_unique():
    same = "/p?id=1%27%20UNION%20SELECT%20NULL--"
    events = [http(i, same) for i in range(3)] + [http(5, "/p?id=1%20OR%201%3D1")]
    alert = detect_all(events)[0]
    assert alert.count == 4
    assert alert.details["samples"] == [same, "/p?id=1%20OR%201%3D1"]
