"""Tests for rules.yaml classification, rolling window, and scaling."""

from __future__ import annotations

from pathlib import Path

from friday.rules import load_rules

RULES_PATH = Path(__file__).resolve().parent.parent / "rules.yaml"


def test_all_seven_features_match() -> None:
    rules = load_rules(RULES_PATH)
    cases = [
        ({"rule": {"id": "20100", "description": "ICMP ping sweep"}, "full_log": ""}, "ping_discovery"),
        ({"rule": {"id": "99999", "groups": ["port_scan"], "description": ""}, "full_log": ""}, "port_scan"),
        ({"rule": {"id": "5710", "description": "sshd failed"}, "full_log": ""}, "ssh_failed_login"),
        ({"rule": {"id": "99999", "description": "attack"}, "full_log": "GET /?q=1 UNION SELECT * FROM users"}, "sql_injection"),
        ({"rule": {"id": "31151", "description": "404 flood"}, "full_log": "gobuster GET /admin"}, "dir_enum"),
        ({"rule": {"id": "31153", "description": "web auth failed"}, "full_log": "POST /wp-login.php 401"}, "web_login_attempts"),
        ({"rule": {"id": "100107", "description": "SYN flood burst"}, "full_log": "hping3 tcp syn flood"}, "syn_flood"),
    ]
    for alert, expected in cases:
        matched = rules.classify_alert(alert)
        assert expected in matched, f"Expected {expected} for {alert}, got {matched}"


def test_profile_scaling_caps_at_one() -> None:
    rules = load_rules(RULES_PATH)
    feature_lists = [["ssh_failed_login"] for _ in range(25)] + [["sql_injection"] for _ in range(2)]
    vec, counts, total = rules.build_profile(feature_lists)
    assert total == 27
    assert counts["ssh_failed_login"] == 25
    assert vec["ssh_failed_login"] == 1.0  # capped at 1.0 even above cap=10
    assert counts["sql_injection"] == 2
    assert vec["sql_injection"] == 0.4  # 2 / 5
    assert vec["syn_flood"] == 0.0
