"""Tests for k-NN cosine similarity matching, auto-block guardrails, and tickets."""

from __future__ import annotations

import json
import time
from pathlib import Path

from friday.alerts import insert_alert, parse_alert_object
from friday.config import AppConfig
from friday.db import Database
from friday.firewall import FirewallController
from friday.matcher import TrainingSample, cosine_similarity, evaluate_profile
from friday.protected_ips import ProtectedIPManager
from friday.rules import load_rules
from friday.service import FridayService

RULES_PATH = Path(__file__).resolve().parent.parent / "rules.yaml"


def _setup_service(tmp_path: Path, *, max_auto_per_hour: int = 10, dry_run: bool = True):
    cfg = AppConfig(
        db_path=tmp_path / "friday.db",
        alerts_path=tmp_path / "alerts.json",
        rules_path=RULES_PATH,
        datasets_dir=tmp_path / "datasets",
        protected_ips_file=tmp_path / "protected.txt",
        wazuh_client_keys_path=tmp_path / "client.keys",
        dry_run=dry_run,
        max_auto_blocks_per_hour=max_auto_per_hour,
    )
    db = Database(cfg.db_path)
    rules = load_rules(cfg.rules_path)
    prot = ProtectedIPManager(
        db,
        protected_file=cfg.protected_ips_file,
        wazuh_client_keys_path=cfg.wazuh_client_keys_path,
    )
    prot.seed_defaults()
    fw = FirewallController(prot, helper_path="", use_sudo=False)
    svc = FridayService(cfg, db, rules, prot, fw)
    return svc, db, rules


def _add_ssh_alerts(svc: FridayService, alert_prefix: str, ip: str, count: int) -> None:
    now = time.time()
    for i in range(count):
        obj = {
            "id": f"{alert_prefix}-{i}",
            "timestamp": "2026-12-28T10:00:00+00:00",
            "rule": {"id": "5710", "level": 6, "description": "sshd failed", "groups": ["sshd", "authentication_failed"]},
            "data": {"srcip": ip},
            "full_log": f"Failed password from {ip}",
        }
        parsed = parse_alert_object(obj, svc.rules)
        assert parsed is not None
        parsed.epoch = now + i
        insert_alert(svc.db, parsed, source="live")


def test_cosine_similarity_and_thresholds() -> None:
    rules = load_rules(RULES_PATH)
    assert cosine_similarity([1.0, 0.0], [1.0, 0.0]) == 1.0
    assert cosine_similarity([1.0, 0.0], [0.0, 1.0]) == 0.0
    assert cosine_similarity([0.0, 0.0], [1.0, 0.0]) == 0.0

    # No samples -> new
    res_empty = evaluate_profile({"ssh_failed_login": 0.5}, {"ssh_failed_login": 5}, 5, [], rules)
    assert res_empty.outcome == "new"

    samples = [
        TrainingSample(1, "198.51.100.1", "block", "analyst", {"ssh_failed_login": 0.6}),
    ]
    # Exact match >= 0.90 and min_count met -> auto_block
    res_auto = evaluate_profile({"ssh_failed_login": 0.5}, {"ssh_failed_login": 5}, 5, samples, rules)
    assert res_auto.outcome == "auto_block"
    assert res_auto.matched_ip == "198.51.100.1"
    assert res_auto.similarity >= 0.90

    # Same direction but below min_count (1 < 2) -> needs_review, not auto_block
    res_low = evaluate_profile({"ssh_failed_login": 0.1}, {"ssh_failed_login": 1}, 1, samples, rules)
    assert res_low.outcome == "needs_review"

    # Moderate similarity between 0.70 and 0.90 -> needs_review
    res_mid = evaluate_profile(
        {"ssh_failed_login": 0.8, "port_scan": 0.6},
        {"ssh_failed_login": 8, "port_scan": 9},
        17,
        samples,
        rules,
    )
    assert 0.70 <= res_mid.similarity < 0.90
    assert res_mid.outcome == "needs_review"


def test_auto_block_ticket_unblock_and_training_rules(tmp_path: Path) -> None:
    svc, db, _ = _setup_service(tmp_path)
    try:
        # 1. Before any analyst block, matching does NOT auto-block
        _add_ssh_alerts(svc, "a", "198.51.100.10", 3)
        st = svc.evaluate_and_update_ip("198.51.100.10", allow_auto_block=True)
        assert st["status"] == "new"

        # 2. Analyst blocks first IP -> now training_blocks == 1
        svc.decide_ip("198.51.100.10", "block", actor_id=None, actor_username="admin")
        assert svc.get_overview_stats()["training_blocks"] == 1

        # 3. Second IP with identical behaviour -> auto-blocked + ticket created, NOT used for training yet
        _add_ssh_alerts(svc, "b", "198.51.100.11", 3)
        st2 = svc.evaluate_and_update_ip("198.51.100.11", allow_auto_block=True)
        assert st2["status"] == "blocked"
        assert st2["blocked_source"] == "auto_block"

        tickets = svc.list_tickets(status="open")
        assert len(tickets) == 1
        assert tickets[0]["src_ip"] == "198.51.100.11"
        assert svc.get_overview_stats()["training_blocks"] == 1  # auto-block excluded!

        # 4. Confirming ticket promotes auto-block into training data
        svc.confirm_ticket(tickets[0]["id"], actor_id=None, actor_username="admin")
        assert svc.get_overview_stats()["training_blocks"] == 2

        # 5. Third IP auto-blocked, then unblocked -> saves Allow decision & resolves ticket
        _add_ssh_alerts(svc, "c", "198.51.100.12", 3)
        st3 = svc.evaluate_and_update_ip("198.51.100.12", allow_auto_block=True)
        assert st3["status"] == "blocked"
        svc.unblock_ip("198.51.100.12", actor_id=None, actor_username="admin")
        assert svc.get_ip_detail("198.51.100.12")["status"] == "allowed"
        assert svc.get_overview_stats()["training_allows"] == 1
    finally:
        db.close()


def test_kill_switch_and_hourly_breaker(tmp_path: Path) -> None:
    svc, db, _ = _setup_service(tmp_path, max_auto_per_hour=2)
    try:
        _add_ssh_alerts(svc, "seed", "198.51.100.1", 3)
        svc.decide_ip("198.51.100.1", "block", actor_id=None, actor_username="admin")

        # Kill switch blocks auto-blocking
        svc.update_settings({"kill_switch": True}, actor_id=None, actor_username="admin")
        _add_ssh_alerts(svc, "ks", "198.51.100.2", 3)
        assert svc.evaluate_and_update_ip("198.51.100.2", allow_auto_block=True)["status"] == "needs_review"

        svc.update_settings({"kill_switch": False}, actor_id=None, actor_username="admin")
        # Two auto-blocks succeed, third trips breaker (max=2)
        for idx in (3, 4):
            _add_ssh_alerts(svc, f"ok{idx}", f"198.51.100.{idx}", 3)
            assert svc.evaluate_and_update_ip(f"198.51.100.{idx}", allow_auto_block=True)["status"] == "blocked"

        _add_ssh_alerts(svc, "trip", "198.51.100.5", 3)
        st_trip = svc.evaluate_and_update_ip("198.51.100.5", allow_auto_block=True)
        assert st_trip["status"] == "needs_review"
        assert "limit reached" in st_trip["reason"].lower()
    finally:
        db.close()
