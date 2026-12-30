"""Tests for confusion matrix metrics, LOOCV zero-leakage evaluation, and online queue stats."""

from __future__ import annotations

from pathlib import Path

from friday.benchmark import (
    EvaluationRecord,
    benchmark_database,
    compute_confusion_metrics,
    evaluate_records_loocv,
    format_benchmark_report,
)
from friday.config import AppConfig
from friday.db import Database
from friday.firewall import FirewallController
from friday.protected_ips import ProtectedIPManager
from friday.rules import load_rules
from friday.service import FridayService

RULES_PATH = Path(__file__).resolve().parent.parent / "rules.yaml"


def test_confusion_metrics_math() -> None:
    pairs = [
        ("block", "block"),
        ("block", "block"),
        ("block", "allow"),
        ("allow", "block"),
        ("allow", "allow"),
        ("allow", "allow"),
    ]
    m = compute_confusion_metrics(pairs)
    assert (m.tp, m.fn, m.fp, m.tn) == (2, 1, 1, 2)
    assert m.total == 6
    assert round(m.accuracy, 4) == 0.6667
    assert round(m.precision, 4) == 0.6667
    assert round(m.recall, 4) == 0.6667
    assert round(m.specificity, 4) == 0.6667
    assert round(m.fpr, 4) == 0.3333
    assert round(m.f1, 4) == 0.6667


def test_loocv_separates_clusters_without_leakage() -> None:
    rules = load_rules(RULES_PATH)
    records = [
        EvaluationRecord(1, "198.51.100.1", "block", {"ssh_failed_login": 0.6}, {"ssh_failed_login": 6}, 6),
        EvaluationRecord(2, "198.51.100.2", "block", {"ssh_failed_login": 0.5}, {"ssh_failed_login": 5}, 5),
        EvaluationRecord(3, "203.0.113.1", "allow", {"web_login_attempts": 0.5}, {"web_login_attempts": 6}, 6),
        EvaluationRecord(4, "203.0.113.2", "allow", {"web_login_attempts": 0.4}, {"web_login_attempts": 5}, 5),
    ]
    res = evaluate_records_loocv(records, rules)
    strict = res["strict_auto_block"]["matrix"]
    assert strict == {"tp": 2, "fp": 0, "tn": 2, "fn": 0}
    assert res["strict_auto_block"]["accuracy"] == 1.0
    assert res["strict_auto_block"]["f1"] == 1.0


def test_benchmark_database_and_cli_report(tmp_path: Path) -> None:
    rules = load_rules(RULES_PATH)
    cfg = AppConfig(
        db_path=tmp_path / "bench.db",
        alerts_path=tmp_path / "alerts.json",
        rules_path=RULES_PATH,
        datasets_dir=tmp_path / "datasets",
        protected_ips_file=tmp_path / "protected.txt",
        wazuh_client_keys_path=tmp_path / "client.keys",
        dry_run=True,
        fw_helper_path="",
        use_sudo_for_fw_helper=False,
    )
    db = Database(cfg.db_path)
    prot = ProtectedIPManager(db)
    prot.seed_defaults()
    fw = FirewallController(prot, helper_path="", use_sudo=False)
    svc = FridayService(cfg, db, rules, prot, fw)
    try:
        # Insert 3 decisions directly via decide_ip (using zero-alert profiles is fine for DB round-trip test)
        svc.decide_ip("198.51.100.10", "block", actor_id=None, actor_username="admin")
        svc.decide_ip("203.0.113.10", "allow", actor_id=None, actor_username="admin")
        report = benchmark_database(db, rules, svc.get_settings())
        text = format_benchmark_report(report)
        assert "Friday k-NN Algorithm Benchmark" in text
        assert report["loocv"]["samples"]["total"] == 2
        assert report["loocv"]["samples"]["block"] == 1
        assert report["loocv"]["samples"]["allow"] == 1
    finally:
        db.close()
