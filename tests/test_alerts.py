"""Tests for Wazuh alerts.json parsing, deduplication, rotation, and dataset listing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from friday.alerts import LiveAlertReader, list_dataset_files, resolve_dataset_file
from friday.db import Database
from friday.rules import load_rules

RULES_PATH = Path(__file__).resolve().parent.parent / "rules.yaml"


def _make_alert(alert_id: str, src_ip: str = "198.51.100.10", rule_id: str = "5710", desc: str = "sshd failed") -> str:
    return json.dumps(
        {
            "timestamp": "2026-12-28T10:00:00.000+0000",
            "id": alert_id,
            "rule": {"level": 5, "id": rule_id, "description": desc, "groups": ["sshd", "authentication_failed"]},
            "agent": {"id": "001", "name": "srv", "ip": "10.0.0.5"},
            "data": {"srcip": src_ip},
            "full_log": f"Failed password from {src_ip}",
        }
    )


def test_live_reader_dedup_resume_and_malformed(tmp_path: Path) -> None:
    db = Database(tmp_path / "test.db")
    rules = load_rules(RULES_PATH)
    alerts_file = tmp_path / "alerts.json"
    alerts_file.write_text(
        "\n".join(
            [
                _make_alert("a1", "198.51.100.10"),
                "{not valid json",
                json.dumps({"id": "no-ip", "rule": {"id": "100"}}),
                _make_alert("a1", "198.51.100.10"),  # duplicate id
                _make_alert("a2", "198.51.100.11"),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    reader = LiveAlertReader(db, alerts_file, rules)
    inserted, dups, skipped = reader.read_new_alerts()
    assert [a.alert_id for a in inserted] == ["a1", "a2"]
    assert dups == 1
    assert skipped == 2

    # Simulate restart: new reader instance resumes from SQLite cursor
    reader2 = LiveAlertReader(db, alerts_file, rules)
    with alerts_file.open("a", encoding="utf-8") as fh:
        fh.write(_make_alert("a3", "198.51.100.12") + "\n")
    inserted2, dups2, skipped2 = reader2.read_new_alerts()
    assert [a.alert_id for a in inserted2] == ["a3"]
    assert dups2 == 0
    assert skipped2 == 0
    db.close()


def test_live_reader_partial_line_waits_for_newline(tmp_path: Path) -> None:
    db = Database(tmp_path / "test.db")
    rules = load_rules(RULES_PATH)
    alerts_file = tmp_path / "alerts.json"
    full_line = _make_alert("p1", "203.0.113.10")
    half = len(full_line) // 2
    alerts_file.write_text(full_line[:half], encoding="utf-8")

    reader = LiveAlertReader(db, alerts_file, rules)
    inserted, _, _ = reader.read_new_alerts()
    assert inserted == []

    with alerts_file.open("a", encoding="utf-8") as fh:
        fh.write(full_line[half:] + "\n")
    inserted2, _, _ = reader.read_new_alerts()
    assert [a.alert_id for a in inserted2] == ["p1"]
    db.close()


def test_live_reader_survives_truncation_and_rotation(tmp_path: Path) -> None:
    db = Database(tmp_path / "test.db")
    rules = load_rules(RULES_PATH)
    alerts_file = tmp_path / "alerts.json"
    alerts_file.write_text(
        _make_alert("r1", "198.51.100.1") + "\n" + _make_alert("r2", "198.51.100.2") + "\n",
        encoding="utf-8",
    )

    reader = LiveAlertReader(db, alerts_file, rules)
    inserted, _, _ = reader.read_new_alerts()
    assert len(inserted) == 2

    # Simulate copytruncate (file shrunk smaller than previous offset)
    alerts_file.write_text(_make_alert("r3", "198.51.100.3") + "\n", encoding="utf-8")
    inserted2, _, _ = reader.read_new_alerts()
    assert [a.alert_id for a in inserted2] == ["r3"]

    # Simulate rename rotation (new inode)
    rotated = tmp_path / "alerts.json.1"
    alerts_file.replace(rotated)
    alerts_file.write_text(
        _make_alert("r3", "198.51.100.3") + "\n" + _make_alert("r4", "198.51.100.4") + "\n",
        encoding="utf-8",
    )
    inserted3, dups3, _ = reader.read_new_alerts()
    assert [a.alert_id for a in inserted3] == ["r4"]
    assert dups3 == 1
    db.close()


def test_dataset_file_listing_and_traversal_blocked(tmp_path: Path) -> None:
    ds_dir = tmp_path / "datasets"
    ds_dir.mkdir()
    (ds_dir / "README.md").write_text("docs", encoding="utf-8")
    (ds_dir / "notes.txt").write_text("ignore", encoding="utf-8")
    (ds_dir / "day1.json").write_text(_make_alert("d1") + "\n", encoding="utf-8")
    outside = tmp_path / "secret.json"
    outside.write_text("{}", encoding="utf-8")

    files = list_dataset_files(ds_dir)
    assert [f["filename"] for f in files] == ["day1.json"]
    assert resolve_dataset_file(ds_dir, "day1.json").name == "day1.json"

    with pytest.raises(ValueError):
        resolve_dataset_file(ds_dir, "../secret.json")
    with pytest.raises(ValueError):
        resolve_dataset_file(ds_dir, "notes.txt")
