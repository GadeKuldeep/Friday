"""Tests for protected IP rules and IP validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from friday.db import Database
from friday.protected_ips import ProtectedIPManager, parse_resolv_conf, parse_wazuh_client_keys, validate_ip


def test_validate_ip_rejects_bad_inputs() -> None:
    assert str(validate_ip("198.51.100.5")) == "198.51.100.5"
    assert str(validate_ip("2001:db8::1")) == "2001:db8::1"
    for bad in ("", "198.51.100.0/24", "1.2.3.4; rm -rf /", "--help", "999.999.999.999", "fe80::1%eth0"):
        with pytest.raises(ValueError):
            validate_ip(bad)


def test_protected_ip_manager_checks(tmp_path: Path) -> None:
    db = Database(tmp_path / "prot.db")
    keys_file = tmp_path / "client.keys"
    keys_file.write_text(
        "001 web-01 10.20.30.40 abcdef\n002 any-agent any 123456\n",
        encoding="utf-8",
    )
    resolv = tmp_path / "resolv.conf"
    resolv.write_text("# comment\nnameserver 1.1.1.1\nnameserver 2001:4860:4860::8888\n", encoding="utf-8")

    assert parse_wazuh_client_keys(keys_file) == ["10.20.30.40"]
    assert parse_resolv_conf(resolv) == ["1.1.1.1", "2001:4860:4860::8888"]

    mgr = ProtectedIPManager(
        db,
        protected_file=tmp_path / "protected_ips.txt",
        wazuh_client_keys_path=keys_file,
        admin_ips=["203.0.113.5"],
    )
    mgr.seed_defaults()
    added = mgr.add_entry("10.50.0.0/16", note="Internal office subnet")

    assert mgr.check_protected("127.0.0.1")[0] is True
    assert mgr.check_protected("::1")[0] is True
    assert mgr.check_protected("10.20.30.40")[0] is True  # Wazuh agent
    assert mgr.check_protected("203.0.113.5")[0] is True  # Admin IP
    assert mgr.check_protected("10.50.12.34")[0] is True  # Manual CIDR
    assert mgr.check_protected("198.51.100.77")[0] is False  # External attacker

    # Cannot remove built-in loopback
    loopback_row = db.fetchone("SELECT id FROM protected_ips WHERE entry = '127.0.0.0/8'")
    assert loopback_row is not None
    with pytest.raises(ValueError):
        mgr.remove_entry(loopback_row["id"])

    # Manual entry can be removed
    mgr.remove_entry(added["id"])
    assert mgr.check_protected("10.50.12.34")[0] is False
    db.close()
