"""Tests for the root-owned bin/friday-fw-helper script."""

from __future__ import annotations

import importlib.machinery
import importlib.util
from pathlib import Path
from types import SimpleNamespace


def _load_helper():
    helper_path = Path(__file__).resolve().parent.parent / "bin" / "friday-fw-helper"
    loader = importlib.machinery.SourceFileLoader("friday_fw_helper", str(helper_path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_helper_rejects_bad_args_and_protected_ips(tmp_path: Path, monkeypatch) -> None:
    helper = _load_helper()
    prot_file = tmp_path / "protected_ips.txt"
    prot_file.write_text("127.0.0.0/8\n::1/128\n203.0.113.9\n", encoding="utf-8")
    monkeypatch.setattr(helper, "PROTECTED_LIST_PATH", prot_file)
    monkeypatch.setattr(helper, "WAZUH_CLIENT_KEYS", tmp_path / "missing.keys")

    calls: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        assert kwargs.get("shell") is False
        calls.append(cmd)
        return SimpleNamespace(returncode=0, stdout="Rule inserted", stderr="")

    monkeypatch.setattr(helper.subprocess, "run", fake_run)

    # Bad actions / injection attempts
    assert helper.main(["drop", "198.51.100.1"]) == 2
    assert helper.main(["block", "198.51.100.1;id"]) == 2
    assert helper.main(["block", "-h"]) == 2
    assert helper.main(["block", "198.51.100.0/24"]) == 2

    # Protected IPs refused with exit code 3
    assert helper.main(["block", "127.0.0.1"]) == 3
    assert helper.main(["block", "203.0.113.9"]) == 3
    assert calls == []

    # Valid external IP calls ufw without shell
    assert helper.main(["block", "198.51.100.55"]) == 0
    assert calls[-1][-1] == "friday-managed"
    assert "198.51.100.55" in calls[-1]
