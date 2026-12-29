"""End-to-end API tests: auth, roles, CSRF, rate limit, XSS/SQLi safety, and dataset training."""

from __future__ import annotations

import shutil
from pathlib import Path

from fastapi.testclient import TestClient

from friday.app import create_app
from friday.config import AppConfig

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_PATH = REPO_ROOT / "rules.yaml"
SAMPLE_ALERTS = REPO_ROOT / "tests" / "fixtures" / "sample_alerts.json"


def _make_client(tmp_path: Path, *, rate_limit_max: int = 5):
    ds_dir = tmp_path / "datasets"
    ds_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy(SAMPLE_ALERTS, ds_dir / "sample_alerts.json")
    cfg = AppConfig(
        db_path=tmp_path / "friday.db",
        alerts_path=tmp_path / "alerts.json",
        rules_path=RULES_PATH,
        datasets_dir=ds_dir,
        protected_ips_file=tmp_path / "protected_ips.txt",
        wazuh_client_keys_path=tmp_path / "client.keys",
        cookie_secure=False,
        enable_live_reader=False,
        dry_run=True,
        login_rate_limit_max=rate_limit_max,
        fw_helper_path="",
        use_sudo_for_fw_helper=False,
    )
    app = create_app(cfg)
    app.state.auth.create_user("admin", "StrongAdminPass1!", role="admin")
    app.state.auth.create_user("analyst", "StrongAnalystPass1!", role="analyst")
    return TestClient(app), app


def test_auth_roles_csrf_and_rate_limit(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path, rate_limit_max=3)
    with client:
        # Unauthenticated rejected
        assert client.get("/api/overview").status_code == 401

        # Rate limit triggers after 3 failed logins
        for _ in range(3):
            r = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
            assert r.status_code == 401
        r_lim = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
        assert r_lim.status_code == 429

        # Analyst login succeeds in a fresh client with separate username
        client2, _ = _make_client(tmp_path / "c2")
        with client2:
            login_a = client2.post("/api/auth/login", json={"username": "analyst", "password": "StrongAnalystPass1!"})
            assert login_a.status_code == 200
            csrf_a = login_a.json()["csrf_token"]

            # Missing CSRF rejected on mutating endpoint
            assert client2.post("/api/alerts/poll").status_code == 403
            assert client2.post("/api/alerts/poll", headers={"X-CSRF-Token": csrf_a}).status_code == 200

            # Analyst forbidden from every admin endpoint
            assert client2.get("/api/admin/settings").status_code == 403
            assert client2.put("/api/admin/settings", json={"kill_switch": True}, headers={"X-CSRF-Token": csrf_a}).status_code == 403
            assert client2.get("/api/admin/users").status_code == 403
            assert client2.get("/api/admin/audit-log").status_code == 403
            assert client2.get("/api/admin/protected-ips").status_code == 403

            # Admin login allowed
            login_adm = client2.post("/api/auth/login", json={"username": "admin", "password": "StrongAdminPass1!"})
            assert login_adm.status_code == 200
            csrf_adm = login_adm.json()["csrf_token"]
            assert client2.get("/api/admin/settings").status_code == 200
            assert client2.put(
                "/api/admin/settings",
                json={"kill_switch": True},
                headers={"X-CSRF-Token": csrf_adm},
            ).status_code == 200
            audit = client2.get("/api/admin/audit-log").json()["items"]
            assert any(item["event_type"] == "settings_updated" for item in audit)


def test_dataset_replay_training_learns_step_by_step(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    with client:
        login = client.post("/api/auth/login", json={"username": "admin", "password": "StrongAdminPass1!"})
        csrf = login.json()["csrf_token"]
        headers = {"X-CSRF-Token": csrf}

        files = client.get("/api/datasets/files").json()["files"]
        assert any(f["filename"] == "sample_alerts.json" for f in files)

        imported = client.post("/api/datasets/import", json={"filename": "sample_alerts.json"}, headers=headers)
        assert imported.status_code == 200
        state = imported.json()
        ds_id = state["dataset"]["id"]
        assert state["progress"]["total"] == 6  # 6 unique IPs in sample_alerts.json

        # First IP is 198.51.100.21 (SSH brute force). Block it to train the model.
        first_ip = state["current_item"]["src_ip"]
        assert first_ip == "198.51.100.21"
        dec1 = client.post(
            f"/api/datasets/{ds_id}/decide",
            json={"src_ip": first_ip, "action": "block"},
            headers=headers,
        )
        assert dec1.status_code == 200

        # Step through intermediate IPs with allow/skip until 198.51.100.22 (also SSH brute force)
        cur_state = dec1.json()["state"]
        saw_ssh_prediction = False
        while cur_state["current_item"] is not None:
            cur_ip = cur_state["current_item"]["src_ip"]
            cur_detail = cur_state["current_detail"]
            if cur_ip == "198.51.100.22":
                assert cur_detail["prediction"]["predicted_label"] == "block"
                assert cur_detail["prediction"]["matched_ip"] == "198.51.100.21"
                assert cur_detail["prediction"]["similarity"] >= 0.90
                saw_ssh_prediction = True
            res = client.post(
                f"/api/datasets/{ds_id}/decide",
                json={"src_ip": cur_ip, "action": "skip"},
                headers=headers,
            )
            assert res.status_code == 200
            cur_state = res.json()["state"]

        assert saw_ssh_prediction is True


def test_bad_input_and_sqli_safety(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    with client:
        login = client.post("/api/auth/login", json={"username": "admin", "password": "StrongAdminPass1!"})
        headers = {"X-CSRF-Token": login.json()["csrf_token"]}

        # SQL injection in search parameter must not error or leak data
        r = client.get("/api/ips", params={"search": "' OR 1=1 --"})
        assert r.status_code == 200
        assert r.json()["items"] == []

        # Path traversal on dataset import rejected
        r_trav = client.post("/api/datasets/import", json={"filename": "../secret.json"}, headers=headers)
        assert r_trav.status_code == 400

        # Loopback block refused
        r_lb = client.post("/api/ips/127.0.0.1/block", json={}, headers=headers)
        assert r_lb.status_code == 403


def test_dataset_upload_and_validation(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    with client:
        login = client.post("/api/auth/login", json={"username": "admin", "password": "StrongAdminPass1!"})
        headers = {"X-CSRF-Token": login.json()["csrf_token"]}

        content = SAMPLE_ALERTS.read_bytes()
        # Valid upload
        r_ok = client.post(
            "/api/datasets/upload",
            params={"filename": "day2-alerts.json"},
            content=content,
            headers={**headers, "Content-Type": "application/octet-stream"},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["filename"] == "day2-alerts.json"

        files = [f["filename"] for f in client.get("/api/datasets/files").json()["files"]]
        assert "day2-alerts.json" in files

        # Reject path traversal and bad extension
        r_bad_path = client.post(
            "/api/datasets/upload",
            params={"filename": "../evil.json"},
            content=content,
            headers=headers,
        )
        assert r_bad_path.status_code == 400

        r_bad_ext = client.post(
            "/api/datasets/upload",
            params={"filename": "evil.sh"},
            content=b"echo hi",
            headers=headers,
        )
        assert r_bad_ext.status_code == 400

        # Reject missing CSRF
        r_no_csrf = client.post(
            "/api/datasets/upload",
            params={"filename": "nocsrf.json"},
            content=content,
        )
        assert r_no_csrf.status_code == 403
