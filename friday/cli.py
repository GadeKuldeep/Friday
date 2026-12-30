"""Command-line entry point for Friday."""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

import uvicorn

from friday.app import create_app
from friday.auth import AuthManager
from friday.benchmark import benchmark_database, format_benchmark_report
from friday.config import AppConfig
from friday.db import Database
from friday.firewall import FirewallController
from friday.protected_ips import ProtectedIPManager
from friday.rules import load_rules
from friday.service import FridayService


def cmd_serve(args: argparse.Namespace) -> int:
    cfg = AppConfig.load(args.config)
    if args.host:
        cfg.host = args.host
    if args.port:
        cfg.port = args.port
    if args.insecure_dev:
        cfg.cookie_secure = False
    if args.no_live_reader:
        cfg.enable_live_reader = False

    app = create_app(cfg)
    ssl_kwargs: dict[str, str] = {}
    if cfg.tls_cert_path and cfg.tls_key_path:
        cert = Path(cfg.tls_cert_path)
        key = Path(cfg.tls_key_path)
        if not cert.is_file() or not key.is_file():
            print(f"ERROR: TLS cert/key not found ({cert}, {key})", file=sys.stderr)
            return 1
        ssl_kwargs = {"ssl_certfile": str(cert), "ssl_keyfile": str(key)}
    elif not args.insecure_dev:
        print(
            "WARNING: No TLS cert/key configured. Use --insecure-dev only for local lab testing.",
            file=sys.stderr,
        )

    uvicorn.run(app, host=cfg.host, port=cfg.port, log_level="info", **ssl_kwargs)
    return 0


def cmd_init_admin(args: argparse.Namespace) -> int:
    cfg = AppConfig.load(args.config)
    db = Database(cfg.db_path)
    auth = AuthManager(db)
    username = args.username
    if not username:
        username = input("Admin username: ").strip()
    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = getpass.getpass("Admin password (min 8 chars): ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("ERROR: Passwords do not match.", file=sys.stderr)
            db.close()
            return 1
    try:
        user = auth.create_user(username, password, role="admin")
        db.add_audit(
            "admin_initialized",
            actor_username="cli",
            target=user["username"],
            details={"role": "admin"},
        )
        print(f"Created admin user: {user['username']}")
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        db.close()
        return 1
    finally:
        db.close()
    return 0


def cmd_import_dataset(args: argparse.Namespace) -> int:
    cfg = AppConfig.load(args.config)
    db = Database(cfg.db_path)
    rules = load_rules(cfg.rules_path)
    protected = ProtectedIPManager(
        db,
        protected_file=cfg.protected_ips_file,
        wazuh_client_keys_path=cfg.wazuh_client_keys_path,
        admin_ips=cfg.admin_ips,
    )
    protected.seed_defaults()
    fw = FirewallController(protected, helper_path=cfg.fw_helper_path, use_sudo=cfg.use_sudo_for_fw_helper)
    service = FridayService(cfg, db, rules, protected, fw)
    try:
        res = service.import_dataset_file(args.filename, actor_id=None, actor_username="cli")
        ds = res["dataset"]
        print(
            f"Imported {ds['filename']}: {ds['alert_count']} new alerts, "
            f"{ds['unique_ip_count']} unique IPs, {ds['duplicate_alerts']} duplicates, "
            f"{ds['skipped_lines']} skipped lines."
        )
        return 0
    except (ValueError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        db.close()


def cmd_benchmark(args: argparse.Namespace) -> int:
    import json

    cfg = AppConfig.load(args.config)
    db_path = Path(args.db) if args.db else cfg.db_path
    if not db_path.is_file():
        print(
            f"ERROR: Database not found at {db_path}. Train Friday first or pass --db PATH.",
            file=sys.stderr,
        )
        return 1
    db = Database(db_path)
    rules = load_rules(cfg.rules_path)
    try:
        settings = {
            "k": db.get_setting("k", rules.matching.k),
            "auto_block_threshold": db.get_setting(
                "auto_block_threshold", rules.matching.auto_block_threshold
            ),
            "needs_review_threshold": db.get_setting(
                "needs_review_threshold", rules.matching.needs_review_threshold
            ),
            "min_total_events": db.get_setting("min_total_events", rules.matching.min_total_events),
            "require_feature_min_counts": db.get_setting(
                "require_feature_min_counts", rules.matching.require_feature_min_counts
            ),
        }
        report = benchmark_database(db, rules, settings)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(format_benchmark_report(report))
        return 0
    finally:
        db.close()


def cmd_poll_once(args: argparse.Namespace) -> int:
    cfg = AppConfig.load(args.config)
    db = Database(cfg.db_path)
    rules = load_rules(cfg.rules_path)
    protected = ProtectedIPManager(
        db,
        protected_file=cfg.protected_ips_file,
        wazuh_client_keys_path=cfg.wazuh_client_keys_path,
        admin_ips=cfg.admin_ips,
    )
    protected.seed_defaults()
    fw = FirewallController(protected, helper_path=cfg.fw_helper_path, use_sudo=cfg.use_sudo_for_fw_helper)
    service = FridayService(cfg, db, rules, protected, fw)
    try:
        result = service.poll_live_alerts()
        print(
            f"Polled {cfg.alerts_path}: {result['inserted']} inserted, "
            f"{result['duplicates']} duplicates, {result['skipped']} skipped, "
            f"{len(result['touched_ips'])} IP(s) updated."
        )
        return 0
    finally:
        db.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="friday", description="Friday Wazuh Incident Response")
    parser.add_argument("--config", default=None, help="Path to config.yaml")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Start the Friday HTTPS web server")
    p_serve.add_argument("--host", default=None)
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.add_argument(
        "--insecure-dev",
        action="store_true",
        help="Disable Secure cookie flag for local HTTP lab testing only",
    )
    p_serve.add_argument(
        "--no-live-reader",
        action="store_true",
        help="Disable live tailing of alerts.json (useful for offline dataset training)",
    )
    p_serve.set_defaults(func=cmd_serve)

    p_admin = sub.add_parser("init-admin", help="Create an admin account (no default password)")
    p_admin.add_argument("--username", default="")
    p_admin.add_argument("--password-stdin", action="store_true")
    p_admin.set_defaults(func=cmd_init_admin)

    p_imp = sub.add_parser("import-dataset", help="Import a file from datasets/ into the training queue")
    p_imp.add_argument("filename", help="Filename inside datasets/")
    p_imp.set_defaults(func=cmd_import_dataset)

    p_poll = sub.add_parser("poll-once", help="Run a single poll cycle on alerts.json")
    p_poll.set_defaults(func=cmd_poll_once)

    p_bench = sub.add_parser(
        "benchmark",
        help="Compute confusion matrix and k-NN benchmark from trained decisions in SQLite",
    )
    p_bench.add_argument("--db", default=None, help="Path to friday.db (defaults to config db_path)")
    p_bench.add_argument("--json", action="store_true", help="Output JSON instead of text table")
    p_bench.set_defaults(func=cmd_benchmark)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
