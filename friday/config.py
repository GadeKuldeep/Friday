"""Configuration loading for Friday."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


def _parse_bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off"}:
        return False
    return default


def _parse_list(value: Any) -> list[str]:
    if not value:
        return []
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return [part.strip() for part in str(value).split(",") if part.strip()]


@dataclass
class AppConfig:
    """Runtime configuration resolved from YAML file and environment variables."""

    host: str = "0.0.0.0"
    port: int = 8443
    db_path: Path = field(default_factory=lambda: Path("data/friday.db"))
    alerts_path: Path = field(default_factory=lambda: Path("/var/ossec/logs/alerts/alerts.json"))
    rules_path: Path = field(default_factory=lambda: Path("rules.yaml"))
    datasets_dir: Path = field(default_factory=lambda: Path("datasets"))
    protected_ips_file: Path = field(default_factory=lambda: Path("data/protected_ips.txt"))
    wazuh_client_keys_path: Path = field(default_factory=lambda: Path("/var/ossec/etc/client.keys"))

    tls_cert_path: str = ""
    tls_key_path: str = ""

    cookie_secure: bool = True
    session_ttl_hours: int = 12
    login_rate_limit_max: int = 5
    login_rate_limit_window_seconds: int = 300

    poll_interval_seconds: float = 1.0
    enable_live_reader: bool = True

    fw_helper_path: str = "/usr/local/libexec/friday-fw-helper"
    use_sudo_for_fw_helper: bool = True

    dry_run: bool = True
    kill_switch: bool = False
    auto_block_enabled: bool = True
    max_auto_blocks_per_hour: int = 10
    admin_ips: list[str] = field(default_factory=list)

    @classmethod
    def load(cls, config_path: str | Path | None = None) -> "AppConfig":
        """Load configuration from an optional YAML file with FRIDAY_* env overrides."""
        raw: dict[str, Any] = {}
        chosen = config_path or os.environ.get("FRIDAY_CONFIG")
        if not chosen:
            for candidate in (Path("config.yaml"), Path("/etc/friday/config.yaml")):
                if candidate.is_file():
                    chosen = candidate
                    break
        if chosen:
            path = Path(chosen)
            if path.is_file():
                loaded = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
                if isinstance(loaded, dict):
                    raw = loaded

        def get(key: str, env_key: str, default: Any) -> Any:
            if env_key in os.environ and os.environ[env_key] != "":
                return os.environ[env_key]
            return raw.get(key, default)

        return cls(
            host=str(get("host", "FRIDAY_HOST", "0.0.0.0")),
            port=int(get("port", "FRIDAY_PORT", 8443)),
            db_path=Path(str(get("db_path", "FRIDAY_DB_PATH", "data/friday.db"))),
            alerts_path=Path(
                str(get("alerts_path", "FRIDAY_ALERTS_PATH", "/var/ossec/logs/alerts/alerts.json"))
            ),
            rules_path=Path(str(get("rules_path", "FRIDAY_RULES_PATH", "rules.yaml"))),
            datasets_dir=Path(str(get("datasets_dir", "FRIDAY_DATASETS_DIR", "datasets"))),
            protected_ips_file=Path(
                str(get("protected_ips_file", "FRIDAY_PROTECTED_IPS_FILE", "data/protected_ips.txt"))
            ),
            wazuh_client_keys_path=Path(
                str(
                    get(
                        "wazuh_client_keys_path",
                        "FRIDAY_WAZUH_CLIENT_KEYS",
                        "/var/ossec/etc/client.keys",
                    )
                )
            ),
            tls_cert_path=str(get("tls_cert_path", "FRIDAY_TLS_CERT", "") or ""),
            tls_key_path=str(get("tls_key_path", "FRIDAY_TLS_KEY", "") or ""),
            cookie_secure=_parse_bool(get("cookie_secure", "FRIDAY_COOKIE_SECURE", True), True),
            session_ttl_hours=max(1, int(get("session_ttl_hours", "FRIDAY_SESSION_TTL_HOURS", 12))),
            login_rate_limit_max=max(
                1, int(get("login_rate_limit_max", "FRIDAY_LOGIN_RATE_LIMIT_MAX", 5))
            ),
            login_rate_limit_window_seconds=max(
                10,
                int(
                    get(
                        "login_rate_limit_window_seconds",
                        "FRIDAY_LOGIN_RATE_LIMIT_WINDOW_SECONDS",
                        300,
                    )
                ),
            ),
            poll_interval_seconds=max(
                0.2, float(get("poll_interval_seconds", "FRIDAY_POLL_INTERVAL", 1.0))
            ),
            enable_live_reader=_parse_bool(
                get("enable_live_reader", "FRIDAY_ENABLE_LIVE_READER", True), True
            ),
            fw_helper_path=str(
                get("fw_helper_path", "FRIDAY_FW_HELPER", "/usr/local/libexec/friday-fw-helper")
                or ""
            ),
            use_sudo_for_fw_helper=_parse_bool(
                get("use_sudo_for_fw_helper", "FRIDAY_USE_SUDO_FW_HELPER", True), True
            ),
            dry_run=_parse_bool(get("dry_run", "FRIDAY_DRY_RUN", True), True),
            kill_switch=_parse_bool(get("kill_switch", "FRIDAY_KILL_SWITCH", False), False),
            auto_block_enabled=_parse_bool(
                get("auto_block_enabled", "FRIDAY_AUTO_BLOCK_ENABLED", True), True
            ),
            max_auto_blocks_per_hour=max(
                1, int(get("max_auto_blocks_per_hour", "FRIDAY_MAX_AUTO_BLOCKS_PER_HOUR", 10))
            ),
            admin_ips=_parse_list(get("admin_ips", "FRIDAY_ADMIN_IPS", [])),
        )
