"""SQLite database wrapper with parameterized queries only."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def utc_now_epoch() -> float:
    return time.time()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('admin', 'analyst')),
    disabled INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL,
    csrf_token TEXT NOT NULL,
    remote_ip TEXT,
    created_at REAL NOT NULL,
    last_seen_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    remote_ip TEXT NOT NULL,
    username TEXT NOT NULL,
    succeeded INTEGER NOT NULL,
    attempted_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_login_attempts_lookup
    ON login_attempts(remote_ip, username, attempted_at);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS protected_ips (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entry TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK(kind IN ('ip', 'cidr')),
    source TEXT NOT NULL DEFAULT 'manual',
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reader_state (
    path TEXT PRIMARY KEY,
    inode TEXT NOT NULL,
    offset INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    src_ip TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    epoch REAL NOT NULL,
    rule_id TEXT NOT NULL,
    rule_level INTEGER NOT NULL DEFAULT 0,
    rule_description TEXT NOT NULL DEFAULT '',
    rule_groups_json TEXT NOT NULL DEFAULT '[]',
    features_json TEXT NOT NULL DEFAULT '[]',
    location TEXT NOT NULL DEFAULT '',
    decoder_name TEXT NOT NULL DEFAULT '',
    agent_id TEXT NOT NULL DEFAULT '',
    agent_name TEXT NOT NULL DEFAULT '',
    agent_ip TEXT NOT NULL DEFAULT '',
    full_log TEXT NOT NULL DEFAULT '',
    raw_json TEXT NOT NULL DEFAULT '{}',
    source TEXT NOT NULL DEFAULT 'live',
    dataset_name TEXT NOT NULL DEFAULT '',
    ingested_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_src_ip_epoch ON alerts(src_ip, epoch DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_source_dataset ON alerts(source, dataset_name);

CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    src_ip TEXT NOT NULL,
    decision TEXT NOT NULL CHECK(decision IN ('block', 'allow')),
    origin TEXT NOT NULL CHECK(origin IN ('analyst', 'auto_block', 'unblock')),
    used_for_training INTEGER NOT NULL DEFAULT 0,
    vector_json TEXT NOT NULL,
    raw_counts_json TEXT NOT NULL,
    total_events INTEGER NOT NULL DEFAULT 0,
    matched_ip TEXT,
    similarity REAL,
    reason TEXT NOT NULL,
    analyst_id INTEGER,
    dataset_name TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    created_epoch REAL NOT NULL,
    FOREIGN KEY(analyst_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_decisions_src_ip ON decisions(src_ip, created_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_decisions_training ON decisions(used_for_training, origin);

CREATE TABLE IF NOT EXISTS ip_state (
    src_ip TEXT PRIMARY KEY,
    status TEXT NOT NULL CHECK(status IN ('new', 'needs_review', 'blocked', 'allowed')),
    blocked_source TEXT NOT NULL DEFAULT 'none' CHECK(blocked_source IN ('none', 'analyst', 'auto_block')),
    reason TEXT NOT NULL DEFAULT '',
    matched_ip TEXT,
    similarity REAL,
    last_alert_at TEXT NOT NULL DEFAULT '',
    last_alert_epoch REAL NOT NULL DEFAULT 0,
    alert_count INTEGER NOT NULL DEFAULT 0,
    vector_json TEXT NOT NULL DEFAULT '{}',
    raw_counts_json TEXT NOT NULL DEFAULT '{}',
    active_decision_id INTEGER,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(active_decision_id) REFERENCES decisions(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_ip_state_status ON ip_state(status, last_alert_epoch DESC);

CREATE TABLE IF NOT EXISTS tickets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    src_ip TEXT NOT NULL,
    matched_ip TEXT,
    similarity REAL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('open', 'confirmed', 'unblocked')),
    decision_id INTEGER,
    alert_ids_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    created_epoch REAL NOT NULL,
    resolved_at TEXT,
    resolved_by INTEGER,
    FOREIGN KEY(decision_id) REFERENCES decisions(id) ON DELETE SET NULL,
    FOREIGN KEY(resolved_by) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_tickets_status ON tickets(status, created_epoch DESC);

CREATE TABLE IF NOT EXISTS datasets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    filename TEXT NOT NULL,
    alert_count INTEGER NOT NULL DEFAULT 0,
    unique_ip_count INTEGER NOT NULL DEFAULT 0,
    skipped_lines INTEGER NOT NULL DEFAULT 0,
    duplicate_alerts INTEGER NOT NULL DEFAULT 0,
    imported_at TEXT NOT NULL,
    imported_by INTEGER,
    FOREIGN KEY(imported_by) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS training_queue (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dataset_id INTEGER NOT NULL,
    src_ip TEXT NOT NULL,
    position INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'block', 'allow', 'skipped')),
    predicted_label TEXT,
    predicted_similarity REAL,
    predicted_matched_ip TEXT,
    predicted_reason TEXT,
    actual_decision_id INTEGER,
    decided_at TEXT,
    UNIQUE(dataset_id, src_ip),
    FOREIGN KEY(dataset_id) REFERENCES datasets(id) ON DELETE CASCADE,
    FOREIGN KEY(actual_decision_id) REFERENCES decisions(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_training_queue_dataset ON training_queue(dataset_id, position ASC);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    actor_id INTEGER,
    actor_username TEXT NOT NULL DEFAULT 'system',
    target TEXT NOT NULL DEFAULT '',
    details_json TEXT NOT NULL DEFAULT '{}',
    remote_ip TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY(actor_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_log_created ON audit_log(created_at DESC);
"""


class Database:
    """Thread-safe SQLite database helper."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.executescript(SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, params)
            self._conn.commit()
            return cur

    def fetchone(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(sql, params).fetchone()
            return dict(row) if row is not None else None

    def fetchall(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    def get_setting(self, key: str, default: Any = None) -> Any:
        row = self.fetchone("SELECT value FROM settings WHERE key = ?", (key,))
        if row is None:
            return default
        try:
            return json.loads(row["value"])
        except (TypeError, json.JSONDecodeError):
            return row["value"]

    def set_setting(self, key: str, value: Any) -> None:
        serialized = json.dumps(value)
        now = utc_now_iso()
        self.execute(
            """
            INSERT INTO settings(key, value, updated_at)
            VALUES(?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            """,
            (key, serialized, now),
        )

    def ensure_default_settings(self, defaults: dict[str, Any]) -> None:
        for key, value in defaults.items():
            if self.fetchone("SELECT 1 FROM settings WHERE key = ?", (key,)) is None:
                self.set_setting(key, value)

    def add_audit(
        self,
        event_type: str,
        *,
        actor_id: int | None = None,
        actor_username: str = "system",
        target: str = "",
        details: dict[str, Any] | None = None,
        remote_ip: str = "",
    ) -> None:
        self.execute(
            """
            INSERT INTO audit_log(event_type, actor_id, actor_username, target, details_json, remote_ip, created_at)
            VALUES(?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_type,
                actor_id,
                actor_username,
                target,
                json.dumps(details or {}, ensure_ascii=True),
                remote_ip,
                utc_now_iso(),
            ),
        )
