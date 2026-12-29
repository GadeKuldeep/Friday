"""Argon2 password hashing, session management, CSRF tokens, and login rate limiting."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from friday.db import Database, utc_now_iso

SESSION_COOKIE_NAME = "friday_session"
_USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,32}$")

_ph = PasswordHasher()


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def hash_password(password: str) -> str:
    if not isinstance(password, str) or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long")
    return _ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _ph.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def validate_username(username: str) -> str:
    if not isinstance(username, str):
        raise ValueError("Username must be a string")
    text = username.strip()
    if not _USERNAME_RE.match(text):
        raise ValueError("Username must be 3-32 characters (letters, numbers, ., _, -)")
    return text


@dataclass(frozen=True)
class AuthenticatedSession:
    session_id: int
    user_id: int
    username: str
    role: str
    csrf_token: str
    expires_at: float


class AuthManager:
    """Handles users, Argon2 auth, DB-backed sessions, CSRF verification, and rate limiting."""

    def __init__(
        self,
        db: Database,
        *,
        session_ttl_hours: int = 12,
        rate_limit_max: int = 5,
        rate_limit_window_seconds: int = 300,
    ) -> None:
        self.db = db
        self.session_ttl_seconds = max(1, session_ttl_hours) * 3600
        self.rate_limit_max = max(1, rate_limit_max)
        self.rate_limit_window_seconds = max(10, rate_limit_window_seconds)

    def has_users(self) -> bool:
        row = self.db.fetchone("SELECT COUNT(*) AS cnt FROM users")
        return bool(row and row["cnt"] > 0)

    def create_user(self, username: str, password: str, role: str = "analyst") -> dict[str, Any]:
        clean_user = validate_username(username)
        if role not in {"admin", "analyst"}:
            raise ValueError("Role must be 'admin' or 'analyst'")
        pw_hash = hash_password(password)
        existing = self.db.fetchone("SELECT id FROM users WHERE username = ?", (clean_user,))
        if existing:
            raise ValueError(f"User {clean_user!r} already exists")
        now = utc_now_iso()
        cur = self.db.execute(
            """
            INSERT INTO users(username, password_hash, role, disabled, created_at)
            VALUES(?, ?, ?, 0, ?)
            """,
            (clean_user, pw_hash, role, now),
        )
        return self.db.fetchone(
            "SELECT id, username, role, disabled, created_at FROM users WHERE id = ?",
            (cur.lastrowid,),
        ) or {}

    def list_users(self) -> list[dict[str, Any]]:
        return self.db.fetchall(
            "SELECT id, username, role, disabled, created_at FROM users ORDER BY id ASC"
        )

    def update_user(
        self,
        user_id: int,
        *,
        role: str | None = None,
        disabled: bool | None = None,
        new_password: str | None = None,
    ) -> dict[str, Any]:
        user = self.db.fetchone("SELECT * FROM users WHERE id = ?", (user_id,))
        if not user:
            raise KeyError("User not found")

        if role is not None:
            if role not in {"admin", "analyst"}:
                raise ValueError("Role must be 'admin' or 'analyst'")
            if user["role"] == "admin" and role != "admin":
                self._ensure_another_active_admin(user_id)
            self.db.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))

        if disabled is not None:
            if disabled and user["role"] == "admin":
                self._ensure_another_active_admin(user_id)
            self.db.execute("UPDATE users SET disabled = ? WHERE id = ?", (1 if disabled else 0, user_id))
            if disabled:
                self.db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

        if new_password is not None:
            pw_hash = hash_password(new_password)
            self.db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (pw_hash, user_id))
            self.db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

        return self.db.fetchone(
            "SELECT id, username, role, disabled, created_at FROM users WHERE id = ?",
            (user_id,),
        ) or {}

    def _ensure_another_active_admin(self, excluded_user_id: int) -> None:
        row = self.db.fetchone(
            "SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin' AND disabled = 0 AND id != ?",
            (excluded_user_id,),
        )
        if not row or row["cnt"] < 1:
            raise ValueError("At least one active admin account must remain")

    def is_rate_limited(self, remote_ip: str, username: str) -> tuple[bool, int]:
        cutoff = time.time() - self.rate_limit_window_seconds
        # Prune old login attempt records occasionally
        self.db.execute("DELETE FROM login_attempts WHERE attempted_at < ?", (cutoff - 3600,))
        ip_row = self.db.fetchone(
            """
            SELECT COUNT(*) AS cnt, MIN(attempted_at) AS oldest
            FROM login_attempts
            WHERE remote_ip = ? AND succeeded = 0 AND attempted_at >= ?
            """,
            (remote_ip, cutoff),
        )
        user_row = self.db.fetchone(
            """
            SELECT COUNT(*) AS cnt, MIN(attempted_at) AS oldest
            FROM login_attempts
            WHERE username = ? AND succeeded = 0 AND attempted_at >= ?
            """,
            (username, cutoff),
        )
        ip_cnt = int(ip_row["cnt"]) if ip_row else 0
        user_cnt = int(user_row["cnt"]) if user_row else 0
        if ip_cnt >= self.rate_limit_max or user_cnt >= self.rate_limit_max:
            oldest = min(
                [t for t in (ip_row["oldest"] if ip_row else None, user_row["oldest"] if user_row else None) if t is not None],
                default=time.time(),
            )
            retry_after = max(1, int(self.rate_limit_window_seconds - (time.time() - float(oldest))))
            return True, retry_after
        return False, 0

    def record_login_attempt(self, remote_ip: str, username: str, succeeded: bool) -> None:
        self.db.execute(
            """
            INSERT INTO login_attempts(remote_ip, username, succeeded, attempted_at)
            VALUES(?, ?, ?, ?)
            """,
            (remote_ip, username, 1 if succeeded else 0, time.time()),
        )

    def authenticate(self, username: str, password: str, remote_ip: str) -> tuple[dict[str, Any] | None, str]:
        clean_user = (username or "").strip()
        limited, retry_after = self.is_rate_limited(remote_ip, clean_user)
        if limited:
            self.db.add_audit(
                "login_rate_limited",
                actor_username=clean_user or "unknown",
                target=clean_user or "unknown",
                details={"retry_after_seconds": retry_after},
                remote_ip=remote_ip,
            )
            return None, f"Too many failed attempts. Try again in {retry_after} seconds."

        user = self.db.fetchone("SELECT * FROM users WHERE username = ?", (clean_user,))
        if not user or user["disabled"] or not verify_password(user["password_hash"], password or ""):
            self.record_login_attempt(remote_ip, clean_user, False)
            self.db.add_audit(
                "login_failed",
                actor_username=clean_user or "unknown",
                target=clean_user or "unknown",
                details={"reason": "invalid_credentials_or_disabled"},
                remote_ip=remote_ip,
            )
            return None, "Invalid username or password."

        # Upgrade hash parameters transparently if Argon2 defaults changed
        if _ph.check_needs_rehash(user["password_hash"]):
            self.db.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (_ph.hash(password), user["id"]),
            )

        self.record_login_attempt(remote_ip, clean_user, True)
        return user, ""

    def create_session(self, user_id: int, remote_ip: str) -> tuple[str, str, float]:
        now = time.time()
        expires_at = now + self.session_ttl_seconds
        raw_token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(24)
        self.db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        self.db.execute(
            """
            INSERT INTO sessions(token_hash, user_id, csrf_token, remote_ip, created_at, last_seen_at, expires_at)
            VALUES(?, ?, ?, ?, ?, ?, ?)
            """,
            (hash_token(raw_token), user_id, csrf_token, remote_ip, now, now, expires_at),
        )
        return raw_token, csrf_token, expires_at

    def get_session(self, raw_token: str | None) -> AuthenticatedSession | None:
        if not raw_token:
            return None
        now = time.time()
        row = self.db.fetchone(
            """
            SELECT s.id AS session_id, s.user_id, s.csrf_token, s.expires_at,
                   u.username, u.role, u.disabled
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ?
            """,
            (hash_token(raw_token),),
        )
        if not row or row["disabled"] or float(row["expires_at"]) <= now:
            if row:
                self.db.execute("DELETE FROM sessions WHERE id = ?", (row["session_id"],))
            return None
        self.db.execute("UPDATE sessions SET last_seen_at = ? WHERE id = ?", (now, row["session_id"]))
        return AuthenticatedSession(
            session_id=int(row["session_id"]),
            user_id=int(row["user_id"]),
            username=str(row["username"]),
            role=str(row["role"]),
            csrf_token=str(row["csrf_token"]),
            expires_at=float(row["expires_at"]),
        )

    def revoke_session(self, raw_token: str | None) -> None:
        if not raw_token:
            return
        self.db.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(raw_token),))

    @staticmethod
    def verify_csrf(session: AuthenticatedSession, presented_token: str | None) -> bool:
        if not presented_token:
            return False
        return hmac.compare_digest(session.csrf_token, presented_token.strip())
