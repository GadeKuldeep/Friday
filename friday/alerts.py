"""Wazuh alerts.json parser, rotation-safe live reader, and dataset file loader."""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from friday.db import Database, utc_now_iso
from friday.protected_ips import validate_ip
from friday.rules import RuleSet

ALLOWED_DATASET_EXTENSIONS = {".json", ".jsonl", ".log"}

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def parse_timestamp(ts: Any) -> tuple[str, float]:
    """Parse Wazuh ISO timestamps (including +0000 without colon) into (iso_str, epoch)."""
    if not ts:
        now = datetime.now(timezone.utc)
        return now.isoformat(), now.timestamp()

    text = str(ts).strip()
    if not text:
        now = datetime.now(timezone.utc)
        return now.isoformat(), now.timestamp()

    # Handle Wazuh format like 2026-12-29T10:15:30.123+0000
    normalized = text.replace("Z", "+00:00")
    tz_match = re.search(r"([+-]\d{2})(\d{2})$", normalized)
    if tz_match:
        normalized = normalized[: tz_match.start()] + f"{tz_match.group(1)}:{tz_match.group(2)}"

    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(), dt.timestamp()
    except ValueError:
        now = datetime.now(timezone.utc)
        return text, now.timestamp()


def extract_src_ip(alert: dict[str, Any]) -> str | None:
    """Extract and strictly validate the source IP from a Wazuh or Snort alert."""
    data = alert.get("data") if isinstance(alert.get("data"), dict) else {}
    candidates: list[Any] = [
        data.get("srcip"),
        data.get("src_ip"),
        data.get("source_ip"),
        data.get("client_ip"),
        data.get("remote_ip"),
        data.get("ip"),
        alert.get("srcip"),
        alert.get("src_ip"),
    ]

    # Sometimes Snort/Suricata puts `1.2.3.4:12345` in src_ip or full_log
    for cand in candidates:
        if not cand:
            continue
        text = str(cand).strip()
        # Strip trailing :port for IPv4
        if text.count(":") == 1 and "." in text:
            text = text.split(":", 1)[0].strip()
        try:
            return str(validate_ip(text))
        except ValueError:
            continue

    # Fallback: parse classic `from 1.2.3.4` or `SRC=1.2.3.4` inside full_log
    full_log = str(alert.get("full_log", "") or "")
    if full_log:
        for pat in (
            r"\bSRC=([0-9a-fA-F:\.]+)",
            r"\bfrom\s+([0-9]{1,3}(?:\.[0-9]{1,3}){3})\b",
            r"\{[A-Z0-9]+\}\s+([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?::\d+)?\s*->",
        ):
            m = re.search(pat, full_log)
            if m:
                try:
                    return str(validate_ip(m.group(1)))
                except ValueError:
                    continue

    # Do NOT fall back to agent.ip (that's the monitored host, not the attacker).
    return None


def compute_alert_id(alert: dict[str, Any], raw_line: str) -> str:
    """Use Wazuh alert `id` when present, otherwise a stable SHA-256 fallback."""
    raw_id = alert.get("id")
    if raw_id is not None and str(raw_id).strip():
        return str(raw_id).strip()
    digest = hashlib.sha256(raw_line.encode("utf-8", errors="ignore")).hexdigest()[:32]
    return f"synth-{digest}"


@dataclass
class ParsedAlert:
    alert_id: str
    src_ip: str
    timestamp: str
    epoch: float
    rule_id: str
    rule_level: int
    rule_description: str
    rule_groups: list[str]
    features: list[str]
    location: str
    decoder_name: str
    agent_id: str
    agent_name: str
    agent_ip: str
    full_log: str
    raw_json: str


def parse_alert_object(alert: dict[str, Any], rules: RuleSet, raw_line: str = "") -> ParsedAlert | None:
    """Convert one raw Wazuh JSON dict into a ParsedAlert (or None if no valid src_ip)."""
    if not isinstance(alert, dict):
        return None
    src_ip = extract_src_ip(alert)
    if not src_ip:
        return None

    rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
    agent = alert.get("agent") if isinstance(alert.get("agent"), dict) else {}
    decoder = alert.get("decoder") if isinstance(alert.get("decoder"), dict) else {}

    ts_iso, epoch = parse_timestamp(alert.get("timestamp"))
    raw_serialized = raw_line.strip() if raw_line else json.dumps(alert, ensure_ascii=True)
    alert_id = compute_alert_id(alert, raw_serialized)
    groups = [str(g).strip() for g in (rule.get("groups") or []) if str(g).strip()]
    features = rules.classify_alert(alert)

    try:
        rule_level = int(rule.get("level", 0) or 0)
    except (TypeError, ValueError):
        rule_level = 0

    return ParsedAlert(
        alert_id=alert_id,
        src_ip=src_ip,
        timestamp=ts_iso,
        epoch=epoch,
        rule_id=str(rule.get("id", "")).strip(),
        rule_level=rule_level,
        rule_description=str(rule.get("description", "")).strip(),
        rule_groups=groups,
        features=features,
        location=str(alert.get("location", "")).strip(),
        decoder_name=str(decoder.get("name", "")).strip(),
        agent_id=str(agent.get("id", "")).strip(),
        agent_name=str(agent.get("name", "")).strip(),
        agent_ip=str(agent.get("ip", "")).strip(),
        full_log=str(alert.get("full_log", "")).strip()[:4000],
        raw_json=raw_serialized[:16000],
    )


def insert_alert(
    db: Database,
    parsed: ParsedAlert,
    *,
    source: str = "live",
    dataset_name: str = "",
) -> bool:
    """Insert an alert into SQLite, ignoring duplicates by alert_id. Returns True if newly inserted."""
    cur = db.execute(
        """
        INSERT OR IGNORE INTO alerts(
            alert_id, src_ip, timestamp, epoch, rule_id, rule_level, rule_description,
            rule_groups_json, features_json, location, decoder_name, agent_id,
            agent_name, agent_ip, full_log, raw_json, source, dataset_name, ingested_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            parsed.alert_id,
            parsed.src_ip,
            parsed.timestamp,
            parsed.epoch,
            parsed.rule_id,
            parsed.rule_level,
            parsed.rule_description,
            json.dumps(parsed.rule_groups, ensure_ascii=True),
            json.dumps(parsed.features, ensure_ascii=True),
            parsed.location,
            parsed.decoder_name,
            parsed.agent_id,
            parsed.agent_name,
            parsed.agent_ip,
            parsed.full_log,
            parsed.raw_json,
            source,
            dataset_name,
            utc_now_iso(),
        ),
    )
    return cur.rowcount > 0


def iter_alert_records_from_file(path: Path) -> Iterator[tuple[dict[str, Any] | None, str]]:
    """Yield (alert_dict_or_None, raw_text) for JSONL or JSON array files."""
    raw_content = path.read_text(encoding="utf-8", errors="ignore")
    stripped = raw_content.lstrip()
    if not stripped:
        return

    if stripped.startswith("["):
        try:
            loaded = json.loads(stripped)
            if isinstance(loaded, list):
                for item in loaded:
                    if isinstance(item, dict):
                        yield item, json.dumps(item, ensure_ascii=True)
                    else:
                        yield None, str(item)
                return
        except json.JSONDecodeError:
            pass

    for line in raw_content.splitlines():
        text = line.strip()
        if not text:
            continue
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                yield obj, text
            else:
                yield None, text
        except json.JSONDecodeError:
            yield None, text


def list_dataset_files(datasets_dir: Path) -> list[dict[str, Any]]:
    """List candidate Wazuh alert log files inside datasets/ safely (no path traversal)."""
    if not datasets_dir.exists():
        return []
    base = datasets_dir.resolve()
    items: list[dict[str, Any]] = []
    for entry in sorted(base.iterdir(), key=lambda p: p.name.lower()):
        if not entry.is_file():
            continue
        if entry.name.startswith(".") or entry.name.lower() == "readme.md":
            continue
        if entry.suffix.lower() not in ALLOWED_DATASET_EXTENSIONS:
            continue
        stat = entry.stat()
        items.append(
            {
                "filename": entry.name,
                "size_bytes": stat.st_size,
                "modified_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
            }
        )
    return items


def resolve_dataset_file(datasets_dir: Path, filename: str) -> Path:
    """Safely resolve a filename inside datasets_dir, rejecting traversal or bad extensions."""
    if not filename or "/" in filename or "\\" in filename or ".." in filename:
        raise ValueError("Invalid dataset filename")
    base = datasets_dir.resolve()
    target = (base / filename).resolve()
    if target.parent != base:
        raise ValueError("Dataset path must stay inside datasets/")
    if target.suffix.lower() not in ALLOWED_DATASET_EXTENSIONS:
        raise ValueError(f"Unsupported dataset extension: {target.suffix}")
    if not target.is_file():
        raise FileNotFoundError(f"Dataset file not found: {filename}")
    return target


class LiveAlertReader:
    """Tail Wazuh alerts.json safely: survives log rotation, truncation, and restarts."""

    def __init__(self, db: Database, alerts_path: Path, rules: RuleSet) -> None:
        self.db = db
        self.alerts_path = alerts_path
        self.rules = rules
        self._key = str(alerts_path)

    def _get_cursor(self) -> tuple[str, int]:
        row = self.db.fetchone(
            "SELECT inode, offset FROM reader_state WHERE path = ?",
            (self._key,),
        )
        if not row:
            return "", 0
        return str(row["inode"]), int(row["offset"])

    def _save_cursor(self, inode: str, offset: int) -> None:
        self.db.execute(
            """
            INSERT INTO reader_state(path, inode, offset, updated_at)
            VALUES(?, ?, ?, ?)
            ON CONFLICT(path) DO UPDATE SET
                inode = excluded.inode,
                offset = excluded.offset,
                updated_at = excluded.updated_at
            """,
            (self._key, inode, max(0, offset), utc_now_iso()),
        )

    @staticmethod
    def _file_inode(st: os.stat_result) -> str:
        # On Linux st_ino uniquely identifies the file; st_dev guards cross-device mounts.
        return f"{st.st_dev}:{st.st_ino}"

    def read_new_alerts(self) -> tuple[list[ParsedAlert], int, int]:
        """Read any newly appended lines from alerts_path.

        Returns (inserted_alerts, duplicate_count, skipped_lines).
        """
        if not self.alerts_path.is_file():
            return [], 0, 0

        try:
            st = self.alerts_path.stat()
        except OSError:
            return [], 0, 0

        current_inode = self._file_inode(st)
        saved_inode, saved_offset = self._get_cursor()

        # Detect rotation (inode changed) or copytruncate (file shrunk below offset)
        if saved_inode and current_inode != saved_inode:
            offset = 0
        elif st.st_size < saved_offset:
            offset = 0
        else:
            offset = saved_offset

        inserted: list[ParsedAlert] = []
        duplicates = 0
        skipped = 0
        new_offset = offset

        try:
            with self.alerts_path.open("rb") as fh:
                fh.seek(offset)
                while True:
                    line_start = fh.tell()
                    raw_bytes = fh.readline()
                    if not raw_bytes:
                        break
                    # If the writer hasn't finished the final newline yet, pause here
                    if not raw_bytes.endswith(b"\n"):
                        new_offset = line_start
                        break
                    new_offset = fh.tell()
                    line = raw_bytes.decode("utf-8", errors="ignore").strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        skipped += 1
                        continue
                    parsed = parse_alert_object(obj, self.rules, raw_line=line)
                    if parsed is None:
                        skipped += 1
                        continue
                    if insert_alert(self.db, parsed, source="live", dataset_name=""):
                        inserted.append(parsed)
                    else:
                        duplicates += 1
        except OSError:
            return inserted, duplicates, skipped

        self._save_cursor(current_inode, new_offset)
        return inserted, duplicates, skipped
