"""Core orchestration service for Friday: alerts, profiles, matching, tickets, and dataset training."""

from __future__ import annotations

import json
import re
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from friday.alerts import (
    LiveAlertReader,
    iter_alert_records_from_file,
    list_dataset_files,
    parse_alert_object,
    insert_alert,
    resolve_dataset_file,
)
from friday.config import AppConfig
from friday.db import Database, utc_now_iso
from friday.firewall import FirewallController
from friday.matcher import MatchResult, TrainingSample, evaluate_profile
from friday.protected_ips import ProtectedIPManager, validate_ip
from friday.rules import RuleSet

_DATASET_NAME_RE = re.compile(r"[^a-zA-Z0-9._-]+")


class FridayService:
    """Coordinates live Wazuh ingestion, dataset replay training, k-NN matching, and safe blocking."""

    def __init__(
        self,
        config: AppConfig,
        db: Database,
        rules: RuleSet,
        protected: ProtectedIPManager,
        firewall: FirewallController,
    ) -> None:
        self.config = config
        self.db = db
        self.rules = rules
        self.protected = protected
        self.firewall = firewall
        self.reader = LiveAlertReader(db, config.alerts_path, rules)

        self.db.ensure_default_settings(
            {
                "dry_run": config.dry_run,
                "kill_switch": config.kill_switch,
                "auto_block_enabled": config.auto_block_enabled,
                "max_auto_blocks_per_hour": config.max_auto_blocks_per_hour,
                "window_minutes": rules.window_minutes,
                "k": rules.matching.k,
                "auto_block_threshold": rules.matching.auto_block_threshold,
                "needs_review_threshold": rules.matching.needs_review_threshold,
                "min_total_events": rules.matching.min_total_events,
                "require_feature_min_counts": rules.matching.require_feature_min_counts,
            }
        )

    # ------------------------------------------------------------------
    # Settings & status
    # ------------------------------------------------------------------

    def get_settings(self) -> dict[str, Any]:
        return {
            "dry_run": bool(self.db.get_setting("dry_run", True)),
            "kill_switch": bool(self.db.get_setting("kill_switch", False)),
            "auto_block_enabled": bool(self.db.get_setting("auto_block_enabled", True)),
            "max_auto_blocks_per_hour": int(self.db.get_setting("max_auto_blocks_per_hour", 10)),
            "window_minutes": int(self.db.get_setting("window_minutes", self.rules.window_minutes)),
            "k": int(self.db.get_setting("k", self.rules.matching.k)),
            "auto_block_threshold": float(
                self.db.get_setting("auto_block_threshold", self.rules.matching.auto_block_threshold)
            ),
            "needs_review_threshold": float(
                self.db.get_setting(
                    "needs_review_threshold", self.rules.matching.needs_review_threshold
                )
            ),
            "min_total_events": int(
                self.db.get_setting("min_total_events", self.rules.matching.min_total_events)
            ),
            "require_feature_min_counts": bool(
                self.db.get_setting(
                    "require_feature_min_counts", self.rules.matching.require_feature_min_counts
                )
            ),
        }

    def update_settings(
        self,
        updates: dict[str, Any],
        *,
        actor_id: int | None,
        actor_username: str,
        remote_ip: str = "",
    ) -> dict[str, Any]:
        allowed_keys = {
            "dry_run",
            "kill_switch",
            "auto_block_enabled",
            "max_auto_blocks_per_hour",
            "window_minutes",
            "k",
            "auto_block_threshold",
            "needs_review_threshold",
            "min_total_events",
            "require_feature_min_counts",
        }
        changed: dict[str, Any] = {}
        current = self.get_settings()

        merged = dict(current)
        for key, value in updates.items():
            if key not in allowed_keys or value is None:
                continue
            if key in {"dry_run", "kill_switch", "auto_block_enabled", "require_feature_min_counts"}:
                merged[key] = bool(value)
            elif key in {"max_auto_blocks_per_hour", "window_minutes", "k", "min_total_events"}:
                num = int(value)
                if num < 1:
                    raise ValueError(f"{key} must be >= 1")
                merged[key] = num
            elif key in {"auto_block_threshold", "needs_review_threshold"}:
                num_f = float(value)
                if not (0.0 <= num_f <= 1.0):
                    raise ValueError(f"{key} must be between 0.0 and 1.0")
                merged[key] = round(num_f, 4)

        if merged["needs_review_threshold"] > merged["auto_block_threshold"]:
            raise ValueError("needs_review_threshold cannot exceed auto_block_threshold")

        for key, value in merged.items():
            if current[key] != value:
                self.db.set_setting(key, value)
                changed[key] = {"old": current[key], "new": value}

        if changed:
            self.db.add_audit(
                "settings_updated",
                actor_id=actor_id,
                actor_username=actor_username,
                target="settings",
                details=changed,
                remote_ip=remote_ip,
            )
        return merged

    def auto_blocks_last_hour(self) -> int:
        cutoff = time.time() - 3600.0
        row = self.db.fetchone(
            """
            SELECT COUNT(*) AS cnt FROM decisions
            WHERE origin = 'auto_block' AND created_epoch >= ?
            """,
            (cutoff,),
        )
        return int(row["cnt"]) if row else 0

    def get_training_samples(self) -> list[TrainingSample]:
        rows = self.db.fetchall(
            """
            SELECT id, src_ip, decision, origin, vector_json
            FROM decisions
            WHERE used_for_training = 1
            ORDER BY id ASC
            """
        )
        samples: list[TrainingSample] = []
        for row in rows:
            try:
                vec = json.loads(row["vector_json"])
            except json.JSONDecodeError:
                vec = {}
            samples.append(
                TrainingSample(
                    decision_id=int(row["id"]),
                    src_ip=str(row["src_ip"]),
                    decision=str(row["decision"]),
                    origin=str(row["origin"]),
                    vector=vec,
                )
            )
        return samples

    def get_overview_stats(self) -> dict[str, Any]:
        counts = {
            "all": 0,
            "new": 0,
            "needs_review": 0,
            "blocked": 0,
            "allowed": 0,
        }
        for row in self.db.fetchall("SELECT status, COUNT(*) AS cnt FROM ip_state GROUP BY status"):
            counts[row["status"]] = int(row["cnt"])
            counts["all"] += int(row["cnt"])

        ticket_row = self.db.fetchone("SELECT COUNT(*) AS cnt FROM tickets WHERE status = 'open'")
        alert_row = self.db.fetchone("SELECT COUNT(*) AS cnt FROM alerts")
        train_block = self.db.fetchone(
            "SELECT COUNT(*) AS cnt FROM decisions WHERE used_for_training = 1 AND decision = 'block'"
        )
        train_allow = self.db.fetchone(
            "SELECT COUNT(*) AS cnt FROM decisions WHERE used_for_training = 1 AND decision = 'allow'"
        )
        settings = self.get_settings()
        recent_auto = self.auto_blocks_last_hour()
        breaker_tripped = recent_auto >= settings["max_auto_blocks_per_hour"]

        return {
            "counts": counts,
            "open_tickets": int(ticket_row["cnt"]) if ticket_row else 0,
            "total_alerts": int(alert_row["cnt"]) if alert_row else 0,
            "training_blocks": int(train_block["cnt"]) if train_block else 0,
            "training_allows": int(train_allow["cnt"]) if train_allow else 0,
            "auto_block_active": bool(
                (int(train_block["cnt"]) if train_block else 0) > 0
                and settings["auto_block_enabled"]
                and not settings["kill_switch"]
                and not breaker_tripped
            ),
            "auto_blocks_last_hour": recent_auto,
            "breaker_tripped": breaker_tripped,
            "dry_run": settings["dry_run"],
            "kill_switch": settings["kill_switch"],
        }

    # ------------------------------------------------------------------
    # Profiles & Matching
    # ------------------------------------------------------------------

    def compute_ip_profile(
        self,
        src_ip: str,
        *,
        dataset_name: str | None = None,
        window_seconds: int | None = None,
        reference_epoch: float | None = None,
    ) -> tuple[dict[str, float], dict[str, int], int, list[dict[str, Any]]]:
        """Compute rolling behaviour profile for src_ip.

        When dataset_name is provided, anchors the rolling window to that IP's latest
        alert inside the dataset so historical logs from previous days work cleanly.
        """
        settings = self.get_settings()
        win_sec = window_seconds if window_seconds is not None else settings["window_minutes"] * 60

        if dataset_name:
            rows = self.db.fetchall(
                """
                SELECT * FROM alerts
                WHERE src_ip = ? AND dataset_name = ?
                ORDER BY epoch DESC
                """,
                (src_ip, dataset_name),
            )
        else:
            rows = self.db.fetchall(
                """
                SELECT * FROM alerts
                WHERE src_ip = ?
                ORDER BY epoch DESC
                """,
                (src_ip,),
            )

        if not rows:
            vec, counts, total = self.rules.build_profile([])
            return vec, counts, total, []

        anchor = reference_epoch if reference_epoch is not None else float(rows[0]["epoch"])
        cutoff = anchor - win_sec
        in_window = [r for r in rows if float(r["epoch"]) >= cutoff]
        if not in_window:
            in_window = rows[:1]

        feature_lists: list[list[str]] = []
        for row in in_window:
            try:
                feats = json.loads(row["features_json"])
            except json.JSONDecodeError:
                feats = []
            feature_lists.append(feats if isinstance(feats, list) else [])

        vector, counts, total = self.rules.build_profile(feature_lists)
        return vector, counts, total, in_window

    def match_ip_profile(
        self,
        vector: dict[str, float],
        counts: dict[str, int],
        total_events: int,
    ) -> MatchResult:
        settings = self.get_settings()
        samples = self.get_training_samples()
        return evaluate_profile(
            vector,
            counts,
            total_events,
            samples,
            self.rules,
            k=settings["k"],
            auto_block_threshold=settings["auto_block_threshold"],
            needs_review_threshold=settings["needs_review_threshold"],
            min_total_events=settings["min_total_events"],
            require_feature_min_counts=settings["require_feature_min_counts"],
        )

    def evaluate_and_update_ip(self, src_ip: str, *, allow_auto_block: bool = True) -> dict[str, Any]:
        """Recompute profile & state for an IP, triggering auto-block + ticket when allowed."""
        vector, counts, total_events, in_window = self.compute_ip_profile(src_ip)
        latest_all = self.db.fetchone(
            "SELECT timestamp, epoch, COUNT(*) AS total_cnt FROM alerts WHERE src_ip = ? ORDER BY epoch DESC LIMIT 1",
            (src_ip,),
        )
        all_cnt_row = self.db.fetchone("SELECT COUNT(*) AS cnt FROM alerts WHERE src_ip = ?", (src_ip,))
        alert_count = int(all_cnt_row["cnt"]) if all_cnt_row else 0
        last_alert_at = str(latest_all["timestamp"]) if latest_all and latest_all["timestamp"] else ""
        last_alert_epoch = float(latest_all["epoch"]) if latest_all and latest_all["epoch"] else 0.0

        existing = self.db.fetchone("SELECT * FROM ip_state WHERE src_ip = ?", (src_ip,))
        now = utc_now_iso()

        # Preserve explicit analyst decisions (blocked or allowed) while updating alert counts/profile
        if existing and existing["status"] in {"blocked", "allowed"}:
            self.db.execute(
                """
                UPDATE ip_state
                SET last_alert_at = ?, last_alert_epoch = ?, alert_count = ?,
                    vector_json = ?, raw_counts_json = ?, updated_at = ?
                WHERE src_ip = ?
                """,
                (
                    last_alert_at,
                    last_alert_epoch,
                    alert_count,
                    json.dumps(vector),
                    json.dumps(counts),
                    now,
                    src_ip,
                ),
            )
            return self.db.fetchone("SELECT * FROM ip_state WHERE src_ip = ?", (src_ip,)) or {}

        match = self.match_ip_profile(vector, counts, total_events)
        settings = self.get_settings()

        if allow_auto_block and match.outcome == "auto_block":
            # Guardrails: kill switch, auto_block_enabled, breaker, protected IP check
            is_prot, prot_reason = self.protected.check_protected(src_ip)
            recent_auto = self.auto_blocks_last_hour()
            if settings["kill_switch"]:
                status = "needs_review"
                reason = f"Kill switch is ON — skipped auto-block. {match.reason}"
            elif not settings["auto_block_enabled"]:
                status = "needs_review"
                reason = f"Auto-blocking is paused — skipped auto-block. {match.reason}"
            elif recent_auto >= settings["max_auto_blocks_per_hour"]:
                status = "needs_review"
                reason = (
                    f"Auto-block limit reached ({recent_auto}/{settings['max_auto_blocks_per_hour']} in the last hour) "
                    f"— paused for safety. {match.reason}"
                )
                self.db.add_audit(
                    "auto_block_breaker_tripped",
                    target=src_ip,
                    details={
                        "recent_auto_blocks": recent_auto,
                        "limit": settings["max_auto_blocks_per_hour"],
                    },
                )
            elif is_prot:
                status = "needs_review"
                reason = f"Skipped auto-block because IP is protected ({prot_reason}). {match.reason}"
                self.db.add_audit(
                    "auto_block_skipped_protected",
                    target=src_ip,
                    details={"protected_reason": prot_reason, "matched_ip": match.matched_ip},
                )
            else:
                fw_res = self.firewall.block(src_ip, dry_run=settings["dry_run"])
                if not fw_res.ok:
                    status = "needs_review"
                    reason = f"Auto-block failed ({fw_res.message}); moved to needs review."
                    self.db.add_audit(
                        "auto_block_failed",
                        target=src_ip,
                        details={"error": fw_res.message, "dry_run": settings["dry_run"]},
                    )
                else:
                    return self._record_auto_block(
                        src_ip=src_ip,
                        vector=vector,
                        counts=counts,
                        total_events=total_events,
                        alert_count=alert_count,
                        last_alert_at=last_alert_at,
                        last_alert_epoch=last_alert_epoch,
                        in_window=in_window,
                        match=match,
                        dry_run=fw_res.dry_run,
                        fw_message=fw_res.message,
                    )
        else:
            status = "needs_review" if match.outcome == "needs_review" else "new"
            reason = match.reason

        self.db.execute(
            """
            INSERT INTO ip_state(
                src_ip, status, blocked_source, reason, matched_ip, similarity,
                last_alert_at, last_alert_epoch, alert_count, vector_json,
                raw_counts_json, active_decision_id, updated_at
            ) VALUES(?, ?, 'none', ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
            ON CONFLICT(src_ip) DO UPDATE SET
                status = excluded.status,
                reason = excluded.reason,
                matched_ip = excluded.matched_ip,
                similarity = excluded.similarity,
                last_alert_at = excluded.last_alert_at,
                last_alert_epoch = excluded.last_alert_epoch,
                alert_count = excluded.alert_count,
                vector_json = excluded.vector_json,
                raw_counts_json = excluded.raw_counts_json,
                updated_at = excluded.updated_at
            """,
            (
                src_ip,
                status,
                reason,
                match.matched_ip,
                match.similarity if match.matched_ip else None,
                last_alert_at,
                last_alert_epoch,
                alert_count,
                json.dumps(vector),
                json.dumps(counts),
                now,
            ),
        )
        return self.db.fetchone("SELECT * FROM ip_state WHERE src_ip = ?", (src_ip,)) or {}

    def _record_auto_block(
        self,
        *,
        src_ip: str,
        vector: dict[str, float],
        counts: dict[str, int],
        total_events: int,
        alert_count: int,
        last_alert_at: str,
        last_alert_epoch: float,
        in_window: list[dict[str, Any]],
        match: MatchResult,
        dry_run: bool,
        fw_message: str,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        now_epoch = time.time()
        reason = match.reason
        if dry_run:
            reason = f"{reason} (dry-run mode)"

        cur = self.db.execute(
            """
            INSERT INTO decisions(
                src_ip, decision, origin, used_for_training, vector_json,
                raw_counts_json, total_events, matched_ip, similarity, reason,
                analyst_id, dataset_name, created_at, created_epoch
            ) VALUES(?, 'block', 'auto_block', 0, ?, ?, ?, ?, ?, ?, NULL, '', ?, ?)
            """,
            (
                src_ip,
                json.dumps(vector),
                json.dumps(counts),
                total_events,
                match.matched_ip,
                match.similarity,
                reason,
                now,
                now_epoch,
            ),
        )
        decision_id = int(cur.lastrowid)

        alert_ids = [str(a["alert_id"]) for a in in_window[:50]]
        self.db.execute(
            """
            INSERT INTO tickets(
                src_ip, matched_ip, similarity, reason, status, decision_id,
                alert_ids_json, created_at, created_epoch
            ) VALUES(?, ?, ?, ?, 'open', ?, ?, ?, ?)
            """,
            (
                src_ip,
                match.matched_ip,
                match.similarity,
                reason,
                decision_id,
                json.dumps(alert_ids),
                now,
                now_epoch,
            ),
        )

        self.db.execute(
            """
            INSERT INTO ip_state(
                src_ip, status, blocked_source, reason, matched_ip, similarity,
                last_alert_at, last_alert_epoch, alert_count, vector_json,
                raw_counts_json, active_decision_id, updated_at
            ) VALUES(?, 'blocked', 'auto_block', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(src_ip) DO UPDATE SET
                status = 'blocked',
                blocked_source = 'auto_block',
                reason = excluded.reason,
                matched_ip = excluded.matched_ip,
                similarity = excluded.similarity,
                last_alert_at = excluded.last_alert_at,
                last_alert_epoch = excluded.last_alert_epoch,
                alert_count = excluded.alert_count,
                vector_json = excluded.vector_json,
                raw_counts_json = excluded.raw_counts_json,
                active_decision_id = excluded.active_decision_id,
                updated_at = excluded.updated_at
            """,
            (
                src_ip,
                reason,
                match.matched_ip,
                match.similarity,
                last_alert_at,
                last_alert_epoch,
                alert_count,
                json.dumps(vector),
                json.dumps(counts),
                decision_id,
                now,
            ),
        )

        self.db.add_audit(
            "auto_block",
            target=src_ip,
            details={
                "matched_ip": match.matched_ip,
                "similarity": match.similarity,
                "dry_run": dry_run,
                "firewall_message": fw_message,
                "decision_id": decision_id,
            },
        )
        return self.db.fetchone("SELECT * FROM ip_state WHERE src_ip = ?", (src_ip,)) or {}

    def poll_live_alerts(self) -> dict[str, Any]:
        """Run one poll cycle on the live Wazuh alerts.json file."""
        inserted, duplicates, skipped = self.reader.read_new_alerts()
        touched_ips = sorted({a.src_ip for a in inserted})
        for ip in touched_ips:
            self.evaluate_and_update_ip(ip, allow_auto_block=True)
        return {
            "inserted": len(inserted),
            "duplicates": duplicates,
            "skipped": skipped,
            "touched_ips": touched_ips,
        }

    # ------------------------------------------------------------------
    # Analyst Actions (Block / Allow / Unblock / Confirm ticket)
    # ------------------------------------------------------------------

    def decide_ip(
        self,
        src_ip: str,
        decision: str,
        *,
        actor_id: int | None,
        actor_username: str,
        remote_ip: str = "",
        dataset_name: str = "",
        skip_firewall: bool = False,
        note: str = "",
    ) -> dict[str, Any]:
        """Apply an explicit analyst Block or Allow decision and train the k-NN model immediately."""
        clean_ip = str(validate_ip(src_ip))
        if decision not in {"block", "allow"}:
            raise ValueError("Decision must be 'block' or 'allow'")

        settings = self.get_settings()
        fw_msg = ""
        dry_run = settings["dry_run"]

        if decision == "block":
            is_prot, prot_reason = self.protected.check_protected(clean_ip)
            if is_prot:
                raise PermissionError(f"Cannot block protected IP {clean_ip}: {prot_reason}")
            if not skip_firewall:
                fw_res = self.firewall.block(clean_ip, dry_run=dry_run)
                if not fw_res.ok:
                    raise RuntimeError(fw_res.message)
                fw_msg = fw_res.message
            else:
                fw_msg = "Training-only decision (no firewall rule changed)."

        vector, counts, total_events, _ = self.compute_ip_profile(
            clean_ip, dataset_name=dataset_name or None
        )
        all_cnt_row = self.db.fetchone("SELECT COUNT(*) AS cnt FROM alerts WHERE src_ip = ?", (clean_ip,))
        latest_all = self.db.fetchone(
            "SELECT timestamp, epoch FROM alerts WHERE src_ip = ? ORDER BY epoch DESC LIMIT 1",
            (clean_ip,),
        )
        now = utc_now_iso()
        now_epoch = time.time()

        if decision == "block":
            reason = f"Blocked by analyst {actor_username}"
            if dry_run and not skip_firewall:
                reason += " (dry-run mode)"
            if note.strip():
                reason += f" — {note.strip()}"
            new_status = "blocked"
            blocked_source = "analyst"
        else:
            reason = f"Allowed by analyst {actor_username}"
            if note.strip():
                reason += f" — {note.strip()}"
            new_status = "allowed"
            blocked_source = "none"

        cur = self.db.execute(
            """
            INSERT INTO decisions(
                src_ip, decision, origin, used_for_training, vector_json,
                raw_counts_json, total_events, matched_ip, similarity, reason,
                analyst_id, dataset_name, created_at, created_epoch
            ) VALUES(?, ?, 'analyst', 1, ?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?)
            """,
            (
                clean_ip,
                decision,
                json.dumps(vector),
                json.dumps(counts),
                total_events,
                reason,
                actor_id,
                dataset_name,
                now,
                now_epoch,
            ),
        )
        decision_id = int(cur.lastrowid)

        self.db.execute(
            """
            INSERT INTO ip_state(
                src_ip, status, blocked_source, reason, matched_ip, similarity,
                last_alert_at, last_alert_epoch, alert_count, vector_json,
                raw_counts_json, active_decision_id, updated_at
            ) VALUES(?, ?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(src_ip) DO UPDATE SET
                status = excluded.status,
                blocked_source = excluded.blocked_source,
                reason = excluded.reason,
                matched_ip = NULL,
                similarity = NULL,
                last_alert_at = excluded.last_alert_at,
                last_alert_epoch = excluded.last_alert_epoch,
                alert_count = excluded.alert_count,
                vector_json = excluded.vector_json,
                raw_counts_json = excluded.raw_counts_json,
                active_decision_id = excluded.active_decision_id,
                updated_at = excluded.updated_at
            """,
            (
                clean_ip,
                new_status,
                blocked_source,
                reason,
                str(latest_all["timestamp"]) if latest_all else "",
                float(latest_all["epoch"]) if latest_all else 0.0,
                int(all_cnt_row["cnt"]) if all_cnt_row else 0,
                json.dumps(vector),
                json.dumps(counts),
                decision_id,
                now,
            ),
        )

        # Resolve any open tickets for this IP if analyst explicitly confirms via Block
        if decision == "block":
            self.db.execute(
                """
                UPDATE tickets
                SET status = 'confirmed', resolved_at = ?, resolved_by = ?
                WHERE src_ip = ? AND status = 'open'
                """,
                (now, actor_id, clean_ip),
            )

        self.db.add_audit(
            f"analyst_{decision}",
            actor_id=actor_id,
            actor_username=actor_username,
            target=clean_ip,
            details={
                "decision_id": decision_id,
                "dry_run": dry_run,
                "skip_firewall": skip_firewall,
                "firewall_message": fw_msg,
                "dataset_name": dataset_name,
            },
            remote_ip=remote_ip,
        )

        # Re-evaluate pending 'new' / 'needs_review' IPs so UI stays immediately accurate
        # (never auto-blocks from historical decision refresh; live polling triggers auto-block)
        if not dataset_name:
            self._refresh_open_ip_states(allow_auto_block=False)

        return {
            "ip_state": self.get_ip_detail(clean_ip),
            "decision_id": decision_id,
            "firewall_message": fw_msg,
        }

    def unblock_ip(
        self,
        src_ip: str,
        *,
        actor_id: int | None,
        actor_username: str,
        remote_ip: str = "",
        note: str = "",
    ) -> dict[str, Any]:
        """Unblock an IP through the firewall helper and record an Allow training decision."""
        clean_ip = str(validate_ip(src_ip))
        settings = self.get_settings()
        fw_res = self.firewall.unblock(clean_ip, dry_run=settings["dry_run"])
        if not fw_res.ok:
            raise RuntimeError(fw_res.message)

        vector, counts, total_events, _ = self.compute_ip_profile(clean_ip)
        all_cnt_row = self.db.fetchone("SELECT COUNT(*) AS cnt FROM alerts WHERE src_ip = ?", (clean_ip,))
        latest_all = self.db.fetchone(
            "SELECT timestamp, epoch FROM alerts WHERE src_ip = ? ORDER BY epoch DESC LIMIT 1",
            (clean_ip,),
        )
        now = utc_now_iso()
        now_epoch = time.time()
        reason = f"Unblocked and allowed by analyst {actor_username}"
        if settings["dry_run"]:
            reason += " (dry-run mode)"
        if note.strip():
            reason += f" — {note.strip()}"

        cur = self.db.execute(
            """
            INSERT INTO decisions(
                src_ip, decision, origin, used_for_training, vector_json,
                raw_counts_json, total_events, matched_ip, similarity, reason,
                analyst_id, dataset_name, created_at, created_epoch
            ) VALUES(?, 'allow', 'unblock', 1, ?, ?, ?, NULL, NULL, ?, ?, '', ?, ?)
            """,
            (
                clean_ip,
                json.dumps(vector),
                json.dumps(counts),
                total_events,
                reason,
                actor_id,
                now,
                now_epoch,
            ),
        )
        decision_id = int(cur.lastrowid)

        self.db.execute(
            """
            UPDATE ip_state
            SET status = 'allowed', blocked_source = 'none', reason = ?,
                matched_ip = NULL, similarity = NULL, alert_count = ?,
                last_alert_at = ?, last_alert_epoch = ?,
                vector_json = ?, raw_counts_json = ?, active_decision_id = ?, updated_at = ?
            WHERE src_ip = ?
            """,
            (
                reason,
                int(all_cnt_row["cnt"]) if all_cnt_row else 0,
                str(latest_all["timestamp"]) if latest_all else "",
                float(latest_all["epoch"]) if latest_all else 0.0,
                json.dumps(vector),
                json.dumps(counts),
                decision_id,
                now,
                clean_ip,
            ),
        )

        self.db.execute(
            """
            UPDATE tickets
            SET status = 'unblocked', resolved_at = ?, resolved_by = ?
            WHERE src_ip = ? AND status = 'open'
            """,
            (now, actor_id, clean_ip),
        )

        self.db.add_audit(
            "analyst_unblock",
            actor_id=actor_id,
            actor_username=actor_username,
            target=clean_ip,
            details={
                "decision_id": decision_id,
                "dry_run": settings["dry_run"],
                "firewall_message": fw_res.message,
            },
            remote_ip=remote_ip,
        )

        self._refresh_open_ip_states(allow_auto_block=False)
        return {
            "ip_state": self.get_ip_detail(clean_ip),
            "decision_id": decision_id,
            "firewall_message": fw_res.message,
        }

    def confirm_ticket(
        self,
        ticket_id: int,
        *,
        actor_id: int | None,
        actor_username: str,
        remote_ip: str = "",
    ) -> dict[str, Any]:
        """Analyst confirms an auto-block ticket, promoting its decision into training data."""
        ticket = self.db.fetchone("SELECT * FROM tickets WHERE id = ?", (ticket_id,))
        if not ticket:
            raise KeyError("Ticket not found")
        if ticket["status"] != "open":
            raise ValueError(f"Ticket is already {ticket['status']}")

        now = utc_now_iso()
        self.db.execute(
            "UPDATE tickets SET status = 'confirmed', resolved_at = ?, resolved_by = ? WHERE id = ?",
            (now, actor_id, ticket_id),
        )
        if ticket["decision_id"]:
            self.db.execute(
                "UPDATE decisions SET used_for_training = 1 WHERE id = ?",
                (ticket["decision_id"],),
            )
        self.db.execute(
            """
            UPDATE ip_state
            SET blocked_source = 'analyst',
                reason = ?,
                updated_at = ?
            WHERE src_ip = ?
            """,
            (f"Auto-block confirmed by analyst {actor_username}.", now, ticket["src_ip"]),
        )
        self.db.add_audit(
            "ticket_confirmed",
            actor_id=actor_id,
            actor_username=actor_username,
            target=str(ticket["src_ip"]),
            details={"ticket_id": ticket_id, "decision_id": ticket["decision_id"]},
            remote_ip=remote_ip,
        )
        return self.db.fetchone("SELECT * FROM tickets WHERE id = ?", (ticket_id,)) or {}

    def _refresh_open_ip_states(self, *, allow_auto_block: bool = False) -> None:
        open_ips = self.db.fetchall(
            "SELECT src_ip FROM ip_state WHERE status IN ('new', 'needs_review')"
        )
        for row in open_ips:
            self.evaluate_and_update_ip(row["src_ip"], allow_auto_block=allow_auto_block)

    # ------------------------------------------------------------------
    # Query helpers for dashboard
    # ------------------------------------------------------------------

    def _format_ip_row(self, row: dict[str, Any]) -> dict[str, Any]:
        try:
            vector = json.loads(row.get("vector_json") or "{}")
        except json.JSONDecodeError:
            vector = {}
        try:
            raw_counts = json.loads(row.get("raw_counts_json") or "{}")
        except json.JSONDecodeError:
            raw_counts = {}
        top_features = sorted(
            [
                {
                    "name": f.name,
                    "label": f.label,
                    "count": int(raw_counts.get(f.name, 0)),
                    "value": float(vector.get(f.name, 0.0)),
                    "cap": f.cap,
                    "min_count": f.min_count,
                }
                for f in self.rules.features
            ],
            key=lambda x: (x["value"], x["count"]),
            reverse=True,
        )
        is_prot, prot_reason = self.protected.check_protected(row["src_ip"])
        return {
            "src_ip": row["src_ip"],
            "status": row["status"],
            "blocked_source": row["blocked_source"],
            "reason": row["reason"],
            "matched_ip": row["matched_ip"],
            "similarity": row["similarity"],
            "last_alert_at": row["last_alert_at"],
            "alert_count": int(row["alert_count"]),
            "features": top_features,
            "is_protected": is_prot,
            "protected_reason": prot_reason,
        }

    def list_ips(self, *, status: str = "all", search: str = "") -> list[dict[str, Any]]:
        params: list[Any] = []
        clauses: list[str] = []
        if status and status != "all":
            if status not in {"new", "needs_review", "blocked", "allowed"}:
                raise ValueError("Invalid status filter")
            clauses.append("status = ?")
            params.append(status)
        if search.strip():
            clauses.append("src_ip LIKE ?")
            params.append(f"%{search.strip()}%")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.db.fetchall(
            f"SELECT * FROM ip_state {where} ORDER BY last_alert_epoch DESC, src_ip ASC",
            tuple(params),
        )
        return [self._format_ip_row(r) for r in rows]

    def get_ip_detail(self, src_ip: str, *, dataset_name: str | None = None, limit: int = 100) -> dict[str, Any]:
        clean_ip = str(validate_ip(src_ip))
        state = self.db.fetchone("SELECT * FROM ip_state WHERE src_ip = ?", (clean_ip,))
        if not state:
            raise KeyError(f"IP not found: {clean_ip}")
        formatted = self._format_ip_row(state)

        if dataset_name:
            alert_rows = self.db.fetchall(
                """
                SELECT alert_id, src_ip, timestamp, rule_id, rule_level, rule_description,
                       rule_groups_json, features_json, location, decoder_name,
                       agent_name, full_log, source, dataset_name
                FROM alerts
                WHERE src_ip = ? AND dataset_name = ?
                ORDER BY epoch DESC
                LIMIT ?
                """,
                (clean_ip, dataset_name, min(max(1, limit), 500)),
            )
        else:
            alert_rows = self.db.fetchall(
                """
                SELECT alert_id, src_ip, timestamp, rule_id, rule_level, rule_description,
                       rule_groups_json, features_json, location, decoder_name,
                       agent_name, full_log, source, dataset_name
                FROM alerts
                WHERE src_ip = ?
                ORDER BY epoch DESC
                LIMIT ?
                """,
                (clean_ip, min(max(1, limit), 500)),
            )

        alerts: list[dict[str, Any]] = []
        for a in alert_rows:
            alerts.append(
                {
                    "alert_id": a["alert_id"],
                    "timestamp": a["timestamp"],
                    "rule_id": a["rule_id"],
                    "rule_level": int(a["rule_level"]),
                    "rule_description": a["rule_description"],
                    "rule_groups": json.loads(a["rule_groups_json"] or "[]"),
                    "features": json.loads(a["features_json"] or "[]"),
                    "location": a["location"],
                    "decoder_name": a["decoder_name"],
                    "agent_name": a["agent_name"],
                    "full_log": a["full_log"],
                    "source": a["source"],
                    "dataset_name": a["dataset_name"],
                }
            )

        decisions = self.db.fetchall(
            """
            SELECT d.id, d.decision, d.origin, d.used_for_training, d.matched_ip,
                   d.similarity, d.reason, d.created_at, u.username AS analyst_username
            FROM decisions d
            LEFT JOIN users u ON u.id = d.analyst_id
            WHERE d.src_ip = ?
            ORDER BY d.id DESC
            LIMIT 20
            """,
            (clean_ip,),
        )
        vec, counts, total_events, _ = self.compute_ip_profile(
            clean_ip, dataset_name=dataset_name or None
        )
        live_match = self.match_ip_profile(vec, counts, total_events)
        formatted["alerts"] = alerts
        formatted["decisions"] = decisions
        formatted["match_neighbors"] = live_match.neighbors
        formatted["prediction"] = {
            "outcome": live_match.outcome,
            "predicted_label": live_match.predicted_label,
            "matched_ip": live_match.matched_ip,
            "similarity": live_match.similarity if live_match.matched_ip else None,
            "reason": live_match.reason,
        }
        return formatted

    def list_tickets(self, *, status: str = "all") -> list[dict[str, Any]]:
        if status == "all":
            rows = self.db.fetchall("SELECT * FROM tickets ORDER BY created_epoch DESC")
        else:
            if status not in {"open", "confirmed", "unblocked"}:
                raise ValueError("Invalid ticket status")
            rows = self.db.fetchall(
                "SELECT * FROM tickets WHERE status = ? ORDER BY created_epoch DESC",
                (status,),
            )
        results: list[dict[str, Any]] = []
        for r in rows:
            results.append(
                {
                    "id": int(r["id"]),
                    "src_ip": r["src_ip"],
                    "matched_ip": r["matched_ip"],
                    "similarity": r["similarity"],
                    "reason": r["reason"],
                    "status": r["status"],
                    "decision_id": r["decision_id"],
                    "alert_count": len(json.loads(r["alert_ids_json"] or "[]")),
                    "created_at": r["created_at"],
                    "resolved_at": r["resolved_at"],
                }
            )
        return results

    def list_audit_log(self, *, limit: int = 200) -> list[dict[str, Any]]:
        rows = self.db.fetchall(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
            (min(max(1, limit), 1000),),
        )
        out: list[dict[str, Any]] = []
        for r in rows:
            try:
                details = json.loads(r["details_json"] or "{}")
            except json.JSONDecodeError:
                details = {}
            out.append(
                {
                    "id": int(r["id"]),
                    "event_type": r["event_type"],
                    "actor_username": r["actor_username"],
                    "target": r["target"],
                    "details": details,
                    "remote_ip": r["remote_ip"],
                    "created_at": r["created_at"],
                }
            )
        return out

    # ------------------------------------------------------------------
    # Dataset Import & Interactive One-by-One Training Replay
    # ------------------------------------------------------------------

    def available_dataset_files(self) -> list[dict[str, Any]]:
        return list_dataset_files(self.config.datasets_dir)

    def list_imported_datasets(self) -> list[dict[str, Any]]:
        rows = self.db.fetchall(
            """
            SELECT d.*,
                (SELECT COUNT(*) FROM training_queue q WHERE q.dataset_id = d.id) AS queue_total,
                (SELECT COUNT(*) FROM training_queue q WHERE q.dataset_id = d.id AND q.status != 'pending') AS queue_done
            FROM datasets d
            ORDER BY d.id DESC
            """
        )
        return rows

    def import_dataset_file(
        self,
        filename: str,
        *,
        actor_id: int | None,
        actor_username: str,
        remote_ip: str = "",
    ) -> dict[str, Any]:
        """Load a Wazuh alerts.json file from datasets/, group by IP, and build a replay queue."""
        target = resolve_dataset_file(self.config.datasets_dir, filename)
        dataset_name = _DATASET_NAME_RE.sub("_", target.stem).strip("_") or "dataset"

        inserted_count = 0
        dup_count = 0
        skipped_lines = 0
        ip_first_seen: dict[str, float] = {}

        for obj, raw_line in iter_alert_records_from_file(target):
            if obj is None:
                skipped_lines += 1
                continue
            parsed = parse_alert_object(obj, self.rules, raw_line=raw_line)
            if parsed is None:
                skipped_lines += 1
                continue
            if parsed.src_ip not in ip_first_seen or parsed.epoch < ip_first_seen[parsed.src_ip]:
                ip_first_seen[parsed.src_ip] = parsed.epoch
            if insert_alert(self.db, parsed, source="dataset", dataset_name=dataset_name):
                inserted_count += 1
            else:
                dup_count += 1

        # Collect all unique IPs associated with this dataset (including previously inserted alerts)
        ip_rows = self.db.fetchall(
            """
            SELECT src_ip, MIN(epoch) AS first_epoch
            FROM alerts
            WHERE dataset_name = ?
            GROUP BY src_ip
            ORDER BY first_epoch ASC, src_ip ASC
            """,
            (dataset_name,),
        )
        ordered_ips = [str(r["src_ip"]) for r in ip_rows]

        # Re-evaluate IP states without auto-blocking so analyst can click through them cleanly
        for ip in ordered_ips:
            self.evaluate_and_update_ip(ip, allow_auto_block=False)

        now = utc_now_iso()
        existing_ds = self.db.fetchone("SELECT id FROM datasets WHERE name = ?", (dataset_name,))
        if existing_ds:
            dataset_id = int(existing_ds["id"])
            self.db.execute(
                """
                UPDATE datasets
                SET filename = ?, alert_count = ?, unique_ip_count = ?,
                    skipped_lines = ?, duplicate_alerts = ?, imported_at = ?, imported_by = ?
                WHERE id = ?
                """,
                (
                    target.name,
                    inserted_count,
                    len(ordered_ips),
                    skipped_lines,
                    dup_count,
                    now,
                    actor_id,
                    dataset_id,
                ),
            )
        else:
            cur = self.db.execute(
                """
                INSERT INTO datasets(
                    name, filename, alert_count, unique_ip_count,
                    skipped_lines, duplicate_alerts, imported_at, imported_by
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    dataset_name,
                    target.name,
                    inserted_count,
                    len(ordered_ips),
                    skipped_lines,
                    dup_count,
                    now,
                    actor_id,
                ),
            )
            dataset_id = int(cur.lastrowid)

        # Populate queue preserving any already-decided items on re-import
        existing_q = {
            row["src_ip"]
            for row in self.db.fetchall(
                "SELECT src_ip FROM training_queue WHERE dataset_id = ?", (dataset_id,)
            )
        }
        next_pos = len(existing_q) + 1
        for ip in ordered_ips:
            if ip in existing_q:
                continue
            self.db.execute(
                """
                INSERT INTO training_queue(dataset_id, src_ip, position, status)
                VALUES(?, ?, ?, 'pending')
                """,
                (dataset_id, ip, next_pos),
            )
            next_pos += 1

        self.db.add_audit(
            "dataset_imported",
            actor_id=actor_id,
            actor_username=actor_username,
            target=target.name,
            details={
                "dataset_name": dataset_name,
                "inserted_alerts": inserted_count,
                "unique_ips": len(ordered_ips),
                "duplicates": dup_count,
                "skipped_lines": skipped_lines,
            },
            remote_ip=remote_ip,
        )
        return self.get_dataset_queue(dataset_id)

    def get_dataset_queue(self, dataset_id: int) -> dict[str, Any]:
        ds = self.db.fetchone("SELECT * FROM datasets WHERE id = ?", (dataset_id,))
        if not ds:
            raise KeyError("Dataset not found")
        items = self.db.fetchall(
            """
            SELECT * FROM training_queue
            WHERE dataset_id = ?
            ORDER BY position ASC
            """,
            (dataset_id,),
        )
        done = sum(1 for i in items if i["status"] != "pending")
        blocked = sum(1 for i in items if i["status"] == "block")
        allowed = sum(1 for i in items if i["status"] == "allow")
        skipped = sum(1 for i in items if i["status"] == "skipped")

        # Next pending IP with live prediction from current model
        current_item = next((i for i in items if i["status"] == "pending"), None)
        current_detail: dict[str, Any] | None = None
        if current_item:
            try:
                current_detail = self.get_ip_detail(
                    current_item["src_ip"], dataset_name=ds["name"], limit=100
                )
            except KeyError:
                current_detail = None

        return {
            "dataset": ds,
            "progress": {
                "total": len(items),
                "done": done,
                "pending": len(items) - done,
                "blocked": blocked,
                "allowed": allowed,
                "skipped": skipped,
            },
            "queue": [
                {
                    "id": int(i["id"]),
                    "src_ip": i["src_ip"],
                    "position": int(i["position"]),
                    "status": i["status"],
                    "predicted_label": i["predicted_label"],
                    "predicted_similarity": i["predicted_similarity"],
                    "predicted_matched_ip": i["predicted_matched_ip"],
                    "predicted_reason": i["predicted_reason"],
                    "decided_at": i["decided_at"],
                }
                for i in items
            ],
            "current_item": current_item,
            "current_detail": current_detail,
        }

    def decide_training_item(
        self,
        dataset_id: int,
        src_ip: str,
        action: str,
        *,
        actor_id: int | None,
        actor_username: str,
        remote_ip: str = "",
        apply_firewall: bool = False,
        note: str = "",
    ) -> dict[str, Any]:
        """Record analyst response (block/allow/skip) for one IP in the dataset replay queue."""
        if action not in {"block", "allow", "skip"}:
            raise ValueError("Action must be 'block', 'allow', or 'skip'")

        ds = self.db.fetchone("SELECT * FROM datasets WHERE id = ?", (dataset_id,))
        if not ds:
            raise KeyError("Dataset not found")
        clean_ip = str(validate_ip(src_ip))
        item = self.db.fetchone(
            "SELECT * FROM training_queue WHERE dataset_id = ? AND src_ip = ?",
            (dataset_id, clean_ip),
        )
        if not item:
            raise KeyError(f"IP {clean_ip} is not in dataset queue")

        # Snapshot Friday's prediction right BEFORE learning from this click
        vec, counts, total_events, _ = self.compute_ip_profile(clean_ip, dataset_name=ds["name"])
        pred = self.match_ip_profile(vec, counts, total_events)
        now = utc_now_iso()

        if action == "skip":
            self.db.execute(
                """
                UPDATE training_queue
                SET status = 'skipped',
                    predicted_label = ?,
                    predicted_similarity = ?,
                    predicted_matched_ip = ?,
                    predicted_reason = ?,
                    decided_at = ?
                WHERE id = ?
                """,
                (
                    pred.predicted_label,
                    pred.similarity if pred.matched_ip else None,
                    pred.matched_ip,
                    pred.reason,
                    now,
                    item["id"],
                ),
            )
            return {
                "prediction_before": {
                    "outcome": pred.outcome,
                    "predicted_label": pred.predicted_label,
                    "matched_ip": pred.matched_ip,
                    "similarity": pred.similarity if pred.matched_ip else None,
                    "reason": pred.reason,
                },
                "action": action,
                "state": self.get_dataset_queue(dataset_id),
            }

        result = self.decide_ip(
            clean_ip,
            action,
            actor_id=actor_id,
            actor_username=actor_username,
            remote_ip=remote_ip,
            dataset_name=ds["name"],
            skip_firewall=not apply_firewall,
            note=note,
        )
        self.db.execute(
            """
            UPDATE training_queue
            SET status = ?,
                predicted_label = ?,
                predicted_similarity = ?,
                predicted_matched_ip = ?,
                predicted_reason = ?,
                actual_decision_id = ?,
                decided_at = ?
            WHERE id = ?
            """,
            (
                action,
                pred.predicted_label,
                pred.similarity if pred.matched_ip else None,
                pred.matched_ip,
                pred.reason,
                result["decision_id"],
                now,
                item["id"],
            ),
        )
        return {
            "prediction_before": {
                "outcome": pred.outcome,
                "predicted_label": pred.predicted_label,
                "matched_ip": pred.matched_ip,
                "similarity": pred.similarity if pred.matched_ip else None,
                "reason": pred.reason,
            },
            "action": action,
            "decision_id": result["decision_id"],
            "firewall_message": result["firewall_message"],
            "state": self.get_dataset_queue(dataset_id),
        }

    def reset_dataset_queue(
        self,
        dataset_id: int,
        *,
        actor_id: int | None,
        actor_username: str,
        remote_ip: str = "",
    ) -> dict[str, Any]:
        """Rewind queue statuses back to pending (does not delete past decisions)."""
        ds = self.db.fetchone("SELECT * FROM datasets WHERE id = ?", (dataset_id,))
        if not ds:
            raise KeyError("Dataset not found")
        self.db.execute(
            """
            UPDATE training_queue
            SET status = 'pending', predicted_label = NULL, predicted_similarity = NULL,
                predicted_matched_ip = NULL, predicted_reason = NULL,
                actual_decision_id = NULL, decided_at = NULL
            WHERE dataset_id = ?
            """,
            (dataset_id,),
        )
        self.db.add_audit(
            "dataset_queue_reset",
            actor_id=actor_id,
            actor_username=actor_username,
            target=str(ds["name"]),
            remote_ip=remote_ip,
        )
        return self.get_dataset_queue(dataset_id)
