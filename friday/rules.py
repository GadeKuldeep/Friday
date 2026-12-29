"""Editable YAML rule mapping from Wazuh/Snort alerts to behaviour profiles."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class FeatureRule:
    name: str
    label: str
    description: str
    cap: int
    min_count: int
    rule_ids: frozenset[str]
    groups: frozenset[str]
    patterns: tuple[re.Pattern[str], ...]

    def matches(self, alert: dict[str, Any], haystack: str) -> bool:
        rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
        rule_id = str(rule.get("id", "")).strip()
        if rule_id and rule_id in self.rule_ids:
            return True

        raw_groups = rule.get("groups")
        if isinstance(raw_groups, list):
            alert_groups = {str(g).strip().lower() for g in raw_groups if str(g).strip()}
            if alert_groups & self.groups:
                return True

        for pattern in self.patterns:
            if pattern.search(haystack):
                return True
        return False


@dataclass
class MatchingConfig:
    k: int = 3
    auto_block_threshold: float = 0.90
    needs_review_threshold: float = 0.70
    min_total_events: int = 1
    require_feature_min_counts: bool = True
    max_auto_blocks_per_hour: int = 10


@dataclass
class RuleSet:
    window_minutes: int = 60
    matching: MatchingConfig = field(default_factory=MatchingConfig)
    features: list[FeatureRule] = field(default_factory=list)
    source_path: Path | None = None

    @property
    def feature_names(self) -> list[str]:
        return [f.name for f in self.features]

    @property
    def feature_map(self) -> dict[str, FeatureRule]:
        return {f.name: f for f in self.features}

    def build_haystack(self, alert: dict[str, Any]) -> str:
        rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
        decoder = alert.get("decoder") if isinstance(alert.get("decoder"), dict) else {}
        data = alert.get("data") if isinstance(alert.get("data"), dict) else {}
        parts = [
            str(rule.get("description", "")),
            str(alert.get("full_log", "")),
            str(alert.get("location", "")),
            str(decoder.get("name", "")),
            str(data.get("url", "")),
            str(data.get("uri", "")),
            str(data.get("protocol", "")),
            str(data.get("action", "")),
            str(data.get("status", "")),
            str(data.get("extra_data", "")),
            str(data.get("title", "")),
            str(data.get("alert", "")),
        ]
        # Snort/Suricata nested alert signature if present
        if isinstance(data.get("alert"), dict):
            parts.append(str(data["alert"].get("signature", "")))
            parts.append(str(data["alert"].get("category", "")))
        return " ".join(p for p in parts if p)

    def classify_alert(self, alert: dict[str, Any]) -> list[str]:
        """Return all matching behaviour feature names for one raw alert dict."""
        haystack = self.build_haystack(alert)
        return [feat.name for feat in self.features if feat.matches(alert, haystack)]

    def build_profile(self, feature_lists: list[list[str]]) -> tuple[dict[str, float], dict[str, int], int]:
        """Compute scaled vector min(count/cap, 1.0), raw counts, and total alert count."""
        counts: dict[str, int] = {f.name: 0 for f in self.features}
        for feats in feature_lists:
            for name in feats:
                if name in counts:
                    counts[name] += 1
        vector: dict[str, float] = {}
        for feat in self.features:
            cap = max(1, feat.cap)
            vector[feat.name] = round(min(counts[feat.name] / cap, 1.0), 4)
        return vector, counts, len(feature_lists)

    def meets_min_counts(
        self,
        counts: dict[str, int],
        total_events: int,
        *,
        min_total_events: int | None = None,
        require_feature_min_counts: bool | None = None,
    ) -> tuple[bool, list[str]]:
        """Check whether an IP profile satisfies minimum count requirements."""
        req_total = self.matching.min_total_events if min_total_events is None else min_total_events
        req_feat = (
            self.matching.require_feature_min_counts
            if require_feature_min_counts is None
            else require_feature_min_counts
        )
        reasons: list[str] = []
        if total_events < req_total:
            reasons.append(f"only {total_events} alert(s), needs at least {req_total}")
            return False, reasons

        if req_feat:
            active_features = [f for f in self.features if counts.get(f.name, 0) > 0]
            if not active_features:
                reasons.append("no mapped behaviour features matched")
                return False, reasons
            met_any = any(counts.get(f.name, 0) >= f.min_count for f in active_features)
            if not met_any:
                needed = ", ".join(
                    f"{f.label} ({counts.get(f.name, 0)}/{f.min_count})" for f in active_features
                )
                reasons.append(f"minimum counts not yet met: {needed}")
                return False, reasons
        return True, []

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "window_minutes": self.window_minutes,
            "matching": {
                "k": self.matching.k,
                "auto_block_threshold": self.matching.auto_block_threshold,
                "needs_review_threshold": self.matching.needs_review_threshold,
                "min_total_events": self.matching.min_total_events,
                "require_feature_min_counts": self.matching.require_feature_min_counts,
                "max_auto_blocks_per_hour": self.matching.max_auto_blocks_per_hour,
            },
            "features": [
                {
                    "name": f.name,
                    "label": f.label,
                    "description": f.description,
                    "cap": f.cap,
                    "min_count": f.min_count,
                }
                for f in self.features
            ],
        }


def load_rules(path: str | Path) -> RuleSet:
    """Load and compile rules.yaml."""
    rule_path = Path(path)
    data = yaml.safe_load(rule_path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Invalid rules file format: {rule_path}")

    window_minutes = max(1, int(data.get("window_minutes", 60)))
    match_raw = data.get("matching") or {}
    matching = MatchingConfig(
        k=max(1, int(match_raw.get("k", 3))),
        auto_block_threshold=float(match_raw.get("auto_block_threshold", 0.90)),
        needs_review_threshold=float(match_raw.get("needs_review_threshold", 0.70)),
        min_total_events=max(1, int(match_raw.get("min_total_events", 1))),
        require_feature_min_counts=bool(match_raw.get("require_feature_min_counts", True)),
        max_auto_blocks_per_hour=max(1, int(match_raw.get("max_auto_blocks_per_hour", 10))),
    )

    features: list[FeatureRule] = []
    raw_features = data.get("features") or {}
    if not isinstance(raw_features, dict) or not raw_features:
        raise ValueError(f"No features defined in {rule_path}")

    for name, cfg in raw_features.items():
        if not isinstance(cfg, dict):
            continue
        compiled_patterns: list[re.Pattern[str]] = []
        for pat in cfg.get("patterns") or []:
            compiled_patterns.append(re.compile(str(pat), re.IGNORECASE))
        features.append(
            FeatureRule(
                name=str(name),
                label=str(cfg.get("label", name)),
                description=str(cfg.get("description", "")),
                cap=max(1, int(cfg.get("cap", 10))),
                min_count=max(1, int(cfg.get("min_count", 1))),
                rule_ids=frozenset(str(r).strip() for r in (cfg.get("rule_ids") or []) if str(r).strip()),
                groups=frozenset(
                    str(g).strip().lower() for g in (cfg.get("groups") or []) if str(g).strip()
                ),
                patterns=tuple(compiled_patterns),
            )
        )

    return RuleSet(
        window_minutes=window_minutes,
        matching=matching,
        features=features,
        source_path=rule_path,
    )
