"""Explainable k-NN cosine similarity matcher over confirmed analyst decisions."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

from friday.rules import RuleSet


def cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    """Compute cosine similarity between two non-negative feature vectors in [0.0, 1.0]."""
    dot = sum(a * b for a, b in zip(vec_a, vec_b))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    score = dot / (norm_a * norm_b)
    return max(0.0, min(1.0, score))


@dataclass(frozen=True)
class TrainingSample:
    decision_id: int
    src_ip: str
    decision: str  # 'block' or 'allow'
    origin: str  # 'analyst' or 'unblock' (confirmed auto-blocks flip used_for_training=1)
    vector: dict[str, float]


@dataclass(frozen=True)
class MatchResult:
    outcome: str  # 'auto_block' | 'needs_review' | 'new'
    predicted_label: str | None  # 'block' | 'allow' | None
    matched_ip: str | None
    matched_decision: str | None
    similarity: float
    reason: str
    neighbors: list[dict[str, Any]]
    min_counts_met: bool


def _dict_to_list(vector_dict: dict[str, float], feature_names: list[str]) -> list[float]:
    return [float(vector_dict.get(name, 0.0) or 0.0) for name in feature_names]


def _format_pct(score: float) -> str:
    return f"{score * 100:.1f}%"


def evaluate_profile(
    vector: dict[str, float],
    counts: dict[str, int],
    total_events: int,
    samples: list[TrainingSample],
    rules: RuleSet,
    *,
    k: int | None = None,
    auto_block_threshold: float | None = None,
    needs_review_threshold: float | None = None,
    min_total_events: int | None = None,
    require_feature_min_counts: bool | None = None,
) -> MatchResult:
    """Match an IP's behaviour vector against confirmed analyst decisions using k-NN cosine similarity."""
    k_val = max(1, rules.matching.k if k is None else k)
    auto_thr = (
        rules.matching.auto_block_threshold
        if auto_block_threshold is None
        else float(auto_block_threshold)
    )
    review_thr = (
        rules.matching.needs_review_threshold
        if needs_review_threshold is None
        else float(needs_review_threshold)
    )

    min_met, min_reasons = rules.meets_min_counts(
        counts,
        total_events,
        min_total_events=min_total_events,
        require_feature_min_counts=require_feature_min_counts,
    )

    has_analyst_block = any(s.decision == "block" for s in samples)
    if not samples:
        return MatchResult(
            outcome="new",
            predicted_label=None,
            matched_ip=None,
            matched_decision=None,
            similarity=0.0,
            reason="New IP — no analyst decisions exist yet to compare against.",
            neighbors=[],
            min_counts_met=min_met,
        )

    feature_names = rules.feature_names
    query_vec = _dict_to_list(vector, feature_names)
    if sum(v * v for v in query_vec) == 0.0:
        return MatchResult(
            outcome="new",
            predicted_label=None,
            matched_ip=None,
            matched_decision=None,
            similarity=0.0,
            reason="New IP — none of its alerts matched the behaviour rules in rules.yaml.",
            neighbors=[],
            min_counts_met=min_met,
        )

    scored: list[tuple[float, TrainingSample]] = []
    for sample in samples:
        sample_vec = _dict_to_list(sample.vector, feature_names)
        sim = cosine_similarity(query_vec, sample_vec)
        scored.append((sim, sample))

    # Deterministic tie-breaking: highest similarity, then block before allow (safer alert), then newest id
    scored.sort(key=lambda item: (item[0], 1 if item[1].decision == "block" else 0, item[1].decision_id), reverse=True)
    top_k = scored[:k_val]
    best_sim, closest = top_k[0]

    neighbors = [
        {
            "decision_id": sample.decision_id,
            "src_ip": sample.src_ip,
            "decision": sample.decision,
            "similarity": round(sim, 4),
        }
        for sim, sample in top_k
    ]

    # Auto-blocking only starts after the first analyst Block decision exists
    if closest.decision == "block" and has_analyst_block:
        if best_sim >= auto_thr:
            if min_met:
                reason = (
                    f"Matched blocked IP {closest.src_ip} at {_format_pct(best_sim)} similarity "
                    f"with minimum alert counts met."
                )
                return MatchResult(
                    outcome="auto_block",
                    predicted_label="block",
                    matched_ip=closest.src_ip,
                    matched_decision="block",
                    similarity=round(best_sim, 4),
                    reason=reason,
                    neighbors=neighbors,
                    min_counts_met=True,
                )
            reason = (
                f"Matched blocked IP {closest.src_ip} at {_format_pct(best_sim)} similarity, "
                f"but waited for review because {'; '.join(min_reasons)}."
            )
            return MatchResult(
                outcome="needs_review",
                predicted_label="block",
                matched_ip=closest.src_ip,
                matched_decision="block",
                similarity=round(best_sim, 4),
                reason=reason,
                neighbors=neighbors,
                min_counts_met=False,
            )

        if best_sim >= review_thr:
            reason = (
                f"Needs review because behaviour is {_format_pct(best_sim)} similar "
                f"to blocked IP {closest.src_ip}."
            )
            return MatchResult(
                outcome="needs_review",
                predicted_label="block",
                matched_ip=closest.src_ip,
                matched_decision="block",
                similarity=round(best_sim, 4),
                reason=reason,
                neighbors=neighbors,
                min_counts_met=min_met,
            )

        reason = (
            f"New IP — closest match is blocked IP {closest.src_ip}, "
            f"but similarity is only {_format_pct(best_sim)}."
        )
        return MatchResult(
            outcome="new",
            predicted_label=None,
            matched_ip=closest.src_ip,
            matched_decision="block",
            similarity=round(best_sim, 4),
            reason=reason,
            neighbors=neighbors,
            min_counts_met=min_met,
        )

    # Closest confirmed decision is Allow
    if best_sim >= review_thr:
        reason = (
            f"New IP — most similar ({_format_pct(best_sim)}) to previously allowed "
            f"IP {closest.src_ip}."
        )
        pred = "allow"
    else:
        reason = (
            f"New IP — closest match is allowed IP {closest.src_ip} "
            f"at {_format_pct(best_sim)} similarity."
        )
        pred = None
    return MatchResult(
        outcome="new",
        predicted_label=pred,
        matched_ip=closest.src_ip,
        matched_decision="allow",
        similarity=round(best_sim, 4),
        reason=reason,
        neighbors=neighbors,
        min_counts_met=min_met,
    )
