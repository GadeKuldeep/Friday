"""Benchmarking and confusion-matrix evaluation for Friday's k-NN matcher."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from friday.db import Database
from friday.matcher import TrainingSample, evaluate_profile
from friday.rules import RuleSet


@dataclass(frozen=True)
class ConfusionMetrics:
    tp: int
    fp: int
    tn: int
    fn: int

    @property
    def total(self) -> int:
        return self.tp + self.fp + self.tn + self.fn

    @property
    def accuracy(self) -> float:
        return (self.tp + self.tn) / self.total if self.total else 0.0

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return self.tp / denom if denom else 0.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return self.tp / denom if denom else 0.0

    @property
    def specificity(self) -> float:
        denom = self.tn + self.fp
        return self.tn / denom if denom else 0.0

    @property
    def fpr(self) -> float:
        denom = self.fp + self.tn
        return self.fp / denom if denom else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return (2.0 * p * r / (p + r)) if (p + r) else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "matrix": {"tp": self.tp, "fp": self.fp, "tn": self.tn, "fn": self.fn},
            "total": self.total,
            "accuracy": round(self.accuracy, 4),
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "specificity": round(self.specificity, 4),
            "fpr": round(self.fpr, 4),
            "f1": round(self.f1, 4),
        }


def compute_confusion_metrics(pairs: list[tuple[str, str]]) -> ConfusionMetrics:
    """Compute binary confusion matrix for (actual, predicted) pairs with positive class='block'."""
    tp = fp = tn = fn = 0
    for actual, predicted in pairs:
        a_pos = actual == "block"
        p_pos = predicted == "block"
        if a_pos and p_pos:
            tp += 1
        elif not a_pos and p_pos:
            fp += 1
        elif not a_pos and not p_pos:
            tn += 1
        else:
            fn += 1
    return ConfusionMetrics(tp=tp, fp=fp, tn=tn, fn=fn)


@dataclass(frozen=True)
class EvaluationRecord:
    record_id: int
    src_ip: str
    actual: str  # 'block' | 'allow'
    vector: dict[str, float]
    counts: dict[str, int]
    total_events: int
    origin: str = "analyst"


def evaluate_records_loocv(
    records: list[EvaluationRecord],
    rules: RuleSet,
    *,
    k: int | None = None,
    auto_block_threshold: float | None = None,
    needs_review_threshold: float | None = None,
    min_total_events: int | None = None,
    require_feature_min_counts: bool | None = None,
) -> dict[str, Any]:
    """Run Leave-One-Out Cross-Validation over confirmed analyst decisions.

    Produces two honest confusion matrices:
      - strict_auto_block: predicted 'block' ONLY when matcher returns outcome='auto_block'
      - flagged_or_blocked: predicted 'block' when matcher returns 'auto_block' OR 'needs_review'
    """
    n_block = sum(1 for r in records if r.actual == "block")
    n_allow = sum(1 for r in records if r.actual == "allow")

    strict_pairs: list[tuple[str, str]] = []
    flagged_pairs: list[tuple[str, str]] = []
    outcomes = {"auto_block": 0, "needs_review": 0, "new": 0}
    per_ip: list[dict[str, Any]] = []

    for idx, target in enumerate(records):
        train_samples = [
            TrainingSample(
                decision_id=other.record_id,
                src_ip=other.src_ip,
                decision=other.actual,
                origin=other.origin,
                vector=other.vector,
            )
            for j, other in enumerate(records)
            if j != idx
        ]
        res = evaluate_profile(
            target.vector,
            target.counts,
            target.total_events,
            train_samples,
            rules,
            k=k,
            auto_block_threshold=auto_block_threshold,
            needs_review_threshold=needs_review_threshold,
            min_total_events=min_total_events,
            require_feature_min_counts=require_feature_min_counts,
        )
        outcomes[res.outcome] = outcomes.get(res.outcome, 0) + 1
        strict_pred = "block" if res.outcome == "auto_block" else "allow"
        flagged_pred = "block" if res.outcome in {"auto_block", "needs_review"} else "allow"
        strict_pairs.append((target.actual, strict_pred))
        flagged_pairs.append((target.actual, flagged_pred))

        per_ip.append(
            {
                "src_ip": target.src_ip,
                "actual": target.actual,
                "outcome": res.outcome,
                "predicted_strict": strict_pred,
                "predicted_flagged": flagged_pred,
                "matched_ip": res.matched_ip,
                "similarity": res.similarity if res.matched_ip else None,
                "min_counts_met": res.min_counts_met,
                "correct_strict": strict_pred == target.actual,
                "correct_flagged": flagged_pred == target.actual,
                "reason": res.reason,
            }
        )

    strict_metrics = compute_confusion_metrics(strict_pairs)
    flagged_metrics = compute_confusion_metrics(flagged_pairs)

    return {
        "method": "leave_one_out_cv",
        "samples": {"total": len(records), "block": n_block, "allow": n_allow},
        "parameters": {
            "k": rules.matching.k if k is None else k,
            "auto_block_threshold": (
                rules.matching.auto_block_threshold
                if auto_block_threshold is None
                else auto_block_threshold
            ),
            "needs_review_threshold": (
                rules.matching.needs_review_threshold
                if needs_review_threshold is None
                else needs_review_threshold
            ),
            "min_total_events": (
                rules.matching.min_total_events if min_total_events is None else min_total_events
            ),
            "require_feature_min_counts": (
                rules.matching.require_feature_min_counts
                if require_feature_min_counts is None
                else require_feature_min_counts
            ),
        },
        "outcomes": outcomes,
        "strict_auto_block": strict_metrics.to_dict(),
        "flagged_or_blocked": flagged_metrics.to_dict(),
        "per_ip": per_ip,
    }


def load_training_records_from_db(db: Database) -> list[EvaluationRecord]:
    """Load confirmed analyst decisions (used_for_training = 1) from SQLite."""
    rows = db.fetchall(
        """
        SELECT id, src_ip, decision, origin, vector_json, raw_counts_json, total_events
        FROM decisions
        WHERE used_for_training = 1
        ORDER BY id ASC
        """
    )
    records: list[EvaluationRecord] = []
    for row in rows:
        try:
            vec = json.loads(row["vector_json"] or "{}")
        except json.JSONDecodeError:
            vec = {}
        try:
            counts = json.loads(row["raw_counts_json"] or "{}")
        except json.JSONDecodeError:
            counts = {}
        records.append(
            EvaluationRecord(
                record_id=int(row["id"]),
                src_ip=str(row["src_ip"]),
                actual=str(row["decision"]),
                vector=vec if isinstance(vec, dict) else {},
                counts=counts if isinstance(counts, dict) else {},
                total_events=int(row["total_events"] or 0),
                origin=str(row["origin"] or "analyst"),
            )
        )
    return records


def evaluate_online_training_queue(db: Database) -> dict[str, Any]:
    """Confusion matrix of Friday's live pre-click predictions vs analyst clicks in training_queue."""
    rows = db.fetchall(
        """
        SELECT q.src_ip, q.status AS actual, q.predicted_label, q.predicted_similarity,
               q.predicted_matched_ip, d.filename
        FROM training_queue q
        JOIN datasets d ON d.id = q.dataset_id
        WHERE q.status IN ('block', 'allow')
        ORDER BY q.id ASC
        """
    )
    all_pairs: list[tuple[str, str]] = []
    decided_only_pairs: list[tuple[str, str]] = []
    no_prediction = 0

    for r in rows:
        actual = str(r["actual"])
        pred_label = r["predicted_label"]
        if pred_label in {"block", "allow"}:
            decided_only_pairs.append((actual, str(pred_label)))
            all_pairs.append((actual, str(pred_label)))
        else:
            no_prediction += 1
            all_pairs.append((actual, "allow"))

    return {
        "method": "online_replay_queue",
        "reviewed_items": len(rows),
        "items_with_prediction": len(decided_only_pairs),
        "items_without_prediction": no_prediction,
        "all_items_unknown_as_allow": compute_confusion_metrics(all_pairs).to_dict(),
        "predicted_items_only": compute_confusion_metrics(decided_only_pairs).to_dict(),
    }


def benchmark_database(
    db: Database,
    rules: RuleSet,
    settings: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run both LOOCV over confirmed decisions and online queue evaluation on a Friday DB."""
    cfg = settings or {}
    records = load_training_records_from_db(db)
    loocv = evaluate_records_loocv(
        records,
        rules,
        k=int(cfg.get("k", rules.matching.k)),
        auto_block_threshold=float(cfg.get("auto_block_threshold", rules.matching.auto_block_threshold)),
        needs_review_threshold=float(
            cfg.get("needs_review_threshold", rules.matching.needs_review_threshold)
        ),
        min_total_events=int(cfg.get("min_total_events", rules.matching.min_total_events)),
        require_feature_min_counts=bool(
            cfg.get("require_feature_min_counts", rules.matching.require_feature_min_counts)
        ),
    )
    online = evaluate_online_training_queue(db)
    return {"loocv": loocv, "online_queue": online}


def _fmt_matrix(title: str, block: dict[str, Any]) -> list[str]:
    m = block["matrix"]
    lines = [
        f"\n{title} (n={block['total']}):",
        "                     Predicted Block   Predicted Allow",
        f"  Actual Block       TP = {m['tp']:<12d} FN = {m['fn']}",
        f"  Actual Allow       FP = {m['fp']:<12d} TN = {m['tn']}",
        (
            f"  Accuracy:    {block['accuracy'] * 100:6.2f}%  |  "
            f"Precision: {block['precision'] * 100:6.2f}%  |  "
            f"Recall: {block['recall'] * 100:6.2f}%"
        ),
        (
            f"  Specificity: {block['specificity'] * 100:6.2f}%  |  "
            f"F1 Score:  {block['f1'] * 100:6.2f}%  |  "
            f"FPR:    {block['fpr'] * 100:6.2f}%"
        ),
    ]
    return lines


def format_benchmark_report(report: dict[str, Any]) -> str:
    """Format a human-readable CLI benchmark report with confusion matrices."""
    loocv = report["loocv"]
    s = loocv["samples"]
    p = loocv["parameters"]
    o = loocv["outcomes"]

    lines = [
        "=== Friday k-NN Algorithm Benchmark ===",
        f"Trained decisions (used_for_training=1): {s['total']} (block={s['block']}, allow={s['allow']})",
        (
            f"Parameters: k={p['k']}, auto_block_threshold={p['auto_block_threshold']}, "
            f"needs_review_threshold={p['needs_review_threshold']}, "
            f"min_total_events={p['min_total_events']}, "
            f"require_feature_min_counts={p['require_feature_min_counts']}"
        ),
        f"LOOCV outcomes: auto_block={o.get('auto_block', 0)}, needs_review={o.get('needs_review', 0)}, new={o.get('new', 0)}",
    ]

    if s["total"] < 2:
        lines.append("\nNOTE: At least 2 confirmed analyst decisions are needed for Leave-One-Out CV.")
    else:
        lines.extend(
            _fmt_matrix(
                "LOOCV — Strict Auto-Block (predicted Block only at auto_block)",
                loocv["strict_auto_block"],
            )
        )
        lines.extend(
            _fmt_matrix(
                "LOOCV — Flagged or Auto-Blocked (auto_block + needs_review)",
                loocv["flagged_or_blocked"],
            )
        )

    online = report.get("online_queue")
    if online and online["reviewed_items"] > 0:
        lines.append(
            f"\n--- Online Replay Queue Predictions ---\n"
            f"Reviewed: {online['reviewed_items']} "
            f"(with prediction: {online['items_with_prediction']}, "
            f"no prior prediction: {online['items_without_prediction']})"
        )
        if online["items_with_prediction"] > 0:
            lines.extend(
                _fmt_matrix(
                    "Online Queue — Items With Prior Prediction",
                    online["predicted_items_only"],
                )
            )

    return "\n".join(lines)
