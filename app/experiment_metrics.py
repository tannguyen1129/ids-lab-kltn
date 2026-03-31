
from __future__ import annotations

from statistics import mean
from typing import Any

from .experiment_store import db_fetchall, recent_runs


def safe_avg(values: list[float | None]) -> float | None:
    cleaned = [float(v) for v in values if v is not None]
    if not cleaned:
        return None
    return round(mean(cleaned), 3)


def recommended_actions(binary_decision: str | None, decision_level: str | None) -> list[str]:
    if binary_decision != "attack":
        return []
    if decision_level == "high":
        return ["review", "respond"]
    if decision_level == "medium":
        return ["review"]
    return []


def experiments_summary() -> dict[str, Any]:
    rows = recent_runs(limit=10000)
    total_runs = len(rows)
    completed_runs = sum(1 for r in rows if r.get("run_status") == "completed")
    attack_runs = sum(1 for r in rows if r.get("predicted_binary") == "attack")
    review_successes = [1.0 if r.get("review_status") == "success" else 0.0 for r in rows if r.get("review_status")]
    respond_successes = [1.0 if r.get("respond_status") == "success" else 0.0 for r in rows if r.get("respond_status")]

    return {
        "total_runs": total_runs,
        "completed_runs": completed_runs,
        "attack_runs": attack_runs,
        "avg_detection_latency_sec": safe_avg([r.get("detection_latency_sec") for r in rows]),
        "avg_review_latency_sec": safe_avg([r.get("review_latency_sec") for r in rows]),
        "avg_respond_latency_sec": safe_avg([r.get("respond_latency_sec") for r in rows]),
        "avg_end_to_end_latency_sec": safe_avg([r.get("end_to_end_latency_sec") for r in rows]),
        "review_success_rate": round(mean(review_successes), 3) if review_successes else None,
        "respond_success_rate": round(mean(respond_successes), 3) if respond_successes else None,
    }


def chart_runs_by_scenario() -> list[dict[str, Any]]:
    rows = db_fetchall(
        """
        SELECT COALESCE(scenario, 'unknown') AS scenario, COUNT(*) AS total_runs
        FROM experiment_runs
        GROUP BY COALESCE(scenario, 'unknown')
        ORDER BY total_runs DESC, scenario ASC
        """
    )
    return [dict(r) for r in rows]


def chart_latency_by_scenario() -> list[dict[str, Any]]:
    rows = db_fetchall(
        """
        SELECT
            COALESCE(scenario, 'unknown') AS scenario,
            ROUND(AVG(detection_latency_sec), 3) AS avg_detection_latency_sec,
            ROUND(AVG(end_to_end_latency_sec), 3) AS avg_end_to_end_latency_sec
        FROM experiment_runs
        GROUP BY COALESCE(scenario, 'unknown')
        ORDER BY scenario ASC
        """
    )
    return [dict(r) for r in rows]


def chart_labels_distribution() -> list[dict[str, Any]]:
    rows = db_fetchall(
        """
        SELECT COALESCE(predicted_label, 'unknown') AS predicted_label, COUNT(*) AS total
        FROM experiment_runs
        GROUP BY COALESCE(predicted_label, 'unknown')
        ORDER BY total DESC, predicted_label ASC
        """
    )
    return [dict(r) for r in rows]


def chart_action_success() -> list[dict[str, Any]]:
    rows = recent_runs(limit=10000)
    review_total = sum(1 for r in rows if r.get("review_status"))
    review_success = sum(1 for r in rows if r.get("review_status") == "success")
    respond_total = sum(1 for r in rows if r.get("respond_status"))
    respond_success = sum(1 for r in rows if r.get("respond_status") == "success")

    return [
        {"action": "review", "total": review_total, "success": review_success},
        {"action": "respond", "total": respond_total, "success": respond_success},
    ]


def experiments_charts() -> dict[str, Any]:
    return {
        "runs_by_scenario": chart_runs_by_scenario(),
        "latency_by_scenario": chart_latency_by_scenario(),
        "labels_distribution": chart_labels_distribution(),
        "action_success": chart_action_success(),
    }
