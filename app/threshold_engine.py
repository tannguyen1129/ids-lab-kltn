from __future__ import annotations

from typing import Any

from .db import insert_threshold


def _clip01(x: float) -> float:
    return max(0.0, min(1.0, float(x)))


def score_inference(inference: dict[str, Any], metrics: dict[str, float]) -> dict[str, Any]:
    binary_conf = float(inference.get("binary_attack_confidence") or 0.0)
    multi_conf = float(inference.get("multiclass_confidence") or 0.0)

    raw_events_last_10m = float(metrics.get("raw_events_last_10m") or 0.0)
    src_hits_last_10m = float(metrics.get("src_hits_last_10m") or 0.0)
    pcap_uploads_last_10m = float(metrics.get("pcap_uploads_last_10m") or 0.0)

    traffic_score = _clip01((binary_conf * 0.70) + min(src_hits_last_10m / 10.0, 1.0) * 0.20 + min(raw_events_last_10m / 50.0, 1.0) * 0.10)
    corroboration_score = _clip01(min(raw_events_last_10m / 20.0, 1.0) * 0.60 + min(pcap_uploads_last_10m / 5.0, 1.0) * 0.40)
    decision_score = _clip01(binary_conf * 0.50 + multi_conf * 0.20 + traffic_score * 0.20 + corroboration_score * 0.10)

    if decision_score >= 0.85:
        decision_level = "high"
    elif decision_score >= 0.65:
        decision_level = "medium"
    elif decision_score >= 0.45:
        decision_level = "low"
    else:
        decision_level = "observe"

    insert_threshold("traffic_score", traffic_score, 0.65, {"binary_conf": binary_conf, "src_hits_last_10m": src_hits_last_10m})
    insert_threshold("corroboration_score", corroboration_score, 0.50, {"raw_events_last_10m": raw_events_last_10m})
    insert_threshold("decision_score", decision_score, 0.65, {"decision_level": decision_level})

    return {
        "traffic_score": round(traffic_score, 6),
        "corroboration_score": round(corroboration_score, 6),
        "decision_score": round(decision_score, 6),
        "decision_level": decision_level,
    }