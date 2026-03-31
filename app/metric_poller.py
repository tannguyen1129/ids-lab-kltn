from __future__ import annotations

from .db import fetch_one


def collect_metrics(src_ip: str | None = None) -> dict[str, float]:
    metrics: dict[str, float] = {}

    recent_raw = fetch_one(
        "SELECT COUNT(*) AS c FROM raw_events WHERE created_at >= datetime('now', '-10 minutes')"
    )
    metrics["raw_events_last_10m"] = float((recent_raw or {}).get("c", 0))

    recent_inf = fetch_one(
        "SELECT COUNT(*) AS c FROM inference_results WHERE created_at >= datetime('now', '-10 minutes')"
    )
    metrics["inference_last_10m"] = float((recent_inf or {}).get("c", 0))

    if src_ip:
        src_hits = fetch_one(
            "SELECT COUNT(*) AS c FROM raw_events WHERE src_ip = ? AND created_at >= datetime('now', '-10 minutes')",
            (src_ip,),
        )
        metrics["src_hits_last_10m"] = float((src_hits or {}).get("c", 0))

    latest_pcap_upload = fetch_one(
        """
        SELECT COUNT(*) AS c
        FROM raw_events
        WHERE event_type = 'pcap_upload'
          AND created_at >= datetime('now', '-10 minutes')
        """
    )
    metrics["pcap_uploads_last_10m"] = float((latest_pcap_upload or {}).get("c", 0))

    return metrics