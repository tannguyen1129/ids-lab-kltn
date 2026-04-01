from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path


def safe_float(v):
    try:
        return float(v)
    except Exception:
        return None


def main() -> None:
    parser = argparse.ArgumentParser(description="Aggregate experiment summary CSV")
    parser.add_argument("--input-csv", default="/opt/ids-lab/data/logs/experiment_summary.csv")
    parser.add_argument("--output-json", default="/opt/ids-lab/reports/result_tables/summary_stats.json")
    args = parser.parse_args()

    input_csv = Path(args.input_csv)
    if not input_csv.exists():
        raise SystemExit(f"Summary CSV not found: {input_csv}")

    rows = []
    with input_csv.open("r", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))

    total = len(rows)
    action_success = sum(1 for r in rows if (r.get("action_result") or "").lower() == "success")
    action_failed = sum(1 for r in rows if (r.get("action_result") or "").lower() == "failed")

    thresholds = Counter((r.get("threshold_level") or "unknown") for r in rows)
    decisions = Counter((r.get("decision") or "unknown") for r in rows)
    labels = Counter((r.get("pred_label") or "unknown") for r in rows)

    confs = [safe_float(r.get("confidence")) for r in rows]
    confs = [c for c in confs if c is not None]

    summary = {
        "total_runs": total,
        "action_success": action_success,
        "action_failed": action_failed,
        "threshold_distribution": dict(thresholds),
        "decision_distribution": dict(decisions),
        "pred_label_distribution": dict(labels),
        "avg_confidence": round(sum(confs) / len(confs), 4) if confs else None,
    }

    out = Path(args.output_json)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"ok": True, "output_json": str(out), **summary}, ensure_ascii=False))


if __name__ == "__main__":
    main()
