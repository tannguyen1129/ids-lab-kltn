from __future__ import annotations

import argparse
import csv
import json
import sqlite3
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.experiment_store import mark_feature_done, mark_inference_done, mark_run_failed, patch_run, upsert_experiment_run

BASE_DIR = Path("/opt/ids-lab")
DATA_DIR = BASE_DIR / "data"
INPUT_DIR = DATA_DIR / "input_pcaps"
FEATURES_DIR = DATA_DIR / "features"
PRED_DIR = DATA_DIR / "predictions"
LOG_DIR = DATA_DIR / "logs"
RUN_LOG_DIR = LOG_DIR / "runs"
MANIFEST_DIR = DATA_DIR / "manifests"
DB_PATH = DATA_DIR / "ids_lab.db"
MODEL_NEW_DIR = BASE_DIR / "model-new"
MODELS_DIR = BASE_DIR / "models"


def artifact_path(name: str) -> Path:
    p_new = MODEL_NEW_DIR / name
    if p_new.exists():
        return p_new
    return MODELS_DIR / name


def ensure_dirs() -> None:
    for d in [DATA_DIR, INPUT_DIR, FEATURES_DIR, PRED_DIR, LOG_DIR, RUN_LOG_DIR, MANIFEST_DIR]:
        d.mkdir(parents=True, exist_ok=True)


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def gen_run_id() -> str:
    return f"RUN-{datetime.now().strftime('%Y%m%d-%H%M%S')}-{uuid4().hex[:6]}"


def file_size_tier(size_mb: float) -> str:
    if size_mb < 200.0:
        return "small"
    if size_mb <= 2048.0:
        return "medium"
    return "large"


def load_manifest_row(manifest_csv: Path | None, pcap_name: str) -> dict[str, Any]:
    if manifest_csv is None or not manifest_csv.exists():
        return {}

    with manifest_csv.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            if (row.get("pcap_name") or "").strip() == pcap_name:
                return row
    return {}


def infer_label_from_filename(name: str) -> str:
    stem = Path(name).stem.split("__")[0].strip().lower()
    stem = stem.replace("-", "_").replace(" ", "_")
    return stem or "uploaded"


def run_cmd(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, text=True, capture_output=True, check=False)


def parse_json_from_stdout(stdout: str) -> dict[str, Any]:
    text = (stdout or "").strip()
    if not text:
        return {}
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return {}
    try:
        return json.loads(text[start : end + 1])
    except Exception:
        return {}


def ensure_experiment_schema() -> None:
    schema_path = BASE_DIR / "app" / "001_experiment_runs.sql"
    if not schema_path.exists():
        return
    conn = sqlite3.connect(str(DB_PATH))
    try:
        conn.executescript(schema_path.read_text(encoding="utf-8"))
        conn.commit()
    finally:
        conn.close()


def append_summary_csv(row: dict[str, Any]) -> Path:
    out_csv = LOG_DIR / "experiment_summary.csv"
    fields = [
        "run_id", "event_time", "pcap_name", "file_size_mb", "file_size_tier",
        "expected_label", "pred_label", "pred_is_attack", "confidence",
        "threshold_level", "decision", "playbook_id", "action_result", "processing_stage",
        "affected_asset", "features_csv", "prediction_json", "decision_json", "error_message",
    ]
    write_header = not out_csv.exists()
    with out_csv.open("a", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        if write_header:
            writer.writeheader()
        writer.writerow({k: row.get(k) for k in fields})
    return out_csv


def main() -> None:
    parser = argparse.ArgumentParser(description="Run one full offline experiment from a PCAP file")
    parser.add_argument("--pcap", required=True, help="Absolute path to PCAP input")
    parser.add_argument("--manifest", default="", help="Path to manifest CSV")
    parser.add_argument("--target", default="target-01")
    parser.add_argument("--run-id", default="")
    parser.add_argument("--execute-action", action="store_true")
    args = parser.parse_args()

    ensure_dirs()
    ensure_experiment_schema()

    pcap_path = Path(args.pcap).resolve()
    if not pcap_path.exists():
        raise SystemExit(f"PCAP not found: {pcap_path}")

    run_id = args.run_id or gen_run_id()
    manifest_path = Path(args.manifest).resolve() if args.manifest else None

    pcap_size_mb = round(pcap_path.stat().st_size / (1024.0 * 1024.0), 3)
    tier = file_size_tier(pcap_size_mb)
    manifest_row = load_manifest_row(manifest_path, pcap_path.name)
    inferred_label = infer_label_from_filename(pcap_path.name)

    meta = {
        "run_id": run_id,
        "scenario": manifest_row.get("expected_label") or inferred_label,
        "src_ip": manifest_row.get("source_ip") or "",
        "dst_ip": "",
        "pcap_file": pcap_path.name,
        "pcap_size_bytes": pcap_path.stat().st_size,
        "packet_count": None,
    }

    upsert_experiment_run(meta)
    patch_run(
        run_id,
        {
            "expected_binary": manifest_row.get("expected_binary") or None,
            "expected_label": manifest_row.get("expected_label") or inferred_label,
            "expected_threshold": manifest_row.get("expected_threshold") or None,
            "expected_playbook": manifest_row.get("expected_playbook") or None,
            "note": manifest_row.get("note") or None,
            "affected_asset": manifest_row.get("target_asset") or args.target,
            "processing_stage": "uploaded",
            "progress_pct": 5,
            "run_status": "processing",
            "t_scp_end": now_iso(),
        },
    )

    features_csv = FEATURES_DIR / f"{run_id}.csv"
    prediction_json = PRED_DIR / f"{run_id}.prediction.json"
    decision_json = PRED_DIR / f"{run_id}.decision.json"

    try:
        stage = "chunking" if tier == "large" else "processing"
        patch_run(run_id, {"processing_stage": stage, "progress_pct": 15})

        extract_cmd = [
            sys.executable,
            str(BASE_DIR / "pipeline" / "pcap_to_features.py"),
            str(pcap_path),
            str(features_csv),
        ]
        extract_res = run_cmd(extract_cmd)
        if extract_res.returncode != 0:
            raise RuntimeError(f"Feature extraction failed: {(extract_res.stderr or extract_res.stdout).strip()[:3000]}")

        mark_feature_done(run_id)
        patch_run(run_id, {"processing_stage": "processing", "progress_pct": 45})

        predict_cmd = [
            sys.executable,
            str(BASE_DIR / "scripts" / "predict_from_csv.py"),
            "--input-csv", str(features_csv),
            "--output-json", str(prediction_json),
            "--binary-model", str(artifact_path("XGBoost_binary.pkl")),
            "--binary-scaler", str(artifact_path("standard_scaler.pkl")),
            "--feature-cols", str(artifact_path("feature_cols.json")),
            "--multiclass-model", str(artifact_path("XGBoost_multiclass.pkl")),
            "--multiclass-scaler", str(artifact_path("mstandard_scaler.pkl" if (MODEL_NEW_DIR / "mstandard_scaler.pkl").exists() else "standard_scaler.pkl")),
            "--label-encoder", str(artifact_path("label_encoder.pkl" if (MODEL_NEW_DIR / "label_encoder.pkl").exists() else "label_encoder_multiclass.pkl")),
            "--label-map", str(artifact_path("multiclass_label_map.json")),
            "--multiclass-thresholds", str(artifact_path("multiclass_thresholds.json")),
        ]
        predict_res = run_cmd(predict_cmd)
        if predict_res.returncode != 0:
            raise RuntimeError(f"Prediction failed: {(predict_res.stderr or predict_res.stdout).strip()[:3000]}")

        prediction = json.loads(prediction_json.read_text(encoding="utf-8"))
        mark_inference_done(run_id, prediction)
        patch_run(run_id, {"processing_stage": "merging", "progress_pct": 75})

        decide_cmd = [
            sys.executable,
            str(BASE_DIR / "scripts" / "decide_and_respond.py"),
            "--prediction-json", str(prediction_json),
            "--output-json", str(decision_json),
            "--target", args.target,
            "--src-ip", manifest_row.get("source_ip") or prediction.get("top_src_ip") or "",
            "--run-id", run_id,
        ]
        if args.execute_action:
            decide_cmd.append("--execute-action")

        decide_res = run_cmd(decide_cmd)
        if decide_res.returncode != 0:
            raise RuntimeError(f"Decision failed: {(decide_res.stderr or decide_res.stdout).strip()[:3000]}")

        decision = json.loads(decision_json.read_text(encoding="utf-8"))
        action_result = decision.get("action_result") or "none"
        pred_binary = "attack" if decision.get("pred_is_attack") == 1 else "benign"

        output_paths = {
            "features_csv": str(features_csv),
            "prediction_json": str(prediction_json),
            "decision_json": str(decision_json),
        }

        patch_run(
            run_id,
            {
                "predicted_binary": pred_binary,
                "predicted_label": decision.get("pred_label") or prediction.get("multiclass_label"),
                "binary_confidence": decision.get("confidence"),
                "multiclass_confidence": prediction.get("multiclass_confidence"),
                "threshold_level": decision.get("threshold_level"),
                "decision": decision.get("decision"),
                "playbook_id": decision.get("playbook_id"),
                "action_result": action_result,
                "output_paths": json.dumps(output_paths, ensure_ascii=False),
                "processing_stage": "done",
                "progress_pct": 100,
                "run_status": "completed",
            },
        )

        summary = {
            "run_id": run_id,
            "event_time": now_iso(),
            "pcap_name": pcap_path.name,
            "file_size_mb": pcap_size_mb,
            "file_size_tier": tier,
            "expected_label": manifest_row.get("expected_label") or inferred_label,
            "pred_label": decision.get("pred_label") or prediction.get("multiclass_label"),
            "pred_is_attack": decision.get("pred_is_attack"),
            "confidence": decision.get("confidence"),
            "threshold_level": decision.get("threshold_level"),
            "decision": decision.get("decision"),
            "playbook_id": decision.get("playbook_id"),
            "action_result": action_result,
            "processing_stage": "done",
            "affected_asset": manifest_row.get("target_asset") or args.target,
            "features_csv": str(features_csv),
            "prediction_json": str(prediction_json),
            "decision_json": str(decision_json),
            "stdout_tail": decision.get("stdout_tail"),
            "stderr_tail": decision.get("stderr_tail"),
            "error_message": "",
        }

        json_out = RUN_LOG_DIR / f"{run_id}.json"
        json_out.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
        csv_out = append_summary_csv(summary)

        print(json.dumps({
            "ok": True,
            "run_id": run_id,
            "summary_json": str(json_out),
            "summary_csv": str(csv_out),
            "decision": summary["decision"],
            "threshold_level": summary["threshold_level"],
            "playbook_id": summary["playbook_id"],
            "action_result": summary["action_result"],
        }, ensure_ascii=False))

    except Exception as exc:
        msg = str(exc)
        mark_run_failed(run_id, msg)
        patch_run(run_id, {"processing_stage": "failed", "progress_pct": 100})

        failed = {
            "run_id": run_id,
            "event_time": now_iso(),
            "pcap_name": pcap_path.name,
            "file_size_mb": pcap_size_mb,
            "file_size_tier": tier,
            "expected_label": manifest_row.get("expected_label") or inferred_label,
            "pred_label": None,
            "pred_is_attack": None,
            "confidence": None,
            "threshold_level": None,
            "decision": None,
            "playbook_id": None,
            "action_result": "failed",
            "processing_stage": "failed",
            "affected_asset": manifest_row.get("target_asset") or args.target,
            "features_csv": str(features_csv),
            "prediction_json": str(prediction_json),
            "decision_json": str(decision_json),
            "error_message": msg,
        }
        json_out = RUN_LOG_DIR / f"{run_id}.json"
        json_out.write_text(json.dumps(failed, ensure_ascii=False, indent=2), encoding="utf-8")
        append_summary_csv(failed)
        print(json.dumps({"ok": False, "run_id": run_id, "error": msg}, ensure_ascii=False))
        raise SystemExit(1)


if __name__ == "__main__":
    main()
