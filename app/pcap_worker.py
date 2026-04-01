from __future__ import annotations

import json
import logging
import os
import shlex
import shutil
import sqlite3
import subprocess
import time
import traceback
import uuid
from pathlib import Path
from typing import Any

from app.config import (
    BINARY_MODEL_PATH,
    BINARY_SCALER_PATH,
    FEATURE_COLS_PATH,
    LABEL_ENCODER_PATH,
    LABEL_MAP_PATH,
    MULTICLASS_MODEL_PATH,
    MULTICLASS_SCALER_PATH,
)
from app.experiment_store import (
    load_meta_for_pcap,
    upsert_experiment_run,
    mark_feature_done,
    mark_inference_done,
    patch_run,
    mark_review_done,
    mark_respond_done,
    mark_run_failed,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
logger = logging.getLogger("ids_lab.pcap_worker")

# =========================================================
# CONFIG
# =========================================================
BASE_DIR = Path(os.getenv("IDS_BASE_DIR", "/opt/ids-lab"))
DB_PATH = BASE_DIR / "data" / "ids_lab.db"

PCAP_DIR = BASE_DIR / "pcap"
INCOMING_DIR = PCAP_DIR / "incoming"
PROCESSING_DIR = PCAP_DIR / "processing"
DONE_DIR = PCAP_DIR / "done"
FAILED_DIR = PCAP_DIR / "failed"
FEATURES_DIR = PCAP_DIR / "features"

API_BASE = os.getenv("IDS_API_BASE", "http://127.0.0.1:8080")
DEFAULT_TARGET_HOST = os.getenv("IDS_DEFAULT_TARGET_HOST", "target-01")
AUTO_ACTIONS = os.getenv("IDS_AUTO_ACTIONS", "true").lower() == "true"
POLL_INTERVAL_SEC = float(os.getenv("IDS_PCAP_POLL_INTERVAL_SEC", "2"))

# =========================================================
# QUAN TRỌNG
# - Dùng wrapper pcap_to_features.py vì Feature_extraction.py không có CLI main
# - Wrapper nhận input/output rõ ràng và luôn tạo CSV theo tên mong đợi
# =========================================================
EXTRACT_CMD_TEMPLATE = os.getenv(
    "IDS_EXTRACT_CMD_TEMPLATE",
    "/opt/ids-lab/.venv/bin/python /opt/ids-lab/pipeline/pcap_to_features.py {pcap} {csv}",
)

DEFAULT_INFER_CMD_TEMPLATE = (
    "/opt/ids-lab/.venv/bin/python /opt/ids-lab/pipeline/run_inference.py {csv} "
    f"--binary-model {shlex.quote(str(BINARY_MODEL_PATH))} "
    f"--feature-cols {shlex.quote(str(FEATURE_COLS_PATH))} "
    f"--multiclass-model {shlex.quote(str(MULTICLASS_MODEL_PATH))} "
    f"--label-encoder {shlex.quote(str(LABEL_ENCODER_PATH))}"
)
if LABEL_MAP_PATH.exists():
    DEFAULT_INFER_CMD_TEMPLATE += f" --label-map {shlex.quote(str(LABEL_MAP_PATH))}"

if BINARY_SCALER_PATH.exists():
    DEFAULT_INFER_CMD_TEMPLATE += f" --binary-scaler {shlex.quote(str(BINARY_SCALER_PATH))}"

if MULTICLASS_SCALER_PATH.exists():
    DEFAULT_INFER_CMD_TEMPLATE += f" --multiclass-scaler {shlex.quote(str(MULTICLASS_SCALER_PATH))}"

INFER_CMD_TEMPLATE = os.getenv(
    "IDS_INFER_CMD_TEMPLATE",
    DEFAULT_INFER_CMD_TEMPLATE,
)


# =========================================================
# HELPER
# =========================================================
def ensure_dirs() -> None:
    for d in [INCOMING_DIR, PROCESSING_DIR, DONE_DIR, FAILED_DIR, FEATURES_DIR]:
        d.mkdir(parents=True, exist_ok=True)


def quote_path(path: Path) -> str:
    return shlex.quote(str(path))


def build_unique_processing_path(src: Path) -> Path:
    target = PROCESSING_DIR / src.name
    if not target.exists():
        return target
    suffix = uuid.uuid4().hex[:8]
    return PROCESSING_DIR / f"{src.stem}__{suffix}{src.suffix}"


def sidecar_meta_path(pcap_path: Path) -> Path:
    return pcap_path.with_suffix(".meta.json")


def parse_result_json(raw_output: str) -> dict[str, Any]:
    text = (raw_output or "").strip()
    if not text:
        raise ValueError("Inference output is empty")

    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError(f"Could not locate JSON object in output: {text[:1000]}")
    payload = text[start:end + 1]
    return json.loads(payload)


def infer_decision_level(result: dict[str, Any]) -> str:
    binary_decision = str(result.get("binary_decision") or "").lower()
    conf = float(result.get("binary_attack_confidence") or 0.0)

    if binary_decision != "attack":
        return "low"
    if conf >= 0.90:
        return "high"
    if conf >= 0.60:
        return "medium"
    return "low"


def recommended_actions(binary_decision: str | None, decision_level: str | None) -> list[str]:
    if str(binary_decision or "").lower() != "attack":
        return []
    if decision_level == "high":
        return ["review", "respond"]
    if decision_level == "medium":
        return ["review"]
    return []


def _normalize_label(raw: str | None) -> str:
    label = str(raw or "").strip().lower().replace("-", "_").replace(" ", "_")
    if not label:
        return ""
    if label.startswith("class_"):
        return label
    alias = {
        "recon_portscan": "recon",
        "recon_hostdiscovery": "recon",
        "recon_pingsweep": "recon",
        "dictionarybruteforce": "brute_force",
        "webattack": "web_attack",
    }
    return alias.get(label, label)


def _threshold_decision_from_result(result: dict[str, Any]) -> dict[str, str]:
    binary_decision = str(result.get("binary_decision") or "").lower()
    conf = float(result.get("binary_attack_confidence") or 0.0)
    pred_label = _normalize_label(result.get("multiclass_label"))

    if binary_decision != "attack":
        return {
            "threshold_level": "T0",
            "decision": "no_action",
            "playbook_id": "none",
            "predicted_label": pred_label or "benign",
            "action_result": "none",
        }

    if conf < 0.70:
        return {
            "threshold_level": "T1",
            "decision": "alert_only",
            "playbook_id": "alert_only.yml",
            "predicted_label": pred_label or "needs_review",
            "action_result": "none",
        }

    if pred_label in {"recon", "brute_force"}:
        return {
            "threshold_level": "T2",
            "decision": "controlled_response",
            "playbook_id": "block_ip.yml",
            "predicted_label": pred_label,
            "action_result": "pending",
        }

    if pred_label in {"web_probe", "xss", "sql_injection", "web_attack"}:
        return {
            "threshold_level": "T2",
            "decision": "controlled_response",
            "playbook_id": "contain_web_attack.yml",
            "predicted_label": pred_label,
            "action_result": "pending",
        }

    if pred_label in {"dns_tunnel", "dns_exfiltration"}:
        return {
            "threshold_level": "T2",
            "decision": "controlled_response",
            "playbook_id": "mitigate_dns_tunnel.yml",
            "predicted_label": pred_label,
            "action_result": "pending",
        }

    if pred_label in {"dos", "ddos"} and conf >= 0.80:
        return {
            "threshold_level": "T3",
            "decision": "auto_response",
            "playbook_id": "isolate_service.yml",
            "predicted_label": pred_label,
            "action_result": "pending",
        }

    if pred_label in {"malware_c2", "botnet", "ransomware"} and conf >= 0.80:
        return {
            "threshold_level": "T3",
            "decision": "auto_response",
            "playbook_id": "mitigate_malware_c2.yml",
            "predicted_label": pred_label,
            "action_result": "pending",
        }

    if pred_label in {"lateral_movement", "smb_bruteforce", "pass_the_hash"} and conf >= 0.80:
        return {
            "threshold_level": "T3",
            "decision": "auto_response",
            "playbook_id": "mitigate_lateral_movement.yml",
            "predicted_label": pred_label,
            "action_result": "pending",
        }

    return {
        "threshold_level": "T1",
        "decision": "alert_only",
        "playbook_id": "alert_only.yml",
        "predicted_label": pred_label or "needs_review",
        "action_result": "none",
    }


def run_shell(command: str) -> subprocess.CompletedProcess[str]:
    logger.info("RUN: %s", command)
    return subprocess.run(
        command,
        shell=True,
        text=True,
        capture_output=True,
        check=False,
    )


def run_curl_form(url: str, fields: dict[str, str]) -> dict[str, Any]:
    args = ["curl", "-sS", "-X", "POST", url]
    for key, value in fields.items():
        args.extend(["-F", f"{key}={value}"])

    logger.info("RUN CURL: %s", " ".join(shlex.quote(x) for x in args))
    result = subprocess.run(args, text=True, capture_output=True, check=False)

    if result.returncode != 0:
        raise RuntimeError(f"curl failed rc={result.returncode}: {result.stderr or result.stdout}")

    out = (result.stdout or "").strip()
    if not out:
        return {"status": "success"}

    try:
        return json.loads(out)
    except Exception:
        return {"status": "success", "raw": out}


def move_file_if_exists(src: Path, dst: Path) -> None:
    if src.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))


def find_actual_csv(
    *,
    processing_pcap: Path,
    expected_csv_path: Path,
    before_csvs: set[str],
    extract_res: subprocess.CompletedProcess[str],
) -> Path:
    """
    Ưu tiên:
    1) đúng expected path
    2) file mới sinh ra có stem gần giống pcap
    3) file mới sinh ra mới nhất
    """
    if expected_csv_path.exists():
        return expected_csv_path

    after_csvs = list(FEATURES_DIR.glob("*.csv"))
    new_csvs = [p for p in after_csvs if p.name not in before_csvs]

    if new_csvs:
        stem_matches = [
            p for p in new_csvs
            if processing_pcap.stem in p.stem or p.stem in processing_pcap.stem
        ]
        if stem_matches:
            return max(stem_matches, key=lambda p: p.stat().st_mtime)
        return max(new_csvs, key=lambda p: p.stat().st_mtime)

    # fallback: thử tìm mọi file csv có stem gần đúng tên pcap
    all_matches = [
        p for p in FEATURES_DIR.glob("*.csv")
        if processing_pcap.stem in p.stem or p.stem in processing_pcap.stem
    ]
    if all_matches:
        return max(all_matches, key=lambda p: p.stat().st_mtime)

    raise RuntimeError(
        "extract finished but no CSV was created. "
        f"expected={expected_csv_path} "
        f"stdout={(extract_res.stdout or '')[:1000]} "
        f"stderr={(extract_res.stderr or '')[:1000]}"
    )


def table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
        (table_name,),
    ).fetchone()
    return row is not None


def insert_inference_result(processing_pcap: Path, meta: dict[str, Any], result: dict[str, Any]) -> int | None:
    """
    Ghi thêm 1 dòng vào inference_results.
    Hàm này tự nhìn schema thật để chèn các cột đang có.
    """
    if not DB_PATH.exists():
        logger.warning("DB not found: %s", DB_PATH)
        return None

    conn = sqlite3.connect(str(DB_PATH))
    try:
        conn.row_factory = sqlite3.Row

        if not table_exists(conn, "inference_results"):
            logger.warning("Table inference_results does not exist")
            return None

        cols = conn.execute("PRAGMA table_info(inference_results)").fetchall()
        col_names = {row[1] for row in cols}

        candidate_values: dict[str, Any] = {
            "pcap_file": str(processing_pcap),
            "predicted_binary": result.get("binary_decision"),
            "predicted_label": result.get("multiclass_label"),
            "binary_confidence": result.get("binary_attack_confidence"),
            "multiclass_confidence": result.get("multiclass_confidence"),
            "decision_level": result.get("decision_level"),
            "src_ip": result.get("top_src_ip") or meta.get("src_ip"),
            "dst_ip": result.get("top_dst_ip") or meta.get("dst_ip"),
            "src_port": result.get("top_src_port"),
            "dst_port": result.get("top_dst_port"),
            "n_windows": result.get("n_windows"),
            "input_csv": result.get("input_csv"),
            "notes": json.dumps(result.get("notes", []), ensure_ascii=False),
        }

        insert_cols = [c for c in candidate_values.keys() if c in col_names]
        if not insert_cols:
            logger.warning("No compatible columns found for inference_results")
            return None

        placeholders = ", ".join(["?"] * len(insert_cols))
        sql = f"""
            INSERT INTO inference_results ({", ".join(insert_cols)})
            VALUES ({placeholders})
        """
        params = tuple(candidate_values[c] for c in insert_cols)

        cur = conn.execute(sql, params)
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def call_run_action(inference_id: int, src_ip: str | None, action_type: str, target_host: str = DEFAULT_TARGET_HOST) -> dict[str, Any]:
    return run_curl_form(
        f"{API_BASE}/api/run-action",
        {
            "inference_id": str(inference_id),
            "src_ip": str(src_ip or ""),
            "action_type": action_type,
            "target_host": target_host,
        },
    )


def process_one_pcap(incoming_pcap: Path) -> None:
    run_id: str | None = None
    meta_src = sidecar_meta_path(incoming_pcap)

    meta = load_meta_for_pcap(incoming_pcap)
    if not meta.get("pcap_file"):
        meta["pcap_file"] = incoming_pcap.name
    if not meta.get("run_id"):
        meta["run_id"] = incoming_pcap.stem

    processing_pcap = build_unique_processing_path(incoming_pcap)
    processing_meta = sidecar_meta_path(processing_pcap)
    expected_csv_path = FEATURES_DIR / f"{processing_pcap.stem}.csv"

    try:
        run_id = upsert_experiment_run(meta)
        patch_run(run_id, {"processing_stage": "uploaded", "progress_pct": 5, "run_status": "processing"})

        # Move pcap + meta sang processing
        move_file_if_exists(incoming_pcap, processing_pcap)
        move_file_if_exists(meta_src, processing_meta)

        # STEP 1: FEATURE EXTRACTION
        before_csvs = {p.name for p in FEATURES_DIR.glob("*.csv")}

        extract_cmd = EXTRACT_CMD_TEMPLATE.format(
            pcap=quote_path(processing_pcap),
            csv=quote_path(expected_csv_path),
        )
        extract_res = run_shell(extract_cmd)
        if extract_res.returncode != 0:
            raise RuntimeError(
                f"extract failed rc={extract_res.returncode}: "
                f"{(extract_res.stderr or extract_res.stdout or '').strip()[:4000]}"
            )

        csv_path = find_actual_csv(
            processing_pcap=processing_pcap,
            expected_csv_path=expected_csv_path,
            before_csvs=before_csvs,
            extract_res=extract_res,
        )
        logger.info("Using extracted CSV: %s", csv_path)

        mark_feature_done(run_id)
        patch_run(run_id, {"processing_stage": "processing", "progress_pct": 45})

        # STEP 2: INFERENCE
        infer_cmd = INFER_CMD_TEMPLATE.format(csv=quote_path(csv_path))
        infer_res = run_shell(infer_cmd)
        if infer_res.returncode != 0:
            raise RuntimeError(
                f"inference failed rc={infer_res.returncode}: "
                f"{(infer_res.stderr or infer_res.stdout or '').strip()[:4000]}"
            )

        result = parse_result_json(infer_res.stdout)
        if not result.get("decision_level"):
            result["decision_level"] = infer_decision_level(result)

        mark_inference_done(run_id, result)
        decision = _threshold_decision_from_result(result)
        patch_run(
            run_id,
            {
                "threshold_level": decision["threshold_level"],
                "decision": decision["decision"],
                "playbook_id": decision["playbook_id"],
                "action_result": decision["action_result"],
                "predicted_label": decision["predicted_label"],
                "processing_stage": "inferred",
                "progress_pct": 75,
            },
        )

        # STEP 3: GHI inference_results
        inference_id = insert_inference_result(processing_pcap, meta, result)
        logger.info("Inserted inference_results id=%s for run_id=%s", inference_id, run_id)

        # STEP 4: AUTO ACTIONS
        if AUTO_ACTIONS and inference_id:
            src_ip = result.get("top_src_ip") or meta.get("src_ip")
            actions = recommended_actions(result.get("binary_decision"), result.get("decision_level"))
            last_action_status = "none"

            for action in actions:
                try:
                    action_result = call_run_action(
                        inference_id=inference_id,
                        src_ip=src_ip,
                        action_type=action,
                        target_host=DEFAULT_TARGET_HOST,
                    )

                    status = str(action_result.get("status") or "success").lower()
                    ok = "success" if status in ("ok", "success") else "failed"

                    if action == "review":
                        mark_review_done(run_id, ok)
                    elif action == "respond":
                        mark_respond_done(run_id, ok)
                    last_action_status = ok

                    logger.info("Action %s completed with status=%s for run_id=%s", action, ok, run_id)
                except Exception as action_exc:
                    logger.exception("Action %s failed for run_id=%s: %s", action, run_id, action_exc)
                    if action == "review":
                        mark_review_done(run_id, "failed")
                    elif action == "respond":
                        mark_respond_done(run_id, "failed")
                    last_action_status = "failed"

            patch_run(run_id, {"action_result": last_action_status, "progress_pct": 95})

        # Move pcap + meta sang done
        move_file_if_exists(processing_pcap, DONE_DIR / processing_pcap.name)
        move_file_if_exists(processing_meta, DONE_DIR / processing_meta.name)
        patch_run(run_id, {"processing_stage": "done", "progress_pct": 100, "run_status": "completed"})

        logger.info("PCAP done: %s", processing_pcap.name)

    except Exception as exc:
        logger.exception("Failed processing pcap=%s: %s", incoming_pcap.name, exc)
        traceback.print_exc()

        if run_id:
            try:
                mark_run_failed(run_id, str(exc))
                patch_run(run_id, {"processing_stage": "failed", "progress_pct": 100})
            except Exception:
                logger.exception("Could not mark run failed for %s", run_id)

        # Move pcap + meta sang failed
        try:
            if processing_pcap.exists():
                move_file_if_exists(processing_pcap, FAILED_DIR / processing_pcap.name)
            elif incoming_pcap.exists():
                move_file_if_exists(incoming_pcap, FAILED_DIR / incoming_pcap.name)

            if processing_meta.exists():
                move_file_if_exists(processing_meta, FAILED_DIR / processing_meta.name)
            elif meta_src.exists():
                move_file_if_exists(meta_src, FAILED_DIR / meta_src.name)
        except Exception:
            logger.exception("Could not move failed files to failed dir")


def main() -> None:
    ensure_dirs()
    logger.info("PCAP worker started. incoming=%s", INCOMING_DIR)

    while True:
        try:
            pcaps = sorted(INCOMING_DIR.glob("*.pcap"))
            if not pcaps:
                time.sleep(POLL_INTERVAL_SEC)
                continue

            for incoming_pcap in pcaps:
                process_one_pcap(incoming_pcap)

        except KeyboardInterrupt:
            logger.info("PCAP worker stopped by keyboard interrupt")
            break
        except Exception as exc:
            logger.exception("Worker main loop error: %s", exc)
            time.sleep(POLL_INTERVAL_SEC)


if __name__ == "__main__":
    main()
