
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


DB_PATH = Path("/opt/ids-lab/data/ids_lab.db")
LOCAL_TZ = datetime.now().astimezone().tzinfo


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="milliseconds")


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=LOCAL_TZ)
        return dt.astimezone(LOCAL_TZ)
    except Exception:
        return None


@contextmanager
def db_conn(db_path: str | Path = DB_PATH) -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def db_execute(sql: str, params: tuple[Any, ...] = (), db_path: str | Path = DB_PATH) -> None:
    with db_conn(db_path) as conn:
        conn.execute(sql, params)
        conn.commit()


def db_fetchone(sql: str, params: tuple[Any, ...] = (), db_path: str | Path = DB_PATH) -> sqlite3.Row | None:
    with db_conn(db_path) as conn:
        cur = conn.execute(sql, params)
        return cur.fetchone()


def db_fetchall(sql: str, params: tuple[Any, ...] = (), db_path: str | Path = DB_PATH) -> list[sqlite3.Row]:
    with db_conn(db_path) as conn:
        cur = conn.execute(sql, params)
        return cur.fetchall()


def ensure_experiment_runs_schema(db_path: str | Path = DB_PATH) -> None:
    schema = Path(__file__).with_name("001_experiment_runs.sql")
    if not schema.exists():
        schema = Path("/opt/ids-lab/sql/001_experiment_runs.sql")
    if not schema.exists():
        return
    with db_conn(db_path) as conn:
        conn.executescript(schema.read_text(encoding="utf-8"))
        conn.commit()


def load_meta_for_pcap(pcap_path: str | Path) -> dict[str, Any]:
    pcap_path = Path(pcap_path)
    meta_path = pcap_path.with_suffix(".meta.json")
    stem = pcap_path.stem.split("__")[0].strip()
    inferred_scenario = stem.lower().replace("-", "_").replace(" ", "_") if stem else "uploaded"
    if meta_path.exists():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if not meta.get("scenario"):
            meta["scenario"] = inferred_scenario
        return meta
    return {
        "run_id": pcap_path.stem,
        "scenario": inferred_scenario,
        "src_ip": None,
        "dst_ip": None,
        "pcap_file": pcap_path.name,
        "pcap_size_bytes": pcap_path.stat().st_size if pcap_path.exists() else None,
        "packet_count": None,
    }


def upsert_experiment_run(meta: dict[str, Any], db_path: str | Path = DB_PATH) -> str:
    ensure_experiment_runs_schema(db_path)
    run_id = str(meta.get("run_id") or meta.get("pcap_file") or f"run-{now_iso()}")

    sql = """
    INSERT INTO experiment_runs (
        run_id, scenario, src_ip, dst_ip, pcap_file,
        pcap_size_bytes, packet_count,
        t_capture_start, t_attack_start, t_attack_end, t_capture_stop, t_scp_end,
        t_worker_pickup, run_status, updated_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
    ON CONFLICT(run_id) DO UPDATE SET
        scenario=COALESCE(excluded.scenario, experiment_runs.scenario),
        src_ip=COALESCE(excluded.src_ip, experiment_runs.src_ip),
        dst_ip=COALESCE(excluded.dst_ip, experiment_runs.dst_ip),
        pcap_file=COALESCE(excluded.pcap_file, experiment_runs.pcap_file),
        pcap_size_bytes=COALESCE(excluded.pcap_size_bytes, experiment_runs.pcap_size_bytes),
        packet_count=COALESCE(excluded.packet_count, experiment_runs.packet_count),
        t_capture_start=COALESCE(excluded.t_capture_start, experiment_runs.t_capture_start),
        t_attack_start=COALESCE(excluded.t_attack_start, experiment_runs.t_attack_start),
        t_attack_end=COALESCE(excluded.t_attack_end, experiment_runs.t_attack_end),
        t_capture_stop=COALESCE(excluded.t_capture_stop, experiment_runs.t_capture_stop),
        t_scp_end=COALESCE(excluded.t_scp_end, experiment_runs.t_scp_end),
        t_worker_pickup=COALESCE(excluded.t_worker_pickup, experiment_runs.t_worker_pickup),
        run_status=excluded.run_status,
        updated_at=CURRENT_TIMESTAMP
    """
    params = (
        run_id,
        meta.get("scenario"),
        meta.get("src_ip"),
        meta.get("dst_ip"),
        meta.get("pcap_file"),
        meta.get("pcap_size_bytes"),
        meta.get("packet_count"),
        meta.get("t_capture_start"),
        meta.get("t_attack_start"),
        meta.get("t_attack_end"),
        meta.get("t_capture_stop"),
        meta.get("t_scp_end"),
        now_iso(),
        "processing",
    )
    db_execute(sql, params, db_path=db_path)
    return run_id


def get_run(run_id: str, db_path: str | Path = DB_PATH) -> dict[str, Any] | None:
    row = db_fetchone("SELECT * FROM experiment_runs WHERE run_id = ?", (run_id,), db_path=db_path)
    return dict(row) if row else None


def patch_run(run_id: str, fields: dict[str, Any], db_path: str | Path = DB_PATH) -> None:
    if not fields:
        return
    fields = {**fields, "updated_at": "CURRENT_TIMESTAMP"}
    set_parts: list[str] = []
    params: list[Any] = []
    for key, value in fields.items():
        if key == "updated_at" and value == "CURRENT_TIMESTAMP":
            set_parts.append("updated_at=CURRENT_TIMESTAMP")
        else:
            set_parts.append(f"{key}=?")
            params.append(value)
    params.append(run_id)
    sql = f"UPDATE experiment_runs SET {', '.join(set_parts)} WHERE run_id=?"
    db_execute(sql, tuple(params), db_path=db_path)


def _latency_seconds(start_iso: str | None, end_iso: str | None) -> float | None:
    start = parse_iso(start_iso)
    end = parse_iso(end_iso)
    if not start or not end:
        return None
    return round((end - start).total_seconds(), 6)


def mark_feature_done(run_id: str, db_path: str | Path = DB_PATH) -> None:
    patch_run(run_id, {"t_feature_done": now_iso()}, db_path=db_path)


def mark_inference_done(
    run_id: str,
    result: dict[str, Any],
    db_path: str | Path = DB_PATH,
) -> None:
    row = get_run(run_id, db_path=db_path) or {}
    t_inference_done = now_iso()
    binary_decision = result.get("binary_decision")
    multiclass_label = result.get("multiclass_label")
    fallback_label = "benign" if str(binary_decision).lower() != "attack" else "needs_review"
    patch_run(
        run_id,
        {
            "t_inference_done": t_inference_done,
            "detection_latency_sec": _latency_seconds(row.get("t_scp_end"), t_inference_done),
            "predicted_binary": binary_decision,
            "predicted_label": multiclass_label or fallback_label,
            "binary_confidence": result.get("binary_attack_confidence"),
            "multiclass_confidence": result.get("multiclass_confidence"),
            "decision_level": result.get("decision_level"),
            "run_status": "inferred",
        },
        db_path=db_path,
    )


def mark_review_done(run_id: str, status: str, db_path: str | Path = DB_PATH) -> None:
    row = get_run(run_id, db_path=db_path) or {}
    t_review_done = now_iso()
    patch_run(
        run_id,
        {
            "t_review_done": t_review_done,
            "review_status": status,
            "review_latency_sec": _latency_seconds(row.get("t_inference_done"), t_review_done),
        },
        db_path=db_path,
    )


def mark_respond_done(run_id: str, status: str, db_path: str | Path = DB_PATH) -> None:
    row = get_run(run_id, db_path=db_path) or {}
    t_respond_done = now_iso()
    patch_run(
        run_id,
        {
            "t_respond_done": t_respond_done,
            "respond_status": status,
            "respond_latency_sec": _latency_seconds(row.get("t_inference_done"), t_respond_done),
            "end_to_end_latency_sec": _latency_seconds(row.get("t_attack_start"), t_respond_done),
            "run_status": "completed" if status == "success" else row.get("run_status") or "inferred",
        },
        db_path=db_path,
    )


def mark_run_failed(run_id: str, error_message: str, db_path: str | Path = DB_PATH) -> None:
    patch_run(
        run_id,
        {
            "error_message": error_message[:4000],
            "run_status": "failed",
        },
        db_path=db_path,
    )


def recent_runs(limit: int = 100, db_path: str | Path = DB_PATH) -> list[dict[str, Any]]:
    rows = db_fetchall(
        """
        SELECT *
        FROM experiment_runs
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
        db_path=db_path,
    )
    return [dict(r) for r in rows]
