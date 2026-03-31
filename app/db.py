from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable

from .config import DB_PATH, ensure_dirs


def _row_factory(cursor, row):
    return {cursor.description[idx][0]: row[idx] for idx in range(len(row))}


@contextmanager
def get_conn(db_path: Path | str = DB_PATH):
    ensure_dirs()
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = _row_factory
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(
            """
            PRAGMA journal_mode=WAL;

            CREATE TABLE IF NOT EXISTS raw_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                source_type TEXT NOT NULL,
                source_host TEXT,
                severity TEXT,
                event_type TEXT,
                message TEXT,
                raw_payload TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                pcap_file TEXT,
                metadata_json TEXT
            );

            CREATE TABLE IF NOT EXISTS normalized_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                raw_event_id INTEGER,
                event_name TEXT,
                normalized_json TEXT,
                FOREIGN KEY(raw_event_id) REFERENCES raw_events(id)
            );

            CREATE TABLE IF NOT EXISTS inference_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                pcap_file TEXT NOT NULL,
                features_csv TEXT,
                flow_count INTEGER DEFAULT 0,
                src_ip TEXT,
                dst_ip TEXT,
                predicted_binary TEXT,
                binary_confidence REAL,
                predicted_label TEXT,
                multiclass_confidence REAL,
                traffic_score REAL,
                corroboration_score REAL,
                decision_score REAL,
                decision_level TEXT,
                top_window_json TEXT,
                metrics_json TEXT,
                notes_json TEXT,
                status TEXT DEFAULT 'completed'
            );

            CREATE TABLE IF NOT EXISTS actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                inference_id INTEGER,
                action_type TEXT NOT NULL,
                src_ip TEXT,
                target_host TEXT,
                playbook_name TEXT,
                status TEXT,
                command TEXT,
                stdout TEXT,
                stderr TEXT,
                return_code INTEGER,
                metadata_json TEXT,
                FOREIGN KEY(inference_id) REFERENCES inference_results(id)
            );

            CREATE TABLE IF NOT EXISTS thresholds (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                metric_name TEXT NOT NULL,
                metric_value REAL,
                threshold_value REAL,
                context_json TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_raw_events_created_at ON raw_events(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_inference_results_created_at ON inference_results(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_actions_created_at ON actions(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_thresholds_created_at ON thresholds(created_at DESC);
            """
        )


def insert_raw_event(
    *,
    source_type: str,
    source_host: str | None = None,
    severity: str | None = None,
    event_type: str | None = None,
    message: str | None = None,
    raw_payload: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    pcap_file: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO raw_events (
                source_type, source_host, severity, event_type, message,
                raw_payload, src_ip, dst_ip, pcap_file, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                source_type,
                source_host,
                severity,
                event_type,
                message,
                raw_payload,
                src_ip,
                dst_ip,
                pcap_file,
                json.dumps(metadata or {}, ensure_ascii=False),
            ),
        )
        return int(cur.lastrowid)


def insert_inference(record: dict[str, Any]) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO inference_results (
                pcap_file, features_csv, flow_count, src_ip, dst_ip,
                predicted_binary, binary_confidence, predicted_label, multiclass_confidence,
                traffic_score, corroboration_score, decision_score, decision_level,
                top_window_json, metrics_json, notes_json, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.get("pcap_file"),
                record.get("features_csv"),
                record.get("flow_count", 0),
                record.get("src_ip"),
                record.get("dst_ip"),
                record.get("predicted_binary"),
                record.get("binary_confidence"),
                record.get("predicted_label"),
                record.get("multiclass_confidence"),
                record.get("traffic_score"),
                record.get("corroboration_score"),
                record.get("decision_score"),
                record.get("decision_level"),
                json.dumps(record.get("top_window") or {}, ensure_ascii=False),
                json.dumps(record.get("metrics") or {}, ensure_ascii=False),
                json.dumps(record.get("notes") or [], ensure_ascii=False),
                record.get("status", "completed"),
            ),
        )
        return int(cur.lastrowid)


def insert_action(record: dict[str, Any]) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO actions (
                inference_id, action_type, src_ip, target_host, playbook_name,
                status, command, stdout, stderr, return_code, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.get("inference_id"),
                record.get("action_type"),
                record.get("src_ip"),
                record.get("target_host"),
                record.get("playbook_name"),
                record.get("status"),
                record.get("command"),
                record.get("stdout"),
                record.get("stderr"),
                record.get("return_code"),
                json.dumps(record.get("metadata") or {}, ensure_ascii=False),
            ),
        )
        return int(cur.lastrowid)


def insert_threshold(metric_name: str, metric_value: float, threshold_value: float, context: dict[str, Any] | None = None) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO thresholds (metric_name, metric_value, threshold_value, context_json)
            VALUES (?, ?, ?, ?)
            """,
            (metric_name, metric_value, threshold_value, json.dumps(context or {}, ensure_ascii=False)),
        )
        return int(cur.lastrowid)


def fetch_all(query: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
    with get_conn() as conn:
        return list(conn.execute(query, tuple(params)).fetchall())


def fetch_one(query: str, params: Iterable[Any] = ()) -> dict[str, Any] | None:
    with get_conn() as conn:
        return conn.execute(query, tuple(params)).fetchone()


def get_summary() -> dict[str, Any]:
    with get_conn() as conn:
        counts = {}
        for table in ["raw_events", "normalized_events", "inference_results", "actions", "thresholds"]:
            counts[table] = conn.execute(f"SELECT COUNT(*) AS c FROM {table}").fetchone()["c"]
        latest_inference = conn.execute(
            """
            SELECT id, created_at, predicted_binary, predicted_label, decision_level, decision_score
            FROM inference_results ORDER BY id DESC LIMIT 1
            """
        ).fetchone()
        return {**counts, "latest_inference": latest_inference}


def get_latest_raw_events(limit: int = 20) -> list[dict[str, Any]]:
    return fetch_all(
        """
        SELECT id, created_at, source_type, source_host, severity, event_type, message, src_ip, dst_ip, pcap_file
        FROM raw_events ORDER BY id DESC LIMIT ?
        """,
        (limit,),
    )


def get_latest_inferences(limit: int = 20) -> list[dict[str, Any]]:
    return fetch_all(
        """
        SELECT id, created_at, pcap_file, flow_count, src_ip, dst_ip, predicted_binary,
               binary_confidence, predicted_label, multiclass_confidence,
               traffic_score, corroboration_score, decision_score, decision_level, status
        FROM inference_results ORDER BY id DESC LIMIT ?
        """,
        (limit,),
    )


def get_latest_actions(limit: int = 20) -> list[dict[str, Any]]:
    return fetch_all(
        """
        SELECT id, created_at, inference_id, action_type, src_ip, target_host,
               playbook_name, status, return_code
        FROM actions ORDER BY id DESC LIMIT ?
        """,
        (limit,),
    )


def get_latest_thresholds(limit: int = 20) -> list[dict[str, Any]]:
    return fetch_all(
        """
        SELECT id, created_at, metric_name, metric_value, threshold_value, context_json
        FROM thresholds ORDER BY id DESC LIMIT ?
        """,
        (limit,),
    )