from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(os.getenv("IDS_BASE_DIR", "/opt/ids-lab"))

DATA_DIR = BASE_DIR / "data"
LOG_DIR = BASE_DIR / "logs"

PCAP_DIR = BASE_DIR / "pcap"
INCOMING_DIR = PCAP_DIR / "incoming"
PROCESSING_DIR = PCAP_DIR / "processing"
DONE_DIR = PCAP_DIR / "done"
FAILED_DIR = PCAP_DIR / "failed"
FEATURES_DIR = PCAP_DIR / "features"

PREFERRED_MODELS_DIR = BASE_DIR / "model-new"
FALLBACK_MODELS_DIR = BASE_DIR / "models"
MODELS_DIR = Path(os.getenv("IDS_MODELS_DIR", str(PREFERRED_MODELS_DIR)))
if not MODELS_DIR.exists():
    MODELS_DIR = PREFERRED_MODELS_DIR if PREFERRED_MODELS_DIR.exists() else FALLBACK_MODELS_DIR
PIPELINE_DIR = BASE_DIR / "pipeline"
ANSIBLE_DIR = BASE_DIR / "ansible"

DB_PATH = Path(os.getenv("IDS_DB_PATH", str(DATA_DIR / "ids_lab.db")))

def _first_existing(candidates: list[Path]) -> Path:
    for p in candidates:
        if p.exists():
            return p
    return candidates[0]


BINARY_MODEL_PATH = _first_existing([MODELS_DIR / "XGBoost_binary.pkl", FALLBACK_MODELS_DIR / "XGBoost_binary.pkl"])
MULTICLASS_MODEL_PATH = _first_existing([MODELS_DIR / "XGBoost_multiclass.pkl", FALLBACK_MODELS_DIR / "XGBoost_multiclass.pkl"])
BINARY_SCALER_PATH = _first_existing([MODELS_DIR / "standard_scaler.pkl", FALLBACK_MODELS_DIR / "standard_scaler.pkl"])
MULTICLASS_SCALER_PATH = _first_existing([MODELS_DIR / "mstandard_scaler.pkl", MODELS_DIR / "standard_scaler.pkl", FALLBACK_MODELS_DIR / "standard_scaler.pkl"])
FEATURE_COLS_PATH = _first_existing([MODELS_DIR / "feature_cols.json", FALLBACK_MODELS_DIR / "feature_cols.json"])
LABEL_ENCODER_PATH = _first_existing([MODELS_DIR / "label_encoder.pkl", MODELS_DIR / "label_encoder_multiclass.pkl", FALLBACK_MODELS_DIR / "label_encoder_multiclass.pkl"])
LABEL_MAP_PATH = _first_existing([MODELS_DIR / "multiclass_label_map.json", FALLBACK_MODELS_DIR / "multiclass_label_map.json"])

ANSIBLE_INVENTORY = ANSIBLE_DIR / "inventory.ini"
PLAYBOOK_MAP_PATH = ANSIBLE_DIR / "playbook_map.json"

API_HOST = os.getenv("IDS_API_HOST", "0.0.0.0")
API_PORT = int(os.getenv("IDS_API_PORT", "8080"))
WORKER_INTERVAL_SECONDS = int(os.getenv("IDS_WORKER_INTERVAL", "5"))
AUTO_RESPOND = os.getenv("IDS_AUTO_RESPOND", "false").lower() in {"1", "true", "yes"}
DEFAULT_TARGET_HOST = os.getenv("IDS_DEFAULT_TARGET_HOST", "target-01")


def ensure_dirs() -> None:
    for path in [
        DATA_DIR,
        LOG_DIR,
        PCAP_DIR,
        INCOMING_DIR,
        PROCESSING_DIR,
        DONE_DIR,
        FAILED_DIR,
        FEATURES_DIR,
        MODELS_DIR,
        PIPELINE_DIR,
        ANSIBLE_DIR,
        ANSIBLE_DIR / "playbooks",
    ]:
        path.mkdir(parents=True, exist_ok=True)
