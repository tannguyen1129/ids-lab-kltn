
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path
import uuid

from fastapi import APIRouter, File, Form, HTTPException, Query, UploadFile

from .experiment_metrics import experiments_charts, experiments_summary
from .experiment_store import recent_runs

router = APIRouter(prefix="/api/experiments", tags=["experiments"])
BASE_DIR = Path("/opt/ids-lab")
UPLOAD_RUN_DIR = BASE_DIR / "data" / "input_pcaps" / "uploaded"


def _parse_json_from_text(text: str) -> dict:
    payload = (text or "").strip()
    if not payload:
        return {}
    start = payload.find("{")
    end = payload.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return {}
    try:
        return json.loads(payload[start : end + 1])
    except Exception:
        return {}


@router.get("/summary")
def get_summary():
    return experiments_summary()


@router.get("/runs")
def get_runs(limit: int = Query(default=100, ge=1, le=1000)):
    return {
        "items": recent_runs(limit=limit),
        "limit": limit,
    }


@router.get("/charts")
def get_charts():
    return experiments_charts()


@router.post("/upload-and-run")
async def upload_and_run(
    file: UploadFile = File(...),
    target: str = Form("target-01"),
    execute_action: bool = Form(False),
):
    if not file.filename or not file.filename.endswith(".pcap"):
        raise HTTPException(status_code=400, detail="Only .pcap files are accepted.")

    UPLOAD_RUN_DIR.mkdir(parents=True, exist_ok=True)
    original_name = Path(file.filename).name
    safe_stem = Path(original_name).stem.replace(" ", "_")
    suffix = Path(original_name).suffix
    run_token = datetime.utcnow().strftime("%Y%m%d%H%M%S") + "_" + uuid.uuid4().hex[:8]
    saved_name = f"{safe_stem}__{run_token}{suffix}"
    saved_path = UPLOAD_RUN_DIR / saved_name

    with saved_path.open("wb") as f:
        shutil.copyfileobj(file.file, f)

    cmd = [
        sys.executable,
        str(BASE_DIR / "scripts" / "run_experiment.py"),
        "--pcap",
        str(saved_path),
        "--target",
        target,
    ]
    if execute_action:
        cmd.append("--execute-action")

    proc = subprocess.run(cmd, text=True, capture_output=True, check=False)
    body = _parse_json_from_text(proc.stdout)
    if proc.returncode != 0:
        raise HTTPException(
            status_code=500,
            detail={
                "error": "run_experiment failed",
                "saved_path": str(saved_path),
                "stdout": (proc.stdout or "")[-2000:],
                "stderr": (proc.stderr or "")[-2000:],
            },
        )

    return {
        "ok": True,
        "saved_path": str(saved_path),
        "run_result": body or {
            "stdout": (proc.stdout or "")[-2000:],
            "stderr": (proc.stderr or "")[-2000:],
        },
    }
