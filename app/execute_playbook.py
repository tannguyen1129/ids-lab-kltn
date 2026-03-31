from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from .config import ANSIBLE_DIR, ANSIBLE_INVENTORY, DEFAULT_TARGET_HOST, PLAYBOOK_MAP_PATH
from .db import insert_action


def load_playbook_map() -> dict[str, Any]:
    if Path(PLAYBOOK_MAP_PATH).exists():
        with open(PLAYBOOK_MAP_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return {
        "default": {
            "review": "playbooks/collect_evidence.yml",
            "respond": "playbooks/block_src_ufw.yml",
        }
    }


def resolve_playbook(action_type: str, predicted_label: str | None = None) -> str:
    mapping = load_playbook_map()
    if predicted_label and predicted_label in mapping and action_type in mapping[predicted_label]:
        return mapping[predicted_label][action_type]
    if "default" in mapping and action_type in mapping["default"]:
        return mapping["default"][action_type]
    raise ValueError(f"No playbook mapping found for action_type={action_type} label={predicted_label}")


def execute_action(
    *,
    inference_id: int,
    action_type: str,
    src_ip: str,
    predicted_label: str | None,
    decision_level: str | None,
    target_host: str | None = None,
) -> dict[str, Any]:
    playbook_rel = resolve_playbook(action_type=action_type, predicted_label=predicted_label)
    playbook_path = Path(ANSIBLE_DIR) / playbook_rel
    inventory_path = Path(ANSIBLE_INVENTORY)
    target_host = target_host or DEFAULT_TARGET_HOST

    extra_vars = {
        "target_host": target_host,
        "src_ip": src_ip,
        "inference_id": inference_id,
        "decision_level": decision_level or "unknown",
        "predicted_label": predicted_label or "unknown",
    }

    cmd = [
        "ansible-playbook",
        "-i",
        str(inventory_path),
        str(playbook_path),
        "-e",
        json.dumps(extra_vars, ensure_ascii=False),
    ]

    proc = subprocess.run(
        cmd,
        cwd=str(ANSIBLE_DIR),
        capture_output=True,
        text=True,
        timeout=180,
    )

    result = {
        "inference_id": inference_id,
        "action_type": action_type,
        "src_ip": src_ip,
        "target_host": target_host,
        "playbook_name": playbook_rel,
        "status": "success" if proc.returncode == 0 else "failed",
        "command": " ".join(cmd),
        "stdout": proc.stdout[-15000:],
        "stderr": proc.stderr[-15000:],
        "return_code": int(proc.returncode),
        "metadata": {"predicted_label": predicted_label, "decision_level": decision_level},
    }
    action_id = insert_action(result)
    result["id"] = action_id
    return result