from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path
from typing import Any

T2_BLOCK_IP_LABELS = {"recon", "brute_force", "dictionarybruteforce"}
T2_WEB_CONTAIN_LABELS = {"web_probe", "xss", "sql_injection", "web_attack", "vulnerabilityscan"}
T2_DNS_LABELS = {"dns_tunnel", "dns_exfiltration"}
T3_MALWARE_LABELS = {"malware_c2", "botnet", "ransomware"}
T3_LATERAL_LABELS = {"lateral_movement", "smb_bruteforce", "pass_the_hash"}
T3_DOS_LABELS = {"dos", "ddos"}


def _normalize_label(raw: str) -> str:
    label = (raw or "").strip().lower().replace("-", "_").replace(" ", "_")
    alias = {
        "recon_portscan": "recon",
        "recon_hostdiscovery": "recon",
        "recon_pingsweep": "recon",
        "dictionarybruteforce": "brute_force",
        "webattack": "web_attack",
        "unknown_attack": "needs_review",
        "unknown_suspect": "needs_review",
    }
    return alias.get(label, label)


def _to_pred_is_attack(prediction: dict[str, Any]) -> int:
    val = prediction.get("pred_is_attack")
    if val is not None:
        try:
            return 1 if int(val) == 1 else 0
        except Exception:
            pass

    decision = str(prediction.get("binary_decision") or "").lower()
    return 1 if decision == "attack" else 0


def _to_confidence(prediction: dict[str, Any]) -> float:
    try:
        return float(prediction.get("confidence"))
    except Exception:
        pass
    try:
        return float(prediction.get("binary_attack_confidence") or 0.0)
    except Exception:
        return 0.0


def apply_threshold_policy(prediction: dict[str, Any]) -> dict[str, Any]:
    pred_is_attack = _to_pred_is_attack(prediction)
    confidence = _to_confidence(prediction)
    pred_label = _normalize_label(str(prediction.get("pred_label") or prediction.get("multiclass_label") or ""))

    if pred_is_attack == 0:
        return {
            "threshold_level": "T0",
            "decision": "no_action",
            "playbook_id": "none",
            "pred_is_attack": 0,
            "confidence": confidence,
            "pred_label": pred_label or "benign",
        }

    if confidence < 0.70:
        return {
            "threshold_level": "T1",
            "decision": "alert_only",
            "playbook_id": "alert_only.yml",
            "pred_is_attack": 1,
            "confidence": confidence,
            "pred_label": pred_label or "needs_review",
        }

    if pred_label in T2_BLOCK_IP_LABELS and confidence >= 0.70:
        return {
            "threshold_level": "T2",
            "decision": "controlled_response",
            "playbook_id": "block_ip.yml",
            "pred_is_attack": 1,
            "confidence": confidence,
            "pred_label": pred_label,
        }

    if pred_label in T2_WEB_CONTAIN_LABELS and confidence >= 0.70:
        return {
            "threshold_level": "T2",
            "decision": "controlled_response",
            "playbook_id": "contain_web_attack.yml",
            "pred_is_attack": 1,
            "confidence": confidence,
            "pred_label": pred_label,
        }

    if pred_label in T2_DNS_LABELS and confidence >= 0.70:
        return {
            "threshold_level": "T2",
            "decision": "controlled_response",
            "playbook_id": "mitigate_dns_tunnel.yml",
            "pred_is_attack": 1,
            "confidence": confidence,
            "pred_label": pred_label,
        }

    if pred_label in T3_MALWARE_LABELS and confidence >= 0.80:
        return {
            "threshold_level": "T3",
            "decision": "auto_response",
            "playbook_id": "mitigate_malware_c2.yml",
            "pred_is_attack": 1,
            "confidence": confidence,
            "pred_label": pred_label,
        }

    if pred_label in T3_LATERAL_LABELS and confidence >= 0.80:
        return {
            "threshold_level": "T3",
            "decision": "auto_response",
            "playbook_id": "mitigate_lateral_movement.yml",
            "pred_is_attack": 1,
            "confidence": confidence,
            "pred_label": pred_label,
        }

    if pred_label in T3_DOS_LABELS and confidence >= 0.80:
        return {
            "threshold_level": "T3",
            "decision": "auto_response",
            "playbook_id": "isolate_service.yml",
            "pred_is_attack": 1,
            "confidence": confidence,
            "pred_label": pred_label,
        }

    return {
        "threshold_level": "T1",
        "decision": "alert_only",
        "playbook_id": "alert_only.yml",
        "pred_is_attack": 1,
        "confidence": confidence,
        "pred_label": pred_label or "needs_review",
    }


def run_playbook(
    *,
    inventory: Path,
    playbook_path: Path,
    target_host: str,
    src_ip: str,
    run_id: str,
    pred_label: str,
    threshold_level: str,
) -> dict[str, Any]:
    extra_vars = {
        "target_host": target_host,
        "src_ip": src_ip,
        "run_id": run_id,
        "predicted_label": pred_label,
        "decision_level": threshold_level,
    }

    cmd = [
        "ansible-playbook",
        "-i",
        str(inventory),
        str(playbook_path),
        "-e",
        json.dumps(extra_vars, ensure_ascii=False),
    ]
    proc = subprocess.run(cmd, text=True, capture_output=True, check=False)
    return {
        "command": " ".join(cmd),
        "return_code": int(proc.returncode),
        "status": "success" if proc.returncode == 0 else "failed",
        "stdout_tail": (proc.stdout or "")[-4000:],
        "stderr_tail": (proc.stderr or "")[-4000:],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Apply threshold policy and optionally execute Ansible playbook")
    parser.add_argument("--prediction-json", required=True)
    parser.add_argument("--output-json", required=True)
    parser.add_argument("--target", default="target-01")
    parser.add_argument("--src-ip", default="")
    parser.add_argument("--run-id", default="")
    parser.add_argument("--execute-action", action="store_true")
    parser.add_argument("--inventory", default="/opt/ids-lab/ansible/inventory.ini")
    parser.add_argument("--playbooks-dir", default="/opt/ids-lab/ansible/playbooks")
    args = parser.parse_args()

    prediction = json.loads(Path(args.prediction_json).read_text(encoding="utf-8"))
    decision = apply_threshold_policy(prediction)

    action = {
        "action_result": "none",
        "stdout_tail": "",
        "stderr_tail": "",
        "command": "",
    }

    if args.execute_action and decision["playbook_id"] != "none":
        playbook_path = Path(args.playbooks_dir) / decision["playbook_id"]
        if not playbook_path.exists():
            action = {
                "action_result": "failed",
                "stdout_tail": "",
                "stderr_tail": f"Playbook not found: {playbook_path}",
                "command": "",
            }
        else:
            playbook_result = run_playbook(
                inventory=Path(args.inventory),
                playbook_path=playbook_path,
                target_host=args.target,
                src_ip=args.src_ip,
                run_id=args.run_id,
                pred_label=decision.get("pred_label") or "unknown",
                threshold_level=decision["threshold_level"],
            )
            action = {
                "action_result": playbook_result["status"],
                "stdout_tail": playbook_result["stdout_tail"],
                "stderr_tail": playbook_result["stderr_tail"],
                "command": playbook_result["command"],
            }

    merged = {
        **decision,
        **action,
    }

    output_path = Path(args.output_json).resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(merged, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(merged, ensure_ascii=False))


if __name__ == "__main__":
    main()
