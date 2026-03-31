from __future__ import annotations

import argparse
import json
import pickle
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd


META_PREFERRED_COLUMNS = [
    "src_ip", "dst_ip", "src_port", "dst_port", "flow_id", "pcap_file"
]


def _load_pickle(path: str) -> Any:
    with open(path, "rb") as f:
        return pickle.load(f)


def _safe_mode(series: pd.Series):
    s = series.dropna().astype(str)
    s = s[s != ""]
    if s.empty:
        return None
    vc = s.value_counts()
    return str(vc.index[0])


def _prepare_features(df: pd.DataFrame, feature_cols: list[str]) -> pd.DataFrame:
    out = df.copy()

    for col in feature_cols:
        if col not in out.columns:
            out[col] = 0

    out = out[feature_cols].copy()
    out = out.apply(pd.to_numeric, errors="coerce")
    out = out.replace([np.inf, -np.inf], np.nan).fillna(0.0)

    return out


def _maybe_transform_features(
    X: pd.DataFrame,
    scaler_path: str | None,
    *,
    notes: list[str],
    scaler_name: str,
) -> np.ndarray:
    if scaler_path and Path(scaler_path).exists():
        scaler = _load_pickle(scaler_path)
        return scaler.transform(X.to_numpy(dtype=float))
    notes.append(f"{scaler_name} not provided; using raw feature values.")
    return X.to_numpy(dtype=float)


def run_inference(
    input_csv: str,
    binary_model_path: str,
    binary_scaler_path: str | None,
    feature_cols_path: str,
    multiclass_model_path: str | None = None,
    multiclass_scaler_path: str | None = None,
    label_encoder_path: str | None = None,
    binary_threshold: float = 0.5,
) -> dict[str, Any]:
    df = pd.read_csv(input_csv)

    with open(feature_cols_path, "r", encoding="utf-8") as f:
        feature_cols = json.load(f)

    X = _prepare_features(df, feature_cols)

    notes: list[str] = []
    if X.empty:
        return {
            "input_csv": str(Path(input_csv).resolve()),
            "n_windows": 0,
            "binary_attack_confidence": 0.0,
            "top_window_attack_probability": 0.0,
            "attack_window_ratio": 0.0,
            "binary_threshold": float(binary_threshold),
            "binary_decision": "benign",
            "top_src_ip": _safe_mode(df["src_ip"]) if "src_ip" in df.columns else None,
            "top_dst_ip": _safe_mode(df["dst_ip"]) if "dst_ip" in df.columns else None,
            "top_src_port": _safe_mode(df["src_port"]) if "src_port" in df.columns else None,
            "top_dst_port": _safe_mode(df["dst_port"]) if "dst_port" in df.columns else None,
            "multiclass_available": False,
            "multiclass_label": None,
            "multiclass_confidence": None,
            "decision_level": "low",
            "notes": [
                "Feature CSV contains no extracted windows, so inference was skipped."
            ],
        }

    # Load binary artifacts
    binary_model = _load_pickle(binary_model_path)
    X_bin = _maybe_transform_features(
        X,
        binary_scaler_path,
        notes=notes,
        scaler_name="Binary scaler",
    )

    bin_proba = binary_model.predict_proba(X_bin)
    attack_idx = int(np.where(binary_model.classes_ == 1)[0][0])
    attack_probs = bin_proba[:, attack_idx]

    binary_attack_confidence = float(np.mean(attack_probs)) if len(attack_probs) else 0.0
    top_window_attack_probability = float(np.max(attack_probs)) if len(attack_probs) else 0.0
    attack_window_ratio = float(np.mean(attack_probs >= binary_threshold)) if len(attack_probs) else 0.0
    binary_decision = "attack" if binary_attack_confidence >= binary_threshold else "benign"

    attack_mask = attack_probs >= binary_threshold

    result: dict[str, Any] = {
        "input_csv": str(Path(input_csv).resolve()),
        "n_windows": int(len(df)),
        "binary_attack_confidence": round(binary_attack_confidence, 6),
        "top_window_attack_probability": round(top_window_attack_probability, 6),
        "attack_window_ratio": round(attack_window_ratio, 6),
        "binary_threshold": float(binary_threshold),
        "binary_decision": binary_decision,
        "top_src_ip": _safe_mode(df["src_ip"]) if "src_ip" in df.columns else None,
        "top_dst_ip": _safe_mode(df["dst_ip"]) if "dst_ip" in df.columns else None,
        "top_src_port": _safe_mode(df["src_port"]) if "src_port" in df.columns else None,
        "top_dst_port": _safe_mode(df["dst_port"]) if "dst_port" in df.columns else None,
        "multiclass_available": False,
        "multiclass_label": None,
        "multiclass_confidence": None,
        "notes": notes,
    }

    # Multiclass
    if multiclass_model_path and Path(multiclass_model_path).exists():
        if binary_decision != "attack":
            result["notes"].append(
                "Skipping multiclass inference because binary decision is benign."
            )
        elif not attack_mask.any():
            result["notes"].append(
                "Skipping multiclass inference because no windows exceeded the binary threshold."
            )
        else:
            multi_model = _load_pickle(multiclass_model_path)
            X_multi = _maybe_transform_features(
                X.loc[attack_mask],
                multiclass_scaler_path,
                notes=result["notes"],
                scaler_name="Multiclass scaler",
            )
            multi_proba = multi_model.predict_proba(X_multi)
            mean_multi = np.mean(multi_proba, axis=0)
            best_idx = int(np.argmax(mean_multi))
            best_conf = float(mean_multi[best_idx])

            label = str(best_idx)
            if label_encoder_path and Path(label_encoder_path).exists():
                encoder = _load_pickle(label_encoder_path)
                try:
                    label = str(encoder.inverse_transform([best_idx])[0])
                except Exception as exc:
                    result["notes"].append(
                        f"Could not decode multiclass label with encoder: {exc}"
                    )

            result["multiclass_available"] = True
            result["multiclass_label"] = label
            result["multiclass_confidence"] = round(best_conf, 6)
            result["multiclass_windows_used"] = int(np.sum(attack_mask))
            result["notes"].append(
                f"Multiclass inference used {int(np.sum(attack_mask))} attack-like windows."
            )
    else:
        result["notes"].append(
            "Multiclass model file is missing, so this run only performs binary attack/benign inference."
        )

    if len(df) > 0:
        top_idx = int(np.argmax(attack_probs))
        row = df.iloc[top_idx].to_dict()
        result["top_window"] = {
            k: row.get(k) for k in META_PREFERRED_COLUMNS if k in row
        }

    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Run XGBoost inference on a feature CSV.")
    parser.add_argument("input_csv", help="CSV generated from the PCAP feature extractor")
    parser.add_argument("--binary-model", required=True, help="Path to binary XGBoost pickle")
    parser.add_argument("--binary-scaler", default=None, help="Optional path to binary StandardScaler pickle")
    parser.add_argument("--feature-cols", required=True, help="Path to feature_cols.json")
    parser.add_argument("--multiclass-model", default=None, help="Optional path to multiclass model pickle")
    parser.add_argument("--multiclass-scaler", default=None, help="Optional path to multiclass scaler pickle")
    parser.add_argument("--label-encoder", default=None, help="Optional path to label encoder pickle")
    parser.add_argument("--binary-threshold", type=float, default=0.5, help="Threshold for final binary decision")
    args = parser.parse_args()

    result = run_inference(
        input_csv=args.input_csv,
        binary_model_path=args.binary_model,
        binary_scaler_path=args.binary_scaler,
        feature_cols_path=args.feature_cols,
        multiclass_model_path=args.multiclass_model,
        multiclass_scaler_path=args.multiclass_scaler,
        label_encoder_path=args.label_encoder,
        binary_threshold=args.binary_threshold,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
