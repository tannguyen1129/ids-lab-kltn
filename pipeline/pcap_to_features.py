from __future__ import annotations

import argparse
import shutil
from pathlib import Path

from Feature_extraction import Feature_extraction


def convert_pcap_to_csv(input_pcap: str, output_csv: str) -> str:
    input_path = Path(input_pcap).expanduser().resolve()
    output_path = Path(output_csv).expanduser().resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    if not input_path.exists():
        raise FileNotFoundError(f"PCAP not found: {input_path}")

    fe = Feature_extraction()
    temp_base = str(output_path.with_suffix(""))
    ok = fe.pcap_evaluation(str(input_path), temp_base)

    generated_csv = output_path.with_suffix(".csv") if output_path.suffix != ".csv" else output_path
    actual_generated = Path(temp_base + ".csv")

    if not actual_generated.exists():
        raise RuntimeError("Feature extractor did not generate any CSV output.")

    if actual_generated != generated_csv:
        shutil.move(str(actual_generated), str(generated_csv))

    if not ok:
        print("[WARN] Extractor returned False. CSV was still generated, but the PCAP may be malformed or partially parsed.")

    return str(generated_csv)


def main() -> None:
    parser = argparse.ArgumentParser(description="Convert one PCAP file to a feature CSV for model inference.")
    parser.add_argument("input_pcap", help="Path to input .pcap file")
    parser.add_argument("output_csv", help="Path to output .csv file")
    args = parser.parse_args()

    out = convert_pcap_to_csv(args.input_pcap, args.output_csv)
    print(f"[OK] Feature CSV created: {out}")


if __name__ == "__main__":
    main()