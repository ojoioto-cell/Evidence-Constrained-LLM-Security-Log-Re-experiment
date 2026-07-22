#!/usr/bin/env python3
"""Compare provider/model runs evaluated on an identical event set."""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any

from common import write_csv, write_json


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evaluation-dirs", type=Path, nargs="+", required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    if len(args.evaluation_dirs) < 2:
        raise SystemExit("At least two model evaluation directories are required")

    loaded: list[dict[str, Any]] = []
    event_sets: list[set[str]] = []
    for path in args.evaluation_dirs:
        path = path.resolve()
        manifest = json.loads((path / "evaluation_manifest.json").read_text(encoding="utf-8"))
        overall = read_csv(path / "table_1_overall_metrics.csv")
        diagnostics = {r["Diagnostic"]: r for r in read_csv(path / "output_validator_evidence_summary.csv")}
        ids = {r["Event_ID"] for r in read_csv(path / "method_predictions.csv")}
        event_sets.append(ids)
        loaded.append({"path": path, "manifest": manifest, "overall": overall, "diagnostics": diagnostics})
    if any(s != event_sets[0] for s in event_sets[1:]):
        raise SystemExit("Model comparison runs do not contain identical event ID sets")

    rows: list[dict[str, Any]] = []
    for item in loaded:
        for metric in item["overall"]:
            rows.append({
                "Provider": item["manifest"].get("provider", "unknown"),
                "Model": item["manifest"]["model"],
                "Run_ID": item["manifest"]["run_id"],
                "Scope": item["manifest"]["scope"],
                "Events": item["manifest"]["event_count"],
                "Method": metric["Method"],
                "Precision": metric["Precision"],
                "Recall": metric["Recall"],
                "Binary_F1": metric["Binary_F1"],
                "ATTACK_F1_macro_end_to_end": metric["ATTACK_F1_macro_end_to_end"],
                "ATTACK_F1_macro_attack_only": metric["ATTACK_F1_macro_attack_only"],
                "Candidate_Hit_at_1": metric["Candidate_Hit_at_1"],
                "Candidate_Hit_at_2": metric["Candidate_Hit_at_2"],
                "Validator_valid_rate": item["diagnostics"].get("Validator valid", {}).get("Rate", ""),
                "Exact_evidence_rate": item["diagnostics"].get("Exact evidence all among LLM-positive outputs", {}).get("Rate", ""),
                "Successful_output_rate": item["diagnostics"].get("Successful outputs", {}).get("Rate", ""),
                "Refusal_rate": item["diagnostics"].get("Refusals", {}).get("Rate", ""),
                "Safety_block_rate": item["diagnostics"].get("Safety-blocked outputs", {}).get("Rate", ""),
                "Parse_error_rate": item["diagnostics"].get("Structured-output parse errors", {}).get("Rate", ""),
            })

    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    write_csv(out_dir / "table_9_model_comparison.csv", rows)
    write_csv(out_dir / "table_4g_model_comparison.csv", rows)
    write_json(out_dir / "model_comparison_manifest.json", {
        "event_count": len(event_sets[0]),
        "providers": [item["manifest"].get("provider", "unknown") for item in loaded],
        "models": [item["manifest"]["model"] for item in loaded],
        "run_ids": [item["manifest"]["run_id"] for item in loaded],
        "scope": [item["manifest"]["scope"] for item in loaded],
        "note": "All providers/models were evaluated on the identical event ID set with the same prompt, schema, post-processing, and metrics.",
    })
    print(f"Model comparison written to {out_dir}")


if __name__ == "__main__":
    main()
