#!/usr/bin/env python3
"""Aggregate repeated subset runs and report LLM output stability."""
from __future__ import annotations

import argparse
import csv
import itertools
import json
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any

from common import write_csv, write_json


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def load_eval_dir(path: Path) -> dict[str, Any]:
    manifest = json.loads((path / "evaluation_manifest.json").read_text(encoding="utf-8"))
    overall = read_csv(path / "table_1_overall_metrics.csv")
    predictions = [r for r in read_csv(path / "method_predictions.csv") if r["Method"] == "LLM-only"]
    pred_by_id = {r["Event_ID"]: r for r in predictions}
    diagnostics = {r["Diagnostic"]: r for r in read_csv(path / "output_validator_evidence_summary.csv")}
    return {"dir": path, "manifest": manifest, "overall": overall, "pred": pred_by_id, "diagnostics": diagnostics}


def agreement(a: dict[str, dict[str, str]], b: dict[str, dict[str, str]], field: str) -> float:
    ids = sorted(set(a) & set(b))
    if not ids:
        return 0.0
    return sum(a[i][field] == b[i][field] for i in ids) / len(ids)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evaluation-dirs", type=Path, nargs="+", required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    if len(args.evaluation_dirs) < 2:
        raise SystemExit("At least two evaluation directories are required")

    runs = [load_eval_dir(p.resolve()) for p in args.evaluation_dirs]
    event_sets = [set(r["pred"]) for r in runs]
    if any(s != event_sets[0] for s in event_sets[1:]):
        raise SystemExit("Repeated runs do not contain identical event ID sets")
    scopes = {r["manifest"]["scope"] for r in runs}
    if len(scopes) != 1:
        raise SystemExit(f"Repeated runs have different scopes: {sorted(scopes)}")

    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    run_rows: list[dict[str, Any]] = []
    metric_values: dict[str, list[float]] = defaultdict(list)
    metric_names = [
        "Precision", "Recall", "Binary_F1", "ATTACK_F1_macro_end_to_end",
        "ATTACK_F1_macro_attack_only", "Candidate_Hit_at_1", "Candidate_Hit_at_2",
    ]
    for run in runs:
        llm = next(r for r in run["overall"] if r["Method"] == "LLM-only")
        row = {
            "Run_ID": run["manifest"]["run_id"],
            "Provider": run["manifest"].get("provider", "unknown"),
            "Model": run["manifest"]["model"],
            "Scope": run["manifest"]["scope"],
            "Events": run["manifest"]["event_count"],
            **{name: llm[name] for name in metric_names},
            "Validator_valid_rate": run["diagnostics"].get("Validator valid", {}).get("Rate", ""),
            "Exact_evidence_rate": run["diagnostics"].get("Exact evidence all among LLM-positive outputs", {}).get("Rate", ""),
        }
        run_rows.append(row)
        for name in metric_names:
            metric_values[name].append(float(llm[name]))

    summary_rows: list[dict[str, Any]] = []
    for metric, values in metric_values.items():
        summary_rows.append({
            "Statistic": "Mean±SD",
            "Metric": metric,
            "Mean": f"{statistics.mean(values):.4f}",
            "SD": f"{statistics.stdev(values):.4f}" if len(values) > 1 else "0.0000",
            "Min": f"{min(values):.4f}",
            "Max": f"{max(values):.4f}",
            "Runs": len(values),
        })

    pairwise_rows: list[dict[str, Any]] = []
    for a, b in itertools.combinations(runs, 2):
        binary = agreement(a["pred"], b["pred"], "Pred_intrusion")
        technique = agreement(a["pred"], b["pred"], "Pred_technique")
        ids = sorted(a["pred"])
        joint = sum(
            a["pred"][i]["Pred_intrusion"] == b["pred"][i]["Pred_intrusion"]
            and a["pred"][i]["Pred_technique"] == b["pred"][i]["Pred_technique"]
            for i in ids
        ) / len(ids)
        pairwise_rows.append({
            "Run_A": a["manifest"]["run_id"], "Run_B": b["manifest"]["run_id"],
            "Binary_agreement": f"{binary:.4f}", "Technique_agreement": f"{technique:.4f}",
            "Joint_agreement": f"{joint:.4f}", "Events": len(ids),
        })

    ids = sorted(event_sets[0])
    unanimous_binary = sum(len({r["pred"][i]["Pred_intrusion"] for r in runs}) == 1 for i in ids) / len(ids)
    unanimous_technique = sum(len({r["pred"][i]["Pred_technique"] for r in runs}) == 1 for i in ids) / len(ids)
    unanimous_joint = sum(
        len({(r["pred"][i]["Pred_intrusion"], r["pred"][i]["Pred_technique"]) for r in runs}) == 1
        for i in ids
    ) / len(ids)
    unanimity_rows = [{
        "Runs": len(runs), "Events": len(ids),
        "Unanimous_binary_rate": f"{unanimous_binary:.4f}",
        "Unanimous_technique_rate": f"{unanimous_technique:.4f}",
        "Unanimous_joint_rate": f"{unanimous_joint:.4f}",
    }]

    write_csv(out_dir / "table_8_stability_runs.csv", run_rows)
    write_csv(out_dir / "table_8_stability_summary.csv", summary_rows)
    write_csv(out_dir / "table_4h_stability_runs.csv", run_rows)
    write_csv(out_dir / "table_4h_stability_summary.csv", summary_rows)
    write_csv(out_dir / "stability_pairwise_agreement.csv", pairwise_rows)
    write_csv(out_dir / "stability_unanimity.csv", unanimity_rows)
    write_json(out_dir / "stability_manifest.json", {
        "scope": next(iter(scopes)),
        "run_ids": [r["manifest"]["run_id"] for r in runs],
        "providers": [r["manifest"].get("provider", "unknown") for r in runs],
        "models": [r["manifest"]["model"] for r in runs],
        "event_count": len(ids),
    })
    print(f"Stability summary written to {out_dir}")


if __name__ == "__main__":
    main()
