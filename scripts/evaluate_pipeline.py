#!/usr/bin/env python3
"""Evaluate Rule-only and four LLM pipeline variants and export paper-ready CSVs."""
from __future__ import annotations

import argparse
import csv
import json
import math
import shutil
from collections import Counter, defaultdict
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from common import (
    PACKAGE_ROOT,
    bool_from_csv,
    iter_jsonl,
    load_csv,
    load_json,
    read_id_file,
    sha256_file,
    write_csv,
    write_json,
)
from sanity_check import SanityRuleEngine
from strict_evidence_match import strict_evidence_match
from validator import ValidationResult, load_mapping, normalize_output, validate_output

METHODS = ["Rule-only", "LLM-only", "LLM+Validator", "LLM+Sanity-Check", "Full Pipeline"]
ATTACK_METHODS_FOR_OBF = ["Rule-only", "LLM-only", "LLM+Validator", "LLM+Sanity-Check", "Full Pipeline"]


def safe_div(num: float, den: float) -> float:
    return num / den if den else 0.0


def f1_from_pr(precision: float, recall: float) -> float:
    return safe_div(2 * precision * recall, precision + recall)


def parse_json_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(x) for x in value]
    if value is None or value == "":
        return []
    try:
        parsed = json.loads(str(value))
    except json.JSONDecodeError:
        return [str(value)]
    return [str(x) for x in parsed] if isinstance(parsed, list) else [str(parsed)]


def load_latest_outputs(path: Path) -> dict[str, dict[str, Any]]:
    latest: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(path):
        event_id = str(row.get("event_id", ""))
        if event_id:
            latest[event_id] = row
    return latest


def raw_llm_prediction(parsed: dict[str, Any] | None) -> tuple[int, str, list[str], list[str]]:
    obj = normalize_output(parsed)
    if not obj:
        return 0, "T0000", ["T0000"], ["TA0000"]
    intrusion = obj.get("intrusion")
    if isinstance(intrusion, bool) or intrusion not in (0, 1):
        return 0, "T0000", ["T0000"], ["TA0000"]
    techniques = obj.get("technique") if isinstance(obj.get("technique"), list) else []
    tactics = obj.get("tactic") if isinstance(obj.get("tactic"), list) else []
    techniques = [str(x) for x in techniques if isinstance(x, str)]
    tactics = [str(x) for x in tactics if isinstance(x, str)]
    if intrusion == 0:
        return 0, "T0000", ["T0000"], ["TA0000"]
    top = techniques[0] if techniques else "T0000"
    return 1, top, techniques or ["T0000"], tactics or ["TA0000"]


def method_prediction(
    method: str,
    event: dict[str, Any],
    output_record: dict[str, Any] | None,
    validator_result: ValidationResult,
    rule_result: Any,
    evidence_result: Any,
) -> dict[str, Any]:
    parsed = output_record.get("parsed") if output_record else None
    llm_intrusion, llm_top, llm_techniques, llm_tactics = raw_llm_prediction(parsed)

    if method == "Rule-only":
        pred_intrusion = int(rule_result.matched)
        pred_techniques = [rule_result.technique] if pred_intrusion else ["T0000"]
        pred_tactics = [rule_result.tactic] if pred_intrusion else ["TA0000"]
    elif method == "LLM-only":
        pred_intrusion = llm_intrusion
        pred_techniques = llm_techniques if pred_intrusion else ["T0000"]
        pred_tactics = llm_tactics if pred_intrusion else ["TA0000"]
    elif method == "LLM+Validator":
        pred_intrusion = int(llm_intrusion == 1 and validator_result.valid)
        pred_techniques = llm_techniques if pred_intrusion else ["T0000"]
        pred_tactics = llm_tactics if pred_intrusion else ["TA0000"]
    elif method == "LLM+Sanity-Check":
        pred_intrusion = int(llm_intrusion == 1 and rule_result.matched)
        pred_techniques = llm_techniques if pred_intrusion else ["T0000"]
        pred_tactics = llm_tactics if pred_intrusion else ["TA0000"]
    elif method == "Full Pipeline":
        technique_agreement = llm_top in rule_result.matched_techniques if rule_result.matched else False
        pred_intrusion = int(
            llm_intrusion == 1
            and validator_result.valid
            and rule_result.matched
            and technique_agreement
            and evidence_result.exact_all
        )
        pred_techniques = llm_techniques if pred_intrusion else ["T0000"]
        pred_tactics = llm_tactics if pred_intrusion else ["TA0000"]
    else:
        raise ValueError(f"Unknown method: {method}")

    return {
        "pred_intrusion": pred_intrusion,
        "pred_technique": pred_techniques[0] if pred_techniques else "T0000",
        "pred_techniques": pred_techniques,
        "pred_tactics": pred_tactics,
        "llm_intrusion": llm_intrusion,
        "llm_top_technique": llm_top,
    }


def binary_confusion(rows: Iterable[dict[str, Any]]) -> dict[str, int]:
    counts = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}
    for row in rows:
        truth = int(row["truth_intrusion"])
        pred = int(row["pred_intrusion"])
        if truth == 1 and pred == 1:
            counts["TP"] += 1
        elif truth == 0 and pred == 1:
            counts["FP"] += 1
        elif truth == 0 and pred == 0:
            counts["TN"] += 1
        else:
            counts["FN"] += 1
    return counts


def binary_metrics(rows: list[dict[str, Any]]) -> dict[str, float | int]:
    c = binary_confusion(rows)
    p = safe_div(c["TP"], c["TP"] + c["FP"])
    r = safe_div(c["TP"], c["TP"] + c["FN"])
    specificity = safe_div(c["TN"], c["TN"] + c["FP"])
    accuracy = safe_div(c["TP"] + c["TN"], sum(c.values()))
    return {
        **c,
        "Precision": p,
        "Recall": r,
        "F1": f1_from_pr(p, r),
        "Specificity": specificity,
        "Accuracy": accuracy,
    }


def per_class_metrics(rows: list[dict[str, Any]], classes: list[str]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for cls in classes:
        tp = sum(1 for r in rows if r["truth_technique"] == cls and r["pred_technique"] == cls)
        fp = sum(1 for r in rows if r["truth_technique"] != cls and r["pred_technique"] == cls)
        fn = sum(1 for r in rows if r["truth_technique"] == cls and r["pred_technique"] != cls)
        support = sum(1 for r in rows if r["truth_technique"] == cls)
        p = safe_div(tp, tp + fp)
        rc = safe_div(tp, tp + fn)
        result.append({
            "Technique": cls, "TP": tp, "FP": fp, "FN": fn, "Support": support,
            "Precision": p, "Recall": rc, "F1": f1_from_pr(p, rc),
        })
    return result


def macro_f1(rows: list[dict[str, Any]], classes: list[str]) -> float:
    per_class = [r for r in per_class_metrics(rows, classes) if r["Support"] > 0]
    return sum(float(r["F1"]) for r in per_class) / len(per_class) if per_class else 0.0


def candidate_hit(rows: list[dict[str, Any]], k: int) -> float:
    attack = [r for r in rows if int(r["truth_intrusion"]) == 1]
    if not attack:
        return 0.0
    hits = 0
    for row in attack:
        candidates = set(row["truth_candidate_techniques"])
        predicted = row["pred_techniques"][:k] if int(row["pred_intrusion"]) == 1 else []
        if any(p in candidates for p in predicted):
            hits += 1
    return hits / len(attack)


def format_float(value: float) -> str:
    return f"{value:.4f}"


def export_api_settings_table(out_path: Path, manifest: dict[str, Any], run_id: str, model: str) -> list[dict[str, Any]]:
    """Export provider-neutral API, decoding, and runtime settings for the run."""
    settings = [
        ("Run_ID", run_id, "run_manifest.json"),
        ("Provider", manifest.get("provider", "unknown"), "run_manifest.json"),
        ("API", manifest.get("api", "unknown"), "run_manifest.json"),
        ("Structured_output_transport", manifest.get("structured_output_transport", "provider_default"), "run_manifest.json"),
        ("Model_requested", manifest.get("model_requested", model), "run_manifest.json"),
        ("Response_models_observed", "|".join(str(x) for x in manifest.get("response_models_observed", []) or []), "run_manifest.json"),
        ("Started_at_UTC", manifest.get("started_at_utc", ""), "run_manifest.json"),
        ("Finished_at_UTC", manifest.get("finished_at_utc", ""), "run_manifest.json"),
        ("Run_status", manifest.get("status", ""), "run_manifest.json"),
        ("Temperature_requested", manifest.get("temperature_requested", manifest.get("temperature", "")), "run_manifest.json"),
        ("Top_p_requested", manifest.get("top_p_requested", manifest.get("top_p", "")), "run_manifest.json"),
        ("Temperature_effective", manifest.get("temperature", ""), "run_manifest.json"),
        ("Top_p_effective", manifest.get("top_p", ""), "run_manifest.json"),
        ("Sampling_parameter_policy", manifest.get("sampling_parameter_policy", "as_requested"), "run_manifest.json"),
        ("Max_output_tokens", manifest.get("max_output_tokens", ""), "run_manifest.json"),
        ("Reasoning_effort", manifest.get("reasoning_effort", "not_applicable") or "not_applicable", "run_manifest.json"),
        ("Store", manifest.get("store", "not_applicable"), "run_manifest.json"),
        ("Timeout_seconds", manifest.get("timeout_seconds", ""), "run_manifest.json"),
        ("Max_retries_per_event", manifest.get("max_retries_per_event", ""), "run_manifest.json"),
        ("Concurrency", manifest.get("concurrency", ""), "run_manifest.json"),
        ("Request_delay_seconds", manifest.get("request_delay_seconds", ""), "run_manifest.json"),
        ("SDK_distribution", manifest.get("sdk_distribution", ""), "run_manifest.json"),
        ("SDK_version", manifest.get("sdk_version", ""), "run_manifest.json"),
        ("Python_version", manifest.get("python_version", ""), "run_manifest.json"),
        ("Selected_event_count", manifest.get("selected_event_count", ""), "run_manifest.json"),
        ("Response_selection", manifest.get("response_selection_policy", "One terminal response per event; only transport/rate-limit/server failures are retried."), "implemented policy"),
        ("Sampling_repeat_policy", "Primary run uses one terminal response per event; stability analysis uses independent repeated calls on a fixed subset.", "experiment protocol"),
    ]
    rows = [{"Setting": key, "Value": value, "Source": source} for key, value, source in settings]
    write_csv(out_path, rows)
    return rows


def copy_static_paper_tables(out_dir: Path) -> list[str]:
    """Copy non-performance paper tables into each evaluation directory."""
    names = [
        "table_3a_structured_output_schema.csv",
        "table_3b_validator_rules.csv",
        "table_3c_sanity_check_rules.csv",
        "table_4a_log_source_distribution.csv",
        "table_4b_condition_generation_examples.csv",
        "table_4e_evaluation_policy.csv",
        "table_5c_error_classification_criteria.csv",
        "paper_table_index.csv",
    ]
    copied: list[str] = []
    for name in names:
        source = PACKAGE_ROOT / "data" / name
        if source.exists():
            shutil.copyfile(source, out_dir / name)
            copied.append(name)
    return copied


def full_pipeline_failure_stage(base: dict[str, Any]) -> str | None:
    if int(base["truth_intrusion"]) != 1 or int(base["full_pred_intrusion"]) == 1:
        return None
    if int(base["llm_intrusion"]) != 1:
        return "LLM intrusion miss/refusal"
    if not bool(base["validator_valid"]):
        return "Validator rejection"
    if not bool(base["sanity_matched"]):
        return "Sanity-Check rejection"
    if not bool(base["technique_agreement"]):
        return "Technique disagreement"
    if not bool(base["evidence_exact_all"]):
        return "Strict evidence mismatch"
    return "Other final-decision FN"


def export_rule_coverage(
    out_path: Path,
    events: dict[str, dict[str, Any]],
    labels: dict[str, dict[str, Any]],
    engine: SanityRuleEngine,
    selected_ids: list[str],
) -> list[dict[str, Any]]:
    cfg = load_json(PACKAGE_ROOT / "config" / "sanity_rules.json")
    stats: dict[str, Counter[str]] = {r["rule_id"]: Counter() for r in cfg["rules"]}
    meta = {r["rule_id"]: r for r in cfg["rules"]}
    for event_id in selected_ids:
        event = events[event_id]
        label = labels[event_id]
        result = engine.evaluate(event)
        for rule_id in result.matched_rule_ids:
            s = stats[rule_id]
            s["Total_matches"] += 1
            if int(label["intrusion"]) == 1:
                s["Attack_matches"] += 1
                if meta[rule_id]["technique"] == label["primary_technique"]:
                    s["Technique_correct_attack_matches"] += 1
            else:
                s["Benign_matches"] += 1
    rows: list[dict[str, Any]] = []
    for rule_id in sorted(meta):
        r = meta[rule_id]
        s = stats[rule_id]
        rows.append({
            "Rule_ID": rule_id,
            "Log_source": r["log_source"],
            "Technique": r["technique"],
            "Tactic": r["tactic"],
            "Priority": r["priority"],
            "Pattern": r["pattern"],
            "Description": r["description"],
            "Total_matches": s["Total_matches"],
            "Attack_matches": s["Attack_matches"],
            "Technique_correct_attack_matches": s["Technique_correct_attack_matches"],
            "Benign_matches": s["Benign_matches"],
        })
    write_csv(out_path, rows)
    return rows


def add_long_rows(
    dest: list[dict[str, Any]],
    *,
    table_id: str,
    title: str,
    model: str,
    run_id: str,
    scope: str,
    method: str = "",
    dimension_1: str = "",
    dimension_2: str = "",
    values: dict[str, Any],
    n: int | str = "",
    notes: str = "",
) -> None:
    for metric, value in values.items():
        dest.append({
            "Table_ID": table_id,
            "Table_title": title,
            "Model": model,
            "Run_ID": run_id,
            "Scope": scope,
            "Method": method,
            "Dimension_1": dimension_1,
            "Dimension_2": dimension_2,
            "Metric": metric,
            "Value": value,
            "N_or_support": n,
            "Notes": notes,
        })


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=Path, default=PACKAGE_ROOT / "data" / "events_public.jsonl")
    parser.add_argument("--labels", type=Path, default=PACKAGE_ROOT / "data" / "labels_private.csv")
    parser.add_argument("--llm-outputs", type=Path, required=True)
    parser.add_argument("--ids", type=Path, default=None, help="Required for subset runs; omit for the full 4,800-event run")
    parser.add_argument("--out-dir", type=Path, default=None)
    parser.add_argument("--scope-name", default=None)
    parser.add_argument("--allow-missing", action="store_true")
    args = parser.parse_args()

    events_path = args.events.resolve()
    labels_path = args.labels.resolve()
    outputs_path = args.llm_outputs.resolve()
    out_dir = (args.out_dir or (outputs_path.parent / "evaluation")).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    event_rows = list(iter_jsonl(events_path))
    label_rows = load_csv(labels_path)
    events = {str(r["event_id"]): r for r in event_rows}
    labels = {str(r["event_id"]): r for r in label_rows}
    if set(events) != set(labels):
        raise SystemExit("Public event and private label ID sets differ")

    id_filter = read_id_file(args.ids.resolve() if args.ids else None)
    selected_ids = sorted(id_filter if id_filter is not None else set(events))
    scope = args.scope_name or ("full_4800" if len(selected_ids) == 4800 else f"subset_{len(selected_ids)}")

    outputs = load_latest_outputs(outputs_path)
    missing = [event_id for event_id in selected_ids if event_id not in outputs]
    # Every provider response record is terminal, including refusal, safety block,
    # truncation, and schema parse failure. These outcomes are retained rather than
    # regenerated; only a genuinely missing record blocks the evaluation.
    if missing and not args.allow_missing:
        raise SystemExit(
            f"Evaluation requires one terminal response record for every selected event; "
            f"missing={len(missing)} (e.g. {missing[:10]}). "
            "Rerun the identical inference command to resume transport/server failures."
        )

    manifest_path = outputs_path.parent / "run_manifest.json"
    manifest = load_json(manifest_path) if manifest_path.exists() else {}
    run_id = str(manifest.get("run_id") or next((r.get("run_id") for r in outputs.values()), "unknown_run"))
    provider = str(manifest.get("provider") or next((r.get("provider") for r in outputs.values()), "unknown_provider"))
    model = str(manifest.get("model_requested") or next((r.get("model_requested") for r in outputs.values()), "unknown_model"))
    copied_static_paper_tables = copy_static_paper_tables(out_dir)
    api_settings_rows = export_api_settings_table(out_dir / "table_4f_api_decoding_settings.csv", manifest, run_id, model)

    mapping = load_mapping()
    classes = list(mapping["techniques"].keys())
    engine = SanityRuleEngine()

    method_rows: list[dict[str, Any]] = []
    base_by_event: dict[str, dict[str, Any]] = {}
    validator_error_counts: Counter[str] = Counter()
    validator_warning_counts: Counter[str] = Counter()
    output_status_counts: Counter[str] = Counter()

    for event_id in selected_ids:
        event = events[event_id]
        label = labels[event_id]
        output_record = outputs.get(event_id)
        status = str(output_record.get("status", "missing")) if output_record else "missing"
        output_status_counts[status] += 1
        parsed = output_record.get("parsed") if output_record else None
        validator_result = validate_output(parsed, event, mapping)
        validator_error_counts.update(validator_result.hard_errors)
        validator_warning_counts.update(validator_result.warnings)
        rule_result = engine.evaluate(event)
        evidence_result = strict_evidence_match(event, validator_result.normalized or normalize_output(parsed))
        llm_intrusion, llm_top, llm_techniques, _ = raw_llm_prediction(parsed)
        technique_agreement = llm_top in rule_result.matched_techniques if rule_result.matched else False

        base = {
            "event_id": event_id,
            "truth_intrusion": int(label["intrusion"]),
            "truth_technique": label["primary_technique"],
            "truth_tactic": label["primary_tactic"],
            "truth_candidate_techniques": parse_json_list(label["candidate_techniques_json"]),
            "log_source": label["log_source"],
            "source_subtype": label["source_subtype"],
            "obfuscation_level": label["obfuscation_level"],
            "template_split": label["template_split"],
            "is_ambiguous": bool_from_csv(label["is_ambiguous"]),
            "benign_subtype": label["benign_subtype"],
            "template_id": label["template_id"],
            "output_status": status,
            "llm_intrusion": llm_intrusion,
            "llm_top_technique": llm_top,
            "llm_techniques": llm_techniques,
            "validator_valid": validator_result.valid,
            "validator_errors": validator_result.hard_errors,
            "validator_warnings": validator_result.warnings,
            "sanity_matched": rule_result.matched,
            "sanity_technique": rule_result.technique,
            "sanity_rule_ids": rule_result.matched_rule_ids,
            "sanity_matched_techniques": rule_result.matched_techniques,
            "technique_agreement": technique_agreement,
            "evidence_exact_all": evidence_result.exact_all,
            "evidence_exact_any": evidence_result.exact_any,
            "evidence_normalized_all": evidence_result.normalized_all,
        }

        full_pred = None
        for method in METHODS:
            pred = method_prediction(method, event, output_record, validator_result, rule_result, evidence_result)
            row = {
                **base,
                "method": method,
                "pred_intrusion": pred["pred_intrusion"],
                "pred_technique": pred["pred_technique"],
                "pred_techniques": pred["pred_techniques"],
                "pred_tactics": pred["pred_tactics"],
            }
            method_rows.append(row)
            if method == "Full Pipeline":
                full_pred = pred
        assert full_pred is not None
        base["full_pred_intrusion"] = full_pred["pred_intrusion"]
        base_by_event[event_id] = base

    # Flatten method-level diagnostics for a reproducible event audit trail.
    prediction_rows: list[dict[str, Any]] = []
    for r in method_rows:
        prediction_rows.append({
            "Event_ID": r["event_id"], "Method": r["method"],
            "Truth_intrusion": r["truth_intrusion"], "Truth_technique": r["truth_technique"],
            "Truth_candidates": json.dumps(r["truth_candidate_techniques"]),
            "Pred_intrusion": r["pred_intrusion"], "Pred_technique": r["pred_technique"],
            "Pred_techniques": json.dumps(r["pred_techniques"]),
            "Log_source": r["log_source"], "Source_subtype": r["source_subtype"],
            "Obfuscation": r["obfuscation_level"], "Template_split": r["template_split"],
            "Is_ambiguous": int(r["is_ambiguous"]), "Benign_subtype": r["benign_subtype"],
            "Output_status": r["output_status"], "Validator_valid": int(r["validator_valid"]),
            "Validator_errors": "|".join(r["validator_errors"]),
            "Validator_warnings": "|".join(r["validator_warnings"]),
            "Sanity_matched": int(r["sanity_matched"]),
            "Sanity_technique": r["sanity_technique"],
            "Sanity_rule_ids": "|".join(r["sanity_rule_ids"]),
            "Technique_agreement": int(r["technique_agreement"]),
            "Evidence_exact_all": int(r["evidence_exact_all"]),
            "Evidence_normalized_all": int(r["evidence_normalized_all"]),
        })
    write_csv(out_dir / "method_predictions.csv", prediction_rows)

    # Table 1: Overall performance.
    overall_rows: list[dict[str, Any]] = []
    confusion_rows: list[dict[str, Any]] = []
    per_tech_rows: list[dict[str, Any]] = []
    long_rows: list[dict[str, Any]] = []
    for setting in api_settings_rows:
        add_long_rows(
            long_rows, table_id="4f", title="Actual API and decoding settings", model=model,
            run_id=run_id, scope=scope, dimension_1=str(setting["Setting"]),
            values={"Value": setting["Value"]}, notes=str(setting["Source"]),
        )
    for method in METHODS:
        rows = [r for r in method_rows if r["method"] == method]
        bm = binary_metrics(rows)
        attack_only = [r for r in rows if int(r["truth_intrusion"]) == 1]
        end_to_end_f1 = macro_f1(rows, classes)
        attack_mapping_f1 = macro_f1(attack_only, classes)
        overall = {
            "Method": method,
            "Events": len(rows),
            "Precision": format_float(float(bm["Precision"])),
            "Recall": format_float(float(bm["Recall"])),
            "Binary_F1": format_float(float(bm["F1"])),
            "Specificity": format_float(float(bm["Specificity"])),
            "Accuracy": format_float(float(bm["Accuracy"])),
            "ATTACK_F1_macro_end_to_end": format_float(end_to_end_f1),
            "ATTACK_F1_macro_attack_only": format_float(attack_mapping_f1),
            "Candidate_Hit_at_1": format_float(candidate_hit(rows, 1)),
            "Candidate_Hit_at_2": format_float(candidate_hit(rows, 2)),
        }
        overall_rows.append(overall)
        confusion_rows.append({"Method": method, **{k: bm[k] for k in ("TP", "FP", "TN", "FN")}})
        add_long_rows(
            long_rows, table_id="1", title="Overall performance comparison", model=model, run_id=run_id,
            scope=scope, method=method, n=len(rows),
            values={k: v for k, v in overall.items() if k not in {"Method", "Events"}},
            notes="T0000 excluded from ATT&CK macro-F1 class average; zero division is set to 0.",
        )
        add_long_rows(
            long_rows, table_id="2", title="Binary confusion matrix", model=model, run_id=run_id,
            scope=scope, method=method, n=len(rows), values={k: bm[k] for k in ("TP", "FP", "TN", "FN")},
        )
        for evaluation_population, population_rows in [("all_events_end_to_end", rows), ("attack_only_mapping", attack_only)]:
            for pc in per_class_metrics(population_rows, classes):
                per_tech_rows.append({
                    "Evaluation_population": evaluation_population,
                    "Method": method,
                    "Technique": pc["Technique"],
                    "Support": pc["Support"],
                    "TP": pc["TP"], "FP": pc["FP"], "FN": pc["FN"],
                    "Precision": format_float(float(pc["Precision"])),
                    "Recall": format_float(float(pc["Recall"])),
                    "F1": format_float(float(pc["F1"])),
                })
                add_long_rows(
                    long_rows, table_id="5a", title="Per-Technique precision, recall, F1, and support",
                    model=model, run_id=run_id, scope=scope, method=method,
                    dimension_1=evaluation_population, dimension_2=pc["Technique"], n=pc["Support"],
                    values={"Precision": format_float(float(pc["Precision"])), "Recall": format_float(float(pc["Recall"])), "F1": format_float(float(pc["F1"])), "TP": pc["TP"], "FP": pc["FP"], "FN": pc["FN"]},
                )

    write_csv(out_dir / "table_1_overall_metrics.csv", overall_rows)
    write_csv(out_dir / "table_2_confusion_matrix.csv", confusion_rows)
    write_csv(out_dir / "table_6_per_technique_metrics.csv", per_tech_rows)
    # Paper-aligned alias retained alongside the sequential legacy filename.
    write_csv(out_dir / "table_5a_per_technique_metrics.csv", per_tech_rows)

    # Table 3: Obfuscation performance, attack events only.
    obf_rows: list[dict[str, Any]] = []
    for obf in ["None", "Easy", "Medium", "Hard"]:
        for method in ATTACK_METHODS_FOR_OBF:
            rows = [
                r for r in method_rows
                if r["method"] == method and int(r["truth_intrusion"]) == 1 and r["obfuscation_level"] == obf
            ]
            c = binary_confusion(rows)
            recall = safe_div(c["TP"], c["TP"] + c["FN"])
            tech_f1 = macro_f1(rows, classes)
            row = {
                "Obfuscation": obf, "Method": method, "N_attack": len(rows),
                "TP": c["TP"], "FN": c["FN"], "Recall": format_float(recall),
                "ATTACK_F1_macro_attack_only": format_float(tech_f1),
            }
            obf_rows.append(row)
            add_long_rows(
                long_rows, table_id="3", title="Performance by obfuscation level", model=model,
                run_id=run_id, scope=scope, method=method, dimension_1=obf, n=len(rows),
                values={"TP": c["TP"], "FN": c["FN"], "Recall": format_float(recall), "ATTACK_F1_macro_attack_only": format_float(tech_f1)},
                notes="Attack events only; benign events are excluded from this stratified recall analysis.",
            )
    write_csv(out_dir / "table_3_obfuscation_metrics.csv", obf_rows)

    # Tables 4 and 5 are dataset distributions. Recompute for the selected scope.
    selected_labels = [labels[event_id] for event_id in selected_ids]
    attack_labels = [r for r in selected_labels if int(r["intrusion"]) == 1]
    label_dist_rows: list[dict[str, Any]] = []
    for technique in classes:
        info = mapping["techniques"][technique]
        rows = [r for r in attack_labels if r["primary_technique"] == technique]
        src = Counter(r["log_source"] for r in rows)
        row = {
            "Technique_ID": technique,
            "Technique_name": info["name"],
            "Primary_tactic": info["tactics"][0],
            "Attack_support": len(rows),
            "WAF": src.get("WAF", 0), "EDR": src.get("EDR", 0), "Proxy": src.get("Proxy", 0),
            "Rare_support_lt_20": "Yes" if len(rows) < 20 else "No",
            "ATTACK_version": mapping["attack_version"],
        }
        label_dist_rows.append(row)
        add_long_rows(
            long_rows, table_id="4c", title="Technique and tactic label distribution", model=model,
            run_id=run_id, scope=scope, dimension_1=technique, n=len(rows),
            values={"Attack_support": len(rows), "WAF": src.get("WAF", 0), "EDR": src.get("EDR", 0), "Proxy": src.get("Proxy", 0)},
            notes=f"Rare class threshold is support<20; ATT&CK v{mapping['attack_version']}.",
        )
    write_csv(out_dir / "table_4_label_distribution.csv", label_dist_rows)
    write_csv(out_dir / "table_4c_technique_tactic_label_distribution.csv", label_dist_rows)

    cross_rows: list[dict[str, Any]] = []
    groups: list[tuple[str, list[dict[str, Any]]]] = []
    for obf in ["None", "Easy", "Medium", "Hard"]:
        groups.append((obf, [r for r in attack_labels if r["obfuscation_level"] == obf]))
    for subtype in ["near_miss", "routine"]:
        groups.append((f"benign_{subtype}", [r for r in selected_labels if int(r["intrusion"]) == 0 and r["benign_subtype"] == subtype]))
    for group, rows in groups:
        src = Counter(r["log_source"] for r in rows)
        tech = Counter(r["primary_technique"] for r in rows)
        tactic = Counter(r["primary_tactic"] for r in rows)
        attack_count = sum(int(r["intrusion"]) == 1 for r in rows)
        benign_count = len(rows) - attack_count
        row = {
            "Group": group,
            "WAF": src.get("WAF", 0), "EDR": src.get("EDR", 0), "Proxy": src.get("Proxy", 0),
            **{technique: tech.get(technique, 0) for technique in classes},
            "TA0001": tactic.get("TA0001", 0), "TA0002": tactic.get("TA0002", 0), "TA0011": tactic.get("TA0011", 0),
            "Attack": attack_count, "Benign": benign_count,
        }
        cross_rows.append(row)
        add_long_rows(
            long_rows, table_id="4d", title="Cross-distribution of source, tactic, technique, and obfuscation",
            model=model, run_id=run_id, scope=scope, dimension_1=group, n=len(rows),
            values={k: v for k, v in row.items() if k != "Group"},
        )
    write_csv(out_dir / "table_5_cross_distribution.csv", cross_rows)
    write_csv(out_dir / "table_4d_log_source_tactic_obfuscation_cross_distribution.csv", cross_rows)

    # Paper Table 5b: attack-only composition used to interpret obfuscation performance.
    composition_rows: list[dict[str, Any]] = []
    for row in cross_rows:
        if row["Group"] not in {"None", "Easy", "Medium", "Hard"}:
            continue
        total = int(row["Attack"])
        composition_rows.append({
            "Obfuscation": row["Group"],
            "N_attack": total,
            "WAF_count": row["WAF"], "WAF_share": format_float(safe_div(int(row["WAF"]), total)),
            "EDR_count": row["EDR"], "EDR_share": format_float(safe_div(int(row["EDR"]), total)),
            "Proxy_count": row["Proxy"], "Proxy_share": format_float(safe_div(int(row["Proxy"]), total)),
            "T1059": row["T1059"], "T1190": row["T1190"], "T1047": row["T1047"], "T1071": row["T1071"],
            "TA0001": row["TA0001"], "TA0002": row["TA0002"], "TA0011": row["TA0011"],
        })
    write_csv(out_dir / "table_5b_obfuscation_label_source_distribution.csv", composition_rows)
    for row in composition_rows:
        add_long_rows(
            long_rows, table_id="5b", title="Obfuscation-level source and label composition",
            model=model, run_id=run_id, scope=scope, dimension_1=row["Obfuscation"],
            n=row["N_attack"], values={k: v for k, v in row.items() if k not in {"Obfuscation", "N_attack"}},
            notes="Attack events only; use with Table 3 to distinguish model behavior from sample composition.",
        )

    # Full Pipeline: mutually exclusive false-negative stage attribution.
    stage_counts: Counter[str] = Counter()
    stage_event_rows: list[dict[str, Any]] = []
    for event_id, base in base_by_event.items():
        stage = full_pipeline_failure_stage(base)
        if stage:
            stage_counts[stage] += 1
            stage_event_rows.append({
                "Event_ID": event_id, "Failure_stage": stage,
                "Truth_technique": base["truth_technique"], "Log_source": base["log_source"],
                "Obfuscation": base["obfuscation_level"], "Template_split": base["template_split"],
                "Is_ambiguous": int(base["is_ambiguous"]),
            })
    stage_order = [
        "LLM intrusion miss/refusal", "Validator rejection", "Sanity-Check rejection",
        "Technique disagreement", "Strict evidence mismatch", "Other final-decision FN",
    ]
    full_rows = [r for r in method_rows if r["method"] == "Full Pipeline"]
    full_fn = binary_confusion(full_rows)["FN"]
    stage_summary: list[dict[str, Any]] = []
    for stage in stage_order:
        count = stage_counts.get(stage, 0)
        if count == 0 and stage == "Other final-decision FN":
            continue
        row = {"Failure_stage": stage, "Count": count, "Share_of_Full_FN": format_float(safe_div(count, full_fn))}
        stage_summary.append(row)
        add_long_rows(
            long_rows, table_id="4-error", title="Mutually exclusive Full Pipeline false-negative stages",
            model=model, run_id=run_id, scope=scope, dimension_1=stage, n=full_fn,
            values={"Count": count, "Share_of_Full_FN": row["Share_of_Full_FN"]},
            notes="Stages are assigned sequentially and are mutually exclusive; counts must sum to Full Pipeline FN.",
        )
    if sum(stage_counts.values()) != full_fn:
        raise AssertionError(f"Full Pipeline FN attribution mismatch: stages={sum(stage_counts.values())}, FN={full_fn}")
    write_csv(out_dir / "table_7_full_pipeline_stage_errors.csv", stage_summary)
    write_csv(out_dir / "table_4_full_pipeline_error_types.csv", stage_summary)
    write_csv(
        out_dir / "full_pipeline_stage_error_events.csv",
        stage_event_rows,
        ["Event_ID", "Failure_stage", "Truth_technique", "Log_source", "Obfuscation", "Template_split", "Is_ambiguous"],
    )

    # Non-exclusive condition analysis for reviewer-requested unseen/hard/ambiguous interpretation.
    condition_rows: list[dict[str, Any]] = []
    attack_bases = [b for b in base_by_event.values() if int(b["truth_intrusion"]) == 1]
    condition_defs = {
        "seen_template": lambda b: b["template_split"] == "seen",
        "unseen_template": lambda b: b["template_split"] == "unseen",
        "hard_obfuscation": lambda b: b["obfuscation_level"] == "Hard",
        "ambiguous_candidate": lambda b: bool(b["is_ambiguous"]),
    }
    for name, predicate in condition_defs.items():
        members = [b for b in attack_bases if predicate(b)]
        fn = sum(int(b["full_pred_intrusion"]) == 0 for b in members)
        condition_rows.append({"Condition": name, "Attack_events": len(members), "Full_Pipeline_FN": fn, "FN_rate": format_float(safe_div(fn, len(members)))})
    write_csv(out_dir / "full_pipeline_fn_by_condition_nonexclusive.csv", condition_rows)

    # Rule list and coverage.
    rule_coverage_rows = export_rule_coverage(out_dir / "sanity_rule_coverage.csv", events, labels, engine, selected_ids)
    rule_set_summary: list[dict[str, Any]] = []
    for source in ["WAF", "EDR", "Proxy", "ALL"]:
        rules = [r for r in rule_coverage_rows if source == "ALL" or r["Log_source"] == source]
        rule_set_summary.append({
            "Log_source": source,
            "Rule_count": len(rules),
            "Total_matches": sum(int(r["Total_matches"]) for r in rules),
            "Attack_matches": sum(int(r["Attack_matches"]) for r in rules),
            "Benign_matches": sum(int(r["Benign_matches"]) for r in rules),
        })
    write_csv(out_dir / "sanity_rule_set_summary.csv", rule_set_summary)

    # Validator and evidence diagnostics. Evidence matching is meaningful only when the LLM predicts attack.
    llm_positive_bases = [b for b in base_by_event.values() if int(b["llm_intrusion"]) == 1]
    exact_positive = sum(bool(b["evidence_exact_all"]) for b in llm_positive_bases)
    normalized_positive = sum(bool(b["evidence_normalized_all"]) for b in llm_positive_bases)
    validator_valid_count = sum(bool(b["validator_valid"]) for b in base_by_event.values())
    diagnostic_rows = [
        {"Diagnostic": "Selected events", "Count": len(selected_ids), "Denominator": len(selected_ids), "Rate": "1.0000"},
    ]
    status_labels = {
        "success": "Successful outputs",
        "refusal": "Refusals",
        "safety_block": "Safety-blocked outputs",
        "missing": "Missing outputs",
        "incomplete": "Incomplete responses",
        "parse_error": "Structured-output parse errors",
        "failed_response": "Failed API responses",
    }
    for status in ["success", "refusal", "safety_block", "missing", "incomplete", "parse_error", "failed_response"]:
        count = output_status_counts.get(status, 0)
        diagnostic_rows.append({
            "Diagnostic": status_labels[status],
            "Count": count,
            "Denominator": len(selected_ids),
            "Rate": format_float(safe_div(count, len(selected_ids))),
        })
    diagnostic_rows.extend([
        {"Diagnostic": "Validator valid", "Count": validator_valid_count, "Denominator": len(selected_ids), "Rate": format_float(safe_div(validator_valid_count, len(selected_ids)))},
        {"Diagnostic": "LLM-positive outputs", "Count": len(llm_positive_bases), "Denominator": len(selected_ids), "Rate": format_float(safe_div(len(llm_positive_bases), len(selected_ids)))},
        {"Diagnostic": "Exact evidence all among LLM-positive outputs", "Count": exact_positive, "Denominator": len(llm_positive_bases), "Rate": format_float(safe_div(exact_positive, len(llm_positive_bases)))},
        {"Diagnostic": "Normalized evidence all among LLM-positive outputs (diagnostic only)", "Count": normalized_positive, "Denominator": len(llm_positive_bases), "Rate": format_float(safe_div(normalized_positive, len(llm_positive_bases)))},
    ])
    write_csv(out_dir / "output_validator_evidence_summary.csv", diagnostic_rows)
    validator_issue_rows = (
        [{"Issue_type": "hard_error", "Issue": k, "Count": v} for k, v in validator_error_counts.most_common()]
        + [{"Issue_type": "warning", "Issue": k, "Count": v} for k, v in validator_warning_counts.most_common()]
    )
    if validator_issue_rows:
        write_csv(out_dir / "validator_issue_counts.csv", validator_issue_rows)
    else:
        write_csv(out_dir / "validator_issue_counts.csv", [], ["Issue_type", "Issue", "Count"])

    # Benign near-miss false-positive analysis.
    benign_fp_rows: list[dict[str, Any]] = []
    for subtype in ["near_miss", "routine"]:
        for method in METHODS:
            rows = [r for r in method_rows if r["method"] == method and int(r["truth_intrusion"]) == 0 and r["benign_subtype"] == subtype]
            fp = sum(int(r["pred_intrusion"]) == 1 for r in rows)
            benign_fp_rows.append({"Benign_subtype": subtype, "Method": method, "N_benign": len(rows), "False_positives": fp, "FPR": format_float(safe_div(fp, len(rows)))})
    write_csv(out_dir / "benign_subtype_false_positive_metrics.csv", benign_fp_rows)

    # Supplementary condition performance and ambiguous-candidate scoring.
    condition_metric_rows: list[dict[str, Any]] = []
    condition_filters = {
        "seen_template": lambda r: r["template_split"] == "seen",
        "unseen_template": lambda r: r["template_split"] == "unseen",
        "hard_obfuscation": lambda r: r["obfuscation_level"] == "Hard",
        "ambiguous_candidate": lambda r: bool(r["is_ambiguous"]),
        "non_ambiguous_attack": lambda r: not bool(r["is_ambiguous"]),
    }
    for condition, predicate in condition_filters.items():
        for method in METHODS:
            rows = [
                r for r in method_rows
                if r["method"] == method and int(r["truth_intrusion"]) == 1 and predicate(r)
            ]
            c = binary_confusion(rows)
            condition_metric_rows.append({
                "Condition": condition,
                "Method": method,
                "N_attack": len(rows),
                "TP": c["TP"],
                "FN": c["FN"],
                "Recall": format_float(safe_div(c["TP"], c["TP"] + c["FN"])),
                "ATTACK_F1_macro_attack_only": format_float(macro_f1(rows, classes)),
            })
    write_csv(out_dir / "condition_performance_metrics.csv", condition_metric_rows)

    ambiguous_metric_rows: list[dict[str, Any]] = []
    for method in METHODS:
        rows = [
            r for r in method_rows
            if r["method"] == method and int(r["truth_intrusion"]) == 1 and bool(r["is_ambiguous"])
        ]
        primary_hits = sum(int(r["pred_intrusion"]) == 1 and r["pred_technique"] == r["truth_technique"] for r in rows)
        candidate_hits_1 = sum(
            int(r["pred_intrusion"]) == 1 and any(p in set(r["truth_candidate_techniques"]) for p in r["pred_techniques"][:1])
            for r in rows
        )
        candidate_hits_2 = sum(
            int(r["pred_intrusion"]) == 1 and any(p in set(r["truth_candidate_techniques"]) for p in r["pred_techniques"][:2])
            for r in rows
        )
        ambiguous_metric_rows.append({
            "Method": method,
            "N_ambiguous_attack": len(rows),
            "Primary_Top1_accuracy": format_float(safe_div(primary_hits, len(rows))),
            "Candidate_Hit_at_1": format_float(safe_div(candidate_hits_1, len(rows))),
            "Candidate_Hit_at_2": format_float(safe_div(candidate_hits_2, len(rows))),
        })
    write_csv(out_dir / "ambiguous_candidate_metrics.csv", ambiguous_metric_rows)

    # Consolidated long-form result file to upload back for manuscript updating.
    write_csv(out_dir / "final_results.csv", long_rows)

    # Values explicitly used to update the abstract and conclusion.
    by_method = {r["Method"]: r for r in overall_rows}
    confusion_by_method = {r["Method"]: r for r in confusion_rows}
    abstract_values = [
        {"Key": "run_id", "Value": run_id},
        {"Key": "model", "Value": model},
        {"Key": "scope", "Value": scope},
        {"Key": "event_count", "Value": len(selected_ids)},
        {"Key": "rule_only_binary_f1", "Value": by_method["Rule-only"]["Binary_F1"]},
        {"Key": "llm_only_binary_f1", "Value": by_method["LLM-only"]["Binary_F1"]},
        {"Key": "rule_only_attack_f1_macro", "Value": by_method["Rule-only"]["ATTACK_F1_macro_end_to_end"]},
        {"Key": "llm_only_attack_f1_macro", "Value": by_method["LLM-only"]["ATTACK_F1_macro_end_to_end"]},
        {"Key": "llm_only_precision", "Value": by_method["LLM-only"]["Precision"]},
        {"Key": "llm_only_recall", "Value": by_method["LLM-only"]["Recall"]},
        {"Key": "llm_sanity_precision", "Value": by_method["LLM+Sanity-Check"]["Precision"]},
        {"Key": "llm_sanity_recall", "Value": by_method["LLM+Sanity-Check"]["Recall"]},
        {"Key": "llm_sanity_fp", "Value": confusion_by_method["LLM+Sanity-Check"]["FP"]},
        {"Key": "llm_only_fp", "Value": confusion_by_method["LLM-only"]["FP"]},
        {"Key": "full_pipeline_precision", "Value": by_method["Full Pipeline"]["Precision"]},
        {"Key": "full_pipeline_recall", "Value": by_method["Full Pipeline"]["Recall"]},
        {"Key": "full_pipeline_binary_f1", "Value": by_method["Full Pipeline"]["Binary_F1"]},
        {"Key": "full_pipeline_fp", "Value": confusion_by_method["Full Pipeline"]["FP"]},
        {"Key": "full_pipeline_fn", "Value": confusion_by_method["Full Pipeline"]["FN"]},
        {"Key": "largest_full_pipeline_failure_stage", "Value": stage_summary[0]["Failure_stage"] if stage_summary else "NA"},
        {"Key": "largest_full_pipeline_failure_count", "Value": stage_summary[0]["Count"] if stage_summary else 0},
    ]
    # Sort stage summary before selecting the largest cause.
    if stage_summary:
        largest = max(stage_summary, key=lambda r: int(r["Count"]))
        abstract_values[-2]["Value"] = largest["Failure_stage"]
        abstract_values[-1]["Value"] = largest["Count"]
    write_csv(out_dir / "abstract_conclusion_update_values.csv", abstract_values)

    evaluation_manifest = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "run_id": run_id,
        "provider": provider,
        "model": model,
        "api": manifest.get("api", ""),
        "scope": scope,
        "event_count": len(selected_ids),
        "input_hashes": {
            "events_public": sha256_file(events_path),
            "labels_private": sha256_file(labels_path),
            "llm_outputs": sha256_file(outputs_path),
        },
        "attack_classes": classes,
        "macro_f1_policy": "Class-wise F1 arithmetic mean over ATT&CK classes with support>0; T0000 excluded; zero division=0.",
        "ambiguous_policy": "Primary macro-F1 uses exact Top-1 primary label. Candidate Hit@1/2 are reported separately using candidate_techniques_json.",
        "subtechnique_policy": mapping.get("dataset_note"),
        "full_pipeline_fn_attribution_check": {"sum_stage_counts": sum(stage_counts.values()), "full_pipeline_fn": full_fn},
        "copied_static_paper_tables": copied_static_paper_tables,
        "paper_aligned_dynamic_files": [
            "table_1_overall_metrics.csv",
            "table_2_confusion_matrix.csv",
            "table_3_obfuscation_metrics.csv",
            "table_4c_technique_tactic_label_distribution.csv",
            "table_4d_log_source_tactic_obfuscation_cross_distribution.csv",
            "table_4f_api_decoding_settings.csv",
            "table_5a_per_technique_metrics.csv",
            "table_5b_obfuscation_label_source_distribution.csv",
            "table_4_full_pipeline_error_types.csv",
        ],
        "files": sorted(p.name for p in out_dir.iterdir() if p.is_file()),
    }
    write_json(out_dir / "evaluation_manifest.json", evaluation_manifest)

    print(f"Evaluation complete: {out_dir}")
    print(f"Upload this consolidated file after the run: {out_dir / 'final_results.csv'}")
    print(f"For abstract/conclusion values: {out_dir / 'abstract_conclusion_update_values.csv'}")


if __name__ == "__main__":
    main()
