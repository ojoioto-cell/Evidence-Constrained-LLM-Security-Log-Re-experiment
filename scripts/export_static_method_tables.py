#!/usr/bin/env python3
"""Export paper-ready static method, data-description, and policy tables.

The files produced here do not contain API-derived performance values. They
capture the prompt/output schema, Validator, Sanity-Check, dataset construction,
evaluation policy, and manuscript table mapping. Dynamic result tables are
created by ``evaluate_pipeline.py`` after a real API run.
"""
from __future__ import annotations

import argparse
import json
import shutil
from collections import Counter
from pathlib import Path
from typing import Any, Callable

from common import (
    PACKAGE_ROOT,
    bool_from_csv,
    iter_jsonl,
    load_csv,
    load_json,
    package_version,
    sha256_file,
    write_csv,
    write_json,
)
from schemas import SecurityLogAnalysis


def copy_csv(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)


def first_matching(
    labels: list[dict[str, str]],
    events: dict[str, dict[str, Any]],
    predicate: Callable[[dict[str, str]], bool],
) -> tuple[dict[str, str], dict[str, Any]]:
    candidates = sorted((row for row in labels if predicate(row)), key=lambda row: row["event_id"])
    if not candidates:
        raise ValueError("No example row matches a static table condition")
    label = candidates[0]
    return label, events[label["event_id"]]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=PACKAGE_ROOT / "data")
    args = parser.parse_args()
    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    mapping = load_json(PACKAGE_ROOT / "config" / "attack_mapping_v19_1.json")
    sanity = load_json(PACKAGE_ROOT / "config" / "sanity_rules.json")
    validator = load_json(PACKAGE_ROOT / "config" / "validator_policy.json")
    labels = load_csv(PACKAGE_ROOT / "data" / "labels_private.csv")
    events = {str(row["event_id"]): row for row in iter_jsonl(PACKAGE_ROOT / "data" / "events_public.jsonl")}

    # Table 3c: complete Sanity-Check rule catalog.
    rule_rows: list[dict[str, Any]] = []
    for rule in sanity["rules"]:
        rule_rows.append({
            "Rule_ID": rule["rule_id"],
            "Log_source": rule["log_source"],
            "Technique": rule["technique"],
            "Tactic": rule["tactic"],
            "Priority": rule["priority"],
            "Regex_pattern": rule["pattern"],
            "Description": rule["description"],
            "Matching_policy": sanity["matching_policy"],
        })
    sanity_base = out_dir / "sanity_rule_catalog.csv"
    write_csv(sanity_base, rule_rows)

    # Table 3b: structural and ATT&CK Validator rules plus the separate strict evidence gate.
    validator_rows = [
        {
            "Rule_order": index,
            "Rule_ID": rule,
            "Severity": "hard_error",
            "Action": "LLM+Validator and Full Pipeline convert the event to a negative decision",
            "Evidence_gate": "No",
        }
        for index, rule in enumerate(validator["hard_errors"], start=1)
    ]
    validator_rows.append({
        "Rule_order": len(validator_rows) + 1,
        "Rule_ID": "exact_evidence_substring_match",
        "Severity": "separate_strict_gate",
        "Action": "Applied only in the Full Pipeline strict variant",
        "Evidence_gate": "Yes",
    })
    validator_base = out_dir / "validator_rule_catalog.csv"
    write_csv(validator_base, validator_rows)

    # Table 3a: structured output schema.
    schema = SecurityLogAnalysis.model_json_schema()
    required = set(schema.get("required", []))
    schema_rows: list[dict[str, Any]] = []
    for name, prop in schema.get("properties", {}).items():
        schema_rows.append({
            "Field": name,
            "Required": "Yes" if name in required else "No",
            "JSON_schema": json.dumps(prop, ensure_ascii=False, sort_keys=True),
            "Evaluation_use": {
                "event_id": "Input/output identity validation",
                "intrusion": "Binary detection",
                "technique": "Top-1 macro-F1 and supplementary candidate hit",
                "tactic": "Technique–Tactic consistency validation",
                "evidence": "Exact-substring strict-gate evaluation",
                "confidence": "Stored as an uncalibrated auxiliary signal only",
            }.get(name, ""),
        })
    schema_base = out_dir / "structured_output_schema.csv"
    write_csv(schema_base, schema_rows)

    # Method configuration table used to distinguish the five experimental settings.
    method_rows = [
        {
            "Method": "Rule-only",
            "LLM": "No",
            "Validator": "No",
            "Sanity_Check": "Rule decision itself",
            "Technique_agreement": "No",
            "Strict_evidence_match": "No",
            "Decision": "Positive when any source-specific rule matches; top-priority matched rule supplies Technique",
            "Interpretation": "Transparent rule baseline",
        },
        {
            "Method": "LLM-only",
            "LLM": "Yes",
            "Validator": "No",
            "Sanity_Check": "No",
            "Technique_agreement": "No",
            "Strict_evidence_match": "No",
            "Decision": "Use the model's structured intrusion and ranked Technique output",
            "Interpretation": "Contextual model baseline",
        },
        {
            "Method": "LLM+Validator",
            "LLM": "Yes",
            "Validator": "Hard gate",
            "Sanity_Check": "No",
            "Technique_agreement": "No",
            "Strict_evidence_match": "No",
            "Decision": "Positive only when LLM predicts attack and structural/ATT&CK validation succeeds",
            "Interpretation": "Schema and taxonomy safety variant",
        },
        {
            "Method": "LLM+Sanity-Check",
            "LLM": "Yes",
            "Validator": "No",
            "Sanity_Check": "Hard gate",
            "Technique_agreement": "No",
            "Strict_evidence_match": "No",
            "Decision": "Positive only when LLM predicts attack and at least one source-specific rule matches",
            "Interpretation": "Rule-filtered high-precision variant",
        },
        {
            "Method": "Full Pipeline",
            "LLM": "Yes",
            "Validator": "Hard gate",
            "Sanity_Check": "Hard gate",
            "Technique_agreement": "Hard gate",
            "Strict_evidence_match": "Hard gate",
            "Decision": "Positive only when all strict gates pass",
            "Interpretation": "Strict diagnostic variant, not presumed to be the recommended production architecture",
        },
    ]
    write_csv(out_dir / "method_configuration_table.csv", method_rows)

    # ATT&CK mapping table.
    mapping_rows: list[dict[str, Any]] = []
    for technique_id, info in mapping["techniques"].items():
        mapping_rows.append({
            "ATTACK_version": mapping["attack_version"],
            "Technique_ID": technique_id,
            "Technique_name": info["name"],
            "Allowed_tactics": "|".join(info["tactics"]),
            "Tactic_names": "|".join(info["tactic_names"]),
            "Is_subtechnique": info["is_subtechnique"],
            "Deprecated": info["deprecated"],
            "Revoked": info["revoked"],
        })
    write_csv(out_dir / "attack_mapping_table.csv", mapping_rows)

    # Table 4a: source distribution and synthetic origin.
    table_4a_rows: list[dict[str, Any]] = []
    for source in ["WAF", "EDR", "Proxy"]:
        source_rows = [row for row in labels if row["log_source"] == source]
        attack_count = sum(row["intrusion"] == "1" for row in source_rows)
        near_miss_count = sum(row["intrusion"] == "0" and row["benign_subtype"] == "near_miss" for row in source_rows)
        routine_count = sum(row["intrusion"] == "0" and row["benign_subtype"] == "routine" for row in source_rows)
        table_4a_rows.append({
            "Log_source": source,
            "Source_subtypes": "|".join(sorted({row["source_subtype"] for row in source_rows})),
            "Attack_events": attack_count,
            "Benign_near_miss": near_miss_count,
            "Benign_routine": routine_count,
            "Benign_total": near_miss_count + routine_count,
            "Total_events": len(source_rows),
            "Origin": "Deterministic synthetic/template-based generation; no operational SOC log is included",
        })
    write_csv(out_dir / "table_4a_log_source_distribution.csv", table_4a_rows)

    # Table 4b: generation criteria and concrete examples for reviewer-requested conditions.
    condition_specs: list[tuple[str, str, str, Callable[[dict[str, str]], bool], str]] = [
        (
            "seen_template",
            "attack",
            "template_split (exclusive within attack set)",
            lambda row: row["intrusion"] == "1" and row["template_split"] == "seen",
            "Uses held-in expression families represented in the source-specific rule design; individual messages remain unique.",
        ),
        (
            "unseen_template",
            "attack",
            "template_split (exclusive within attack set)",
            lambda row: row["intrusion"] == "1" and row["template_split"] == "unseen",
            "Uses separate held-out expression families not used as canonical rule examples; this does not claim absence from LLM pretraining.",
        ),
        (
            "hard_obfuscation",
            "attack",
            "obfuscation_level (overlaps template_split and ambiguity)",
            lambda row: row["intrusion"] == "1" and row["obfuscation_level"] == "Hard",
            "Applies URL/double encoding, command-token splitting, caret/backtick insertion, or encoded command representation without adding explanatory labels to the public event.",
        ),
        (
            "ambiguous_candidate",
            "attack",
            "is_ambiguous (overlaps split and obfuscation)",
            lambda row: row["intrusion"] == "1" and bool_from_csv(row["is_ambiguous"]),
            "Places direct evidence of a secondary ATT&CK behavior in the same event; the deterministic focal scenario remains the primary label and the secondary label is retained as a candidate.",
        ),
        (
            "benign_near_miss",
            "benign",
            "benign_subtype (exclusive within benign set)",
            lambda row: row["intrusion"] == "0" and row["benign_subtype"] == "near_miss",
            "Contains attack-like lexical tokens in a non-adversarial operational, documentation, health-check, inventory, or training context.",
        ),
        (
            "benign_routine",
            "benign",
            "benign_subtype (exclusive within benign set)",
            lambda row: row["intrusion"] == "0" and row["benign_subtype"] == "routine",
            "Contains ordinary web, process, or proxy activity without a directly represented ATT&CK behavior.",
        ),
    ]
    table_4b_rows: list[dict[str, Any]] = []
    for condition, population, dimension, predicate, criterion in condition_specs:
        members = [row for row in labels if predicate(row)]
        label, event = first_matching(labels, events, predicate)
        table_4b_rows.append({
            "Condition": condition,
            "Population": population,
            "Event_count": len(members),
            "Dimension_and_overlap": dimension,
            "Generation_criterion": criterion,
            "Example_event_ID": label["event_id"],
            "Example_log_source": label["log_source"],
            "Example_primary_label": label["primary_technique"],
            "Example_message": str(event["message"]),
        })
    write_csv(out_dir / "table_4b_condition_generation_examples.csv", table_4b_rows)

    # Table 4e: explicit evaluation definitions.
    table_4e_rows = [
        {"Policy_item": "Binary evaluation population", "Definition": "All selected attack and benign events", "Implementation": "TP/FP/TN/FN followed by precision, recall, F1, specificity, and accuracy"},
        {"Policy_item": "Primary ATT&CK macro-F1", "Definition": "End-to-end macro-F1 on all selected events over attack classes with support>0", "Implementation": "T0000 excluded from class average; benign-to-attack predictions contribute FP; attack-to-T0000 predictions contribute FN"},
        {"Policy_item": "Attack-only mapping macro-F1", "Definition": "Supplementary mapping score on attack events only", "Implementation": "T0000 excluded; exact Top-1 Technique ID; zero division=0"},
        {"Policy_item": "Rare class", "Definition": "support<20", "Implementation": "Rare classes are marked but not removed from the primary macro-F1; the released full dataset has no rare attack class"},
        {"Policy_item": "Ambiguous candidate", "Definition": "Deterministic focal scenario is the primary label; secondary directly represented behavior is a candidate", "Implementation": "Primary score uses exact Top-1 label; Candidate Hit@1/2 is supplementary"},
        {"Policy_item": "Sub-technique/deprecated/revoked", "Definition": "No such gold labels occur in the released dataset", "Implementation": "Validator accepts only mapping-file entries and rejects entries marked deprecated or revoked"},
        {"Policy_item": "Missing/refused/invalid LLM output", "Definition": "Conservative negative prediction for LLM-based methods", "Implementation": "Evaluator records status and maps an unusable output to intrusion=0, T0000"},
        {"Policy_item": "Full Pipeline FN classification", "Definition": "Sequential and mutually exclusive failure-stage attribution", "Implementation": "LLM miss/refusal → Validator rejection → Sanity rejection → Technique disagreement → strict evidence mismatch → other"},
    ]
    write_csv(out_dir / "table_4e_evaluation_policy.csv", table_4e_rows)

    # Table 4f template. Actual values are exported from run_manifest.json after inference.
    table_4f_rows = [
        {"Setting": "Providers/APIs", "Default_or_planned_value": "OpenAI Responses API; Anthropic Messages API; Google Gemini API (all with structured output)", "Actual_value_source": "each results/<run-id>/run_manifest.json"},
        {"Setting": "Models", "Default_or_planned_value": "gpt-4.1-mini-2025-04-14 | claude-haiku-4-5-20251001 | gemini-3.1-flash-lite", "Actual_value_source": "model_requested and response_models_observed"},
        {"Setting": "Structured_output_transport", "Default_or_planned_value": "OpenAI responses.parse/Pydantic; Anthropic messages.parse/Pydantic; Gemini response_json_schema plus local Pydantic validation", "Actual_value_source": "structured_output_transport in run_manifest.json"},
        {"Setting": "Temperature", "Default_or_planned_value": "0.1", "Actual_value_source": "temperature"},
        {"Setting": "Top_p", "Default_or_planned_value": "1.0 requested; omitted only for Anthropic API compatibility", "Actual_value_source": "top_p_requested/top_p/sampling_parameter_policy"},
        {"Setting": "Max_output_tokens", "Default_or_planned_value": "512", "Actual_value_source": "max_output_tokens"},
        {"Setting": "OpenAI Store", "Default_or_planned_value": "false", "Actual_value_source": "store; not applicable to other providers"},
        {"Setting": "Retry", "Default_or_planned_value": "up to 5 attempts only for transient transport/rate-limit/server errors", "Actual_value_source": "max_retries_per_event and per-event attempt_count"},
        {"Setting": "Response selection", "Default_or_planned_value": "first terminal model response per event; refusal/safety/incomplete/parse error are not regenerated", "Actual_value_source": "llm_outputs.jsonl and run_manifest.json"},
        {"Setting": "SDK/Python/execution date", "Default_or_planned_value": "recorded separately for every provider run", "Actual_value_source": "sdk_distribution, sdk_version, python_version, started_at_utc, finished_at_utc"},
    ]
    write_csv(out_dir / "table_4f_api_decoding_settings_template.csv", table_4f_rows)

    # Table 5c: exact, automated, mutually exclusive Full Pipeline FN rules.
    table_5c_rows = [
        {"Priority": 1, "Failure_stage": "LLM intrusion miss/refusal", "Automatic_rule": "truth_intrusion=1 AND Full_Pipeline=0 AND llm_intrusion!=1", "Exclusive": "Yes", "Notes": "Includes refusal, missing, parse failure, or a usable model output predicting normal"},
        {"Priority": 2, "Failure_stage": "Validator rejection", "Automatic_rule": "Prior stage false AND validator_valid=false", "Exclusive": "Yes", "Notes": "Structural, identity, field, ID, Technique–Tactic, or attack/normal consistency failure"},
        {"Priority": 3, "Failure_stage": "Sanity-Check rejection", "Automatic_rule": "Prior stages false AND sanity_matched=false", "Exclusive": "Yes", "Notes": "No source-specific evidence rule matched"},
        {"Priority": 4, "Failure_stage": "Technique disagreement", "Automatic_rule": "Prior stages false AND LLM Top-1 Technique not in matched rule techniques", "Exclusive": "Yes", "Notes": "Rule evidence exists, but its Technique is inconsistent with the model Top-1 output"},
        {"Priority": 5, "Failure_stage": "Strict evidence mismatch", "Automatic_rule": "Prior stages false AND not all evidence spans are exact non-empty message substrings", "Exclusive": "Yes", "Notes": "Exact character-level gate; normalized matching is diagnostic only"},
        {"Priority": 6, "Failure_stage": "Other final-decision FN", "Automatic_rule": "All prior stages false but Full Pipeline remains negative", "Exclusive": "Yes", "Notes": "Residual safeguard category"},
    ]
    write_csv(out_dir / "table_5c_error_classification_criteria.csv", table_5c_rows)

    # Paper-aligned aliases. Base filenames are retained for backward compatibility.
    aliases = {
        "table_3a_structured_output_schema.csv": schema_base,
        "table_3b_validator_rules.csv": validator_base,
        "table_3c_sanity_check_rules.csv": sanity_base,
        "table_4c_technique_tactic_label_distribution.csv": out_dir / "table_4_label_distribution.csv",
        "table_4d_log_source_tactic_obfuscation_cross_distribution.csv": out_dir / "table_5_cross_distribution.csv",
    }
    for alias_name, source in aliases.items():
        copy_csv(source, out_dir / alias_name)

    table_index_rows = [
        {"Paper_table_ID": "3a", "Filename": "table_3a_structured_output_schema.csv", "Generation": "static", "Purpose": "Evidence-first structured output fields and constraints"},
        {"Paper_table_ID": "3b", "Filename": "table_3b_validator_rules.csv", "Generation": "static", "Purpose": "Validator and separate strict evidence rule"},
        {"Paper_table_ID": "3c", "Filename": "table_3c_sanity_check_rules.csv", "Generation": "static", "Purpose": "Complete Sanity-Check rule set"},
        {"Paper_table_ID": "4a", "Filename": "table_4a_log_source_distribution.csv", "Generation": "static", "Purpose": "Synthetic data origin and log-source distribution"},
        {"Paper_table_ID": "4b", "Filename": "table_4b_condition_generation_examples.csv", "Generation": "static", "Purpose": "Seen/unseen/hard/ambiguous/benign generation criteria and examples"},
        {"Paper_table_ID": "4c", "Filename": "table_4c_technique_tactic_label_distribution.csv", "Generation": "static and re-exported per evaluation scope", "Purpose": "Technique/Tactic support and source distribution"},
        {"Paper_table_ID": "4d", "Filename": "table_4d_log_source_tactic_obfuscation_cross_distribution.csv", "Generation": "static and re-exported per evaluation scope", "Purpose": "Source/Technique/Tactic/obfuscation cross distribution"},
        {"Paper_table_ID": "4e", "Filename": "table_4e_evaluation_policy.csv", "Generation": "static", "Purpose": "Macro-F1, T0000, rare class, ambiguous label, and failure policies"},
        {"Paper_table_ID": "4f", "Filename": "table_4f_api_decoding_settings.csv", "Generation": "dynamic after primary API run", "Purpose": "Actual model/API/decoding/execution settings"},
        {"Paper_table_ID": "9 (alias 4g)", "Filename": "table_9_model_comparison.csv", "Generation": "dynamic after three full provider runs", "Purpose": "GPT/Claude/Gemini comparison on the identical full 4,800-event set"},
        {"Paper_table_ID": "8 (alias 4h)", "Filename": "table_8_stability_summary.csv", "Generation": "dynamic after repeated OpenAI subset runs", "Purpose": "Repeated-run output stability on a fixed 480-event subset"},
        {"Paper_table_ID": "1", "Filename": "table_1_overall_metrics.csv", "Generation": "dynamic after primary API run", "Purpose": "Overall five-method performance"},
        {"Paper_table_ID": "2", "Filename": "table_2_confusion_matrix.csv", "Generation": "dynamic after primary API run", "Purpose": "Binary confusion matrix"},
        {"Paper_table_ID": "3", "Filename": "table_3_obfuscation_metrics.csv", "Generation": "dynamic after primary API run", "Purpose": "Attack-only performance by obfuscation"},
        {"Paper_table_ID": "5a", "Filename": "table_5a_per_technique_metrics.csv", "Generation": "dynamic after primary API run", "Purpose": "Per-Technique P/R/F1/support"},
        {"Paper_table_ID": "5b", "Filename": "table_5b_obfuscation_label_source_distribution.csv", "Generation": "dynamic after primary API run", "Purpose": "Obfuscation-level source and label composition"},
        {"Paper_table_ID": "4 (error table)", "Filename": "table_4_full_pipeline_error_types.csv", "Generation": "dynamic after primary API run", "Purpose": "Mutually exclusive Full Pipeline FN stage counts"},
        {"Paper_table_ID": "5c", "Filename": "table_5c_error_classification_criteria.csv", "Generation": "static and copied to evaluation output", "Purpose": "Automated error attribution criteria and priority"},
    ]
    write_csv(out_dir / "paper_table_index.csv", table_index_rows)

    file_names = [
        "sanity_rule_catalog.csv",
        "validator_rule_catalog.csv",
        "structured_output_schema.csv",
        "method_configuration_table.csv",
        "attack_mapping_table.csv",
        "table_3a_structured_output_schema.csv",
        "table_3b_validator_rules.csv",
        "table_3c_sanity_check_rules.csv",
        "table_4a_log_source_distribution.csv",
        "table_4b_condition_generation_examples.csv",
        "table_4c_technique_tactic_label_distribution.csv",
        "table_4d_log_source_tactic_obfuscation_cross_distribution.csv",
        "table_4e_evaluation_policy.csv",
        "table_4f_api_decoding_settings_template.csv",
        "table_5c_error_classification_criteria.csv",
        "paper_table_index.csv",
    ]
    manifest = {
        "package_version": package_version(),
        "files": {
            name: {"sha256": sha256_file(out_dir / name), "bytes": (out_dir / name).stat().st_size}
            for name in file_names
        },
        "sanity_rule_count": len(rule_rows),
        "validator_hard_rule_count": len(validator["hard_errors"]),
        "attack_version": mapping["attack_version"],
    }
    write_json(out_dir / "static_method_tables_manifest.json", manifest)
    print(f"Static method and paper-mapping tables written to {out_dir}")


if __name__ == "__main__":
    main()
