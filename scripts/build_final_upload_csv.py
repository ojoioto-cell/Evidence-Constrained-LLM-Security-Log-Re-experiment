#!/usr/bin/env python3
"""Build one normalized CSV containing every value needed to update the paper.

The primary OpenAI full-set evaluation supplies the manuscript's main tables,
abstract, and conclusion values. Full-set Claude and Gemini evaluations are
included as provider-comparison evidence without replacing the primary rows.
"""
from __future__ import annotations

import argparse
import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from common import PACKAGE_ROOT, package_version, portable_path, sha256_file, write_csv, write_json

OUT_FIELDS = [
    "Section", "Source_file", "Table_ID", "Table_title", "Provider", "Model", "Run_ID", "Scope",
    "Method", "Dimension_1", "Dimension_2", "Metric", "Value", "N_or_support", "Notes",
]


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def normalized_row(**kwargs: Any) -> dict[str, Any]:
    return {field: kwargs.get(field, "") for field in OUT_FIELDS}


def require(path: Path) -> Path:
    if not path.exists():
        raise SystemExit(f"Required file not found: {path}")
    return path


def unique_paths(paths: Iterable[Path]) -> list[Path]:
    seen: set[Path] = set()
    result: list[Path] = []
    for path in paths:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            result.append(resolved)
    return result


def flatten_json(value: Any, prefix: str = "") -> dict[str, Any]:
    """Flatten JSON metadata without exposing secret environment values."""
    result: dict[str, Any] = {}
    if isinstance(value, dict):
        for key, child in value.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            result.update(flatten_json(child, name))
    elif isinstance(value, list):
        result[prefix] = "|".join(str(x) for x in value)
    else:
        result[prefix] = value
    return result


def append_wide_csv(
    dest: list[dict[str, Any]],
    *,
    path: Path,
    section: str,
    table_id: str,
    title: str,
    default_meta: dict[str, Any] | None = None,
    dimension_1_field: str | None = None,
    dimension_2_field: str | None = None,
    skip_fields: set[str] | None = None,
    notes: str = "",
) -> None:
    default_meta = default_meta or {}
    skip = set(skip_fields or set())
    if dimension_1_field:
        skip.add(dimension_1_field)
    if dimension_2_field:
        skip.add(dimension_2_field)
    for source_row in read_csv(path):
        for metric, value in source_row.items():
            if metric in skip:
                continue
            dest.append(normalized_row(
                Section=section,
                Source_file=path.name,
                Table_ID=table_id,
                Table_title=title,
                Provider=default_meta.get("Provider", ""),
                Model=default_meta.get("Model", ""),
                Run_ID=default_meta.get("Run_ID", ""),
                Scope=default_meta.get("Scope", ""),
                Method=source_row.get("Method", "") if "Method" not in skip else "",
                Dimension_1=source_row.get(dimension_1_field, "") if dimension_1_field else "",
                Dimension_2=source_row.get(dimension_2_field, "") if dimension_2_field else "",
                Metric=metric,
                Value=value,
                Notes=notes,
            ))


def evaluation_meta(evaluation_dir: Path) -> tuple[Path, dict[str, Any], dict[str, Any]]:
    manifest_path = require(evaluation_dir / "evaluation_manifest.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    meta = {
        "Provider": manifest.get("provider", ""),
        "Model": manifest.get("model", ""),
        "Run_ID": manifest.get("run_id", ""),
        "Scope": manifest.get("scope", ""),
    }
    return manifest_path, manifest, meta


def append_run_metadata(
    rows: list[dict[str, Any]],
    source_files: list[Path],
    evaluation_dir: Path,
    meta: dict[str, Any],
    *,
    primary: bool,
) -> None:
    run_manifest_path = evaluation_dir.parent / "run_manifest.json"
    if run_manifest_path.exists():
        source_files.append(run_manifest_path)
        run_manifest = json.loads(run_manifest_path.read_text(encoding="utf-8"))
        for metric, value in flatten_json(run_manifest).items():
            rows.append(normalized_row(
                Section="run_metadata" if primary else "provider_run_metadata",
                Source_file=run_manifest_path.name,
                Table_ID="RUN",
                Table_title="Primary API run metadata" if primary else "Provider full-run metadata",
                **meta,
                Metric=metric,
                Value=value,
                Notes="API keys and environment secrets are never stored in the run manifest.",
            ))

    summary_path = evaluation_dir.parent / "inference_summary.json"
    if summary_path.exists():
        source_files.append(summary_path)
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        for metric, value in flatten_json(summary).items():
            rows.append(normalized_row(
                Section="inference_summary" if primary else "provider_inference_summary",
                Source_file=summary_path.name,
                Table_ID="RUN",
                Table_title="Primary API inference summary" if primary else "Provider full-run inference summary",
                **meta,
                Metric=metric,
                Value=value,
            ))


def append_evaluation_results(
    rows: list[dict[str, Any]],
    source_files: list[Path],
    evaluation_dir: Path,
    meta: dict[str, Any],
    *,
    primary: bool,
) -> None:
    final_results = require(evaluation_dir / "final_results.csv")
    source_files.append(final_results)
    for row in read_csv(final_results):
        rows.append(normalized_row(
            Section="primary_results" if primary else "provider_full_results",
            Source_file=final_results.name,
            Table_ID=row.get("Table_ID", ""),
            Table_title=row.get("Table_title", ""),
            Provider=row.get("Provider", meta["Provider"]),
            Model=row.get("Model", meta["Model"]),
            Run_ID=row.get("Run_ID", meta["Run_ID"]),
            Scope=row.get("Scope", meta["Scope"]),
            Method=row.get("Method", ""),
            Dimension_1=row.get("Dimension_1", ""),
            Dimension_2=row.get("Dimension_2", ""),
            Metric=row.get("Metric", ""),
            Value=row.get("Value", ""),
            N_or_support=row.get("N_or_support", ""),
            Notes=row.get("Notes", ""),
        ))

    diagnostics = [
        ("table_4f_api_decoding_settings.csv", "api_decoding_settings", "4f", "Actual API and decoding settings", "Setting", None),
        ("sanity_rule_coverage.csv", "sanity_rule_coverage", "RC", "Rule-level Sanity-Check coverage", "Rule_ID", "Log_source"),
        ("output_validator_evidence_summary.csv", "output_diagnostics", "OD", "Output, Validator, and evidence diagnostics", "Diagnostic", None),
        ("validator_issue_counts.csv", "validator_issues", "VI", "Validator issue counts", "Issue", "Issue_type"),
        ("full_pipeline_fn_by_condition_nonexclusive.csv", "full_pipeline_condition_analysis", "4C", "Non-exclusive Full Pipeline FN by data condition", "Condition", None),
        ("condition_performance_metrics.csv", "condition_performance", "SUP-C", "Method performance by seen/unseen/hard/ambiguous condition", "Condition", "Method"),
        ("ambiguous_candidate_metrics.csv", "ambiguous_candidate_analysis", "SUP-A", "Primary and candidate-aware metrics for ambiguous events", "Method", None),
        ("benign_subtype_false_positive_metrics.csv", "benign_subtype_analysis", "SUP-B", "False positives by benign subtype", "Benign_subtype", "Method"),
    ]
    for filename, section, table_id, title, dim1, dim2 in diagnostics:
        path = evaluation_dir / filename
        if path.exists():
            source_files.append(path)
            append_wide_csv(
                rows,
                path=path,
                section=section,
                table_id=table_id,
                title=title,
                default_meta=meta,
                dimension_1_field=dim1,
                dimension_2_field=dim2,
            )

    rule_summary = evaluation_dir / "sanity_rule_set_summary.csv"
    if rule_summary.exists():
        source_files.append(rule_summary)
        for row in read_csv(rule_summary):
            for metric in ["Rule_count", "Total_matches", "Attack_matches", "Benign_matches"]:
                rows.append(normalized_row(
                    Section="sanity_rule_summary",
                    Source_file=rule_summary.name,
                    Table_ID="R",
                    Table_title="Sanity-Check rule-set size and coverage",
                    **meta,
                    Dimension_1=row.get("Log_source", ""),
                    Metric=metric,
                    Value=row.get(metric, ""),
                ))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--primary-evaluation-dir", type=Path, required=True)
    parser.add_argument(
        "--provider-evaluation-dirs",
        type=Path,
        nargs="*",
        default=[],
        help="All full-set provider evaluation directories; the primary may be repeated and is deduplicated.",
    )
    parser.add_argument("--stability-dir", type=Path, default=None)
    parser.add_argument("--model-comparison-dir", type=Path, default=None)
    parser.add_argument("--output", type=Path, default=PACKAGE_ROOT / "results" / "final_results_upload.csv")
    args = parser.parse_args()

    primary = args.primary_evaluation_dir.resolve()
    provider_evaluations = unique_paths([primary, *args.provider_evaluation_dirs])
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    source_files: list[Path] = []

    eval_infos: list[tuple[Path, Path, dict[str, Any], dict[str, Any]]] = []
    for evaluation_dir in provider_evaluations:
        manifest_path, manifest, meta = evaluation_meta(evaluation_dir)
        source_files.append(manifest_path)
        eval_infos.append((evaluation_dir, manifest_path, manifest, meta))

    primary_info = next((info for info in eval_infos if info[0] == primary), None)
    if primary_info is None:
        raise SystemExit("Primary evaluation directory was not included after path normalization")
    _, primary_manifest_path, primary_manifest, primary_meta = primary_info

    # Full run metadata and results for every provider.
    for evaluation_dir, _, _, meta in eval_infos:
        is_primary = evaluation_dir == primary
        append_run_metadata(rows, source_files, evaluation_dir, meta, primary=is_primary)
        append_evaluation_results(rows, source_files, evaluation_dir, meta, primary=is_primary)

    # Abstract/conclusion values must come only from the primary full-set run.
    abstract_path = require(primary / "abstract_conclusion_update_values.csv")
    source_files.append(abstract_path)
    for row in read_csv(abstract_path):
        rows.append(normalized_row(
            Section="abstract_conclusion_values",
            Source_file=abstract_path.name,
            Table_ID="AC",
            Table_title="Values for abstract and conclusion replacement",
            **primary_meta,
            Metric=row.get("Key", ""),
            Value=row.get("Value", ""),
            Notes="Use only values from the new primary run; do not retain legacy manuscript metrics.",
        ))

    # Prompts are common to all providers.
    for prompt_name in ["evidence_first_system.txt", "evidence_first_user.txt"]:
        prompt_path = require(PACKAGE_ROOT / "prompts" / prompt_name)
        source_files.append(prompt_path)
        rows.append(normalized_row(
            Section="prompt_specification",
            Source_file=prompt_path.name,
            Table_ID="P",
            Table_title="Evidence-first prompt specification",
            **primary_meta,
            Dimension_1=prompt_name,
            Metric="Prompt_text",
            Value=prompt_path.read_text(encoding="utf-8").strip().replace("\r\n", "\n").replace("\n", "\\n"),
            Notes=f"Common to all providers; SHA-256={sha256_file(prompt_path)}",
        ))

    dataset_profile = require(PACKAGE_ROOT / "data" / "dataset_profile.csv")
    source_files.append(dataset_profile)
    for row in read_csv(dataset_profile):
        rows.append(normalized_row(
            Section="dataset_profile",
            Source_file=dataset_profile.name,
            Table_ID="D",
            Table_title="Dataset profile",
            Scope="full_dataset",
            Metric=row.get("Item", ""),
            Value=row.get("Value", ""),
        ))

    static_catalogs = [
        (PACKAGE_ROOT / "data" / "method_configuration_table.csv", "method_configuration", "MC", "Pipeline method configuration", "Method", None),
        (PACKAGE_ROOT / "data" / "table_3a_structured_output_schema.csv", "structured_output_schema", "3a", "Structured output schema", "Field", None),
        (PACKAGE_ROOT / "data" / "table_3b_validator_rules.csv", "validator_rule_catalog", "3b", "Validator and strict evidence rules", "Rule_ID", "Severity"),
        (PACKAGE_ROOT / "data" / "table_3c_sanity_check_rules.csv", "sanity_rule_catalog", "3c", "Complete Sanity-Check rule catalog", "Rule_ID", "Log_source"),
        (PACKAGE_ROOT / "data" / "table_4a_log_source_distribution.csv", "dataset_source_distribution", "4a", "Synthetic data origin and log-source distribution", "Log_source", None),
        (PACKAGE_ROOT / "data" / "table_4b_condition_generation_examples.csv", "condition_generation", "4b", "Condition generation criteria and examples", "Condition", "Population"),
        (PACKAGE_ROOT / "data" / "table_4e_evaluation_policy.csv", "evaluation_policy", "4e", "Evaluation definitions and scoring policy", "Policy_item", None),
        (PACKAGE_ROOT / "data" / "table_5c_error_classification_criteria.csv", "error_classification_policy", "5c", "Full Pipeline error attribution criteria", "Failure_stage", "Priority"),
        (PACKAGE_ROOT / "data" / "attack_mapping_table.csv", "attack_mapping", "AM", "ATT&CK Technique–Tactic mapping", "Technique_ID", None),
        (PACKAGE_ROOT / "data" / "paper_table_index.csv", "paper_table_index", "INDEX", "Paper table-to-file index", "Paper_table_ID", "Filename"),
    ]
    for path, section, table_id, title, dim1, dim2 in static_catalogs:
        source_files.append(require(path))
        append_wide_csv(
            rows,
            path=path,
            section=section,
            table_id=table_id,
            title=title,
            dimension_1_field=dim1,
            dimension_2_field=dim2,
            notes=f"Static method specification distributed with package v{package_version()}.",
        )

    if args.stability_dir:
        stability = args.stability_dir.resolve()
        stability_summary = require(stability / "table_8_stability_summary.csv")
        stability_runs = require(stability / "table_8_stability_runs.csv")
        stability_unanimity = require(stability / "stability_unanimity.csv")
        source_files.extend([stability_summary, stability_runs, stability_unanimity])
        for row in read_csv(stability_summary):
            for metric in ["Mean", "SD", "Min", "Max", "Runs"]:
                rows.append(normalized_row(
                    Section="stability_summary",
                    Source_file=stability_summary.name,
                    Table_ID="8",
                    Table_title="Repeated-run stability summary",
                    Provider=row.get("Provider", primary_meta["Provider"]),
                    Model=row.get("Model", primary_meta["Model"]),
                    Scope="stability_480",
                    Dimension_1=row.get("Metric", ""),
                    Metric=metric,
                    Value=row.get(metric, ""),
                    Notes="Repeated runs use the identical fixed 480-event stratified subset.",
                ))
        for row in read_csv(stability_runs):
            run_meta = {
                "Provider": row.get("Provider", primary_meta["Provider"]),
                "Model": row.get("Model", ""),
                "Run_ID": row.get("Run_ID", ""),
                "Scope": row.get("Scope", ""),
            }
            for metric, value in row.items():
                if metric in {"Provider", "Model", "Run_ID", "Scope", "Events"}:
                    continue
                rows.append(normalized_row(
                    Section="stability_runs",
                    Source_file=stability_runs.name,
                    Table_ID="8",
                    Table_title="Per-run stability metrics",
                    **run_meta,
                    Method="LLM-only",
                    Metric=metric,
                    Value=value,
                    N_or_support=row.get("Events", ""),
                ))
        for row in read_csv(stability_unanimity):
            for metric, value in row.items():
                if metric in {"Provider", "Model", "Runs", "Events"}:
                    continue
                rows.append(normalized_row(
                    Section="stability_unanimity",
                    Source_file=stability_unanimity.name,
                    Table_ID="8",
                    Table_title="Repeated-run unanimous prediction rates",
                    Provider=row.get("Provider", primary_meta["Provider"]),
                    Model=row.get("Model", primary_meta["Model"]),
                    Scope="stability_480",
                    Metric=metric,
                    Value=value,
                    N_or_support=row.get("Events", ""),
                    Notes=f"Runs={row.get('Runs', '')}",
                ))

    if args.model_comparison_dir:
        comparison = args.model_comparison_dir.resolve()
        comparison_path = require(comparison / "table_9_model_comparison.csv")
        source_files.append(comparison_path)
        skip = {"Provider", "Model", "Run_ID", "Scope", "Events", "Method"}
        for row in read_csv(comparison_path):
            for metric, value in row.items():
                if metric in skip:
                    continue
                rows.append(normalized_row(
                    Section="model_comparison",
                    Source_file=comparison_path.name,
                    Table_ID="9",
                    Table_title="Three-provider comparison on the identical full 4,800-event set",
                    Provider=row.get("Provider", ""),
                    Model=row.get("Model", ""),
                    Run_ID=row.get("Run_ID", ""),
                    Scope=row.get("Scope", ""),
                    Method=row.get("Method", ""),
                    Metric=metric,
                    Value=value,
                    N_or_support=row.get("Events", ""),
                ))

    # Explicit evaluation metadata for every provider.
    for evaluation_dir, manifest_path, manifest, meta in eval_infos:
        for metric, value in {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "attack_classes": "|".join(manifest.get("attack_classes", [])),
            "macro_f1_policy": manifest.get("macro_f1_policy", ""),
            "ambiguous_policy": manifest.get("ambiguous_policy", ""),
            "subtechnique_policy": manifest.get("subtechnique_policy", ""),
        }.items():
            rows.append(normalized_row(
                Section="evaluation_metadata",
                Source_file=manifest_path.name,
                Table_ID="M",
                Table_title="Evaluation metadata",
                **meta,
                Metric=metric,
                Value=value,
                Notes="Primary" if evaluation_dir == primary else "Full-set provider comparison run",
            ))

    write_csv(output, rows, OUT_FIELDS)
    unique_source_files = unique_paths(source_files)
    upload_manifest = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "package_version": package_version(),
        "output": portable_path(output),
        "row_count": len(rows),
        "sha256": sha256_file(output),
        "primary_evaluation_dir": portable_path(primary),
        "provider_evaluation_dirs": [portable_path(path) for path in provider_evaluations],
        "stability_dir": portable_path(args.stability_dir) if args.stability_dir else None,
        "model_comparison_dir": portable_path(args.model_comparison_dir) if args.model_comparison_dir else None,
        "source_files": [{"path": portable_path(path), "sha256": sha256_file(path)} for path in unique_source_files],
    }
    write_json(output.with_suffix(".manifest.json"), upload_manifest)
    print(f"Final upload CSV: {output}")
    print(f"Rows: {len(rows)}")
    print(f"Providers: {', '.join(meta['Provider'] or meta['Model'] for _, _, _, meta in eval_infos)}")


if __name__ == "__main__":
    main()
