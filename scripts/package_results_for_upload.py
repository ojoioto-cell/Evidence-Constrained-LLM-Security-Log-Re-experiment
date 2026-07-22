#!/usr/bin/env python3
"""Create one safe ZIP containing all result tables and manifests for upload.

The bundle excludes API keys and raw LLM outputs by default. Use
``--include-raw-outputs`` only when event-level responses are needed for an
audit. The package-local ``.env`` file is never included.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from common import PACKAGE_ROOT, package_version, sha256_file


def read_run_ids(path: Path) -> list[str]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    return sorted({str(row.get("Run_ID", "")).strip() for row in rows if str(row.get("Run_ID", "")).strip()})


def ordered_unique(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for raw in values:
        value = str(raw).strip()
        if value and value not in seen:
            seen.add(value)
            result.append(value)
    return result


def add_if_exists(files: set[Path], path: Path) -> None:
    if path.exists() and path.is_file():
        files.add(path.resolve())


def add_tree(files: set[Path], root: Path, *, exclude_names: set[str] | None = None) -> None:
    if not root.exists():
        return
    excludes = exclude_names or set()
    for path in root.rglob("*"):
        if path.is_file() and path.name not in excludes:
            files.add(path.resolve())


def collect_run_files(files: set[Path], run_id: str, *, include_raw_outputs: bool) -> None:
    run_dir = PACKAGE_ROOT / "results" / run_id
    if not run_dir.exists():
        raise SystemExit(f"Result run directory not found: {run_dir}")
    for name in ["run_manifest.json", "inference_summary.json", "inference_errors.jsonl"]:
        add_if_exists(files, run_dir / name)
    add_tree(files, run_dir / "evaluation")
    if include_raw_outputs:
        add_if_exists(files, run_dir / "llm_outputs.jsonl")


def safe_archive_name(path: Path) -> str:
    resolved = path.resolve()
    try:
        relative = resolved.relative_to(PACKAGE_ROOT)
        return f"results_upload_bundle/{relative.as_posix()}"
    except ValueError:
        return f"results_upload_bundle/external/{resolved.name}"


def reject_secrets(paths: Iterable[Path]) -> None:
    forbidden_names = {
        ".env", ".env.local", "openai_api_key.txt", "anthropic_api_key.txt",
        "gemini_api_key.txt", "google_api_key.txt", "api_key.txt",
    }
    bad = [str(path) for path in paths if path.name.lower() in forbidden_names]
    if bad:
        raise SystemExit("Refusing to package potential secret files: " + ", ".join(bad))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--primary-run-id", default="primary_openai_gpt41mini_full")
    parser.add_argument("--provider-run-ids", nargs="*", default=[], help="All full-set provider run IDs")
    parser.add_argument("--stability-dir", type=Path, default=None)
    parser.add_argument("--stability-run-ids", nargs="*", default=[])
    parser.add_argument("--model-comparison-dir", type=Path, default=None)
    parser.add_argument("--extra-result-dirs", type=Path, nargs="*", default=[], help="Additional evaluation/audit directories to include")
    parser.add_argument(
        "--output",
        type=Path,
        default=PACKAGE_ROOT / "results" / "results_upload_bundle.zip",
    )
    parser.add_argument(
        "--include-raw-outputs",
        action="store_true",
        help="Include llm_outputs.jsonl for all referenced runs (large and usually unnecessary)",
    )
    args = parser.parse_args()

    files: set[Path] = set()
    provider_run_ids = ordered_unique([args.primary_run_id, *args.provider_run_ids])
    for run_id in provider_run_ids:
        collect_run_files(files, run_id, include_raw_outputs=args.include_raw_outputs)

    final_csv = PACKAGE_ROOT / "results" / "final_results_upload.csv"
    final_manifest = PACKAGE_ROOT / "results" / "final_results_upload.manifest.json"
    if not final_csv.exists():
        raise SystemExit(
            f"Final consolidated CSV not found: {final_csv}. "
            "Complete the workflow or run build_final_upload_csv.py first."
        )
    add_if_exists(files, final_csv)
    add_if_exists(files, final_manifest)
    add_if_exists(files, PACKAGE_ROOT / "results" / "all_experiments_manifest.json")

    stability_run_ids = ordered_unique(args.stability_run_ids)
    if args.stability_dir:
        stability_dir = args.stability_dir.resolve()
        add_tree(files, stability_dir)
        if not stability_run_ids:
            stability_run_ids = read_run_ids(stability_dir / "table_8_stability_runs.csv")
        for run_id in stability_run_ids:
            # The primary run may serve as stability run 1; sets remove duplicates.
            collect_run_files(files, run_id, include_raw_outputs=args.include_raw_outputs)

    for extra_dir in args.extra_result_dirs:
        add_tree(files, extra_dir.resolve())

    comparison_run_ids: list[str] = []
    if args.model_comparison_dir:
        comparison_dir = args.model_comparison_dir.resolve()
        add_tree(files, comparison_dir)
        comparison_run_ids = read_run_ids(comparison_dir / "table_9_model_comparison.csv")
        for run_id in comparison_run_ids:
            collect_run_files(files, run_id, include_raw_outputs=args.include_raw_outputs)

    # Compact static metadata needed to interpret the result files.
    for rel in [
        "VERSION",
        "package_validation_report.json",
        "data/dataset_manifest.json",
        "data/dataset_profile.csv",
        "data/table_4_label_distribution.csv",
        "data/table_5_cross_distribution.csv",
        "data/table_3a_structured_output_schema.csv",
        "data/table_3b_validator_rules.csv",
        "data/table_3c_sanity_check_rules.csv",
        "data/table_4a_log_source_distribution.csv",
        "data/table_4b_condition_generation_examples.csv",
        "data/table_4c_technique_tactic_label_distribution.csv",
        "data/table_4d_log_source_tactic_obfuscation_cross_distribution.csv",
        "data/table_4e_evaluation_policy.csv",
        "data/table_4f_api_decoding_settings_template.csv",
        "data/table_5c_error_classification_criteria.csv",
        "data/paper_table_index.csv",
        "data/static_method_tables_manifest.json",
        "data/method_configuration_table.csv",
        "data/validator_rule_catalog.csv",
        "data/sanity_rule_catalog.csv",
        "data/structured_output_schema.csv",
        "data/attack_mapping_table.csv",
        "config/attack_mapping_v19_1.json",
        "config/sanity_rules.json",
        "config/validator_policy.json",
        "prompts/evidence_first_system.txt",
        "prompts/evidence_first_user.txt",
        "docs/PAPER_UPDATE_MAP_KO.md",
        "docs/EXPERIMENT_PROTOCOL_KO.md",
        "docs/RESULTS_UPLOAD_GUIDE_KO.md",
        "docs/MULTI_PROVIDER_RUN_KO.md",
    ]:
        add_if_exists(files, PACKAGE_ROOT / rel)

    reject_secrets(files)
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    files.discard(output)

    ordered_paths = sorted(files, key=safe_archive_name)
    records = []
    for path in ordered_paths:
        try:
            source_display = path.relative_to(PACKAGE_ROOT).as_posix()
        except ValueError:
            source_display = f"external/{path.name}"
        records.append({
            "archive_path": safe_archive_name(path),
            "source_path": source_display,
            "bytes": path.stat().st_size,
            "sha256": sha256_file(path),
        })

    bundle_manifest = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "package_version": package_version(),
        "primary_run_id": args.primary_run_id,
        "provider_run_ids": provider_run_ids,
        "stability_run_ids": stability_run_ids,
        "model_comparison_run_ids": comparison_run_ids,
        "extra_result_dirs": [str(path.resolve()) for path in args.extra_result_dirs],
        "include_raw_outputs": args.include_raw_outputs,
        "file_count": len(records),
        "files": records,
    }
    manifest_bytes = (json.dumps(bundle_manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    upload_readme = f"""결과 업로드 묶음

- 패키지 버전: {package_version()}
- 주 실험 run ID: {args.primary_run_id}
- 전체 4,800건 provider run: {', '.join(provider_run_ids)}
- 원시 API 키와 .env는 포함되지 않았습니다.
- 기본적으로 대용량 llm_outputs.jsonl도 제외됩니다.
- 논문 갱신에는 results/final_results_upload.csv와 각 run의 evaluation/table_*.csv를 사용하십시오.
- 주 표·초록·결론은 OpenAI primary run을 기준으로 하고, Claude·Gemini는 별도 모델 강건성 표에 사용하십시오.
- 정확한 실행·평가 설정은 run_manifest.json, inference_summary.json, evaluation_manifest.json에서 확인하십시오.
"""

    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.writestr("results_upload_bundle/README_UPLOAD_KO.txt", upload_readme.encode("utf-8"))
        zf.writestr("results_upload_bundle/bundle_manifest.json", manifest_bytes)
        for record, path in zip(records, ordered_paths, strict=True):
            zf.write(path, record["archive_path"])

    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    print(f"Upload bundle: {output}")
    print(f"Files: {len(records)}")
    print(f"Provider runs: {', '.join(provider_run_ids)}")
    print(f"SHA-256: {digest}")
    print("The bundle does not contain .env or an API key.")


if __name__ == "__main__":
    main()
