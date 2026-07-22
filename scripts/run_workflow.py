#!/usr/bin/env python3
"""Orchestrate full three-provider re-experiment and result packaging.

The `all-providers` command performs, in one resumable invocation:
1) package validation;
2) OpenAI GPT-4.1-mini inference/evaluation on all 4,800 events;
3) Claude inference/evaluation on the identical 4,800 events;
4) Gemini inference/evaluation on the identical 4,800 events;
5) full-set provider/model comparison;
6) optional three-run OpenAI stability analysis on the fixed 480-event subset;
7) final consolidated CSV and result-only upload ZIP creation.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from dotenv import load_dotenv

from common import PACKAGE_ROOT, package_version, sha256_file, write_json

PYTHON = sys.executable


@dataclass(frozen=True)
class ProviderRun:
    provider: str
    model: str
    run_id: str
    timeout: float
    concurrency: int
    request_delay: float


def env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    text = value.strip().lower()
    if text in {"1", "true", "yes", "y", "on"}:
        return True
    if text in {"0", "false", "no", "n", "off"}:
        return False
    raise ValueError(f"Invalid boolean value for {name}: {value!r}")


def run(command: Iterable[str]) -> None:
    cmd = [str(x) for x in command]
    print("\n$ " + " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=PACKAGE_ROOT, check=True)


def validate() -> None:
    run([PYTHON, "scripts/validate_package.py"])


def inference_cmd(
    cfg: ProviderRun,
    *,
    ids: Path | None,
    temperature: str,
    top_p: str,
    max_output_tokens: int,
    max_retries: int,
    overwrite: bool,
) -> list[str]:
    cmd = [
        PYTHON,
        "scripts/run_llm_inference.py",
        "--provider",
        cfg.provider,
        "--run-id",
        cfg.run_id,
        "--model",
        cfg.model,
        "--temperature",
        temperature,
        "--top-p",
        top_p,
        "--max-output-tokens",
        str(max_output_tokens),
        "--timeout",
        str(cfg.timeout),
        "--concurrency",
        str(cfg.concurrency),
        "--request-delay",
        str(cfg.request_delay),
        "--max-retries",
        str(max_retries),
    ]
    if cfg.provider == "openai":
        cmd.extend([
            "--reasoning-effort",
            os.getenv("OPENAI_REASONING_EFFORT", "omit"),
            "--store" if env_bool("OPENAI_STORE", False) else "--no-store",
        ])
    if ids is not None:
        cmd.extend(["--ids", str(ids)])
    if overwrite:
        cmd.append("--overwrite")
    return cmd


def evaluation_cmd(
    *,
    run_id: str,
    ids: Path | None,
    scope_name: str,
    out_dir: Path | None = None,
) -> list[str]:
    cmd = [
        PYTHON,
        "scripts/evaluate_pipeline.py",
        "--llm-outputs",
        str(PACKAGE_ROOT / "results" / run_id / "llm_outputs.jsonl"),
        "--scope-name",
        scope_name,
    ]
    if ids is not None:
        cmd.extend(["--ids", str(ids)])
    if out_dir is not None:
        cmd.extend(["--out-dir", str(out_dir)])
    return cmd


def provider_defaults(args: argparse.Namespace) -> list[ProviderRun]:
    return [
        ProviderRun(
            "openai",
            args.openai_model,
            args.openai_run_id,
            args.openai_timeout,
            args.openai_concurrency,
            args.openai_request_delay,
        ),
        ProviderRun(
            "anthropic",
            args.anthropic_model,
            args.anthropic_run_id,
            args.anthropic_timeout,
            args.anthropic_concurrency,
            args.anthropic_request_delay,
        ),
        ProviderRun(
            "gemini",
            args.gemini_model,
            args.gemini_run_id,
            args.gemini_timeout,
            args.gemini_concurrency,
            args.gemini_request_delay,
        ),
    ]


def ensure_keys() -> None:
    missing = [name for name in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY") if not os.getenv(name, "").strip()]
    if missing:
        raise SystemExit("Missing API keys in .env: " + ", ".join(missing))


def add_all_provider_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--openai-model", default=os.getenv("OPENAI_MODEL", "gpt-4.1-mini-2025-04-14"))
    parser.add_argument("--anthropic-model", default=os.getenv("ANTHROPIC_MODEL", "claude-haiku-4-5-20251001"))
    parser.add_argument("--gemini-model", default=os.getenv("GEMINI_MODEL", "gemini-3.1-flash-lite"))
    parser.add_argument("--openai-run-id", default="primary_openai_gpt41mini_full")
    parser.add_argument("--anthropic-run-id", default="comparison_anthropic_claude_full")
    parser.add_argument("--gemini-run-id", default="comparison_gemini_full")
    parser.add_argument("--temperature", default=os.getenv("EXPERIMENT_TEMPERATURE", "0.1"))
    parser.add_argument("--top-p", default=os.getenv("EXPERIMENT_TOP_P", "1.0"))
    parser.add_argument("--max-output-tokens", type=int, default=int(os.getenv("EXPERIMENT_MAX_OUTPUT_TOKENS", "512")))
    parser.add_argument("--max-retries", type=int, default=int(os.getenv("EXPERIMENT_MAX_RETRIES", "5")))
    parser.add_argument("--openai-timeout", type=float, default=float(os.getenv("OPENAI_TIMEOUT_SECONDS", "120")))
    parser.add_argument("--anthropic-timeout", type=float, default=float(os.getenv("ANTHROPIC_TIMEOUT_SECONDS", "120")))
    parser.add_argument("--gemini-timeout", type=float, default=float(os.getenv("GEMINI_TIMEOUT_SECONDS", "120")))
    parser.add_argument("--openai-concurrency", type=int, default=int(os.getenv("OPENAI_CONCURRENCY", "2")))
    parser.add_argument("--anthropic-concurrency", type=int, default=int(os.getenv("ANTHROPIC_CONCURRENCY", "2")))
    parser.add_argument("--gemini-concurrency", type=int, default=int(os.getenv("GEMINI_CONCURRENCY", "2")))
    parser.add_argument("--openai-request-delay", type=float, default=float(os.getenv("OPENAI_REQUEST_DELAY_SECONDS", "0")))
    parser.add_argument("--anthropic-request-delay", type=float, default=float(os.getenv("ANTHROPIC_REQUEST_DELAY_SECONDS", "0")))
    parser.add_argument("--gemini-request-delay", type=float, default=float(os.getenv("GEMINI_REQUEST_DELAY_SECONDS", "0")))
    parser.add_argument("--stability-runs", type=int, default=3)
    parser.add_argument("--skip-stability", action="store_true")
    parser.add_argument("--overwrite", action="store_true", help="Delete and rerun all specified run IDs")
    parser.add_argument("--include-raw-outputs", action="store_true", help="Include large llm_outputs.jsonl files in the upload ZIP")
    parser.add_argument("--confirm", action="store_true", help="Confirm the paid multi-provider API experiment")


def main() -> None:
    load_dotenv(PACKAGE_ROOT / ".env")
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("validate", help="Validate package and data without API calls")

    p_all = sub.add_parser("all-providers", help="Run the complete three-provider experiment and create upload files")
    add_all_provider_args(p_all)

    p_full = sub.add_parser("full", help="Run one provider over all 4,800 events and evaluate")
    p_full.add_argument("--provider", choices=["openai", "anthropic", "gemini"], required=True)
    p_full.add_argument("--model", required=True)
    p_full.add_argument("--run-id", required=True)
    p_full.add_argument("--temperature", default=os.getenv("EXPERIMENT_TEMPERATURE", "0.1"))
    p_full.add_argument("--top-p", default=os.getenv("EXPERIMENT_TOP_P", "1.0"))
    p_full.add_argument("--max-output-tokens", type=int, default=int(os.getenv("EXPERIMENT_MAX_OUTPUT_TOKENS", "512")))
    p_full.add_argument("--max-retries", type=int, default=int(os.getenv("EXPERIMENT_MAX_RETRIES", "5")))
    p_full.add_argument("--timeout", type=float, default=120.0)
    p_full.add_argument("--concurrency", type=int, default=2)
    p_full.add_argument("--request-delay", type=float, default=0.0)
    p_full.add_argument("--overwrite", action="store_true")

    args = parser.parse_args()

    if args.command == "validate":
        validate()
        return

    if args.command == "full":
        validate()
        cfg = ProviderRun(args.provider, args.model, args.run_id, args.timeout, args.concurrency, args.request_delay)
        run(inference_cmd(
            cfg,
            ids=None,
            temperature=args.temperature,
            top_p=args.top_p,
            max_output_tokens=args.max_output_tokens,
            max_retries=args.max_retries,
            overwrite=args.overwrite,
        ))
        run(evaluation_cmd(run_id=args.run_id, ids=None, scope_name="full_4800"))
        print(f"\nEvaluation: {PACKAGE_ROOT / 'results' / args.run_id / 'evaluation'}")
        return

    if args.command != "all-providers":
        raise AssertionError(args.command)

    if args.stability_runs < 2 and not args.skip_stability:
        raise SystemExit("--stability-runs must be at least 2 unless --skip-stability is used")
    if not args.confirm:
        planned = 4800 * 3 + (0 if args.skip_stability else 480 * (args.stability_runs - 1))
        print("This workflow will make paid API calls to OpenAI, Anthropic, and Google.")
        print(f"Planned model calls: {planned:,} (resume-safe; completed events are not called again).")
        print("Rerun with --confirm after adding all three API keys to .env.")
        raise SystemExit(2)

    ensure_keys()
    validate()
    providers = provider_defaults(args)
    full_eval_dirs: list[Path] = []

    start_time = datetime.now(timezone.utc).isoformat()
    plan_manifest_path = PACKAGE_ROOT / "results" / "all_experiments_manifest.json"
    plan = {
        "package_version": package_version(),
        "started_at_utc": start_time,
        "status": "running",
        "dataset_sha256": sha256_file(PACKAGE_ROOT / "data" / "events_public.jsonl"),
        "labels_sha256": sha256_file(PACKAGE_ROOT / "data" / "labels_private.csv"),
        "common_requested_settings": {
            "temperature": args.temperature,
            "top_p": args.top_p,
            "max_output_tokens": args.max_output_tokens,
            "max_retries": args.max_retries,
        },
        "provider_sampling_policy": {
            "openai": "temperature and top_p sent as requested",
            "anthropic": "temperature retained; top_p omitted because the API forbids sending both",
            "gemini": "temperature and top_p sent as requested",
        },
        "provider_runs": [cfg.__dict__ for cfg in providers],
        "stability": {"enabled": not args.skip_stability, "runs": args.stability_runs, "subset_events": 480},
        "expected_primary_and_comparison_events_per_provider": 4800,
    }
    write_json(plan_manifest_path, plan)

    # Full 4,800-event runs. Re-running this workflow is safe: each inference
    # runner skips every event already holding a terminal response record.
    for cfg in providers:
        run(inference_cmd(
            cfg,
            ids=None,
            temperature=args.temperature,
            top_p=args.top_p,
            max_output_tokens=args.max_output_tokens,
            max_retries=args.max_retries,
            overwrite=args.overwrite,
        ))
        run(evaluation_cmd(run_id=cfg.run_id, ids=None, scope_name="full_4800"))
        full_eval_dirs.append(PACKAGE_ROOT / "results" / cfg.run_id / "evaluation")

    comparison_dir = PACKAGE_ROOT / "results" / "model_comparison_full_4800"
    run([
        PYTHON,
        "scripts/compare_models.py",
        "--evaluation-dirs",
        *[str(path) for path in full_eval_dirs],
        "--out-dir",
        str(comparison_dir),
    ])

    stability_dir: Path | None = None
    stability_run_ids: list[str] = []
    if not args.skip_stability:
        ids = PACKAGE_ROOT / "data" / "stability_subset_ids.txt"
        primary = providers[0]
        first_eval = PACKAGE_ROOT / "results" / "stability_openai_from_primary" / "evaluation"
        run(evaluation_cmd(
            run_id=primary.run_id,
            ids=ids,
            scope_name="stability_480",
            out_dir=first_eval,
        ))
        stability_eval_dirs = [first_eval]
        stability_run_ids.append(primary.run_id)
        for index in range(2, args.stability_runs + 1):
            repeat_cfg = ProviderRun(
                "openai",
                primary.model,
                f"stability_openai_gpt41mini_r{index}",
                primary.timeout,
                primary.concurrency,
                primary.request_delay,
            )
            run(inference_cmd(
                repeat_cfg,
                ids=ids,
                temperature=args.temperature,
                top_p=args.top_p,
                max_output_tokens=args.max_output_tokens,
                max_retries=args.max_retries,
                overwrite=args.overwrite,
            ))
            run(evaluation_cmd(run_id=repeat_cfg.run_id, ids=ids, scope_name="stability_480"))
            stability_eval_dirs.append(PACKAGE_ROOT / "results" / repeat_cfg.run_id / "evaluation")
            stability_run_ids.append(repeat_cfg.run_id)
        stability_dir = PACKAGE_ROOT / "results" / "stability_summary"
        run([
            PYTHON,
            "scripts/evaluate_stability.py",
            "--evaluation-dirs",
            *[str(path) for path in stability_eval_dirs],
            "--out-dir",
            str(stability_dir),
        ])

    final_csv = PACKAGE_ROOT / "results" / "final_results_upload.csv"
    build_cmd = [
        PYTHON,
        "scripts/build_final_upload_csv.py",
        "--primary-evaluation-dir",
        str(full_eval_dirs[0]),
        "--provider-evaluation-dirs",
        *[str(path) for path in full_eval_dirs],
        "--model-comparison-dir",
        str(comparison_dir),
        "--output",
        str(final_csv),
    ]
    if stability_dir is not None:
        build_cmd.extend(["--stability-dir", str(stability_dir)])
    run(build_cmd)

    bundle = PACKAGE_ROOT / "results" / "results_upload_bundle.zip"
    # Mark the experiment plan complete before packaging so the manifest inside
    # the upload ZIP reflects the final state rather than "running".
    plan.update({
        "finished_at_utc": datetime.now(timezone.utc).isoformat(),
        "status": "complete",
        "full_evaluation_dirs": [str(path.relative_to(PACKAGE_ROOT)) for path in full_eval_dirs],
        "model_comparison_dir": str(comparison_dir.relative_to(PACKAGE_ROOT)),
        "stability_dir": str(stability_dir.relative_to(PACKAGE_ROOT)) if stability_dir else None,
        "final_results_upload_csv": str(final_csv.relative_to(PACKAGE_ROOT)),
        "results_upload_bundle": str(bundle.relative_to(PACKAGE_ROOT)),
    })
    write_json(plan_manifest_path, plan)

    package_cmd = [
        PYTHON,
        "scripts/package_results_for_upload.py",
        "--primary-run-id",
        providers[0].run_id,
        "--provider-run-ids",
        *[cfg.run_id for cfg in providers],
        "--model-comparison-dir",
        str(comparison_dir),
        "--output",
        str(bundle),
    ]
    if stability_dir is not None:
        package_cmd.extend([
            "--stability-dir", str(stability_dir),
            "--stability-run-ids", *stability_run_ids,
            "--extra-result-dirs", str(PACKAGE_ROOT / "results" / "stability_openai_from_primary"),
        ])
    if args.include_raw_outputs:
        package_cmd.append("--include-raw-outputs")
    run(package_cmd)

    print("\n=== ALL EXPERIMENTS COMPLETE ===")
    print(f"Upload bundle: {bundle}")
    print(f"Single consolidated CSV: {final_csv}")
    print("Do not upload .env or expose API keys.")


if __name__ == "__main__":
    main()
