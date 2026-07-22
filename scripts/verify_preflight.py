#!/usr/bin/env python3
"""Verify live provider preflight runs and write redacted JSON/CSV summaries."""
from __future__ import annotations

import argparse
import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"Expected JSON object: {path}")
    return value


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dirs", nargs="+", type=Path, required=True)
    parser.add_argument("--expected-events", type=int, default=3)
    parser.add_argument(
        "--expected-providers",
        nargs="+",
        default=["openai", "anthropic", "gemini"],
        choices=["openai", "anthropic", "gemini"],
        help="Provider set expected in the supplied run directories.",
    )
    parser.add_argument("--allow-non-success", action="store_true", help="Allow refusal/block/parse terminal statuses")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "results" / "preflight_summary")
    args = parser.parse_args()

    if args.expected_events <= 0:
        raise SystemExit("--expected-events must be positive")

    errors: list[str] = []
    rows: list[dict[str, Any]] = []
    providers: set[str] = set()
    for raw_dir in args.run_dirs:
        run_dir = raw_dir.resolve()
        summary_path = run_dir / "inference_summary.json"
        manifest_path = run_dir / "run_manifest.json"
        if not summary_path.is_file() or not manifest_path.is_file():
            errors.append(f"missing manifest/summary in {run_dir}")
            continue
        try:
            summary = load_json(summary_path)
            manifest = load_json(manifest_path)
        except Exception as exc:
            errors.append(f"cannot read {run_dir}: {type(exc).__name__}: {exc}")
            continue

        provider = str(manifest.get("provider", ""))
        if not provider:
            errors.append(f"missing provider in {manifest_path}")
        elif provider in providers:
            errors.append(f"duplicate provider preflight: {provider}")
        providers.add(provider)

        selected = int(summary.get("selected_event_count", -1))
        terminal = int(summary.get("terminal_event_count_in_scope", -1))
        missing = int(summary.get("missing_terminal_count", -1))
        success = int(summary.get("success_count", 0))
        status_counts = summary.get("status_counts", {})
        manifest_status = str(manifest.get("status", ""))
        if selected != args.expected_events:
            errors.append(f"{provider or run_dir.name}: selected={selected}, expected={args.expected_events}")
        if terminal != args.expected_events:
            errors.append(f"{provider or run_dir.name}: terminal={terminal}, expected={args.expected_events}")
        if missing != 0:
            errors.append(f"{provider or run_dir.name}: missing_terminal_count={missing}")
        if manifest_status != "complete":
            errors.append(f"{provider or run_dir.name}: manifest status={manifest_status!r}")
        if not args.allow_non_success and success != args.expected_events:
            errors.append(
                f"{provider or run_dir.name}: success={success}/{args.expected_events}; statuses={status_counts}"
            )

        rows.append({
            "provider": provider,
            "model_requested": manifest.get("model_requested"),
            "response_models_observed": ";".join(str(x) for x in manifest.get("response_models_observed", [])),
            "run_id": manifest.get("run_id"),
            "selected_events": selected,
            "terminal_events": terminal,
            "success_events": success,
            "missing_terminal_events": missing,
            "status_counts_json": json.dumps(status_counts, ensure_ascii=False, sort_keys=True),
            "input_tokens": summary.get("input_tokens"),
            "output_tokens": summary.get("output_tokens"),
            "total_tokens": summary.get("total_tokens"),
            "latency_seconds_mean": summary.get("latency_seconds_mean"),
            "manifest_status": manifest_status,
            "sdk_distribution": manifest.get("sdk_distribution"),
            "sdk_version": manifest.get("sdk_version"),
        })

    expected_providers = set(args.expected_providers)
    if providers != expected_providers:
        errors.append(f"provider set mismatch: found={sorted(providers)}, expected={sorted(expected_providers)}")

    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = out_dir / "preflight_summary.csv"
    json_path = out_dir / "preflight_summary.json"
    fields = list(rows[0].keys()) if rows else [
        "provider", "model_requested", "run_id", "selected_events", "terminal_events", "success_events"
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    json_path.write_text(json.dumps({
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        "valid": not errors,
        "expected_events_per_provider": args.expected_events,
        "expected_providers": sorted(expected_providers),
        "require_all_success": not args.allow_non_success,
        "errors": errors,
        "runs": rows,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if errors:
        print("Live preflight verification FAILED")
        for error in errors:
            print(f"- {error}")
        print(f"Report: {json_path}")
        raise SystemExit(1)
    print("Live preflight verification PASSED")
    for row in rows:
        print(
            f"- {row['provider']}: success={row['success_events']}/{row['selected_events']}, "
            f"model={row['model_requested']}"
        )
    print(f"CSV: {csv_path}")
    print(f"JSON: {json_path}")


if __name__ == "__main__":
    main()
