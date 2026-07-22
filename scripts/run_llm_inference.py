#!/usr/bin/env python3
"""Run real API inference for OpenAI, Anthropic, or Gemini on public events.

Ground-truth labels are never loaded. Only `data/events_public.jsonl` or a
schema-compatible public event file is accepted. Every provider writes the same
normalized JSONL record format so one evaluation script can be used unchanged.

A response that reaches the model is terminal even when it is refused, blocked,
truncated, or cannot be parsed. Only transport/rate-limit/server failures are
retried. This prevents response cherry-picking while allowing safe resume.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import importlib.metadata
import json
import os
import platform
import random
import statistics
import sys
import threading
import time
from datetime import date, datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Iterable

from dotenv import load_dotenv
from tqdm import tqdm

from common import (
    PACKAGE_ROOT,
    append_jsonl,
    iter_jsonl,
    package_version,
    portable_path,
    read_id_file,
    sha256_file,
    sha256_text,
    write_json,
)
from providers import TERMINAL_OUTPUT_STATUSES, create_provider

FORBIDDEN_INPUT_KEYS = {
    "intrusion",
    "technique",
    "tactic",
    "candidate_techniques",
    "candidate_techniques_json",
    "primary_technique",
    "primary_tactic",
    "obfuscation",
    "obfuscation_level",
    "condition",
    "template_split",
    "is_ambiguous",
    "benign_subtype",
    "rule_covered",
    "gold_evidence",
    "gold_evidence_json",
    "label",
    "truth",
    "target",
}

DEFAULT_MODELS = {
    "openai": "gpt-4.1-mini-2025-04-14",
    "anthropic": "claude-haiku-4-5-20251001",
    "gemini": "gemini-3.1-flash-lite",
}
MODEL_ENV = {
    "openai": "OPENAI_MODEL",
    "anthropic": "ANTHROPIC_MODEL",
    "gemini": "GEMINI_MODEL",
}
TIMEOUT_ENV = {
    "openai": "OPENAI_TIMEOUT_SECONDS",
    "anthropic": "ANTHROPIC_TIMEOUT_SECONDS",
    "gemini": "GEMINI_TIMEOUT_SECONDS",
}
CONCURRENCY_ENV = {
    "openai": "OPENAI_CONCURRENCY",
    "anthropic": "ANTHROPIC_CONCURRENCY",
    "gemini": "GEMINI_CONCURRENCY",
}
DELAY_ENV = {
    "openai": "OPENAI_REQUEST_DELAY_SECONDS",
    "anthropic": "ANTHROPIC_REQUEST_DELAY_SECONDS",
    "gemini": "GEMINI_REQUEST_DELAY_SECONDS",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {str(k): json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [json_safe(v) for v in value]
    if hasattr(value, "model_dump"):
        return json_safe(value.model_dump())
    return str(value)


def parse_optional_float(value: str | float | None) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = value.strip()
    if text.lower() in {"", "none", "null", "omit", "default"}:
        return None
    return float(text)


def resolve_sampling_settings(
    provider_name: str,
    temperature: float | None,
    top_p: float | None,
) -> tuple[float | None, float | None, str]:
    """Return provider-compatible effective sampling parameters.

    Claude Haiku 4.5 rejects requests that explicitly provide both
    ``temperature`` and ``top_p``. The experiment therefore keeps the common
    requested values (temperature=0.1, top_p=1.0) but omits ``top_p`` only for
    Anthropic requests. OpenAI and Gemini receive both requested values. Both
    requested and effective values are recorded in every run manifest.
    """
    if provider_name == "anthropic" and temperature is not None and top_p is not None:
        return (
            temperature,
            None,
            "anthropic_temperature_only_top_p_omitted_when_both_requested",
        )
    return temperature, top_p, "as_requested"


def normalize_reasoning_effort(value: str | None) -> str | None:
    if value is None:
        return None
    text = value.strip().lower()
    if text in {"", "omit", "default", "null"}:
        return None
    return text


def parse_bool(value: str | bool | None, *, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = value.strip().lower()
    if text in {"1", "true", "yes", "y", "on"}:
        return True
    if text in {"0", "false", "no", "n", "off"}:
        return False
    raise ValueError(f"Invalid boolean value: {value!r}")


def recursive_keys(value: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(value, dict):
        for key, child in value.items():
            keys.add(str(key))
            keys.update(recursive_keys(child))
    elif isinstance(value, list):
        for child in value:
            keys.update(recursive_keys(child))
    return keys


def load_existing_terminal_ids(path: Path) -> set[str]:
    if not path.exists():
        return set()
    latest: dict[str, str] = {}
    for row in iter_jsonl(path):
        event_id = str(row.get("event_id", ""))
        if event_id:
            latest[event_id] = str(row.get("status", ""))
    return {event_id for event_id, status in latest.items() if status in TERMINAL_OUTPUT_STATUSES}


def assert_public_event(event: dict[str, Any]) -> None:
    forbidden = FORBIDDEN_INPUT_KEYS.intersection(recursive_keys(event))
    if forbidden:
        raise ValueError(
            f"Input event {event.get('event_id')} contains private/evaluation keys: {sorted(forbidden)}. "
            "Use data/events_public.jsonl, not labels_private.csv or a merged file."
        )
    required = {"event_id", "log_source", "message"}
    missing = required.difference(event)
    if missing:
        raise ValueError(f"Input event is missing required public keys {sorted(missing)}: {event}")


def render_user_prompt(template: str, event: dict[str, Any]) -> str:
    event_json = json.dumps(event, ensure_ascii=False, sort_keys=True)
    return template.replace("{{EVENT_JSON}}", event_json)


def percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * q
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] * (1 - fraction) + ordered[upper] * fraction


def summarize_outputs(path: Path) -> dict[str, Any]:
    latest: dict[str, dict[str, Any]] = {}
    if path.exists():
        for row in iter_jsonl(path):
            event_id = str(row.get("event_id", ""))
            if event_id:
                latest[event_id] = row
    rows = list(latest.values())
    status_counts: dict[str, int] = {}
    for row in rows:
        status = str(row.get("status", "unknown"))
        status_counts[status] = status_counts.get(status, 0) + 1
    latencies = [float(r["latency_seconds"]) for r in rows if isinstance(r.get("latency_seconds"), (int, float))]
    attempts = [int(r.get("attempt_count", 0)) for r in rows]

    def token_sum(name: str) -> int:
        total = 0
        for row in rows:
            usage = row.get("usage") or {}
            value = usage.get(name)
            if isinstance(value, int):
                total += value
        return total

    return {
        "unique_output_events": len(rows),
        "status_counts": status_counts,
        "success_count": status_counts.get("success", 0),
        "refusal_count": status_counts.get("refusal", 0),
        "safety_block_count": status_counts.get("safety_block", 0),
        "incomplete_count": status_counts.get("incomplete", 0),
        "parse_error_count": status_counts.get("parse_error", 0),
        "failed_response_count": status_counts.get("failed_response", 0),
        "input_tokens": token_sum("input_tokens"),
        "output_tokens": token_sum("output_tokens"),
        "total_tokens": token_sum("total_tokens"),
        "reasoning_tokens": token_sum("reasoning_tokens"),
        "cached_input_tokens": token_sum("cached_input_tokens"),
        "latency_seconds_mean": round(statistics.mean(latencies), 6) if latencies else None,
        "latency_seconds_p50": round(percentile(latencies, 0.50) or 0.0, 6) if latencies else None,
        "latency_seconds_p95": round(percentile(latencies, 0.95) or 0.0, 6) if latencies else None,
        "attempt_count_mean": round(statistics.mean(attempts), 6) if attempts else None,
        "events_requiring_retry": sum(attempt > 1 for attempt in attempts),
    }


def retry_after_seconds(exc: Exception, attempt: int) -> float:
    response = getattr(exc, "response", None)
    headers = getattr(response, "headers", None)
    if headers:
        for key in ("retry-after", "Retry-After"):
            value = headers.get(key)
            if value:
                try:
                    return min(300.0, max(0.0, float(value)))
                except (TypeError, ValueError):
                    pass
    return min(60.0, (2 ** max(0, attempt - 1)) + random.random())


def chunks(items: list[dict[str, Any]], size: int) -> Iterable[list[dict[str, Any]]]:
    for start in range(0, len(items), size):
        yield items[start : start + size]


def main() -> None:
    load_dotenv(PACKAGE_ROOT / ".env")
    default_run_id = datetime.now(timezone.utc).strftime("run_%Y%m%dT%H%M%SZ")

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", choices=["openai", "anthropic", "gemini"], default="openai")
    parser.add_argument("--input", type=Path, default=PACKAGE_ROOT / "data" / "events_public.jsonl")
    parser.add_argument("--output", type=Path, default=None, help="Defaults to results/<run-id>/llm_outputs.jsonl")
    parser.add_argument("--run-id", default=default_run_id)
    parser.add_argument("--model", default=None)
    parser.add_argument("--ids", type=Path, default=None, help="Optional text file containing event IDs to run")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--temperature", type=parse_optional_float, default=None, help="Float or omit")
    parser.add_argument("--top-p", type=parse_optional_float, default=None, help="Float or omit")
    parser.add_argument("--max-output-tokens", type=int, default=None)
    parser.add_argument("--reasoning-effort", default=None, help="OpenAI-only; omit by default")
    parser.add_argument(
        "--store",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="OpenAI response storage; default false. Ignored by other providers.",
    )
    parser.add_argument("--timeout", type=float, default=None)
    parser.add_argument("--max-retries", type=int, default=int(os.getenv("EXPERIMENT_MAX_RETRIES", "5")))
    parser.add_argument("--request-delay", type=float, default=None)
    parser.add_argument("--concurrency", type=int, default=None)
    parser.add_argument("--overwrite", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    provider_name = args.provider
    model = args.model or os.getenv(MODEL_ENV[provider_name], DEFAULT_MODELS[provider_name])
    requested_temperature = (
        args.temperature
        if args.temperature is not None
        else parse_optional_float(os.getenv("EXPERIMENT_TEMPERATURE", "0.1"))
    )
    requested_top_p = (
        args.top_p
        if args.top_p is not None
        else parse_optional_float(os.getenv("EXPERIMENT_TOP_P", "1.0"))
    )
    temperature, top_p, sampling_parameter_policy = resolve_sampling_settings(
        provider_name, requested_temperature, requested_top_p
    )
    if (temperature, top_p) != (requested_temperature, requested_top_p):
        print(
            "Sampling compatibility adjustment: "
            f"provider={provider_name}, requested_temperature={requested_temperature}, "
            f"requested_top_p={requested_top_p}, effective_temperature={temperature}, "
            f"effective_top_p={top_p}, policy={sampling_parameter_policy}",
            file=sys.stderr,
        )
    max_output_tokens = args.max_output_tokens or int(os.getenv("EXPERIMENT_MAX_OUTPUT_TOKENS", "512"))
    reasoning_effort = normalize_reasoning_effort(args.reasoning_effort or os.getenv("OPENAI_REASONING_EFFORT", "omit"))
    store = args.store if args.store is not None else parse_bool(os.getenv("OPENAI_STORE"), default=False)
    timeout = args.timeout or float(os.getenv(TIMEOUT_ENV[provider_name], "120"))
    request_delay = args.request_delay if args.request_delay is not None else float(os.getenv(DELAY_ENV[provider_name], "0"))
    concurrency = args.concurrency or int(os.getenv(CONCURRENCY_ENV[provider_name], "2"))

    if provider_name != "openai":
        reasoning_effort = None
        store = False
    if max_output_tokens <= 0:
        raise SystemExit("--max-output-tokens must be positive")
    if args.max_retries <= 0:
        raise SystemExit("--max-retries must be positive")
    if timeout <= 0:
        raise SystemExit("--timeout must be positive")
    if concurrency <= 0:
        raise SystemExit("--concurrency must be positive")
    if request_delay < 0:
        raise SystemExit("--request-delay must be non-negative")

    input_path = args.input.resolve()
    output_path = (args.output or (PACKAGE_ROOT / "results" / args.run_id / "llm_outputs.jsonl")).resolve()
    run_dir = output_path.parent
    error_path = run_dir / "inference_errors.jsonl"
    manifest_path = run_dir / "run_manifest.json"
    summary_path = run_dir / "inference_summary.json"

    events = list(iter_jsonl(input_path))
    for event in events:
        assert_public_event(event)
    event_ids = [str(event["event_id"]) for event in events]
    if len(set(event_ids)) != len(event_ids):
        raise SystemExit("Input contains duplicate event_id values")
    selected_ids = read_id_file(args.ids.resolve() if args.ids else None)
    if selected_ids is not None:
        available = set(event_ids)
        unknown = selected_ids.difference(available)
        if unknown:
            raise SystemExit(f"ID file contains {len(unknown)} unknown IDs, e.g. {sorted(unknown)[:5]}")
        events = [event for event in events if str(event["event_id"]) in selected_ids]
    if args.limit is not None:
        if args.limit <= 0:
            raise SystemExit("--limit must be positive")
        events = events[: args.limit]
    if not events:
        raise SystemExit("No events selected")

    system_prompt_path = PACKAGE_ROOT / "prompts" / "evidence_first_system.txt"
    user_prompt_path = PACKAGE_ROOT / "prompts" / "evidence_first_user.txt"
    system_prompt = system_prompt_path.read_text(encoding="utf-8").strip()
    user_template = user_prompt_path.read_text(encoding="utf-8").strip()

    if args.dry_run:
        preview = render_user_prompt(user_template, events[0])
        print(f"=== PROVIDER / MODEL ===\n{provider_name} / {model}")
        print("\n=== REQUESTED / EFFECTIVE SAMPLING ===")
        print(
            f"requested temperature={requested_temperature}, top_p={requested_top_p}; "
            f"effective temperature={temperature}, top_p={top_p}; "
            f"policy={sampling_parameter_policy}"
        )
        print("\n=== SYSTEM PROMPT ===")
        print(system_prompt)
        print("\n=== USER PROMPT PREVIEW ===")
        print(preview)
        print("\nNo API call was made and no result directory was created.")
        return

    run_dir.mkdir(parents=True, exist_ok=True)
    if args.overwrite:
        for path in (output_path, error_path, manifest_path, summary_path):
            if path.exists():
                path.unlink()

    adapter = create_provider(provider_name)
    api_key = os.getenv(adapter.api_key_env, "").strip()
    if not api_key:
        raise SystemExit(f"{adapter.api_key_env} is not set. Copy .env.example to .env and add your key.")

    completed_ids = load_existing_terminal_ids(output_path)
    pending = [event for event in events if str(event["event_id"]) not in completed_ids]
    selected_event_ids_sha256 = sha256_text("\n".join(sorted(str(event["event_id"]) for event in events)))
    settings_signature = {
        "provider": provider_name,
        "model_requested": model,
        "temperature_requested": requested_temperature,
        "top_p_requested": requested_top_p,
        "temperature": temperature,
        "top_p": top_p,
        "sampling_parameter_policy": sampling_parameter_policy,
        "max_output_tokens": max_output_tokens,
        "reasoning_effort": reasoning_effort,
        "store": store,
        "dataset_sha256": sha256_file(input_path),
        "selected_event_ids_sha256": selected_event_ids_sha256,
        "system_prompt_sha256": sha256_text(system_prompt),
        "user_prompt_template_sha256": sha256_text(user_template),
    }

    existing_manifest: dict[str, Any] = {}
    invocation_started_at = utc_now()
    if manifest_path.exists() and not args.overwrite:
        existing_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        mismatches = [key for key, value in settings_signature.items() if existing_manifest.get(key) != value]
        if mismatches:
            raise SystemExit(
                "Existing run_manifest.json has incompatible settings: " + ", ".join(mismatches) + ". "
                "Use a new --run-id/--output or pass --overwrite."
            )

    sdk_version = importlib.metadata.version(adapter.sdk_distribution)
    manifest: dict[str, Any] = {
        "run_id": args.run_id,
        "started_at_utc": existing_manifest.get("started_at_utc", invocation_started_at),
        "last_invocation_started_at_utc": invocation_started_at,
        "resume_count": int(existing_manifest.get("resume_count", 0)) + int(bool(existing_manifest)),
        "status": "running",
        "api": adapter.api_name,
        "structured_output_transport": getattr(adapter, "structured_output_transport", "provider_default"),
        "api_key_environment_variable": adapter.api_key_env,
        "sdk_distribution": adapter.sdk_distribution,
        "sdk_version": sdk_version,
        **settings_signature,
        "timeout_seconds": timeout,
        "max_retries_per_event": args.max_retries,
        "request_delay_seconds": request_delay,
        "concurrency": concurrency,
        "input_path": portable_path(input_path),
        "output_path": portable_path(output_path),
        "id_subset_path": portable_path(args.ids.resolve()) if args.ids else None,
        "selected_event_count": len(events),
        "already_terminal_count": len(events) - len(pending),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "package_version": package_version(),
        "label_leakage_guard": "runner recursively rejects private labels and experimental-condition keys",
        "response_selection_policy": (
            "One terminal model response per event. Refusal, safety block, truncation, or parse error is retained; "
            "only transport/rate-limit/server failures are retried."
        ),
    }
    write_json(manifest_path, manifest)

    thread_local = threading.local()
    stop_event = threading.Event()

    def get_client() -> Any:
        client = getattr(thread_local, "client", None)
        if client is None:
            client = adapter.create_client(api_key=api_key, timeout_seconds=timeout)
            thread_local.client = client
        return client

    def process_event(event: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        if stop_event.is_set():
            return "cancelled", {"event_id": str(event["event_id"])}
        event_id = str(event["event_id"])
        user_prompt = render_user_prompt(user_template, event)
        started = time.perf_counter()
        last_error: Exception | None = None
        attempt_used = 0

        for attempt in range(1, args.max_retries + 1):
            attempt_used = attempt
            try:
                result = adapter.call(
                    get_client(),
                    model=model,
                    system_prompt=system_prompt,
                    user_prompt=user_prompt,
                    max_output_tokens=max_output_tokens,
                    temperature=temperature,
                    top_p=top_p,
                    reasoning_effort=reasoning_effort,
                    store=store,
                )
                latency = time.perf_counter() - started
                record = {
                    "run_id": args.run_id,
                    "provider": provider_name,
                    "api": adapter.api_name,
                    "event_id": event_id,
                    "status": result.status,
                    "model_requested": model,
                    "model_returned": result.model_returned or model,
                    "response_id": result.response_id,
                    "response_created_at": json_safe(result.response_created_at),
                    "response_status": result.response_status,
                    "stop_reason": result.stop_reason,
                    "received_at_utc": utc_now(),
                    "attempt_count": attempt_used,
                    "latency_seconds": round(latency, 6),
                    "parsed": json_safe(result.parsed),
                    "raw_output_text": result.raw_output_text,
                    "refusal": result.refusal,
                    "usage": json_safe(result.usage),
                    "provider_metadata": json_safe(result.provider_metadata),
                    "event_payload_sha256": sha256_text(json.dumps(event, ensure_ascii=False, sort_keys=True)),
                    "rendered_user_prompt_sha256": sha256_text(user_prompt),
                    "request_settings": {
                        "temperature_requested": requested_temperature,
                        "top_p_requested": requested_top_p,
                        "temperature": temperature,
                        "top_p": top_p,
                        "sampling_parameter_policy": sampling_parameter_policy,
                        "max_output_tokens": max_output_tokens,
                        "reasoning_effort": reasoning_effort,
                        "store": store if provider_name == "openai" else "not_applicable",
                    },
                }
                if request_delay > 0:
                    time.sleep(request_delay)
                return "terminal", record
            except Exception as exc:  # Provider adapters classify retryable and fatal errors.
                last_error = exc
                if adapter.is_transient_error(exc):
                    if attempt < args.max_retries:
                        time.sleep(retry_after_seconds(exc, attempt))
                        continue
                    latency = time.perf_counter() - started
                    return "request_error", {
                        "run_id": args.run_id,
                        "provider": provider_name,
                        "event_id": event_id,
                        "model_requested": model,
                        "attempt_count": attempt_used,
                        "latency_seconds": round(latency, 6),
                        "error_type": type(exc).__name__,
                        "error_message": str(exc),
                        "timestamp_utc": utc_now(),
                        "retryable": True,
                    }
                latency = time.perf_counter() - started
                return "fatal_error", {
                    "run_id": args.run_id,
                    "provider": provider_name,
                    "event_id": event_id,
                    "model_requested": model,
                    "attempt_count": attempt_used,
                    "latency_seconds": round(latency, 6),
                    "error_type": type(exc).__name__,
                    "error_message": str(exc),
                    "timestamp_utc": utc_now(),
                    "retryable": False,
                }

        raise AssertionError(f"Unreachable retry loop; last_error={last_error}")

    new_status_counts: dict[str, int] = {}
    request_failure_count = 0
    fatal_error: dict[str, Any] | None = None
    response_models: set[str] = set(str(x) for x in existing_manifest.get("response_models_observed", []) if x)
    if output_path.exists():
        for prior in iter_jsonl(output_path):
            returned = prior.get("model_returned")
            if returned:
                response_models.add(str(returned))

    if pending:
        batch_size = max(concurrency, concurrency * 4)
        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency, thread_name_prefix=provider_name) as executor:
            progress = tqdm(total=len(pending), desc=f"{provider_name} inference [{model}]", unit="event")
            try:
                for batch in chunks(pending, batch_size):
                    if fatal_error is not None:
                        break
                    futures = {executor.submit(process_event, event): event for event in batch}
                    for future in concurrent.futures.as_completed(futures):
                        kind, payload = future.result()
                        if kind == "terminal":
                            append_jsonl(output_path, payload)
                            status = str(payload["status"])
                            new_status_counts[status] = new_status_counts.get(status, 0) + 1
                            if payload.get("model_returned"):
                                response_models.add(str(payload["model_returned"]))
                        elif kind == "request_error":
                            append_jsonl(error_path, payload)
                            request_failure_count += 1
                        elif kind == "fatal_error":
                            append_jsonl(error_path, payload)
                            fatal_error = payload
                            stop_event.set()
                        progress.update(1)
                    if fatal_error is not None:
                        for future in futures:
                            future.cancel()
                        break
            finally:
                progress.close()

    output_summary = summarize_outputs(output_path)
    terminal_ids = load_existing_terminal_ids(output_path)
    selected_id_set = {str(event["event_id"]) for event in events}
    missing_terminal_ids = sorted(selected_id_set - terminal_ids)
    write_json(summary_path, {
        **output_summary,
        "selected_event_count": len(events),
        "terminal_event_count_in_scope": len(selected_id_set & terminal_ids),
        "missing_terminal_count": len(missing_terminal_ids),
        "missing_terminal_examples": missing_terminal_ids[:20],
        "new_status_counts": new_status_counts,
        "new_request_failure_count": request_failure_count,
        "fatal_error": fatal_error,
    })

    final_status = "complete"
    if fatal_error is not None:
        final_status = "fatal_error"
    elif missing_terminal_ids:
        final_status = "incomplete"
    manifest.update({
        "finished_at_utc": utc_now(),
        "status": final_status,
        "new_status_counts": new_status_counts,
        "new_request_failure_count": request_failure_count,
        "fatal_error": fatal_error,
        "response_models_observed": sorted(response_models),
        "final_output_sha256": sha256_file(output_path) if output_path.exists() else None,
        "total_terminal_count": len(selected_id_set & terminal_ids),
        "missing_terminal_count": len(missing_terminal_ids),
        "inference_summary_path": portable_path(summary_path),
    })
    write_json(manifest_path, manifest)

    print(f"Output: {output_path}")
    print(f"Manifest: {manifest_path}")
    print(f"Inference summary: {summary_path}")
    print(f"New terminal statuses: {new_status_counts}")
    if fatal_error is not None:
        print(
            f"Fatal provider/configuration error: {fatal_error['error_type']}: {fatal_error['error_message']}",
            file=sys.stderr,
        )
        raise SystemExit(3)
    if missing_terminal_ids:
        print(
            f"{len(missing_terminal_ids)} events remain without a terminal response. "
            "Rerun the identical command to resume only those events.",
            file=sys.stderr,
        )
        raise SystemExit(2)


if __name__ == "__main__":
    main()
