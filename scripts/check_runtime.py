#!/usr/bin/env python3
"""Validate the VM system-Python runtime, pinned dependencies, source imports, and .env.

This script intentionally imports only Python standard-library modules at module load
so it can explain missing or incompatible third-party dependencies instead of
crashing with a raw ImportError.
"""
from __future__ import annotations

import argparse
import importlib
import importlib.metadata
import json
import os
import re
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MIN_PYTHON = (3, 10)
LOCK_PATTERN = re.compile(r"^\s*([A-Za-z0-9_.-]+)==([^\s#]+)\s*(?:#.*)?$")
IMPORT_NAMES = {
    "openai": "openai",
    "anthropic": "anthropic",
    "google-genai": "google.genai",
    "pydantic": "pydantic",
    "python-dotenv": "dotenv",
    "tqdm": "tqdm",
}
REQUIRED_ENV_SETTINGS = (
    "OPENAI_MODEL",
    "ANTHROPIC_MODEL",
    "GEMINI_MODEL",
    "EXPERIMENT_TEMPERATURE",
    "EXPERIMENT_TOP_P",
    "EXPERIMENT_MAX_OUTPUT_TOKENS",
    "EXPERIMENT_MAX_RETRIES",
)
API_KEY_NAMES = ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_lock(path: Path) -> dict[str, str]:
    pinned: dict[str, str] = {}
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = LOCK_PATTERN.match(raw)
        if not match:
            raise ValueError(f"{path.name}:{line_no}: only exact name==version pins are supported: {raw!r}")
        name, version = match.groups()
        normalized = name.lower().replace("_", "-")
        if normalized in pinned:
            raise ValueError(f"{path.name}:{line_no}: duplicate distribution pin: {name}")
        pinned[normalized] = version
    if not pinned:
        raise ValueError(f"No pinned dependencies found in {path}")
    return pinned


def parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.exists():
        return values
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            raise ValueError(f"{path.name}:{line_no}: expected KEY=VALUE")
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise ValueError(f"{path.name}:{line_no}: invalid variable name {key!r}")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        values[key] = value
    return values


def is_virtual_environment() -> bool:
    """Return True when the selected interpreter is running inside any venv."""
    return Path(sys.prefix).resolve() != Path(getattr(sys, "base_prefix", sys.prefix)).resolve()


def compile_sources(root: Path) -> tuple[int, list[str]]:
    errors: list[str] = []
    compiled = 0
    excluded_parts = {".venv", "venv", "__pycache__", ".git", "results"}
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root)
        if any(part in excluded_parts for part in rel.parts):
            continue
        try:
            source = path.read_text(encoding="utf-8")
            compile(source, str(rel), "exec", dont_inherit=True)
            compiled += 1
        except Exception as exc:  # Syntax/encoding diagnostics are intentionally collected.
            errors.append(f"{rel}: {type(exc).__name__}: {exc}")
    return compiled, errors


def validate_numeric_env(values: dict[str, str], errors: list[str]) -> None:
    optional_tokens = {"", "none", "null", "omit", "default"}
    for key in ("EXPERIMENT_TEMPERATURE", "EXPERIMENT_TOP_P"):
        if key in values:
            raw = values[key].strip()
            if raw.lower() in optional_tokens:
                continue
            try:
                float(raw)
            except ValueError:
                errors.append(
                    f"{key} must be a number or one of omit/default/none/null, found {values[key]!r}"
                )
    for key in ("EXPERIMENT_MAX_OUTPUT_TOKENS", "EXPERIMENT_MAX_RETRIES"):
        if key in values and values[key]:
            try:
                if int(values[key]) <= 0:
                    raise ValueError
            except ValueError:
                errors.append(f"{key} must be a positive integer, found {values[key]!r}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--report", type=Path, default=None)
    parser.add_argument("--dependencies-only", action="store_true", help="Check Python and pinned packages only")
    parser.add_argument("--require-system-python", action="store_true", help="Reject virtual-environment interpreters")
    parser.add_argument("--require-api-keys", action="store_true")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args()

    root = args.root.resolve()
    report_path = (args.report or root / "runtime_validation_report.json").resolve()
    errors: list[str] = []
    warnings: list[str] = []
    checks: dict[str, Any] = {}

    python_ok = sys.version_info >= MIN_PYTHON
    if not python_ok:
        errors.append(
            f"Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]}+ is required; "
            f"current={sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
        )
    virtual_environment = is_virtual_environment()
    if args.require_system_python and virtual_environment:
        errors.append(
            "A virtual-environment interpreter is active, but VM system-Python mode is required. "
            f"executable={sys.executable}, prefix={sys.prefix}, "
            f"base_prefix={getattr(sys, 'base_prefix', sys.prefix)}"
        )
    checks["python"] = {
        "executable": sys.executable,
        "version": sys.version.split()[0],
        "minimum": ".".join(map(str, MIN_PYTHON)),
        "virtual_environment_active": virtual_environment,
        "system_python_mode": not virtual_environment,
        "prefix": sys.prefix,
        "base_prefix": getattr(sys, "base_prefix", sys.prefix),
    }

    lock_path = root / "requirements-lock.txt"
    pinned: dict[str, str] = {}
    try:
        pinned = parse_lock(lock_path)
    except Exception as exc:
        errors.append(f"requirements lock parse failure: {exc}")

    dependency_rows: list[dict[str, Any]] = []
    for normalized_name, expected in pinned.items():
        row: dict[str, Any] = {"distribution": normalized_name, "expected": expected}
        try:
            installed = importlib.metadata.version(normalized_name)
            row["installed"] = installed
            row["version_match"] = installed == expected
            if installed != expected:
                errors.append(f"{normalized_name}: expected {expected}, installed {installed}")
        except importlib.metadata.PackageNotFoundError:
            row.update({"installed": None, "version_match": False})
            errors.append(f"missing dependency: {normalized_name}=={expected}")
            dependency_rows.append(row)
            continue

        module_name = IMPORT_NAMES.get(normalized_name, normalized_name.replace("-", "_"))
        try:
            importlib.import_module(module_name)
            row["import"] = "ok"
        except Exception as exc:
            row["import"] = f"{type(exc).__name__}: {exc}"
            errors.append(f"cannot import {module_name} ({normalized_name}): {type(exc).__name__}: {exc}")
        dependency_rows.append(row)
    checks["dependencies"] = dependency_rows

    # Explicitly catches the exact failure reported by the user: Pydantic 1.x or
    # a broken installation that cannot provide ConfigDict.
    pydantic_api_ok = False
    try:
        from pydantic import BaseModel, ConfigDict, Field  # type: ignore

        class _Probe(BaseModel):
            model_config = ConfigDict(extra="forbid")
            value: str = Field(min_length=1)

        _Probe(value="ok").model_dump()
        pydantic_api_ok = True
    except Exception as exc:
        errors.append(f"Pydantic v2 API check failed: {type(exc).__name__}: {exc}")
    checks["pydantic_v2_api"] = pydantic_api_ok

    if not args.dependencies_only:
        compiled, compile_errors = compile_sources(root)
        checks["source_compile"] = {"files": compiled, "errors": compile_errors}
        errors.extend(f"source compile failure: {msg}" for msg in compile_errors)

        scripts_dir = root / "scripts"
        sys.path.insert(0, str(scripts_dir))
        try:
            schemas = importlib.import_module("schemas")
            schema = schemas.SecurityLogAnalysis.model_json_schema()
            required = list(schema.get("required", []))
            expected_fields = ["event_id", "intrusion", "technique", "tactic", "evidence", "confidence"]
            missing_fields = [field for field in expected_fields if field not in required]
            if missing_fields:
                errors.append(f"Structured-output schema missing required fields: {missing_fields}")
            checks["structured_output_schema"] = {
                "required_fields": required,
                "missing_expected_fields": missing_fields,
            }
        except Exception as exc:
            errors.append(f"schema import/generation failure: {type(exc).__name__}: {exc}")

        provider_rows: list[dict[str, Any]] = []
        try:
            registry = importlib.import_module("providers")
            for provider_name in ("openai", "anthropic", "gemini"):
                row: dict[str, Any] = {"provider": provider_name}
                try:
                    adapter = registry.create_provider(provider_name)
                    row.update({
                        "adapter": type(adapter).__name__,
                        "sdk_distribution": adapter.sdk_distribution,
                        "api_key_env": adapter.api_key_env,
                        "import": "ok",
                    })
                    # Client construction validates SDK method surfaces without a network call.
                    client = adapter.create_client(api_key="runtime-check-placeholder", timeout_seconds=5.0)
                    if provider_name == "openai":
                        method_ok = callable(getattr(getattr(client, "responses", None), "parse", None))
                    elif provider_name == "anthropic":
                        method_ok = callable(getattr(getattr(client, "messages", None), "parse", None))
                    else:
                        method_ok = callable(getattr(getattr(client, "models", None), "generate_content", None))
                    row["sdk_method_surface_ok"] = method_ok
                    if not method_ok:
                        errors.append(f"{provider_name}: expected structured-output SDK method is unavailable")

                    # Exercise Gemini's complete local request-serialization path
                    # without a network call. This catches the google-genai
                    # response_schema integer-enum failure before paid preflight.
                    if provider_name == "gemini" and method_ok:
                        from types import SimpleNamespace

                        captured: dict[str, Any] = {}
                        api_client = getattr(client, "_api_client", None)
                        original_request = getattr(api_client, "request", None)
                        if api_client is None or not callable(original_request):
                            raise RuntimeError("Gemini SDK internal request hook is unavailable for offline schema probe")

                        def _fake_request(method: str, path: str, request_dict: dict[str, Any], http_options: Any = None) -> Any:
                            captured.update({"method": method, "path": path, "request": request_dict})
                            response_body = json.dumps({
                                "candidates": [{
                                    "content": {"parts": [{"text": json.dumps({
                                        "event_id": "runtime-probe",
                                        "intrusion": 1,
                                        "technique": ["T1059"],
                                        "tactic": ["TA0002"],
                                        "evidence": ["cmd.exe"],
                                        "confidence": 0.8,
                                    })}]},
                                    "finishReason": "STOP",
                                }],
                                "usageMetadata": {
                                    "promptTokenCount": 1,
                                    "candidatesTokenCount": 1,
                                    "totalTokenCount": 2,
                                },
                                "modelVersion": "runtime-probe-model",
                            })
                            return SimpleNamespace(body=response_body, headers={})

                        api_client.request = _fake_request
                        try:
                            probe_result = adapter.call(
                                client,
                                model="runtime-probe-model",
                                system_prompt="Return the requested JSON object.",
                                user_prompt="Analyze this runtime probe.",
                                max_output_tokens=64,
                                temperature=0.1,
                                top_p=1.0,
                                reasoning_effort=None,
                                store=False,
                            )
                        finally:
                            api_client.request = original_request

                        generation_config = captured.get("request", {}).get("generationConfig", {})
                        json_schema = generation_config.get("responseJsonSchema")
                        numeric_enum = (
                            isinstance(json_schema, dict)
                            and json_schema.get("properties", {}).get("intrusion", {}).get("enum") == [0, 1]
                        )
                        transport_ok = (
                            "responseJsonSchema" in generation_config
                            and "responseSchema" not in generation_config
                            and numeric_enum
                        )
                        parsed_ok = (
                            probe_result.status == "success"
                            and isinstance(probe_result.parsed, dict)
                            and probe_result.parsed.get("intrusion") == 1
                        )
                        row.update({
                            "gemini_offline_transport_probe": "ok" if transport_ok and parsed_ok else "failed",
                            "gemini_schema_transport": "response_json_schema",
                            "gemini_integer_enum_preserved": numeric_enum,
                            "gemini_local_pydantic_validation_ok": parsed_ok,
                        })
                        if not transport_ok:
                            errors.append(
                                "gemini: offline request probe did not serialize responseJsonSchema with numeric enum [0, 1]"
                            )
                        if not parsed_ok:
                            errors.append(
                                f"gemini: offline response/Pydantic probe failed with status={probe_result.status!r}"
                            )

                    close = getattr(client, "close", None)
                    if callable(close):
                        close()
                except Exception as exc:
                    row["import"] = f"{type(exc).__name__}: {exc}"
                    errors.append(f"{provider_name} provider adapter check failed: {type(exc).__name__}: {exc}")
                provider_rows.append(row)
        except Exception as exc:
            errors.append(f"provider registry import failed: {type(exc).__name__}: {exc}")
        checks["provider_adapters"] = provider_rows

        env_path = root / ".env"
        env_values: dict[str, str] = {}
        try:
            env_values = parse_env_file(env_path)
        except Exception as exc:
            errors.append(f".env parse failure: {exc}")
        if not env_path.exists():
            warnings.append(".env is absent; copy .env.example to .env before paid API preflight/full execution")
        else:
            try:
                mode = stat.S_IMODE(env_path.stat().st_mode)
                if mode & 0o077:
                    warnings.append(f".env permissions are {oct(mode)}; chmod 600 .env is recommended")
            except OSError as exc:
                warnings.append(f"could not inspect .env permissions: {exc}")

        merged_values = dict(env_values)
        # Shell environment overrides .env, matching python-dotenv's default behavior.
        for key in set(REQUIRED_ENV_SETTINGS) | set(API_KEY_NAMES):
            if os.getenv(key) is not None:
                merged_values[key] = os.getenv(key, "")
        for key in REQUIRED_ENV_SETTINGS:
            if not merged_values.get(key, "").strip():
                warnings.append(f"{key} is empty or missing")
        validate_numeric_env(merged_values, errors)
        key_status = {key: bool(merged_values.get(key, "").strip()) for key in API_KEY_NAMES}
        if args.require_api_keys:
            missing_keys = [key for key, configured in key_status.items() if not configured]
            if missing_keys:
                errors.append("missing API keys: " + ", ".join(missing_keys))
        checks["environment"] = {
            "env_file_exists": env_path.exists(),
            "api_keys_configured": key_status,
            "models": {key: merged_values.get(key, "") for key in ("OPENAI_MODEL", "ANTHROPIC_MODEL", "GEMINI_MODEL")},
            "decoding": {key: merged_values.get(key, "") for key in REQUIRED_ENV_SETTINGS if key.startswith("EXPERIMENT_")},
            "secrets_redacted": True,
        }

    report = {
        "checked_at_utc": utc_now(),
        "package_root": root.name,
        "valid": not errors,
        "dependencies_only": args.dependencies_only,
        "errors": errors,
        "warnings": warnings,
        "checks": checks,
    }
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if not args.quiet:
        if errors:
            print("Runtime validation FAILED")
            for error in errors:
                print(f"- {error}")
        else:
            print("Runtime validation PASSED")
        for warning in warnings:
            print(f"WARNING: {warning}")
        print(f"Report: {report_path}")
    raise SystemExit(1 if errors else 0)


if __name__ == "__main__":
    main()
