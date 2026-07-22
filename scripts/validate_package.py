#!/usr/bin/env python3
"""Validate the re-experiment package without making any API request."""
from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from common import PACKAGE_ROOT, iter_jsonl, load_json, read_id_file, sha256_file, write_json

FORBIDDEN_PUBLIC_KEYS = {
    "intrusion", "technique", "tactic", "candidate_techniques", "candidate_techniques_json",
    "primary_technique", "primary_tactic", "obfuscation", "obfuscation_level", "condition",
    "template_split", "is_ambiguous", "benign_subtype", "rule_covered", "gold_evidence",
    "gold_evidence_json", "label", "truth", "target",
}

REQUIRED_FILES = [
    "VERSION",
    "README.md",
    "QUICKSTART_KO.txt",
    "RUN_ALL_WINDOWS.ps1",
    "RUN_ALL_WINDOWS.bat",
    "RUN_ALL_LINUX_MAC.sh",
    "ALL_IN_ONE_UBUNTU.sh",
    "LICENSE",
    "requirements.txt",
    "requirements-lock.txt",
    ".env.example",
    "config/attack_mapping_v19_1.json",
    "config/sanity_rules.json",
    "config/validator_policy.json",
    "prompts/evidence_first_system.txt",
    "prompts/evidence_first_user.txt",
    "data/events_public.jsonl",
    "data/labels_private.csv",
    "data/dataset_manifest.json",
    "data/dataset_profile.csv",
    "data/template_catalog.csv",
    "data/table_4_label_distribution.csv",
    "data/table_5_cross_distribution.csv",
    "data/smoke_subset_ids.txt",
    "data/stability_subset_ids.txt",
    "data/model_comparison_subset_ids.txt",
    "data/sanity_rule_catalog.csv",
    "data/validator_rule_catalog.csv",
    "data/structured_output_schema.csv",
    "data/method_configuration_table.csv",
    "data/attack_mapping_table.csv",
    "data/static_method_tables_manifest.json",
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
    "docs/EXPERIMENT_PROTOCOL_KO.md",
    "docs/DATA_DICTIONARY_KO.md",
    "docs/PAPER_UPDATE_MAP_KO.md",
    "docs/REVIEWER_COMMENT_IMPLEMENTATION_MAP_KO.md",
    "docs/RESULTS_UPLOAD_GUIDE_KO.md",
    "docs/MULTI_PROVIDER_RUN_KO.md",
    "docs/ALL_IN_ONE_UBUNTU_KO.md",
    "templates/final_results_upload_schema.csv",
    "checksums.sha256",
    "scripts/generate_dataset.py",
    "scripts/generate_checksums.py",
    "scripts/run_llm_inference.py",
    "scripts/evaluate_pipeline.py",
    "scripts/evaluate_stability.py",
    "scripts/compare_models.py",
    "scripts/build_final_upload_csv.py",
    "scripts/package_results_for_upload.py",
    "scripts/run_workflow.py",
    "scripts/check_runtime.py",
    "scripts/verify_preflight.py",
    "scripts/providers/__init__.py",
    "scripts/providers/base.py",
    "scripts/providers/openai_provider.py",
    "scripts/providers/anthropic_provider.py",
    "scripts/providers/gemini_provider.py",
    "tests/test_package.py",
]


def recursive_keys(value: Any) -> set[str]:
    result: set[str] = set()
    if isinstance(value, dict):
        for key, child in value.items():
            result.add(str(key))
            result.update(recursive_keys(child))
    elif isinstance(value, list):
        for child in value:
            result.update(recursive_keys(child))
    return result


def read_labels(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def check_subset(path: Path, all_ids: set[str], expected_count: int, errors: list[str]) -> None:
    ids = read_id_file(path)
    if ids is None:
        errors.append(f"could not read subset file: {path}")
        return
    if len(ids) != expected_count:
        errors.append(f"{path.name}: expected {expected_count} unique IDs, found {len(ids)}")
    unknown = ids - all_ids
    if unknown:
        errors.append(f"{path.name}: contains unknown IDs {sorted(unknown)[:5]}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=PACKAGE_ROOT)
    parser.add_argument("--report", type=Path, default=None)
    args = parser.parse_args()
    root = args.root.resolve()
    report_path = (args.report or root / "package_validation_report.json").resolve()

    errors: list[str] = []
    warnings: list[str] = []
    checks: dict[str, Any] = {}

    missing = [rel for rel in REQUIRED_FILES if not (root / rel).exists()]
    if missing:
        errors.extend(f"missing required file: {rel}" for rel in missing)
    checks["required_files"] = {"expected": len(REQUIRED_FILES), "missing": missing}

    if (root / ".env").exists():
        warnings.append("local .env detected; this is allowed for execution but must never be shared or added to an archive")
    env_example = (root / ".env.example").read_text(encoding="utf-8") if (root / ".env.example").exists() else ""
    if "OPENAI_STORE=false" not in env_example:
        errors.append(".env.example must set OPENAI_STORE=false for the default research workflow")
    for key_name in ("OPENAI_API_KEY=", "ANTHROPIC_API_KEY=", "GEMINI_API_KEY="):
        if key_name not in env_example:
            errors.append(f".env.example is missing {key_name}")
    for model_name in ("OPENAI_MODEL=", "ANTHROPIC_MODEL=", "GEMINI_MODEL="):
        if model_name not in env_example:
            errors.append(f".env.example is missing {model_name}")

    requirements_text = (root / "requirements-lock.txt").read_text(encoding="utf-8") if (root / "requirements-lock.txt").exists() else ""
    for distribution in ("openai==", "anthropic==", "google-genai==", "pydantic=="):
        if distribution not in requirements_text:
            errors.append(f"requirements-lock.txt is missing pinned dependency {distribution}")
    result_files = [p for p in (root / "results").rglob("*") if p.is_file() and p.name != ".gitkeep"] if (root / "results").exists() else []
    if result_files:
        warnings.append(f"results directory contains {len(result_files)} non-placeholder files; verify no API key or unintended run data before sharing")

    version = (root / "VERSION").read_text(encoding="utf-8").strip() if (root / "VERSION").exists() else ""

    try:
        events = list(iter_jsonl(root / "data" / "events_public.jsonl"))
        labels = read_labels(root / "data" / "labels_private.csv")
    except Exception as exc:
        errors.append(f"dataset read failure: {exc}")
        events, labels = [], []

    event_ids = [str(row.get("event_id", "")) for row in events]
    label_ids = [str(row.get("event_id", "")) for row in labels]
    if len(events) != 4800:
        errors.append(f"expected 4800 public events, found {len(events)}")
    if len(labels) != 4800:
        errors.append(f"expected 4800 private label rows, found {len(labels)}")
    if len(set(event_ids)) != len(event_ids):
        errors.append("duplicate event_id in events_public.jsonl")
    if len(set(label_ids)) != len(label_ids):
        errors.append("duplicate event_id in labels_private.csv")
    if set(event_ids) != set(label_ids):
        errors.append("public and private event ID sets differ")

    leak_events: list[dict[str, Any]] = []
    for event in events:
        forbidden = recursive_keys(event) & FORBIDDEN_PUBLIC_KEYS
        if forbidden:
            leak_events.append({"event_id": event.get("event_id"), "keys": sorted(forbidden)})
            if len(leak_events) >= 10:
                break
    if leak_events:
        errors.append(f"public dataset contains forbidden/private keys: {leak_events}")

    attack = [r for r in labels if r.get("intrusion") == "1"]
    benign = [r for r in labels if r.get("intrusion") == "0"]
    tech = Counter(r.get("primary_technique") for r in attack)
    obf = Counter(r.get("obfuscation_level") for r in attack)
    sources = Counter(r.get("log_source") for r in labels)
    splits = Counter(r.get("template_split") for r in attack)
    benign_subtypes = Counter(r.get("benign_subtype") for r in benign)
    ambiguous_count = sum(str(r.get("is_ambiguous", "")).lower() == "true" for r in attack)
    if len(attack) != 3600 or len(benign) != 1200:
        errors.append(f"attack/benign counts are {len(attack)}/{len(benign)}, expected 3600/1200")
    if tech != Counter({"T1059": 900, "T1190": 900, "T1047": 900, "T1071": 900}):
        errors.append(f"Technique distribution mismatch: {dict(tech)}")
    if obf != Counter({"None": 1033, "Easy": 1209, "Medium": 648, "Hard": 710}):
        errors.append(f"obfuscation distribution mismatch: {dict(obf)}")
    if sources != Counter({"WAF": 1200, "EDR": 2400, "Proxy": 1200}):
        errors.append(f"log-source distribution mismatch: {dict(sources)}")
    if splits != Counter({"seen": 2520, "unseen": 1080}):
        errors.append(f"template split distribution mismatch: {dict(splits)}")
    if benign_subtypes != Counter({"near_miss": 600, "routine": 600}):
        errors.append(f"benign subtype distribution mismatch: {dict(benign_subtypes)}")
    if ambiguous_count != 360:
        errors.append(f"expected 360 ambiguous attack events, found {ambiguous_count}")

    event_by_id = {str(row.get("event_id", "")): row for row in events}
    label_integrity_errors: list[str] = []
    for label in labels:
        event_id = str(label.get("event_id", ""))
        event = event_by_id.get(event_id)
        if event is None:
            continue
        try:
            candidates = json.loads(label.get("candidate_techniques_json", "[]"))
            evidence = json.loads(label.get("gold_evidence_json", "[]"))
        except json.JSONDecodeError as exc:
            label_integrity_errors.append(f"{event_id}: invalid JSON list field: {exc}")
            continue
        if not isinstance(candidates, list) or not candidates or candidates[0] != label.get("primary_technique"):
            label_integrity_errors.append(f"{event_id}: candidate list does not start with primary Technique")
        if label.get("intrusion") == "0" and (label.get("primary_technique") != "T0000" or label.get("primary_tactic") != "TA0000"):
            label_integrity_errors.append(f"{event_id}: benign row does not use T0000/TA0000")
        if label.get("intrusion") == "1" and label.get("primary_technique") == "T0000":
            label_integrity_errors.append(f"{event_id}: attack row uses T0000")
        message = str(event.get("message", ""))
        if not isinstance(evidence, list) or any(not isinstance(span, str) or not span or span not in message for span in evidence):
            label_integrity_errors.append(f"{event_id}: gold evidence is not a non-empty exact message substring")
        if len(label_integrity_errors) >= 20:
            break
    if label_integrity_errors:
        errors.extend(label_integrity_errors)

    all_ids = set(event_ids)
    if all_ids:
        check_subset(root / "data" / "smoke_subset_ids.txt", all_ids, 80, errors)
        check_subset(root / "data" / "stability_subset_ids.txt", all_ids, 480, errors)
        check_subset(root / "data" / "model_comparison_subset_ids.txt", all_ids, 1200, errors)

    try:
        mapping = load_json(root / "config" / "attack_mapping_v19_1.json")
        sanity = load_json(root / "config" / "sanity_rules.json")
        validator = load_json(root / "config" / "validator_policy.json")
        allowed = set(mapping["techniques"])
        tactics = set(mapping["tactics"])
        rule_ids: set[str] = set()
        for rule in sanity["rules"]:
            if rule["rule_id"] in rule_ids:
                errors.append(f"duplicate sanity rule ID: {rule['rule_id']}")
            rule_ids.add(rule["rule_id"])
            re.compile(rule["pattern"], re.IGNORECASE)
            if rule["technique"] not in allowed:
                errors.append(f"rule {rule['rule_id']} references unknown Technique {rule['technique']}")
            if rule["tactic"] not in tactics:
                errors.append(f"rule {rule['rule_id']} references unknown Tactic {rule['tactic']}")
            elif rule["tactic"] not in mapping["techniques"][rule["technique"]]["tactics"]:
                errors.append(f"rule {rule['rule_id']} has Technique–Tactic mismatch")
        if not validator.get("hard_errors"):
            errors.append("validator_policy.json contains no hard_errors")
        if sanity.get("rule_set_version") != version:
            errors.append(f"sanity rule-set version {sanity.get('rule_set_version')} != package VERSION {version}")
        if validator.get("validator_version") != version:
            errors.append(f"validator version {validator.get('validator_version')} != package VERSION {version}")
        checks["configuration"] = {
            "package_version": version,
            "attack_version": mapping.get("attack_version"),
            "technique_count": len(allowed),
            "sanity_rule_count": len(sanity["rules"]),
            "validator_hard_error_count": len(validator.get("hard_errors", [])),
        }
    except Exception as exc:
        errors.append(f"configuration validation failure: {exc}")

    manifest_path = root / "data" / "dataset_manifest.json"
    if manifest_path.exists():
        try:
            manifest = load_json(manifest_path)
            hash_errors: list[str] = []
            for name, meta in manifest.get("files", {}).items():
                path = root / "data" / name
                if not path.exists():
                    hash_errors.append(f"missing manifest-listed file {name}")
                elif meta.get("sha256") != sha256_file(path):
                    hash_errors.append(f"SHA-256 mismatch for {name}")
            if hash_errors:
                errors.extend(hash_errors)
            if manifest.get("dataset_version") != version:
                errors.append(f"dataset version {manifest.get('dataset_version')} != package VERSION {version}")
            checks["dataset_manifest"] = {
                "dataset_version": manifest.get("dataset_version"),
                "listed_file_count": len(manifest.get("files", {})),
                "hash_errors": hash_errors,
            }
        except Exception as exc:
            errors.append(f"dataset manifest validation failure: {exc}")

    static_manifest_path = root / "data" / "static_method_tables_manifest.json"
    if static_manifest_path.exists():
        try:
            static_manifest = load_json(static_manifest_path)
            static_hash_errors: list[str] = []
            for name, meta in static_manifest.get("files", {}).items():
                path = root / "data" / name
                if not path.exists():
                    static_hash_errors.append(f"missing static table {name}")
                elif meta.get("sha256") != sha256_file(path):
                    static_hash_errors.append(f"SHA-256 mismatch for static table {name}")
            if static_hash_errors:
                errors.extend(static_hash_errors)
            checks["static_method_tables"] = {
                "listed_file_count": len(static_manifest.get("files", {})),
                "hash_errors": static_hash_errors,
            }
        except Exception as exc:
            errors.append(f"static method table manifest validation failure: {exc}")


    checksum_path = root / "checksums.sha256"
    checksum_errors: list[str] = []
    checksum_entries = 0
    if checksum_path.exists():
        for line_no, line in enumerate(checksum_path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                checksum_errors.append(f"checksums.sha256:{line_no}: malformed line")
                continue
            expected, rel = parts[0], parts[1].strip().lstrip("*")
            path = root / rel
            checksum_entries += 1
            if not path.exists():
                checksum_errors.append(f"checksums.sha256 lists missing file: {rel}")
            elif sha256_file(path) != expected:
                checksum_errors.append(f"checksums.sha256 mismatch: {rel}")
    if checksum_errors:
        errors.extend(checksum_errors)
    checks["distribution_checksums"] = {
        "entries": checksum_entries,
        "errors": checksum_errors,
        "exclusions": ["checksums.sha256", "package_validation_report.json", "runtime_validation_report.json", ".env", "logs", "non-placeholder results", "virtual environments and caches"],
    }

    unique_messages = len({str(event.get("message", "")) for event in events})
    if events and unique_messages < int(0.95 * len(events)):
        warnings.append(f"only {unique_messages} unique messages among {len(events)} events")

    checks["dataset"] = {
        "public_events": len(events),
        "private_labels": len(labels),
        "attack": len(attack),
        "benign": len(benign),
        "technique_distribution": dict(tech),
        "obfuscation_distribution": dict(obf),
        "log_source_distribution": dict(sources),
        "template_split_distribution": dict(splits),
        "benign_subtype_distribution": dict(benign_subtypes),
        "ambiguous_attack_events": ambiguous_count,
        "unique_messages": unique_messages,
        "leakage_examples": leak_events,
    }

    report = {
        "validated_at_utc": datetime.now(timezone.utc).isoformat(),
        "package_root": root.name,
        "valid": not errors,
        "errors": errors,
        "warnings": warnings,
        "checks": checks,
    }
    write_json(report_path, report)
    if errors:
        print("Package validation FAILED")
        for error in errors:
            print(f"- {error}")
        raise SystemExit(1)
    print("Package validation PASSED")
    print(f"Report: {report_path}")


if __name__ == "__main__":
    main()
