#!/usr/bin/env python3
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from common import PACKAGE_ROOT, load_json

TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
TACTIC_RE = re.compile(r"^TA\d{4}$")
REQUIRED_FIELDS = ("event_id", "intrusion", "technique", "tactic", "evidence", "confidence")


@dataclass
class ValidationResult:
    valid: bool
    hard_errors: list[str]
    warnings: list[str]
    normalized: dict[str, Any] | None


def load_mapping(path: Path | None = None) -> dict[str, Any]:
    return load_json(path or PACKAGE_ROOT / "config" / "attack_mapping_v19_1.json")


def normalize_output(obj: Any) -> dict[str, Any] | None:
    if not isinstance(obj, dict):
        return None
    out = dict(obj)
    if isinstance(out.get("technique"), str):
        out["technique"] = [out["technique"]]
    if isinstance(out.get("tactic"), str):
        out["tactic"] = [out["tactic"]]
    if isinstance(out.get("evidence"), str):
        out["evidence"] = [out["evidence"]]
    return out


def validate_output(obj: Any, event: dict[str, Any], mapping: dict[str, Any] | None = None) -> ValidationResult:
    mapping = mapping or load_mapping()
    techniques_cfg = mapping["techniques"]
    normal_cfg = mapping["normal_label"]
    allowed_techniques = set(techniques_cfg) | {normal_cfg["technique_id"]}
    allowed_tactics = set(mapping["tactics"])

    errors: list[str] = []
    warnings: list[str] = []
    out = normalize_output(obj)
    if out is None:
        return ValidationResult(False, ["not_object"], [], None)

    for field in REQUIRED_FIELDS:
        if field not in out:
            errors.append(f"missing_required_field:{field}")
    if errors:
        return ValidationResult(False, errors, warnings, out)

    if out.get("event_id") != event.get("event_id"):
        errors.append("event_id_mismatch")

    if isinstance(out.get("intrusion"), bool) or not isinstance(out.get("intrusion"), int) or out.get("intrusion") not in (0, 1):
        errors.append("invalid_intrusion_type_or_value")

    techniques = out.get("technique")
    tactics = out.get("tactic")
    evidence = out.get("evidence")
    confidence = out.get("confidence")

    if not isinstance(techniques, list) or not 1 <= len(techniques) <= 2 or not all(isinstance(x, str) for x in techniques):
        errors.append("invalid_technique_container")
        techniques = []
    if not isinstance(tactics, list) or not 1 <= len(tactics) <= 2 or not all(isinstance(x, str) for x in tactics):
        errors.append("invalid_tactic_container")
        tactics = []
    if not isinstance(evidence, list) or not all(isinstance(x, str) for x in evidence):
        errors.append("invalid_evidence_container")
        evidence = []
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0.0 <= float(confidence) <= 1.0:
        errors.append("invalid_confidence")

    if techniques and tactics and len(techniques) != len(tactics):
        errors.append("technique_tactic_length_mismatch")

    for idx, technique in enumerate(techniques):
        if not TECHNIQUE_RE.fullmatch(technique):
            errors.append(f"invalid_technique_id_format:{technique}")
            continue
        if technique not in allowed_techniques:
            errors.append(f"unknown_technique:{technique}")
            continue
        if technique == normal_cfg["technique_id"]:
            allowed_for_technique = {normal_cfg["tactic_id"]}
        else:
            cfg = techniques_cfg[technique]
            if cfg.get("deprecated") or cfg.get("revoked"):
                errors.append(f"deprecated_or_revoked_technique:{technique}")
            allowed_for_technique = set(cfg["tactics"])
        if idx < len(tactics):
            tactic = tactics[idx]
            if not TACTIC_RE.fullmatch(tactic) or tactic not in allowed_tactics:
                errors.append(f"unknown_tactic:{tactic}")
            elif tactic not in allowed_for_technique:
                errors.append(f"technique_tactic_mismatch:{technique}:{tactic}")

    if out.get("intrusion") == 1:
        if normal_cfg["technique_id"] in techniques or normal_cfg["tactic_id"] in tactics:
            errors.append("normal_label_in_attack_output")
        if not evidence or not any(item != "" for item in evidence):
            errors.append("missing_evidence_for_attack")
    elif out.get("intrusion") == 0:
        if techniques != [normal_cfg["technique_id"]] or tactics != [normal_cfg["tactic_id"]]:
            errors.append("attack_label_in_normal_output")
        if evidence:
            warnings.append("normal_output_contains_evidence")

    if len(set(techniques)) != len(techniques):
        warnings.append("duplicate_technique")
    if any(item == "" for item in evidence):
        warnings.append("empty_evidence_item")

    return ValidationResult(not errors, errors, warnings, out)
