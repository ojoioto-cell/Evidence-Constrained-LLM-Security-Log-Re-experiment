#!/usr/bin/env python3
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote


@dataclass
class EvidenceMatchResult:
    exact_all: bool
    exact_any: bool
    normalized_all: bool
    per_span: list[dict[str, Any]]


def normalize_for_diagnostic(text: str) -> str:
    """Exploratory normalization; never used as a primary hard gate."""
    value = unicodedata.normalize("NFKC", text)
    for _ in range(2):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    value = value.lower()
    value = re.sub(r"[`^]", "", value)
    value = re.sub(r"/\*.*?\*/", "", value)
    value = re.sub(r"\s+", " ", value).strip()
    return value


def strict_evidence_match(event: dict[str, Any], llm_output: dict[str, Any] | None) -> EvidenceMatchResult:
    message = str(event.get("message", ""))
    evidence = [] if not llm_output else llm_output.get("evidence", [])
    if not isinstance(evidence, list) or not evidence:
        return EvidenceMatchResult(False, False, False, [])
    normalized_message = normalize_for_diagnostic(message)
    details: list[dict[str, Any]] = []
    for span in evidence:
        exact = isinstance(span, str) and span != "" and span in message
        normalized = isinstance(span, str) and span != "" and normalize_for_diagnostic(span) in normalized_message
        details.append({"span": span, "exact": exact, "normalized": normalized})
    return EvidenceMatchResult(
        exact_all=all(d["exact"] for d in details),
        exact_any=any(d["exact"] for d in details),
        normalized_all=all(d["normalized"] for d in details),
        per_span=details,
    )
