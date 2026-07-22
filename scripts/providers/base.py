#!/usr/bin/env python3
"""Provider-neutral interfaces for reproducible LLM inference."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol

TERMINAL_OUTPUT_STATUSES = {
    "success",
    "refusal",
    "safety_block",
    "parse_error",
    "incomplete",
    "failed_response",
}


@dataclass(slots=True)
class ProviderResult:
    """Normalized response written to the common JSONL result format."""

    status: str
    parsed: dict[str, Any] | None
    raw_output_text: str | None
    refusal: str | None
    response_id: str | None
    response_created_at: Any = None
    response_status: str | None = None
    stop_reason: str | None = None
    model_returned: str | None = None
    usage: dict[str, Any] = field(default_factory=dict)
    provider_metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.status not in TERMINAL_OUTPUT_STATUSES:
            raise ValueError(f"Unsupported terminal status: {self.status}")


class ProviderAdapter(Protocol):
    name: str
    api_name: str
    api_key_env: str
    sdk_distribution: str

    def create_client(self, *, api_key: str, timeout_seconds: float) -> Any: ...

    def call(
        self,
        client: Any,
        *,
        model: str,
        system_prompt: str,
        user_prompt: str,
        max_output_tokens: int,
        temperature: float | None,
        top_p: float | None,
        reasoning_effort: str | None,
        store: bool,
    ) -> ProviderResult: ...

    def is_transient_error(self, exc: Exception) -> bool: ...

    def is_fatal_error(self, exc: Exception) -> bool: ...


def enum_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, Enum):
        return str(value.value)
    raw = getattr(value, "value", None)
    if raw is not None:
        return str(raw)
    return str(value)


def to_plain_dict(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if isinstance(value, dict):
        return value
    if hasattr(value, "model_dump"):
        dumped = value.model_dump()
        return dumped if isinstance(dumped, dict) else None
    if hasattr(value, "dict"):
        dumped = value.dict()
        return dumped if isinstance(dumped, dict) else None
    return None


def default_usage() -> dict[str, Any]:
    return {
        "input_tokens": None,
        "output_tokens": None,
        "total_tokens": None,
        "reasoning_tokens": None,
        "cached_input_tokens": None,
    }
