#!/usr/bin/env python3
"""Anthropic Messages API adapter using native JSON-schema output parsing."""
from __future__ import annotations

from typing import Any

from schemas import SecurityLogAnalysis
from providers.base import ProviderResult, default_usage, enum_text, to_plain_dict


class AnthropicProvider:
    name = "anthropic"
    api_name = "Anthropic Messages API with Structured Outputs"
    api_key_env = "ANTHROPIC_API_KEY"
    sdk_distribution = "anthropic"
    structured_output_transport = "messages.parse:output_format(Pydantic)"

    def __init__(self) -> None:
        try:
            from anthropic import (
                APIConnectionError,
                APITimeoutError,
                AuthenticationError,
                BadRequestError,
                InternalServerError,
                NotFoundError,
                PermissionDeniedError,
                RateLimitError,
                Anthropic,
            )
        except ImportError as exc:
            raise RuntimeError("Install dependencies first: pip install -r requirements-lock.txt") from exc
        self.Anthropic = Anthropic
        self.transient_types = (RateLimitError, APIConnectionError, APITimeoutError, InternalServerError)
        self.fatal_types = (AuthenticationError, PermissionDeniedError, BadRequestError, NotFoundError)

    def create_client(self, *, api_key: str, timeout_seconds: float) -> Any:
        return self.Anthropic(api_key=api_key, timeout=timeout_seconds, max_retries=0)

    @staticmethod
    def _text(response: Any) -> str | None:
        parts: list[str] = []
        for block in getattr(response, "content", []) or []:
            if getattr(block, "type", None) == "text":
                text = getattr(block, "text", None)
                if text:
                    parts.append(str(text))
        return "\n".join(parts) if parts else None

    @staticmethod
    def _usage(response: Any) -> dict[str, Any]:
        usage = getattr(response, "usage", None)
        if usage is None:
            return default_usage()
        input_tokens = getattr(usage, "input_tokens", None)
        output_tokens = getattr(usage, "output_tokens", None)
        total = None
        if isinstance(input_tokens, int) and isinstance(output_tokens, int):
            total = input_tokens + output_tokens
        return {
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "total_tokens": total,
            "reasoning_tokens": None,
            "cached_input_tokens": getattr(usage, "cache_read_input_tokens", None),
            "cache_creation_input_tokens": getattr(usage, "cache_creation_input_tokens", None),
        }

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
    ) -> ProviderResult:
        # `store` and `reasoning_effort` are provider-specific no-ops here and are
        # recorded in the manifest as not applicable. The prompt/schema remain identical.
        kwargs: dict[str, Any] = {
            "model": model,
            "max_tokens": max_output_tokens,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
            "output_format": SecurityLogAnalysis,
        }

        # Claude Haiku 4.5 rejects requests that explicitly specify both
        # temperature and top_p. Retain temperature and omit top_p when both
        # are supplied. run_llm_inference.py applies the same normalization
        # before manifest creation; this is a defense-in-depth guard for any
        # direct adapter use.
        effective_temperature = temperature
        effective_top_p = top_p
        if effective_temperature is not None and effective_top_p is not None:
            effective_top_p = None
        if effective_temperature is not None:
            kwargs["temperature"] = effective_temperature
        if effective_top_p is not None:
            kwargs["top_p"] = effective_top_p

        response = client.messages.parse(**kwargs)
        parsed = to_plain_dict(getattr(response, "parsed_output", None))
        stop_reason = enum_text(getattr(response, "stop_reason", None))
        raw_text = self._text(response)
        refusal = raw_text if stop_reason == "refusal" else None

        if stop_reason == "refusal":
            status = "refusal"
        elif stop_reason == "max_tokens":
            status = "incomplete"
        elif parsed is None:
            status = "parse_error"
        else:
            status = "success"

        return ProviderResult(
            status=status,
            parsed=parsed,
            raw_output_text=raw_text,
            refusal=refusal,
            response_id=getattr(response, "id", None),
            response_created_at=None,
            response_status="completed" if status in {"success", "refusal", "parse_error"} else status,
            stop_reason=stop_reason,
            model_returned=str(getattr(response, "model", model)),
            usage=self._usage(response),
            provider_metadata={
                "stop_sequence": getattr(response, "stop_sequence", None),
                "service_tier": enum_text(getattr(response, "service_tier", None)),
                "temperature_sent": effective_temperature,
                "top_p_sent": effective_top_p,
                "sampling_parameter_policy": (
                    "temperature_retained_top_p_omitted"
                    if temperature is not None and top_p is not None
                    else "as_received"
                ),
            },
        )

    def is_transient_error(self, exc: Exception) -> bool:
        return isinstance(exc, self.transient_types)

    def is_fatal_error(self, exc: Exception) -> bool:
        return isinstance(exc, self.fatal_types) or not self.is_transient_error(exc)
