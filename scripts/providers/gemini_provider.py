#!/usr/bin/env python3
"""Google Gemini API adapter using JSON Schema structured output.

The Google Gen AI SDK's legacy ``response_schema`` path converts Pydantic JSON
Schema to ``google.genai.types.Schema``.  That OpenAPI-style type permits only
string enum members and therefore rejects the integer enum ``intrusion ∈ {0,1}``
before a network request is made.  The supported ``response_json_schema`` path
passes standard JSON Schema directly and supports numeric enum values.  The
returned JSON is then revalidated locally with the common Pydantic model so all
providers retain the same output contract.
"""
from __future__ import annotations

import json
from typing import Any

from schemas import SecurityLogAnalysis
from providers.base import ProviderResult, default_usage, enum_text, to_plain_dict

# Gemini response_json_schema supports a documented JSON Schema subset.  The
# common Pydantic model currently emits minLength/maxLength for event_id, which
# are not in that subset.  Local Pydantic validation still enforces those limits.
_GEMINI_UNSUPPORTED_JSON_SCHEMA_KEYS = {
    "allOf",
    "const",
    "contains",
    "default",
    "dependentRequired",
    "dependentSchemas",
    "else",
    "examples",
    "exclusiveMaximum",
    "exclusiveMinimum",
    "if",
    "maxContains",
    "maxLength",
    "maxProperties",
    "minContains",
    "minLength",
    "minProperties",
    "multipleOf",
    "not",
    "pattern",
    "patternProperties",
    "then",
    "unevaluatedProperties",
    "uniqueItems",
}


def _strip_unsupported_json_schema_keywords(value: Any) -> Any:
    """Return a deep copy without Gemini-unsupported schema keywords."""
    if isinstance(value, dict):
        return {
            key: _strip_unsupported_json_schema_keywords(child)
            for key, child in value.items()
            if key not in _GEMINI_UNSUPPORTED_JSON_SCHEMA_KEYS
        }
    if isinstance(value, list):
        return [_strip_unsupported_json_schema_keywords(child) for child in value]
    return value


class GeminiProvider:
    name = "gemini"
    api_name = "Google Gemini API via Google Gen AI SDK response_json_schema Structured Outputs"
    api_key_env = "GEMINI_API_KEY"
    sdk_distribution = "google-genai"
    structured_output_transport = "response_json_schema"

    SAFETY_FINISH_REASONS = {
        "SAFETY",
        "RECITATION",
        "LANGUAGE",
        "BLOCKLIST",
        "PROHIBITED_CONTENT",
        "SPII",
        "IMAGE_SAFETY",
        "IMAGE_PROHIBITED_CONTENT",
        "IMAGE_RECITATION",
    }

    def __init__(self) -> None:
        try:
            from google import genai
            from google.genai import errors, types
        except ImportError as exc:
            raise RuntimeError("Install dependencies first: pip install -r requirements-lock.txt") from exc
        self.genai = genai
        self.errors = errors
        self.types = types

    @staticmethod
    def response_json_schema() -> dict[str, Any]:
        """Provider-compatible JSON Schema retaining the numeric intrusion enum."""
        schema = SecurityLogAnalysis.model_json_schema()
        cleaned = _strip_unsupported_json_schema_keywords(schema)
        intrusion = cleaned.get("properties", {}).get("intrusion", {})
        if intrusion.get("type") != "integer" or intrusion.get("enum") != [0, 1]:
            raise RuntimeError(
                "Gemini JSON schema lost the required integer intrusion enum [0, 1]."
            )
        return cleaned

    def create_client(self, *, api_key: str, timeout_seconds: float) -> Any:
        return self.genai.Client(
            api_key=api_key,
            http_options=self.types.HttpOptions(timeout=max(1, int(timeout_seconds * 1000))),
        )

    @staticmethod
    def _candidate(response: Any) -> Any:
        candidates = getattr(response, "candidates", None) or []
        return candidates[0] if candidates else None

    @staticmethod
    def _usage(response: Any) -> dict[str, Any]:
        usage = getattr(response, "usage_metadata", None)
        if usage is None:
            return default_usage()
        return {
            "input_tokens": getattr(usage, "prompt_token_count", None),
            "output_tokens": getattr(usage, "candidates_token_count", None),
            "total_tokens": getattr(usage, "total_token_count", None),
            "reasoning_tokens": getattr(usage, "thoughts_token_count", None),
            "cached_input_tokens": getattr(usage, "cached_content_token_count", None),
            "tool_use_prompt_tokens": getattr(usage, "tool_use_prompt_token_count", None),
        }

    @staticmethod
    def _validated_parsed(response: Any, raw_text: str | None) -> tuple[dict[str, Any] | None, str | None]:
        """Normalize Gemini JSON and enforce the common Pydantic contract locally."""
        candidate = to_plain_dict(getattr(response, "parsed", None))
        if candidate is None and raw_text:
            try:
                loaded = json.loads(raw_text)
                candidate = loaded if isinstance(loaded, dict) else None
            except json.JSONDecodeError:
                candidate = None

        if candidate is None:
            return None, "No JSON object could be parsed from the Gemini response."
        try:
            normalized = SecurityLogAnalysis.model_validate(candidate).model_dump()
            return normalized, None
        except Exception as exc:
            return None, f"{type(exc).__name__}: {exc}"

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
        config_kwargs: dict[str, Any] = {
            "system_instruction": system_prompt,
            "max_output_tokens": max_output_tokens,
            "response_mime_type": "application/json",
            # Do not replace this with response_schema=SecurityLogAnalysis.
            # google-genai 1.75.0 rejects numeric enum values on that path.
            "response_json_schema": self.response_json_schema(),
        }
        if temperature is not None:
            config_kwargs["temperature"] = temperature
        if top_p is not None:
            config_kwargs["top_p"] = top_p

        response = client.models.generate_content(
            model=model,
            contents=user_prompt,
            config=self.types.GenerateContentConfig(**config_kwargs),
        )
        candidate = self._candidate(response)
        finish_reason = enum_text(getattr(candidate, "finish_reason", None)) if candidate else None
        try:
            raw_text = response.text
        except Exception:
            raw_text = None
        parsed, local_validation_error = self._validated_parsed(response, raw_text)

        prompt_feedback = getattr(response, "prompt_feedback", None)
        block_reason = enum_text(getattr(prompt_feedback, "block_reason", None)) if prompt_feedback else None
        safety_block = bool(
            (finish_reason and finish_reason in self.SAFETY_FINISH_REASONS)
            or (block_reason and block_reason not in {"BLOCK_REASON_UNSPECIFIED", "None"})
        )

        if safety_block:
            status = "safety_block"
        elif finish_reason == "MAX_TOKENS":
            status = "incomplete"
        elif finish_reason in {"MALFORMED_FUNCTION_CALL", "UNEXPECTED_TOOL_CALL", "OTHER"}:
            status = "failed_response"
        elif parsed is None:
            status = "parse_error"
        else:
            status = "success"

        refusal = raw_text if status == "safety_block" else None
        return ProviderResult(
            status=status,
            parsed=parsed,
            raw_output_text=raw_text,
            refusal=refusal,
            response_id=getattr(response, "response_id", None),
            response_created_at=getattr(response, "create_time", None),
            response_status="completed" if status in {"success", "parse_error", "safety_block"} else status,
            stop_reason=finish_reason,
            model_returned=str(getattr(response, "model_version", None) or model),
            usage=self._usage(response),
            provider_metadata={
                "finish_message": getattr(candidate, "finish_message", None) if candidate else None,
                "prompt_block_reason": block_reason,
                "model_status": to_plain_dict(getattr(response, "model_status", None)),
                "structured_output_transport": self.structured_output_transport,
                "local_pydantic_validation": "passed" if parsed is not None else "failed",
                "local_pydantic_validation_error": local_validation_error,
            },
        )

    def is_transient_error(self, exc: Exception) -> bool:
        if isinstance(exc, self.errors.ServerError):
            return True
        if isinstance(exc, self.errors.ClientError):
            code = int(getattr(exc, "code", 0) or 0)
            return code in {408, 409, 429}
        # Transport-level errors can surface through httpx/requests without wrapping.
        return type(exc).__name__ in {
            "ConnectError",
            "ConnectionError",
            "ReadTimeout",
            "TimeoutError",
            "RemoteProtocolError",
        }

    def is_fatal_error(self, exc: Exception) -> bool:
        return not self.is_transient_error(exc)
