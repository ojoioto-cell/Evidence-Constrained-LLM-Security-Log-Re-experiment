#!/usr/bin/env python3
"""OpenAI Responses API adapter using native Structured Outputs."""
from __future__ import annotations

from typing import Any

from schemas import SecurityLogAnalysis
from providers.base import ProviderResult, default_usage, to_plain_dict


class OpenAIProvider:
    name = "openai"
    api_name = "OpenAI Responses API with Structured Outputs"
    api_key_env = "OPENAI_API_KEY"
    sdk_distribution = "openai"
    structured_output_transport = "responses.parse:text_format(Pydantic)"

    def __init__(self) -> None:
        try:
            from openai import (
                APIConnectionError,
                APITimeoutError,
                AuthenticationError,
                BadRequestError,
                InternalServerError,
                NotFoundError,
                OpenAI,
                PermissionDeniedError,
                RateLimitError,
            )
        except ImportError as exc:
            raise RuntimeError("Install dependencies first: pip install -r requirements-lock.txt") from exc
        self.OpenAI = OpenAI
        self.transient_types = (RateLimitError, APIConnectionError, APITimeoutError, InternalServerError)
        self.fatal_types = (AuthenticationError, PermissionDeniedError, BadRequestError, NotFoundError)

    def create_client(self, *, api_key: str, timeout_seconds: float) -> Any:
        return self.OpenAI(api_key=api_key, timeout=timeout_seconds, max_retries=0)

    @staticmethod
    def _collect_refusal(response: Any) -> str | None:
        for item in getattr(response, "output", []) or []:
            for content in getattr(item, "content", []) or []:
                refusal = getattr(content, "refusal", None)
                if refusal:
                    return str(refusal)
                if getattr(content, "type", None) == "refusal":
                    return str(getattr(content, "refusal", "refusal"))
        return None

    @staticmethod
    def _usage(response: Any) -> dict[str, Any]:
        usage = getattr(response, "usage", None)
        if usage is None:
            return default_usage()
        input_tokens = getattr(usage, "input_tokens", None)
        output_tokens = getattr(usage, "output_tokens", None)
        total_tokens = getattr(usage, "total_tokens", None)
        output_details = getattr(usage, "output_tokens_details", None)
        input_details = getattr(usage, "input_tokens_details", None)
        return {
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "total_tokens": total_tokens,
            "reasoning_tokens": getattr(output_details, "reasoning_tokens", None) if output_details else None,
            "cached_input_tokens": getattr(input_details, "cached_tokens", None) if input_details else None,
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
        kwargs: dict[str, Any] = {
            "model": model,
            "input": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "text_format": SecurityLogAnalysis,
            "max_output_tokens": max_output_tokens,
            "store": store,
        }
        if temperature is not None:
            kwargs["temperature"] = temperature
        if top_p is not None:
            kwargs["top_p"] = top_p
        if reasoning_effort:
            kwargs["reasoning"] = {"effort": reasoning_effort}

        response = client.responses.parse(**kwargs)
        parsed_obj = getattr(response, "output_parsed", None)
        parsed = to_plain_dict(parsed_obj)
        refusal = self._collect_refusal(response)
        response_status = str(getattr(response, "status", "") or "")
        incomplete_obj = getattr(response, "incomplete_details", None)
        if hasattr(incomplete_obj, "model_dump"):
            incomplete_details: Any = incomplete_obj.model_dump()
        elif isinstance(incomplete_obj, (dict, list, str, int, float, bool)) or incomplete_obj is None:
            incomplete_details = incomplete_obj
        else:
            incomplete_details = str(incomplete_obj)

        if refusal:
            status = "refusal"
        elif response_status == "incomplete":
            status = "incomplete"
        elif response_status and response_status != "completed":
            status = "failed_response"
        elif parsed is None:
            status = "parse_error"
        else:
            status = "success"

        return ProviderResult(
            status=status,
            parsed=parsed,
            raw_output_text=getattr(response, "output_text", None),
            refusal=refusal,
            response_id=getattr(response, "id", None),
            response_created_at=getattr(response, "created_at", None),
            response_status=response_status or None,
            stop_reason=None,
            model_returned=str(getattr(response, "model", model)),
            usage=self._usage(response),
            provider_metadata={"incomplete_details": incomplete_details},
        )

    def is_transient_error(self, exc: Exception) -> bool:
        return isinstance(exc, self.transient_types)

    def is_fatal_error(self, exc: Exception) -> bool:
        return isinstance(exc, self.fatal_types) or not self.is_transient_error(exc)
