#!/usr/bin/env python3
"""Provider adapter registry."""
from __future__ import annotations

from providers.base import ProviderAdapter, ProviderResult, TERMINAL_OUTPUT_STATUSES


def create_provider(name: str) -> ProviderAdapter:
    normalized = name.strip().lower()
    if normalized == "openai":
        from providers.openai_provider import OpenAIProvider

        return OpenAIProvider()
    if normalized == "anthropic":
        from providers.anthropic_provider import AnthropicProvider

        return AnthropicProvider()
    if normalized in {"gemini", "google"}:
        from providers.gemini_provider import GeminiProvider

        return GeminiProvider()
    raise ValueError(f"Unknown provider: {name!r}. Expected openai, anthropic, or gemini.")


__all__ = ["ProviderAdapter", "ProviderResult", "TERMINAL_OUTPUT_STATUSES", "create_provider"]
