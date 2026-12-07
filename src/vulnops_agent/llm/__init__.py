"""LLM providers behind a small interface. The default is an offline mock."""

from __future__ import annotations

import os

from .base import Provider
from .mock import CompromisedMockProvider, MockProvider
from .openai_compat import OpenAICompatibleProvider

__all__ = [
    "Provider",
    "MockProvider",
    "CompromisedMockProvider",
    "OpenAICompatibleProvider",
    "provider_from_env",
]


def provider_from_env(env: dict[str, str] | None = None) -> Provider:
    """Select a provider from environment variables.

    VULNOPS_LLM_PROVIDER=mock (default) needs nothing.
    VULNOPS_LLM_PROVIDER=openai-compatible reads VULNOPS_LLM_BASE_URL,
    VULNOPS_LLM_MODEL and VULNOPS_LLM_API_KEY. Keys are never logged.
    """
    env = dict(os.environ) if env is None else env
    name = env.get("VULNOPS_LLM_PROVIDER", "mock").strip().lower()
    if name == "mock":
        return MockProvider()
    if name == "openai-compatible":
        key = env.get("VULNOPS_LLM_API_KEY", "")
        model = env.get("VULNOPS_LLM_MODEL", "")
        if not key or not model:
            raise ValueError("openai-compatible provider needs VULNOPS_LLM_API_KEY and VULNOPS_LLM_MODEL")
        return OpenAICompatibleProvider(
            base_url=env.get("VULNOPS_LLM_BASE_URL", "https://api.openai.com/v1"), model=model, api_key=key
        )
    raise ValueError(f"unknown VULNOPS_LLM_PROVIDER {name!r}")
