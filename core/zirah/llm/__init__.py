"""LLM providers for the optional semantic judge.

Provider code lives only in this package. ``resolve`` turns ``--llm`` or ``ZIRAH_LLM`` into a
client: ``none`` (the default, fully offline), ``ollama[:model]``, ``openai[:model]`` or
``anthropic[:model]``. ``--llm-timeout`` or ``ZIRAH_LLM_TIMEOUT`` sets how long to wait for each
answer. API keys are read only from ``OPENAI_API_KEY`` and
``ANTHROPIC_API_KEY``.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Any, Final

from zirah.llm import anthropic, ollama, openai
from zirah.llm.base import LlmClient, LlmError, LlmRateLimitError

__all__ = ["LlmClient", "LlmError", "LlmRateLimitError", "resolve"]

ENV_VAR = "ZIRAH_LLM"
TIMEOUT_ENV_VAR = "ZIRAH_LLM_TIMEOUT"
MIN_TIMEOUT_S: Final = 1
MAX_TIMEOUT_S: Final = 1800
NONE = "none"
PROVIDERS = ("none", "ollama", "openai", "anthropic")


def resolve(
    spec: str | None = None,
    env: Mapping[str, str] | None = None,
    *,
    timeout: int | None = None,
) -> LlmClient | None:
    """The client for ``spec`` (e.g. ``ollama:llama3.1:8b``), falling back to ``ZIRAH_LLM``
    and then to ``none``. Returns ``None`` for ``none``; raises :class:`LlmError` on an
    unknown provider, a missing API key or bad settings.

    ``timeout`` (seconds per request) falls back to ``ZIRAH_LLM_TIMEOUT`` and then to the
    provider's default: 300 for Ollama, 60 for OpenAI and Anthropic."""
    env = os.environ if env is None else env
    selected_by = "--llm" if spec else ENV_VAR
    spec = (spec or env.get(ENV_VAR) or NONE).strip()
    name, _, model = spec.partition(":")
    name = name.strip().lower()
    model = model.strip()
    if name == NONE:
        if model:
            raise LlmError("--llm none does not take a model")
        return None
    if name not in PROVIDERS:
        raise LlmError(f"unknown LLM provider {name!r}; use one of: {', '.join(PROVIDERS)}")
    client = _client(name, model, env, _timeout(timeout, env))
    client.selected_by = selected_by
    return client


def _client(name: str, model: str, env: Mapping[str, str], timeout: int | None) -> LlmClient:
    options: dict[str, Any] = {} if timeout is None else {"timeout": float(timeout)}
    if name == "ollama":
        host = env.get("OLLAMA_HOST") or ollama.DEFAULT_HOST
        return ollama.OllamaClient(model or ollama.DEFAULT_MODEL, host=host, **options)
    if name == "openai":
        key = env.get(openai.KEY_ENV, "")
        return openai.OpenAIClient(key, model or openai.DEFAULT_MODEL, **options)
    key = env.get(anthropic.KEY_ENV, "")
    return anthropic.AnthropicClient(key, model or anthropic.DEFAULT_MODEL, **options)


def _timeout(flag: int | None, env: Mapping[str, str]) -> int | None:
    """The configured timeout, flag first, or ``None`` for the provider's default."""
    source = TIMEOUT_ENV_VAR if flag is None else "--llm-timeout"
    raw = env.get(TIMEOUT_ENV_VAR) if flag is None else str(flag)
    if not raw:
        return None
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if not MIN_TIMEOUT_S <= value <= MAX_TIMEOUT_S:
        raise LlmError(
            f"{source} must be a whole number of seconds from {MIN_TIMEOUT_S} to {MAX_TIMEOUT_S}"
        )
    return value
