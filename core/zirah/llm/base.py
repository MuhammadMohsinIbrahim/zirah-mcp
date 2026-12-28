"""The LLM client interface shared by every provider.

A client sends one system prompt and one user message and gets back JSON text that follows a
given schema. Temperature is always 0. Requests have a timeout and a response size limit, and
errors never include request headers or response bodies, so API keys cannot leak into logs or
reports.

Every request goes through :meth:`LlmClient._post`, which providers cannot override. It masks
secrets in the finished request and checks it again, and if either fails, nothing is sent (see
:mod:`zirah.boundary`).
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from typing import Any, ClassVar, Final, final

import httpx

from zirah import boundary, egress
from zirah.models import LlmProvider, LlmReason

TEMPERATURE: Final = 0.0
"""Every provider is called with temperature 0 so results are as repeatable as it allows."""

DEFAULT_TIMEOUT_S: Final = 60.0
"""Seconds to wait for a provider to answer one request, unless the provider sets its own."""

SENT_TEXT: Final = "manifest text, with known secrets redacted,"
"""What the egress notice says goes to an LLM provider."""

MAX_RESPONSE_BYTES: Final = 1024 * 1024
"""Larger responses are refused: the judge only needs a small JSON verdict."""

MAX_OUTPUT_TOKENS: Final = 2048
"""Upper bound on tokens the model may generate per request."""


class LlmError(Exception):
    """An LLM call failed. The message is for the user and never contains secrets. ``reason``
    is the fixed code recorded in the scan result."""

    def __init__(self, message: str, reason: LlmReason = LlmReason.INVALID_REPLY) -> None:
        super().__init__(message)
        self.reason = reason


class LlmRateLimitError(LlmError):
    """The provider refused the request because of rate or quota limits (HTTP 429)."""


class LlmClient(ABC):
    """One configured model at one provider."""

    provider: ClassVar[LlmProvider]

    def __init__(
        self,
        model: str,
        *,
        timeout: float = DEFAULT_TIMEOUT_S,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not model:
            raise LlmError(f"{self.provider}: a model name is required")
        self.model = model
        self._timeout = timeout
        self._transport = transport
        self.selected_by = "the calling code"
        """What chose this provider, for the egress notice: ``--llm`` or ``ZIRAH_LLM``."""
        self.masked_late = 0
        """How many requests still had a secret in them when they were finished."""

    @property
    def timeout(self) -> float:
        return self._timeout

    @property
    def temperature(self) -> float | None:
        """The temperature sent with each request, or ``None`` when the model takes none."""
        return TEMPERATURE

    @abstractmethod
    def complete_json(self, system: str, user: str, schema: dict[str, Any]) -> str:
        """Send ``system`` and ``user`` and return the model's reply: JSON text meant to match
        ``schema``. Callers must still validate it."""

    @final
    def _post(self, url: str, payload: dict[str, Any], headers: dict[str, str]) -> Any:
        """POST ``payload`` as JSON and return the decoded JSON response.

        The one way a provider sends anything. Secrets in ``payload`` are masked first; if that
        fails for any reason, or one is still there, nothing is sent (fail closed). The destination
        is then announced on stderr. ``headers`` carry the provider's own API key and are sent
        as given.
        """
        try:
            body, masked = boundary.request(payload)
        except Exception:  # fail closed: an unmasked body must never be sent
            raise LlmError(
                f"{self.provider}: could not redact secrets from the request; nothing was sent",
                LlmReason.REDACTION_FAILED,
            ) from None
        self.masked_late += masked
        egress.announce(f"{self.provider} at {egress.origin(url)}", SENT_TEXT, self.selected_by)
        try:
            with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
                response = boundary.send(client, url, body, headers)
        except httpx.TimeoutException:
            raise LlmError(
                f"{self.provider}: no response within {self._timeout:g} s", LlmReason.TIMEOUT
            ) from None
        except httpx.HTTPError as exc:
            reason = type(exc).__name__
            raise LlmError(
                f"{self.provider}: cannot reach {egress.origin(url)} ({reason})",
                LlmReason.CONNECTION,
            ) from None

        if response.status_code == 429:
            raise LlmRateLimitError(
                f"{self.provider}: rate limited (HTTP 429); try again later", LlmReason.HTTP_ERROR
            )
        if response.status_code >= 400:
            raise LlmError(
                f"{self.provider}: request failed with HTTP {response.status_code}",
                LlmReason.HTTP_ERROR,
            )
        if len(response.content) > MAX_RESPONSE_BYTES:
            raise LlmError(f"{self.provider}: response larger than {MAX_RESPONSE_BYTES} bytes")
        try:
            return json.loads(response.content)
        except ValueError:
            raise LlmError(f"{self.provider}: response is not valid JSON") from None


def dig(data: Any, *path: str | int) -> Any:
    """``data[path[0]][path[1]]...``, or ``None`` when any step is missing or the wrong type."""
    for key in path:
        if isinstance(key, int):
            if not isinstance(data, list) or not -len(data) <= key < len(data):
                return None
        elif not isinstance(data, dict) or key not in data:
            return None
        data = data[key]
    return data
