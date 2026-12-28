"""What Zirah says before it sends anything over the network (SECURITY.md P3).

Only two functions in Zirah send data: ``loaders.http.load_http`` (the server you scan) and
``LlmClient._post`` (the LLM provider you choose). Both call :func:`announce` first, so there is
no way to add a provider or a transport that sends without a notice.

Notices go to stderr, once per destination per run, so reports on stdout stay clean.
"""

from __future__ import annotations

import hashlib
import re
import threading
from typing import Final
from urllib.parse import urlsplit

from zirah import boundary

HASH_CHARS: Final = 6
"""Length of the path hash: enough to tell two servers on one host apart, far too short to
recover a secret from."""

INVALID_URL: Final = "invalid-url"

_LABEL = re.compile(rf" path#[0-9a-f]{{{HASH_CHARS}}}$")

_lock = threading.Lock()
_seen: set[str] = set()


def origin(url: str) -> str:
    """``scheme://host[:port]`` of ``url``: no user name, password, path or query."""
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        return INVALID_URL
    if not parts.scheme or not host:
        return INVALID_URL
    if ":" in host:
        host = f"[{host}]"
    return f"{parts.scheme}://{host}" + (f":{port}" if port is not None else "")


def remote_label(url: str) -> str:
    """How a remote target is shown and recorded, e.g. ``https://mcp.example.com path#1f0c9a``.

    Paths and queries can hold tokens in formats no rule knows, so only a short hash of them
    is kept. The user name, password and fragment are left out. A label is returned unchanged.
    """
    if _LABEL.search(url):
        return url
    base = origin(url)
    if base == INVALID_URL:
        rest = url
    else:
        parts = urlsplit(url)
        path = "" if parts.path == "/" else parts.path
        rest = path + (f"?{parts.query}" if parts.query else "")
        if not rest:
            return base
    digest = hashlib.sha256(rest.encode("utf-8", "surrogatepass")).hexdigest()[:HASH_CHARS]
    return f"{base} path#{digest}"


def announce(destination: str, sent: str, selected_by: str) -> None:
    """Say on stderr that ``sent`` is about to go to ``destination``, and what selected it.
    Each destination is named once per run."""
    with _lock:
        if destination in _seen:
            return
        _seen.add(destination)
        text = f"notice: sending {sent} to {destination} (selected by {selected_by})"
        boundary.say(boundary.message(text))


def reset() -> None:
    """Start a new run: every destination is announced again."""
    with _lock:
        _seen.clear()
