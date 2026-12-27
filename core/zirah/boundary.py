"""The one way scanned text leaves the process (SECURITY.md P1).

Reports, the terminal, LLM requests, notices, errors and crash messages are all written here.
The writers accept only :class:`SafeText`, and only this module can make one. Making one masks
the finished text again and then checks it once more with the same rules. If a secret is still
there, :class:`LeakError` is raised and nothing is written or sent.

Nothing else in Zirah prints, opens a file for writing or calls an LLM provider. A test reads the
source and fails if that changes. Requests to the scanned server are the one exception. They hold
fixed protocol messages and never text from a report or a config file.
"""

from __future__ import annotations

import io
import json
import re
import sys
import traceback
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final

import httpx
from rich.console import Console, Group, RenderableType
from rich.padding import Padding
from rich.rule import Rule as Line
from rich.table import Table
from rich.text import Text

from zirah.masking import Masker, map_strings

LEAK: Final = (
    "a secret was still in the output after masking, so nothing was written or sent. "
    "This is a bug in Zirah, not a result of the scan."
)
_COLOR = re.compile(re.escape(chr(27)) + r"\[[0-9;]*m")
_KEY: Final = object()


class LeakError(Exception):
    """A secret was still in a text after masking. The message never holds the text."""

    def __init__(self) -> None:
        super().__init__(LEAK)


class SafeText:
    """Text that was masked and checked. Only this module can make one or read it back, and it
    is no ``str``, so a type checker refuses a plain string where one is needed."""

    __slots__ = ("_text",)

    def __init__(self, text: str, key: object) -> None:
        if key is not _KEY:
            raise TypeError("SafeText is only made by zirah.boundary")
        self._text = text

    def __repr__(self) -> str:
        return f"SafeText({len(self._text)} characters)"


def _open(text: SafeText) -> str:
    if not isinstance(text, SafeText):
        raise TypeError("only SafeText can leave the process")
    return text._text


def _seal(text: str, *, lines: bool) -> SafeText:
    """The last check. It reads the text without color codes, as a person does."""
    _, left = Masker().mask_rendered(_COLOR.sub("", text), "check", lines=lines)
    if left:
        raise LeakError
    return SafeText(text, _KEY)


# --- Making safe text --------------------------------------------------------------------------


def message(text: str) -> SafeText:
    """One notice, warning or error for stderr."""
    return _seal(Masker().mask(text, "message"), lines=True)


def masked(text: str) -> str:
    """``text`` with its secrets masked, for an error that another library prints."""
    return _open(message(text))


def report(text: str) -> tuple[SafeText, bool]:
    """A finished JSON, SARIF, Markdown or plain text report, and whether anything had to be
    masked. By then nothing should be left to mask, so ``True`` means that the scanned text was
    made to get past the first masking."""
    masked, count = Masker().mask_rendered(text, "report", lines=True)
    return _seal(masked, lines=True), count > 0


def request(payload: Any) -> tuple[SafeText, bool]:
    """The body of an LLM request as JSON, and whether anything had to be masked."""
    masker, total = Masker(), 0

    def mask(text: str) -> str:
        nonlocal total
        masked, count = masker.mask_rendered(text, "request", lines=False)
        total += count
        return masked

    body = json.dumps(map_strings(payload, mask), ensure_ascii=False, separators=(",", ":"))
    return _seal(body, lines=False), total > 0


def screen(content: RenderableType, width: int | None = None) -> tuple[SafeText, bool]:
    """``content`` as the terminal shows it, with colors if it takes them, and whether anything
    had to be masked. With ``width`` it is plain text for a file."""
    masker, total = Masker(), 0
    for text in _texts(content):  # before lines are wrapped, which would split a secret
        masked, count = masker.mask_rendered(text.plain, "report", lines=True)
        if count:
            text.plain = masked
            total += count
    return _seal(_draw(content, width), lines=True), total > 0


def plain_text(content: RenderableType, width: int) -> str:
    """``content`` as text without colors or trailing spaces. The text is not checked yet."""
    return _draw(content, width)


def _texts(content: Any) -> Iterator[Text]:
    """Every text in ``content``. Unknown content is refused, because it could not be checked."""
    if isinstance(content, Text):
        yield content
    elif isinstance(content, Group):
        for part in content.renderables:
            yield from _texts(part)
    elif isinstance(content, Padding):
        yield from _texts(content.renderable)
    elif isinstance(content, Line):
        yield from _texts(content.title)
    elif isinstance(content, Table):
        for column in content.columns:
            for cell in (column.header, *column.cells):
                yield from _texts(cell)
    elif isinstance(content, str):
        yield Text(content)  # fixed column titles
    else:
        raise TypeError(f"cannot check {type(content).__name__} before it is shown")


def _draw(content: RenderableType, width: int | None) -> str:
    # A long link may be wider than the terminal, so lines are not cropped.
    if width is not None:
        buffer = io.StringIO()
        console = Console(file=buffer, width=width, color_system=None, highlight=False)
        console.print(content, crop=False)
        return "".join(line.rstrip() + "\n" for line in buffer.getvalue().splitlines())
    console = Console(highlight=False)
    if console.legacy_windows:  # it takes colors as system calls, which are not text
        console = Console(highlight=False, color_system=None, legacy_windows=False)
    with console.capture() as captured:
        console.print(content, crop=False)
    return captured.get()


# --- Writers -------------------------------------------------------------------------------------


def write(text: SafeText) -> None:
    """Write to standard output."""
    sys.stdout.write(_open(text))
    sys.stdout.flush()


def say(text: SafeText, style: str | None = None) -> None:
    """Write one line to standard error."""
    console = Console(stderr=True, highlight=False, soft_wrap=True)
    console.print(_open(text), style=style, markup=False)


def save(path: Path, text: SafeText) -> None:
    """Write a report file."""
    path.write_text(_open(text), encoding="utf-8", newline="\n")


def send(client: httpx.Client, url: str, body: SafeText, headers: dict[str, str]) -> httpx.Response:
    """POST ``body`` to an LLM provider. ``headers`` hold the provider's own API key."""
    content = _open(body).encode("utf-8")
    return client.post(
        url, content=content, headers={"Content-Type": "application/json", **headers}
    )


# --- Unexpected errors ---------------------------------------------------------------------------


def error_place(error: BaseException) -> str:
    """The kind of an unexpected error and where in Zirah it happened, e.g.
    ``ValueError at scoring.py:120``.

    Its message is left out. It can quote part of the scanned text, and half a secret matches no
    rule, so it could not be masked.
    """
    package = Path(__file__).parent
    for frame in reversed(traceback.extract_tb(error.__traceback__)):
        path = Path(frame.filename)
        if path.is_relative_to(package):
            return f"{type(error).__name__} at {path.name}:{frame.lineno}"
    return type(error).__name__


def crash(error: BaseException) -> None:
    """Say on standard error that Zirah stopped on an unexpected error."""
    say(message(f"error: Zirah stopped on an unexpected error ({error_place(error)})."))


def prepare() -> None:
    """Never crash on a character the console encoding lacks (e.g. CJK text in a cp1252
    console): write an escape for it instead."""
    for stream in (sys.stdout, sys.stderr):
        encoding = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
        if encoding != "utf8" and isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")
