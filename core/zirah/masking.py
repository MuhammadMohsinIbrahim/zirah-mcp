"""Finding secrets in a text and masking them (SECURITY.md P1).

Masking and the last check before a write or a send both use :func:`find_secrets`, so they
always see the same text. It reads a text three ways:

- as written,
- as a reader sees it: escapes, HTML entities and percent codes decoded, invisible characters
  removed, look-alike letters folded,
- and with line breaks joined.

A secret becomes ``<redacted:ab12>``. No character of it is kept. The short code comes from the
scanned manifest and the place, never from the secret, so it says nothing about the secret and
the same place always gets the same code.
"""

from __future__ import annotations

import hashlib
import html
import math
import re
import unicodedata
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, fields, is_dataclass, replace
from enum import Enum
from functools import lru_cache
from itertools import combinations
from typing import Any, Final, TypeVar
from urllib.parse import unquote

from pydantic import BaseModel

from zirah.invisible import INVISIBLE
from zirah.models import Module, canonical_json
from zirah.rulepack import Rule, load_rulepack, secret_spans

T = TypeVar("T")
Span = tuple[int, int]

PLACEHOLDER: Final = re.compile(r"<redacted:[0-9a-f]{4}>")
"""What replaces a secret."""
_NOTHING_LEFT = re.compile(rf"(?:{PLACEHOLDER.pattern}|[\s…])*")
"""Text that is already masked."""

_BREAK = r"\r\n\v\f\x85\u2028\u2029"
_SPACES = re.compile(r"\s++")
_INVISIBLE = re.compile(f"[{INVISIBLE}]")
_HAS_BREAK = re.compile(f"[{_BREAK}]")
_PLAIN = re.compile(r"[A-Za-z0-9_]{0,19}")
"""Too short and simple for any secret rule. Most parameter names are like this."""

_LETTER_ESCAPES: Final = {"n": "\n", "r": "\r", "t": "\t", "v": "\v", "f": "\f"}
_WAYS: Final = {
    "backslash": (
        "\\",
        r"(?P<escape>\\+(?:"
        r"u(?P<high>[dD][89abAB][0-9a-fA-F]{2})\\+u(?P<low>[dD][c-fC-F][0-9a-fA-F]{2})"
        r"|(?:u(?P<u>[0-9a-fA-F]{4})|U(?P<long>[0-9a-fA-F]{8})|x(?P<x>[0-9a-fA-F]{2}))"
        r"|(?P<letter>[nrtvf])|(?P<sign>[!-/:-@\[-`{-~])))",
    ),
    "entity": (
        "&",
        r"(?P<entity>&(?:amp;)*(?:#0*(?P<dec>[0-9]{1,7})|#[xX]0*(?P<hex>[0-9a-fA-F]{1,6})"
        r"|(?P<name>[A-Za-z][A-Za-z0-9]{1,31}));?)",
    ),
    "percent": (
        "%",
        r"(?P<percent>%(?:25)*(?:[0-7][0-9a-fA-F]"
        r"|[c-fC-F][0-9a-fA-F](?:%(?:25)*[89abAB][0-9a-fA-F]){1,3}))",
    ),
}
"""The ways to write a character that programs turn back into it: the sign that starts one, and
its pattern. JSON and source code use backslashes, HTML and Markdown use entities (``&#103;``)
and addresses use percent signs (``%67``).

Text that is encoded several times, like ``&amp;#103;`` or ``%2567``, is decoded in one step. So
is a backslash that every layer of JSON doubles."""

_AS_SHOWN = rf"(?P<hidden>[{INVISIBLE}]+)|(?P<wide>[^\x00-\x7f{INVISIBLE}]+)"
_MOST_ROUNDS = 8
"""How often a text is decoded when one way of writing hides another, as in ``%26%23103;``."""


@lru_cache(maxsize=8)
def _special(ways: frozenset[str]) -> re.Pattern[str]:
    """Everything a reader who decodes ``ways`` sees differently from how it is written."""
    return re.compile(
        "|".join([pattern for w, (_, pattern) in _WAYS.items() if w in ways] + [_AS_SHOWN])
    )


_BACKSLASHES = _special(frozenset({"backslash"}))

_ENDS_SECRET = re.compile(r'["`<|]')
"""In a rendered report these characters end the text a secret can be in."""


@lru_cache(maxsize=1)
def bundled_secret_rules() -> tuple[Rule, ...]:
    """The secret rules of the bundled rule pack (loaded once)."""
    return load_rulepack().for_module(Module.D4)


def shannon_entropy(value: str) -> float:
    """Bits of entropy per character of ``value``; 0 for empty or single-character text."""
    counts = Counter(value)
    total = len(value)
    return -sum(n / total * math.log2(n / total) for n in counts.values()) if total else 0.0


def random_enough(rule: Rule, match: re.Match[str]) -> bool:
    """Whether every secret in ``match`` has the entropy the rule asks for."""
    if rule.min_entropy is None:
        return True
    return all(
        shannon_entropy(match.string[start:end]) >= rule.min_entropy
        for start, end in secret_spans(match)
    )


# --- One text, read the way a person reads it ------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Form:
    """A changed copy of a text that knows where each of its characters came from."""

    text: str
    starts: tuple[int, ...]
    pieces: tuple[tuple[int, int, bool], ...]
    """For each piece: start and end in the source, and whether it was copied unchanged."""

    def source(self, start: int, end: int) -> Span:
        """The part of the source that ``text[start:end]`` came from (never empty)."""
        first = bisect_right(self.starts, start) - 1
        last = bisect_right(self.starts, end - 1) - 1
        lo, _, same = self.pieces[first]
        if same:
            lo += start - self.starts[first]
        last_lo, hi, same = self.pieces[last]
        if same:
            hi = last_lo + end - self.starts[last]
        return lo, hi


def _rewrite(text: str, changes: Iterator[tuple[int, int, str]]) -> _Form | None:
    """``text`` with ``changes`` (start, end, new text) made, or ``None`` without any."""
    parts: list[str] = []
    starts: list[int] = []
    pieces: list[tuple[int, int, bool]] = []
    size = pos = 0

    def add(part: str, start: int, end: int, same: bool) -> None:
        nonlocal size
        if part:
            parts.append(part)
            starts.append(size)
            pieces.append((start, end, same))
            size += len(part)

    changed = False
    for start, end, new in changes:
        changed = True
        add(text[pos:start], pos, start, True)
        add(new, start, end, False)
        pos = end
    if not changed:
        return None
    add(text[pos:], pos, len(text), True)
    return _Form("".join(parts), tuple(starts), tuple(pieces))


def _seen(text: str) -> str:
    """What a reader sees of decoded characters."""
    return unicodedata.normalize("NFKC", _INVISIBLE.sub("", text))


def _decoded(match: re.Match[str]) -> str:
    """The characters that an escape, an entity or a percent code stands for."""
    part = match.groupdict()
    if part.get("escape"):
        if part["high"]:
            pair = int(part["high"], 16) - 0xD800, int(part["low"], 16) - 0xDC00
            return chr(0x10000 + (pair[0] << 10) + pair[1])
        if part["letter"]:
            return _LETTER_ESCAPES[part["letter"]]
        if part["sign"]:
            return part["sign"]
        code = int(part["u"] or part["long"] or part["x"], 16)
        return chr(code) if code <= 0x10FFFF else ""
    if part.get("entity"):
        if part["dec"]:
            return html.unescape(f"&#{part['dec']};")
        if part["hex"]:
            return html.unescape(f"&#x{part['hex']};")
        name = "&" + part["name"]
        return html.unescape(name + ";" if match[0].endswith(";") else name)
    codes = re.sub("%(?:25)*(?=[0-9a-fA-F]{2})", "%", match[0])
    return unquote(codes, errors="replace")


def _reader_changes(text: str, special: re.Pattern[str]) -> Iterator[tuple[int, int, str]]:
    for match in special.finditer(text):
        start, end = match.span()
        if match["hidden"]:
            yield start, end, ""
        elif match["wide"]:
            if unicodedata.normalize("NFKC", match["wide"]) == match["wide"]:
                continue
            for index, char in enumerate(match["wide"], start):
                form = unicodedata.normalize("NFKC", char)
                if form != char:
                    yield index, index + 1, form
        else:
            new = _seen(_decoded(match))
            if new != match[0]:  # an unknown entity stays as it is
                yield start, end, new


def _joined_changes(text: str) -> Iterator[tuple[int, int, str]]:
    for match in _SPACES.finditer(text):
        if _HAS_BREAK.search(match[0]):
            yield *match.span(), ""


@dataclass(frozen=True, slots=True)
class _Reading:
    """A text after some steps of decoding, with the way back to the source."""

    text: str
    steps: tuple[_Form, ...] = ()

    def then(self, changes: Iterator[tuple[int, int, str]]) -> _Reading | None:
        form = _rewrite(self.text, changes)
        return None if form is None else _Reading(form.text, (*self.steps, form))

    def source(self, start: int, end: int) -> Span:
        for step in reversed(self.steps):
            start, end = step.source(start, end)
        return start, end


def _read(text: str, ways: frozenset[str]) -> _Reading:
    """``text`` as someone sees it whose program decodes ``ways``."""
    reading = _Reading(text)
    for _ in range(_MOST_ROUNDS):
        more = reading.then(_reader_changes(reading.text, _special(ways)))
        if more is None:
            break
        reading = more
    return reading


def _readings(text: str) -> list[_Reading]:
    """The different ways to see ``text``, the text as written first.

    A browser, a JSON viewer and a terminal decode different things. One reading that decodes
    everything is not enough: text after a key could then make it look too long to be one.
    """
    present = [way for way, (sign, _) in _WAYS.items() if sign in text]
    choices = [frozenset(_WAYS)] if present else []
    for size in range(len(present)):
        choices += [frozenset(some) for some in combinations(present, size)]
    if present and len(present) < len(_WAYS):
        choices.append(frozenset(present))
    found = {text: _Reading(text)}
    for ways in choices or [frozenset[str]()]:
        reading = _read(text, ways)
        found.setdefault(reading.text, reading)
    return list(found.values())


# --- Finding ---------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Secret:
    """Where one secret is in a text. It never holds the secret."""

    start: int
    end: int
    match_start: int
    match_end: int
    """The whole match of the rule, with the words around the secret."""
    likely: bool
    """Whether it is random enough to be reported, and not only masked."""
    hidden: bool = False
    """Whether the text as written does not show it."""

    @property
    def span(self) -> Span:
        return self.start, self.end

    def moved(self, by: int) -> Secret:
        return replace(
            self,
            start=self.start + by,
            end=self.end + by,
            match_start=self.match_start + by,
            match_end=self.match_end + by,
        )


def find_secrets(
    text: str, rules: Sequence[Rule], *, rendered: bool = False, lines: bool = False
) -> list[Secret]:
    """Every secret in ``text``: what the rules report, and more that they only mask. A
    placeholder such as ``token=YOUR_TOKEN_1234`` is masked, but it is no finding.

    ``rendered`` is for a finished report or request: a secret ends where the scanned text
    around it ends, so quotes and what follows them are never taken for one. ``lines`` is for
    reports made of lines. A line break there is part of the layout, so each line is read alone.
    A secret with a format of its own is still found across them.
    """
    if _PLAIN.fullmatch(text):
        return []
    readings = _readings(text)
    alone = _line_by_line(text, readings, rules) if lines else _as_read(readings, rules, rendered)
    return alone + _across_lines(readings, rules, rendered, merged([s.span for s in alone]))


def may_cut(text: str) -> bool:
    """Whether a report may show only the start of ``text``. Half a secret matches no rule, so the
    last check could not find it. Texts in a report are masked and can be cut. If one still holds a
    secret, it stays whole, and the last check masks and reports it."""
    return not find_secrets(text, bundled_secret_rules(), rendered=True)


def _matches(
    text: str, rules: Sequence[Rule]
) -> Iterator[tuple[Rule, Iterator[re.Match[str]], Iterator[tuple[re.Match[str], bool]]]]:
    """For each rule that can match ``text``, what it reports and what it only masks. The plain
    search for literals is fast and rules out most texts."""
    folded = text.casefold()
    for rule in rules:
        if rule.literals and not any(part in text for part in rule.literals):
            continue
        no_masks = rule.mask_literals and not any(part in folded for part in rule.mask_literals)
        yield rule, rule.finditer(text), iter(()) if no_masks else rule.to_mask(text)


def _search(
    text: str, rules: Sequence[Rule], rendered: bool
) -> Iterator[tuple[int, int, re.Match[str], bool]]:
    """Each secret in ``text``, its match, and whether a rule would report it."""
    for rule, reports, masks in _matches(text, rules):
        matches = [(match, random_enough(rule, match)) for match in reports]
        matches += [(match, False) for match, hide in masks if hide]
        for match, reported in matches:
            for start, end in secret_spans(match):
                value = text[start:end]
                if rendered and (stop := _ENDS_SECRET.search(value)):
                    value = value[: stop.start()]
                if _NOTHING_LEFT.fullmatch(value):
                    continue
                if rendered and not any(map(str.isalnum, _BACKSLASHES.sub("", value))):
                    continue  # only layout, e.g. the line break after a masked key
                start += len(value) - len(value.lstrip())
                yield start, start + len(value.strip()), match, reported


def _as_read(readings: Sequence[_Reading], rules: Sequence[Rule], rendered: bool) -> list[Secret]:
    """The secrets someone sees who reads the text in one of these ways."""
    found: list[Secret] = []
    written: list[Span] = []
    for number, reading in enumerate(readings):
        for start, end, match, reported in _search(reading.text, rules, rendered):
            span, around = reading.source(start, end), reading.source(*match.span())
            hidden = number > 0 and not _touches(written, *span)
            found.append(Secret(*span, *around, reported, hidden))
        if number == 0:
            written = merged([s.span for s in found])
    return found


def _line_by_line(text: str, readings: Sequence[_Reading], rules: Sequence[Rule]) -> list[Secret]:
    """The secrets in each line of a finished report. Only lines where something in the whole text
    looks like a secret are read, which are all that can have one."""
    starts = [0, *(match.end() for match in re.finditer("\n", text)), len(text) + 1]
    numbers: set[int] = set()
    for reading in readings:
        for _, reports, masks in _matches(reading.text, rules):
            for match in (*reports, *(match for match, _ in masks)):
                first, last = reading.source(*match.span())
                numbers.update(range(bisect_right(starts, first) - 1, bisect_left(starts, last)))
    return [
        secret.moved(starts[number])
        for number in sorted(numbers)
        for secret in _as_read(
            _readings(text[starts[number] : starts[number + 1] - 1]), rules, rendered=True
        )
    ]


def _across_lines(
    readings: Sequence[_Reading], rules: Sequence[Rule], rendered: bool, seen: list[Span]
) -> list[Secret]:
    """The secrets that are split by line breaks. ``seen`` are the others."""
    found = []
    for reading in readings:
        joined = reading.then(_joined_changes(reading.text))
        if joined is None:
            continue
        for start, end, match, reported in _search(joined.text, rules, rendered):
            if not _HAS_BREAK.search(reading.text, *joined.steps[-1].source(start, end)):
                continue  # not split
            # Joined lines of ordinary text can put a word like "token" before any long word.
            # Only a secret with a format of its own is proof that a line break split it.
            own_format = reported and (start, end) == match.span()
            if rendered and not own_format:
                continue
            span, around = joined.source(start, end), joined.source(*match.span())
            found.append(Secret(*span, *around, own_format, not _touches(seen, *span)))
    return found


def _touches(spans: Sequence[Span], start: int, end: int) -> bool:
    """Whether one of ``spans`` (in order and apart) shares a character with this one."""
    after = bisect_left(spans, end, key=lambda span: span[0])
    return after > 0 and spans[after - 1][1] > start


def merged(spans: Sequence[Span]) -> list[Span]:
    """``spans`` in order, with overlapping ones made one."""
    result: list[Span] = []
    for start, end in sorted(spans):
        if result and start < result[-1][1]:
            result[-1] = (result[-1][0], max(result[-1][1], end))
        else:
            result.append((start, end))
    return result


# --- Masking ---------------------------------------------------------------------------------

_MOST_REMEMBERED = 200_000
"""How many texts without a secret one scan remembers."""
_ROUNDS = 5
"""How often one text is masked at most. The words next to a masked secret can look like one."""


class Masker:
    """Masks the secrets that ``rules`` find. ``salt`` is the hash of the scanned manifest.

    It remembers texts without a secret, so each thread uses its own (:meth:`copy`)."""

    def __init__(self, rules: Sequence[Rule] | None = None, salt: str = "") -> None:
        self.rules = tuple(bundled_secret_rules() if rules is None else rules)
        self.salt = salt
        self._clean: set[str] = set()

    def copy(self) -> Masker:
        """One that masks the same way and shares nothing that changes."""
        return Masker(self.rules, self.salt)

    def learn(self, copies: Iterable[Masker]) -> None:
        """Remember what ``copies`` found out, once the threads that used them have ended."""
        for copy in copies:
            self._clean |= copy._clean

    def placeholder(self, where: str) -> str:
        """The text shown for a secret at ``where``, which must not hold the secret."""
        digest = hashlib.sha256(canonical_json([self.salt, where])).hexdigest()
        return f"<redacted:{digest[:4]}>"

    def find(self, text: str) -> list[Secret]:
        """Every secret in ``text``. Each analyzer reads the same texts, so a text without a
        secret is remembered and not searched again. A text with one is never kept."""
        if text in self._clean:
            return []
        found = find_secrets(text, self.rules)
        if not found and len(self._clean) < _MOST_REMEMBERED:
            self._clean.add(text)
        return found

    def places(self, text: str) -> list[Span]:
        """Where the secrets are, with the words around them that make them one."""
        return [(s.match_start, s.match_end) for s in self.find(text)]

    def mask(self, text: str, where: str) -> str:
        """``text`` with every secret masked. Masking twice changes nothing."""
        found = self.find(text)
        for _ in range(_ROUNDS):
            if not found:
                break
            text = self._replace(text, found, where)
            found = find_secrets(text, self.rules)
        return text

    def mask_rendered(self, text: str, where: str, *, lines: bool) -> tuple[str, int]:
        """A finished report or request with every secret masked, and how many there were (see
        :func:`find_secrets`)."""
        count = 0
        for _ in range(_ROUNDS):
            if not (found := find_secrets(text, self.rules, rendered=True, lines=lines)):
                break
            text, count = self._replace(text, found, where), count + len(found)
        return text, count

    def mask_match(self, match: re.Match[str], where: str) -> str:
        """The matched text of a secret rule with its secrets masked."""
        text, pos, parts = match.string, match.start(), []
        for start, end in secret_spans(match):
            start += len(text[start:end]) - len(text[start:end].lstrip())
            parts += [text[pos:start], self.placeholder(where)]
            pos = end
        return "".join([*parts, text[pos : match.end()]])

    def _replace(self, text: str, found: Sequence[Secret], where: str) -> str:
        label = self.placeholder(where)
        parts, pos = [], 0
        for start, end in merged([s.span for s in found]):
            parts += [text[pos:start], label]
            pos = end
        return "".join([*parts, text[pos:]])

    def key(self, name: str, parent: str, index: int) -> str:
        """The name of a member of an object. ``index`` is its position there, so two masked
        names in one object get different codes."""
        return self.mask(name, f"{parent}#{index}")

    def everything(self, value: T, where: str = "") -> T:
        """A copy of ``value`` with every string in it masked: in models, dataclasses, lists and
        mappings, keys included. New fields are covered without being named here."""
        result: Any = self._everything(value, where)
        return result  # type: ignore[no-any-return]

    def _everything(self, value: Any, where: str) -> Any:
        if isinstance(value, str) and not isinstance(value, Enum):
            return self.mask(value, where)
        if isinstance(value, BaseModel):
            old = {name: getattr(value, name) for name in type(value).model_fields}
            new = {name: self._everything(item, f"{where}/{name}") for name, item in old.items()}
            changed = {name: item for name, item in new.items() if item is not old[name]}
            return value.model_copy(update=changed) if changed else value
        if is_dataclass(value) and not isinstance(value, type):
            old = {f.name: getattr(value, f.name) for f in fields(value)}
            new = {name: self._everything(item, f"{where}/{name}") for name, item in old.items()}
            changed = {name: item for name, item in new.items() if item is not old[name]}
            return replace(value, **changed) if changed else value
        if isinstance(value, Mapping):
            pairs = {}
            for index, (key, item) in enumerate(value.items()):
                name = self.key(key, where, index) if isinstance(key, str) else key
                pairs[name] = self._everything(item, f"{where}/{_pointer(name)}")
            same = len(pairs) == len(value) and all(
                a is b and pairs[a] is value[b] for a, b in zip(pairs, value, strict=True)
            )
            return value if same else pairs
        if isinstance(value, list | tuple):
            items = [self._everything(item, f"{where}/{i}") for i, item in enumerate(value)]
            if all(a is b for a, b in zip(items, value, strict=True)):
                return value
            return items if isinstance(value, list) else tuple(items)
        return value


def _pointer(part: Any) -> str:
    return str(part).replace("~", "~0").replace("/", "~1")


def map_strings(value: Any, change: Callable[[str], str]) -> Any:
    """A copy of a JSON value with ``change`` applied to every string, keys included."""
    if isinstance(value, str):
        return change(value)
    if isinstance(value, Mapping):
        return {map_strings(k, change): map_strings(v, change) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [map_strings(item, change) for item in value]
    return value
