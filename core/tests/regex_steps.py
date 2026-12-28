"""Counts the work a regular expression does, so that tests need no clock.

It matches the way Python's ``re`` does, by trying and going back, and counts every character it
looks at. The count depends only on the pattern and the text. It is the same on every computer
and at every load. ``re`` has shortcuts that this does not have, so the count is an upper limit.

``test_bundle_speed.py`` checks that both find the same matches in all rule examples.
"""

from __future__ import annotations

import re
import re._constants as op  # type: ignore[import-not-found]
import re._parser as parser  # type: ignore[import-not-found]
from collections.abc import Iterator, Sequence
from itertools import islice
from typing import Any

Node = tuple[Any, Any]
ONE_CHARACTER = (op.LITERAL, op.NOT_LITERAL, op.IN, op.ANY)
CLASSES = {
    op.CATEGORY_DIGIT: r"\d",
    op.CATEGORY_NOT_DIGIT: r"\D",
    op.CATEGORY_SPACE: r"\s",
    op.CATEGORY_NOT_SPACE: r"\S",
    op.CATEGORY_WORD: r"\w",
    op.CATEGORY_NOT_WORD: r"\W",
}


class TooManyStepsError(Exception):
    pass


class Counter:
    """One pattern. ``steps`` is the work done so far."""

    def __init__(self, pattern: re.Pattern[str], limit: float = float("inf")) -> None:
        self.items: Sequence[Node] = list(parser.parse(pattern.pattern, pattern.flags))
        self.flags = pattern.flags
        self.limit = limit
        self.steps = 0
        self.text = ""
        self.groups: dict[int, tuple[int, int]] = {}
        self._fits: dict[tuple[int, int, str], bool] = {}

    def spans(self, text: str) -> list[tuple[int, int]]:
        """The same as ``[m.span() for m in pattern.finditer(text)]``."""
        self.text = text
        found, start, last = [], 0, -1
        while start <= len(text):
            self.groups = {}
            ends = self._sequence(self.items, 0, start, self.flags)
            end = next((e for e in ends if e > start or start != last), None)
            if end is None:
                start += 1
                continue
            found.append((start, end))
            last = end
            start = end
        return found

    def _step(self) -> None:
        self.steps += 1
        if self.steps > self.limit:
            raise TooManyStepsError

    def _sequence(self, items: Sequence[Node], at: int, pos: int, flags: int) -> Iterator[int]:
        """Every place where a match of ``items[at:]`` from ``pos`` can end, best first."""
        if at == len(items):
            yield pos
            return
        for end in self._node(items[at], pos, flags):
            yield from self._sequence(items, at + 1, end, flags)

    def _node(self, node: Node, pos: int, flags: int) -> Iterator[int]:
        kind, value = node
        if kind in ONE_CHARACTER:
            if self._fits_at(node, pos, flags):
                yield pos + 1
        elif kind is op.SUBPATTERN:
            group, add, remove, inner = value
            for end in self._sequence(inner, 0, pos, (flags | add) & ~remove):
                before = self.groups.get(group)
                if group is not None:
                    self.groups[group] = (pos, end)
                yield end
                if before is not None:
                    self.groups[group] = before
                else:
                    self.groups.pop(group, None)
        elif kind is op.BRANCH:
            for branch in value[1]:
                yield from self._sequence(branch, 0, pos, flags)
        elif kind in (op.MAX_REPEAT, op.MIN_REPEAT, op.POSSESSIVE_REPEAT):
            ends = self._repeat(kind, value, pos, flags)
            yield from islice(ends, 1) if kind is op.POSSESSIVE_REPEAT else ends
        elif kind is op.ATOMIC_GROUP:
            first = next(self._sequence(value, 0, pos, flags), None)
            if first is not None:
                yield first
        elif kind in (op.ASSERT, op.ASSERT_NOT):
            if self._looks(value, pos, flags) is (kind is op.ASSERT):
                yield pos
        elif kind is op.GROUPREF:
            start, end = self.groups[value]
            self._step()
            if self.text.startswith(self.text[start:end], pos):
                yield pos + end - start
        elif kind is op.GROUPREF_EXISTS:
            group, yes, no = value
            branch = yes if group in self.groups else no or []
            yield from self._sequence(branch, 0, pos, flags)
        elif kind is op.AT:
            self._step()
            if self._at(value, pos, flags):
                yield pos
        else:
            raise NotImplementedError(f"{kind} is not counted yet, add it here")

    def _repeat(self, kind: Any, value: Any, pos: int, flags: int) -> Iterator[int]:
        low, high, inner = value
        most = len(self.text) + 1 if high is op.MAXREPEAT else high
        if len(inner) == 1 and inner[0][0] in ONE_CHARACTER:
            if kind is op.MIN_REPEAT:
                count = 0
                while count < low or count <= most:
                    if count >= low:
                        yield pos + count
                    if count == most or not self._fits_at(inner[0], pos + count, flags):
                        return
                    count += 1
            count = 0
            while count < most and self._fits_at(inner[0], pos + count, flags):
                count += 1
            for taken in range(count, low - 1, -1):
                self._step()
                yield pos + taken
            return
        yield from self._repeat_group(kind is op.MIN_REPEAT, low, most, inner, pos, flags)

    def _repeat_group(
        self, lazy: bool, low: int, most: int, inner: Sequence[Node], pos: int, flags: int
    ) -> Iterator[int]:
        # A stack and not a recursion, because a group can repeat once per character.
        if lazy and low == 0:
            yield pos
        stack = [(pos, self._sequence(inner, 0, pos, flags))] if most else []
        while stack:
            here, ends = stack[-1]
            end = next(ends, None)
            count = len(stack)
            if end is None:
                stack.pop()
                if not lazy and count - 1 >= low:
                    yield here
            elif end > here or count <= low:
                if lazy and count >= low:
                    yield end
                if count < most:
                    stack.append((end, self._sequence(inner, 0, end, flags)))
                elif not lazy:
                    yield end
        if not most:
            yield pos

    def _looks(self, value: Any, pos: int, flags: int) -> bool:
        direction, inner = value
        if direction < 0:
            pos -= inner.getwidth()[0]
        return pos >= 0 and next(self._sequence(inner, 0, pos, flags), None) is not None

    def _at(self, where: Any, pos: int, flags: int) -> bool:
        text = self.text
        if where in (op.AT_BOUNDARY, op.AT_NON_BOUNDARY):
            before = pos > 0 and re.match(r"\w", text[pos - 1]) is not None
            after = pos < len(text) and re.match(r"\w", text[pos]) is not None
            return (before is not after) is (where is op.AT_BOUNDARY)
        lines = bool(flags & re.MULTILINE)
        if where is op.AT_BEGINNING:
            return pos == 0 or (lines and text[pos - 1] == "\n")
        if where is op.AT_BEGINNING_STRING:
            return pos == 0
        if where is op.AT_END:
            return pos == len(text) or (text[pos] == "\n" and (lines or pos == len(text) - 1))
        return pos == len(text)

    def _fits_at(self, node: Node, pos: int, flags: int) -> bool:
        self._step()
        if pos >= len(self.text):
            return False
        key = (id(node[1]) if node[0] is op.IN else hash(node), flags, self.text[pos])
        if key not in self._fits:
            self._fits[key] = _fits(node, self.text[pos], flags)
        return self._fits[key]


def _fits(node: Node, char: str, flags: int) -> bool:
    kind, value = node
    if kind is op.ANY:
        return char != "\n" or bool(flags & re.DOTALL)
    forms = {char, char.lower(), char.upper()} if flags & re.IGNORECASE else {char}
    codes = {ord(form) for form in forms if len(form) == 1}
    if kind is op.LITERAL:
        return value in codes or (bool(flags & re.IGNORECASE) and chr(value).lower() in forms)
    if kind is op.NOT_LITERAL:
        return not _fits((op.LITERAL, value), char, flags)
    wanted = True
    for part, detail in value:
        if part is op.NEGATE:
            wanted = False
        elif (
            (part is op.LITERAL and _fits((op.LITERAL, detail), char, flags))
            or (part is op.RANGE and any(detail[0] <= code <= detail[1] for code in codes))
            or (part is op.CATEGORY and re.match(CLASSES[detail], char))
        ):
            return wanted
    return not wanted
