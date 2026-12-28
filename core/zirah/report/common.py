"""Helpers shared by the human-readable reports (terminal, markdown).

Snippets come from untrusted manifests: before display they are escaped so invisible
characters, control codes and line breaks show up as visible ``\\uXXXX``-style escapes instead
of acting on the terminal or the page. Secrets are masked when the result is built, and once more
before a report is written (see :mod:`zirah.boundary`).
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass

from zirah.analyzers.bundle_files import ARCHIVE_PREFIX
from zirah.analyzers.common import OUTPUT_PREFIX, TARGET_PREFIX
from zirah.masking import PLACEHOLDER, may_cut
from zirah.models import (
    CoverageGap,
    Finding,
    Grade,
    LlmReason,
    Manifest,
    ScanResult,
    Severity,
    Target,
    TargetKind,
)
from zirah.scoring import MAX_SCORE, Score, finding_weight

BACKSLASH = chr(92)

SNIPPET_CHARS = 120
"""Longest snippet shown per finding in a report (after escaping)."""

REMEDIATION_CHARS = 160
"""Longest one-line remediation shown per finding."""

REMEDIATION_MIN_CHARS = 40
"""Sentences are added to a one-line remediation until it is at least this long, so a bare
"Remove the text." comes with its reason."""

NAME_CHARS = 60
"""Longest tool/prompt/resource name shown in a location label."""

LOCATION_SEPARATOR = " \N{SINGLE RIGHT-POINTING ANGLE QUOTATION MARK} "

SAME_TEXT = "(same text as above)"
"""Shown instead of a snippet identical to the previous finding's at the same location."""

GRADE_MEANING: dict[Grade, str] = {
    Grade.A: "No significant findings.",
    Grade.B: "Minor findings. Review them before use.",
    Grade.C: "Notable findings. Fix or accept them before use.",
    Grade.D: "Serious findings. Avoid this server until they are fixed.",
    Grade.F: "Severe findings. Do not use this server until they are fixed.",
}

NO_FINDINGS = "No findings."
NO_FINDINGS_IN_BUNDLE = "No issues found in what was checked."
NOTHING_CHECKED = "Nothing was checked, so this says nothing about whether the bundle is safe."

LLM_INCOMPLETE = "LLM review incomplete"

LLM_REASON: dict[LlmReason, str] = {
    LlmReason.TIMEOUT: "the model did not answer in time",
    LlmReason.CONNECTION: "the provider could not be reached",
    LlmReason.HTTP_ERROR: "the provider answered with an HTTP error",
    LlmReason.INVALID_REPLY: "the reply was not usable",
    LlmReason.REDACTION_FAILED: "secrets could not be redacted, so nothing was sent",
    LlmReason.INTERNAL_ERROR: "the review stopped on an internal error",
}

_FILE_LINE = re.compile(r":\d+$")
"""The end of a location in a file: ``<path>:<line>``."""

_HIDDEN_CATEGORIES = {"Cc", "Cf", "Co", "Cs", "Cn", "Zl", "Zp"}
_NAMED_ESCAPES = {"\n": "n", "\r": "r", "\t": "t"}


def _is_hidden(char: str) -> bool:
    category = unicodedata.category(char)
    if category in _HIDDEN_CATEGORIES:
        return True
    if category == "Zs":
        return char != " "
    code = ord(char)
    return 0xFE00 <= code <= 0xFE0F or 0xE0100 <= code <= 0xE01EF  # variation selectors


def _escape_char(char: str) -> str:
    if char in _NAMED_ESCAPES:
        return BACKSLASH + _NAMED_ESCAPES[char]
    if _is_hidden(char):
        code = ord(char)
        return f"{BACKSLASH}u{code:04x}" if code <= 0xFFFF else f"{BACKSLASH}U{code:08x}"
    return char


def escape_text(text: str, limit: int | None = None) -> str:
    """``text`` with every invisible, control or unusual space character written as an
    escape (``\\n``, ``\\u200b``, ``\\U000e0041``), so what is shown is what is there.

    With ``limit``, the result is at most that long and ends in ``…`` when cut; an escape is
    never cut in half. See :func:`zirah.masking.may_cut` for the one exception.
    """
    pieces = [_escape_char(char) for char in text]
    if limit is None or sum(map(len, pieces)) <= limit or not may_cut(text):
        return "".join(pieces)
    kept: list[str] = []
    room = limit - 1
    for piece in pieces:
        if len(piece) > room:
            break
        kept.append(piece)
        room -= len(piece)
    return "".join(kept).rstrip() + "…"


def shorten(text: str, limit: int) -> str:
    """``text`` cut to at most ``limit`` characters, ending in ``…`` when cut."""
    if len(text) <= limit or not may_cut(text):
        return text
    return text[: limit - 1].rstrip() + "…"


def display_snippet(finding: Finding, limit: int = SNIPPET_CHARS) -> str:
    """The finding's snippet, escaped and shortened for display."""
    return escape_text(finding.evidence.snippet, limit)


def one_line(text: str, limit: int = REMEDIATION_CHARS) -> str:
    """The first sentences of ``text`` on one line: at least ``REMEDIATION_MIN_CHARS`` long
    when the text allows, at most ``limit``."""
    flat = " ".join(text.split())
    end = flat.find(". ")
    while 0 <= end < REMEDIATION_MIN_CHARS:
        end = flat.find(". ", end + 1)
    return shorten(flat if end < 0 else flat[: end + 1], limit)


def _pointer_parts(pointer: str) -> list[str]:
    return [p.replace("~1", "/").replace("~0", "~") for p in pointer.split("/")[1:]]


def _name(kind: str, index: int, value: str) -> str:
    """``tool "add"``, or ``tool[3] <redacted:ab12>`` when the name itself had a secret in it."""
    shown = escape_text(value, NAME_CHARS)
    return f"{kind}[{index}] {shown}" if PLACEHOLDER.search(value) else f'{kind} "{shown}"'


def describe_location(location: str, manifest: Manifest) -> str:
    """A readable label for an evidence location, e.g. ``tool "add"`` then ``description``,
    joined by ``LOCATION_SEPARATOR``.

    Falls back to the raw location when it does not point into ``manifest``.
    """
    if _FILE_LINE.search(location) or location.startswith(ARCHIVE_PREFIX):
        return location
    if location.startswith(TARGET_PREFIX):
        rest = location.removeprefix(TARGET_PREFIX)
        return {"/location": "target location", "/args": "target arguments"}.get(rest, location)
    if location.startswith(OUTPUT_PREFIX):
        return "finished output"

    parts = _pointer_parts(location)
    labels: list[str] = []
    try:
        head = parts[0] if parts else ""
        if head in ("tools", "prompts", "resources"):
            index = int(parts[1])
            items: Sequence[object] = getattr(manifest, head)
            item = items[index]
            labels.append(_name(head[:-1], index, getattr(item, "name", "")))
            parts = parts[2:]
            if head == "prompts" and parts[:1] == ["arguments"]:
                argument = manifest.prompts[index].arguments[int(parts[1])]
                labels.append(_name("argument", int(parts[1]), argument.name))
                parts = parts[2:]
        elif head in ("instructions", "server_name", "server_version"):
            labels.append({"instructions": "server instructions"}.get(head, head.replace("_", " ")))
            parts = parts[1:]
        else:
            return location
    except (IndexError, ValueError):
        return location

    for part in parts:
        if part == "properties":
            continue
        labels.append(part.replace("_", " ") if part.endswith("_schema") else escape_text(part))
    return LOCATION_SEPARATOR.join(labels)


@dataclass(frozen=True, slots=True)
class LocationGroup:
    """All findings at one evidence location, heaviest first."""

    location: str
    findings: tuple[Finding, ...]
    points: float

    @property
    def severity(self) -> Severity:
        return self.findings[0].severity


def group_by_location(findings: Sequence[Finding], score: Score) -> list[LocationGroup]:
    """Findings grouped by location. Groups are ordered by their worst severity, then by the
    points they cost, then by location; findings inside a group by severity, then weight."""
    grouped: dict[str, list[Finding]] = {}
    for finding in findings:
        grouped.setdefault(finding.evidence.location, []).append(finding)

    groups = []
    for location, items in grouped.items():
        items.sort(key=lambda f: (-f.severity.rank, -finding_weight(f), f.rule_id, f.id))
        points = round(sum(score.points_for(f.id) for f in items), 2)
        groups.append(LocationGroup(location, tuple(items), points))
    groups.sort(key=lambda g: (-g.severity.rank, -g.points, g.location))
    return groups


def severity_counts(findings: Sequence[Finding]) -> list[tuple[Severity, int]]:
    """How many findings of each severity there are, worst first, zero counts left out."""
    counts = dict.fromkeys(reversed(Severity), 0)
    for finding in findings:
        counts[finding.severity] += 1
    return [(severity, count) for severity, count in counts.items() if count]


def score_text(result: ScanResult) -> str:
    """The trust score out of 100, with the number of INFO notes when there are any, e.g.
    ``100/100 (1 info note)``. INFO findings cost no points, so the note says they exist."""
    notes = sum(1 for f in result.findings if f.severity is Severity.INFO)
    text = f"{result.trust_score}/{MAX_SCORE}"
    if notes:
        text += f" ({notes} info note{'' if notes == 1 else 's'})"
    return text


def more_matches_text(finding: Finding) -> str | None:
    count = finding.more_matches
    if not count:
        return None
    return f"{count} more match{'' if count == 1 else 'es'} in this file"


def no_findings_text(result: ScanResult) -> str:
    if result.nothing_inspected:
        return NOTHING_CHECKED
    return NO_FINDINGS_IN_BUNDLE if result.coverage else NO_FINDINGS


def coverage_text(result: ScanResult) -> str | None:
    """What was not checked, on one line, or ``None`` when the result makes no statement."""
    if not result.coverage:
        return None
    gaps = [gap for area in result.coverage for gap in area.gaps]
    return f"Not checked: {_gap_list(gaps)}." if gaps else "Everything was checked."


def coverage_incomplete_text(result: ScanResult) -> str | None:
    """What this target kept from the checks, or ``None`` when nothing did."""
    gaps = result.incomplete_gaps
    if not gaps:
        return None
    return f"The scan is incomplete, so it may miss findings: {_gap_list(gaps)}."


def _gap_list(gaps: Sequence[CoverageGap]) -> str:
    texts = [gap.detail + (f" ({gap.count})" if gap.examples else "") for gap in gaps]
    return ", ".join(dict.fromkeys(texts))


def next_command(result: ScanResult) -> str:
    """The command that shows the whole coverage list, with file names and reason codes."""
    return f"zirah scan {target_label(result.target)} --format json"


def llm_incomplete_text(result: ScanResult) -> str | None:
    """Why the LLM review did not finish and what that means for the grade, or ``None`` when
    it finished or was not asked for."""
    if result.llm is None or result.llm.reason is None:
        return None
    return (
        f"{LLM_INCOMPLETE}: {LLM_REASON[result.llm.reason]}. "
        "The grade covers the static rules only."
    )


def chain_text(finding: Finding) -> str | None:
    """The finding's evidence chain on one line, escaped for display, or ``None`` when the
    finding has none, e.g. ``source: SSH private key; directive: timing; sink: none``."""
    chain = finding.chain
    if chain is None:
        return None
    directive = ", ".join(chain.directive) or "none"
    sink = ", ".join(chain.sink) or "none"
    return escape_text(f"source: {chain.source}; directive: {directive}; sink: {sink}")


def cap_explanation(score: Score) -> str | None:
    """Why the score was capped, in plain words, or ``None`` when it was not."""
    if score.cap is None:
        return None
    count = len(score.cap.finding_ids)
    noun = "finding" if count == 1 else "findings"
    return (
        f"Capped at {score.cap.limit} (from {score.uncapped_score}): {count} {score.cap.severity} "
        f"{noun} with {score.cap.confidence} confidence."
    )


def score_formula(score: Score) -> str:
    """How the score follows from the deductions, e.g.
    ``100 - 87 points (deductions rounded up) = 13``, plus the floor and cap when they apply."""
    text = (
        f"{MAX_SCORE} - {score.deducted_points} points (deductions rounded up) "
        f"= {score.uncapped_score}"
    )
    if score.deducted_points > MAX_SCORE:
        text += " (floored at 0)"
    if score.cap:
        text += f", capped at {score.cap.limit}"
    return text


def target_label(target: Target) -> str:
    """The target as one line: the file, server label or command, then its arguments (quoted
    when they hold spaces). Secrets were already redacted when the result was built."""
    if target.kind is TargetKind.HTTP:
        return target.location
    parts = [target.location, *target.args]
    return " ".join(f'"{part}"' if not part or " " in part else part for part in parts)
