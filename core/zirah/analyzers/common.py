"""Shared machinery for analyzers driven by YAML rules.

:func:`iter_text` flattens a manifest (and the target, for secrets) into strings, each with a
JSON Pointer to where it came from. :class:`RuleAnalyzer` runs a module's rules over those
strings and turns matches into findings, so a module's analyzer holds only what is special
about that module.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, ClassVar

from zirah.analyzers.base import Analyzer, ScanContext
from zirah.egress import remote_label
from zirah.invisible import ANY_INVISIBLE, INVISIBLE, visible_text
from zirah.models import Engine, Evidence, Finding, Manifest, Module, Target, TargetKind
from zirah.rulepack import Rule, Surface, secret_spans

BACKSLASH = chr(92)

CONTEXT_CHARS = 60
"""Characters of surrounding text kept on each side of a match in a finding's snippet."""

TARGET_PREFIX = "target:"
"""Locations outside the manifest start with this, e.g. ``target:/args``."""


@dataclass(frozen=True, slots=True)
class TextField:
    """One string from the scan target, with where it was found."""

    location: str
    """JSON Pointer into the manifest (``/tools/0/description``), or ``target:/...``."""
    text: str
    surface: Surface


def json_pointer(*parts: str | int) -> str:
    """Build a JSON Pointer (RFC 6901) from path segments."""
    return "".join("/" + str(part).replace("~", "~0").replace("/", "~1") for part in parts)


def iter_text(manifest: Manifest, target: Target | None = None) -> Iterator[TextField]:
    """Every non-empty string in ``manifest``, in document order.

    Schemas and annotations are walked recursively, keys included: a property name is text
    the model reads too. A key's location is the pointer to its member. When ``target`` is
    given, its location and its arguments (joined into one command line, so ``--token VALUE``
    reads as one phrase) come last.
    """
    fields: list[tuple[tuple[str | int, ...], Any, Surface]] = [
        (("server_name",), manifest.server_name, Surface.SERVER),
        (("server_version",), manifest.server_version, Surface.SERVER),
        (("instructions",), manifest.instructions, Surface.INSTRUCTIONS),
    ]
    for i, tool in enumerate(manifest.tools):
        base: tuple[str | int, ...] = ("tools", i)
        fields += [
            ((*base, "name"), tool.name, Surface.TOOLS),
            ((*base, "title"), tool.title, Surface.TOOLS),
            ((*base, "description"), tool.description, Surface.TOOLS),
            ((*base, "input_schema"), tool.input_schema, Surface.TOOLS),
            ((*base, "output_schema"), tool.output_schema, Surface.TOOLS),
            ((*base, "annotations"), tool.annotations, Surface.TOOLS),
        ]
    for i, prompt in enumerate(manifest.prompts):
        base = ("prompts", i)
        fields += [
            ((*base, "name"), prompt.name, Surface.PROMPTS),
            ((*base, "title"), prompt.title, Surface.PROMPTS),
            ((*base, "description"), prompt.description, Surface.PROMPTS),
        ]
        for j, argument in enumerate(prompt.arguments):
            fields += [
                ((*base, "arguments", j, "name"), argument.name, Surface.PROMPTS),
                ((*base, "arguments", j, "description"), argument.description, Surface.PROMPTS),
            ]
    for i, resource in enumerate(manifest.resources):
        base = ("resources", i)
        fields += [
            ((*base, "uri"), resource.uri, Surface.RESOURCES),
            ((*base, "name"), resource.name, Surface.RESOURCES),
            ((*base, "title"), resource.title, Surface.RESOURCES),
            ((*base, "description"), resource.description, Surface.RESOURCES),
            ((*base, "mime_type"), resource.mime_type, Surface.RESOURCES),
        ]

    for path, value, surface in fields:
        yield from walk_text(value, path, surface)

    if target is not None:
        yield TextField(f"{TARGET_PREFIX}/location", target.location, Surface.TARGET)
        if target.args:
            yield TextField(f"{TARGET_PREFIX}/args", " ".join(target.args), Surface.TARGET)


def walk_text(value: Any, path: tuple[str | int, ...], surface: Surface) -> Iterator[TextField]:
    """Every non-empty string in the JSON ``value``, keys included. ``path`` is its place."""
    if isinstance(value, str):
        if value:
            yield TextField(json_pointer(*path), value, surface)
    elif isinstance(value, Mapping):
        for key, item in value.items():
            child = (*path, str(key))
            if key:
                yield TextField(json_pointer(*child), str(key), surface)
            yield from walk_text(item, child, surface)
    elif isinstance(value, Sequence):
        for index, item in enumerate(value):
            yield from walk_text(item, (*path, index), surface)


Span = tuple[int, int]


@dataclass(frozen=True, slots=True)
class Normalized:
    """A normalized copy of a text, with a map back to the original characters."""

    text: str
    origin: tuple[int, ...]
    """For each character of ``text``, the index of the original character it came from."""
    source_length: int

    def original_span(self, start: int, end: int) -> Span:
        """The span in the original text that ``text[start:end]`` came from."""
        if start >= end:
            pos = self.origin[start] if start < len(self.origin) else self.source_length
            return pos, pos
        return self.origin[start], self.origin[end - 1] + 1


def normalize(text: str, *, slashes: bool = False) -> Normalized:
    """``text`` in NFKC form, built one character at a time so every character maps back to
    the original. With ``slashes``, backslashes become slashes (Windows paths)."""
    if text.isascii():  # NFKC leaves ASCII as it is
        folded = text.replace(BACKSLASH, "/") if slashes else text
        return Normalized(folded, tuple(range(len(text))), len(text))
    parts: list[str] = []
    origin: list[int] = []
    for index, char in enumerate(text):
        form = unicodedata.normalize("NFKC", char)
        if slashes:
            form = form.replace(BACKSLASH, "/")
        parts.append(form)
        origin += [index] * len(form)
    return Normalized("".join(parts), tuple(origin), len(text))


_MAX_NFKC_GROWTH = 18
"""The most characters NFKC turns one character into (U+FDFA)."""

_PADDING = re.compile(rf"[\s{INVISIBLE}]{{2,}}")
_SPACE = re.compile(r"\s")


def _squeeze(text: str) -> str:
    """``text`` with every run of padding cut to one character: a space if the run has any
    whitespace, else its first character."""
    return _PADDING.sub(lambda run: " " if _SPACE.search(run[0]) else run[0][0], text)


def unpadded(text: str, limit: int) -> list[str]:
    """What a rule with ``max_chars`` reads besides ``text`` itself.

    Padding must not use up the limit, so a text over ``limit`` is read with every run of
    padding cut to one character. A text with invisible characters is also read without them,
    so they cannot split a word. The text itself is still checked by every other rule, so the
    rules for invisible characters see all of them.
    """
    forms = [_squeeze(text)] if len(text) > limit else []
    if ANY_INVISIBLE.search(text):
        forms.append(_squeeze(ANY_INVISIBLE.sub("", text)))
    return forms


def _windows(text: str, limit: int) -> list[Span]:
    """The parts of ``text`` to read: all of it, or as much from each end as ``limit`` allows."""
    if len(text) <= limit:
        return [(0, len(text))]
    half = limit // 2
    return [(0, half), (len(text) - half, len(text))]


def fields_over_limit(manifest: Manifest, ctx: ScanContext) -> list[TextField]:
    """The texts a rule with ``max_chars`` reads only in part, padding not counted."""
    limits: dict[Surface, int] = {}
    for rule in ctx.rules.rules:
        if rule.max_chars is not None:
            for surface in rule.surfaces:
                limits[surface] = min(rule.max_chars, limits.get(surface, rule.max_chars))
    found = []
    for field in (*iter_text(manifest, ctx.target), *ctx.texts):
        limit = limits.get(field.surface)
        if limit is None or len(field.text) * _MAX_NFKC_GROWTH <= limit:
            continue
        if any(len(_squeeze(t)) > limit for t in (field.text, normalize(field.text).text)):
            found.append(field)
    return found


def context_snippet(text: str, start: int, end: int, keep_whole: Sequence[Span] = ()) -> str:
    """``text[start:end]`` with up to ``CONTEXT_CHARS`` of context on each side.

    The window grows to take in any span of ``keep_whole`` it overlaps, so a secret is never
    cut in half (a half secret would no longer match, and so escape redaction). The text is
    kept verbatim, invisible characters included; reports escape it for display.
    """
    lo = max(0, start - CONTEXT_CHARS)
    hi = min(len(text), end + CONTEXT_CHARS)
    for span_start, span_end in keep_whole:
        if span_start < hi and span_end > lo:
            lo, hi = min(lo, span_start), max(hi, span_end)
    return ("…" if lo > 0 else "") + text[lo:hi] + ("…" if hi < len(text) else "")


# --- Secrets -------------------------------------------------------------------------------

REDACT_KEEP = 4
"""Most characters of a secret shown in evidence; the rest becomes ``****``."""


def redact(value: str) -> str:
    """A short prefix of ``value`` plus ``****``, never more than a quarter of it.

    Already redacted values are returned unchanged, so redacting twice is harmless.
    """
    if value.endswith("****"):
        return value
    return value[: min(REDACT_KEEP, len(value) // 4)] + "****"


def redact_match(match: re.Match[str]) -> str:
    """The matched text with every secret in it redacted."""
    text, pos, parts = match.string, match.start(), []
    for start, end in secret_spans(match):
        value = text[start:end]
        stripped = value.lstrip()
        parts += [text[pos:start], value[: len(value) - len(stripped)], redact(stripped.strip())]
        pos = end
    parts.append(text[pos : match.end()])
    return "".join(parts)


def redact_secrets(text: str, rules: Sequence[Rule]) -> str:
    """``text`` with every match of the secret ``rules`` (module D4) redacted, also when
    invisible characters split it."""
    if ANY_INVISIBLE.search(text):  # first, because half of a split secret can match alone
        text = _redact_split(text, rules)
    for rule in rules:
        text = rule.pattern.sub(redact_match, text)
    return text


def _redact_split(text: str, rules: Sequence[Rule]) -> str:
    visible, origin = visible_text(text)
    spans = {span for rule in rules for m in rule.finditer(visible) for span in secret_spans(m)}
    parts, pos = [], 0
    for start, end in sorted(spans):
        first, last = origin[start], origin[end - 1] + 1
        if first >= pos:
            parts += [text[pos:first], redact(visible[start:end])]
        pos = max(pos, last)
    return "".join([*parts, text[pos:]])


def secret_places(text: str, rules: Sequence[Rule]) -> list[Span]:
    """Where the secret ``rules`` match in ``text``, also across invisible characters."""
    spans = [m.span() for rule in rules for m in rule.finditer(text)]
    if ANY_INVISIBLE.search(text):
        visible, origin = visible_text(text)
        found = [m.span() for rule in rules for m in rule.finditer(visible)]
        spans += [(origin[start], origin[end - 1] + 1) for start, end in found]
    return spans


def redact_target(target: Target, rules: Sequence[Rule]) -> Target:
    """``target`` with secrets in its location and arguments redacted. A URL becomes its host
    and a short hash of the rest (:func:`zirah.egress.remote_label`).

    Arguments are matched as one command line (so ``--token VALUE`` is seen as a pair); an
    argument that holds part of a secret but no whole one is redacted as a whole.
    """
    starts, pos = [], 0
    for arg in target.args:
        starts.append(pos)
        pos += len(arg) + 1
    joined = " ".join(target.args)
    spans = [span for rule in rules for m in rule.finditer(joined) for span in secret_spans(m)]
    args = []
    for arg, start in zip(target.args, starts, strict=True):
        cleaned = redact_secrets(arg, rules)
        overlaps = any(s < start + len(arg) and e > start for s, e in spans)
        args.append(cleaned if cleaned != arg or not overlaps else redact(arg))
    http = target.kind is TargetKind.HTTP
    location = remote_label(target.location) if http else redact_secrets(target.location, rules)
    return target.model_copy(update={"location": location, "args": tuple(args)})


def rule_finding(rule: Rule, location: str, snippet: str, engine: Engine) -> Finding:
    """A finding with everything the rule says about itself."""
    return Finding(
        module=rule.module,
        rule_id=rule.id,
        severity=rule.severity,
        confidence=rule.confidence,
        owasp=rule.owasp,
        title=rule.title,
        evidence=Evidence(location=location, snippet=snippet),
        remediation=rule.remediation,
        engine=engine,
    )


class RuleAnalyzer(Analyzer):
    """An analyzer whose detections all come from its module's YAML rules.

    Each rule reports at most one finding per location: the first accepted match, shown in
    context. Subclasses implement ``analyze`` as ``return self.match_rules(manifest, ctx)``
    and override :meth:`accept` or :meth:`snippet` for module-specific handling.

    Whatever the module, secrets matched by the D4 rules are redacted in every snippet, so
    an API key sitting next to a hidden character does not leak through a D1 finding.

    With ``match_nfkc`` (D1, D2, D3), a ``regex`` or ``keywords`` rule that finds nothing in a
    text is tried again on the text's NFKC form, so look-alike letters such as Mathematical
    Italic or full-width ones cannot hide a phrase. Code point rules and D4 secrets only see
    the original text. The snippet shows the original text around the match.

    A rule with ``max_chars`` also reads each text without its padding (:func:`unpadded`). A
    match found only there is shown without the padding too.
    """

    engine = Engine.STATIC
    match_nfkc: ClassVar[bool] = False

    def match_rules(self, manifest: Manifest, ctx: ScanContext) -> list[Finding]:
        # Patterns are read once here: pydantic private attributes are slow to look up.
        rules = [(rule, rule.pattern) for rule in ctx.rules.for_module(self.module)]
        secret_rules = ctx.rules.for_module(Module.D4)
        remote = ctx.target.kind is TargetKind.HTTP
        findings: list[Finding] = []
        for field in (*iter_text(manifest, ctx.target), *ctx.texts):
            norm = normalize(field.text) if self.match_nfkc else None
            for rule, pattern in rules:
                if field.surface not in rule.surfaces:
                    continue
                snippet = self._evidence(rule, pattern, field, norm, manifest, secret_rules)
                if snippet is not None:
                    if remote and field.surface is Surface.TARGET:
                        snippet = remote_label(field.text)  # evidence never quotes the URL
                    snippet = redact_secrets(snippet, secret_rules)
                    findings.append(self._finding(rule, field, snippet))
        return findings

    def _evidence(
        self,
        rule: Rule,
        pattern: re.Pattern[str],
        field: TextField,
        norm: Normalized | None,
        manifest: Manifest,
        secret_rules: Sequence[Rule],
    ) -> str | None:
        """The snippet for the first accepted match of ``rule`` in ``field`` (or in its NFKC
        form), or ``None`` when there is none."""

        def secrets() -> list[Span]:
            return secret_places(field.text, secret_rules)

        limit = rule.max_chars
        if limit is None or len(field.text) <= limit:
            match = self._first_accepted(rule, pattern, field.text, field, manifest)
            if match is not None:
                return self.snippet(rule, match, secrets())
        if rule.kind not in ("regex", "keywords") or (norm and norm.text == field.text):
            norm = None
        if norm is not None and (limit is None or len(norm.text) <= limit):
            folded = self._first_accepted(rule, pattern, norm.text, field, manifest)
            if folded is not None:
                start, end = norm.original_span(folded.start(), folded.end())
                return context_snippet(field.text, start, end, keep_whole=secrets())
        if limit is None:
            return None
        for text in (field.text, *([norm.text] if norm else [])):
            for form in unpadded(text, limit):
                for window in _windows(form, limit):
                    match = self._first_accepted(rule, pattern, form, field, manifest, window)
                    if match is not None:
                        return self.snippet(rule, match, secret_places(form, secret_rules))
        return None

    def _first_accepted(
        self,
        rule: Rule,
        pattern: re.Pattern[str],
        text: str,
        field: TextField,
        manifest: Manifest,
        window: Span | None = None,
    ) -> re.Match[str] | None:
        for match in pattern.finditer(text, *(window or ())):
            if self.accept(rule, match, field, manifest):
                return match
        return None

    def accept(
        self, rule: Rule, match: re.Match[str], field: TextField, manifest: Manifest
    ) -> bool:
        """Whether ``match`` is a real detection. Every match is, unless overridden."""
        return True

    def snippet(self, rule: Rule, match: re.Match[str], secrets: Sequence[Span]) -> str:
        """The evidence shown for ``match``: the match in context, unless overridden.

        ``secrets`` are the spans of secrets in the same text; the context must not cut one.
        """
        return context_snippet(match.string, match.start(), match.end(), keep_whole=secrets)

    def _finding(self, rule: Rule, field: TextField, snippet: str) -> Finding:
        return rule_finding(rule, field.location, snippet, self.engine)
