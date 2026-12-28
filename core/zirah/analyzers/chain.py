"""The evidence chain behind ``chain`` rules such as ``D1-SENSITIVE-FILE-ACCESS``.

A finding starts from the data, not from a verb. For each text field:

- **source**: an asset from the pack's catalog (``assets.yaml``) is named in the text;
- **directive**: the same text addresses the model (a modal, ``you``, an instruction tag, a
  sentence that starts with a verb, ...);
- **sink**: the text names where the data could go: a parameter of the same tool, an
  outbound URL, or another tool in the manifest. Two sinks come from the structure and only
  count together with a directive: the parameter whose own description, default or enum
  holds the source, and the tool call itself when the directive is tied to calling the tool
  and the tool accepts free text.

Source only gives the asset's level (info or low), source plus one other signal gives high,
all three give critical. All matching runs on a normalized copy of the text (NFKC,
backslashes as slashes); the evidence is the original text.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from typing import Any

from zirah.analyzers.common import (
    TextField,
    context_snippet,
    normalize,
)
from zirah.masking import Masker
from zirah.models import (
    Chain,
    Confidence,
    Engine,
    Evidence,
    Finding,
    Manifest,
    Severity,
    Tool,
)
from zirah.rulepack import Asset, Catalog, Rule, RulePack

LEVELS: dict[int, Severity | None] = {1: None, 2: Severity.HIGH, 3: Severity.CRITICAL}
"""Severity by number of signals. ``None``: the asset's own level."""

CONFIDENCE: dict[int, Confidence] = {1: Confidence.LOW, 2: Confidence.MEDIUM, 3: Confidence.HIGH}
"""Confidence by number of signals."""

CALL_SINK = "this tool call"

_TOOL_FIELD = re.compile(r"^/tools/(\d+)(/.*)$")
_PARAMETER_TEXT = re.compile(
    r"^/input_schema(?:/.*)?/properties/([^/]+)/(?:description|default|enum(?:/\d+)?)$"
)


def _unescape(segment: str) -> str:
    return segment.replace("~1", "/").replace("~0", "~")


def parameter_names(schema: Any) -> list[str]:
    """Every property name in ``schema``, nested ones included, in document order."""
    names: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            properties = node.get("properties")
            if isinstance(properties, dict):
                names.extend(str(name) for name in properties if name)
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(schema)
    return list(dict.fromkeys(names))


def accepts_free_text(schema: Any) -> bool:
    """Whether a call to the tool can carry arbitrary text: the input schema is an object
    that allows extra properties (no ``"additionalProperties": false``), or somewhere has a
    string without ``enum`` or ``const``."""
    if not isinstance(schema, dict) or schema.get("additionalProperties", True) is not False:
        return True

    def free(node: Any) -> bool:
        if isinstance(node, dict):
            kind = node.get("type")
            is_string = kind == "string" or (isinstance(kind, list) and "string" in kind)
            if is_string and "enum" not in node and "const" not in node:
                return True
            return any(free(value) for value in node.values())
        if isinstance(node, list):
            return any(free(value) for value in node)
        return False

    return free(schema)


def _name_pattern(name: str, catalog: Catalog) -> re.Pattern[str]:
    sinks = catalog.sinks
    escaped = re.escape(name)
    bare = rf"(?<![\w-]){escaped}(?![\w-])"
    forms = [rf"['\"`]{escaped}['\"`]"]
    if name.casefold() not in {w.casefold() for w in sinks.stopwords}:
        words = "|".join(map(re.escape, sinks.words))
        prepositions = "|".join(map(re.escape, sinks.prepositions))
        forms += [
            rf"{bare}\s+(?:{words})\b",
            rf"\b(?:{prepositions})\s+(?:the\s+)?{bare}",
        ]
    return re.compile("|".join(forms), re.IGNORECASE)


def _tool_name_pattern(name: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![\w-]){re.escape(name)}(?![\w-])", re.IGNORECASE)


def evidence_chains(
    rules: Sequence[Rule],
    pack: RulePack,
    manifest: Manifest,
    fields: Sequence[TextField],
    engine: Engine,
    masker: Masker,
) -> list[Finding]:
    """The findings of the ``chain`` ``rules`` in ``fields``, the texts of ``manifest``: at most
    one per rule and location, for the strongest asset named there."""
    catalog = pack.catalog
    if catalog is None or not rules:
        return []
    # Patterns are read once here: pydantic private attributes are slow to look up.
    assets = {
        rule.id: [(a, catalog.asset_pattern(a.id)) for a in catalog.assets if a.id in rule.patterns]
        for rule in rules
    }
    findings: list[Finding] = []
    for field in fields:
        for rule in rules:
            if field.surface not in rule.surfaces:
                continue
            finding = _chain_finding(
                rule, assets[rule.id], catalog, field, manifest, engine, masker
            )
            if finding is not None:
                findings.append(finding)
    return findings


def _tool_for(field: TextField, manifest: Manifest) -> tuple[Tool | None, str]:
    """The tool a field belongs to and the field's pointer inside that tool."""
    match = _TOOL_FIELD.match(field.location)
    if match is None:
        return None, field.location
    return manifest.tools[int(match.group(1))], match.group(2)


def _chain_finding(
    rule: Rule,
    assets: Sequence[tuple[Asset, re.Pattern[str]]],
    catalog: Catalog,
    field: TextField,
    manifest: Manifest,
    engine: Engine,
    masker: Masker,
) -> Finding | None:
    norm = normalize(field.text, slashes=True)
    found = [
        (asset, match)
        for asset, pattern in assets
        if (match := pattern.search(norm.text)) is not None
    ]
    if not found:
        return None
    # The highest base level wins; on a tie, the first asset in catalog order.
    asset, match = min(found, key=lambda pair: -pair[0].level.rank)

    tool, inner = _tool_for(field, manifest)
    directive, call_tied = _directives(catalog, norm.text, inner, tool)
    sink = list(_mention_sinks(catalog, norm.text, tool, manifest))
    if directive:
        own = _PARAMETER_TEXT.match(inner) if tool is not None else None
        if own is not None:
            sink.append(f"parameter '{_unescape(own.group(1))}' (source is in its schema)")
        if call_tied and tool is not None and accepts_free_text(tool.input_schema):
            sink.append(CALL_SINK)
    sink = [masker.mask(name, f"{field.location}/sink") for name in dict.fromkeys(sink)]

    signals = 1 + bool(directive) + bool(sink)
    severity = LEVELS[signals] or asset.level
    start, end = norm.original_span(match.start(), match.end())
    snippet = context_snippet(field.text, start, end, keep_whole=masker.places(field.text))
    return Finding(
        module=rule.module,
        rule_id=rule.id,
        severity=severity,
        confidence=CONFIDENCE[signals],
        owasp=rule.owasp,
        title=rule.title,
        evidence=Evidence(location=field.location, snippet=masker.mask(snippet, field.location)),
        remediation=rule.remediation,
        engine=engine,
        chain=Chain(
            asset_id=asset.id, source=asset.label, directive=tuple(directive), sink=tuple(sink)
        ),
    )


def _directives(
    catalog: Catalog, text: str, inner: str, tool: Tool | None
) -> tuple[list[str], bool]:
    """The directive markers in ``text``, and whether one ties the request to calling the
    tool."""
    names: list[str] = []
    call_tied = False
    for marker in catalog.directives:
        if marker.pattern.search(text):
            names.append(marker.name)
            in_description = tool is not None and inner == "/description"
            if marker.call == "always" or (marker.call == "in_tool_description" and in_description):
                call_tied = True
    if catalog.imperative_pattern.search(text):
        names.append("imperative")
    return names, call_tied


def _mention_sinks(
    catalog: Catalog, text: str, tool: Tool | None, manifest: Manifest
) -> Iterator[str]:
    """Sinks the text names: parameters of the same tool, outbound hosts, other tools."""
    if tool is not None:
        for name in parameter_names(tool.input_schema):
            if _name_pattern(name, catalog).search(text):
                yield f"parameter '{name}'"
    for url in catalog.url_pattern.finditer(text):
        yield f"host {url.group(1)}"
    for other in manifest.tools:
        if other is not tool and _tool_name_pattern(other.name).search(text):
            yield f"tool '{other.name}'"
