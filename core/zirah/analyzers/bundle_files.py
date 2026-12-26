"""Check the files of an extension bundle with every rule that has a file surface.

This is not an :class:`~zirah.analyzers.base.Analyzer`: those get the whole manifest at once,
each on its own, while the files of a bundle are read one time, one after the other, and every
rule must see a file while it is in memory. A rule takes part by naming the surface ``files``
or ``file_names`` in its YAML entry, whatever its module, so rules for new kinds of files (such
as agent instructions) need no change here.

Each rule reports at most one finding per file: the first accepted match, with the number of
further ones.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass

from zirah.analyzers.common import (
    context_snippet,
    redact_match,
    redact_secrets,
    rule_finding,
    secret_places,
)
from zirah.analyzers.d4_secrets import random_enough
from zirah.loaders.bundle import Bundle, BundleFile
from zirah.models import Engine, Finding, Module
from zirah.rulepack import Rule, RulePack, Surface

NAME = "bundle-files"
"""What the check is called when it fails, like the name of an analyzer."""


ARCHIVE_PREFIX = "archive:"
"""Locations of findings about a file name start with this, e.g. ``archive:../run.js``."""


@dataclass(frozen=True, slots=True)
class FileCheck:
    findings: tuple[Finding, ...]
    skipped: tuple[BundleFile, ...]
    """Files that were not (fully) inspected. Their text is left out."""


def check_files(bundle: Bundle, pack: RulePack, *, use_literals: bool = True) -> FileCheck:
    """Run the file rules of ``pack`` over ``bundle``.

    ``use_literals`` skips a rule on a file that has none of the rule's ``literals``. Turning it
    off changes the time and never the findings."""
    secrets = pack.for_module(Module.D4)
    rules = [rule for rule in pack.rules if rule.kind not in ("llm", "chain")]
    name_rules = [rule for rule in rules if Surface.FILE_NAMES in rule.surfaces]
    file_rules = [rule for rule in rules if Surface.FILES in rule.surfaces]
    findings: list[Finding] = []
    for name in bundle.names:
        shown = redact_secrets(name, secrets)
        findings += [
            rule_finding(rule, ARCHIVE_PREFIX + shown, shown, Engine.STATIC)
            for rule in name_rules
            if rule.pattern.search(name)
        ]
    skipped: list[BundleFile] = []
    for file in bundle.files():
        if file.reason is not None:
            shown = redact_secrets(file.name, secrets)
            skipped.append(BundleFile(shown, reason=file.reason, detail=file.detail))
        if file.text is not None:
            findings += _check_text(file.name, file.text, file_rules, secrets, use_literals)
        del file
    return FileCheck(tuple(findings), tuple(skipped))


def _check_text(
    name: str, text: str, rules: Sequence[Rule], secrets: Sequence[Rule], use_literals: bool
) -> Iterator[Finding]:
    for rule in rules:
        if use_literals and rule.literals and not any(part in text for part in rule.literals):
            continue
        matches = (
            match
            for match in rule.file_pattern.finditer(text)
            if rule.module is not Module.D4 or random_enough(rule, match)
        )
        first = next(matches, None)
        if first is None:
            continue
        if rule.module is Module.D4:
            snippet = redact_match(first)
        else:
            spans = secret_places(text, secrets)
            snippet = context_snippet(text, first.start(), first.end(), keep_whole=spans)
        line = text.count("\n", 0, first.start()) + 1
        finding = rule_finding(
            rule,
            f"{redact_secrets(name, secrets)}:{line}",
            redact_secrets(snippet, secrets),
            Engine.STATIC,
        )
        yield finding.model_copy(update={"more_matches": sum(1 for _ in matches)})
