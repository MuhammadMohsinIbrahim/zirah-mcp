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
    rule_finding,
)
from zirah.loaders.bundle import Bundle, BundleFile
from zirah.masking import Masker, Span, random_enough
from zirah.models import Engine, Finding, Module
from zirah.rulepack import NOT_TEXT, Rule, RulePack, Surface

NAME = "bundle-files"
"""What the check is called when it fails, like the name of an analyzer."""


NEW_LINE = "\n"
ARCHIVE_PREFIX = "archive:"
"""Locations of findings about a file name start with this, e.g. ``archive:../run.js``."""


@dataclass(frozen=True, slots=True)
class FileCheck:
    findings: tuple[Finding, ...]
    skipped: tuple[BundleFile, ...]
    """Files that were not (fully) inspected. Their text is left out."""


def check_files(
    bundle: Bundle, pack: RulePack, masker: Masker | None = None, *, use_literals: bool = True
) -> FileCheck:
    """Run the file rules of ``pack`` over ``bundle``.

    ``use_literals`` skips a rule on a file that has none of the rule's ``literals``. Turning it
    off changes the time and never the findings."""
    masker = masker or Masker()
    in_name = pack.masking_rule("secret_in_name")
    rules = [rule for rule in pack.rules if rule.kind not in NOT_TEXT]
    name_rules = [rule for rule in rules if Surface.FILE_NAMES in rule.surfaces]
    file_rules = [rule for rule in rules if Surface.FILES in rule.surfaces]
    findings: list[Finding] = []
    shown_names: dict[str, str] = {}
    for index, name in enumerate(bundle.names):
        shown = shown_names[name] = masker.mask(name, f"{ARCHIVE_PREFIX}{index}")
        if in_name is not None and any(secret.likely for secret in masker.find(name)):
            findings.append(rule_finding(in_name, ARCHIVE_PREFIX + shown, shown, Engine.STATIC))
        findings += [
            rule_finding(rule, ARCHIVE_PREFIX + shown, shown, Engine.STATIC)
            for rule in name_rules
            if rule.pattern.search(name)
        ]
    skipped: list[BundleFile] = []
    for file in bundle.files():
        if file.reason is not None:
            shown = shown_names.get(file.name) or masker.mask(file.name, ARCHIVE_PREFIX)
            skipped.append(BundleFile(shown, reason=file.reason, detail=file.detail))
        if file.text is not None:
            shown = shown_names.get(file.name) or masker.mask(file.name, ARCHIVE_PREFIX)
            findings += _check_text(shown, file.text, file_rules, masker, use_literals)
        del file
    return FileCheck(tuple(findings), tuple(skipped))


def _check_text(
    name: str, text: str, rules: Sequence[Rule], masker: Masker, use_literals: bool
) -> Iterator[Finding]:
    """``name`` is the masked name of the file."""
    secrets: list[Span] | None = None  # the same for every rule, and slow for a large file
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
        place = f"{name}:{text.count(NEW_LINE, 0, first.start()) + 1}"
        if rule.module is Module.D4:
            snippet = masker.mask_match(first, place)
        else:
            secrets = masker.places(text) if secrets is None else secrets
            snippet = context_snippet(text, first.start(), first.end(), keep_whole=secrets)
        finding = rule_finding(rule, place, masker.mask(snippet, place), Engine.STATIC)
        yield finding.model_copy(update={"more_matches": sum(1 for _ in matches)})
