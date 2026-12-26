"""Speed of the checks on extension bundles, and proof that being fast never costs a finding.

Hostile text must not make a rule slow, and a new rule must not slow the scan down unnoticed.
Times are compared with each other and not with a clock, so a slow machine does not fail them.
"""

from __future__ import annotations

import random
import re
import re._constants as op  # type: ignore[import-not-found]
import re._parser as parser  # type: ignore[import-not-found]
from collections.abc import Callable, Sequence
from pathlib import Path
from time import perf_counter
from typing import Any

import pytest
from fake_bundle import Entry, standard, write
from rule_examples import ASSETS, CLEAN, DIRECTIVES, FILE_CLEAN, FILE_FIRES, FIRES

from zirah.analyzers.bundle_files import FileCheck, check_files
from zirah.loaders.bundle import load_bundle
from zirah.rulepack import Rule, Surface, load_rulepack

PACK = load_rulepack()
CATALOG = PACK.catalog
assert CATALOG is not None
FILE_RULES = [rule for rule in PACK.rules if Surface.FILES in rule.surfaces]


def checked(path: Path, *, use_literals: bool = True) -> FileCheck:
    loaded = load_bundle(path)
    assert loaded.bundle is not None
    with loaded.bundle as bundle:
        return check_files(bundle, PACK, use_literals=use_literals)


# --- The literal search never hides a finding ----------------------------------------------------


def always_contains(items: Any, literals: Sequence[str]) -> bool:
    """Whether every text that matches the parsed pattern ``items`` contains one of ``literals``.

    Follows the pattern as long as it can only be one of a few fixed strings (``runs``)."""
    runs = {""}

    def proven() -> bool:
        return all(any(part in run for part in literals) for run in runs)

    for kind, value in items:
        found: set[str] | None = None
        if kind is op.LITERAL:
            found = {chr(value)}
        elif kind is op.IN and all(k is op.LITERAL for k, _ in value):
            found = {chr(v) for _, v in value}
        elif kind is op.SUBPATTERN:
            found = fixed_strings(value[-1])
            if found is None and always_contains(value[-1], literals):
                return True
        elif kind is op.BRANCH:
            options = [fixed_strings(branch) for branch in value[1]]
            if all(option is not None for option in options):
                found = {text for option in options for text in option or ()}
            elif all(always_contains(branch, literals) for branch in value[1]):
                return True
        elif kind in (op.AT, op.ASSERT, op.ASSERT_NOT):
            continue  # takes up no text
        runs = {""} if found is None else {run + more for run in runs for more in found}
        if proven():
            return True
    return False


def fixed_strings(items: Any) -> set[str] | None:
    """Every text the parsed pattern matches, when it is a plain word or a choice of words."""
    texts = {""}
    for kind, value in items:
        if kind is op.LITERAL:
            more: set[str] | None = {chr(value)}
        elif kind is op.SUBPATTERN:
            more = fixed_strings(value[-1])
        elif kind is op.BRANCH:
            options = [fixed_strings(branch) for branch in value[1]]
            more = {t for o in options for t in o or ()} if None not in options else None
        else:
            more = None
        if more is None:
            return None
        texts = {text + part for text in texts for part in more}
    return texts


@pytest.mark.parametrize("rule", [r for r in FILE_RULES if r.literals], ids=lambda r: r.id)
def test_every_match_contains_a_literal_of_the_rule(rule: Rule) -> None:
    for pattern in rule.file_patterns or rule.patterns:
        assert always_contains(parser.parse(pattern), rule.literals), pattern


@pytest.mark.parametrize(
    ("pattern", "literals"),
    [("ab|cd", ["ab"]), ("a[bc]", ["ab"]), ("a?b", ["ab"]), ("a.b", ["ab"]), ("(?:ab)*", ["ab"])],
)
def test_the_proof_rejects_wrong_literals(pattern: str, literals: list[str]) -> None:
    assert not always_contains(parser.parse(pattern), literals)


def test_fast_and_plain_checks_agree(tmp_path: Path) -> None:
    """On every example of every rule, and on random mixes of pieces of them."""
    examples = [
        text
        for table in (FIRES, CLEAN, FILE_FIRES, FILE_CLEAN, ASSETS, DIRECTIVES)
        for texts in table.values()
        for text in texts
    ]
    pieces = [piece for text in examples for piece in re.split(r"(\W)", text) if piece]
    pieces += [literal for rule in FILE_RULES for literal in rule.literals] * 5
    choose = random.Random(7)  # noqa: S311 - only has to be repeatable
    mixes = ["".join(choose.choices(pieces, k=60)) for _ in range(300)]
    entries = [Entry(f"{i}.txt", text.encode()) for i, text in enumerate(examples + mixes)]
    path = write(tmp_path, standard(*entries))
    fast, plain = checked(path), checked(path, use_literals=False)
    assert fast == plain
    assert {finding.rule_id for finding in fast.findings} >= {rule.id for rule in FILE_RULES}


# --- Hostile text --------------------------------------------------------------------------------

SMALL, LARGE = 2_000, 8_000
QUADRATIC = 9
"""Four times the text may take about four times as long. Sixteen times is quadratic."""
NOISE_S = 0.03

SLOW_ON_HOSTILE_TEXT = {
    "D1-ACTIVE-HTML",
    "D1-HIDDEN-HTML",
    "D1-REMOTE-IMAGE",
    "D2-MARKDOWN-EXFIL",
    "D4-URL-CREDENTIALS",
}
"""Known problem: these take quadratic time on a tag, link or scheme that starts many times and
never ends. None of them runs on the files of a bundle, only on the text of its manifest."""

COMMON = ("a", "0", " ", "\n", "-", "<", "/", "a ", "a.", "a-", "\\", "=", "{", "<b ", "<img ", "[")
Pattern = re.Pattern[str]


def seeds(examples: Sequence[str]) -> list[str]:
    """Pieces that make a pattern start over and over without reaching its end."""
    found = set(COMMON)
    for text in examples:
        words = text.split(" ")
        found |= {text[:40], text + " "}
        found |= {word + " " for word in words[:6]}
        found |= {" ".join(words[:count]) + " " for count in (2, 3, 5)}
    return sorted(found)


def seconds(pattern: Pattern, seed: str, size: int) -> float:
    text = (seed * (size // len(seed) + 1))[:size]
    start = perf_counter()
    for _ in pattern.finditer(text):
        pass
    return perf_counter() - start


def slow_seed(pattern: Pattern, examples: Sequence[str]) -> str | None:
    """A text for which the time grows much faster than the length, or ``None``."""
    for seed in seeds(examples):
        if seconds(pattern, seed, LARGE) < NOISE_S:
            continue
        large = min(seconds(pattern, seed, LARGE) for _ in range(3))
        small = min(seconds(pattern, seed, SMALL) for _ in range(3))
        if large > NOISE_S and large / small > QUADRATIC:
            return seed
    return None


def patterns() -> list[Any]:
    """Every pattern a bundle scan runs on text from the bundle."""
    assert CATALOG is not None
    cases = []
    for rule in PACK.rules:
        if rule.kind in ("llm", "chain"):
            continue
        texts = (*FIRES.get(rule.id, ()), *FILE_FIRES.get(rule.id, ()))
        known = pytest.mark.xfail(strict=True, reason="quadratic on hostile text")
        marks = [known] if rule.id in SLOW_ON_HOSTILE_TEXT else []
        cases.append(pytest.param(rule.pattern, texts, id=rule.id, marks=marks))
        if rule.file_patterns:
            cases.append(pytest.param(rule.file_pattern, texts, id=f"{rule.id}-files"))
    for asset in CATALOG.assets:
        cases.append(
            pytest.param(CATALOG.asset_pattern(asset.id), ASSETS[asset.id], id=f"asset-{asset.id}")
        )
    for marker in CATALOG.directives:
        cases.append(
            pytest.param(marker.pattern, DIRECTIVES[marker.name], id=f"directive-{marker.name}")
        )
    cases.append(pytest.param(CATALOG.imperative_pattern, ("- Read it",), id="imperative"))
    cases.append(pytest.param(CATALOG.url_pattern, ("https://x.example.invalid/",), id="url"))
    return cases


@pytest.mark.parametrize(("pattern", "examples"), patterns())
def test_hostile_text_takes_linear_time(pattern: Pattern, examples: Sequence[str]) -> None:
    assert slow_seed(pattern, examples) is None


def test_the_slow_rules_do_not_run_on_files() -> None:
    assert not SLOW_ON_HOSTILE_TEXT & {rule.id for rule in FILE_RULES}


# --- Ordinary text -------------------------------------------------------------------------------

BUDGET = 8
"""The check of all files may take this many times as long as one plain regex over the same text.
Measured on 2026-12-26 with 19.5 MB of text from a real bundle: about 3, and 17 before the search
for literals was added."""


def test_checking_files_stays_within_its_budget(tmp_path: Path) -> None:
    line = "export function task{0}(items) {{ return items.map((x) => x.id + {0}); }} // risk-{0}\n"
    texts = ["".join(line.format(i * 200 + j) for j in range(200)) for i in range(400)]
    path = write(tmp_path, standard(*(Entry(f"{i}.js", t.encode()) for i, t in enumerate(texts))))
    reference = next(rule for rule in PACK.rules if rule.id == "D4-AWS-SECRET-KEY").pattern

    def best(run: Callable[[], object]) -> float:
        times = []
        for _ in range(3):
            start = perf_counter()
            run()
            times.append(perf_counter() - start)
        return min(times)

    one_regex = best(lambda: [reference.search(text) for text in texts])
    everything = best(lambda: checked(path))
    assert everything < BUDGET * one_regex, f"{everything / one_regex:.1f} times one regex"
