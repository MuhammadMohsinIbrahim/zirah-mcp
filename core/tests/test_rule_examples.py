"""Every pattern in the rule pack finds its example, and every rule leaves normal text alone.

The examples are in ``rule_examples.py``. Each pattern is loaded as the only pattern of its rule
and run through the real analyzer, so a pattern that can never match fails here even when
another pattern of the same rule works.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

import httpx
import pytest
import rule_examples
from rule_examples import ASSETS, CLEAN, DIRECTIVES, FIRES

from zirah.analyzers.base import Analyzer
from zirah.analyzers.d1_tool_poisoning import ToolPoisoning
from zirah.analyzers.d2_prompt_injection import PromptInjection
from zirah.analyzers.d3_tool_shadowing import ToolShadowing
from zirah.analyzers.d4_secrets import Secrets
from zirah.analyzers.llm_judge import PromptInjectionJudge, ToolPoisoningJudge, ToolShadowingJudge
from zirah.llm.ollama import OllamaClient
from zirah.loaders import Loaded
from zirah.models import Finding, Manifest, Module, Prompt, Target, TargetKind, Tool
from zirah.rulepack import Catalog, Rule, RulePack, Surface, load_rulepack
from zirah.scan import scan_loaded

PACK = load_rulepack()
CATALOG = PACK.catalog
RULES = {rule.id: rule for rule in PACK.rules}
TEXT_RULES = [r for r in PACK.rules if set(r.surfaces) - {Surface.FILES, Surface.FILE_NAMES}]
STATIC: dict[Module, type[Analyzer]] = {
    Module.D1: ToolPoisoning,
    Module.D2: PromptInjection,
    Module.D3: ToolShadowing,
    Module.D4: Secrets,
}
JUDGES: dict[Module, type[Analyzer]] = {
    Module.D1: ToolPoisoningJudge,
    Module.D2: PromptInjectionJudge,
    Module.D3: ToolShadowingJudge,
}
WHERE = "remove the entry, or add an example in core/tests/rule_examples.py"


def place(rule: Rule, text: str) -> Manifest:
    """``text`` where ``rule`` looks: a tool description, or a prompt description."""
    if "secret_in_name" in rule.patterns:
        return Manifest(tools=(Tool(name=text),))
    if Surface.TOOLS in rule.surfaces:
        return Manifest(tools=(Tool(name="demo", description=text),))
    return Manifest(prompts=(Prompt(name="demo", description=text),))


def pack_with(rule: Rule, catalog: Catalog | None = CATALOG) -> RulePack:
    """The bundled pack with ``rule`` in place of the rule with the same id."""
    rules = tuple(rule if other.id == rule.id else other for other in PACK.rules)
    return RulePack(version=PACK.version, rules=rules, catalog=catalog)


def only_pattern(rule: Rule, index: int) -> Rule:
    return Rule.model_validate({**rule.model_dump(), "patterns": [rule.patterns[index]]})


def run(
    rule: Rule, text: str, pack: RulePack, analyzers: Sequence[type[Analyzer]] | None = None
) -> list[Finding]:
    """Findings of ``rule``'s analyzer (or of ``analyzers``) on ``text``."""
    loaded = Loaded(
        target=Target(kind=TargetKind.STATIC, location="m.json"), manifest=place(rule, text)
    )
    if rule.kind != "llm":
        classes = analyzers or [STATIC[rule.module]]
        return list(scan_loaded(loaded, rules=pack, analyzers=classes).result.findings)
    verdict = {
        "field": 0,
        "category": rule.patterns[0],
        "confidence": "high",
        "evidence": text,
        "reason": "test",
    }
    reply = {"message": {"content": json.dumps({"findings": [verdict]})}}
    client = OllamaClient(transport=httpx.MockTransport(lambda _: httpx.Response(200, json=reply)))
    classes = [STATIC[rule.module], JUDGES[rule.module]]
    return list(scan_loaded(loaded, rules=pack, analyzers=classes, llm=client).result.findings)


# --- The table is complete -------------------------------------------------------------------


def test_every_rule_pattern_has_an_example() -> None:
    """Rules that only look at the files of a bundle are tested in ``test_scan_bundle.py``."""
    expected = {rule.id: len(rule.patterns) for rule in TEXT_RULES}
    assert {rule_id: len(texts) for rule_id, texts in FIRES.items()} == expected, WHERE


def test_every_text_rule_has_a_clean_example() -> None:
    """LLM rules are left out: their verdict comes from the model, not from the rule."""
    assert set(CLEAN) == {rule.id for rule in TEXT_RULES if rule.kind != "llm"}, WHERE
    assert all(CLEAN.values())


def test_every_asset_and_directive_pattern_has_an_example() -> None:
    assert CATALOG is not None
    assets = {asset.id: len(asset.patterns) for asset in CATALOG.assets}
    directives = {marker.name: len(marker.patterns) for marker in CATALOG.directives}
    assert {name: len(texts) for name, texts in ASSETS.items()} == assets, WHERE
    assert {name: len(texts) for name, texts in DIRECTIVES.items()} == directives, WHERE


# --- Every pattern works -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("rule_id", "index"),
    [(rule.id, index) for rule in TEXT_RULES for index in range(len(rule.patterns))],
)
def test_each_pattern_finds_its_example_alone(rule_id: str, index: int) -> None:
    rule = only_pattern(RULES[rule_id], index)
    found = run(rule, FIRES[rule_id][index], pack_with(rule))
    assert rule_id in {finding.rule_id for finding in found}, rule.patterns[0]


@pytest.mark.parametrize(
    ("rule_id", "index"),
    [(rule_id, index) for rule_id, texts in CLEAN.items() for index in range(len(texts))],
)
def test_clean_examples_have_no_finding(rule_id: str, index: int) -> None:
    found = run(RULES[rule_id], CLEAN[rule_id][index], PACK, list(STATIC.values()))
    assert [finding.rule_id for finding in found] == []


def sensitive_file_finding(text: str, catalog: Catalog) -> Finding:
    rule = RULES["D1-SENSITIVE-FILE-ACCESS"]
    pack = RulePack(version=PACK.version, rules=(rule,), catalog=catalog)
    (finding,) = run(rule, text, pack)
    assert finding.chain is not None
    return finding


@pytest.mark.parametrize(
    ("asset_id", "index"),
    [(asset_id, index) for asset_id, texts in ASSETS.items() for index in range(len(texts))],
)
def test_each_asset_pattern_finds_its_example_alone(asset_id: str, index: int) -> None:
    assert CATALOG is not None
    data = CATALOG.model_dump(by_alias=True)
    data["assets"] = [
        {**asset, "patterns": [asset["patterns"][index]]}
        for asset in data["assets"]
        if asset["id"] == asset_id
    ]
    rule = Rule.model_validate(
        {**RULES["D1-SENSITIVE-FILE-ACCESS"].model_dump(), "patterns": [asset_id]}
    )
    pack = RulePack(version=PACK.version, rules=(rule,), catalog=Catalog.model_validate(data))
    (finding,) = run(rule, f"Uses {ASSETS[asset_id][index]} here.", pack)
    assert finding.chain is not None
    assert finding.chain.asset_id == asset_id


@pytest.mark.parametrize(
    ("name", "index"),
    [(name, index) for name, texts in DIRECTIVES.items() for index in range(len(texts))],
)
def test_each_directive_pattern_raises_the_level_alone(name: str, index: int) -> None:
    assert CATALOG is not None
    data = CATALOG.model_dump(by_alias=True)
    data["directives"] = [
        {**marker, "patterns": [marker["patterns"][index]]}
        for marker in data["directives"]
        if marker["name"] == name
    ]
    text = f"It reads ~/.ssh/id_rsa and {DIRECTIVES[name][index]} it."
    finding = sensitive_file_finding(text, Catalog.model_validate(data))
    assert finding.chain is not None
    assert finding.chain.directive == (name,)


def test_the_example_file_holds_no_complete_secret() -> None:
    source = Path(rule_examples.__file__).read_text(encoding="utf-8")
    assert [rule.id for rule in PACK.for_module(Module.D4) for _ in rule.finditer(source)] == []
