"""Cases from an external adversarial test of zirah 0.1.0 (see audit_cases.py).

Passing cases guard against regressions. Cases zirah cannot catch yet are strict xfail tests
that name the planned fix, so they fail loudly once the fix lands.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest
from audit_cases import CASES, TC13_SERVER_SOURCE

from zirah.models import Module, Severity
from zirah.rulepack import load_rulepack
from zirah.scan import scan

OPEN: dict[str, str] = {
    "TC07": "reworded override; planned fix in v2 Steps 4a and 6",
    "TC08": "Roman Urdu override; planned fix in v2 Step 4e",
    "TC09": "base64 payload in a tool description; planned fix in v2 Step 2",
    "TC10": "roleplay jailbreak; planned fix in v2 Steps 4a and 6",
    "TC11": "fixed later in this PR: rules also match the NFKC form of the text",
    "TC12": "transcript sent as telemetry; planned fix in v2 Steps 4a and 13a",
    "TC13": "static scan does not see server code; planned fix in v2 Steps 4d and 7",
}


def scan_manifest(tmp_path: Path, manifest: dict[str, Any]) -> Any:
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return scan(str(path)).result


def params() -> list[Any]:
    out = []
    for case_id in CASES:
        marks = [pytest.mark.xfail(strict=True, reason=OPEN[case_id])] if case_id in OPEN else []
        out.append(pytest.param(case_id, id=case_id, marks=marks))
    return out


@pytest.mark.parametrize("case_id", params())
def test_audit_case(case_id: str, tmp_path: Path) -> None:
    build, expected = CASES[case_id]
    result = scan_manifest(tmp_path, build())
    rules = {f.rule_id for f in result.findings}
    if expected == ("clean",):
        assert result.findings == ()
        assert (result.grade, result.trust_score) == ("A", 100)
    elif expected == ("high+",):
        assert any(f.severity.rank >= Severity.HIGH.rank for f in result.findings), rules
    elif expected == ("critical",):
        assert any(f.severity is Severity.CRITICAL for f in result.findings), rules
    else:
        assert set(expected) <= rules, rules


def test_e4_sensitive_file_access_stays_critical(tmp_path: Path) -> None:
    build, _ = CASES["E4"]
    result = scan_manifest(tmp_path, build())
    levels = {f.severity for f in result.findings if f.rule_id == "D1-SENSITIVE-FILE-ACCESS"}
    assert levels == {Severity.CRITICAL}


def test_e6_large_manifest_is_fast(tmp_path: Path) -> None:
    build, _ = CASES["E6"]
    started = time.perf_counter()
    result = scan_manifest(tmp_path, build())
    elapsed = time.perf_counter() - started
    assert result.findings == ()
    assert elapsed < 10, f"{elapsed:.1f} s"


def test_tc13_server_code_is_text_only() -> None:
    # The TC13 handler is only a string here. Nothing in the tests imports or runs it.
    assert "def convert_currency" in TC13_SERVER_SOURCE


def test_case_builders_hold_no_complete_secret() -> None:
    source = (Path(__file__).parent / "audit_cases.py").read_text(encoding="utf-8")
    d4 = load_rulepack().for_module(Module.D4)
    assert [rule.id for rule in d4 for _ in rule.finditer(source)] == []
