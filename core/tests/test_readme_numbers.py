"""The numbers and known gaps in README.md match the rules, the samples and the tests."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import readme_numbers

pytestmark = pytest.mark.repo_checkout


def test_readme_numbers_are_up_to_date() -> None:
    readme = readme_numbers.README.read_text(encoding="utf-8")
    table = readme_numbers.table(*readme_numbers.current_run_row(readme))
    assert readme_numbers.current(readme) == table, "run: python core/tests/readme_numbers.py"


def test_readme_lists_exactly_the_known_gaps() -> None:
    readme = readme_numbers.README.read_text(encoding="utf-8")
    section = readme.split("### What v0.1 does not catch", 1)[1].split("\n### ", 1)[0]
    listed = {
        case for item in re.findall(r"^- .*(?:\n  .*)*", section, re.M) for case in cases(item)
    }
    assert listed == readme_numbers.GAPS


def cases(text: str) -> list[str]:
    return re.findall(r"\bTC\d{2}\b", text)


def test_the_run_totals_come_from_the_test_run(tmp_path: Path) -> None:
    junit, coverage = tmp_path / "run.xml", tmp_path / "coverage.json"
    coverage.write_text(json.dumps({"totals": {"percent_covered": 99.96}}), encoding="utf-8")
    suite = '<testsuites><testsuite tests="5" failures="{}" errors="0" skipped="1">{}</testsuite>'
    expected_failure = '<testcase><skipped type="pytest.xfail"/></testcase>'
    junit.write_text(suite.format(0, expected_failure) + "</testsuites>", encoding="utf-8")
    row = readme_numbers.run_row([junit], coverage)
    assert "4 passed, 1 known gaps fail as expected, 99% line coverage" in row

    skipped = '<testcase><skipped type="pytest.skip"/></testcase>'
    for text in (suite.format(1, expected_failure), suite.format(0, skipped)):
        junit.write_text(text + "</testsuites>", encoding="utf-8")
        with pytest.raises(SystemExit, match="not a clean run"):
            readme_numbers.run_row([junit], coverage)
