"""Write the "Measured numbers" table in README.md from the rule pack, the samples and a test run.

``test_readme_numbers.py`` fails when the table no longer matches the rules or the samples. To
update it, run this file. Test totals change with almost every pull request, so that row is
written once per release, after the version is bumped, and names the version::

    uv run pytest --junitxml=run.xml --cov-report=json:coverage.json
    uv run python core/tests/readme_numbers.py --junit run.xml --coverage coverage.json

Without ``--junit`` and ``--coverage`` the row with the test run is left as it is.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from xml.etree import ElementTree

from test_analyzer_fixtures import BENIGN, run

import zirah
from zirah.models import Severity
from zirah.rulepack import load_rulepack

sys.path.insert(0, str(Path(__file__).parent / "audit"))
from audit_cases import CASES, KNOWN_GAPS

README = Path(__file__).resolve().parents[2] / "README.md"
START = "<!-- numbers: written by core/tests/readme_numbers.py -->"
END = "<!-- numbers end -->"
RUN_LABEL = "| Full test run"
GAPS = frozenset(KNOWN_GAPS)


def rules_row() -> str:
    rules = load_rulepack().rules
    modules = Counter(str(rule.module) for rule in rules)
    each = ", ".join(f"{module} {count}" for module, count in sorted(modules.items()))
    llm = sum(rule.kind == "llm" for rule in rules)
    return f"| Detection rules | {len(rules)} ({each}); {llm} of them need the LLM judge |"


def samples_row() -> str:
    worst = [max((f.severity.rank for f in run(path)), default=None) for path in BENIGN]
    flagged = sum(rank is not None and rank > Severity.INFO.rank for rank in worst)
    notes = sum(rank == Severity.INFO.rank for rank in worst)
    return (
        f"| Our own benign samples with a false positive | {flagged} of {len(BENIGN)} "
        f"(INFO notes, which cost no points: {notes}) |"
    )


def audit_row() -> str:
    attacks = [case for case, (_, expected) in CASES.items() if expected != ("clean",)]
    found = len(attacks) - len(GAPS)
    return (
        f"| Attack cases from an external audit | {found} of {len(attacks)} found. "
        "This is not a measure of accuracy on real servers. We changed rules after we saw these "
        f"attacks. The other {len(GAPS)} are in the list above. |"
    )


def run_row(junit: list[Path], coverage: Path) -> str:
    """The totals of a finished test run. A run with failures or skipped tests is refused."""
    suites = [
        suite
        for path in junit
        for suite in ElementTree.parse(path).getroot().iter("testsuite")  # noqa: S314 - our file
    ]
    total, failed, errors, skipped = (
        sum(int(suite.get(name, "0")) for suite in suites)
        for name in ("tests", "failures", "errors", "skipped")
    )
    gaps = sum(
        node.get("type") == "pytest.xfail" for suite in suites for node in suite.iter("skipped")
    )
    if failed or errors or skipped != gaps:
        raise SystemExit(f"not a clean run: {failed} failed, {errors} errors, {skipped} skipped")
    percent = json.loads(coverage.read_text(encoding="utf-8"))["totals"]["percent_covered"]
    return (
        f"{RUN_LABEL} for {zirah.__version__} | {total - skipped} passed, {gaps} known gaps "
        f"fail as expected, {int(percent)}% line coverage |"
    )


def table(*test_run: str) -> str:
    rows = ["| What | Result |", "|---|---|", rules_row(), samples_row(), audit_row(), *test_run]
    return "\n".join([START, *rows, END])


def current(readme: str) -> str:
    """The table as it is in ``readme``, markers included."""
    return readme[readme.index(START) : readme.index(END) + len(END)]


def current_run_row(readme: str) -> list[str]:
    """The row with the test run, or nothing when no release has written it yet."""
    return [line for line in current(readme).splitlines() if line.startswith(RUN_LABEL)]


def main() -> None:
    parser = argparse.ArgumentParser(description="Update the numbers in README.md")
    parser.add_argument("--junit", type=Path, nargs="+")
    parser.add_argument("--coverage", type=Path)
    args = parser.parse_args()
    if bool(args.junit) != bool(args.coverage):
        parser.error("--junit and --coverage go together")
    readme = README.read_text(encoding="utf-8")
    row = [run_row(args.junit, args.coverage)] if args.junit else current_run_row(readme)
    README.write_text(readme.replace(current(readme), table(*row)), encoding="utf-8", newline="\n")
    print(table(*row))


if __name__ == "__main__":
    main()
