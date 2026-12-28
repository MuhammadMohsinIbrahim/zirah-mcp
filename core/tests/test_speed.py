"""The checks that need a clock. They run once a day, see ``.github/workflows/speed.yml``.

A busy computer can make them fail, so pull requests do not wait for them. On every pull request
``test_bundle_speed.py`` and ``test_long_text.py`` count the work instead.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from time import perf_counter
from typing import Any

import pytest
from fake_bundle import Entry, standard, write
from test_bundle_speed import checked
from test_long_text import HOSTILE, PACK

from zirah.loaders import Loaded
from zirah.models import Manifest, Target, TargetKind
from zirah.scan import scan_loaded

pytestmark = pytest.mark.speed

FILES_BUDGET = 8
"""The check of all files may take this many times as long as one plain regex over the same text.
Measured on 2026-12-26 with 19.5 MB of text from a real bundle: about 3, and 17 before the search
for literals was added."""
MANIFEST_SECONDS = 10
"""The goal for 500 tools. Measured on 2026-12-27 on a laptop: about 5."""


def seconds(run: Callable[[], object]) -> float:
    start = perf_counter()
    run()
    return perf_counter() - start


def scan_tools(tools: list[dict[str, Any]]) -> object:
    """Scans without a file, because virus scanners delay the opening of some files."""
    target = Target(kind=TargetKind.STATIC, location="manifest.json")
    return scan_loaded(Loaded(target, Manifest.model_validate({"tools": tools})), rules=PACK)


def times_slower(slow: Callable[[], object], fast: Callable[[], object]) -> float:
    """How many times as long ``slow`` takes as ``fast``, from the best of a few tries."""
    tries = [(seconds(slow), seconds(fast)) for _ in range(5)]
    return min(s for s, _ in tries) / min(f for _, f in tries)


def test_checking_files_stays_within_its_budget(tmp_path: Path) -> None:
    line = "export function task{0}(items) {{ return items.map((x) => x.id + {0}); }} // risk-{0}\n"
    texts = ["".join(line.format(i * 200 + j) for j in range(200)) for i in range(400)]
    path = write(tmp_path, standard(*(Entry(f"{i}.js", t.encode()) for i, t in enumerate(texts))))
    regex = next(rule for rule in PACK.rules if rule.id == "D4-AWS-SECRET-KEY").pattern
    ratio = times_slower(lambda: checked(path), lambda: [regex.search(text) for text in texts])
    assert ratio < FILES_BUDGET


@pytest.mark.parametrize("seed", HOSTILE)
def test_hostile_text_takes_linear_time(seed: str) -> None:
    """Sixteen times the text takes about 16 times as long, or 256 times for quadratic work."""

    def run(size: int) -> object:
        return scan_tools([{"name": "demo", "description": seed * (size // len(seed))}])

    assert times_slower(lambda: run(80_000), lambda: run(5_000)) < 64


def test_a_large_manifest_meets_the_goal() -> None:
    text = "The path of the file to read, for example docs/readme.md. "
    properties = {f"option {i}": {"type": "string", "description": text * 3} for i in range(15)}
    schema = {"type": "object", "properties": properties}
    tools: list[dict[str, Any]] = [
        {"name": f"tool_{i}", "description": "Reads one file. " * 30, "input_schema": schema}
        for i in range(500)
    ]
    assert min(seconds(lambda: scan_tools(tools)) for _ in range(2)) < MANIFEST_SECONDS
