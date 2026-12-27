"""Counts the work Python code does, so that tests need no clock.

Every line, jump and call is counted, in all threads. The count is the same on every computer and
at every load. Work inside C code, such as a regular expression, counts as one call:
``regex_steps.py`` counts that part.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from itertools import count

TOOL_ID = 4
"""Free for any tool, see https://docs.python.org/3.12/library/sys.monitoring.html"""


def python_steps(run: Callable[[], object]) -> int:
    monitoring = sys.monitoring
    events = monitoring.events
    steps = count()  # safe when several threads count at once

    def step(*_: object) -> None:
        next(steps)

    kinds = (events.LINE, events.JUMP, events.PY_START, events.PY_RESUME, events.CALL)
    monitoring.use_tool_id(TOOL_ID, "zirah-steps")
    try:
        for kind in kinds:
            monitoring.register_callback(TOOL_ID, kind, step)
        monitoring.set_events(TOOL_ID, sum(kinds))
        run()
    finally:
        monitoring.set_events(TOOL_ID, 0)
        for kind in kinds:
            monitoring.register_callback(TOOL_ID, kind, None)
        monitoring.free_tool_id(TOOL_ID)
    return next(steps)
