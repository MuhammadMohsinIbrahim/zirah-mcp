"""Characters that show nothing, and how to read a text without them.

They can split a word or a key for a program while a person or a model still reads it whole.
"""

from __future__ import annotations

import re

INVISIBLE = (
    "\x00-\x08\x0e-\x1b\x7f-\x84\x86-\x9f\xad\u034f\u061c\u115f\u1160\u17b4\u17b5"
    "\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff"
    "\uffa0\ufff9-\ufffb\U0001d173-\U0001d17a\U000e0000-\U000e0fff"
)
"""For use in a regex character class: control characters, what Unicode calls default ignorable,
and the empty Braille pattern. Whitespace is not in here."""
ANY_INVISIBLE = re.compile(f"[{INVISIBLE}]+")


def visible_text(text: str) -> tuple[str, list[int]]:
    """``text`` without invisible characters, and where each character of it was."""
    hidden = {i for run in ANY_INVISIBLE.finditer(text) for i in range(*run.span())}
    origin = [i for i in range(len(text)) if i not in hidden]
    return "".join(text[i] for i in origin), origin
