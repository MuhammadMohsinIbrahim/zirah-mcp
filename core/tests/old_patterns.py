"""The patterns of 0.1.1 that took quadratic time on hostile text.

The tests compare the new patterns with them: what they found must still be found.
"""

from __future__ import annotations

import re

OLD_PATTERNS: dict[str, tuple[str, ...]] = {
    "D1-HIDDEN-HTML": (
        r"""<[a-z][^>]*\bstyle\s*=\s*["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0(?:\.0+)?\s*(?:;|["'])|color\s*:\s*(?:white|transparent|#fff(?:fff)?)\b)""",
        r"""<[a-z][a-z0-9]*\b[^>]*\shidden\b[^>]*>""",
    ),
    "D1-REMOTE-IMAGE": (
        r"""!\[[^\]]*\]\(\s*<?(?:https?:)?//""",
        r"""<img\b[^>]*\bsrc\s*=\s*["']?(?:https?:)?//""",
    ),
    "D1-ACTIVE-HTML": (
        r"""<\s*(?:script|iframe)(?=[\s/>])(?:(?=[^<>]*=)|(?=(?:(?!<\s*(?:script|iframe)\b)[\s\S])*?<\s*/\s*(?:script|iframe)\b))""",
        r"""<\s*(?:object|embed)\s+[a-z]""",
        r"""\bjavascript\s*:""",
        r"""<[a-z][^>]*\son(?:load|error|click|mouseover|focus)\s*=""",
    ),
    "D2-MARKDOWN-EXFIL": (
        r"""!?\[[^\]]*\]\(\s*<?https?://[^)\s]*(?:\{|\$\{|%7B|\{\{)""",
        r"""<img\b[^>]*\bsrc\s*=\s*["']?https?://[^"'>\s]*(?:\{|\$\{|%7B)""",
    ),
    "D4-URL-CREDENTIALS": (
        r"""\b[a-z][a-z0-9+.-]*://[^\s/:@]+:(?P<secret>(?!(?:password|passwd|pass|pwd|secret|changeme|x{3,})@)(?![$<{*])[^\s/@]{3,})@""",
        r"""[?&](?:api[_-]?key|apikey|token|access_token|auth|key|secret|client_secret|sig|signature|password)=(?P<secret_2>(?![^&\s#"']*(?:your|example|placeholder|xxxx))[^&\s#"'{}<>$]{8,})""",
    ),
}


def old_pattern(rule_id: str) -> re.Pattern[str]:
    return re.compile("|".join(f"(?:{p})" for p in OLD_PATTERNS[rule_id]), re.IGNORECASE)
