"""One fake secret for every text field of a manifest, made from the data model itself.

A field someone adds later gets a canary without a change here. The name of the field is part of
its canary, so a failing test says which field leaked. All values are made at run time.
"""

from __future__ import annotations

import html
import random
import re
import string
import types
import unicodedata
from typing import Any, Union, get_args, get_origin
from urllib.parse import unquote

from pydantic import BaseModel

from zirah.models import Manifest, Tool

ALNUM = string.ascii_letters + string.digits
TAIL = 24
PARTS = tuple(Manifest.model_fields)


class Canaries:
    """Makes canaries and finds what is left of them in a text."""

    def __init__(self, around: str = "{}") -> None:
        self.around = around
        self.tails: dict[str, str] = {}

    def make(self, field: str) -> str:
        """A GitHub-like token that names ``field``, in the text ``around`` it."""
        label = "".join(part.capitalize() for part in re.split(r"[^A-Za-z0-9]+", field))
        rng = random.Random("zirah-boundary-" + field)  # noqa: S311 - test data
        tail = "".join(rng.choice(ALNUM) for _ in range(TAIL))
        self.tails[field] = tail
        return self.around.format("ghp" + "_" + (label + "x" * 16)[:40] + tail)

    def leaked(self, *outputs: str) -> set[str]:
        """The fields whose canary can be read in ``outputs``, even split or in part."""
        text = "\n".join(readable(output) for output in outputs)
        return {
            field
            for field, tail in self.tails.items()
            if any(tail[i : i + 8] in text for i in range(0, TAIL - 7, 4))
        }

    def model(self, kind: type[BaseModel], where: str = "") -> Any:
        """An instance of ``kind`` with a canary in every text field."""
        values = {
            name: self._value(info.annotation, f"{where or kind.__name__}.{name}")
            for name, info in kind.model_fields.items()
        }
        return kind(**values)

    def _value(self, annotation: Any, where: str) -> Any:
        origin, args = get_origin(annotation), get_args(annotation)
        if origin in (Union, types.UnionType):
            return self._value(next(a for a in args if a is not type(None)), where)
        if annotation is str:
            return self.make(where)
        if annotation is bool:
            return False
        if origin is tuple:
            return (self._value(args[0], where), self._value(args[0], f"{where}.second"))
        if origin is dict:
            return self.schema(where)
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            return self.model(annotation, where)
        raise AssertionError(f"{where}: tell this test how to fill a {annotation}")

    def schema(self, where: str) -> dict[str, Any]:
        """JSON with a canary in each kind of place: member names, nested ones, and lists."""
        return {
            "type": "object",
            "description": self.make(f"{where}.description"),
            "properties": {
                self.make(f"{where}.parameter"): {
                    "description": self.make(f"{where}.parameter.description"),
                    "properties": {self.make(f"{where}.nested"): {"type": "string"}},
                },
                self.make(f"{where}.other"): {"enum": [self.make(f"{where}.enum")]},
            },
        }

    def manifest(self, *parts: str) -> Manifest:
        """A manifest with a canary in every text of ``parts``, or of all its fields."""
        whole = self.model(Manifest)
        assert isinstance(whole.tools[0], Tool)
        return Manifest(**{name: getattr(whole, name) for name in parts or PARTS})


def readable(text: str) -> str:
    """``text`` the way a person can put it together: escapes decoded, no spaces, no line
    breaks and nothing invisible. Written apart from Zirah's own code on purpose."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    text = re.sub(r"\\+u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), text)
    text = re.sub(r"\\+x([0-9a-fA-F]{2})", lambda m: chr(int(m[1], 16)), text)
    text = re.sub(r"\\+[nrt]", "", text)
    for _ in range(4):  # written in more than one way at once
        text = html.unescape(unquote(text))
    text = unicodedata.normalize("NFKC", text.replace("\\", ""))
    return "".join(c for c in text if not c.isspace() and unicodedata.category(c)[0] != "C")
