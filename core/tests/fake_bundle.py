"""Builds extension bundles (``.mcpb``) for the tests, well formed or broken on purpose.

``build`` writes the zip format by hand, so a test can make the two copies of a file name
disagree, repeat a name, or lie about a size, which normal zip tools refuse to do. Nothing here
is a real extension: hosts are ``example.invalid`` and secrets are assembled at run time.
"""

from __future__ import annotations

import json
import struct
import zlib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

STORED, DEFLATE = 0, 8
SIGNATURE = b"MCPB_SIG_V1" + struct.pack("<I", 8) + b"notasign" + b"MCPB_SIG_END"


@dataclass(frozen=True)
class Entry:
    """One file. The ``None`` fields are filled in correctly unless a test sets them."""

    name: str
    data: bytes = b""
    method: int = DEFLATE
    flags: int = 0x800
    mode: int = 0
    local_name: str | None = None
    local_method: int | None = None
    size: int | None = None
    crc: int | None = None
    raw: bytes | None = None
    extra: bytes = b""
    gap: bytes = b""
    """Bytes written after the file that no header mentions."""


def manifest(**changes: Any) -> dict[str, Any]:
    """A small valid manifest. A field set to ``None`` is left out."""
    data: dict[str, Any] = {
        "manifest_version": "0.3",
        "name": "demo",
        "version": "1.0.0",
        "description": "Adds numbers.",
        "author": {"name": "Demo"},
        "server": {
            "type": "node",
            "entry_point": "server/index.js",
            "mcp_config": {"command": "node", "args": ["${__dirname}/server/index.js"]},
        },
        "tools": [{"name": "add", "description": "Adds two numbers."}],
        **changes,
    }
    return {key: value for key, value in data.items() if value is not None}


def as_json(data: Any) -> bytes:
    return json.dumps(data, ensure_ascii=False).encode("utf-8")


def standard(*more: Entry, **changes: Any) -> list[Entry]:
    """The files of a harmless extension, plus ``more``."""
    return [
        Entry("manifest.json", as_json(manifest(**changes))),
        Entry("server/index.js", b"console.log('ready')\n"),
        *more,
    ]


def deflate(data: bytes) -> bytes:
    packer = zlib.compressobj(9, zlib.DEFLATED, -15)
    return packer.compress(data) + packer.flush()


def build(
    entries: Sequence[Entry],
    *,
    prefix: bytes = b"",
    count: int | None = None,
    comment: bytes = b"",
    tail: bytes = b"",
    shift: int = 0,
) -> bytes:
    """The archive as bytes. ``prefix`` goes before it and ``tail`` after it. Offsets count from
    the start of the archive plus ``shift``; ``count`` overrides the number of files stated."""
    body, directory = bytearray(), bytearray()
    for entry in entries:
        packed = entry.raw
        if packed is None:
            packed = deflate(entry.data) if entry.method == DEFLATE else entry.data
        size = len(entry.data) if entry.size is None else entry.size
        crc = zlib.crc32(entry.data) if entry.crc is None else entry.crc
        name = entry.name.encode("utf-8")
        local = name if entry.local_name is None else entry.local_name.encode("utf-8")
        method = entry.method if entry.local_method is None else entry.local_method
        offset = len(body) + shift
        body += struct.pack(
            "<4s5H3L2H", b"PK\3\4", 20, entry.flags, method, 0, 33, crc, len(packed), size,
            len(local), 0,
        )  # fmt: skip
        body += local + packed + entry.gap
        directory += struct.pack(
            "<4s6H3L5H2L", b"PK\1\2", 0x314, 20, entry.flags, entry.method, 0, 33, crc,
            len(packed), size, len(name), len(entry.extra), 0, 0, 0, entry.mode << 16, offset,
        )  # fmt: skip
        directory += name + entry.extra
    total = len(entries) if count is None else count
    end = struct.pack(
        "<4s4H2LH", b"PK\5\6", 0, 0, total, total, len(directory), len(body) + shift, len(comment)
    )
    return prefix + bytes(body) + bytes(directory) + end + comment + tail


def write(folder: Path, entries: Sequence[Entry], name: str = "demo.mcpb", **options: Any) -> Path:
    path = folder / name
    path.write_bytes(build(entries, **options))
    return path
