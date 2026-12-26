"""Read a hostile zip archive in memory, for :mod:`zirah.loaders.bundle`.

This does not use :mod:`zipfile`, which changes names, ignores the stated number of files and
accepts data in front of the archive. Two programs can then see different files in one archive,
and a scanner could check one file while the app installs another. Archives that allow this are
refused (:func:`read_directory`).

The archive is read with seeks, never as a whole. Files are unpacked in chunks, and every limit
counts the bytes that come out, not the sizes the headers claim. Format:
https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT
"""

from __future__ import annotations

import hashlib
import re
import struct
import unicodedata
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, replace
from time import monotonic
from typing import BinaryIO, Final

from zirah.models import CoverageReason

CHUNK: Final = 64 * 1024
HASH_CHUNK: Final = 1024 * 1024


class RefusedError(Exception):
    """The archive cannot be scanned safely. The message is for the user."""


class Zip64Error(Exception):
    """The archive uses zip64, a format for very large archives. Some tools write it for small
    ones too, so it is no sign of an attack, but this module does not read it."""


class UnreadableError(Exception):
    """One file cannot be read; the rest of the archive still can."""

    def __init__(self, reason: CoverageReason, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


_STORED, _DEFLATED = 0, 8
_ENCRYPTED_FLAG, _SIZES_LATER_FLAG = 0x1, 0x8
END_RECORD = struct.Struct("<4s4H2LH")
_CENTRAL = struct.Struct("<4s6H3L5H2L")
_LOCAL = struct.Struct("<4s5H3L2H")
_UNICODE_NAME = 0x7075
_IN_ZIP64_FIELD = 0xFFFFFFFF
"""Stands for a size or offset when the real one is in a zip64 field."""
_LONGEST_DESCRIPTOR = 24
"""Sizes written after the data take 12 to 24 bytes."""
_LINK_MODE = 0o120000

_SIGNATURE_START, _SIGNATURE_END = b"MCPB_SIG_V1", b"MCPB_SIG_END"

_EXTRA_DATA = "the archive has extra data, so apps can read it in different ways"


@dataclass(frozen=True, slots=True)
class Entry:
    name: str
    flags: int
    method: int
    crc: int
    packed: int
    size: int
    offset: int
    mode: int
    start: int = 0
    """Where the data begins, known once the local header was read."""
    zip64: bool = False
    """Whether the local header keeps its sizes in a zip64 field, so they were not compared."""

    @property
    def is_folder(self) -> bool:
        return self.name.endswith(("/", "\\")) and not self.packed

    @property
    def is_link(self) -> bool:
        return self.mode & 0o170000 == _LINK_MODE


def hash_and_signature(file: BinaryIO) -> tuple[str, int | None]:
    """The SHA-256 of the file, and where its signature block starts by the rule of the official
    tool: the last start marker before the last end marker."""
    digest = hashlib.sha256()
    block: int | None = None
    start: int | None = None
    position, kept = 0, b""
    while chunk := file.read(HASH_CHUNK):
        digest.update(chunk)
        data = kept + chunk
        base = position - len(kept)
        end = data.rfind(_SIGNATURE_END)
        if end >= 0:
            before = data.rfind(_SIGNATURE_START, 0, end)
            block = base + before if before >= 0 else start
        last = data.rfind(_SIGNATURE_START)
        if last >= 0:
            start = base + last
        position += len(chunk)
        kept = data[-len(_SIGNATURE_END) + 1 :]
    return digest.hexdigest(), block


def read_end_record(file: BinaryIO, size: int) -> tuple[int, int, int]:
    """Position of the end record, and the size of the directory and number of files it states.

    Readers search for this record from the end and take the first match, so only an archive
    whose last match is also the true one is accepted."""
    tail_start = max(0, size - END_RECORD.size - 0xFFFF)
    file.seek(tail_start)
    tail = file.read()
    at = tail.rfind(b"PK\5\6", 0, max(0, len(tail) - END_RECORD.size + 4))
    if at < 0:
        raise RefusedError("not a zip archive, or cut off")
    _, disk, first_disk, here, count, length, offset, comment = END_RECORD.unpack_from(tail, at)
    if 0xFFFF in (here, count) or _IN_ZIP64_FIELD in (length, offset):
        raise Zip64Error
    after = tail[at + END_RECORD.size :]
    signed_after = after.startswith(_SIGNATURE_START) and after.endswith(_SIGNATURE_END)
    if len(after) != comment and not (comment == 0 and signed_after):
        raise RefusedError(_EXTRA_DATA)
    position = tail_start + at
    if offset + length != position:
        raise RefusedError(_EXTRA_DATA)
    if disk or first_disk or here != count:
        raise RefusedError("the archive states a wrong number of files")
    return position, length, count


def read_directory(
    file: BinaryIO, end: int, length: int, count: int, max_bytes: int
) -> list[Entry]:
    """Every entry, after checking that all programs would see the same files.

    Refused: a name used twice, names that are one file on some systems, a local header that
    disagrees with the directory, a wrong file count, and data outside the files."""
    if length > max_bytes:
        raise RefusedError("the list of files in the archive is too large")
    file.seek(end - length)
    data = file.read(length)
    entries: list[Entry] = []
    at = 0
    while at < length:
        if at + _CENTRAL.size > length:
            raise RefusedError("the list of files in the archive is damaged")
        head = _CENTRAL.unpack_from(data, at)
        name_len, extra_len, comment_len = head[10:13]
        names = at + _CENTRAL.size
        at = names + name_len + extra_len + comment_len
        if head[0] != b"PK\1\2" or at > length:
            raise RefusedError("the list of files in the archive is damaged")
        raw_name = data[names : names + name_len]
        if not raw_name:
            raise RefusedError("the archive has a file without a name")
        if _IN_ZIP64_FIELD in (head[8], head[9], head[16]):
            raise Zip64Error
        _check_unicode_name(raw_name, data[names + name_len : names + name_len + extra_len])
        entry = Entry(
            name=_decode_name(raw_name),
            flags=head[3],
            method=head[4],
            crc=head[7],
            packed=head[8],
            size=head[9],
            offset=head[16],
            mode=head[15] >> 16,
        )
        entries.append(_with_start(file, entry, raw_name, end - length))
    if len(entries) != count:
        raise RefusedError("the archive states a wrong number of files")
    _check_names(entries)
    _check_layout(file, entries, end - length)
    return entries


def _decode_name(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp437")


def _check_unicode_name(raw_name: bytes, extra: bytes) -> None:
    """An extra field can hold a second name, which only some programs use."""
    at = 0
    while at + 4 <= len(extra):
        kind, length = struct.unpack_from("<2H", extra, at)
        if kind == _UNICODE_NAME and extra[at + 9 : at + 4 + length] != raw_name:
            raise RefusedError("a file in the archive has two different names")
        at += 4 + length


def _with_start(file: BinaryIO, entry: Entry, raw_name: bytes, directory: int) -> Entry:
    file.seek(entry.offset)
    raw = file.read(_LOCAL.size)
    if len(raw) < _LOCAL.size or raw[:4] != b"PK\3\4":
        raise RefusedError("the archive is damaged")
    _, _, flags, method, _, _, crc, packed, size, name_len, extra_len = _LOCAL.unpack(raw)
    zip64 = _IN_ZIP64_FIELD in (packed, size)
    sizes = (crc, packed, size)
    stated = (entry.crc, entry.packed, entry.size)
    later = flags & _SIZES_LATER_FLAG and all(
        a in (0, b) for a, b in zip(sizes, stated, strict=True)
    )
    if (
        file.read(name_len) != raw_name
        or method != entry.method
        or (flags ^ entry.flags) & (_ENCRYPTED_FLAG | _SIZES_LATER_FLAG)
        or (sizes != stated and not later and not zip64)
    ):
        raise RefusedError("a file in the archive has two different headers")
    start = entry.offset + _LOCAL.size + name_len + extra_len
    if start + entry.packed > directory:
        raise RefusedError("the archive is damaged")
    return replace(entry, start=start, zip64=zip64)


def _check_names(entries: list[Entry]) -> None:
    seen: set[str] = set()
    places: set[tuple[str, ...]] = set()
    for entry in entries:
        if entry.name in seen:
            raise RefusedError(f"the archive has more than one file named {_shown(entry.name)}")
        seen.add(entry.name)
        place = _place(entry.name)
        if place in places:
            raise RefusedError(
                f"{_shown(entry.name)} is the same file on some systems as another file in the "
                "archive"
            )
        places.add(place)


def _place(name: str) -> tuple[str, ...]:
    """Where ``name`` ends up on the most forgiving system: without regard to case, Unicode
    form, the kind of slash, ``.`` and ``..``, and dots or spaces at the end of a part."""
    parts: list[str] = []
    for part in re.split(r"[/\\]", unicodedata.normalize("NFC", name).casefold()):
        if part == ".." and parts and parts[-1] != "..":
            parts.pop()
        elif part == "..":
            parts.append(part)
        elif cleaned := part.rstrip(". "):
            parts.append(cleaned)
    return tuple(parts)


def _shown(name: str) -> str:
    return ascii(name[:80])


def _check_layout(file: BinaryIO, entries: list[Entry], directory: int) -> None:
    """The files must fill the archive from its first byte, one after the other. Anything else
    could hold files that only some programs find."""
    position, room = 0, 0
    for entry in sorted(entries, key=lambda e: e.offset):
        if not position <= entry.offset <= position + room:
            raise RefusedError(_EXTRA_DATA)
        position = entry.start + entry.packed
        room = _LONGEST_DESCRIPTOR if entry.flags & _SIZES_LATER_FLAG else 0
    if not position <= directory <= position + room:
        raise RefusedError(_EXTRA_DATA)


_MISMATCH = "files that do not match their header"


def unpack(file: BinaryIO, entry: Entry, deadline: float = float("inf")) -> Iterator[bytes]:
    """The unpacked content in pieces of at most ``CHUNK`` bytes, so a small file cannot fill the
    memory. Size and checksum are compared with the header."""
    if entry.flags & _ENCRYPTED_FLAG:
        raise UnreadableError(CoverageReason.ENCRYPTED, "encrypted files")
    if entry.zip64:
        raise UnreadableError(CoverageReason.UNSUPPORTED_FORMAT, "files in zip64 format")
    if entry.method not in (_STORED, _DEFLATED):
        raise UnreadableError(
            CoverageReason.UNSUPPORTED_COMPRESSION, "files with an unusual compression method"
        )
    size = crc = 0
    for piece in _unpacked(file, entry):
        if monotonic() > deadline:
            raise UnreadableError(CoverageReason.TIME_LIMIT, "files left when time ran out")
        size += len(piece)
        crc = zlib.crc32(piece, crc)
        if size > entry.size:
            break
        yield piece
    if (size, crc) != (entry.size, entry.crc):
        raise UnreadableError(CoverageReason.UNREADABLE, _MISMATCH)


def _unpacked(file: BinaryIO, entry: Entry) -> Iterator[bytes]:
    file.seek(entry.start)
    left = entry.packed
    unpacker = zlib.decompressobj(-zlib.MAX_WBITS) if entry.method == _DEFLATED else None
    while left and (raw := file.read(min(CHUNK, left))):
        left -= len(raw)
        if unpacker is None:
            yield raw
            continue
        while raw:
            yield _inflate(unpacker, raw)
            raw = unpacker.unconsumed_tail
        if unpacker.unused_data:
            raise UnreadableError(CoverageReason.UNREADABLE, _MISMATCH)
    if unpacker is not None:
        while not unpacker.eof:  # output that did not fit into the last piece
            piece = _inflate(unpacker, b"")
            if not piece:
                raise UnreadableError(CoverageReason.UNREADABLE, _MISMATCH)
            yield piece


def _inflate(unpacker: zlib._Decompress, raw: bytes) -> bytes:
    try:
        return unpacker.decompress(raw, CHUNK)
    except zlib.error:
        raise UnreadableError(CoverageReason.UNREADABLE, _MISMATCH) from None
