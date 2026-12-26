"""Read an extension bundle (``.mcpb``, formerly ``.dxt``) without unpacking or running it.

A bundle is a zip file with a ``manifest.json`` at the top level. Format:
https://github.com/modelcontextprotocol/mcpb/blob/main/MANIFEST.md (manifest versions 0.1 to
0.4, read 2026-12-26). Nothing is written to disk, and no file of the bundle is run.

Files are read one at a time and only once, so memory use follows the limit for one file and not
the size of the bundle. A file that is not read, or not fully, says why.
"""

from __future__ import annotations

import codecs
import hashlib
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from time import monotonic
from types import TracebackType
from typing import Any, BinaryIO, Final, NoReturn

from zirah.loaders.base import Loaded, LoaderError
from zirah.loaders.bundle_manifest import (
    MANIFEST_NAME,
    is_translation,
    map_manifest,
    named,
    top_level,
)
from zirah.loaders.zip_reader import (
    END_RECORD,
    Entry,
    RefusedError,
    UnreadableError,
    Zip64Error,
    hash_and_signature,
    read_directory,
    read_end_record,
    unpack,
)
from zirah.models import CoverageReason, Manifest, Target, TargetKind

SUFFIXES: Final = (".mcpb", ".dxt")
MB: Final = 1024 * 1024


@dataclass(frozen=True, slots=True)
class Limits:
    """How much of a bundle is read. Each limit is several times what real bundles need."""

    archive_bytes: int = 200 * MB
    """A larger archive is refused."""
    entries: int = 20_000
    total_bytes: int = 500 * MB
    """All files together, unpacked."""
    text_bytes: int = 16 * MB
    """One text file. Also about how much memory a scan needs, because files are read one at a
    time. A longer file is checked up to this point."""
    total_text_bytes: int = 100 * MB
    metadata_bytes: int = 5 * MB
    """``manifest.json``, and all translations together."""
    directory_bytes: int = 32 * MB
    json_depth: int = 100
    seconds: float = 60.0
    """For reading and checking the files."""


LIMITS: Final = Limits()


@dataclass(frozen=True, slots=True)
class BundleFile:
    """One file of the bundle: its text, or why it was not (fully) read."""

    name: str
    text: str | None = None
    reason: CoverageReason | None = None
    detail: str = ""


def is_bundle(path: Path) -> bool:
    """Whether ``path`` is an extension bundle, by its name or by how it starts."""
    if path.suffix.lower() in SUFFIXES:
        return True
    try:
        with path.open("rb") as file:
            return file.read(4) == b"PK\3\4"
    except OSError:
        return False


def load_bundle(path: Path, limits: Limits = LIMITS) -> Loaded:
    """Open the bundle at ``path`` and read its manifest. The archive stays open for the check of
    its files, so what is checked is what was hashed. Raises :class:`LoaderError`."""
    try:
        size = path.stat().st_size
        if not path.is_file():
            raise LoaderError(f"{path}: not a file")
        if size > limits.archive_bytes:
            raise LoaderError(f"{path}: file is {size} bytes; the limit is {limits.archive_bytes}")
        file = path.open("rb")
    except FileNotFoundError:
        raise LoaderError(f"{path}: file not found") from None
    except OSError as exc:
        raise LoaderError(f"{path}: cannot read file: {exc.strerror}") from exc
    try:
        return _load(path, file, size, limits)
    except RefusedError as exc:
        file.close()
        raise LoaderError(f"{path}: {exc}") from exc
    except BaseException:
        file.close()
        raise


# --- The files ----------------------------------------------------

_HEAD = 8192
"""How much of a file is looked at to tell text from other content."""

_ARCHIVE_STARTS = (
    b"PK\3\4",
    b"PK\5\6",
    b"\x1f\x8b",
    b"7z\xbc\xaf\x27\x1c",
    b"\xfd7zXZ\0",
    b"Rar!\x1a\x07",
    b"\x28\xb5\x2f\xfd",
    b"MSCF",
)
_BZIP2_START = re.compile(rb"BZh[1-9]1AY&SY")
_TAR_AT, _TAR_MARK = 257, b"ustar"
_ARCHIVE_SUFFIXES = frozenset(
    {
        ".7z",
        ".apk",
        ".asar",
        ".br",
        ".bz2",
        ".cab",
        ".crx",
        ".deb",
        ".dmg",
        ".dxt",
        ".egg",
        ".gz",
        ".iso",
        ".jar",
        ".lz4",
        ".lzma",
        ".mcpb",
        ".nupkg",
        ".rar",
        ".rpm",
        ".tar",
        ".tgz",
        ".vsix",
        ".whl",
        ".xz",
        ".zip",
        ".zst",
    }
)
_TEXT_SUFFIXES = frozenset(
    {
        ".bat",
        ".c",
        ".cfg",
        ".cjs",
        ".cmd",
        ".conf",
        ".cs",
        ".css",
        ".env",
        ".go",
        ".h",
        ".html",
        ".ini",
        ".java",
        ".js",
        ".json",
        ".jsx",
        ".md",
        ".mjs",
        ".php",
        ".pl",
        ".ps1",
        ".py",
        ".pyi",
        ".rb",
        ".rs",
        ".sh",
        ".sql",
        ".toml",
        ".ts",
        ".tsx",
        ".txt",
        ".xml",
        ".yaml",
        ".yml",
    }
)
"""Always read as text, so a NUL character cannot make a source file look like a binary one."""


def _refuse_content(name: str, head: bytes) -> None:
    """Raise :class:`UnreadableError` when a file that starts with ``head`` is not text."""
    if (
        head.startswith(_ARCHIVE_STARTS)
        or _BZIP2_START.match(head)
        or head[_TAR_AT : _TAR_AT + len(_TAR_MARK)] == _TAR_MARK
    ):
        raise UnreadableError(CoverageReason.NESTED_ARCHIVE, "archives inside the bundle")
    text = head.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    if b"\0" in head and not text and _suffix(name) not in _TEXT_SUFFIXES:
        raise UnreadableError(CoverageReason.NOT_SUPPORTED_YET, "binary files")


def _suffix(name: str) -> str:
    dot = name.rfind(".")
    return name[dot:].lower() if dot >= 0 else ""


def _decode(data: bytearray) -> str:
    utf16 = data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    return data.decode("utf-16" if utf16 else "utf-8-sig", errors="replace")


@dataclass(slots=True)
class Bundle:
    """An open bundle. Use it in a ``with`` block, or call :meth:`close`."""

    sha256: str
    manifest_sha256: str | None
    """``None`` when the archive is in a format that is not supported. It then has no files."""
    signed: bool
    """Whether it carries a signature block. The signature itself is not checked."""
    skipped_metadata: tuple[BundleFile, ...]
    """Translations that could not be read."""
    _file: BinaryIO = field(repr=False)
    _entries: list[Entry] = field(repr=False)
    _done: frozenset[str] = field(repr=False)
    """Files that were already read with the manifest."""
    _limits: Limits

    def __enter__(self) -> Bundle:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self._file.close()

    @property
    def names(self) -> tuple[str, ...]:
        """Every name as written in the archive, folders included."""
        return tuple(entry.name for entry in self._entries)

    def files(self) -> Iterator[BundleFile]:
        """Read every file once, except the manifest and translations, which were read before.

        One file is in memory at a time. Drop each one before asking for the next."""
        deadline = monotonic() + self._limits.seconds
        text_room, room = self._limits.total_text_bytes, self._limits.total_bytes
        for index, entry in enumerate(self._entries):
            if entry.is_folder or entry.name in self._done:
                continue
            allowed = min(self._limits.text_bytes, text_room, room)
            try:
                if index >= self._limits.entries:
                    raise UnreadableError(CoverageReason.ENTRY_LIMIT, "files over the file limit")
                if monotonic() > deadline:
                    raise UnreadableError(CoverageReason.TIME_LIMIT, "files left when time ran out")
                if allowed <= 0:
                    raise UnreadableError(CoverageReason.SIZE_LIMIT, "files over the size limit")
                data = self._read(entry, allowed, deadline)
            except UnreadableError as exc:
                yield BundleFile(entry.name, reason=exc.reason, detail=exc.detail)
                continue
            cut = len(data) > allowed
            del data[allowed:]
            text_room -= len(data)
            room -= len(data)
            text = _decode(data)
            del data
            if cut:
                yield BundleFile(
                    entry.name, text, CoverageReason.SIZE_LIMIT, "the end of very large files"
                )
            else:
                yield BundleFile(entry.name, text)
            del text

    def _read(self, entry: Entry, allowed: int, deadline: float) -> bytearray:
        """The content of a text file. Longer than ``allowed`` when the file is."""
        if entry.is_link:
            raise UnreadableError(CoverageReason.NOT_SUPPORTED_YET, "symbolic links")
        if _suffix(entry.name) in _ARCHIVE_SUFFIXES:
            raise UnreadableError(CoverageReason.NESTED_ARCHIVE, "archives inside the bundle")
        data = bytearray()
        looked = False
        for chunk in unpack(self._file, entry, deadline):
            data += chunk
            if not looked and len(data) >= _HEAD:
                _refuse_content(entry.name, bytes(data[:_HEAD]))
                looked = True
            if len(data) > allowed:
                break
        if not looked:
            _refuse_content(entry.name, bytes(data[:_HEAD]))
        return data


# --- The manifest and translations ----------------------------------------------------


def _load(path: Path, file: BinaryIO, size: int, limits: Limits) -> Loaded:
    sha256, signature = hash_and_signature(file)
    try:
        return _load_archive(path, file, size, limits, sha256, signature)
    except Zip64Error:
        bundle = Bundle(sha256, None, False, (), file, [], frozenset(), limits)
        target = Target(kind=TargetKind.STATIC, location=str(path))
        return Loaded(target=target, manifest=Manifest(), bundle=bundle)


def _load_archive(
    path: Path, file: BinaryIO, size: int, limits: Limits, sha256: str, signature: int | None
) -> Loaded:
    end, length, count = read_end_record(file, size)
    if signature is not None and signature < end + END_RECORD.size:
        raise RefusedError("there is a signature block inside the archive")
    entries = read_directory(file, end, length, count, limits.directory_bytes)
    by_name = {entry.name: entry for entry in entries}
    if MANIFEST_NAME not in by_name:
        raise RefusedError(f"no {MANIFEST_NAME} at the top level of the archive")
    try:
        raw = _metadata(file, by_name[MANIFEST_NAME], limits.metadata_bytes)
        data = _json_object(raw, limits)
    except UnreadableError as exc:
        if exc.reason is CoverageReason.UNSUPPORTED_FORMAT:
            raise Zip64Error from exc
        raise RefusedError(f"{MANIFEST_NAME}: {exc.detail}") from exc
    if not data.keys() & {"server", "manifest_version", "dxt_version"}:
        raise RefusedError(f"{MANIFEST_NAME}: not an extension manifest")
    manifest, texts = map_manifest(data, path)

    done, skipped = {MANIFEST_NAME}, []
    room = limits.metadata_bytes
    for entry in entries:
        if entry.name in done or entry.is_folder:
            continue
        if not is_translation(entry.name, data.get("localization")):
            continue
        done.add(entry.name)
        try:
            raw_translation = _metadata(file, entry, room)
            room -= len(raw_translation)
            translation = _json_object(raw_translation, limits)
        except UnreadableError as exc:
            skipped.append(BundleFile(entry.name, reason=exc.reason, detail="translations"))
            continue
        texts += named(entry.name, top_level(translation))

    bundle = Bundle(
        sha256=sha256,
        manifest_sha256=hashlib.sha256(raw).hexdigest(),
        signed=signature is not None,
        skipped_metadata=tuple(skipped),
        _file=file,
        _entries=entries,
        _done=frozenset(done),
        _limits=limits,
    )
    # The path is kept as given: resolving it would put the user's directories into reports.
    target = Target(kind=TargetKind.STATIC, location=str(path), name=manifest.server_name)
    return Loaded(target=target, manifest=manifest, texts=tuple(texts), bundle=bundle)


def _metadata(file: BinaryIO, entry: Entry, room: int) -> bytes:
    data = bytearray()
    for chunk in unpack(file, entry):
        data += chunk
        if len(data) > room:
            raise UnreadableError(CoverageReason.SIZE_LIMIT, f"larger than {room} bytes")
    return bytes(data)


def _json_object(raw: bytes, limits: Limits) -> dict[str, Any]:
    def refuse(message: str) -> NoReturn:
        raise UnreadableError(CoverageReason.UNREADABLE, message)

    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except UnicodeDecodeError:
        refuse("not valid UTF-8")
    except RecursionError:
        refuse("nested too deeply")
    except ValueError as exc:
        refuse(f"invalid JSON: {exc}")
    if not isinstance(data, dict):
        refuse("must be an object")
    level: list[Any] = [data]
    for _ in range(limits.json_depth):
        level = [
            child
            for value in level
            for child in (value.values() if isinstance(value, dict) else value)
            if isinstance(child, dict | list)
        ]
        if not level:
            return data
    refuse("nested too deeply")
