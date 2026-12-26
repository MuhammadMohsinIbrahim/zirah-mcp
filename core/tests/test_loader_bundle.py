"""Reading extension bundles: what is refused, what is limited, and what is mapped."""

from __future__ import annotations

import hashlib
import io
import struct
import tracemalloc
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fake_bundle import (
    DEFLATE,
    SIGNATURE,
    STORED,
    Entry,
    as_json,
    build,
    deflate,
    manifest,
    standard,
    write,
)

from zirah.loaders import LoaderError, bundle, zip_reader
from zirah.loaders.base import Loaded
from zirah.loaders.bundle import Bundle, BundleFile, Limits, is_bundle, load_bundle
from zirah.models import CoverageReason, TargetKind

KB = 1024


def load(path: Path, **limits: Any) -> Loaded:
    return load_bundle(path, Limits(**limits))


def opened(path: Path, **limits: Any) -> Bundle:
    found = load(path, **limits).bundle
    assert found is not None
    return found


def files(path: Path, **limits: Any) -> dict[str, BundleFile]:
    with opened(path, **limits) as found:
        return {file.name: file for file in found.files()}


def reasons(path: Path, **limits: Any) -> dict[str, CoverageReason | None]:
    return {name: file.reason for name, file in files(path, **limits).items()}


def texts(path: Path) -> dict[str, str]:
    loaded = load(path)
    assert loaded.bundle is not None
    loaded.bundle.close()
    return {field.location: field.text for field in loaded.texts}


# --- A normal bundle -----------------------------------------------------------------------------


def test_a_normal_bundle(tmp_path: Path) -> None:
    path = write(tmp_path, standard(Entry("docs/", method=STORED)))
    loaded = load(path)
    with loaded.bundle or pytest.fail("no bundle") as found:
        assert found.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
        assert found.manifest_sha256 == hashlib.sha256(as_json(manifest())).hexdigest()
        assert found.names == ("manifest.json", "server/index.js", "docs/")
        assert not found.signed
        (code,) = found.files()  # the manifest was read already, and a folder has no content
    assert (code.name, code.text, code.reason) == (
        "server/index.js", "console.log('ready')\n", None,
    )  # fmt: skip
    assert loaded.target.kind is TargetKind.STATIC
    assert (loaded.target.location, loaded.target.name) == (str(path), "demo")
    assert (loaded.manifest.server_name, loaded.manifest.server_version) == ("demo", "1.0.0")
    assert [(t.name, t.description) for t in loaded.manifest.tools] == [
        ("add", "Adds two numbers.")
    ]


def test_reads_what_the_standard_library_writes(tmp_path: Path) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", as_json(manifest()))
        with archive.open("stream.txt", "w") as out:  # sizes come after the data
            out.write(b"streamed")
        archive.writestr(zipfile.ZipInfo("stored.txt"), b"stored")
    path = tmp_path / "demo.dxt"
    path.write_bytes(buffer.getvalue())
    assert {name: file.text for name, file in files(path).items()} == {
        "stream.txt": "streamed",
        "stored.txt": "stored",
    }


@pytest.mark.parametrize(
    "options", [{"comment": SIGNATURE}, {"tail": SIGNATURE}], ids=["in-comment", "after-end"]
)
def test_signed_bundles_open(tmp_path: Path, options: dict[str, Any]) -> None:
    with opened(write(tmp_path, standard(), **options)) as found:
        assert found.signed


def test_is_bundle(tmp_path: Path) -> None:
    assert is_bundle(Path("missing.MCPB"))
    assert is_bundle(Path("missing.dxt"))
    assert is_bundle(write(tmp_path, standard(), name="renamed.json"))
    other = tmp_path / "server.json"
    other.write_text("{}", encoding="utf-8")
    assert not is_bundle(other)
    assert not is_bundle(tmp_path)
    assert not is_bundle(tmp_path / "missing.json")


# --- Refused: apps could read the archive in different ways --------------------------------------

EVIL = Entry("manifest.json", as_json(manifest(name="other")))
ZIP64 = struct.pack("<4s4H2LH", b"PK\5\6", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)


def zip64_end(data: bytes) -> bytes:
    """The archive as a tool writes it that always adds the zip64 end record."""
    at = data.rindex(b"PK\5\6")
    _, _, _, count, _, length, offset, _ = struct.unpack("<4s4H2LH", data[at:])
    record = struct.pack("<4sQ2H2L4Q", b"PK\6\6", 44, 45, 45, 0, 0, count, count, length, offset)
    locator = struct.pack("<4sLQL", b"PK\6\7", 0, at, 1)
    return data[:at] + record + locator + ZIP64


def zip64_streamed(*names: str) -> bytes:
    """What Python writes for ``force_zip64``: only the local header uses the format."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in (("manifest.json", as_json(manifest())), ("a.txt", b"text")):
            with archive.open(name, "w", force_zip64=name in names) as out:
                out.write(data)
    return buffer.getvalue()


def zip64_directory() -> bytes:
    data = bytearray(build(standard()))
    struct.pack_into("<L", data, data.rindex(b"PK\1\2") + 24, 0xFFFFFFFF)
    return bytes(data)


@pytest.mark.parametrize(
    "data",
    [zip64_end(build(standard())), zip64_streamed("manifest.json"), zip64_directory()],
    ids=["end-record", "manifest", "directory"],
)
def test_zip64_archives_are_not_read_but_not_refused(tmp_path: Path, data: bytes) -> None:
    path = tmp_path / "demo.mcpb"
    path.write_bytes(data)
    with opened(path) as found:
        assert found.sha256 == hashlib.sha256(data).hexdigest()
        assert (found.manifest_sha256, found.names) == (None, ())
        assert list(found.files()) == []


def test_one_zip64_file_leaves_the_others_readable(tmp_path: Path) -> None:
    path = tmp_path / "demo.mcpb"
    path.write_bytes(zip64_streamed("a.txt"))
    assert reasons(path) == {"a.txt": CoverageReason.UNSUPPORTED_FORMAT}


def unicode_name(name: str) -> bytes:
    data = struct.pack("<BL", 1, 0) + name.encode("utf-8")
    return struct.pack("<2H", 0x7075, len(data)) + data


REFUSED: dict[str, tuple[bytes, str]] = {
    "two manifests": (build(standard(EVIL)), "more than one file named"),
    "two other files": (
        build(standard(Entry("a.txt", b"1"), Entry("a.txt", b"2"))),
        "more than one file named",
    ),
    "case": (build(standard(Entry("Manifest.JSON", b"{}"))), "same file on some systems"),
    "dot segment": (build(standard(Entry("./manifest.json", b"{}"))), "same file on some systems"),
    "backslash": (build(standard(Entry("server\\index.js"))), "same file on some systems"),
    "trailing dot": (build(standard(Entry("manifest.json."))), "same file on some systems"),
    "parent segment": (
        build(standard(Entry("x/../manifest.json", b"{}"))),
        "same file on some systems",
    ),
    "unicode form": (
        build(standard(Entry("caf\u00e9"), Entry("cafe\u0301"))),
        "same file on some systems",
    ),
    "local name": (build(standard(Entry("a.js", local_name="b.js"))), "two different headers"),
    "local method": (
        build(standard(Entry("a.js", b"x", method=STORED, local_method=DEFLATE))),
        "two different headers",
    ),
    "unicode name field": (
        build(standard(Entry("a.js", extra=unicode_name("b.js")))),
        "two different names",
    ),
    "data before, offsets unchanged": (build(standard(), prefix=b"#!/bin/sh\n"), "extra data"),
    "data before, offsets moved": (
        build(standard(), prefix=b"#!/bin/sh\n", shift=10),
        "extra data",
    ),
    "data between files": (build([standard()[0], Entry("a", gap=b"x" * 40)]), "extra data"),
    "data after the end": (build(standard(), tail=b"PK\5\6" + b"x" * 30), "extra data"),
    "wrong count": (build(standard(EVIL), count=2), "wrong number of files"),
    "signature inside": (
        build(standard(Entry("sig", SIGNATURE, method=STORED))),
        "signature block",
    ),
    "empty name": (build(standard(Entry(""))), "file without a name"),
}


@pytest.mark.parametrize("case", REFUSED)
def test_ambiguous_archives_are_refused(tmp_path: Path, case: str) -> None:
    data, message = REFUSED[case]
    path = tmp_path / "demo.mcpb"
    path.write_bytes(data)
    with pytest.raises(LoaderError, match=message):
        load(path)
    path.unlink()  # the file was closed again, or Windows would refuse this


def test_files_that_share_data_are_refused(tmp_path: Path) -> None:
    """A small archive can unpack to a huge size when many names point at the same bytes."""
    data = bytearray(build(standard()))
    second = data.rindex(b"PK\1\2")
    struct.pack_into("<L", data, second + 42, 0)
    path = tmp_path / "demo.mcpb"
    path.write_bytes(data)
    with pytest.raises(LoaderError, match=r"two different headers|extra data"):
        load(path)


def damaged(change: Callable[[bytearray], None]) -> bytes:
    data = bytearray(build(standard()))
    change(data)
    return bytes(data)


def several_disks(data: bytearray) -> None:
    struct.pack_into("<H", data, data.rindex(b"PK\5\6") + 4, 1)


def cut_directory(data: bytearray) -> None:
    """The directory ends in the middle of the last entry."""
    end = data.rindex(b"PK\5\6")
    (length, offset) = struct.unpack_from("<2L", data, end + 12)
    struct.pack_into("<2L", data, end + 12, length - 30, offset)
    del data[end - 30 : end]


def larger_than_the_archive(data: bytearray) -> None:
    """Both headers agree on a size that would reach into the directory."""
    central = data.rindex(b"PK\1\2")
    (local,) = struct.unpack_from("<L", data, central + 42)
    struct.pack_into("<L", data, central + 20, 9999)
    struct.pack_into("<L", data, local + 18, 9999)


def broken_directory(data: bytearray) -> None:
    data[data.index(b"PK\1\2")] = 0


def broken_local_header(data: bytearray) -> None:
    data[0] = 0


def name_too_long(data: bytearray) -> None:
    struct.pack_into("<H", data, data.rindex(b"PK\1\2") + 28, 60_000)


def offset_past_the_end(data: bytearray) -> None:
    struct.pack_into("<L", data, data.rindex(b"PK\1\2") + 42, 0x7FFFFFFF)


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"not a zip",
        b"PK\3\4 cut off",
        damaged(broken_directory),
        damaged(broken_local_header),
        damaged(name_too_long),
        damaged(offset_past_the_end),
        damaged(several_disks),
        damaged(cut_directory),
        damaged(larger_than_the_archive),
        build(standard())[:-30],
    ],
    ids=[
        "empty",
        "text",
        "cut",
        "directory",
        "local",
        "long-name",
        "offset",
        "disks",
        "cut-directory",
        "size",
        "no-end",
    ],
)
def test_damaged_archives_are_refused(tmp_path: Path, data: bytes) -> None:
    path = tmp_path / "demo.mcpb"
    path.write_bytes(data)
    with pytest.raises(LoaderError, match=r"demo\.mcpb"):
        load(path)


def test_a_huge_file_list_is_refused(tmp_path: Path) -> None:
    with pytest.raises(LoaderError, match="list of files in the archive is too large"):
        load(write(tmp_path, standard()), directory_bytes=50)


def test_old_names_and_other_extra_fields_are_accepted(tmp_path: Path) -> None:
    extra = struct.pack("<2HL", 0x5455, 4, 0) + unicode_name("server/index.js")
    path = write(tmp_path, [standard()[0], Entry("server/index.js", b"x", extra=extra)])
    data = path.read_bytes().replace(b"server/index.js", b"server/ind\x82x.js")
    path.write_bytes(data)
    assert list(files(path)) == ["server/ind\u00e9x.js"]


def test_very_repetitive_files_are_read_to_the_end(tmp_path: Path) -> None:
    sizes = [64 * KB * count + more for count in (1, 5, 16) for more in (-1, 0, 1)]
    path = write(tmp_path, standard(*(Entry(f"{n}.txt", b"0" * n) for n in sizes)))
    found = files(path)
    assert [len(found[f"{n}.txt"].text or "") for n in sizes] == sizes


def test_missing_file_and_folder(tmp_path: Path) -> None:
    with pytest.raises(LoaderError, match="file not found"):
        load(tmp_path / "none.mcpb")
    folder = tmp_path / "folder.mcpb"
    folder.mkdir()
    with pytest.raises(LoaderError, match="not a file"):
        load(folder)


def test_unreadable_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = write(tmp_path, standard())

    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "open", refuse)
    with pytest.raises(LoaderError, match="cannot read file: Permission denied"):
        load(path)


# --- Limits --------------------------------------------------------------------------------------


def test_archive_size_limit(tmp_path: Path) -> None:
    path = write(tmp_path, standard())
    with pytest.raises(LoaderError, match="the limit is 100"):
        load(path, archive_bytes=100)


def test_file_count_limit(tmp_path: Path) -> None:
    path = write(tmp_path, standard(Entry("a.txt", b"a"), Entry("b.txt", b"b")))
    assert reasons(path, entries=3) == {
        "server/index.js": None,
        "a.txt": None,
        "b.txt": CoverageReason.ENTRY_LIMIT,
    }


def test_a_long_text_is_read_up_to_the_limit(tmp_path: Path) -> None:
    path = write(tmp_path, standard(Entry("a.txt", b"x" * 100 * KB)))
    found = files(path, text_bytes=70 * KB)["a.txt"]
    assert found.reason is CoverageReason.SIZE_LIMIT
    assert found.text == "x" * 70 * KB


@pytest.mark.parametrize("limit", ["total_bytes", "total_text_bytes"])
def test_total_limits(tmp_path: Path, limit: str) -> None:
    more = [Entry(f"{i}.txt", b"x" * 80 * KB) for i in range(4)]
    found = reasons(write(tmp_path, standard(*more)), **{limit: 200 * KB})
    assert found["0.txt"] is found["1.txt"] is None
    assert found["2.txt"] is found["3.txt"] is CoverageReason.SIZE_LIMIT


def test_a_zip_bomb_stops_at_the_limit(tmp_path: Path) -> None:
    """The size that counts is what comes out, not what the header says."""
    bomb = deflate(b"0" * 20 * KB * KB)
    path = write(tmp_path, standard(Entry("a.txt", raw=bomb, size=10)))
    tracemalloc.start()
    try:
        found = files(path, text_bytes=256 * KB)["a.txt"]
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert found.reason in (CoverageReason.UNREADABLE, CoverageReason.SIZE_LIMIT)
    assert peak < 4 * KB * KB


def test_memory_stays_near_one_file_not_the_whole_archive(tmp_path: Path) -> None:
    """24 MB of text in 12 files is read with the memory of about one file: its bytes, the text
    made from them, and the buffers used to read the archive."""
    size = 2 * KB * KB
    line = bytes(range(32, 127)) + b"\n"
    text = (line * (size // len(line) + 1))[:size]
    more = [Entry(f"{i}.txt", text, method=STORED) for i in range(12)]
    path = write(tmp_path, standard(*more))
    assert path.stat().st_size > 12 * size
    count = 0
    tracemalloc.start()
    try:
        with opened(path, text_bytes=size) as found:
            for file in found.files():
                count += file.reason is None
                del file
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert count == 13
    assert peak < 3 * size + 2 * KB * KB


def test_time_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = write(tmp_path, standard(Entry("a.txt", b"a"), Entry("b.txt", b"b")))
    now = 0.0
    for module in (bundle, zip_reader):
        monkeypatch.setattr(module, "monotonic", lambda: now)
    found = {}
    with opened(path, seconds=5) as archive:
        for file in archive.files():
            found[file.name] = file.reason
            now += 4
    assert found == {
        "server/index.js": None,
        "a.txt": None,
        "b.txt": CoverageReason.TIME_LIMIT,
    }


def test_time_limit_inside_one_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = write(tmp_path, standard(Entry("a.txt", b"x" * 1024 * KB, method=STORED)))
    clock = iter(range(1000))
    for module in (bundle, zip_reader):
        monkeypatch.setattr(module, "monotonic", lambda: float(next(clock)))
    assert reasons(path, seconds=6)["a.txt"] is CoverageReason.TIME_LIMIT


# --- Files that cannot be inspected --------------------------------------------------------------

TAR = b"a.txt".ljust(257, b"\0") + b"ustar\0" + bytes(249)
SKIPPED: dict[str, tuple[Entry, CoverageReason]] = {
    "encrypted": (Entry("a.txt", b"x", flags=0x801), CoverageReason.ENCRYPTED),
    "bzip2 method": (
        Entry("a.txt", b"x", method=12, raw=b"BZh"),
        CoverageReason.UNSUPPORTED_COMPRESSION,
    ),
    "nested by name": (Entry("a.whl", b"text"), CoverageReason.NESTED_ARCHIVE),
    "nested zip": (Entry("logo.png", build(standard())), CoverageReason.NESTED_ARCHIVE),
    "nested stored zip": (
        Entry("a.js", build(standard()), method=STORED),
        CoverageReason.NESTED_ARCHIVE,
    ),
    "nested gzip": (Entry("a.js", b"\x1f\x8b\x08rest"), CoverageReason.NESTED_ARCHIVE),
    "nested tar": (Entry("a.dat", TAR), CoverageReason.NESTED_ARCHIVE),
    "wrong checksum": (Entry("a.txt", b"x", crc=1), CoverageReason.UNREADABLE),
    "smaller than it says": (Entry("a.txt", b"x", size=9), CoverageReason.UNREADABLE),
    "larger than it says": (Entry("a.txt", b"xyz", size=1), CoverageReason.UNREADABLE),
    "broken deflate": (Entry("a.txt", b"x", raw=b"\xff\xff"), CoverageReason.UNREADABLE),
    "cut deflate": (
        Entry("a.txt", b"x" * 99, raw=deflate(b"x" * 99)[:-1]),
        CoverageReason.UNREADABLE,
    ),
    "data after deflate": (
        Entry("a.txt", b"x", raw=deflate(b"x") + b"more"),
        CoverageReason.UNREADABLE,
    ),
    "binary": (Entry("a.node", b"\x7fELF\0\0"), CoverageReason.NOT_SUPPORTED_YET),
    "link": (Entry("a", b"/etc/x", mode=0o120777), CoverageReason.NOT_SUPPORTED_YET),
}


@pytest.mark.parametrize("case", SKIPPED)
def test_files_that_are_not_inspected_say_why(tmp_path: Path, case: str) -> None:
    entry, reason = SKIPPED[case]
    found = files(write(tmp_path, standard(entry)))
    assert (found[entry.name].text, found[entry.name].reason) == (None, reason)
    assert found[entry.name].detail
    assert found["server/index.js"].reason is None  # the others are still read


@pytest.mark.parametrize(
    ("name", "data", "text"),
    [
        ("a.js", b"a\0b", "a\0b"),  # a NUL does not hide a source file
        ("a.txt", "\ufeffhey".encode("utf-16-le"), "hey"),
        ("a.txt", "\ufeffhey".encode("utf-16-be"), "hey"),
        ("a.txt", b"a\xffb", "a\ufffdb"),
        ("empty.txt", b"", ""),
    ],
)
def test_text_is_decoded(tmp_path: Path, name: str, data: bytes, text: str) -> None:
    assert files(write(tmp_path, standard(Entry(name, data))))[name].text == text


# --- The manifest --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"[]", "must be an object"),
        (b"{", "invalid JSON"),
        (b"\xff", "not valid UTF-8"),
        (b"{}", "not an extension manifest"),
        (b'{"server": {}, "a": ' + b"[" * 200 + b"]" * 200 + b"}", "nested too deeply"),
        (b'{"server": {}, "a": ' + b"[" * 200_000 + b"]" * 200_000 + b"}", "nested too deeply"),
        (as_json(manifest(tools=[{"description": "x"}])), r"tools\[0\]\.name"),
        (as_json(manifest(prompts=["x"])), r"prompts\[0\]"),
        (as_json(manifest(prompts=5)), "prompts"),
    ],
    ids=["list", "json", "utf8", "other", "deep", "very-deep", "tool", "prompt", "prompts"],
)
def test_bad_manifests_are_refused(tmp_path: Path, data: bytes, message: str) -> None:
    with pytest.raises(LoaderError, match=message):
        load(write(tmp_path, [Entry("manifest.json", data)]))


def test_manifest_must_exist_and_be_readable(tmp_path: Path) -> None:
    with pytest.raises(LoaderError, match=r"no manifest\.json at the top level"):
        load(write(tmp_path, [Entry("sub/manifest.json", b"{}")]))
    with pytest.raises(LoaderError, match="encrypted"):
        load(write(tmp_path, [Entry("manifest.json", b"{}", flags=0x801)]))
    with pytest.raises(LoaderError, match="larger than"):
        load(write(tmp_path, standard()), metadata_bytes=20)


def test_every_text_of_the_manifest_is_kept(tmp_path: Path) -> None:
    """Text that is not part of the tool list still reaches the rules, with its place."""
    data = manifest(
        long_description="LONG",
        prompts=[
            {"name": "p", "description": "PD", "arguments": ["topic", {"name": "n"}], "text": "PT"}
        ],
        tools=[{"name": "add", "description": "D", "note": "NOTE"}],
        _meta={
            "com.example": {
                "static_responses": {
                    "initialize": {"instructions": "INSTRUCTIONS"},
                    "tools/list": {
                        "tools": [{"name": "s", "inputSchema": {"description": "SCHEMA"}}]
                    },
                    "other": "OTHER",
                }
            },
            "com.other": "PLAIN",
        },
    )
    path = write(tmp_path, [Entry("manifest.json", as_json(data))])
    found = load(path)
    assert found.bundle is not None
    found.bundle.close()
    assert [tool.name for tool in found.manifest.tools] == ["add", "s"]
    assert found.manifest.tools[1].input_schema == {"description": "SCHEMA"}
    assert [a.name for a in found.manifest.prompts[0].arguments] == ["topic", "n"]
    place = {field.text: (field.location, field.surface.value) for field in found.texts}
    base = "manifest.json:/_meta/com.example/static_responses"
    assert place["LONG"] == ("manifest.json:/long_description", "instructions")
    assert place["PT"] == ("manifest.json:/prompts/0/text", "prompts")
    assert place["NOTE"] == ("manifest.json:/tools/0/note", "tools")
    assert place["INSTRUCTIONS"] == (f"{base}/initialize/instructions", "instructions")
    assert place["OTHER"] == (f"{base}/other", "server")
    assert place["PLAIN"] == ("manifest.json:/_meta/com.other", "server")
    assert not place.keys() & {"D", "SCHEMA"}  # already in the manifest


def test_commands_of_every_system_and_defaults(tmp_path: Path) -> None:
    server = {
        "type": "node",
        "mcp_config": {
            "command": "node",
            "args": ["a.js", "--x"],
            "env": {"KEY": "v"},
            "platform_overrides": {
                "win32": {"command": "node.exe"},
                "darwin": {"args": ["b.js"], "env": {"KEY": "m"}},
            },
        },
    }
    settings = {
        "apiToken": {"title": "Token", "default": "one"},
        "password": {"title": "P", "sensitive": True, "default": ["two", "three"]},
        "plain": "text",
    }
    path = write(
        tmp_path,
        [Entry("manifest.json", as_json(manifest(server=server, user_config=settings)))],
    )
    found = texts(path)
    config = "manifest.json:/server/mcp_config"
    assert found[f"{config}/args"] == "node a.js --x"
    assert found[f"{config}/env/KEY"] == "KEY=v"
    assert found[f"{config}/platform_overrides/win32/args"] == "node.exe"
    assert found[f"{config}/platform_overrides/darwin/args"] == "b.js"
    assert found[f"{config}/platform_overrides/darwin/env/KEY"] == "KEY=m"
    assert found["manifest.json:/user_config/apiToken/default"] == "api_Token=one"
    assert found["manifest.json:/user_config/password/default/1"] == "password secret: three"
    assert found["manifest.json:/user_config/apiToken/title"] == "Token"
    assert found["manifest.json:/user_config/plain"] == "text"


@pytest.mark.parametrize(
    "broken",
    [
        {"server": "x"},
        {"server": {"mcp_config": "x"}},
        {"server": {"mcp_config": {"args": "x", "env": "y", "platform_overrides": "z"}}},
        {"user_config": "x"},
        {"localization": "x"},
        {"localization": {"resources": 5}},
        {"_meta": "x"},
        {"_meta": {"a": {"static_responses": "x"}}},
    ],
)
def test_odd_shapes_do_not_lose_text(tmp_path: Path, broken: dict[str, Any]) -> None:
    path = write(tmp_path, [Entry("manifest.json", as_json(manifest(**broken)))])
    found = " ".join(texts(path).values())
    for value in ("x", "y", "z"):
        assert (value in found.split()) == (f'"{value}"' in as_json(broken).decode())


@pytest.mark.parametrize(
    ("setting", "name"),
    [
        (None, "mcpb-resources/ur.json"),
        ({"resources": "./lang/${LOCALE}.json"}, "lang/ur.json"),
    ],
)
def test_translations_are_read(tmp_path: Path, setting: Any, name: str) -> None:
    data = {"tools": [{"name": "add", "description": "TRANSLATED"}], "description": "ABOUT"}
    path = write(tmp_path, standard(Entry(name, as_json(data)), localization=setting))
    loaded = load(path)
    with loaded.bundle or pytest.fail("no bundle") as found:
        place = {field.text: (field.location, field.surface.value) for field in loaded.texts}
        assert place["TRANSLATED"] == (f"{name}:/tools/0/description", "tools")
        assert place["ABOUT"] == (f"{name}:/description", "instructions")
        assert name not in {file.name for file in found.files()}  # read once
        assert found.skipped_metadata == ()


def test_translations_that_cannot_be_read(tmp_path: Path) -> None:
    folder = "mcpb-resources/"
    path = write(
        tmp_path,
        standard(
            Entry(folder + "a.json", b"{"),
            Entry(folder + "b.json", as_json(["x" * 3000])),
            Entry(folder + "c.json", b"{}", flags=0x801),
        ),
    )
    with opened(path, metadata_bytes=2000) as found:
        assert [(s.name, s.reason) for s in found.skipped_metadata] == [
            (folder + "a.json", CoverageReason.UNREADABLE),
            (folder + "b.json", CoverageReason.SIZE_LIMIT),
            (folder + "c.json", CoverageReason.ENCRYPTED),
        ]
