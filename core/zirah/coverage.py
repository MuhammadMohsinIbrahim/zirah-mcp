"""Say what a scan of an extension bundle inspected, what it did not, and why.

A report without findings must not look like proof that a bundle is safe, so every area is
listed, also the ones Zirah has no check for yet.
"""

from __future__ import annotations

from collections.abc import Iterable

from zirah.loaders.bundle import Bundle, BundleFile
from zirah.models import (
    Coverage,
    CoverageArea,
    CoverageGap,
    CoverageReason,
    CoverageStatus,
)

MAX_EXAMPLES = 5
"""File names listed per gap. The number of files is always given."""

ZIP64 = "the whole bundle, because its zip64 format is not supported"
CHECK_FAILED = "files, because the check stopped on an error"


def bundle_coverage(
    bundle: Bundle, skipped: Iterable[BundleFile] | None, *, llm: bool
) -> tuple[Coverage, ...]:
    """The coverage of a scanned ``bundle``. ``skipped`` are the files that were not (fully)
    inspected, or ``None`` when the check of the files failed. ``llm``: an LLM review was tried."""
    unread = bundle.manifest_sha256 is None
    if unread:
        failed = [_gap(CoverageReason.UNSUPPORTED_FORMAT, ZIP64)]
        names, files = _none(CoverageArea.FILE_NAMES, failed), _none(CoverageArea.FILES, failed)
    elif skipped is None:
        failed = [_gap(CoverageReason.UNREADABLE, CHECK_FAILED)]
        names, files = _none(CoverageArea.FILE_NAMES, failed), _none(CoverageArea.FILES, failed)
    else:
        names, files = _area(CoverageArea.FILE_NAMES, []), _area(CoverageArea.FILES, skipped)
    missing = CoverageReason.NOT_SUPPORTED_YET
    areas = [
        _none(CoverageArea.MANIFEST, failed)
        if unread
        else _area(CoverageArea.MANIFEST, bundle.skipped_metadata),
        names,
        files,
        _none(CoverageArea.SERVER_CODE, [_gap(missing, "server code")]),
        _none(CoverageArea.RUNTIME_LISTS, [_gap(missing, "tools added at run time")]),
    ]
    if bundle.signed:
        areas.append(_none(CoverageArea.SIGNATURE, [_gap(missing, "the signature")]))
    if llm and not unread:
        gap = _gap(missing, "LLM review of files and extension details")
        areas.append(
            Coverage(area=CoverageArea.LLM_REVIEW, status=CoverageStatus.PARTIAL, gaps=(gap,))
        )
    return tuple(areas)


def _gap(reason: CoverageReason, detail: str) -> CoverageGap:
    return CoverageGap(reason=reason, detail=detail)


def _none(area: CoverageArea, gaps: list[CoverageGap]) -> Coverage:
    return Coverage(area=area, status=CoverageStatus.NOT_INSPECTED, gaps=tuple(gaps))


def _area(area: CoverageArea, skipped: Iterable[BundleFile]) -> Coverage:
    names: dict[tuple[CoverageReason, str], list[str]] = {}
    for file in skipped:
        if file.reason is not None:
            names.setdefault((file.reason, file.detail), []).append(file.name)
    gaps = tuple(
        CoverageGap(
            reason=reason,
            detail=detail,
            count=len(found),
            examples=tuple(found[:MAX_EXAMPLES]),
        )
        for (reason, detail), found in names.items()
    )
    status = CoverageStatus.PARTIAL if gaps else CoverageStatus.INSPECTED
    return Coverage(area=area, status=status, gaps=gaps)
