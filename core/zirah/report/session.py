"""Reports for ``zirah scan --all``: one summary table, or the ``ScanSession`` as JSON."""

from __future__ import annotations

from rich.console import Console, Group, RenderableType
from rich.table import Table
from rich.text import Text

from zirah.report import common
from zirah.report.common import (
    LLM_INCOMPLETE,
    escape_text,
    llm_incomplete_text,
    score_text,
    severity_counts,
    shorten,
)
from zirah.report.discover import COMMAND_CHARS, client_label
from zirah.report.terminal import GRADE_STYLE, REPORT_WIDTH, SEVERITY_STYLE
from zirah.scan import SessionEntry, SessionScan

CLIENT_WIDTH = 21
"""Widest client column. Longer names wrap, so that the result keeps its space."""
STATUS_STYLE = {"scanned": "", "skipped": "yellow", "failed": "bold red", "duplicate": "dim"}


def render_json(run: SessionScan) -> str:
    return run.session.model_dump_json(indent=2) + "\n"


def render(run: SessionScan) -> RenderableType:
    counts = dict.fromkeys(STATUS_STYLE, 0)
    for entry in run.entries:
        counts[entry.status] += 1
    header = Text()
    header.append("Zirah scan --all\n", style="bold")
    header.append(
        f"{len(run.entries)} configured servers: {counts['scanned']} scanned, "
        f"{counts['skipped']} skipped, {counts['failed']} failed, "
        f"{counts['duplicate']} duplicates.\n"
    )
    table = Table(expand=False)
    table.add_column("Client", overflow="fold", max_width=CLIENT_WIDTH)
    for column in ("Server", "Command or URL", "Result", "Findings"):
        table.add_column(column, overflow="fold")
    for entry in run.entries:
        table.add_row(*_row(entry))
    notes = [
        Text(
            f"{entry.server.client}/{escape_text(entry.server.name)}: {escape_text(entry.message)}",
            style=STATUS_STYLE[entry.status] or "dim",
        )
        for entry in run.entries
        if entry.status == "failed"
    ]
    return Group(header, table, *notes)


def print_report(run: SessionScan, console: Console) -> None:
    console.print(render(run))


def plain_text(run: SessionScan, width: int = REPORT_WIDTH) -> str:
    return common.plain_text(render(run), width)


def _row(entry: SessionEntry) -> list[Text]:
    server = entry.server
    cells = [
        Text(escape_text(client_label(server.client, server.install))),
        Text(escape_text(server.name)),
        Text(shorten(escape_text(server.command_line), COMMAND_CHARS)),
    ]
    if entry.scan is None:
        cells.append(Text(entry.status, style=STATUS_STYLE[entry.status]))
        cells.append(Text(shorten(escape_text(entry.message), COMMAND_CHARS), style="dim"))
        return cells
    result = entry.scan.result
    verdict = Text()
    verdict.append(f" {result.grade} ", style=GRADE_STYLE[result.grade])
    verdict.append(f" {score_text(result)}")
    if llm_incomplete_text(result):
        verdict.append(f" ({LLM_INCOMPLETE})", style="yellow")
    elif not entry.scan.complete:
        verdict.append(" (incomplete)", style="yellow")
    findings = Text()
    for i, (severity, count) in enumerate(severity_counts(result.findings)):
        findings.append(", " if i else "")
        findings.append(f"{count} {severity}", style=SEVERITY_STYLE[severity])
    cells += [verdict, findings if result.findings else Text("none", style="dim")]
    return cells
