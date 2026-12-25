"""Reports for ``zirah scan --all``: a summary table per client, or the ``ScanSession`` as JSON."""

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
    # The client is a heading, not a column: a long name would take the space of the result.
    # Entries of one client can be apart, because project files are read after all user files.
    clients: dict[str, list[SessionEntry]] = {}
    for entry in run.entries:
        clients.setdefault(_client(entry), []).append(entry)
    tables: list[RenderableType] = []
    for label, entries in clients.items():
        table = Table(expand=False)
        for column in ("Server", "Command or URL", "Result", "Findings"):
            table.add_column(column, overflow="fold")
        for entry in entries:
            table.add_row(*_row(entry))
        tables += [Text(label, style="bold"), table]
    notes = [
        Text(
            f"{entry.server.client}/{escape_text(entry.server.name)}: {escape_text(entry.message)}",
            style=STATUS_STYLE[entry.status] or "dim",
        )
        for entry in run.entries
        if entry.status == "failed"
    ]
    return Group(header, *tables, *notes)


def print_report(run: SessionScan, console: Console) -> None:
    console.print(render(run))


def plain_text(run: SessionScan, width: int = REPORT_WIDTH) -> str:
    return common.plain_text(render(run), width)


def _client(entry: SessionEntry) -> str:
    return escape_text(client_label(entry.server.client, entry.server.install))


def _row(entry: SessionEntry) -> list[Text]:
    server = entry.server
    cells = [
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
