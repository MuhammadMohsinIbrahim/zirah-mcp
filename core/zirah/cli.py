"""The ``zirah`` command line.

Exit codes of ``zirah scan``:

- 0: no findings at or above ``--fail-on`` (default ``high``; ``none`` never fails)
- 1: at least one finding at or above ``--fail-on``
- 2: usage error, the target could not be loaded, the report could not be written, or an
  analyzer failed, or a limit or an unreadable file kept something from the checks (the scan is
  incomplete, so it cannot be called clean). Also any unexpected error, and a report that still
  had a secret in it after masking (nothing is written then).

Everything is printed, saved and sent through :mod:`zirah.boundary`.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import replace
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, NoReturn

import typer
from typer.core import TyperGroup

from zirah import __version__, boundary, egress
from zirah.discover import discover
from zirah.llm import MAX_TIMEOUT_S, MIN_TIMEOUT_S, LlmClient, LlmError, resolve
from zirah.loaders import LoaderError
from zirah.loaders.stdio import EXEC_WARNING
from zirah.models import Severity, TargetKind
from zirah.report import discover as discover_report
from zirah.report import json as json_report
from zirah.report import markdown, sarif, terminal
from zirah.report import session as session_report
from zirah.report.common import (
    LLM_INCOMPLETE,
    coverage_incomplete_text,
    escape_text,
    llm_incomplete_text,
    score_text,
)
from zirah.report.terminal import REPORT_WIDTH
from zirah.scan import (
    Scan,
    ScanError,
    SessionScan,
    scan,
    scan_all,
    target_kind,
    with_hidden_secret,
)

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


USAGE_ERROR: type[Exception] = typer.BadParameter.__bases__[0]
"""What typer raises for wrong arguments. Newer versions bring their own copy of click, so the
class is not always the one in the ``click`` package."""


class _SafeGroup(TyperGroup):
    """Runs the commands. Any unexpected error ends with exit code 2 and one line that quotes
    nothing, never with a traceback or with 1, which would mean "findings"."""

    def make_context(
        self, info_name: str | None, args: list[str], parent: Any = None, **extra: Any
    ) -> Any:
        boundary.prepare()
        try:
            return super().make_context(info_name, args, parent, **extra)
        except USAGE_ERROR as exc:
            raise _masked(exc) from None

    def invoke(self, ctx: Any) -> Any:
        threading.excepthook = _thread_crashed
        try:
            return super().invoke(ctx)
        except USAGE_ERROR as exc:
            raise _masked(exc) from None
        except typer.Exit:
            raise
        except (KeyboardInterrupt, typer.Abort):
            _say("error: stopped before the scan was finished")
        except boundary.LeakError as exc:
            _say(f"error: {exc}")
        except Exception as exc:
            boundary.crash(exc)
        raise typer.Exit(EXIT_ERROR)


def _masked(error: Any) -> Any:
    """A usage error can quote what was typed, and that can be a token."""
    error.message = boundary.masked(error.message)
    return error


def _thread_crashed(args: threading.ExceptHookArgs) -> None:
    if args.exc_value is not None:
        boundary.crash(args.exc_value)


def _say(text: str, style: str | None = None) -> None:
    boundary.say(boundary.message(text), style)


app = typer.Typer(
    name="zirah",
    cls=_SafeGroup,
    help="Offline-first security scanner for MCP servers.",
    no_args_is_help=True,
    add_completion=False,
    # Tracebacks with local variables could print secrets from the scanned manifest.
    pretty_exceptions_enable=False,
)


class OutputFormat(StrEnum):
    TERMINAL = "terminal"
    JSON = "json"
    SARIF = "sarif"
    MARKDOWN = "markdown"


class HttpTransport(StrEnum):
    AUTO = "auto"
    STREAMABLE_HTTP = "streamable-http"
    SSE = "sse"


class FailOn(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    NONE = "none"


def _version(value: bool) -> None:
    if value:
        boundary.write(boundary.report(f"zirah {__version__}\n")[0])
        raise typer.Exit(EXIT_CLEAN)


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version, is_eager=True, help="Show the version."),
    ] = False,
) -> None:
    """Zirah finds tool poisoning, prompt injection, tool shadowing and leaked secrets in MCP
    server manifests."""


@app.command("scan")
def scan_command(
    target: Annotated[
        str | None,
        typer.Argument(
            help="Manifest JSON file, extension bundle (.mcpb, .dxt), server URL, or stdio server "
            "command (needs --allow-exec).",
            show_default=False,
        ),
    ] = None,
    args: Annotated[
        list[str] | None,
        typer.Argument(
            help="Arguments for a stdio server command. Put -- before ones that start with -.",
            show_default=False,
        ),
    ] = None,
    output_format: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Report format.")
    ] = OutputFormat.TERMINAL,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write the report to this file instead of stdout."),
    ] = None,
    fail_on: Annotated[
        FailOn,
        typer.Option(
            "--fail-on",
            help="Exit with 1 when a finding has this severity or higher ('none': never).",
        ),
    ] = FailOn.HIGH,
    llm: Annotated[
        str | None,
        typer.Option(
            "--llm",
            help=(
                "LLM judge: none (default, offline), ollama, openai or anthropic, each with an "
                "optional :model. Env: ZIRAH_LLM."
            ),
            show_default=False,
        ),
    ] = None,
    llm_timeout: Annotated[
        int | None,
        typer.Option(
            "--llm-timeout",
            metavar="SECONDS",
            min=MIN_TIMEOUT_S,
            max=MAX_TIMEOUT_S,
            help=(
                "Longest wait for each LLM answer (default 300 for ollama, 60 for openai and "
                "anthropic). Env: ZIRAH_LLM_TIMEOUT."
            ),
            show_default=False,
        ),
    ] = None,
    transport: Annotated[
        HttpTransport,
        typer.Option("--transport", help="HTTP transport for URL targets."),
    ] = HttpTransport.AUTO,
    allow_exec: Annotated[
        bool,
        typer.Option(
            "--allow-exec",
            help="Run a stdio server on this machine to read its manifest (no isolation).",
        ),
    ] = False,
    every: Annotated[
        bool,
        typer.Option(
            "--all",
            help="Scan every server found by 'zirah discover' into one session "
            "(stdio servers only with --allow-exec).",
        ),
    ] = False,
) -> None:
    """Scan a target and print a report with its grade, trust score and findings.

    Exit codes: 0 no findings at or above --fail-on, 1 findings at or above --fail-on,
    2 usage, load or scan error. With --all, 2 also means a scan was incomplete or nothing
    could be scanned; a single server that cannot be reached is reported, not fatal.
    """
    egress.reset()
    if every == (target is not None):
        message = (
            "pass either a TARGET or --all, not both" if every else "missing TARGET (or --all)"
        )
        _say(f"error: {message}")
        raise typer.Exit(EXIT_ERROR)
    try:
        client = resolve(llm, timeout=llm_timeout)
    except LlmError as exc:
        _say(f"error: {exc}")
        raise typer.Exit(EXIT_ERROR) from None
    if target is None:
        _scan_every(output_format, output, fail_on, client, allow_exec)
    try:
        server_args = tuple(args or ())
        if allow_exec and target_kind(target, server_args) is TargetKind.STDIO:
            _say(f"Warning: {EXEC_WARNING}", "bold red")
        outcome = scan(
            target, server_args, allow_exec=allow_exec, transport=transport.value, llm=client
        )
    except (LoaderError, ScanError, LlmError) as exc:
        _say(f"error: {exc}")
        raise typer.Exit(EXIT_ERROR) from None

    safe, outcome = _finish(outcome, output_format, screen=output is None)
    if output is None:
        boundary.write(safe)
    else:
        _save(output, safe)
        result = outcome.result
        _say(
            f"Grade {result.grade}, trust score {score_text(result)}, "
            f"{LLM_INCOMPLETE + ', ' if llm_incomplete_text(result) else ''}"
            f"{len(result.findings)} findings. {output_format} report written to {output}"
        )

    for failure in outcome.failures:
        _say(f"warning: analyzer {failure.analyzer} failed: {failure.error}")
    if incomplete := coverage_incomplete_text(outcome.result):
        _say(f"warning: {incomplete}")
    raise typer.Exit(exit_code(outcome, fail_on))


class DiscoverFormat(StrEnum):
    TERMINAL = "terminal"
    JSON = "json"


@app.command("discover")
def discover_command(
    output_format: Annotated[
        DiscoverFormat, typer.Option("--format", "-f", help="Report format.")
    ] = DiscoverFormat.TERMINAL,
    approved: Annotated[
        Path | None,
        typer.Option(
            "--approved",
            help="Approved servers (default ~/.config/zirah/approved.yaml, env ZIRAH_APPROVED).",
            show_default=False,
        ),
    ] = None,
) -> None:
    """List the MCP servers configured in Claude Desktop, Claude Code, Grok Build (formerly
    Cursor), VS Code and Devin Desktop (formerly Windsurf) on this machine.
    Read-only and offline; nothing is run or uploaded.

    Exit codes: 0 done, 1 servers missing from the approved list (only when a list exists).
    """
    found = discover(cwd=Path.cwd(), approved_path=approved)
    if output_format is DiscoverFormat.JSON:
        safe, _ = boundary.report(discover_report.render_json(found))
    else:
        safe, _ = boundary.screen(discover_report.render(found))
    boundary.write(safe)
    raise typer.Exit(EXIT_FINDINGS if found.unapproved else EXIT_CLEAN)


def _scan_every(
    output_format: OutputFormat,
    output: Path | None,
    fail_on: FailOn,
    client: LlmClient | None,
    allow_exec: bool,
) -> NoReturn:
    """``scan --all``: every discovered server into one ``ScanSession``."""
    if output_format not in (OutputFormat.TERMINAL, OutputFormat.JSON):
        _say("error: --all supports --format terminal or json")
        raise typer.Exit(EXIT_ERROR)
    found = discover(cwd=Path.cwd())
    if allow_exec and any(server.kind == "stdio" for server in found.servers):
        _say(f"Warning: {EXEC_WARNING}", "bold red")
    for warning in found.warnings:
        _say(f"warning: {escape_text(warning)}")
    for note in discover_report.notes(found):
        _say(f"note: {note}")
    run = scan_all(found.servers, allow_exec=allow_exec, llm=client)
    # Each scan on its own first, so a hidden secret is reported for the server that sent it.
    run = SessionScan(
        tuple(
            replace(e, scan=_finish(e.scan, OutputFormat.JSON, screen=False)[1]) if e.scan else e
            for e in run.entries
        )
    )
    if output_format is OutputFormat.JSON:
        safe, _ = boundary.report(session_report.render_json(run))
    else:
        width = None if output is None else REPORT_WIDTH
        safe, _ = boundary.screen(session_report.render(run), width)
    if output is None:
        boundary.write(safe)
    else:
        _save(output, safe)
        _say(f"{output_format} session report written to {output}")

    skipped = sum(entry.status == "skipped" for entry in run.entries)
    if skipped:
        _say(f"note: {skipped} stdio server(s) skipped; pass --allow-exec to run them")
    codes = [exit_code(scan, fail_on) for scan in run.scans]
    failed = any(entry.status == "failed" for entry in run.entries)
    if EXIT_ERROR in codes or (failed and not codes):
        raise typer.Exit(EXIT_ERROR)
    raise typer.Exit(EXIT_FINDINGS if EXIT_FINDINGS in codes else EXIT_CLEAN)


def exit_code(outcome: Scan, fail_on: FailOn) -> int:
    if not outcome.complete:
        return EXIT_ERROR
    if fail_on is FailOn.NONE:
        return EXIT_CLEAN
    threshold = Severity(fail_on.value).rank
    failing = any(f.severity.rank >= threshold for f in outcome.result.findings)
    return EXIT_FINDINGS if failing else EXIT_CLEAN


RENDERERS: dict[OutputFormat, Callable[[Scan], str]] = {
    OutputFormat.JSON: json_report.render,
    OutputFormat.SARIF: sarif.render,
    OutputFormat.MARKDOWN: markdown.render,
}
"""Each format that is plain text. The terminal report is not: see :func:`_finish`."""


def _finish(
    outcome: Scan, output_format: OutputFormat, *, screen: bool
) -> tuple[boundary.SafeText, Scan]:
    """The finished report, and the scan it shows. When a secret only showed up in the finished
    report, the scan gets a finding for it and the report is made again."""

    def make(shown: Scan) -> tuple[boundary.SafeText, bool]:
        if output_format is OutputFormat.TERMINAL:  # masked before its lines are wrapped
            return boundary.screen(terminal.render(shown), None if screen else REPORT_WIDTH)
        return boundary.report(RENDERERS[output_format](shown))

    safe, hidden = make(outcome)
    if hidden:
        outcome = with_hidden_secret(outcome, "report")
        safe, _ = make(outcome)
    return safe, outcome


def _save(output: Path, text: boundary.SafeText) -> None:
    """Write the report to ``output``, or exit with an error when that is not possible."""
    try:
        boundary.save(output, text)
    except OSError as exc:
        _say(f"error: cannot write {output}: {exc.strerror}")
        raise typer.Exit(EXIT_ERROR) from None
