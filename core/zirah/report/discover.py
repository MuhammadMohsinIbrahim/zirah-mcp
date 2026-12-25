"""Reports for ``zirah discover``: a table per client, or JSON.

Everything shown comes from local config files, which anyone on the machine (or a malicious
package) may have written, so it is escaped like manifest text. Environment and header values
never appear; only their names do.
"""

from __future__ import annotations

from rich.console import Console, Group, RenderableType
from rich.table import Table
from rich.text import Text

from zirah.discover import STANDARD, Client, ConfigFile, DiscoveredServer, Discovery
from zirah.report.common import escape_text, shorten

COMMAND_CHARS = 80
"""Longest command line or URL shown in the table."""

CLIENT_NAMES: dict[Client, str] = {
    "claude-desktop": "Claude Desktop",
    "claude-code": "Claude Code",
    "cursor": "Grok Build (formerly Cursor)",
    "vscode": "VS Code",
    "windsurf": "Devin Desktop (formerly Windsurf)",
}


EXTENSIONS_NOTE = (
    "Claude Desktop servers installed as extensions (.dxt, .mcpb) are not in the config file and "
    "are not checked yet."
)


def client_label(client: Client, install: str | None) -> str:
    """The client's name, with the Claude Desktop install type if it has one."""
    if install is None:
        return CLIENT_NAMES[client]
    kind = "standard install" if install == STANDARD else f"Windows package {install}"
    return f"{CLIENT_NAMES[client]} ({kind})"


def render_json(discovery: Discovery) -> str:
    return discovery.model_dump_json(indent=2) + "\n"


def notes(discovery: Discovery) -> list[str]:
    """What was not covered, so that "0 servers" is never read as "none on this machine"."""
    lines = [
        f"File found, no servers: {client_label(f.client, f.install)}, {f.path}"
        for f in discovery.files
        if f.status == "no-servers"
    ]
    if discovery.not_found:
        names = ", ".join(CLIENT_NAMES[client] for client in discovery.not_found)
        lines.append(
            f"No config file found for: {names}. If you use one of these, its config may be in a "
            "place Zirah does not check."
        )
    if not discovery.servers:
        lines.append("Paths checked:")
        lines += [f"  {path}" for path in discovery.paths_checked]
    lines.append(EXTENSIONS_NOTE)
    return [escape_text(line) for line in lines]


def render(discovery: Discovery) -> RenderableType:
    parts: list[RenderableType] = []
    header = Text()
    header.append("Zirah discover\n", style="bold")
    count = len(discovery.servers)
    header.append(
        f"{count} MCP server{'' if count == 1 else 's'} in {len(discovery.configs_read)} "
        f"config file{'' if len(discovery.configs_read) == 1 else 's'}. Read-only: nothing was run "
        "or sent anywhere.\n"
    )
    if discovery.approved_list is None:
        header.append(
            "No approved list (~/.config/zirah/approved.yaml), so approval is not checked.\n",
            style="dim",
        )
    else:
        unapproved = len(discovery.unapproved)
        style = "bold red" if unapproved else "green"
        header.append(
            f"{unapproved} server{'' if unapproved == 1 else 's'} not on the approved list "
            f"({escape_text(discovery.approved_list)}).\n",
            style=style,
        )
    header.append("".join(f"{note}\n" for note in notes(discovery)), style="dim")
    parts.append(header)

    for file in discovery.files:
        servers = [
            s for s in discovery.servers if (s.client, s.config_path) == (file.client, file.path)
        ]
        if servers:
            parts += [_heading(file), _table(servers, discovery.approved_list is not None)]

    parts.extend(
        Text(f"Warning: {escape_text(warning)}", style="yellow") for warning in discovery.warnings
    )
    return Group(*parts)


def print_report(discovery: Discovery, console: Console) -> None:
    console.print(render(discovery))


def _heading(file: ConfigFile) -> Text:
    heading = Text(escape_text(client_label(file.client, file.install)), style="bold")
    return heading.append(f"\n{escape_text(file.path)}", style="dim not bold")


def _table(servers: list[DiscoveredServer], approval: bool) -> Table:
    table = Table(expand=False)
    table.add_column("Name")
    table.add_column("Scope")
    table.add_column("Type")
    table.add_column("Command or URL", overflow="fold")
    table.add_column("Env / headers")
    if approval:
        table.add_column("Approved")
    for server in servers:
        secrets = [*server.env_keys, *(f"{h} (header)" for h in server.header_keys)]
        row = [
            Text(escape_text(server.name)),
            Text(escape_text(server.scope)),
            Text(server.kind if server.transport == "auto" else server.transport),
            Text(shorten(escape_text(server.command_line), COMMAND_CHARS)),
            Text(escape_text(", ".join(secrets)) or "-", style="dim"),
        ]
        if approval:
            row.append(
                Text("yes", style="green") if server.approved else Text("NO", style="bold red")
            )
        table.add_row(*row)
    return table
