"""D14 shadow MCP discovery: find the MCP servers configured on this machine.

Reads the MCP configs of Claude Desktop, Claude Code, Grok Build (formerly Cursor), VS Code and
Devin Desktop (formerly Windsurf), at user and project level, on Windows, macOS and Linux. Lists
every server, and marks servers that are not on the user's approved list
(``~/.config/zirah/approved.yaml``).

Read-only and offline: nothing is executed, nothing is sent anywhere, and there is no upload
path. Secrets stay out of the output: environment and header *values* are never shown (only
their names), arguments go through the D4 secret redaction, and a URL is shown as its host and
a short hash of the rest.
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal, get_args

import yaml
from pydantic import BaseModel, ConfigDict, Field

from zirah.analyzers.common import redact_target
from zirah.masking import Masker
from zirah.models import Target, TargetKind

Client = Literal["claude-desktop", "claude-code", "cursor", "vscode", "windsurf"]
"""``cursor`` is now Grok Build and ``windsurf`` is now Devin Desktop. The ids stay, because
approved lists and JSON reports use them."""
Platform = Literal["windows", "macos", "linux"]
HttpTransport = Literal["auto", "streamable-http", "sse"]

MAX_CONFIG_BYTES: Final = 5 * 1024 * 1024
"""Larger config files are skipped with a warning."""
APPROVED_ENV: Final = "ZIRAH_APPROVED"
"""Overrides the approved-list path."""
CLAUDE_DATA_ENV: Final = "CLAUDE_USER_DATA_DIR"
"""Moves the whole Claude Desktop data folder (read by the app itself)."""
CLAUDE_CODE_ENV: Final = "CLAUDE_CONFIG_DIR"
"""Moves the Claude Code config folder. ``.claude.json`` moves with it."""
MANAGED_MCP: Final[dict[Platform, Path]] = {
    "windows": Path("C:/Program Files/ClaudeCode/managed-mcp.json"),
    "macos": Path("/Library/Application Support/ClaudeCode/managed-mcp.json"),
    "linux": Path("/etc/claude-code/managed-mcp.json"),
}
"""Claude Code servers set by an administrator, for every user of the machine."""
CLAUDE_CONFIG: Final = "claude_desktop_config.json"
CLAUDE_PACKAGES: Final = ("claude", "anthropicpbc.claude", "anthropic.claudedesktop")
"""Windows package names of Claude Desktop, without the publisher id after the ``_``."""
STANDARD: Final = "standard"
"""``install`` of a Claude Desktop config outside any Windows package folder."""


def default_approved_path(home: Path) -> Path:
    return home / ".config" / "zirah" / "approved.yaml"


def current_platform() -> Platform:
    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


# --- Model ---------------------------------------------------------------------------------------


class DiscoveredServer(BaseModel):
    """One configured MCP server. ``env`` holds the configured environment for running it and
    is never serialized or shown; ``env_keys`` lists the variable names."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    client: Client
    scope: str
    """``user``, ``profile:<id>`` for a VS Code profile, ``managed`` for servers set by an
    administrator, or ``project:<path>`` for per-project configs."""
    config_path: str
    install: str | None = None
    """Claude Desktop only: ``standard``, or the name of the Windows package it belongs to."""
    name: str
    kind: Literal["stdio", "http"]
    command: str | None = None
    args: tuple[str, ...] = ()
    url: str | None = None
    transport: HttpTransport = "auto"
    env_keys: tuple[str, ...] = ()
    header_keys: tuple[str, ...] = ()
    approved: bool | None = None
    """``None`` when there is no approved list."""
    env: dict[str, str] = Field(default_factory=dict, exclude=True, repr=False)
    raw_args: tuple[str, ...] = Field(default=(), exclude=True, repr=False)
    """The arguments as configured (``args`` is the redacted copy for display)."""
    raw_url: str | None = Field(default=None, exclude=True, repr=False)
    """The URL as configured (``url`` is its label for display, see ``egress``)."""
    raw_name: str | None = Field(default=None, exclude=True, repr=False)
    """The name as configured, when ``name`` had a secret in it that is masked."""

    def target(self) -> Target:
        """The target to scan, with the configured (unredacted) URL or arguments. Scan
        results redact it again before anything is shown."""
        if self.kind == "http":
            return Target(
                kind=TargetKind.HTTP, location=self.raw_url or self.url or "?", name=self.name
            )
        return Target(
            kind=TargetKind.STDIO,
            location=self.command or "?",
            args=self.raw_args or self.args,
            name=self.name,
        )

    @property
    def command_line(self) -> str:
        if self.kind == "http":
            return self.url or ""
        parts = [self.command or "", *self.args]
        return " ".join(f'"{p}"' if not p or " " in p else p for p in parts)


class ConfigFile(BaseModel):
    """One config file that exists, and what came out of it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    client: Client
    path: str
    install: str | None = None
    status: Literal["servers", "no-servers", "unreadable"]


class Discovery(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    servers: tuple[DiscoveredServer, ...] = ()
    configs_read: tuple[str, ...] = ()
    files: tuple[ConfigFile, ...] = ()
    """Every config file found, also empty ones and ones that could not be read."""
    paths_checked: tuple[str, ...] = ()
    not_found: tuple[Client, ...] = ()
    """Clients with no config file in any place that was checked. This does not prove that the
    client is not installed."""
    warnings: tuple[str, ...] = ()
    approved_list: str | None = None
    """Path of the approved list used, if one was found."""

    @property
    def unapproved(self) -> tuple[DiscoveredServer, ...]:
        return tuple(s for s in self.servers if s.approved is False)


# --- Where configs live ------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ConfigLocation:
    client: Client
    path: Path
    scope: str
    layout: Literal["mcpServers", "servers", "vscode-settings", "claude-code-user"]
    install: str | None = None


def _subfolders(folder: Path, warnings: list[str]) -> list[Path]:
    """The folders in ``folder``, sorted; none if it does not exist."""
    try:
        with os.scandir(folder) as entries:
            return sorted(Path(entry.path) for entry in entries if entry.is_dir())
    except (FileNotFoundError, NotADirectoryError):
        return []
    except OSError as exc:
        warnings.append(f"{folder}: cannot list ({type(exc).__name__})")
        return []


def _is_claude_package(folder: Path) -> bool:
    """Whether a Windows package folder (``Name_publisherid``) belongs to Claude Desktop. The
    publisher id differs between builds, so only the name counts."""
    name, separator, _ = folder.name.partition("_")
    return bool(separator) and name.lower() in CLAUDE_PACKAGES


def _claude_desktop_windows(
    roaming: Path, local: Path, warnings: list[str]
) -> list[tuple[Path, str]]:
    """``(data folder, install)`` for every place Claude Desktop has used on Windows.

    The packaged (MSIX) app keeps its data in ``Claude-Data/<package>``. Older packaged versions
    wrote to ``%APPDATA%/Claude``, which Windows redirects into the package's own folder. Which
    one the app uses depends on its version and install history, so none is skipped.

    Reading ``%APPDATA%`` and ``%LOCALAPPDATA%`` directly is right because Zirah is not an MSIX
    package. If it ever becomes one, Windows will redirect Zirah's own view of these folders,
    and this lookup must avoid that.
    """
    packages = local / "Packages"
    found = [p for p in _subfolders(packages, warnings) if _is_claude_package(p)]
    # With no package, still name the place that was checked.
    caches = [(p / "LocalCache", p.name) for p in found or [packages / "Claude_*"]]
    return [
        *((folder, folder.name) for folder in _subfolders(local / "Claude-Data", warnings)),
        (local / "Claude-Data", STANDARD),
        *((cache / "Roaming" / "Claude", name) for cache, name in caches),
        (roaming / "Claude", STANDARD),
        (local / "Claude-3p", STANDARD),
        (roaming / "Claude-3p", STANDARD),
        *(
            (cache / part / "Claude-3p", name)
            for cache, name in caches
            for part in ("Local", "Roaming")
        ),
    ]


def config_locations(
    home: Path,
    platform: Platform,
    cwd: Path | None = None,
    appdata: Path | None = None,
    localappdata: Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
    warnings: list[str] | None = None,
) -> list[ConfigLocation]:
    """Every config file the five clients may use on ``platform``, user level first.

    Only folder names are listed here, to find Claude Desktop's package folders and VS Code
    profiles. Folders that cannot be listed are added to ``warnings``. ``env`` holds the
    variables that move a client's folder.
    """
    warnings = [] if warnings is None else warnings
    env = {} if env is None else env
    devin = Path(env.get("XDG_CONFIG_HOME") or home / ".config") / "devin"
    windsurf = [devin, *(home / ".codeium" / name for name in ("windsurf", "windsurf-next"))]
    if platform == "windows":
        roaming = appdata or home / "AppData" / "Roaming"
        local = localappdata or home / "AppData" / "Local"
        claude_desktop = _claude_desktop_windows(roaming, local, warnings)
        vscode_user = roaming / "Code" / "User"
        windsurf.insert(0, roaming / "devin")
    elif platform == "macos":
        support = home / "Library" / "Application Support"
        claude_desktop = [(support / name, STANDARD) for name in ("Claude", "Claude-3p")]
        vscode_user = support / "Code" / "User"
    else:
        config = home / ".config"
        claude_desktop = [(config / name, STANDARD) for name in ("Claude", "Claude-3p")]
        vscode_user = config / "Code" / "User"

    if env.get(CLAUDE_DATA_ENV):
        claude_desktop.insert(0, (Path(env[CLAUDE_DATA_ENV]), STANDARD))
    # ``.config.json`` is the older name; Claude Code still prefers it when it exists.
    claude_code = [home / ".claude.json", home / ".claude" / ".config.json"]
    if env.get(CLAUDE_CODE_ENV):
        moved = Path(env[CLAUDE_CODE_ENV])
        claude_code = [moved / ".claude.json", moved / ".config.json", *claude_code]
    # With no profile, still name the place that was checked.
    profiles = _subfolders(vscode_user / "profiles", warnings) or [vscode_user / "profiles" / "*"]

    locations = [
        *(
            ConfigLocation("claude-desktop", folder / CLAUDE_CONFIG, "user", "mcpServers", install)
            for folder, install in claude_desktop
        ),
        *(ConfigLocation("claude-code", path, "user", "claude-code-user") for path in claude_code),
        ConfigLocation("claude-code", MANAGED_MCP[platform], "managed", "mcpServers"),
        ConfigLocation("cursor", home / ".cursor" / "mcp.json", "user", "mcpServers"),
        ConfigLocation("vscode", vscode_user / "mcp.json", "user", "servers"),
        ConfigLocation("vscode", vscode_user / "settings.json", "user", "vscode-settings"),
    ]
    for profile in profiles:
        scope = f"profile:{profile.name}"
        locations += [
            ConfigLocation("vscode", profile / "mcp.json", scope, "servers"),
            ConfigLocation("vscode", profile / "settings.json", scope, "vscode-settings"),
        ]
    locations += [
        ConfigLocation("windsurf", folder / "mcp_config.json", "user", "mcpServers")
        for folder in windsurf
    ]
    if cwd is not None:
        project = f"project:{cwd}"
        locations += [
            ConfigLocation("claude-code", cwd / ".mcp.json", project, "mcpServers"),
            ConfigLocation("cursor", cwd / ".cursor" / "mcp.json", project, "mcpServers"),
            ConfigLocation("vscode", cwd / ".vscode" / "mcp.json", project, "servers"),
            *(
                ConfigLocation("windsurf", cwd / ".devin" / name, project, "mcpServers")
                for name in ("mcp_config.json", "mcp_config.local.json")
            ),
        ]
    return locations


# --- Discovery ---------------------------------------------------------------------------------


def discover(
    *,
    home: Path | None = None,
    cwd: Path | None = None,
    platform: Platform | None = None,
    appdata: Path | None = None,
    localappdata: Path | None = None,
    approved_path: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Discovery:
    """Find configured MCP servers. Every argument defaults to this machine; tests pass fakes."""
    env = os.environ if env is None else env
    home = home or Path.home()
    platform = platform or current_platform()
    if appdata is None and platform == "windows" and env.get("APPDATA"):
        appdata = Path(env["APPDATA"])
    if localappdata is None and platform == "windows" and env.get("LOCALAPPDATA"):
        localappdata = Path(env["LOCALAPPDATA"])
    masker = Masker()

    servers: list[DiscoveredServer] = []
    files: list[ConfigFile] = []
    warnings: list[str] = []
    present: set[Client] = set()
    seen: set[tuple[Client, Path]] = set()
    locations = config_locations(
        home, platform, cwd, appdata, localappdata, env=env, warnings=warnings
    )
    for location in locations:
        if not _exists(location.path):
            continue
        present.add(location.client)
        # Windows shows one file under two paths to a program started from a packaged app.
        same = (location.client, location.path.resolve())
        if same in seen:
            continue
        seen.add(same)
        data = _read_config(location.path, warnings)
        from_file = [
            server
            for scope, name, raw in _entries(location, data)
            if (server := _server(location, scope, name, raw, masker, warnings)) is not None
        ]
        servers += from_file
        files.append(
            ConfigFile(
                client=location.client,
                path=str(location.path),
                install=location.install,
                status="unreadable"
                if data is _UNREADABLE
                else ("servers" if from_file else "no-servers"),
            )
        )
    warnings += _different_claude_configs(files, servers)

    approved_file = approved_path or Path(env.get(APPROVED_ENV) or default_approved_path(home))
    approved = _read_approved(approved_file, warnings)
    if approved is not None:
        servers = [
            s.model_copy(update={"approved": any(_matches(s, entry) for entry in approved)})
            for s in servers
        ]
    return Discovery(
        servers=tuple(servers),
        configs_read=tuple(f.path for f in files if f.status != "unreadable"),
        files=tuple(files),
        paths_checked=tuple(str(location.path) for location in locations),
        not_found=tuple(c for c in get_args(Client) if c not in present),
        warnings=tuple(warnings),
        approved_list=str(approved_file) if approved is not None else None,
    )


def _exists(path: Path) -> bool:
    """Whether there is a file to read. One that cannot be checked counts, so that reading it
    gives a warning."""
    try:
        return path.is_file()
    except OSError:
        return True


def _different_claude_configs(
    files: Iterable[ConfigFile], servers: Iterable[DiscoveredServer]
) -> list[str]:
    """A warning if the Claude Desktop config files do not all list the same servers."""
    listed: dict[str, dict[str, Any]] = {
        f.path: {} for f in files if f.client == "claude-desktop" and f.status != "unreadable"
    }
    for s in servers:
        if s.client == "claude-desktop":
            listed[s.config_path][s.raw_name or s.name] = (s.command, s.raw_args, s.raw_url, s.env)
    every = dict.fromkeys(name for found in listed.values() for name in found)
    different = [
        name
        for name in every
        if any(
            found.get(name) != next(iter(listed.values())).get(name) for found in listed.values()
        )
    ]
    if not different:
        return []
    per_file = "; ".join(f"{path}: {', '.join(found) or 'none'}" for path, found in listed.items())
    return [
        "Claude Desktop config files list different servers, and the app may use any one of them, "
        f"depending on its version and install. {per_file}. Not the same in every file: "
        f"{', '.join(different)}"
    ]


_UNREADABLE: Final = object()
"""Result of reading a config file that is there but cannot be used."""


def _read_config(path: Path, warnings: list[str]) -> Any:
    """The parsed file, or ``_UNREADABLE`` after a warning. An empty file has no servers."""
    try:
        size = path.stat().st_size
        if size > MAX_CONFIG_BYTES:
            warnings.append(f"{path}: skipped, {size} bytes is over {MAX_CONFIG_BYTES}")
            return _UNREADABLE
        text = path.read_bytes().decode("utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        warnings.append(f"{path}: cannot read ({type(exc).__name__})")
        return _UNREADABLE
    if not text.strip():
        return {}
    try:
        return json.loads(strip_jsonc(text))
    except ValueError as exc:
        warnings.append(f"{path}: not valid JSON ({exc})")
        return _UNREADABLE


def _entries(location: ConfigLocation, data: Any) -> Iterator[tuple[str, str, Any]]:
    """``(scope, name, raw entry)`` for every server in one config file."""
    if not isinstance(data, dict):
        return
    if location.layout == "claude-code-user":
        yield from _named(location.scope, data.get("mcpServers"))
        projects = data.get("projects")
        if isinstance(projects, dict):
            for project, settings in projects.items():
                if isinstance(settings, dict):
                    yield from _named(f"project:{project}", settings.get("mcpServers"))
    elif location.layout == "mcpServers":
        yield from _named(location.scope, data.get("mcpServers"))
    elif location.layout == "servers":
        yield from _named(location.scope, data.get("servers"))
    else:  # VS Code settings.json: "mcp": {"servers": {...}}
        mcp = data.get("mcp")
        if isinstance(mcp, dict):
            yield from _named(location.scope, mcp.get("servers"))


def _named(scope: str, servers: Any) -> Iterator[tuple[str, str, Any]]:
    if isinstance(servers, dict):
        for name, raw in servers.items():
            yield scope, str(name), raw


def _server(
    location: ConfigLocation,
    scope: str,
    name: str,
    raw: Any,
    masker: Masker,
    warnings: list[str],
) -> DiscoveredServer | None:
    place = masker.mask(f"{location.path}: {scope}", "place")
    shown = masker.mask(name, f"{place}/name")
    where = f"{location.path}: server {shown!r}"
    if not isinstance(raw, dict):
        warnings.append(f"{where}: not an object, skipped")
        return None
    declared = str(raw.get("type") or raw.get("transport") or "").lower()
    url = raw.get("url") or raw.get("serverUrl") or raw.get("httpUrl")
    command = raw.get("command")
    env = _mapping(raw.get("env"))
    headers = _mapping(raw.get("headers"))
    common: dict[str, Any] = {
        "client": location.client,
        "scope": masker.mask(scope, "scope"),
        "config_path": str(location.path),
        "install": location.install,
        "name": shown,
        "raw_name": name if shown != name else None,
        "env_keys": _names(env, f"{place}/{shown}/env", masker),
        "header_keys": _names(headers, f"{place}/{shown}/headers", masker),
        "env": {str(k): str(v) for k, v in env.items() if isinstance(v, str | int | float)},
    }
    if isinstance(url, str) and url and not command:
        transport: HttpTransport = "auto"
        if declared == "sse":
            transport = "sse"
        elif declared in ("http", "streamable-http", "streamablehttp"):
            transport = "streamable-http"
        target = redact_target(Target(kind=TargetKind.HTTP, location=url), masker)
        return DiscoveredServer(
            kind="http", url=target.location, raw_url=url, transport=transport, **common
        )
    if isinstance(command, str) and command:
        raw_args = raw.get("args")
        args: list[Any] = raw_args if isinstance(raw_args, list) else []
        configured = tuple(str(a) for a in args)
        target = redact_target(
            Target(kind=TargetKind.STDIO, location=command, args=configured), masker
        )
        return DiscoveredServer(
            kind="stdio", command=target.location, args=target.args, raw_args=configured, **common
        )
    warnings.append(f"{where}: no command or url, skipped")
    return None


def _names(values: Mapping[Any, Any], where: str, masker: Masker) -> tuple[str, ...]:
    return tuple(masker.key(str(k), where, i) for i, k in enumerate(sorted(values, key=str)))


def _mapping(value: Any) -> dict[Any, Any]:
    return value if isinstance(value, dict) else {}


# --- Approved list -------------------------------------------------------------------------------


def _read_approved(path: Path, warnings: list[str]) -> list[dict[str, str]] | None:
    """Entries of the approved list, or ``None`` when there is no list.

    Format::

        servers:
          - name: github                                  # every given key must match
          - command: npx -y @modelcontextprotocol/server-filesystem
          - url: https://mcp.example.com/mcp
    """
    if not path.is_file():
        return None
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        warnings.append(f"{path}: cannot read the approved list ({type(exc).__name__})")
        return None
    entries = data.get("servers") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        warnings.append(f"{path}: expected a 'servers' list")
        return None
    approved = []
    for entry in entries:
        if (
            isinstance(entry, dict)
            and entry
            and all(k in ("name", "command", "url", "client") for k in entry)
        ):
            approved.append({str(k): str(v) for k, v in entry.items()})
        else:
            warnings.append(f"{path}: ignored entry {entry!r}; use name, command, url or client")
    return approved


def _matches(server: DiscoveredServer, entry: Mapping[str, str]) -> bool:
    """Whether every key of ``entry`` matches. A URL matches as configured, or as shown."""
    actual: dict[str, tuple[str | None, ...]] = {
        "name": (server.raw_name or server.name,),
        "client": (server.client,),
        "command": (server.command_line,) if server.kind == "stdio" else (),
        "url": (server.raw_url, server.url),
    }
    return all(value in actual[key] for key, value in entry.items())


# --- JSONC -----------------------------------------------------------------------------------


_STRING: Final = r'"(?:\\.|[^"\\])*"'
_JSONC_COMMENT = re.compile(_STRING + r"|//[^\n]*|/\*.*?\*/", re.DOTALL)
_JSONC_COMMA = re.compile(_STRING + r"|,(?=\s*[}\]])")


def strip_jsonc(text: str) -> str:
    """``text`` without ``//`` and ``/* */`` comments and trailing commas (VS Code settings),
    leaving strings untouched."""
    return _JSONC_COMMA.sub(_keep_strings, _JSONC_COMMENT.sub(_keep_strings, text))


def _keep_strings(match: re.Match[str]) -> str:
    """Keep a matched JSON string; drop a matched comment or trailing comma."""
    return match.group(0) if match.group(0).startswith('"') else ""
