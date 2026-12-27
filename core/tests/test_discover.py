"""D14 discover against fake homes built from fixture configs. Nothing real is read or run."""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
from conftest import flat, squashed
from rich.console import Console
from typer.testing import CliRunner

from zirah import discover as discover_mod
from zirah.cli import EXIT_CLEAN, EXIT_FINDINGS, app
from zirah.discover import Discovery, Platform, config_locations, discover, strip_jsonc
from zirah.egress import remote_label
from zirah.models import TargetKind
from zirah.report import discover as report
from zirah.report import session as session_report
from zirah.scan import scan_all

FIXTURES = Path(__file__).parent / "fixtures" / "discover"
SECRETS = [
    "ghp_ZirahFakeDesktopToken7f3a9c1e2b4d6",
    "zirah_fake_4f9c2e71b8d3a605",
    "zirah_fake_bearer_5e8a1c7d2f9b0346",
    "zirah_fake_weather_91c3",
]


def build_home(tmp_path: Path, platform: Platform) -> tuple[Path, Path, Path]:
    """A fake home and project with every fixture config where ``platform`` keeps it."""
    home, project, appdata = tmp_path / "home", tmp_path / "project", tmp_path / "roaming"
    by_client = {loc.path: loc for loc in config_locations(home, platform, project, appdata)}
    sources = {
        "claude-desktop": "claude_desktop_config.json",
        "claude-code-user": "claude.json",
        "cursor-user": "cursor_mcp.json",
        "vscode-mcp": "vscode_mcp.json",
        "vscode-settings": "vscode_settings.json",
        "windsurf": "windsurf_mcp_config.json",
        "claude-code-project": "project_mcp.json",
        "vscode-project": "workspace_vscode_mcp.json",
    }
    done: set[str] = set()
    for path, loc in by_client.items():
        key = {
            ("claude-desktop", "user"): "claude-desktop",
            ("claude-code", "user"): "claude-code-user",
            ("cursor", "user"): "cursor-user",
            ("windsurf", "user"): "windsurf",
            ("claude-code", "project"): "claude-code-project",
            ("vscode", "project"): "vscode-project",
        }.get((loc.client, loc.scope.split(":")[0]))
        if loc.client == "vscode" and loc.scope == "user":
            key = "vscode-settings" if path.name == "settings.json" else "vscode-mcp"
        if key is None or key in done:
            continue  # one file per client; the other places have their own tests below
        if loc.client == "claude-desktop" and (
            path.parent.name != "Claude" or "Packages" in path.parts
        ):
            continue  # the other Claude Desktop folders have their own tests below
        done.add(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(FIXTURES / sources[key], path)
    return home, project, appdata


def found(discovery: Discovery) -> list[tuple[str, str, str, str]]:
    return sorted((s.client, s.scope.split(":")[0], s.name, s.kind) for s in discovery.servers)


EXPECTED = [
    ("claude-code", "project", "db", "http"),
    ("claude-code", "project", "project-tools", "stdio"),
    ("claude-code", "user", "notes", "stdio"),
    ("claude-code", "user", "remote-docs", "http"),
    ("claude-desktop", "user", "filesystem", "stdio"),
    ("claude-desktop", "user", "github", "stdio"),
    ("cursor", "user", "linear", "http"),
    ("cursor", "user", "weather", "stdio"),
    ("vscode", "project", "ws-local", "stdio"),
    ("vscode", "user", "fetch", "stdio"),
    ("vscode", "user", "search", "http"),
    ("vscode", "user", "time", "stdio"),
    ("windsurf", "user", "remote", "http"),
    ("windsurf", "user", "sequential", "stdio"),
]


@pytest.mark.parametrize("platform", ["windows", "macos", "linux"])
def test_all_five_clients_parse_on_every_platform(tmp_path: Path, platform: Platform) -> None:
    home, project, appdata = build_home(tmp_path, platform)
    result = discover(home=home, cwd=project, platform=platform, appdata=appdata, env={})
    assert found(result) == EXPECTED
    assert len(result.configs_read) == 8
    assert result.warnings == (
        f"{home / '.cursor' / 'mcp.json'}: server 'broken': no command or url, skipped",
    )
    assert result.approved_list is None
    assert all(s.approved is None for s in result.servers)


def test_platform_paths() -> None:
    home, appdata = Path("/h"), Path("/r")
    paths = {
        str(loc.path).replace("\\", "/") for loc in config_locations(home, "windows", None, appdata)
    }
    assert "/r/Claude/claude_desktop_config.json" in paths
    assert "/r/Code/User/mcp.json" in paths
    mac = {str(loc.path).replace("\\", "/") for loc in config_locations(home, "macos")}
    assert "/h/Library/Application Support/Claude/claude_desktop_config.json" in mac
    linux = {str(loc.path).replace("\\", "/") for loc in config_locations(home, "linux")}
    assert "/h/.config/Code/User/settings.json" in linux
    assert "/h/.codeium/windsurf/mcp_config.json" in linux


def test_details_are_read(tmp_path: Path) -> None:
    home, project, _ = build_home(tmp_path, "linux")
    servers = {
        s.name: s for s in discover(home=home, cwd=project, platform="linux", env={}).servers
    }
    assert servers["time"].args == ("mcp-server-time", "--tz=UTC")  # from JSONC settings
    assert servers["db"].transport == "sse"
    assert servers["db"].scope == "project:/home/me/app"
    assert servers["remote-docs"].transport == "streamable-http"
    assert servers["remote-docs"].header_keys == ("Authorization",)
    assert servers["github"].env_keys == ("GITHUB_TOKEN",)
    assert servers["github"].env == {"GITHUB_TOKEN": SECRETS[0]}  # kept to run it, never shown
    assert servers["remote"].raw_url == "https://windsurf.example.invalid/mcp"
    assert servers["remote"].url == remote_label("https://windsurf.example.invalid/mcp")
    target = servers["notes"].target()
    assert (target.kind, target.location) == (TargetKind.STDIO, "python")
    assert servers["linear"].target().kind is TargetKind.HTTP


def test_secrets_never_reach_the_output(tmp_path: Path) -> None:
    home, project, _ = build_home(tmp_path, "linux")
    result = discover(home=home, cwd=project, platform="linux", env={})
    buffer = Console(record=True, width=200)
    buffer.print(report.render(result))
    outputs = [buffer.export_text(), report.render_json(result), repr(result)]
    for output in outputs:
        for secret in SECRETS:
            assert squashed(secret) not in squashed(output)
    data = json.loads(report.render_json(result))
    notes = next(s for s in data["servers"] if s["name"] == "notes")
    assert notes["args"][-1].startswith("<redacted:")
    assert "env" not in notes
    db = next(s for s in data["servers"] if s["name"] == "db")
    assert re.fullmatch(r"https?://[^/ ]+ path#[0-9a-f]{6}", db["url"])


def test_approved_list(tmp_path: Path) -> None:
    home, project, _ = build_home(tmp_path, "linux")
    approved = tmp_path / "approved.yaml"
    approved.write_text(
        "servers:\n"
        "  - name: filesystem\n"
        "  - client: vscode\n"
        "  - url: https://windsurf.example.invalid/mcp\n"
        "  - command: npx -y @example/sequential-thinking\n"
        "  - bogus: 1\n",
        encoding="utf-8",
    )
    result = discover(home=home, cwd=project, platform="linux", approved_path=approved, env={})
    status = {s.name: s.approved for s in result.servers}
    assert status["filesystem"] is True
    assert status["fetch"] is True  # every vscode server
    assert status["time"] is True
    assert status["remote"] is True
    assert status["sequential"] is True
    assert status["github"] is False
    assert status["notes"] is False
    assert result.approved_list == str(approved)
    assert any("ignored entry" in w for w in result.warnings)
    buffer = Console(record=True, width=200)
    buffer.print(report.render(result))
    text = buffer.export_text()
    assert "not on the approved list" in text
    assert "NO" in text


def test_approved_list_from_env_and_bad_lists(tmp_path: Path) -> None:
    home, _, _ = build_home(tmp_path, "linux")
    bad = tmp_path / "bad.yaml"
    bad.write_text("servers: nope\n", encoding="utf-8")
    result = discover(home=home, platform="linux", env={"ZIRAH_APPROVED": str(bad)})
    assert result.approved_list is None
    assert any("expected a 'servers' list" in w for w in result.warnings)
    bad.write_text("servers: [\n", encoding="utf-8")
    result = discover(home=home, platform="linux", env={"ZIRAH_APPROVED": str(bad)})
    assert any("cannot read the approved list" in w for w in result.warnings)


def test_bad_configs_are_warnings_not_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    (home / ".cursor" / "mcp.json").write_text("{not json", encoding="utf-8")
    (home / ".codeium" / "windsurf").mkdir(parents=True)
    (home / ".codeium" / "windsurf" / "mcp_config.json").write_text(
        json.dumps({"mcpServers": {"x": "not an object", "y": {"command": "a"}}}), encoding="utf-8"
    )
    (home / ".claude.json").write_text("[1, 2]", encoding="utf-8")
    (home / ".config" / "Claude").mkdir(parents=True)
    (home / ".config" / "Claude" / "claude_desktop_config.json").write_text(
        " " * 150 + "{}", encoding="utf-8"
    )
    monkeypatch.setattr(discover_mod, "MAX_CONFIG_BYTES", 100)
    result = discover(home=home, platform="linux", env={})
    assert [s.name for s in result.servers] == ["y"]
    joined = "\n".join(result.warnings)
    assert "not valid JSON" in joined
    assert "over 100" in joined
    assert "not an object, skipped" in joined


def test_strip_jsonc_keeps_strings() -> None:
    text = '{"a": "http://x//y", "b": "/* no */", /* c */ "d": [1,], // e\n}'
    assert json.loads(strip_jsonc(text)) == {"a": "http://x//y", "b": "/* no */", "d": [1]}


def test_names_cannot_inject_markup(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    (home / ".cursor" / "mcp.json").write_text(
        json.dumps({"mcpServers": {"[red]x[/]\u001b[2J": {"command": "a"}}}), encoding="utf-8"
    )
    buffer = Console(record=True, width=200)
    buffer.print(report.render(discover(home=home, platform="linux", env={})))
    text = buffer.export_text()
    assert "[red]x[/]\\u001b[2J" in text


# --- CLI: offline and read-only ------------------------------------------------------------------


def test_cli_discover_makes_no_network_calls_and_runs_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    platform = discover_mod.current_platform()
    home, project, appdata = build_home(tmp_path, platform)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setenv("APPDATA", str(appdata))
    monkeypatch.delenv("ZIRAH_APPROVED", raising=False)
    monkeypatch.chdir(project)

    def forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("discover must not touch the network or run anything")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(httpx.Client, "send", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)

    result = CliRunner().invoke(app, ["discover", "--format", "json"])
    assert result.exit_code == EXIT_CLEAN, result.output
    data = json.loads(result.stdout)
    assert len(data["servers"]) == len(EXPECTED)
    for secret in SECRETS:
        assert squashed(secret) not in squashed(result.stdout)

    approved = tmp_path / "approved.yaml"
    approved.write_text("servers:\n  - name: filesystem\n", encoding="utf-8")
    result = CliRunner().invoke(app, ["discover", "--approved", str(approved)])
    assert result.exit_code == EXIT_FINDINGS
    assert "13 servers not on the approved list" in flat(result.stdout)


def test_cli_discover_with_nothing_configured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["discover"])
    assert result.exit_code == EXIT_CLEAN
    assert "0 MCP servers in 0 config files" in flat(result.stdout)


def test_current_platform() -> None:
    expected = {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux")
    assert discover_mod.current_platform() == expected


@pytest.mark.parametrize(
    ("value", "expected"), [("win32", "windows"), ("darwin", "macos"), ("linux", "linux")]
)
def test_current_platform_for_each_system(
    monkeypatch: pytest.MonkeyPatch, value: str, expected: Platform
) -> None:
    monkeypatch.setattr(sys, "platform", value)
    assert discover_mod.current_platform() == expected


def test_windows_reads_claude_desktop_from_appdata(tmp_path: Path) -> None:
    roaming = tmp_path / "roaming"
    (roaming / "Claude").mkdir(parents=True)
    config = {"mcpServers": {"notes": {"command": "notes-server"}}}
    (roaming / "Claude" / "claude_desktop_config.json").write_text(
        json.dumps(config), encoding="utf-8"
    )
    result = discover(home=tmp_path / "home", platform="windows", env={"APPDATA": str(roaming)})
    assert [(s.client, s.name) for s in result.servers] == [("claude-desktop", "notes")]


def test_unreadable_config_is_a_warning(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    (home / ".cursor" / "mcp.json").write_bytes(b'{"mcpServers": {"\xff\xfe": {}}}')
    result = discover(home=home, platform="linux", env={})
    assert result.servers == ()
    assert any("cannot read (UnicodeDecodeError)" in w for w in result.warnings)


# --- Claude Desktop folders, and what was not found --------------------------------------------

FAMILY = "Claude_pzs8sxrjxfjjc"


def put_config(folder: Path, *names: str) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    servers = {name: {"command": f"{name}-server"} for name in names}
    (folder / "claude_desktop_config.json").write_text(
        json.dumps({"mcpServers": servers}), encoding="utf-8"
    )


def names(discovery: Discovery) -> list[str]:
    return [s.name for s in discovery.servers if s.client == "claude-desktop"]


@pytest.mark.parametrize(
    "folder",
    [
        f"Local/Claude-Data/{FAMILY.lower()}",
        "Local/Claude-Data/anthropicpbc.claude_fnn82j28hfe8t",
        "Local/Claude-Data",
        f"Local/Packages/{FAMILY}/LocalCache/Roaming/Claude",
        "Local/Packages/AnthropicPBC.Claude_fnn82j28hfe8t/LocalCache/Roaming/Claude",
        "Roaming/Claude",
        "Local/Claude-3p",
        "Roaming/Claude-3p",
        "Local/Packages/Anthropic.ClaudeDesktop_h6f0761/LocalCache/Roaming/Claude",
        f"Local/Packages/{FAMILY}/LocalCache/Local/Claude-3p",
        f"Local/Packages/{FAMILY}/LocalCache/Roaming/Claude-3p",
    ],
)
@pytest.mark.parametrize("from_env", [True, False])
def test_windows_claude_desktop_folders(tmp_path: Path, folder: str, from_env: bool) -> None:
    data = tmp_path / "AppData"
    put_config(data / folder, "notes")
    env = {"APPDATA": str(data / "Roaming"), "LOCALAPPDATA": str(data / "Local")}
    result = discover(home=tmp_path, platform="windows", env=env if from_env else {})
    assert names(result) == ["notes"]
    assert result.warnings == ()
    (server,) = result.servers
    package = next((p for p in Path(folder).parts if "_" in p), "standard")
    assert server.install == package
    assert server.config_path == str(data / folder / "claude_desktop_config.json")
    text = shown(result)
    assert f"Claude Desktop ({'Windows package ' if '_' in package else ''}{package}" in text
    assert squashed(server.config_path) in squashed(text)
    assert result.not_found == ("claude-code", "cursor", "vscode", "windsurf")


@pytest.mark.parametrize(
    "package", ["ClaudeTools_abc", "Other.Claude_abc", "NotClaude_abc", "Claude"]
)
def test_other_windows_packages_are_not_read(tmp_path: Path, package: str) -> None:
    put_config(tmp_path / f"AppData/Local/Packages/{package}/LocalCache/Roaming/Claude", "x")
    assert discover(home=tmp_path, platform="windows", env={}).servers == ()


@pytest.mark.parametrize(
    ("platform", "folder"),
    [("macos", "Library/Application Support/Claude-3p"), ("linux", ".config/Claude-3p")],
)
def test_claude_3p_folder_elsewhere(tmp_path: Path, platform: Platform, folder: str) -> None:
    put_config(tmp_path / folder, "notes")
    assert names(discover(home=tmp_path, platform=platform, env={})) == ["notes"]


@pytest.mark.parametrize("platform", ["windows", "macos", "linux"])
def test_claude_data_folder_from_the_environment(tmp_path: Path, platform: Platform) -> None:
    put_config(tmp_path / "moved", "notes")
    env = {"CLAUDE_USER_DATA_DIR": str(tmp_path / "moved")}
    assert names(discover(home=tmp_path / "home", platform=platform, env=env)) == ["notes"]


def shown(discovery: Discovery) -> str:
    console = Console(width=100, record=True)
    console.print(report.render(discovery))
    return flat(console.export_text())


def two_files(tmp_path: Path) -> tuple[Path, Path]:
    package = tmp_path / f"AppData/Local/Packages/{FAMILY}/LocalCache/Roaming/Claude"
    return package, tmp_path / "AppData/Roaming/Claude"


def test_two_claude_configs_with_the_same_servers(tmp_path: Path) -> None:
    package, standard = two_files(tmp_path)
    put_config(package, "notes")
    put_config(standard, "notes")
    result = discover(home=tmp_path, platform="windows", env={})
    assert [(s.name, s.install) for s in result.servers] == [
        ("notes", FAMILY),
        ("notes", "standard"),
    ]
    assert result.warnings == ()


def test_two_claude_configs_with_different_servers(tmp_path: Path) -> None:
    package, standard = two_files(tmp_path)
    put_config(package, "shared", "current")
    put_config(standard, "shared", "leftover")
    result = discover(home=tmp_path, platform="windows", env={})
    assert names(result) == ["shared", "current", "shared", "leftover"]
    (warning,) = result.warnings
    assert "may use any one of them, depending on its version and install" in warning
    assert f"{package / 'claude_desktop_config.json'}: shared, current" in warning
    assert f"{standard / 'claude_desktop_config.json'}: shared, leftover" in warning
    assert warning.endswith("Not the same in every file: current, leftover")

    run = session_report.plain_text(scan_all(result.servers), width=200)
    assert f"Windows package {FAMILY}" in run
    assert "standard install" in run


def test_same_name_with_other_settings_is_a_difference(tmp_path: Path) -> None:
    package, standard = two_files(tmp_path)
    put_config(package, "notes")
    put_config(standard)
    config = {"mcpServers": {"notes": {"command": "notes-server", "env": {"KEY": SECRETS[1]}}}}
    (standard / "claude_desktop_config.json").write_text(json.dumps(config), encoding="utf-8")
    (warning,) = discover(home=tmp_path, platform="windows", env={}).warnings
    assert warning.endswith("Not the same in every file: notes")
    assert SECRETS[1] not in warning


@pytest.mark.parametrize("content", ["", " \n", "null", '{"preferences": {"theme": "dark"}}'])
def test_file_without_servers_is_reported_as_found(tmp_path: Path, content: str) -> None:
    package, standard = two_files(tmp_path)
    put_config(package)
    (package / "claude_desktop_config.json").write_text(content, encoding="utf-8")
    result = discover(home=tmp_path, platform="windows", env={})
    assert [(f.install, f.status) for f in result.files] == [(FAMILY, "no-servers")]
    assert result.warnings == ()
    assert "claude-desktop" not in result.not_found
    text = shown(result)
    assert f"File found, no servers: Claude Desktop (Windows package {FAMILY})" in text

    # The case from the reports: servers added to the file that the app does not read.
    put_config(standard, "notes")
    (warning,) = discover(home=tmp_path, platform="windows", env={}).warnings
    assert "claude_desktop_config.json: none; " in warning


def test_two_claude_packages_are_both_read(tmp_path: Path) -> None:
    for package, name in ((FAMILY, "one"), ("Anthropic.ClaudeDesktop_h6f0761", "two")):
        put_config(tmp_path / f"AppData/Local/Packages/{package}/LocalCache/Roaming/Claude", name)
    result = discover(home=tmp_path, platform="windows", env={})
    assert sorted(names(result)) == ["one", "two"]
    assert "Not the same in every file" in result.warnings[0]


@pytest.mark.parametrize("platform", ["windows", "macos", "linux"])
def test_nothing_found_lists_every_path_and_creates_nothing(
    tmp_path: Path, platform: Platform
) -> None:
    result = discover(home=tmp_path, platform=platform, env={})
    assert list(tmp_path.iterdir()) == []
    assert result.files == ()
    text = squashed(shown(result))
    locations = config_locations(tmp_path, platform)
    assert result.paths_checked == tuple(str(loc.path) for loc in locations)
    assert all(squashed(path) in text for path in result.paths_checked)
    assert any("Claude_*" in path for path in result.paths_checked) == (platform == "windows")
    assert squashed("(.dxt, .mcpb) are not in the config file and are not checked yet") in text


def test_config_files_are_not_changed(tmp_path: Path) -> None:
    package, _ = two_files(tmp_path)
    put_config(package, "notes")
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    discover(home=tmp_path, platform="windows", env={})
    assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == before
    assert not (tmp_path / "AppData/Roaming").exists()


def test_one_file_under_two_paths_is_read_once(tmp_path: Path) -> None:
    put_config(tmp_path / "AppData/Roaming/Claude", "notes")
    env = {"CLAUDE_USER_DATA_DIR": str(tmp_path / "AppData/Local/../Roaming/Claude")}
    (tmp_path / "AppData/Local").mkdir()
    result = discover(home=tmp_path, platform="windows", env=env)
    assert names(result) == ["notes"]
    assert len(result.configs_read) == 1


def test_folder_that_cannot_be_listed_is_a_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    put_config(tmp_path / "AppData/Roaming/Claude", "notes")

    def denied(folder: Any) -> Any:
        raise PermissionError(folder)

    monkeypatch.setattr(os, "scandir", denied)
    result = discover(home=tmp_path, platform="windows", env={})
    assert names(result) == ["notes"]  # the other places are still read
    assert [w.rpartition(": ")[2] for w in result.warnings] == [
        "cannot list (PermissionError)"
    ] * 3  # Packages, Claude-Data and VS Code profiles


def test_config_that_cannot_be_checked_is_a_warning_not_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = Path.is_file

    def denied(self: Path) -> bool:
        if self.parent.name == ".cursor":
            raise PermissionError(self)
        return real(self)

    monkeypatch.setattr(Path, "is_file", denied)
    result = discover(home=tmp_path, platform="linux", env={})
    assert "cursor" not in result.not_found
    assert len(result.warnings) == 1
    assert "cannot read" in result.warnings[0]


@pytest.mark.parametrize("args", [["discover"], ["scan", "--all"]])
def test_cli_says_what_was_not_found_or_not_read(
    args: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").write_text("{broken", encoding="utf-8")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "."))
    (tmp_path / "project").mkdir()
    monkeypatch.chdir(tmp_path / "project")
    out = flat(CliRunner().invoke(app, args).output)
    assert "No config file found for: Claude Desktop, Claude Code, VS Code, Devin Desktop " in out
    assert "(formerly Windsurf). If you use one of these" in out
    assert "place Zirah does not check" in out
    assert "not valid JSON" in out


def test_no_note_when_every_client_was_found(tmp_path: Path) -> None:
    home, project, appdata = build_home(tmp_path, "linux")
    result = discover(home=home, cwd=project, platform="linux", appdata=appdata, env={})
    assert result.not_found == ()
    assert "No config file found" not in shown(result)
    assert "Paths checked" not in shown(result)


# --- Other places the supported clients use ------------------------------------------------------


def put_servers(path: Path, name: str, key: str = "mcpServers") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data: dict[str, Any] = {key: {name: {"command": f"{name}-server"}}}
    if path.name == "settings.json":
        data = {"mcp": data}
    path.write_text(json.dumps(data), encoding="utf-8")


def only_server(discovery: Discovery) -> tuple[str, str, str]:
    (server,) = discovery.servers
    assert discovery.warnings == ()
    return server.client, server.scope, server.config_path


@pytest.mark.parametrize("platform", ["windows", "macos", "linux"])
@pytest.mark.parametrize("name", [".claude.json", ".config.json"])
def test_claude_code_config_folder_from_the_environment(
    tmp_path: Path, platform: Platform, name: str
) -> None:
    put_servers(tmp_path / "moved" / name, "notes")
    env = {"CLAUDE_CONFIG_DIR": str(tmp_path / "moved")}
    result = discover(home=tmp_path / "home", platform=platform, env=env)
    assert only_server(result) == ("claude-code", "user", str(tmp_path / "moved" / name))


def test_moved_claude_code_config_does_not_hide_the_one_at_home(tmp_path: Path) -> None:
    put_servers(tmp_path / "moved/.claude.json", "new")
    put_servers(tmp_path / "home/.claude.json", "old")
    put_servers(tmp_path / "home/.claude/.config.json", "older")
    env = {"CLAUDE_CONFIG_DIR": str(tmp_path / "moved")}
    result = discover(home=tmp_path / "home", platform="linux", env=env)
    assert [s.name for s in result.servers] == ["new", "old", "older"]


def test_managed_claude_code_servers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "ClaudeCode/managed-mcp.json"
    put_servers(path, "company")
    monkeypatch.setitem(discover_mod.MANAGED_MCP, "windows", path)
    result = discover(home=tmp_path / "home", platform="windows", env={})
    assert only_server(result) == ("claude-code", "managed", str(path))
    assert "managed" in shown(result)


@pytest.mark.parametrize(
    ("platform", "user"),
    [
        ("windows", "AppData/Roaming/Code/User"),
        ("macos", "Library/Application Support/Code/User"),
        ("linux", ".config/Code/User"),
    ],
)
@pytest.mark.parametrize(("name", "key"), [("mcp.json", "servers"), ("settings.json", "servers")])
def test_vscode_profiles(
    tmp_path: Path, platform: Platform, user: str, name: str, key: str
) -> None:
    path = tmp_path / user / "profiles" / "-1a2b3c" / name
    put_servers(path, "notes", key)
    result = discover(home=tmp_path, platform=platform, env={})
    assert only_server(result) == ("vscode", "profile:-1a2b3c", str(path))


def test_every_vscode_profile_is_read(tmp_path: Path) -> None:
    user = tmp_path / ".config/Code/User"
    put_servers(user / "mcp.json", "main", "servers")
    for profile in ("one", "two"):
        put_servers(user / "profiles" / profile / "mcp.json", profile, "servers")
    result = discover(home=tmp_path, platform="linux", env={})
    assert [s.name for s in result.servers] == ["main", "one", "two"]


@pytest.mark.parametrize(
    ("platform", "path"),
    [
        ("windows", "AppData/Roaming/devin"),
        ("windows", ".config/devin"),
        ("macos", ".config/devin"),
        ("linux", ".config/devin"),
        ("linux", ".codeium/windsurf"),
        ("linux", ".codeium/windsurf-next"),
        ("windows", ".codeium/windsurf"),
    ],
)
def test_devin_desktop_folders(tmp_path: Path, platform: Platform, path: str) -> None:
    file = tmp_path / path / "mcp_config.json"
    put_servers(file, "notes")
    result = discover(home=tmp_path, platform=platform, env={})
    assert only_server(result) == ("windsurf", "user", str(file))
    assert "Devin Desktop (formerly Windsurf)" in shown(result)


def test_devin_desktop_folder_from_xdg_config_home(tmp_path: Path) -> None:
    put_servers(tmp_path / "xdg/devin/mcp_config.json", "notes")
    env = {"XDG_CONFIG_HOME": str(tmp_path / "xdg")}
    result = discover(home=tmp_path / "home", platform="linux", env=env)
    assert only_server(result)[0] == "windsurf"


@pytest.mark.parametrize("name", ["mcp_config.json", "mcp_config.local.json"])
def test_devin_desktop_project_files(tmp_path: Path, name: str) -> None:
    project = tmp_path / "project"
    put_servers(project / ".devin" / name, "notes")
    result = discover(home=tmp_path / "home", cwd=project, platform="linux", env={})
    assert only_server(result)[:2] == ("windsurf", f"project:{project}")


def test_renamed_clients_show_both_names(tmp_path: Path) -> None:
    put_servers(tmp_path / ".cursor/mcp.json", "notes")
    result = discover(home=tmp_path, platform="linux", env={})
    assert result.servers[0].client == "cursor"  # the id in JSON and approved lists stays
    assert "Grok Build (formerly Cursor)" in shown(result)


def test_managed_paths_are_the_documented_ones() -> None:
    source = Path(discover_mod.__file__).read_text(encoding="utf-8")
    for path in (
        "C:/Program Files/ClaudeCode/managed-mcp.json",
        "/Library/Application Support/ClaudeCode/managed-mcp.json",
        "/etc/claude-code/managed-mcp.json",
    ):
        assert f'Path("{path}")' in source


@pytest.mark.parametrize("width", [60, 80, 100])
def test_scan_all_never_breaks_a_client_name(tmp_path: Path, width: int) -> None:
    family = "AnthropicPBC.Claude_fnn82j28hfe8t"  # the longest known package name
    package = tmp_path / "AppData/Local/Packages" / family / "LocalCache/Roaming/Claude"
    put_servers(package / "claude_desktop_config.json", "files")
    put_servers(tmp_path / ".cursor/mcp.json", "linear")
    put_servers(tmp_path / "AppData/Roaming/devin/mcp_config.json", "weather")
    result = discover(home=tmp_path, platform="windows", env={})
    run = session_report.plain_text(scan_all(result.servers), width=width)
    lines = [line.strip() for line in run.splitlines()]
    assert "Grok Build (formerly Cursor)" in lines
    assert "Devin Desktop (formerly Windsurf)" in lines
    assert f"Claude Desktop (Windows package {family})" in " ".join(lines)
    for server in ("files", "linear", "weather"):
        assert any(server in line and "skipped" in line for line in lines)


def test_scan_all_shows_each_client_once(tmp_path: Path) -> None:
    """User files are read before project files, so one client's servers are not in a row."""
    home, project = tmp_path / "home", tmp_path / "project"
    put_servers(home / ".claude.json", "code-user")
    put_servers(home / ".cursor/mcp.json", "grok-user")
    put_servers(home / ".config/devin/mcp_config.json", "devin-user")
    put_servers(project / ".mcp.json", "code-project")
    put_servers(project / ".cursor/mcp.json", "grok-project")
    result = discover(home=home, cwd=project, platform="linux", env={})
    order = ["claude-code", "cursor", "windsurf", "claude-code", "cursor"]
    assert [s.client for s in result.servers] == order

    run = scan_all(result.servers)
    assert [e.server.client for e in run.entries] == order  # JSON keeps the order of the files
    text = session_report.plain_text(run)
    shown_order = [
        "Claude Code",
        "code-user",
        "code-project",
        "Grok Build (formerly Cursor)",
        "grok-user",
        "grok-project",
        "Devin Desktop (formerly Windsurf)",
        "devin-user",
    ]
    lines = [line.strip("│ ").split("  ")[0].split(" │")[0] for line in text.splitlines()]
    assert [line for line in lines if line in shown_order] == shown_order
