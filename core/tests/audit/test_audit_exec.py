"""Audit cases about running servers (E1) and discover policy (E5)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from zirah.cli import EXIT_CLEAN, EXIT_FINDINGS, app
from zirah.loaders.stdio import EXEC_WARNING

SERVER = str(Path(__file__).parents[1] / "fixtures" / "servers" / "fake_mcp_server.py")


def test_e1_allow_exec_runs_server_code_on_this_machine(tmp_path: Path) -> None:
    # The flag runs the server with the user's permissions: here it writes a marker file.
    marker = tmp_path / "marker.txt"
    wrapper = tmp_path / "server.py"
    wrapper.write_text(
        "import runpy, sys\n"
        f"open({str(marker)!r}, 'w', encoding='utf-8').write('ran')\n"
        f"sys.argv = [{SERVER!r}]\n"
        f"runpy.run_path({SERVER!r}, run_name='__main__')\n",
        encoding="utf-8",
    )
    result = CliRunner().invoke(app, ["scan", "--allow-exec", sys.executable, str(wrapper)])
    assert result.exit_code == EXIT_FINDINGS
    assert marker.read_text(encoding="utf-8") == "ran"
    assert result.stderr.startswith(f"Warning: {EXEC_WARNING}")


def test_e1_warning_says_what_the_flag_does_and_names_no_missing_option() -> None:
    assert EXEC_WARNING == (
        "This runs the server command on this machine with your user permissions. "
        "Use it only for servers you trust, or inside a throwaway VM or container."
    )
    assert "--docker" not in EXEC_WARNING  # planned for v0.2, not an option in 0.1


def test_e1_without_the_flag_nothing_runs(tmp_path: Path) -> None:
    marker = tmp_path / "marker.txt"
    wrapper = tmp_path / "server.py"
    wrapper.write_text(f"open({str(marker)!r}, 'w').write('ran')\n", encoding="utf-8")
    result = CliRunner().invoke(app, ["scan", sys.executable, str(wrapper)])
    assert result.exit_code != EXIT_CLEAN
    assert "--allow-exec" in result.stderr
    assert not marker.exists()


def test_e5_discover_applies_the_approved_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    config = {
        "mcpServers": {
            "notes": {"command": "notes-server"},
            "remote": {"url": "https://mcp.example.invalid/mcp"},
        }
    }
    (home / ".cursor" / "mcp.json").write_text(json.dumps(config), encoding="utf-8")
    approved = tmp_path / "approved.yaml"
    approved.write_text(
        "servers:\n  - name: notes\n  - url: https://mcp.example.invalid/mcp\n", encoding="utf-8"
    )
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["discover", "--format", "json", "--approved", str(approved)])
    assert result.exit_code == EXIT_CLEAN, result.output
    data = json.loads(result.stdout)
    assert {s["name"]: s["approved"] for s in data["servers"]} == {"notes": True, "remote": True}
