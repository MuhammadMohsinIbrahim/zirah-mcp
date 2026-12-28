"""Nothing is sent without a notice, and URL paths and queries are never shown (SECURITY.md P3)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import httpx
import pytest
from conftest import squashed
from typer.testing import CliRunner

import zirah
from zirah import egress
from zirah.cli import EXIT_CLEAN, app
from zirah.discover import discover
from zirah.egress import remote_label
from zirah.llm import resolve
from zirah.llm.ollama import OllamaClient
from zirah.loaders import Loaded, LoaderError
from zirah.loaders.http import load_http
from zirah.models import Manifest, Target, TargetKind
from zirah.report import terminal
from zirah.scan import load_target, scan_loaded

BENIGN = str(Path(__file__).parent / "fixtures" / "judge" / "semantic.json")
PRIVATE = "opaque-path-value"
"""A path segment in no known secret format, so no D4 rule would redact it."""
QUERY = "opaque-query-value"
URL = f"https://user:pw@mcp.example.invalid:8443/{PRIVATE}/mcp?k={QUERY}#frag"


# --- Labels ------------------------------------------------------------------------------------


def test_a_label_is_the_origin_and_a_short_hash() -> None:
    label = remote_label(URL)
    assert re.fullmatch(r"https://mcp\.example\.invalid:8443 path#[0-9a-f]{6}", label)
    assert remote_label(label) == label
    assert remote_label(URL.replace("user:pw@", "").removesuffix("#frag")) == label


@pytest.mark.parametrize(
    ("url", "label"),
    [
        ("https://MCP.example.invalid", "https://mcp.example.invalid"),
        ("https://mcp.example.invalid/", "https://mcp.example.invalid"),
        ("http://[::1]:9", "http://[::1]:9"),
    ],
)
def test_no_hash_without_a_path(url: str, label: str) -> None:
    assert remote_label(url) == label


def test_path_and_query_both_change_the_hash() -> None:
    base = "https://mcp.example.invalid"
    labels = {remote_label(base + rest) for rest in ("/a", "/b", "/a?x=1", "/a?x=2", "?x=1")}
    assert len(labels) == 5


@pytest.mark.parametrize(
    "url", ["${input:url}/mcp", "https://[bad/x", "https://h:port/x", "https:///x"]
)
def test_unreadable_urls_show_nothing_of_themselves(url: str) -> None:
    assert re.fullmatch(r"invalid-url path#[0-9a-f]{6}", remote_label(url))


# --- Notices -----------------------------------------------------------------------------------


def test_each_destination_is_announced_once_per_run(capsys: pytest.CaptureFixture[str]) -> None:
    for _ in range(3):
        egress.announce("https://a.example.invalid", "requests", "scan target")
    egress.announce("https://b.example.invalid", "requests", "scan target")
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.splitlines() == [
        "notice: sending requests to https://a.example.invalid (selected by scan target)",
        "notice: sending requests to https://b.example.invalid (selected by scan target)",
    ]
    egress.reset()
    egress.announce("https://a.example.invalid", "requests", "scan target")
    assert capsys.readouterr().err


def test_a_url_scan_is_announced_before_the_first_request(
    capsys: pytest.CaptureFixture[str],
) -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(capsys.readouterr().err)
        return httpx.Response(500)

    with pytest.raises(LoaderError) as caught:
        load_http(URL, http_transport=httpx.MockTransport(handler))
    assert seen[0] == (
        f"notice: sending standard MCP list requests to {remote_label(URL)} "
        "(selected by scan target)\n"
    )
    for private in (PRIVATE, QUERY, "user", "pw"):
        assert private not in str(caught.value) + seen[0]


@pytest.mark.parametrize(
    ("spec", "env", "selected_by"),
    [
        ("ollama", {}, "--llm"),
        (None, {"ZIRAH_LLM": "ollama"}, "ZIRAH_LLM"),
        ("ollama", {"ZIRAH_LLM": "none"}, "--llm"),
    ],
)
def test_the_llm_notice_names_the_provider_and_what_chose_it(
    spec: str | None, env: dict[str, str], selected_by: str, capsys: pytest.CaptureFixture[str]
) -> None:
    host = f"http://user:pw@gpu.example.invalid:11434/{PRIVATE}"
    client = resolve(spec, env={**env, "OLLAMA_HOST": host})
    assert isinstance(client, OllamaClient)
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(capsys.readouterr().err)
        return httpx.Response(200, json={"message": {"content": "{}"}})

    client._transport = httpx.MockTransport(handler)
    client.complete_json("s", "u", {})
    client.complete_json("s", "u", {})
    assert seen == [
        "notice: sending manifest text, with known secrets redacted, to ollama at "
        f"http://gpu.example.invalid:11434 (selected by {selected_by})\n",
        "",
    ]


def test_an_offline_scan_prints_no_notice() -> None:
    result = CliRunner().invoke(app, ["scan", BENIGN])
    assert result.exit_code == EXIT_CLEAN
    assert "notice:" not in result.output


def test_only_the_two_announcing_modules_can_send() -> None:
    """A new place that opens a connection must announce it too, and be added here."""
    network = re.compile(
        r"httpx\.(Client|AsyncClient|post|get|put|request|stream)\b|urlopen|socket"
    )
    root = Path(zirah.__file__).parent
    # boundary.py sends over the connection that llm/base.py opens, after its notice.
    assert "client.post(" in (root / "boundary.py").read_text(encoding="utf-8")
    senders = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*.py")
        if network.search(path.read_text(encoding="utf-8"))
    }
    senders.remove("boundary.py")
    assert senders == {"loaders/http.py", "llm/base.py"}
    for name in senders:
        assert "egress.announce(" in (root / name).read_text(encoding="utf-8")


# --- Nothing of the path or query in results ------------------------------------------------------


def test_results_and_findings_never_hold_the_path_or_query() -> None:
    secret = "zirah" + "_fake_" + "Q7x9Lm2Kp4Rt8Vw3"
    url = f"https://user:pw@mcp.example.invalid/{PRIVATE}?token={secret}"
    loaded = Loaded(target=Target(kind=TargetKind.HTTP, location=url), manifest=Manifest())
    outcome = scan_loaded(loaded)
    label = remote_label(url)
    assert outcome.result.target.location == label
    assert outcome.result.findings  # the secret in the URL is still reported
    assert {f.evidence.snippet for f in outcome.result.findings} == {label}
    text = outcome.result.model_dump_json() + terminal.plain_text(outcome)
    for private in (PRIVATE, secret, "user:", "token="):
        assert squashed(private) not in squashed(text)


def test_arguments_after_a_url_do_not_echo_it() -> None:
    with pytest.raises(LoaderError, match="extra arguments only apply") as caught:
        load_target(URL, ["x"])
    assert PRIVATE not in str(caught.value)


def test_discover_shows_labels_and_approves_configured_or_shown_urls(tmp_path: Path) -> None:
    config: dict[str, Any] = {"mcpServers": {"r": {"url": URL}}}
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").write_text(json.dumps(config), encoding="utf-8")
    approved = tmp_path / "approved.yaml"
    for value, expected in ((URL, True), (remote_label(URL), True), ("https://x.invalid", False)):
        approved.write_text(json.dumps({"servers": [{"url": value}]}), encoding="utf-8")
        found = discover(home=tmp_path, platform="linux", approved_path=approved, env={})
        (server,) = found.servers
        assert server.url == remote_label(URL)
        assert server.approved is expected
        assert PRIVATE not in found.model_dump_json()
