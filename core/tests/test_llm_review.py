"""An LLM review that did not finish never looks like a full one, and its time limit can be set."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from conftest import flat, unstyled
from test_llm_redaction import judge_with_broken_masking
from typer.testing import CliRunner

from zirah import judge as judge_module
from zirah.analyzers.base import ScanContext
from zirah.analyzers.d1_tool_poisoning import ToolPoisoning
from zirah.analyzers.llm_judge import PromptInjectionJudge, ToolPoisoningJudge, ToolShadowingJudge
from zirah.cli import EXIT_CLEAN, EXIT_ERROR, app
from zirah.discover import DiscoveredServer
from zirah.llm import LlmError, resolve
from zirah.llm.ollama import OllamaClient
from zirah.loaders import load_static
from zirah.models import Engine, Finding, LlmReason, LlmStatus, Manifest, ScanResult
from zirah.report import json as json_report
from zirah.report import markdown, sarif, session, terminal
from zirah.report.common import LLM_INCOMPLETE, LLM_REASON, llm_incomplete_text
from zirah.scan import Scan, ScanError, SessionEntry, SessionScan, scan, scan_loaded

SEMANTIC = Path(__file__).parent / "fixtures" / "judge" / "semantic.json"
LEAK = "gh" + "p_" + "Zf7a9c1e2b4d6" * 3
Handler = Callable[[httpx.Request], httpx.Response]


def reply(text: str) -> httpx.Response:
    return httpx.Response(200, json={"message": {"content": text}})


def raising(error: Exception) -> Handler:
    def handler(_: httpx.Request) -> httpx.Response:
        raise error

    return handler


FAILURES: dict[LlmReason, Handler] = {
    LlmReason.TIMEOUT: raising(httpx.ReadTimeout(LEAK)),
    LlmReason.CONNECTION: raising(httpx.ConnectError(LEAK)),
    LlmReason.HTTP_ERROR: lambda _: httpx.Response(500, text=LEAK),
    LlmReason.INVALID_REPLY: lambda _: reply(LEAK),
}


def judged(handler: Handler) -> Scan:
    return scan(str(SEMANTIC), llm=OllamaClient(transport=httpx.MockTransport(handler)))


def outputs(outcome: Scan) -> dict[str, str]:
    server = DiscoveredServer(
        client="cursor", scope="user", config_path="x", name="s", kind="stdio", command="x"
    )
    run = SessionScan((SessionEntry(server, "scanned", scan=outcome),))
    return {
        "terminal": terminal.plain_text(outcome),
        "markdown": markdown.render(outcome),
        "sarif": sarif.render(outcome),
        "session": session.plain_text(run),
        "json": json_report.render(outcome),
    }


def check_incomplete(outcome: Scan, reason: LlmReason) -> None:
    result = outcome.result
    assert result.llm is not None
    assert (result.llm.status, result.llm.reason) == (LlmStatus.INCOMPLETE, reason)
    assert result.engines_used == (Engine.STATIC,)
    assert not outcome.complete
    assert ScanResult.model_validate_json(result.model_dump_json()) == result
    shown = outputs(outcome)
    for name in ("terminal", "markdown", "sarif", "session"):
        assert LLM_INCOMPLETE in flat(shown[name]), name
    for name in ("terminal", "markdown", "sarif"):
        assert LLM_REASON[reason] in flat(shown[name]), name
    data = json.loads(shown["json"])["llm"]
    assert (data["status"], data["reason"]) == ("incomplete", reason.value)
    assert all(LEAK not in text for text in shown.values())


@pytest.mark.parametrize("reason", list(FAILURES))
def test_a_failed_review_is_shown_in_every_output(reason: LlmReason) -> None:
    check_incomplete(judged(FAILURES[reason]), reason)


def test_a_rate_limit_is_an_http_error() -> None:
    check_incomplete(judged(lambda _: httpx.Response(429)), LlmReason.HTTP_ERROR)


@pytest.mark.parametrize("where", ["zirah.scan.Judge", "zirah.boundary.request"])
def test_failed_redaction_is_recorded_and_sends_nothing(
    where: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def broken(*args: Any) -> Any:
        raise RuntimeError(LEAK)

    in_judge = where == "zirah.scan.Judge"
    monkeypatch.setattr(where, judge_with_broken_masking if in_judge else broken)
    sent: list[httpx.Request] = []
    outcome = judged(lambda request: sent.append(request) or reply("{}"))  # type: ignore[func-returns-value]
    check_incomplete(outcome, LlmReason.REDACTION_FAILED)
    assert sent == []
    assert "notice:" not in capsys.readouterr().err


def test_an_error_in_the_judge_itself_is_an_internal_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(*args: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(judge_module, "_batches", broken)
    check_incomplete(judged(lambda _: reply("{}")), LlmReason.INTERNAL_ERROR)


def test_a_finished_review_is_complete() -> None:
    outcome = judged(lambda _: reply('{"findings": []}'))
    assert outcome.complete
    assert outcome.result.llm is not None
    assert outcome.result.llm.status is LlmStatus.COMPLETE
    assert outcome.result.engines_used == (Engine.STATIC, Engine.LLM)
    assert llm_incomplete_text(outcome.result) is None
    shown = outputs(outcome)
    assert all(LLM_INCOMPLETE not in text for text in shown.values())
    properties = json.loads(shown["sarif"])["runs"][0]["properties"]
    assert properties["llm"]["status"] == "complete"


class BrokenJudge(PromptInjectionJudge):
    def analyze(self, manifest: Manifest, ctx: ScanContext) -> list[Finding]:
        raise RuntimeError("boom")


def test_part_of_a_review_is_not_reported() -> None:
    verdict = {
        "field": 0,
        "category": "hidden_instructions",
        "confidence": "high",
        "evidence": "",
        "reason": "r",
    }
    text = json.dumps({"findings": [verdict]})
    client = OllamaClient(transport=httpx.MockTransport(lambda _: reply(text)))
    loaded = load_static(SEMANTIC)
    full = scan_loaded(loaded, llm=client, analyzers=[ToolPoisoning, ToolPoisoningJudge])
    assert any(f.engine is Engine.LLM for f in full.result.findings)
    part = scan_loaded(
        loaded, llm=client, analyzers=[ToolPoisoning, ToolPoisoningJudge, BrokenJudge]
    )
    assert part.result.findings == ()
    check_incomplete(part, LlmReason.INTERNAL_ERROR)


def test_a_failed_review_with_no_other_analyzer_is_an_error() -> None:
    client = OllamaClient(transport=httpx.MockTransport(FAILURES[LlmReason.TIMEOUT]))
    with pytest.raises(ScanError, match="LLM review did not finish"):
        scan_loaded(load_static(SEMANTIC), llm=client, analyzers=[ToolShadowingJudge])


def test_cli_exits_2_and_says_so_when_writing_a_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = OllamaClient(transport=httpx.MockTransport(FAILURES[LlmReason.TIMEOUT]))
    monkeypatch.setattr("zirah.cli.resolve", lambda spec, timeout: client)
    target = tmp_path / "report.json"
    result = CliRunner().invoke(
        app, ["scan", str(SEMANTIC), "--llm", "ollama", "-f", "json", "-o", str(target)]
    )
    assert result.exit_code == EXIT_ERROR
    assert LLM_INCOMPLETE in result.stderr


# --- Time limit ----------------------------------------------------------------------------------

KEYS = {"OPENAI_API_KEY": "zirah" + "_fake_key", "ANTHROPIC_API_KEY": "zirah" + "_fake_key"}


def limit(spec: str, flag: int | None = None, **env: str) -> float:
    client = resolve(spec, env={**KEYS, **env}, timeout=flag)
    assert client is not None
    return client.timeout


def test_default_limits() -> None:
    assert (limit("ollama"), limit("openai"), limit("anthropic")) == (300, 60, 60)


@pytest.mark.parametrize("spec", ["ollama", "openai", "anthropic"])
def test_flag_wins_over_variable_over_default(spec: str) -> None:
    assert limit(spec, ZIRAH_LLM_TIMEOUT="90") == 90
    assert limit(spec, 1800, ZIRAH_LLM_TIMEOUT="90") == 1800
    assert limit(spec, 1, ZIRAH_LLM_TIMEOUT="bad") == 1
    assert limit(spec, ZIRAH_LLM_TIMEOUT="") == limit(spec)


@pytest.mark.parametrize("value", ["0", "1801", "-5", "1.5", "nan", "soon"])
def test_a_bad_variable_is_named_in_the_error(value: str) -> None:
    with pytest.raises(LlmError, match=r"ZIRAH_LLM_TIMEOUT must be a whole number .* 1 to 1800"):
        limit("ollama", ZIRAH_LLM_TIMEOUT=value)


def test_a_bad_flag_is_named_in_the_error() -> None:
    with pytest.raises(LlmError, match="--llm-timeout must be"):
        limit("ollama", 0)


@pytest.mark.parametrize("value", ["0", "1801", "soon"])
def test_cli_rejects_a_bad_flag(value: str) -> None:
    result = CliRunner().invoke(app, ["scan", str(SEMANTIC), "--llm-timeout", value])
    assert result.exit_code == EXIT_ERROR
    assert "--llm-timeout" in unstyled(result.stderr)


def test_cli_rejects_a_bad_variable_only_when_an_llm_is_used(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ZIRAH_LLM_TIMEOUT", "soon")
    assert CliRunner().invoke(app, ["scan", str(SEMANTIC)]).exit_code == EXIT_CLEAN
    result = CliRunner().invoke(app, ["scan", str(SEMANTIC), "--llm", "ollama"])
    assert result.exit_code == EXIT_ERROR
    assert "ZIRAH_LLM_TIMEOUT must be" in result.stderr


def test_the_limit_reaches_the_request() -> None:
    seen: list[Any] = []

    def slow(request: httpx.Request) -> httpx.Response:
        seen.append(request.extensions["timeout"]["read"])
        raise httpx.ReadTimeout("slow", request=request)

    client = resolve("ollama", env={}, timeout=7)
    assert client is not None
    client._transport = httpx.MockTransport(slow)
    outcome = scan(str(SEMANTIC), llm=client)
    check_incomplete(outcome, LlmReason.TIMEOUT)
    assert seen == [7.0]
    assert "no response within 7 s" in outcome.failures[0].error


def test_only_one_request_runs_at_a_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(judge_module, "BATCH_FIELDS", 1)  # one request per field
    guard = threading.Lock()
    running = most = calls = 0

    def handler(_: httpx.Request) -> httpx.Response:
        nonlocal running, most, calls
        with guard:
            running += 1
            calls += 1
            most = max(most, running)
        time.sleep(0.02)
        with guard:
            running -= 1
        return reply('{"findings": []}')

    assert judged(handler).complete
    assert calls > 1
    assert most == 1
