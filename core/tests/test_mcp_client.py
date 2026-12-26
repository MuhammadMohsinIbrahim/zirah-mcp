"""Protocol negotiation and limits of the in-house MCP client, over a scripted transport."""

from __future__ import annotations

from typing import Any

import pytest
from fake_mcp import MODERN, FakeMcp, Script, Scripted

from zirah.loaders import LoaderError
from zirah.loaders.mcp_client import (
    CLIENT_INFO,
    METHOD_HEADER,
    PROTOCOL_VERSION_HEADER,
    PROTOCOL_VERSION_META,
    fetch_manifest,
)


def ok(result: dict[str, Any]) -> dict[str, Any]:
    return {"result": result}


def error(code: int, data: Any = None) -> dict[str, Any]:
    return {"error": {"code": code, "message": "no", "data": data}}


def legacy(protocol: str = "2025-06-18") -> Script:
    return FakeMcp({"tools": [{"name": "t", "inputSchema": {}}]}, "legacy", protocol=protocol).reply


modern: Script = FakeMcp({"prompts": [{"name": "p"}]}, "modern", "2", MODERN).reply


def test_modern_server_gets_meta_and_method_headers() -> None:
    transport = Scripted(modern)
    data = fetch_manifest(transport)
    assert data == {"serverInfo": {"name": "modern", "version": "2"}, "prompts": [{"name": "p"}]}
    methods = [m for m, _, _ in transport.sent]
    assert methods == ["server/discover", "prompts/list"]
    _, params, headers = transport.sent[1]
    assert params["_meta"][PROTOCOL_VERSION_META] == MODERN
    assert headers == {PROTOCOL_VERSION_HEADER: MODERN, METHOD_HEADER: "prompts/list"}


def test_legacy_server_gets_initialize_then_initialized() -> None:
    transport = Scripted(legacy())
    data = fetch_manifest(transport)
    assert data["serverInfo"] == {"name": "legacy", "version": "1"}
    assert [m for m, _, _ in transport.sent] == [
        "server/discover",
        "initialize",
        "notifications/initialized",
        "tools/list",
    ]
    init_params = transport.sent[1][1]
    assert init_params["clientInfo"] == CLIENT_INFO
    assert transport.sent[3][2] == {PROTOCOL_VERSION_HEADER: "2025-06-18"}


def test_2025_03_26_sends_no_version_header() -> None:
    transport = Scripted(legacy("2025-03-26"))
    fetch_manifest(transport)
    assert transport.sent[3][2] == {}


def test_unsupported_version_error_naming_a_mutual_modern_version_is_retried() -> None:
    calls = []

    def handle(method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "server/discover":
            calls.append(params["_meta"][PROTOCOL_VERSION_META])
            if len(calls) == 1:
                return error(-32022, {"supported": [MODERN, "2099-01-01"]})
        return modern(method, params)

    assert fetch_manifest(Scripted(handle))["serverInfo"]["name"] == "modern"
    assert calls == [MODERN, MODERN]


def test_modern_only_server_with_no_shared_version_fails_clearly() -> None:
    def handle(method: str, params: dict[str, Any]) -> dict[str, Any]:
        return error(-32022, {"supported": ["2099-01-01"]})

    with pytest.raises(LoaderError, match=r"unsupported MCP protocol version \(2099-01-01\)"):
        fetch_manifest(Scripted(handle))


def test_probe_timeout_falls_back_to_initialize() -> None:
    def handle(method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "server/discover":
            raise TimeoutError
        return legacy()(method, params)

    assert fetch_manifest(Scripted(handle))["serverInfo"]["name"] == "legacy"


def test_discover_answer_without_a_modern_version_falls_back() -> None:
    def handle(method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "server/discover":
            return ok({"supportedVersions": ["2025-11-25"], "capabilities": {}})
        return legacy()(method, params)

    assert fetch_manifest(Scripted(handle))["serverInfo"]["name"] == "legacy"


def test_2024_11_05_is_supported_and_sends_no_version_header() -> None:
    transport = Scripted(legacy("2024-11-05"))
    assert fetch_manifest(transport)["serverInfo"]["name"] == "legacy"
    assert [m for m, _, _ in transport.sent] == [
        "server/discover",
        "initialize",
        "notifications/initialized",
        "tools/list",
    ]
    assert transport.sent[3][2] == {}


def test_initialize_rejected_naming_an_older_supported_version_is_retried() -> None:
    requested = []

    def handle(method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "initialize":
            requested.append(params["protocolVersion"])
            if params["protocolVersion"] != "2024-11-05":
                return error(-32022, {"supported": ["2024-11-05", "1999-01-01"]})
        return legacy("2024-11-05")(method, params)

    assert fetch_manifest(Scripted(handle))["serverInfo"]["name"] == "legacy"
    assert requested == ["2025-11-25", "2024-11-05"]


def test_initialize_rejected_twice_fails_clearly() -> None:
    def handle(method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "server/discover":
            return error(-32601)
        return error(-32022, {"supported": ["2024-11-05"]})

    with pytest.raises(LoaderError, match=r"unsupported MCP protocol version \(2024-11-05\)"):
        fetch_manifest(Scripted(handle))


def test_initialize_rejected_as_unsupported_names_the_versions() -> None:
    def handle(method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "server/discover":
            return error(-32601)
        return error(-32022, {"supported": ["1999-01-01"]})

    with pytest.raises(LoaderError, match=r"unsupported MCP protocol version \(1999-01-01\)"):
        fetch_manifest(Scripted(handle))


def test_other_initialize_errors_are_reported() -> None:
    def handle(method: str, params: dict[str, Any]) -> dict[str, Any]:
        return error(-32603)

    with pytest.raises(LoaderError, match="initialize failed with error -32603"):
        fetch_manifest(Scripted(handle))


def test_list_without_its_key_is_rejected() -> None:
    def handle(method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "tools/list":
            return ok({"items": []})
        return legacy()(method, params)

    with pytest.raises(LoaderError, match="tools/list result has no tools list"):
        fetch_manifest(Scripted(handle))


def test_no_time_left_at_all() -> None:
    with pytest.raises(LoaderError, match="gave up after 0 s in total"):
        fetch_manifest(Scripted(modern), total_timeout=0)


def test_only_advertised_lists_are_requested_and_server_info_is_sanitized() -> None:
    def handle(method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "server/discover":
            return error(-32601)
        return ok(
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {"logging": {}},
                "serverInfo": {"name": "x", "version": 3, "extra": "y"},
                "instructions": 42,
            }
        )

    assert fetch_manifest(Scripted(handle)) == {"serverInfo": {"name": "x"}}
