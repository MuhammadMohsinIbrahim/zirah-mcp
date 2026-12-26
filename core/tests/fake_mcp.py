"""One fake MCP server for the tests, reachable over three kinds of connection.

``FakeMcp`` decides what the server answers. ``HttpServer`` serves it on a local port,
``streamable`` and ``FakeSse`` serve it in memory, and ``Scripted`` skips HTTP altogether.
A test that needs a server to misbehave passes its own function and keeps that code next to the
test. Nothing here reaches a real network.
"""

from __future__ import annotations

import json
import queue
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import httpx

from zirah.loaders.mcp_client import Transport

MODERN = "2026-07-28"
METHOD_NOT_FOUND = -32601

Message = dict[str, Any]
Answer = Callable[[Message], httpx.Response]
Script = Callable[[str, dict[str, Any]], dict[str, Any]]


@dataclass(frozen=True)
class FakeMcp:
    """A well-behaved server. ``lists`` maps "tools" or "prompts" to the items it offers."""

    lists: Mapping[str, Sequence[Mapping[str, Any]]]
    name: str
    version: str = "1"
    protocol: str = "2025-06-18"

    def reply(self, method: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """The ``result`` or ``error`` part of the answer to ``method``."""
        info = {"name": self.name, "version": self.version}
        capabilities: dict[str, Any] = {key: {} for key in self.lists}
        results: dict[str, dict[str, Any]] = {
            f"{key}/list": {key: items} for key, items in self.lists.items()
        }
        if self.protocol == MODERN:
            results["server/discover"] = {
                "supportedVersions": [MODERN],
                "capabilities": capabilities,
                "_meta": {"io.modelcontextprotocol/serverInfo": info},
            }
        else:
            results["initialize"] = {
                "protocolVersion": self.protocol,
                "capabilities": capabilities,
                "serverInfo": info,
            }
        if method in results:
            return {"result": results[method]}
        return {"error": {"code": METHOD_NOT_FOUND, "message": "method not found"}}

    def answer(self, message: Message) -> Message | None:
        """The whole JSON-RPC answer, or None for a notification."""
        if "id" not in message:
            return None
        return {"jsonrpc": "2.0", "id": message["id"], **self.reply(message["method"])}


def sse_event(event: str, data: str) -> bytes:
    return f"event: {event}\ndata: {data}\n\n".encode()


# --- A real HTTP server on a local port ----------------------------------------------------------


class HttpServer(ThreadingHTTPServer):
    """Streamable HTTP by default, HTTP+SSE when ``endpoint`` is given.

    ``post`` replaces the answer to every POST.
    """

    daemon_threads = True

    def __init__(self, mcp: FakeMcp, *, endpoint: str | None = None, post: Post | None = None):
        super().__init__(("127.0.0.1", 0), Exchange)
        self.mcp = mcp
        self.endpoint = endpoint
        self.post = post or (answer_as_json if endpoint is None else answer_as_event)
        self.seen: list[tuple[str, str, dict[str, str], Any]] = []
        self.events: queue.Queue[Message] = queue.Queue()
        self.stopping = threading.Event()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    def start(self) -> None:
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.stopping.set()
        self.shutdown()
        self.server_close()


class Exchange(BaseHTTPRequestHandler):
    server: HttpServer

    def log_message(self, *args: Any) -> None:
        pass

    def send(
        self, status: int, body: bytes = b"", ctype: str = "application/json", **headers: str
    ) -> None:
        self.send_response(status)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(body)))
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        self.wfile.write(body)

    def do_DELETE(self) -> None:
        self.server.seen.append(("DELETE", self.path, dict(self.headers), None))
        self.send(200)

    def do_POST(self) -> None:
        message = json.loads(self.rfile.read(int(self.headers["content-length"])))
        self.server.seen.append(("POST", self.path, dict(self.headers), message))
        self.server.post(self, message)

    def do_GET(self) -> None:
        self.server.seen.append(("GET", self.path, dict(self.headers), None))
        if self.server.endpoint is None:
            self.send(405)
            return
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        self.wfile.write(sse_event("endpoint", self.server.endpoint))
        while not self.server.stopping.is_set():
            try:
                event = self.server.events.get(timeout=0.1)
            except queue.Empty:
                continue
            self.wfile.write(sse_event("message", json.dumps(event)))


Post = Callable[[Exchange, Message], None]


def answer_as_json(exchange: Exchange, message: Message) -> None:
    reply = exchange.server.mcp.answer(message)
    if reply is None:
        exchange.send(202)
    else:
        exchange.send(200, json.dumps(reply).encode())


def answer_as_event(exchange: Exchange, message: Message) -> None:
    if not exchange.path.startswith("/messages"):
        exchange.send(405)
        return
    reply = exchange.server.mcp.answer(message)
    if reply is not None:
        exchange.server.events.put(reply)
    exchange.send(202)


# --- In memory -----------------------------------------------------------------------------------


def streamable(mcp: FakeMcp, tools_list: Answer) -> httpx.MockTransport:
    """A Streamable HTTP server that is well-behaved until it is asked for its tools."""

    def handle(request: httpx.Request) -> httpx.Response:
        message = json.loads(request.content)
        reply = mcp.answer(message)
        if reply is None:
            return httpx.Response(202)
        if message["method"] == "tools/list":
            return tools_list(message)
        return httpx.Response(200, json=reply)

    return httpx.MockTransport(handle)


class FakeSse:
    """An HTTP+SSE server: a GET event stream, and POSTs answered by ``post``.

    Setting ``done`` makes the server hang up.
    """

    def __init__(self, mcp: FakeMcp, post: Answer | None = None) -> None:
        self.mcp = mcp
        self.post = post or self._answer
        self.events: queue.Queue[Message] = queue.Queue()
        self.done = threading.Event()
        self.transport = httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(
                200, headers={"content-type": "text/event-stream"}, content=self._stream()
            )
        return self.post(json.loads(request.content))

    def _answer(self, message: Message) -> httpx.Response:
        reply = self.mcp.answer(message)
        if reply is not None:
            self.events.put(reply)
        return httpx.Response(202)

    def _stream(self) -> Iterator[bytes]:
        yield sse_event("endpoint", "/messages")
        while not self.done.is_set():
            try:
                event = self.events.get(timeout=0.05)
            except queue.Empty:
                yield b": keep-alive\n\n"
                continue
            yield sse_event("message", json.dumps(event))


class Scripted(Transport):
    """No HTTP: every request goes to ``script`` and everything sent is recorded."""

    def __init__(self, script: Script) -> None:
        self.source = "scripted"
        self.script = script
        self.sent: list[tuple[str, dict[str, Any], dict[str, str]]] = []

    def request(self, message: Message, *, timeout: float, headers: Mapping[str, str]) -> Message:
        self.sent.append((message["method"], message.get("params", {}), dict(headers)))
        reply = self.script(message["method"], message.get("params", {}))
        return {"jsonrpc": "2.0", "id": message["id"], **reply}

    def notify(self, message: Message, *, headers: Mapping[str, str]) -> None:
        self.sent.append((message["method"], {}, dict(headers)))

    def close(self) -> None:
        """Nothing to close."""
