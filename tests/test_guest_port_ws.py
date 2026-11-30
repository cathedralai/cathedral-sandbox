"""Guest port WebSocket dial to room localhost."""

from __future__ import annotations

import base64
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cathedral import agent_websocket as ws
from cathedral.guest_port_ws import dial_loopback_ws
from cathedral.sandbox_provider import SandboxOpError
from cathedral.sandbox_server import SandboxApplication, serve

AUTH = {"Authorization": "Bearer k1"}
WS_KEY = base64.b64encode(b"nonce-port-ws-test").decode()


def _accept(key: str) -> str:
    return ws.accept_key(key)


@pytest.fixture
def app() -> SandboxApplication:
    from cathedral.sandbox_provider import InMemorySandboxProvider

    provider = InMemorySandboxProvider()
    application = SandboxApplication(provider)
    try:
        yield application
    finally:
        provider.close()


@pytest.fixture
def ws_backend():
    seen: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_GET(self):  # noqa: N802
            if (self.headers.get("Upgrade") or "").lower() != "websocket":
                self.send_response(400)
                self.end_headers()
                return
            seen.append(self.path)
            key = self.headers.get("Sec-WebSocket-Key", "")
            body = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {_accept(key)}\r\n\r\n"
            ).encode()
            self.wfile.write(body)
            self.wfile.flush()
            msg = self.connection.recv(8)
            if msg:
                self.connection.sendall(msg.upper())

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1], seen
    server.shutdown()


def _create(app: SandboxApplication) -> str:
    body = {"image": "repo/tool:latest", "resources": {"vcpu": 1, "memory_gib": 2, "disk_gib": 5}}
    created = app.dispatch("POST", "/v1/sandboxes", AUTH, json.dumps(body).encode())
    assert created.status == 202, created.body
    return json.loads(created.body)["id"]


def test_dial_loopback_ws_handshake(ws_backend):
    port, seen = ws_backend
    dial = dial_loopback_ws(port, path="/ws-app", headers={}, sec_websocket_key=WS_KEY)
    try:
        dial.sock.sendall(b"hello")
        got = dial.sock.recv(16)
        assert got == b"HELLO"
        assert seen == ["/ws-app"]
    finally:
        dial.sock.close()


def test_dial_loopback_ws_refuses_closed_port():
    with pytest.raises(SandboxOpError) as refused:
        dial_loopback_ws(1, path="/", headers={}, sec_websocket_key=WS_KEY)
    assert refused.value.code == "port_unreachable"


def test_sandbox_ws_route_pumps_bytes(app: SandboxApplication, ws_backend):
    port, _seen = ws_backend
    sid = _create(app)
    srv = serve(app)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    api_port = srv.server_address[1]

    lines = [
        f"GET /v1/sandboxes/{sid}/ports/{port}/ws HTTP/1.1",
        f"Host: 127.0.0.1:{api_port}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {WS_KEY}",
        "Sec-WebSocket-Version: 13",
        "X-Guest-Target: /ws-app",
        "Authorization: Bearer k1",
        "",
        "",
    ]
    client = socket.create_connection(("127.0.0.1", api_port), timeout=10)
    client.sendall("\r\n".join(lines).encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        buf += client.recv(4096)
    rest = buf.split(b"\r\n\r\n", 1)[1]
    client.settimeout(5)
    client.sendall(b"room")
    out = rest + client.recv(8)
    assert out.endswith(b"ROOM")
    client.close()
    srv.shutdown()