"""Guest port WebSocket dial to room localhost."""

from __future__ import annotations

import base64
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cathedral import agent_websocket as ws
from cathedral.guest_port_ws import GuestWsDial, dial_loopback_ws, pump_ws
from cathedral.sandbox_provider import SandboxOpError
from cathedral.sandbox_api import ApiKey
from cathedral.sandbox_provider import InMemorySandboxProvider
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

# --------------------------------------------------------------------- review fixes (PR 872)


class _SpyProvider(InMemorySandboxProvider):
    """Strict-key provider that counts guest_port_ws calls (docker/nsenter stand-in)."""

    def __init__(self) -> None:
        super().__init__(keys=[ApiKey(key="k1", project="p")], require_known_keys=True)
        self.ws_calls = 0

    def guest_port_ws(self, *args, **kwargs):
        self.ws_calls += 1
        return super().guest_port_ws(*args, **kwargs)


@pytest.fixture
def served():
    provider = _SpyProvider()
    application = SandboxApplication(provider)
    srv = serve(application)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield application, provider, srv.server_address[1]
    finally:
        srv.shutdown()
        srv.server_close()
        provider.close()


def _ws_get(api_port: int, sid: str, port: int, extra: list[str], key: str = WS_KEY) -> socket.socket:
    lines = [
        f"GET /v1/sandboxes/{sid}/ports/{port}/ws HTTP/1.1",
        f"Host: 127.0.0.1:{api_port}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
        "X-Guest-Target: /ws-app",
        *extra,
        "",
        "",
    ]
    client = socket.create_connection(("127.0.0.1", api_port), timeout=10)
    client.sendall("\r\n".join(lines).encode())
    return client


def _read_head(client: socket.socket) -> tuple[int, dict[str, str], bytes]:
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = client.recv(4096)
        if not chunk:
            break
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    first, *rows = head.split(b"\r\n")
    headers = {}
    for row in rows:
        if b":" in row:
            k, v = row.split(b":", 1)
            headers[k.decode().strip().lower()] = v.decode().strip()
    return int(first.split()[1]), headers, rest


@pytest.mark.parametrize(
    "extra, status",
    [
        ([], 401),  # no Authorization header
        (["Authorization: Bearer wrong-key"], 401),  # unknown key
        (["Authorization: Basic abc"], 401),  # not a Bearer
    ],
)
def test_port_ws_refused_before_any_provider_call(served, ws_backend, extra, status):
    app, provider, api_port = served
    port, seen = ws_backend
    sid = _create(app)
    client = _ws_get(api_port, sid, port, extra)
    got, _headers, _rest = _read_head(client)
    client.close()
    assert got == status
    assert provider.ws_calls == 0  # no docker inspect / nsenter / dial happened
    assert seen == []  # the room service never saw a handshake


def test_port_ws_accepts_the_correct_key(served, ws_backend):
    app, provider, api_port = served
    port, seen = ws_backend
    sid = _create(app)
    client = _ws_get(api_port, sid, port, ["Authorization: Bearer k1"])
    got, _headers, rest = _read_head(client)
    assert got == 101
    client.settimeout(5)
    client.sendall(b"room")
    assert (rest + client.recv(8)).endswith(b"ROOM")
    client.close()
    assert provider.ws_calls == 1
    assert seen == ["/ws-app"]


@pytest.fixture
def custom_backend():
    """A room service whose handshake answer and requests the test controls."""
    state: dict = {"answer": [], "request": None, "closed": threading.Event()}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_GET(self):  # noqa: N802
            state["request"] = dict(self.headers)
            key = self.headers.get("Sec-WebSocket-Key", "")
            head = [
                "HTTP/1.1 101 Switching Protocols",
                "Upgrade: websocket",
                "Connection: Upgrade",
                f"Sec-WebSocket-Accept: {_accept(key)}",
                *state["answer"],
                "",
                "",
            ]
            self.wfile.write("\r\n".join(head).encode())
            self.wfile.flush()
            self.connection.settimeout(15)
            try:
                while self.connection.recv(1024):
                    pass
            except OSError:
                pass
            state["closed"].set()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1], state
    server.shutdown()
    server.server_close()


def test_port_ws_101_uses_the_guest_subprotocol_choice(served, custom_backend):
    app, _provider, api_port = served
    port, state = custom_backend
    state["answer"] = ["Sec-WebSocket-Protocol: superchat"]
    sid = _create(app)
    client = _ws_get(
        api_port, sid, port,
        [
            "Authorization: Bearer k1",
            "Sec-WebSocket-Protocol: chat, superchat",
            "Sec-WebSocket-Extensions: permessage-deflate",
        ],
    )
    got, headers, _rest = _read_head(client)
    client.close()
    assert got == 101
    assert headers["sec-websocket-protocol"] == "superchat"  # the one choice, not the offer list
    assert "sec-websocket-extensions" not in headers
    # The extension offer never reached the guest, so it cannot accept one.
    assert "Sec-WebSocket-Extensions" not in state["request"]
    assert state["request"]["Sec-WebSocket-Protocol"] == "chat, superchat"


def test_port_ws_101_without_guest_subprotocol_names_none(served, custom_backend):
    app, _provider, api_port = served
    port, _state = custom_backend
    sid = _create(app)
    client = _ws_get(api_port, sid, port, ["Authorization: Bearer k1", "Sec-WebSocket-Protocol: chat, superchat"])
    got, headers, _rest = _read_head(client)
    client.close()
    assert got == 101
    assert "sec-websocket-protocol" not in headers


@pytest.mark.parametrize(
    "answer",
    [
        ["Sec-WebSocket-Extensions: permessage-deflate"],  # never offered
        ["Sec-WebSocket-Protocol: other"],  # not in the client's offer
    ],
)
def test_port_ws_refuses_a_guest_answer_the_client_did_not_offer(served, custom_backend, answer):
    app, _provider, api_port = served
    port, state = custom_backend
    state["answer"] = answer
    sid = _create(app)
    client = _ws_get(api_port, sid, port, ["Authorization: Bearer k1", "Sec-WebSocket-Protocol: chat"])
    got, _headers, _rest = _read_head(client)
    client.close()
    assert got == 502
    assert state["closed"].wait(5)  # the guest side was closed, not leaked


def test_port_ws_client_drop_closes_the_guest_side(served, custom_backend):
    app, _provider, api_port = served
    port, state = custom_backend
    sid = _create(app)
    client = _ws_get(api_port, sid, port, ["Authorization: Bearer k1"])
    got, _headers, _rest = _read_head(client)
    assert got == 101
    client.close()  # client vanishes while the guest app is idle
    assert state["closed"].wait(5), "the guest-side socket stayed open after the client dropped"


def _pair() -> tuple[socket.socket, socket.socket]:
    return socket.socketpair()


def _run_pump(guest, upstream_sock, **kwargs) -> threading.Thread:
    t = threading.Thread(
        target=pump_ws, args=(guest, guest, GuestWsDial(sock=upstream_sock, rest=b"")), kwargs=kwargs, daemon=True
    )
    t.start()
    return t


def test_pump_ws_ends_when_the_client_side_closes():
    guest, client_end = _pair()
    upstream, room_end = _pair()
    t = _run_pump(guest, upstream)
    client_end.close()
    t.join(3)
    assert not t.is_alive(), "pump_ws still blocked after the client closed"
    room_end.settimeout(2)
    assert room_end.recv(1) == b""  # the room side saw EOF


def test_pump_ws_ends_when_the_room_side_closes():
    guest, client_end = _pair()
    upstream, room_end = _pair()
    t = _run_pump(guest, upstream)
    room_end.close()
    t.join(3)
    assert not t.is_alive()
    client_end.settimeout(2)
    assert client_end.recv(1) == b""


def test_pump_ws_idle_timeout_closes_both_sides():
    guest, client_end = _pair()
    upstream, room_end = _pair()
    started = time.monotonic()
    t = _run_pump(guest, upstream, idle_seconds=0.5)
    t.join(5)
    assert not t.is_alive(), "idle timeout never fired"
    assert time.monotonic() - started < 4
    client_end.settimeout(2)
    room_end.settimeout(2)
    assert client_end.recv(1) == b""
    assert room_end.recv(1) == b""


def test_pump_ws_traffic_resets_the_idle_clock():
    guest, client_end = _pair()
    upstream, room_end = _pair()
    t = _run_pump(guest, upstream, idle_seconds=1.0)
    for _ in range(4):
        time.sleep(0.4)
        client_end.sendall(b"x")
        room_end.settimeout(2)
        assert room_end.recv(1) == b"x"
    assert t.is_alive()  # 1.6 s elapsed, but never 1 s idle
    client_end.close()
    t.join(3)
    assert not t.is_alive()
