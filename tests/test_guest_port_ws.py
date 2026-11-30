"""Guest port WebSocket dial to room localhost."""

from __future__ import annotations

import base64
import json
import socket
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cathedral import agent_websocket as ws
from cathedral.guest_port_ws import GuestWsDial, PortSocketLimiter, dial_loopback_ws, pump_ws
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


# ----------------------------------------------- capability fence, session bound, caps, no leaks


def _open_socket(api_port: int, sid: str, port: int) -> socket.socket:
    client = _ws_get(api_port, sid, port, ["Authorization: Bearer k1"])
    got, _headers, _rest = _read_head(client)
    assert got == 101
    return client


def _wait_closed(client: socket.socket, within: float = 4.0) -> bool:
    """True when the hotel closed the socket (EOF or reset) within *within* seconds."""
    client.settimeout(within)
    try:
        while True:
            if client.recv(1024) == b"":
                return True
    except ConnectionResetError:
        return True
    except (TimeoutError, socket.timeout):
        return False


def _wait_for(predicate, within: float = 4.0) -> bool:
    end = time.monotonic() + within
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def test_live_socket_is_cut_when_the_room_is_deleted(served, custom_backend):
    app, _provider, api_port = served
    port, _state = custom_backend
    app.port_ws_recheck_seconds = 0.1
    sid = _create(app)
    client = _open_socket(api_port, sid, port)
    assert app.dispatch("DELETE", f"/v1/sandboxes/{sid}", AUTH, b"").status in (200, 202, 204)
    assert _wait_closed(client), "the socket outlived its room"
    client.close()
    assert _wait_for(lambda: app.port_sockets.counts() == (0, 0))


def test_live_socket_is_cut_when_the_room_is_frozen(served, custom_backend):
    app, provider, api_port = served
    port, _state = custom_backend
    app.port_ws_recheck_seconds = 0.1
    sid = _create(app)
    client = _open_socket(api_port, sid, port)
    provider.freeze(sid)
    assert _wait_closed(client), "the socket outlived a freeze"
    client.close()


def test_live_socket_is_cut_when_the_key_is_revoked(served, custom_backend):
    app, provider, api_port = served
    port, _state = custom_backend
    app.port_ws_recheck_seconds = 0.1
    sid = _create(app)
    client = _open_socket(api_port, sid, port)
    provider._keys["k1"] = ApiKey(key="k1", project="p", revoked=True)  # noqa: SLF001
    assert _wait_closed(client), "the socket outlived its key"
    client.close()


def test_live_socket_is_cut_at_the_session_bound(served, custom_backend):
    app, _provider, api_port = served
    port, state = custom_backend
    app.port_ws_max_session_seconds = 0.5  # injected: the real bound is two hours
    sid = _create(app)
    client = _open_socket(api_port, sid, port)
    started = time.monotonic()
    assert _wait_closed(client), "the socket outlived the session bound"
    assert time.monotonic() - started < 3
    assert state["closed"].wait(3)  # the room side was closed too
    client.close()


def test_session_bound_default_is_two_hours():
    from cathedral import guest_port_ws as mod

    assert mod.PORT_WS_MAX_SESSION_SECONDS == 2 * 60 * 60
    assert mod.PORT_WS_RECHECK_SECONDS <= 5.0


def test_pump_ws_reports_why_it_ended():
    guest, client_end = _pair()
    upstream, _room_end = _pair()
    results: list[str] = []
    t = threading.Thread(
        target=lambda: results.append(
            pump_ws(guest, guest, GuestWsDial(sock=upstream, rest=b""), max_session_seconds=0.3)
        ),
        daemon=True,
    )
    t.start()
    t.join(3)
    assert results == ["session_bound"]
    client_end.close()

    guest, client_end = _pair()
    upstream, _room_end = _pair()
    verdicts = iter([True, True, False])
    out: list[str] = []
    t = threading.Thread(
        target=lambda: out.append(
            pump_ws(guest, guest, GuestWsDial(sock=upstream, rest=b""),
                    still_valid=lambda: next(verdicts), recheck_seconds=0.05)
        ),
        daemon=True,
    )
    t.start()
    t.join(3)
    assert out == ["revoked"]
    client_end.close()

    # A check that raises ends the socket too.
    guest, client_end = _pair()
    upstream, _room_end = _pair()
    out = []

    def boom() -> bool:
        raise RuntimeError("check failed")

    t = threading.Thread(
        target=lambda: out.append(
            pump_ws(guest, guest, GuestWsDial(sock=upstream, rest=b""), still_valid=boom, recheck_seconds=0.05)
        ),
        daemon=True,
    )
    t.start()
    t.join(3)
    assert out == ["revoked"]
    client_end.close()


def test_limiter_counts_per_room_and_per_hotel():
    lim = PortSocketLimiter(per_room=2, per_hotel=3)
    assert lim.acquire("a") is None and lim.acquire("a") is None
    assert lim.acquire("a") == "port_sockets_room_limit"
    assert lim.acquire("b") is None
    assert lim.acquire("c") == "port_sockets_hotel_limit"
    lim.release("a")
    assert lim.acquire("c") is None
    for room in ("a", "b", "c"):
        lim.release(room)
    lim.release("zzz")  # a double release never goes negative
    assert lim.counts() == (0, 0)


def test_cap_refuses_the_next_socket_before_any_dial_and_frees_on_close(served, custom_backend):
    app, provider, api_port = served
    port, _state = custom_backend
    app.port_sockets = PortSocketLimiter(per_room=2, per_hotel=10)
    sid = _create(app)
    first = _open_socket(api_port, sid, port)
    second = _open_socket(api_port, sid, port)
    assert provider.ws_calls == 2
    third = _ws_get(api_port, sid, port, ["Authorization: Bearer k1"])
    status, _headers, rest = _read_head(third)
    third.close()
    assert status == 429
    assert provider.ws_calls == 2  # refused before the provider (docker inspect / nsenter) was touched
    first.close()  # a normal close frees the slot
    assert _wait_for(lambda: app.port_sockets.counts()[0] == 1)
    fourth = _open_socket(api_port, sid, port)
    assert provider.ws_calls == 3
    # An abnormal close (TCP reset, no FIN handshake) frees its slot as well.
    second.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    second.close()
    assert _wait_for(lambda: app.port_sockets.counts()[0] == 1)
    fourth.close()
    assert _wait_for(lambda: app.port_sockets.counts() == (0, 0))


def test_hotel_cap_counts_across_rooms(served, custom_backend):
    app, provider, api_port = served
    port, _state = custom_backend
    app.port_sockets = PortSocketLimiter(per_room=5, per_hotel=2)
    one, two, three = _create(app), _create(app), _create(app)
    a = _open_socket(api_port, one, port)
    b = _open_socket(api_port, two, port)
    c = _ws_get(api_port, three, port, ["Authorization: Bearer k1"])
    status, _headers, _rest = _read_head(c)
    c.close()
    assert status == 429
    assert provider.ws_calls == 2
    a.close()
    b.close()
    assert _wait_for(lambda: app.port_sockets.counts() == (0, 0))


def test_slot_is_freed_when_the_dial_fails(served):
    app, provider, api_port = served
    app.port_sockets = PortSocketLimiter(per_room=1, per_hotel=1)
    sid = _create(app)
    for _ in range(3):  # a leaked slot would turn the second try into a 429
        client = _ws_get(api_port, sid, 1, ["Authorization: Bearer k1"])  # nothing listens on port 1
        status, _headers, _rest = _read_head(client)
        client.close()
        assert status == 502
    assert app.port_sockets.counts() == (0, 0)


def test_slot_is_freed_when_the_provider_raises(served, monkeypatch):
    app, provider, api_port = served
    app.port_sockets = PortSocketLimiter(per_room=1, per_hotel=1)
    sid = _create(app)

    def boom(*_a, **_k):
        raise RuntimeError("SECRET-EXCEPTION-TEXT /host/path")

    monkeypatch.setattr(provider, "guest_port_ws", boom)
    client = _ws_get(api_port, sid, 9, ["Authorization: Bearer k1"])
    status, _headers, _rest = _read_head(client)
    client.close()
    assert status == 502
    assert app.port_sockets.counts() == (0, 0)


# ---- no guest body, guest header or exception text reaches the client or the logs


SECRETS = (b"SECRET-GUEST-BODY", b"SECRET-GUEST-HEADER", b"SECRET-EXCEPTION-TEXT", b"/host/path")


def _read_everything(client: socket.socket) -> bytes:
    client.settimeout(3)
    out = b""
    try:
        while True:
            chunk = client.recv(65536)
            if not chunk:
                break
            out += chunk
    except (TimeoutError, socket.timeout, ConnectionResetError):
        pass
    return out


@pytest.fixture
def raw_backend():
    """A room service that answers the handshake with whatever bytes the test sets."""
    state = {"reply": b""}

    class Conn(socket.socket):
        pass

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    stop = threading.Event()

    def loop():
        listener.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                continue
            try:
                conn.settimeout(2)
                conn.recv(4096)
                conn.sendall(state["reply"])
                time.sleep(0.2)
            except OSError:
                pass
            finally:
                conn.close()

    threading.Thread(target=loop, daemon=True).start()
    yield listener.getsockname()[1], state
    stop.set()
    listener.close()


@pytest.mark.parametrize(
    "reply",
    [
        b"HTTP/1.1 401 Unauthorized\r\nX-Secret: SECRET-GUEST-HEADER\r\nContent-Length: 17\r\n\r\nSECRET-GUEST-BODY",
        b"HTTP/1.1 302 Found\r\nLocation: http://SECRET-GUEST-HEADER/\r\n\r\nSECRET-GUEST-BODY",
        b"SECRET-GUEST-BODY\r\n\r\n",  # not HTTP: the status line has no space
        b"HTTP/1.1 SECRET-GUEST-BODY\r\n\r\n",  # a status that is not a number
        b"HTTP/1.1 101 Switching\r\nSec-WebSocket-Protocol: SECRET-GUEST-HEADER\r\n\r\n",  # not offered
        b"HTTP/1.1 101 Switching\r\nSec-WebSocket-Extensions: SECRET-GUEST-HEADER\r\n\r\n",  # not offered
    ],
)
def test_no_guest_content_reaches_the_client_or_the_log(served, raw_backend, capfd, reply):
    app, _provider, api_port = served
    port, state = raw_backend
    state["reply"] = reply
    sid = _create(app)
    capfd.readouterr()
    client = _ws_get(api_port, sid, port, ["Authorization: Bearer k1", "Sec-WebSocket-Protocol: chat"])
    seen = _read_everything(client)
    client.close()
    status = int(seen.split(b" ", 2)[1])
    assert status in (400, 429, 502), seen  # a typed hotel error, never the guest's status
    assert b"SECRET" not in seen
    assert b"error" in seen and b'"code"' in seen
    time.sleep(0.3)
    captured = capfd.readouterr()
    assert "SECRET" not in captured.err + captured.out
    assert "Traceback" not in captured.err
    assert app.port_sockets.counts() == (0, 0)


def test_provider_exception_text_never_reaches_the_client_or_the_log(served, monkeypatch, capfd):
    app, provider, api_port = served
    sid = _create(app)

    def boom(*_a, **_k):
        raise RuntimeError("SECRET-EXCEPTION-TEXT /host/path")

    monkeypatch.setattr(provider, "guest_port_ws", boom)
    capfd.readouterr()
    client = _ws_get(api_port, sid, 9, ["Authorization: Bearer k1"])
    seen = _read_everything(client)
    client.close()
    assert seen.startswith(b"HTTP/1.0 502") or seen.startswith(b"HTTP/1.1 502")
    for secret in SECRETS:
        assert secret not in seen
    time.sleep(0.2)
    captured = capfd.readouterr()
    assert "SECRET" not in captured.err + captured.out
    assert "Traceback" not in captured.err


def test_docker_dial_errors_name_no_host_path_or_container(monkeypatch):
    import subprocess

    from cathedral import guest_port_ws as mod

    def fake_run(argv, **_kw):
        class R:
            returncode = 0
            stdout = "/var/run/docker/netns/SECRET-NETNS true runc"

        return R()

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    with pytest.raises(SandboxOpError) as err:
        mod.dial_container_loopback_ws("container-SECRET-ID", 80, path="/", sec_websocket_key=WS_KEY)
    assert "SECRET" not in str(err.value)

    def gone(argv, **_kw):
        class R:
            returncode = 1
            stdout = ""

        return R()

    monkeypatch.setattr(mod.subprocess, "run", gone)
    with pytest.raises(SandboxOpError) as err:
        mod.dial_container_loopback_ws("container-SECRET-ID", 80, path="/", sec_websocket_key=WS_KEY)
    assert "SECRET" not in str(err.value)

    def timeout(argv, **_kw):
        raise subprocess.TimeoutExpired(argv, 15)

    monkeypatch.setattr(mod.subprocess, "run", timeout)
    with pytest.raises(SandboxOpError) as err:
        mod.dial_container_loopback_ws("container-SECRET-ID", 80, path="/", sec_websocket_key=WS_KEY)
    assert err.value.http_status == 502 and "SECRET" not in str(err.value)
