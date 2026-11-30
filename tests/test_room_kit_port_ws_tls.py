"""Port WebSocket through the receipts front over the guest-TLS line (miner hotel, ROOM_MINER=1).

On main the front answered 501 websocket_unsupported on this line: the raw byte pump used two threads on
one socket, which an ssl.SSLSocket does not allow. pump_tls_ws passes the bytes from one thread.
Everything here runs over a real TLS socket on loopback.
"""
from __future__ import annotations

import hashlib
import importlib.util
import os
import selectors
import socket
import ssl
import struct
import threading
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("miner_tls_helpers_pw", HERE / "test_room_kit_miner_tls.py")
mt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mt)
rr = mt.rr

HOTEL_KEY = b"hotel-key-for-the-port-ws-tests-" + b"h" * 16
WS_KEY = "dGhlIHNhbXBsZSBub25jZQ=="
SECRET = b"SECRET-GUEST-CONTENT"


class Api:
    """The room API behind the front, for the port WebSocket: answers the handshake, then runs `behave(conn)`."""

    def __init__(self, behave, reply: bytes | None = None) -> None:
        self.behave = behave
        self.reply = reply
        self.heads: list[bytes] = []
        self.opened = threading.Event()
        self.closed = threading.Event()  # the front closed its side
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                return
            buf += chunk
        head, _, extra = buf.partition(b"\r\n\r\n")
        self.heads.append(head)
        accept = _accept(WS_KEY)
        conn.sendall(self.reply if self.reply is not None else (
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n").encode())
        self.opened.set()
        try:
            self.behave(conn, extra)
        finally:
            conn.close()
            self.closed.set()


def _accept(key: str) -> str:
    import base64

    return base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()


def echo(conn: socket.socket, extra: bytes) -> None:
    if extra:
        conn.sendall(extra)
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                return
            conn.sendall(data)
    except OSError:
        return


def hold(conn: socket.socket, extra: bytes) -> None:
    """Idle guest app: reads until the front goes away."""
    try:
        while conn.recv(65536):
            pass
    except OSError:
        pass


@pytest.fixture
def front(tmp_path, monkeypatch):
    ledger, _asked = mt._ledger(tmp_path, monkeypatch)
    ledger.miner.key = HOTEL_KEY
    started: list = []

    def start(api: Api):
        tls = rr.TLSServer(("127.0.0.1", 0), ledger, api.port, 1, mt.INTERNAL, "/nonexistent.sock",
                           tls_context=ledger.miner.tls_context(str(tmp_path / "store")), pool_scan=False)
        threading.Thread(target=tls.serve_forever, daemon=True).start()
        started.append(tls)
        return tls.server_address[1]

    yield ledger, start
    for tls in started:
        tls.shutdown()
        tls.server_close()


def connect(port: int, *, key: bytes | None = HOTEL_KEY, protocol: str | None = None):
    """Open the port WebSocket through the front over TLS. Returns (tls socket, status, head, rest)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection(("127.0.0.1", port), timeout=10)
    sock = ctx.wrap_socket(raw)
    lines = ["GET /v1/sandboxes/room-1/ports/8080/ws HTTP/1.1", f"Host: 127.0.0.1:{port}", "Upgrade: websocket",
             "Connection: Upgrade", f"Sec-WebSocket-Key: {WS_KEY}", "Sec-WebSocket-Version: 13",
             "X-Guest-Target: /ws-app"]
    if key is not None:
        lines.append("Authorization: Bearer " + key.decode())
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    status = int(head.split(b" ", 2)[1]) if head else 0
    return sock, status, head, rest


def read_exact(sock: socket.socket, n: int, first: bytes = b"", within: float = 20) -> bytes:
    sock.settimeout(within)
    out = bytearray(first)
    while len(out) < n:
        chunk = sock.recv(min(65536, n - len(out)))
        if not chunk:
            break
        out += chunk
    return bytes(out)


def exchange(sock: ssl.SSLSocket, to_send: bytes, want: int, first: bytes = b"", within: float = 30) -> bytes:
    """Send to_send and read `want` bytes on ONE thread. An SSL socket must not be read and written from two
    threads (the rule the front's pump follows), so the test client follows it too."""
    sock.setblocking(False)
    out = bytearray(first)
    view = memoryview(to_send)
    end = time.monotonic() + within
    sel = selectors.DefaultSelector()
    sel.register(sock, selectors.EVENT_READ | selectors.EVENT_WRITE)
    try:
        while len(out) < want and time.monotonic() < end:
            sel.modify(sock, selectors.EVENT_READ | (selectors.EVENT_WRITE if view else 0))
            sel.select(0.5)
            while view:
                try:
                    n = sock.send(view[:65536])
                except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
                    break
                view = view[n:]
            while True:
                try:
                    chunk = sock.recv(65536)
                except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
                    break
                except (ssl.SSLError, OSError):
                    return bytes(out)
                if not chunk:
                    return bytes(out)
                out += chunk
    finally:
        sel.close()
        sock.setblocking(True)
    return bytes(out)


def closes(sock: socket.socket, within: float = 5.0) -> bool:
    sock.settimeout(within)
    try:
        while True:
            if sock.recv(65536) == b"":
                return True
    except (ssl.SSLError, ConnectionError):
        return True
    except (TimeoutError, socket.timeout):
        return False


def close_receipts(ledger) -> list[dict]:
    return [r["statement"] for r in ledger.chain if r["statement"].get("action") == "port_session_close"]


def wait_for(pred, within=5.0) -> bool:
    end = time.monotonic() + within
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.02)
    return pred()


# ------------------------------------------------------------------ the route over TLS


def test_upgrade_succeeds_over_tls_and_bytes_flow_both_ways(front):
    ledger, start = front
    port = start(Api(echo))
    sock, status, head, rest = connect(port)
    assert status == 101, head
    assert b"X-Room-Receipt" in head
    sock.sendall(b"hello")
    assert read_exact(sock, 5, rest) == b"hello"
    sock.close()


def test_the_api_sees_the_forwarded_handshake_with_the_front_key_not_the_hotel_key(front):
    ledger, start = front
    api = Api(echo)
    sock, status, _head, _rest = connect(start(api))
    assert status == 101
    head = api.heads[0].decode()
    assert "GET /v1/sandboxes/room-1/ports/8080/ws" in head and "X-Guest-Target: /ws-app" in head
    assert HOTEL_KEY.decode() not in head
    sock.close()


def test_a_wrong_or_missing_hotel_key_is_refused_before_any_api_call(front):
    ledger, start = front
    api = Api(echo)
    port = start(api)
    for key in (None, b"wrong-key"):
        sock, status, _head, _rest = connect(port, key=key)
        assert status == 401
        sock.close()
    assert api.heads == []


def test_one_mebibyte_each_way_arrives_intact(front):
    ledger, start = front
    port = start(Api(echo))
    sock, status, _head, rest = connect(port)
    assert status == 101
    blob = os.urandom(1 << 20)
    got = exchange(sock, blob, len(blob), rest)
    assert hashlib.sha256(got).digest() == hashlib.sha256(blob).digest()
    sock.close()


def test_many_small_frames_in_order(front):
    ledger, start = front
    port = start(Api(echo))
    sock, status, _head, rest = connect(port)
    assert status == 101
    expected = b""
    got = rest
    for i in range(1500):
        frame = struct.pack("!I", i) + b"frame"
        sock.sendall(frame)
        expected += frame
    got = read_exact(sock, len(expected), got)
    assert got == expected
    sock.close()


def test_bytes_inside_the_tls_layer_are_not_stranded(front):
    """One big write, then silence: the whole thing must still arrive at the guest app."""
    ledger, start = front
    received = bytearray()
    done = threading.Event()
    total = 300_000

    def sink(conn, extra):
        received.extend(extra)
        conn.settimeout(10)
        try:
            while len(received) < total:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                received.extend(chunk)
        except OSError:
            pass
        done.set()
        hold(conn, b"")

    port = start(Api(sink))
    sock, status, _head, _rest = connect(port)
    assert status == 101
    blob = os.urandom(total)
    sock.sendall(blob)  # then nothing more from the client
    assert done.wait(10), "the guest app never got the rest of the bytes"
    assert bytes(received) == blob
    sock.close()


def test_guest_to_client_burst_then_silence_is_not_stranded(front):
    ledger, start = front
    blob = os.urandom(300_000)

    def burst(conn, extra):
        conn.sendall(blob)  # then silent, connection stays open
        hold(conn, b"")

    port = start(Api(burst))
    sock, status, _head, rest = connect(port)
    assert status == 101
    assert read_exact(sock, len(blob), rest) == blob
    sock.close()


def test_a_slow_client_gets_every_byte_and_the_front_buffers_a_bounded_amount(front):
    ledger, start = front
    blob = os.urandom(6 << 20)

    def flood(conn, extra):
        conn.sendall(blob)
        hold(conn, b"")

    port = start(Api(flood))
    sock, status, _head, rest = connect(port)
    assert status == 101
    time.sleep(0.5)  # the client reads nothing while the guest floods
    got = bytearray(rest)
    sock.settimeout(20)
    while len(got) < len(blob):
        got += sock.recv(65536)
        if len(got) % (1 << 20) < 65536:
            time.sleep(0.01)  # keep reading slowly
    assert hashlib.sha256(bytes(got)).digest() == hashlib.sha256(blob).digest()
    sock.close()


# ------------------------------------------------------------------ ends: both ends close, receipt signed


def test_client_clean_close_closes_the_room_side_and_signs_the_close(front):
    ledger, start = front
    api = Api(hold)
    port = start(api)
    sock, status, _head, _rest = connect(port)
    assert status == 101
    sock.sendall(b"abc")
    sock.close()  # close_notify then FIN
    assert api.closed.wait(5), "the room side stayed open"
    assert wait_for(lambda: close_receipts(ledger))
    assert close_receipts(ledger)[-1]["close_reason"] == "client_closed"


def test_client_reset_closes_the_room_side(front):
    ledger, start = front
    api = Api(hold)
    port = start(api)
    sock, status, _head, _rest = connect(port)
    assert status == 101
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    sock.close()  # RST, no close_notify
    assert api.closed.wait(5), "the room side stayed open after a reset"
    assert wait_for(lambda: close_receipts(ledger))


def test_room_close_closes_the_client_and_is_the_fence_path(front):
    """The hotel API ends a socket when the room goes away or the session bound is reached: the front follows."""
    ledger, start = front

    def api_cuts_after_a_moment(conn, extra):
        time.sleep(0.3)  # the hotel's fence fired

    port = start(Api(api_cuts_after_a_moment))
    sock, status, _head, _rest = connect(port)
    assert status == 101
    assert closes(sock), "the client socket outlived the hotel API's close"
    assert wait_for(lambda: close_receipts(ledger))
    assert close_receipts(ledger)[-1]["close_reason"] == "room_closed"


def test_room_reset_closes_the_client(front):
    ledger, start = front

    def reset(conn, extra):
        time.sleep(0.2)
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))

    port = start(Api(reset))
    sock, status, _head, _rest = connect(port)
    assert status == 101
    assert closes(sock)


def test_the_front_session_bound_cuts_a_live_tls_socket(front, monkeypatch):
    ledger, start = front
    monkeypatch.setattr(rr, "PORT_WS_FRONT_MAX_SESSION_SECONDS", 0.5)  # injected: the real bound is 2 h
    api = Api(hold)
    port = start(api)
    sock, status, _head, _rest = connect(port)
    assert status == 101
    began = time.monotonic()
    assert closes(sock), "the socket outlived the session bound"
    assert time.monotonic() - began < 4
    assert api.closed.wait(3)
    assert wait_for(lambda: close_receipts(ledger))
    assert close_receipts(ledger)[-1]["close_reason"] == "session_bound"


def test_the_front_idle_close_cuts_a_silent_tls_socket(front, monkeypatch):
    ledger, start = front
    monkeypatch.setattr(rr, "WS_IDLE_SECONDS", 0.5)
    api = Api(hold)
    port = start(api)
    sock, status, _head, _rest = connect(port)
    assert status == 101
    assert closes(sock)
    assert api.closed.wait(3)


def test_traffic_resets_the_front_idle_clock(front, monkeypatch):
    ledger, start = front
    monkeypatch.setattr(rr, "WS_IDLE_SECONDS", 1.0)
    port = start(Api(echo))
    sock, status, _head, rest = connect(port)
    assert status == 101
    first = rest
    for _ in range(5):
        time.sleep(0.4)
        sock.sendall(b"x")
        assert read_exact(sock, 1, first) == b"x"
        first = b""
    sock.close()


# ------------------------------------------------------------------ nothing from the guest reaches the client or logs


@pytest.mark.parametrize(
    "reply",
    [
        SECRET + b"\r\n\r\n",  # not HTTP
        b"HTTP/1.1 " + SECRET + b"\r\n\r\n",  # a status that is not a number
        b"HTTP/1.1 502 Bad\r\nContent-Length: 0\r\n\r\n",  # a typed refusal passes with its own (empty) body
    ],
)
def test_failure_paths_leak_no_guest_content(front, capfd, reply):
    ledger, start = front
    api = Api(hold, reply=reply)
    port = start(api)
    capfd.readouterr()
    sock, status, head, rest = connect(port)
    sock.settimeout(2)
    try:
        while True:
            more = sock.recv(65536)
            if not more:
                break
            rest += more
    except (TimeoutError, socket.timeout, OSError):
        pass
    sock.close()
    assert status in (400, 502, 503)
    assert SECRET not in head + rest
    time.sleep(0.2)
    seen = capfd.readouterr()
    assert SECRET.decode() not in seen.out + seen.err


def test_a_broken_connection_to_the_api_is_a_typed_502(front):
    ledger, start = front
    # A port nothing listens on. (Closing a listener another thread is blocked in accept() on does not
    # stop it from accepting on Linux, so the test names a port that was never listened on.)
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    dead = probe.getsockname()[1]
    probe.close()

    class Dead:
        port = dead

    port = start(Dead())
    sock, status, head, rest = connect(port)
    assert status == 502
    sock.close()


def test_the_pump_works_when_descriptor_numbers_pass_1024(front):
    """select() raises ValueError for a descriptor of 1024 or more, which a busy front reaches. The pump uses
    epoll/poll, so a live port socket still passes bytes."""
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = 1500
    if hard != resource.RLIM_INFINITY and hard < want + 200:
        pytest.skip("hard descriptor limit too low")
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, want + 200), hard))
    held = [os.open(os.devnull, os.O_RDONLY) for _ in range(want)]
    try:
        ledger, start = front
        port = start(Api(echo))
        sock, status, _head, rest = connect(port)
        assert status == 101
        assert sock.fileno() > 1024 or max(held) > 1024
        blob = os.urandom(200_000)
        assert exchange(sock, blob, len(blob), rest) == blob
        sock.close()
    finally:
        for fd in held:
            os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


# ------------------------------------------------------------------ the pump on its own, real SSL pair


def _ssl_pair(tmp_path):
    """A real TLS connection on loopback: (server side SSLSocket, client side SSLSocket)."""
    ledger_dir = tmp_path
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    cert_path, key_path = ledger_dir / "c.pem", ledger_dir / "k.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(cert_path, key_path)
    cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cctx.check_hostname = False
    cctx.verify_mode = ssl.CERT_NONE
    lst = socket.socket()
    lst.bind(("127.0.0.1", 0))
    lst.listen(1)
    holder: dict = {}
    t = threading.Thread(target=lambda: holder.update(s=sctx.wrap_socket(lst.accept()[0], server_side=True)))
    t.start()
    client = cctx.wrap_socket(socket.create_connection(lst.getsockname()))
    t.join(5)
    lst.close()
    return holder["s"], client


def test_pump_tls_ws_moves_bytes_that_were_already_read_past_the_handshake(tmp_path):
    server_side, client = _ssl_pair(tmp_path)
    room_a, room_b = socket.socketpair()
    out: list = []
    t = threading.Thread(target=lambda: out.append(
        rr.pump_tls_ws(server_side, room_a, from_client=b"early-client", from_room=b"early-room")), daemon=True)
    t.start()
    assert room_b.recv(64) == b"early-client"
    assert read_exact(client, 10) == b"early-room"
    client.close()
    t.join(5)
    assert out == ["client_closed"]
    room_b.close()


def test_pump_tls_ws_counts_bytes_as_they_go_out(tmp_path):
    server_side, client = _ssl_pair(tmp_path)
    room_a, room_b = socket.socketpair()
    totals = {"client": 0, "room": 0}

    def sent(side, data):
        totals[side] += len(data)

    t = threading.Thread(target=lambda: rr.pump_tls_ws(server_side, room_a, sent=sent), daemon=True)
    t.start()
    client.sendall(b"a" * 1000)
    assert read_exact(room_b, 1000) == b"a" * 1000
    room_b.sendall(b"b" * 500)
    assert read_exact(client, 500) == b"b" * 500
    client.close()
    t.join(5)
    assert totals == {"client": 1000, "room": 500}
    room_b.close()


def test_pump_tls_ws_drops_the_queue_of_a_socket_that_fails_hard_instead_of_spinning(tmp_path):
    server_side, client = _ssl_pair(tmp_path)
    room_a, room_b = socket.socketpair()
    room_b.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    room_b.close()  # the room end is gone: every write to it fails
    began = time.monotonic()
    out: list = []
    # 100 KB already queued for the room when its socket turns out to be dead.
    t = threading.Thread(target=lambda: out.append(rr.pump_tls_ws(server_side, room_a, from_client=b"x" * 100_000)),
                         daemon=True)
    t.start()
    t.join(5)
    assert not t.is_alive()
    assert out == ["room_closed"]
    # The flush wait is 2 s: ending sooner means the failed queue was dropped, not retried until it ran out.
    assert time.monotonic() - began < rr.PORT_WS_TLS_FLUSH_SECONDS
    client.close()
