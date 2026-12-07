"""Bolt #7: the room front bounds a request body before reading it, and a slow caller cannot hold a thread.

A body is refused by its Content-Length alone (the bytes are never sent in these tests, so a front that read
them would hang the test instead of answering): malformed lengths are 400, a caller without the key may send
at most UNAUTHORIZED_BODY_MAX_BYTES on a miner hotel (401, or 413 on the key install route), a caller with the key at most
ROOM_RECEIPTS_MAX_BODY_BYTES (413). On a miner hotel's public ports each wait for a caller's bytes is bounded
by ROOM_RECEIPTS_READ_SECONDS. Requests inside the bounds answer as before.
"""
from __future__ import annotations

import json
import socket
import ssl
import time
from threading import Thread

import pytest

from tests.test_room_kit_miner_tls import (
    INTERNAL,
    Upstream,
    _hotel_key,
    _https,
    _ledger,
    _miner_front,
    check_install_key_1588,
    request_1588,
    rr,
)


@pytest.fixture(autouse=True)
def _close_servers(monkeypatch):
    """Shut down every front and fake API a test starts, so this file leaves no sockets open for later tests."""
    made: list = []
    real_server, real_upstream = rr.Server.__init__, Upstream.__init__

    def server_init(self, *args, **kwargs):
        real_server(self, *args, **kwargs)
        made.append(self)

    def upstream_init(self):
        real_upstream(self)
        made.append(self.server)

    monkeypatch.setattr(rr.Server, "__init__", server_init)
    monkeypatch.setattr(Upstream, "__init__", upstream_init)
    yield
    for server in made:
        server.shutdown()
        server.server_close()
        ledger = getattr(server, "ledger", None)
        if ledger is not None:
            try:
                ledger.close()
            except Exception:  # noqa: BLE001 two fronts may share one ledger
                pass


def _config_front(tmp_path, monkeypatch):
    ledger, _ = _ledger(tmp_path, monkeypatch, miner=False)
    upstream = Upstream()
    server = rr.Server(("127.0.0.1", 0), ledger, upstream.port, 1, INTERNAL, "/nonexistent.sock", pool_scan=False)
    Thread(target=server.serve_forever, daemon=True).start()
    return server, upstream


def _head(method: str, path: str, headers: list[tuple[str, str]]) -> bytes:
    lines = [f"{method} {path} HTTP/1.1", "Host: front"] + [f"{k}: {v}" for k, v in headers]
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


def _answer(sock, wait: float = 5.0) -> tuple[int, bytes]:
    """The status and body of one answer; the caller never sent a body, so this hangs if the front reads one."""
    sock.settimeout(wait)
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    status = int(head.split(b" ", 2)[1])
    length = 0
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            length = int(value.strip())
    while len(rest) < length:
        chunk = sock.recv(65536)
        if not chunk:
            break
        rest += chunk
    return status, rest


def _closed(sock, wait: float = 5.0) -> bool:
    sock.settimeout(wait)
    try:
        return sock.recv(1) == b""
    except (ConnectionResetError, ssl.SSLError):
        return True


def _plain(port: int, head: bytes) -> tuple[int, bytes, bool]:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(head)
        status, body = _answer(sock)
        return status, body, _closed(sock)


AUTH = ("Authorization", "Bearer " + INTERNAL.decode())


@pytest.mark.parametrize("lengths", [["-1"], ["abc"], ["1e3"], ["+5"], ["5", "5"], ["5", "6"]])
def test_a_malformed_content_length_is_400_and_closes(tmp_path, monkeypatch, lengths) -> None:
    server, upstream = _config_front(tmp_path, monkeypatch)
    head = _head("POST", "/v1/sandboxes", [AUTH] + [("Content-Length", v) for v in lengths])
    status, body, closed = _plain(server.server_address[1], head)
    assert status == 400 and json.loads(body)["error"]["code"] == "bad_content_length" and closed
    assert upstream.seen == []


def test_a_huge_body_without_the_key_is_refused_before_it_is_read(tmp_path, monkeypatch) -> None:
    server, upstream = _config_front(tmp_path, monkeypatch)
    head = _head("POST", "/v1/sandboxes", [("Content-Length", str(10**15))])
    status, _, closed = _plain(server.server_address[1], head)
    assert status == 413 and closed
    assert upstream.seen == []


def test_a_config_hotel_still_passes_a_mid_size_body_without_its_key_to_the_api(tmp_path, monkeypatch) -> None:
    # On a config hotel the API checks the caller's key; the front's unauthenticated bound is a miner rule.
    server, upstream = _config_front(tmp_path, monkeypatch)
    size = rr.UNAUTHORIZED_BODY_MAX_BYTES + 1
    with socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=5) as sock:
        sock.sendall(_head("POST", "/v1/status", [("Authorization", "Bearer other"), ("Content-Length", str(size))])
                     + b"x" * size)
        assert _answer(sock)[0] == 200
    assert upstream.seen == [("POST", "/v1/status", "Bearer other")]


def test_a_body_with_the_key_over_the_cap_is_413_before_it_is_read(tmp_path, monkeypatch) -> None:
    server, upstream = _config_front(tmp_path, monkeypatch)
    assert server.max_body == rr.BODY_MAX_BYTES_DEFAULT == 256 << 20  # the room API's own cap
    head = _head("POST", "/v1/sandboxes/sbx_1/files?path=/work/x", [AUTH, ("Content-Length", str((256 << 20) + 1))])
    status, body, closed = _plain(server.server_address[1], head)
    assert status == 413 and json.loads(body)["error"]["code"] == "request_too_large" and closed
    assert upstream.seen == []


def test_the_cap_is_set_by_env_and_a_body_inside_it_passes_as_before(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ROOM_RECEIPTS_MAX_BODY_BYTES", "1024")
    server, upstream = _config_front(tmp_path, monkeypatch)
    port = server.server_address[1]
    status, _, _ = _plain(port, _head("POST", "/v1/status", [AUTH, ("Content-Length", "1025")]))
    assert status == 413 and upstream.seen == []
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(_head("POST", "/v1/status", [AUTH, ("Content-Length", "1024")]) + b"x" * 1024)
        status, _ = _answer(sock)
    assert status == 200 and upstream.seen == [("POST", "/v1/status", "Bearer " + INTERNAL.decode())]
    # A request with no body, and one with Content-Length 0, still pass.
    assert _plain(port, _head("GET", "/v1/status", [AUTH, ("Connection", "close")]))[0] == 200
    assert _plain(port, _head("POST", "/v1/status", [AUTH, ("Content-Length", "0"), ("Connection", "close")]))[0] == 200


@pytest.mark.parametrize("raw", ["x", "-1"])
def test_a_bad_cap_setting_stops_the_front(raw, monkeypatch) -> None:
    monkeypatch.setenv("ROOM_RECEIPTS_MAX_BODY_BYTES", raw)
    with pytest.raises(SystemExit):
        rr.max_body_bytes()


def test_zero_takes_any_length_as_before(monkeypatch) -> None:
    monkeypatch.setenv("ROOM_RECEIPTS_MAX_BODY_BYTES", "0")
    assert rr.max_body_bytes() == 0


# ---------------------------------------------------------------- the miner hotel's public ports

def _tls(port: int):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    return ctx.wrap_socket(raw, server_hostname="front")


def test_miner_front_refuses_a_huge_unauthenticated_body_unread(tmp_path, monkeypatch) -> None:
    ledger, _ = _ledger(tmp_path, monkeypatch)
    upstream = Upstream()
    tls_port, _ = _miner_front(ledger, upstream, tmp_path)
    for path, want in (("/v1/sandboxes", 401), ("/room/hotel-key", 413)):
        with _tls(tls_port) as sock:
            sock.sendall(_head("POST", path, [("Content-Length", str(10**12))]))
            status, _ = _answer(sock)
            assert status == want and _closed(sock)
    with _tls(tls_port) as sock:
        sock.sendall(_head("POST", "/room/hotel-key", [("Content-Length", "-5")]))
        assert _answer(sock)[0] == 400
    assert upstream.seen == []


def test_miner_key_install_inside_the_bound_still_works(tmp_path, monkeypatch) -> None:
    ledger, _ = _ledger(tmp_path, monkeypatch)
    upstream = Upstream()
    tls_port, _ = _miner_front(ledger, upstream, tmp_path)
    pin = ledger.binding["tls_spki_sha256"]
    _, _, body, _ = _https(tls_port, "GET", "/room/hotel-key-install-key", pin=pin)
    recipient = check_install_key_1588(json.loads(body), ledger.binding_sha256, ledger.binding["receipt_key_ed25519_b64"])
    hotel_key = _hotel_key("Ab3_")
    request = json.dumps(request_1588(hotel_key, recipient, ledger.binding_sha256)).encode()
    assert len(request) <= rr.UNAUTHORIZED_BODY_MAX_BYTES
    assert _https(tls_port, "POST", "/room/hotel-key", body=request, pin=pin)[0] == 200
    assert _https(tls_port, "GET", "/v1/status", key=hotel_key.encode(), pin=pin)[0] == 200


def test_read_bound_defaults_public_ports_on_and_the_level1_port_off(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("ROOM_RECEIPTS_READ_SECONDS", raising=False)
    assert rr.read_seconds(True) == rr.READ_SECONDS_PUBLIC == 300
    assert rr.read_seconds(False) is None
    server, _ = _config_front(tmp_path, monkeypatch)
    assert server.read_seconds is None  # a level 1 front waits as before
    monkeypatch.setenv("ROOM_RECEIPTS_READ_SECONDS", "0")
    assert rr.read_seconds(True) is None
    monkeypatch.setenv("ROOM_RECEIPTS_READ_SECONDS", "2.5")
    assert rr.read_seconds(False) == 2.5
    for raw in ("x", "-1", "nan", "inf"):
        monkeypatch.setenv("ROOM_RECEIPTS_READ_SECONDS", raw)
        with pytest.raises(SystemExit):
            rr.read_seconds(True)


def test_a_slow_client_is_dropped_on_the_tls_port(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ROOM_RECEIPTS_READ_SECONDS", "0.5")
    ledger, _ = _ledger(tmp_path, monkeypatch)
    upstream = Upstream()
    tls_port, plain_port = _miner_front(ledger, upstream, tmp_path)
    # Stalled in the headers: the connection is closed, no request is served.
    with _tls(tls_port) as sock:
        sock.sendall(b"GET /room/attestation HTTP/1.1\r\nHost: fr")
        t0 = time.monotonic()
        assert _closed(sock, wait=5)
        assert time.monotonic() - t0 < 4
    # Stalled in the body: 408, and the connection is closed.
    with _tls(tls_port) as sock:
        sock.sendall(_head("POST", "/room/hotel-key", [("Content-Length", "100")]) + b"{")
        status, body = _answer(sock)
        assert status == 408 and json.loads(body)["error"]["code"] == "request_timeout" and _closed(sock)
    # An idle connection that never sends a request is closed too, on the plain attestation port as well.
    for port, wrap in ((tls_port, True), (plain_port, False)):
        sock = _tls(port) if wrap else socket.create_connection(("127.0.0.1", port), timeout=5)
        with sock:
            assert _closed(sock, wait=5)
    # A prompt caller is served as before.
    assert _https(tls_port, "GET", "/room/attestation")[0] == 200
    assert upstream.seen == []


# ---------------------------------------------------------------- the request head deadline

def _drip(sock, stop_after: float) -> tuple[bool, float]:
    """Send one header byte a second, forever, until the front closes or *stop_after* passes. (closed, seconds)."""
    t0 = time.monotonic()
    head = b"GET /room/attestation HTTP/1.1\r\nX-Drip: " + b"a" * 10_000
    for i in range(len(head)):
        if time.monotonic() - t0 > stop_after:
            return False, time.monotonic() - t0
        try:
            sock.sendall(head[i:i + 1])
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError):
            return True, time.monotonic() - t0
        sock.settimeout(1.0)
        try:
            if sock.recv(1) == b"":
                return True, time.monotonic() - t0
        except (TimeoutError, socket.timeout, ssl.SSLWantReadError):
            pass
        except (ConnectionResetError, ssl.SSLError, OSError):
            return True, time.monotonic() - t0
    return False, time.monotonic() - t0


def test_header_deadline_defaults(monkeypatch, tmp_path) -> None:
    monkeypatch.delenv("ROOM_RECEIPTS_HEADER_SECONDS", raising=False)
    assert rr.header_seconds(True) == rr.HEADER_SECONDS_PUBLIC == 60
    assert rr.header_seconds(False) is None
    server, _ = _config_front(tmp_path, monkeypatch)
    assert server.header_seconds is None  # a level 1 front: as before
    monkeypatch.setenv("ROOM_RECEIPTS_HEADER_SECONDS", "0")
    assert rr.header_seconds(True) is None
    for raw in ("x", "-1", "nan", "inf"):
        monkeypatch.setenv("ROOM_RECEIPTS_HEADER_SECONDS", raw)
        with pytest.raises(SystemExit):
            rr.header_seconds(True)


@pytest.mark.parametrize("plain", [False, True])
def test_a_drip_feed_client_is_dropped_at_the_head_deadline(tmp_path, monkeypatch, plain) -> None:
    # Each byte comes well inside the 300 s read bound; only the whole-head deadline can end it.
    monkeypatch.delenv("ROOM_RECEIPTS_READ_SECONDS", raising=False)
    monkeypatch.setenv("ROOM_RECEIPTS_HEADER_SECONDS", "3")
    ledger, _ = _ledger(tmp_path, monkeypatch)
    tls_port, plain_port = _miner_front(ledger, Upstream(), tmp_path)
    sock = socket.create_connection(("127.0.0.1", plain_port), timeout=5) if plain else _tls(tls_port)
    with sock:
        closed, took = _drip(sock, stop_after=15)
    assert closed and 2.5 <= took < 8


def test_without_the_head_deadline_a_drip_feed_client_holds_on(tmp_path, monkeypatch) -> None:
    # The control: the same client is still connected when only the per-read bound is on.
    monkeypatch.delenv("ROOM_RECEIPTS_READ_SECONDS", raising=False)
    monkeypatch.setenv("ROOM_RECEIPTS_HEADER_SECONDS", "0")
    ledger, _ = _ledger(tmp_path, monkeypatch)
    tls_port, _ = _miner_front(ledger, Upstream(), tmp_path)
    with _tls(tls_port) as sock:
        closed, _ = _drip(sock, stop_after=6)
    assert not closed


def test_the_head_deadline_starts_at_the_first_byte_so_keep_alive_waits_as_before(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ROOM_RECEIPTS_READ_SECONDS", "10")
    monkeypatch.setenv("ROOM_RECEIPTS_HEADER_SECONDS", "1")
    ledger, _ = _ledger(tmp_path, monkeypatch)
    tls_port, _ = _miner_front(ledger, Upstream(), tmp_path)
    with _tls(tls_port) as sock:
        for _ in range(2):
            time.sleep(1.5)  # idle past the head deadline, inside the read bound
            sock.sendall(_head("GET", "/room/attestation", []))
            assert _answer(sock)[0] == 200
