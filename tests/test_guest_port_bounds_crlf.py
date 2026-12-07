"""Security and positive-control tests for guest_port_ws & guest_port_http bounds and CRLF guards (F-06)."""

from __future__ import annotations

import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cathedral import guest_port_http as gph
from cathedral import guest_port_ws as gpw
from cathedral.sandbox_provider import SandboxOpError


def _patch_run(monkeypatch, gph, fake) -> None:
    """Fake both the docker inspect (subprocess.run) and the bounded dial capture."""
    monkeypatch.setattr(gph.subprocess, "run", fake)
    monkeypatch.setattr(gph, "_capture", lambda argv, **kwargs: fake(argv, **kwargs))


# ---- Positive controls -------------------------------------------------------


def test_ws_subprocess_positive_control_inline_and_delayed_rest() -> None:
    """Valid 101 JSON + rest bytes (inline and split across writes) streams cleanly."""
    script = (
        "import json, sys, time\n"
        "meta = {'status': 101, 'headers': {'sec-websocket-accept': 'ok'}, 'rest_len': 8}\n"
        "sys.stdout.buffer.write(json.dumps(meta).encode() + b'\\nHEAD')\n"
        "sys.stdout.buffer.flush()\n"
        "time.sleep(0.05)\n"
        "sys.stdout.buffer.write(b'TAIL')\n"
        "sys.stdout.buffer.flush()\n"
        "data = sys.stdin.buffer.read(4)\n"
        "sys.stdout.buffer.write(data.upper())\n"
        "sys.stdout.buffer.flush()\n"
    )
    dial = gpw._run_ws_subprocess([sys.executable, "-c", script], 8080, timeout_seconds=3.0)  # noqa: SLF001
    try:
        assert dial.headers["sec-websocket-accept"] == "ok"
        assert dial.sock.recv(8) == b"HEADTAIL"
        dial.sock.sendall(b"ping")
        assert dial.sock.recv(4) == b"PING"
    finally:
        dial.sock.close()


def test_handshake_request_and_script_args_positive_control() -> None:
    req = gpw._handshake_request(  # noqa: SLF001
        8080,
        target="/ws/stream?room=1",
        headers={"Sec-WebSocket-Version": "13", "Origin": "https://cathedral.computer"},
        sec_websocket_key="dGhlIHNhbXBsZSBub25jZQ==",
    )
    assert req.startswith(b"GET /ws/stream?room=1 HTTP/1.1\r\n")
    assert b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" in req

    args = gpw._ws_script_args(  # noqa: SLF001
        8080,
        "/ws/stream",
        "room=1",
        {"Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version": "13"},
        5.0,
    )
    assert args[:3] == ["8080", "/ws/stream?room=1", "5.0"]


# ---- WebSocket subprocess OOM & hang guards ----------------------------------


@pytest.mark.parametrize("bad_rest_len", [-1, -100, gpw._WS_HEAD_MAX + 1, 10_000_000_000])
def test_ws_subprocess_rejects_unbounded_or_negative_rest_len(bad_rest_len: int) -> None:
    script = (
        "import json, sys\n"
        f"meta = {{'status': 101, 'headers': {{}}, 'rest_len': {bad_rest_len}}}\n"
        "sys.stdout.buffer.write(json.dumps(meta).encode() + b'\\n')\n"
        "sys.stdout.buffer.flush()\n"
    )
    with pytest.raises(SandboxOpError) as err:
        gpw._run_ws_subprocess([sys.executable, "-c", script], 8080, timeout_seconds=2.0)  # noqa: SLF001
    assert err.value.code == "port_unreachable"
    assert err.value.http_status == 502


def test_ws_subprocess_times_out_when_guest_hangs_before_head() -> None:
    script = "import time; time.sleep(30)"
    started = time.monotonic()
    with pytest.raises(SandboxOpError) as err:
        gpw._run_ws_subprocess([sys.executable, "-c", script], 8080, timeout_seconds=0.25)  # noqa: SLF001
    elapsed = time.monotonic() - started
    assert err.value.code == "port_unreachable"
    assert elapsed < 2.0


def test_ws_subprocess_times_out_when_guest_stalls_during_rest() -> None:
    script = (
        "import json, sys, time\n"
        "meta = {'status': 101, 'headers': {}, 'rest_len': 64}\n"
        "sys.stdout.buffer.write(json.dumps(meta).encode() + b'\\nPARTIAL')\n"
        "sys.stdout.buffer.flush()\n"
        "time.sleep(30)\n"
    )
    started = time.monotonic()
    with pytest.raises(SandboxOpError) as err:
        gpw._run_ws_subprocess([sys.executable, "-c", script], 8080, timeout_seconds=0.25)  # noqa: SLF001
    elapsed = time.monotonic() - started
    assert err.value.code == "port_unreachable"
    assert elapsed < 2.0


def test_ws_subprocess_rejects_oversized_head_without_newline() -> None:
    script = f"import sys; sys.stdout.buffer.write(b'A' * ({gpw._WS_HEAD_MAX} + 1024)); sys.stdout.buffer.flush()"  # noqa: SLF001
    with pytest.raises(SandboxOpError) as err:
        gpw._run_ws_subprocess([sys.executable, "-c", script], 8080, timeout_seconds=2.0)  # noqa: SLF001
    assert err.value.code == "port_unreachable"


def test_ws_subprocess_rejects_crlf_in_guest_response_headers() -> None:
    script = (
        "import json, sys\n"
        "meta = {'status': 101, 'headers': {'x-evil': 'ok\\r\\nSet-Cookie: pwn=1'}, 'rest_len': 0}\n"
        "sys.stdout.buffer.write(json.dumps(meta).encode() + b'\\n')\n"
        "sys.stdout.buffer.flush()\n"
    )
    with pytest.raises(SandboxOpError) as err:
        gpw._run_ws_subprocess([sys.executable, "-c", script], 8080, timeout_seconds=2.0)  # noqa: SLF001
    assert err.value.code == "port_unreachable"


# ---- CRLF HTTP request smuggling guards --------------------------------------


@pytest.mark.parametrize(
    "kwargs",
    [
        {"target": "/ws HTTP/1.1\r\nX-Injected: 1", "headers": {}, "sec_websocket_key": "abc"},
        {"target": "/ws\nX-Injected: 1", "headers": {}, "sec_websocket_key": "abc"},
        {"target": "/ws with space", "headers": {}, "sec_websocket_key": "abc"},
        {"target": "/ws", "headers": {}, "sec_websocket_key": "abc\r\nX-Injected: 1"},
        {"target": "/ws", "headers": {"Sec-WebSocket-Version": "13\r\nX-Injected: 1"}, "sec_websocket_key": "abc"},
        {"target": "/ws", "headers": {"Origin": "https://a.test\r\nX-Injected: 1"}, "sec_websocket_key": "abc"},
    ],
)
def test_ws_handshake_request_rejects_crlf_smuggling(kwargs: dict) -> None:
    with pytest.raises(SandboxOpError) as err:
        gpw._handshake_request(8080, **kwargs)  # noqa: SLF001
    assert err.value.code == "invalid_request"
    assert err.value.http_status == 400


def test_ws_script_args_rejects_crlf_in_key_version_and_target() -> None:
    with pytest.raises(SandboxOpError) as err:
        gpw._ws_script_args(8080, "/ok", "", {"Sec-WebSocket-Key": "k\r\nEvil: 1"}, 5.0)  # noqa: SLF001
    assert err.value.code == "invalid_request"

    with pytest.raises(SandboxOpError) as err:
        gpw._ws_script_args(8080, "/ok\r\nGET /admin HTTP/1.1", "", {"Sec-WebSocket-Key": "k"}, 5.0)  # noqa: SLF001
    assert err.value.code == "invalid_request"


# ---- HTTP guest proxy bounds & CRLF guards -----------------------------------


def test_http_target_and_headers_reject_crlf_and_spaces() -> None:
    with pytest.raises(SandboxOpError) as err:
        gph._target("/ok HTTP/1.1\r\nX-Evil: 1", "")  # noqa: SLF001
    assert err.value.code == "invalid_request"

    with pytest.raises(SandboxOpError) as err:
        gph._request_headers({"X-Custom": "val\r\nInjected: 1"})  # noqa: SLF001
    assert err.value.code == "invalid_request"


@pytest.mark.parametrize("bad_len", [-1, 5, gph._HTTP_RESPONSE_MAX + 1])
def test_http_run_dial_rejects_invalid_body_len(monkeypatch: pytest.MonkeyPatch, bad_len: int) -> None:
    class _Done:
        returncode = 0
        stderr = b""
        stdout = json.dumps({"status": 200, "headers": [], "body_len": bad_len}).encode() + b"\nhi"

    _patch_run(monkeypatch, gph, lambda *a, **k: _Done())
    with pytest.raises(SandboxOpError) as err:
        gph._run_dial(["fake"], 8080, body=b"", timeout_seconds=5.0)  # noqa: SLF001
    assert err.value.code == "port_unreachable"


def test_http_dial_loopback_enforces_response_size_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):  # noqa: N802
            body = b"X" * 128 if self.path == "/big" else b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        monkeypatch.setattr(gph, "_HTTP_RESPONSE_MAX", 64)
        # Positive control within cap
        res = gph.dial_loopback(port, method="GET", path="/ok")
        assert res.status == 200 and res.body == b"ok"
        # Over cap rejected
        with pytest.raises(SandboxOpError) as err:
            gph.dial_loopback(port, method="GET", path="/big")
        assert err.value.code == "port_response_too_large"
        assert err.value.http_status == 502
    finally:
        server.shutdown()
        server.server_close()


# ---- hotel-side capture of the dial's stdout (gVisor guest controls it) -------


def test_capture_positive_control_round_trips_stdin_and_exit_code() -> None:
    script = "import sys; d = sys.stdin.buffer.read(); sys.stdout.buffer.write(d[::-1]); sys.stderr.write('e' * 9000); sys.exit(3)"
    done = gph._capture([sys.executable, "-c", script], input=b"abc", timeout=10.0, limit=16)  # noqa: SLF001
    assert done.returncode == 3
    assert done.stdout == b"cba"
    assert len(done.stderr) == gph._STDERR_KEEP  # noqa: SLF001 - stderr kept bounded too


def test_capture_kills_a_dial_that_writes_past_the_limit() -> None:
    # A hostile guest python3 writing without end: the hotel stops at the limit.
    script = "import sys\nwhile True: sys.stdout.buffer.write(b'x' * 65536)"
    started = time.monotonic()
    with pytest.raises(gph._OutputTooLarge):  # noqa: SLF001
        gph._capture([sys.executable, "-c", script], input=b"", timeout=10.0, limit=1 << 20)  # noqa: SLF001
    assert time.monotonic() - started < 9.0


def test_capture_times_out_a_silent_dial() -> None:
    import subprocess

    with pytest.raises(subprocess.TimeoutExpired):
        gph._capture([sys.executable, "-c", "import time; time.sleep(30)"], input=b"", timeout=0.5, limit=64)  # noqa: SLF001


def test_run_dial_maps_oversized_guest_output_to_too_large(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gph, "_HTTP_RESPONSE_MAX", 1024)
    monkeypatch.setattr(gph, "_HTTP_HEAD_MAX", 1024)
    script = "import sys\nwhile True: sys.stdout.buffer.write(b'x' * 65536)"
    with pytest.raises(SandboxOpError) as err:
        gph._run_dial([sys.executable, "-c", script], 8080, body=b"", timeout_seconds=5.0, in_room=True)  # noqa: SLF001
    assert err.value.code == "port_response_too_large"
    assert err.value.http_status == 502


def test_dial_script_carries_the_hotel_cap() -> None:
    assert "@RESPONSE_MAX@" not in gph._NSENTER_SCRIPT  # noqa: SLF001
    assert f"response.read({gph._HTTP_RESPONSE_MAX} + 1)" in gph._NSENTER_SCRIPT  # noqa: SLF001
