"""Regression tests for AB#1108: no bare select.select() 1024-FD ceiling in production servers."""

from __future__ import annotations

import base64
import contextlib
import importlib.util
import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from cathedral import agent_websocket as ws
from cathedral.agent_profile import agent_create_body
from cathedral.guest_port_http import _capture
from cathedral.guest_port_ws import _NSENTER_WS, _read_pipe_chunk, _run_ws_subprocess, _ws_script_args
from cathedral.sandbox_api import ApiKey, QuotaLimits
from cathedral.sandbox_provider import InMemorySandboxProvider
from cathedral.sandbox_server import SandboxApplication, run

ROOT = Path(__file__).resolve().parent.parent
PROD_DIRS = ("cathedral", "room-kit", "broker")


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@contextlib.contextmanager
def _above_fd_1024():
    """Hold /dev/null descriptors until every new descriptor is guaranteed >= 1024."""
    if os.name != "posix":
        pytest.skip("POSIX FD_SETSIZE regression requires Linux/POSIX")
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = 1250
    if hard != resource.RLIM_INFINITY and hard < want:
        pytest.skip(f"RLIMIT_NOFILE hard limit ({hard}) too low for FD >= 1024 test")
    raised = soft < want
    if raised:
        resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    held: list[int] = []
    try:
        while not held or held[-1] < 1050:
            held.append(os.open(os.devnull, os.O_RDONLY))
        yield held[-1]
    finally:
        for fd in held:
            os.close(fd)
        if raised:
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


def test_no_bare_select_select_in_production_modules() -> None:
    """No production Python module under cathedral/, room-kit/, or broker/ may call select.select."""
    offenders: list[str] = []
    for rel_dir in PROD_DIRS:
        base = ROOT / rel_dir
        if not base.exists():
            continue
        for path in sorted(base.rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            for lineno, line in enumerate(text.splitlines(), start=1):
                if "select.select(" in line:
                    offenders.append(f"{path.relative_to(ROOT)}:{lineno}: {line.strip()}")
    assert offenders == [], "bare select.select() calls remain:\n" + "\n".join(offenders)


def test_room_receipts_client_gone_works_above_fd_1024() -> None:
    rr = _load_module("room_receipts_ab1108", ROOT / "room-kit" / "room_receipts.py")
    with _above_fd_1024():
        srv, cli = socket.socketpair()
        try:
            assert srv.fileno() >= 1024
            handler = object.__new__(rr.Handler)
            handler.connection = srv

            # Open and silent -> not gone.
            assert handler.client_gone() is False

            # Pipelined bytes -> readable, not EOF, still not gone.
            cli.sendall(b"GET / HTTP/1.1\r\n")
            assert handler.client_gone() is False

            # Check no epoll/selector FD leak across repeated polls.
            fd_dir = Path("/proc/self/fd")
            if fd_dir.exists():
                before = len(list(fd_dir.iterdir()))
                for _ in range(20):
                    assert handler.client_gone() is False
                after = len(list(fd_dir.iterdir()))
                assert after <= before

            # Drain pipelined bytes, then close peer -> gone.
            assert srv.recv(64) == b"GET / HTTP/1.1\r\n"
            cli.close()
            assert handler.client_gone() is True

            # TLS-like socket where MSG_PEEK raises ValueError -> returns False without raising.
            class _NoPeekSocket:
                def fileno(self) -> int:
                    return srv.fileno()

                def recv(self, _n: int, _flags: int = 0) -> bytes:
                    raise ValueError("non-zero flags not allowed on SSLSocket")

            handler.connection = _NoPeekSocket()
            assert handler.client_gone() is False
        finally:
            cli.close()
            srv.close()


def test_guest_port_http_capture_works_above_fd_1024() -> None:
    with _above_fd_1024():
        completed = _capture(
            [sys.executable, "-c", "import sys; sys.stdout.write('ok-1024'); sys.stderr.write('warn-1024')"],
            input=b"",
            timeout=5.0,
            limit=4096,
        )
    assert completed.returncode == 0
    assert completed.stdout == b"ok-1024"
    assert completed.stderr == b"warn-1024"


def test_guest_port_ws_read_pipe_and_relay_work_above_fd_1024() -> None:
    ws_key = base64.b64encode(b"ab1108-ws-high-fd").decode()

    class _WsEchoHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_GET(self):  # noqa: N802
            key = self.headers.get("Sec-WebSocket-Key", "")
            self.wfile.write(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {ws.accept_key(key)}\r\n\r\n"
                ).encode()
            )
            self.wfile.flush()
            data = self.connection.recv(16)
            if data:
                self.connection.sendall(data.upper())

    with _above_fd_1024():
        # 1. Direct _read_pipe_chunk on a pipe with FD >= 1024 (data, timeout, EOF).
        r_fd, w_fd = os.pipe()
        assert r_fd >= 1024
        r_file = os.fdopen(r_fd, "rb", buffering=0)
        try:
            assert _read_pipe_chunk(r_file, 64, time.monotonic() + 0.05) is None
            os.write(w_fd, b"chunk-1024")
            assert _read_pipe_chunk(r_file, 64, time.monotonic() + 2.0) == b"chunk-1024"
            os.close(w_fd)
            w_fd = -1
            assert _read_pipe_chunk(r_file, 64, time.monotonic() + 2.0) == b""
        finally:
            if w_fd >= 0:
                os.close(w_fd)
            r_file.close()

        # 2. Full _run_ws_subprocess + _NSENTER_WS relay with FDs >= 1024.
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _WsEchoHandler)
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            port = httpd.server_address[1]
            argv = [
                sys.executable,
                "-c",
                _NSENTER_WS,
                *_ws_script_args(port, "/ws", "", {"Sec-WebSocket-Key": ws_key}, 5.0),
            ]
            dial = _run_ws_subprocess(argv, port, 5.0)
            try:
                dial.sock.sendall(b"ping1024")
                assert dial.sock.recv(16) == b"PING1024"
            finally:
                dial.sock.close()
        finally:
            httpd.shutdown()
            httpd.server_close()
            t.join(timeout=2.0)


def test_hippius_signer_server_works_above_fd_1024() -> None:
    hs = _load_module("hippius_signer_ab1108", ROOT / "broker" / "hippius_signer" / "hippius_signer.py")

    class _StubSigner:
        def handle_line(self, line: bytes | None) -> dict[str, object]:
            return {"ok": True, "echo": (line or b"").decode("utf-8", "replace")}

    sock_dir = tempfile.mkdtemp(prefix="hs1024-")
    sock_path = os.path.join(sock_dir, "s.sock")
    try:
        with _above_fd_1024():
            listener = hs.bind_listener(sock_path)
            assert listener.fileno() >= 1024
            server = hs.Server(_StubSigner(), listener, read_timeout_s=2.0)
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_s": 0.05}, daemon=True)
            thread.start()
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
                    cli.settimeout(3.0)
                    cli.connect(sock_path)
                    cli.sendall(b'{"op":"status"}\n')
                    resp = cli.recv(4096)
                assert json.loads(resp.decode("utf-8")) == {"ok": True, "echo": '{"op":"status"}'}
            finally:
                server.shutdown()
                thread.join(timeout=2.0)
                listener.close()
    finally:
        shutil.rmtree(sock_dir, ignore_errors=True)


def test_sandbox_server_pty_ws_pump_works_above_fd_1024() -> None:
    class _FakePty:
        def __init__(self, on_output, on_exit):
            self._on_output = on_output
            self._on_exit = on_exit
            self._closed = False

        def write(self, data: bytes) -> None:
            self._on_output(data.upper())

        def resize(self, cols: int, rows: int) -> None:
            pass

        def close(self) -> None:
            if not self._closed:
                self._closed = True
                self._on_exit(0)

    class _FakePtyProvider(InMemorySandboxProvider):
        def create_terminal(self, sandbox_id, *, cols=None, rows=None, mode=None, spawn=None):
            if mode == "pty":
                spawn = lambda _c, _r, on_out, on_exit: _FakePty(on_out, on_exit)  # noqa: E731
            return super().create_terminal(sandbox_id, cols=cols, rows=rows, mode=mode, spawn=spawn)

    auth = {"Authorization": "Bearer agent-k1"}
    provider = _FakePtyProvider(
        keys=[ApiKey(key="agent-k1", project="agent", max_running=8)],
        limits=QuotaLimits(running_sandboxes=10, vcpu=20, memory_gib=40),
        base_url="http://127.0.0.1",
    )
    app = SandboxApplication(provider)
    with _above_fd_1024():
        httpd, (host, port) = run(app, host="127.0.0.1", port=0)
        assert httpd.fileno() >= 1024
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            sid = json.loads(app.dispatch("POST", "/v1/sandboxes", auth, json.dumps(agent_create_body()).encode()).body)["id"]
            r = app.dispatch("POST", f"/v1/sandboxes/{sid}/terminals", auth, json.dumps({"mode": "pty", "cols": 80, "rows": 24}).encode())
            assert r.status == 201, r.body
            tid = json.loads(r.body)["id"]
            ticket = json.loads(app.dispatch("POST", f"/v1/sandboxes/{sid}/access-tickets", auth, b"{}").body)["ticket"]

            sock = socket.create_connection((host, int(port)), timeout=5)
            try:
                assert sock.fileno() >= 1024
                req, _ = ws.iter_client_handshake(f"/v1/sandboxes/{sid}/terminals/{tid}/ws", f"{host}:{port}", ticket=ticket)
                sock.sendall(req)
                head = b""
                while b"\r\n\r\n" not in head:
                    head += sock.recv(1)
                assert b" 101 " in head.split(b"\r\n", 1)[0]

                # Send a masked PING and binary payload; verify PONG and uppercased output come back.
                sock.sendall(ws.encode_frame(b"hi", opcode=ws.OP_PING, masked=True))
                sock.sendall(ws.encode_frame(b"echo1024", opcode=ws.OP_BINARY, masked=True))

                buf = bytearray()
                got_pong = False
                got_out = bytearray()
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and (not got_pong or b"ECHO1024" not in got_out):
                    chunk = sock.recv(4096)
                    assert chunk
                    buf.extend(chunk)
                    frames, buf = ws.decode_frames(buf)
                    for op, payload in frames:
                        if op == ws.OP_PONG and payload == b"hi":
                            got_pong = True
                        elif op == ws.OP_BINARY:
                            got_out.extend(payload)
                assert got_pong is True
                assert b"ECHO1024" in got_out

                sock.sendall(ws.encode_frame(struct.pack("!H", 1000) + b"done", opcode=ws.OP_CLOSE, masked=True))
            finally:
                sock.close()
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=2.0)
            provider.close()
