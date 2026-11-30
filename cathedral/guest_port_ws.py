"""Hotel-mediated WebSocket dial to 127.0.0.1:<port> inside a room (Polaris port-link).

After a successful Upgrade handshake to the guest localhost service, the hotel
holds a raw TCP socket and pumps RFC 6455 bytes unchanged (same shape as
terminal_ws on the broker).
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
from dataclasses import dataclass
from typing import Mapping

from cathedral.sandbox_provider import SandboxOpError

from cathedral.guest_port_http import (
    _BAD_HEADER,
    _runtime_has_own_kernel,
    _target,
)

# Headers the hotel never forwards into the guest dial.
_DROP_REQUEST = frozenset({
    "authorization", "connection", "keep-alive", "proxy-authenticate",
    "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
    "host", "content-length", "x-guest-target",
    "x-access-token", "x-api-key", "cookie",
})

_WS_FORWARD = frozenset({
    "sec-websocket-key", "sec-websocket-version", "sec-websocket-protocol",
    "sec-websocket-extensions", "origin",
})

_WS_HEAD_MAX = 64 << 10


@dataclass(frozen=True)
class GuestWsDial:
    """An upstream socket after a 101 from the guest localhost service."""

    sock: socket.socket
    rest: bytes  # bytes already read past the response head


def _forward_headers(headers: Mapping[str, str]) -> dict[str, str]:
    return {
        name: value
        for name, value in headers.items()
        if name.lower() not in _DROP_REQUEST and name.lower() in _WS_FORWARD
    }


def _read_http_head(sock: socket.socket) -> tuple[int, dict[str, str], bytes]:
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise OSError("connection closed before HTTP head")
        buf += chunk
        if len(buf) > _WS_HEAD_MAX:
            raise ValueError("handshake answer head too large")
    head, _, rest = buf.partition(b"\r\n\r\n")
    status = int(head.split(b"\r\n", 1)[0].split(b" ", 2)[1])
    headers: dict[str, str] = {}
    for line in head.split(b"\r\n")[1:]:
        if b":" not in line:
            continue
        name, value = line.split(b":", 1)
        headers[name.decode("latin-1").strip().lower()] = value.decode("latin-1").strip()
    return status, headers, rest


def _handshake_request(
    port: int,
    *,
    target: str,
    headers: Mapping[str, str],
    sec_websocket_key: str,
) -> bytes:
    if not sec_websocket_key:
        raise SandboxOpError("invalid_websocket", 400, "Sec-WebSocket-Key required")
    forwarded = _forward_headers(headers)
    lines = [
        f"GET {target} HTTP/1.1",
        f"Host: 127.0.0.1:{port}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {sec_websocket_key}",
        f"Sec-WebSocket-Version: {forwarded.get('sec-websocket-version', '13')}",
    ]
    for name, value in forwarded.items():
        if name.lower() in ("sec-websocket-key", "sec-websocket-version"):
            continue
        if _BAD_HEADER.search(name) or _BAD_HEADER.search(value):
            raise SandboxOpError("invalid_request", 400, "a header value holds a line break")
        lines.append(f"{name}: {value}")
    lines.append("")
    lines.append("")
    return "\r\n".join(lines).encode("latin-1")


def dial_loopback_ws(
    port: int,
    *,
    path: str,
    query: str = "",
    headers: Mapping[str, str] | None = None,
    sec_websocket_key: str,
    timeout_seconds: float = 30.0,
) -> GuestWsDial:
    """Open a WebSocket to 127.0.0.1:<port> in the current network namespace."""
    if port < 1 or port > 65535:
        raise SandboxOpError("invalid_port", 400, f"port must be 1..65535, got {port}")
    target = _target(path or "/", query or "")
    try:
        sock = socket.create_connection(("127.0.0.1", port), timeout=timeout_seconds)
    except OSError as exc:
        raise SandboxOpError(
            "port_unreachable",
            502,
            f"nothing answered on 127.0.0.1:{port}: {type(exc).__name__}",
        ) from exc
    sock.settimeout(timeout_seconds)
    try:
        sock.sendall(_handshake_request(port, target=target, headers=headers or {}, sec_websocket_key=sec_websocket_key))
        status, _hdr, rest = _read_http_head(sock)
        if status != 101:
            sock.close()
            raise SandboxOpError("port_ws_refused", status if 100 <= status <= 599 else 502,
                                 f"guest localhost answered {status} to the WebSocket handshake")
        sock.settimeout(None)
        return GuestWsDial(sock=sock, rest=rest)
    except SandboxOpError:
        raise
    except (OSError, ValueError) as exc:
        sock.close()
        raise SandboxOpError(
            "port_unreachable",
            502,
            f"nothing answered on 127.0.0.1:{port}: {type(exc).__name__}",
        ) from exc


_NSENTER_WS = r"""
import json, socket, sys
port = int(sys.argv[1])
target = sys.argv[2]
timeout = float(sys.argv[3])
header_count = int(sys.argv[4])
headers = {}
args = sys.argv[5:]
for i in range(header_count):
    headers[args[i * 2]] = args[i * 2 + 1]
key = headers.pop("Sec-WebSocket-Key", headers.pop("sec-websocket-key", ""))
ver = headers.pop("Sec-WebSocket-Version", headers.pop("sec-websocket-version", "13"))
lines = [
    f"GET {target} HTTP/1.1",
    f"Host: 127.0.0.1:{port}",
    "Upgrade: websocket",
    "Connection: Upgrade",
    f"Sec-WebSocket-Key: {key}",
    f"Sec-WebSocket-Version: {ver}",
]
for name, value in headers.items():
    lines += [f"{name}: {value}"]
lines += ["", ""]
req = "\r\n".join(lines).encode("latin-1")
try:
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    sock.sendall(req)
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise OSError("closed")
        buf += chunk
        if len(buf) > 65536:
            raise ValueError("head too large")
    head, _, rest = buf.partition(b"\r\n\r\n")
    status = int(head.split(b"\r\n", 1)[0].split(b" ", 2)[1])
    hdr = {}
    for line in head.split(b"\r\n")[1:]:
        if b":" in line:
            n, v = line.split(b":", 1)
            hdr[n.decode().strip().lower()] = v.decode().strip()
    meta = {"status": status, "headers": hdr, "rest_len": len(rest)}
    sys.stdout.buffer.write(json.dumps(meta).encode() + b"\n")
    sys.stdout.buffer.write(rest)
    sys.stdout.buffer.flush()
    import select
    rlist = [sock, sys.stdin.buffer]
    while True:
        readable, _, _ = select.select(rlist, [], [], None)
        if sock in readable:
            data = sock.recv(65536)
            if not data:
                break
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
        if sys.stdin.buffer in readable:
            data = sys.stdin.buffer.read1(65536)
            if not data:
                break
            sock.sendall(data)
    sock.close()
except Exception as exc:
    sys.stderr.write(f"{type(exc).__name__}: {exc}\n")
    sys.exit(2)
"""


def _ws_script_args(port: int, path: str, query: str, headers: Mapping[str, str], timeout: float) -> list[str]:
    target = _target(path or "/", query or "")
    forwarded = _forward_headers(headers)
    flat: list[str] = []
    for name, value in forwarded.items():
        flat.extend([name, value])
    return [str(port), target, str(timeout), str(len(forwarded)), *flat]


def dial_container_loopback_ws(
    container_id: str,
    port: int,
    *,
    path: str,
    query: str = "",
    headers: Mapping[str, str] | None = None,
    sec_websocket_key: str,
    timeout_seconds: float = 30.0,
    nsenter: str = "/usr/bin/nsenter",
    docker: str = "docker",
) -> GuestWsDial:
    """Dial a guest localhost WebSocket through the room's network namespace."""
    hdr = dict(headers or {})
    hdr.setdefault("Sec-WebSocket-Key", sec_websocket_key)
    hdr.setdefault("Sec-WebSocket-Version", "13")
    if port < 1 or port > 65535:
        raise SandboxOpError("invalid_port", 400, f"port must be 1..65535, got {port}")
    inspect = subprocess.run(
        [docker, "inspect", "--format",
         "{{.NetworkSettings.SandboxKey}} {{.State.Running}} {{.HostConfig.Runtime}}", container_id],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if inspect.returncode != 0:
        raise SandboxOpError("sandbox_not_found", 404, f"container {container_id} is gone")
    parts = inspect.stdout.strip().split()
    if len(parts) < 2 or parts[1].lower() != "true":
        raise SandboxOpError("sandbox_not_running", 409, "the room is not running")
    netns = parts[0]
    runtime = parts[2] if len(parts) > 2 else ""
    if _runtime_has_own_kernel(runtime):
        return _dial_in_room_ws(
            container_id, port, path=path, query=query, headers=hdr,
            timeout_seconds=timeout_seconds, docker=docker,
        )
    if not netns or netns == "<no":
        raise SandboxOpError("port_unreachable", 502, "the room has no network namespace to dial")
    if not os.path.exists(netns):
        raise SandboxOpError("port_unreachable", 502, f"room netns missing: {netns}")
    return _run_ws_subprocess(
        [nsenter, f"--net={netns}", sys.executable, "-c", _NSENTER_WS,
         *_ws_script_args(port, path, query, hdr, timeout_seconds)],
        port, timeout_seconds,
    )


def _dial_in_room_ws(
    container_id: str,
    port: int,
    *,
    path: str,
    query: str,
    headers: Mapping[str, str],
    timeout_seconds: float,
    docker: str,
) -> GuestWsDial:
    argv = [docker, "exec", "-i", container_id, "python3", "-c", _NSENTER_WS,
            *_ws_script_args(port, path, query, headers, timeout_seconds)]
    return _run_ws_subprocess(argv, port, timeout_seconds, in_room=True)


def _run_ws_subprocess(argv: list[str], port: int, timeout_seconds: float, *, in_room: bool = False) -> GuestWsDial:
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
    except FileNotFoundError as exc:
        tool = "docker" if in_room else "nsenter"
        raise SandboxOpError("port_unreachable", 502, f"{tool} is not installed on this hotel") from exc
    assert proc.stdout is not None and proc.stdin is not None
    head_line = proc.stdout.readline(_WS_HEAD_MAX)
    if not head_line:
        proc.kill()
        raise SandboxOpError("port_unreachable", 502, f"nothing answered on 127.0.0.1:{port}")
    try:
        meta = json.loads(head_line.decode("utf-8"))
        status = int(meta["status"])
        rest_len = int(meta.get("rest_len", 0))
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        proc.kill()
        raise SandboxOpError("port_unreachable", 502, "hotel dial returned a broken handshake") from exc
    if status != 101:
        proc.kill()
        raise SandboxOpError("port_ws_refused", status if 100 <= status <= 599 else 502,
                             f"guest localhost answered {status} to the WebSocket handshake")
    rest = proc.stdout.read(rest_len) if rest_len else b""
    return GuestWsDial(sock=_SubprocessWsSocket(proc, rest), rest=b"")


class _SubprocessWsSocket:
    """A socket-like wrapper over a subprocess WS relay (docker/nsenter rooms)."""

    def __init__(self, proc: subprocess.Popen[bytes], rest: bytes) -> None:
        self._proc = proc
        self._stdout = proc.stdout
        self._stdin = proc.stdin
        self._rest = rest
        self._lock = threading.Lock()
        self._closed = False

    def recv(self, size: int) -> bytes:
        if self._rest:
            out = self._rest[:size]
            self._rest = self._rest[size:]
            return out
        if self._stdout is None:
            return b""
        return self._stdout.read(size)

    def sendall(self, data: bytes) -> None:
        if self._stdin is None or self._closed:
            raise OSError("socket closed")
        with self._lock:
            self._stdin.write(data)
            self._stdin.flush()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            if self._stdin:
                self._stdin.close()
        except OSError:
            pass
        try:
            if self._stdout:
                self._stdout.close()
        except OSError:
            pass
        try:
            self._proc.kill()
            self._proc.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass

    def shutdown(self, _how: int) -> None:
        self.close()

    def settimeout(self, _value: float | None) -> None:
        pass


def pump_ws(
    guest,
    guest_read,
    upstream: GuestWsDial,
    *,
    idle_seconds: float = 600.0,
) -> None:
    """Copy raw WebSocket bytes between the guest connection and the room dial."""

    def pipe(dst, src, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                data = src.read(32 << 10) if hasattr(src, "read") else src.recv(32 << 10)
            except OSError:
                break
            if not data:
                break
            try:
                if hasattr(dst, "sendall"):
                    dst.sendall(data)
                else:
                    dst.write(data)
                    if hasattr(dst, "flush"):
                        dst.flush()
            except OSError:
                break

    stop = threading.Event()
    timer = threading.Timer(idle_seconds, stop.set)
    timer.daemon = True
    timer.start()
    # Bytes already past the guest localhost handshake head.
    if upstream.rest:
        try:
            if hasattr(guest, "sendall"):
                guest.sendall(upstream.rest)
            else:
                guest.write(upstream.rest)
        except OSError:
            upstream.sock.close()
            timer.cancel()
            return

    class _RestReader:
        def __init__(self, initial: bytes, inner) -> None:
            self._buf = initial
            self._inner = inner

        def read(self, n: int) -> bytes:
            if self._buf:
                out = self._buf[:n]
                self._buf = self._buf[n:]
                return out
            return self._inner.read(n)

        def recv(self, n: int) -> bytes:
            return self.read(n)

    if guest_read is guest:
        from_client = guest
    else:
        from_client = _RestReader(b"", guest_read)
    t1 = threading.Thread(target=pipe, args=(upstream.sock, from_client, stop), daemon=True)
    t2 = threading.Thread(target=pipe, args=(guest, upstream.sock, stop), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    timer.cancel()
    upstream.sock.close()