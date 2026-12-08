"""Hotel-mediated WebSocket dial to 127.0.0.1:<port> inside a room (Polaris port-link).

After a successful Upgrade handshake to the guest localhost service, the hotel
holds a raw TCP socket and pumps RFC 6455 bytes unchanged (same shape as
terminal_ws on the broker).
"""

from __future__ import annotations

import json
import os
import selectors
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Mapping

from cathedral.sandbox_provider import SandboxOpError

from cathedral.guest_port_http import (
    _BAD_HEADER,
    _BAD_TARGET,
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

# Sec-WebSocket-Extensions is not forwarded: the hotel pumps raw bytes and the
# broker relays no extension answer, so a negotiated extension (permessage-deflate
# sets RSV1) would leave the client reading frames it never agreed to.
_WS_FORWARD = frozenset({
    "sec-websocket-key", "sec-websocket-version", "sec-websocket-protocol",
    "origin",
})

_WS_HEAD_MAX = 64 << 10

# Live-socket bounds. A port socket is a long-lived hold on a thread and, for
# docker rooms, an nsenter or docker-exec process, so each is capped and ended
# when the room or the key behind it goes away.
PORT_WS_MAX_PER_ROOM = 16
PORT_WS_MAX_PER_HOTEL = 256
# No socket outlives this, busy or idle: a grant that was revoked or a room
# whose state this hotel cannot see still ends within it.
PORT_WS_MAX_SESSION_SECONDS = 2 * 60 * 60
# How often a live socket re-checks the room and the key (the checks the HTTP
# port route makes per request). At most this long after the room goes away or
# the key is revoked, the socket is closed.
PORT_WS_RECHECK_SECONDS = 5.0


class PortSocketLimiter:
    """Counts open port sockets per room and per hotel. Thread safe.

    acquire() before any docker or nsenter call; release() in a finally, so
    every exit path (refused dial, failed 101 write, abnormal close) frees it.
    """

    def __init__(self, per_room: int = PORT_WS_MAX_PER_ROOM, per_hotel: int = PORT_WS_MAX_PER_HOTEL) -> None:
        self.per_room = per_room
        self.per_hotel = per_hotel
        self._lock = threading.Lock()
        self._rooms: dict[str, int] = {}
        self._total = 0

    def acquire(self, room: str) -> str | None:
        """Take a slot. None on success, else the typed code that refuses."""
        with self._lock:
            if self._total >= self.per_hotel:
                return "port_sockets_hotel_limit"
            if self._rooms.get(room, 0) >= self.per_room:
                return "port_sockets_room_limit"
            self._rooms[room] = self._rooms.get(room, 0) + 1
            self._total += 1
            return None

    def release(self, room: str) -> None:
        with self._lock:
            n = self._rooms.get(room, 0)
            if n <= 0:
                return
            self._total -= 1
            if n == 1:
                del self._rooms[room]
            else:
                self._rooms[room] = n - 1

    def counts(self) -> tuple[int, int]:
        """(open total, rooms holding any), for tests."""
        with self._lock:
            return self._total, len(self._rooms)


@dataclass(frozen=True)
class GuestWsDial:
    """An upstream socket after a 101 from the guest localhost service."""

    sock: socket.socket
    rest: bytes  # bytes already read past the response head
    # The guest's own handshake answer headers (lower-case names).
    headers: Mapping[str, str] = field(default_factory=dict)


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
        k = name.decode("latin-1").strip().lower()
        v = value.decode("latin-1").strip()
        if _BAD_HEADER.search(k) or _BAD_HEADER.search(v):
            raise ValueError("control character in a guest header")
        headers[k] = v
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
    if _BAD_TARGET.search(target):
        raise SandboxOpError("invalid_request", 400, "request target holds whitespace or a control character")
    if _BAD_HEADER.search(sec_websocket_key):
        raise SandboxOpError("invalid_request", 400, "a header value holds a line break")
    forwarded = _forward_headers(headers)
    for name, value in forwarded.items():
        if _BAD_HEADER.search(name) or _BAD_HEADER.search(value):
            raise SandboxOpError("invalid_request", 400, "a header value holds a line break")
    ws_version = next(
        (v for k, v in forwarded.items() if k.lower() == "sec-websocket-version"),
        "13",
    )
    lines = [
        f"GET {target} HTTP/1.1",
        f"Host: 127.0.0.1:{port}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {sec_websocket_key}",
        f"Sec-WebSocket-Version: {ws_version}",
    ]
    for name, value in forwarded.items():
        if name.lower() in ("sec-websocket-key", "sec-websocket-version"):
            continue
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
        status, answer, rest = _read_http_head(sock)
        if status != 101:
            sock.close()
            raise SandboxOpError("port_ws_refused", 502, "the guest service refused the WebSocket handshake")
        sock.settimeout(None)
        return GuestWsDial(sock=sock, rest=rest, headers=answer)
    except SandboxOpError:
        raise
    except Exception as exc:  # noqa: BLE001 a malformed guest answer must not escape as a traceback
        sock.close()
        raise SandboxOpError(
            "port_unreachable",
            502,
            f"nothing answered on 127.0.0.1:{port}: {type(exc).__name__}",
        ) from None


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
    import selectors
    with selectors.DefaultSelector() as sel:
        sel.register(sock, selectors.EVENT_READ)
        sel.register(sys.stdin.buffer, selectors.EVENT_READ)
        done = False
        while not done:
            for key, _ in sel.select():
                if key.fileobj is sock:
                    data = sock.recv(65536)
                    if not data:
                        done = True
                        break
                    sys.stdout.buffer.write(data)
                    sys.stdout.buffer.flush()
                else:
                    data = sys.stdin.buffer.read1(65536)
                    if not data:
                        done = True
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
        if _BAD_HEADER.search(name) or _BAD_HEADER.search(value):
            raise SandboxOpError("invalid_request", 400, "a header value holds a line break")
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
    try:
        inspect = subprocess.run(
            [docker, "inspect", "--format",
             "{{.NetworkSettings.SandboxKey}} {{.State.Running}} {{.HostConfig.Runtime}}", container_id],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        raise SandboxOpError("port_unreachable", 502, "the hotel could not inspect the room") from None
    if inspect.returncode != 0:
        raise SandboxOpError("sandbox_not_found", 404, "the room's container is gone")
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
        raise SandboxOpError("port_unreachable", 502, "the room's network namespace is missing")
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


def _kill_and_reap(proc: subprocess.Popen[bytes]) -> None:
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=2)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _read_pipe_chunk(stream, max_bytes: int, deadline: float) -> bytes | None:
    """Wait up to *deadline* for *stream* to become readable, then read up to *max_bytes*.

    Returns b"" on EOF, None on timeout.
    """
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return None
    with selectors.DefaultSelector() as sel:
        sel.register(stream, selectors.EVENT_READ)
        if not sel.select(remaining):
            return None
    return stream.read(max_bytes)


def _run_ws_subprocess(argv: list[str], port: int, timeout_seconds: float, *, in_room: bool = False) -> GuestWsDial:
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            # The relay's stderr names the guest's exception text; nothing reads
            # it, so it must not sit in a pipe either.
            stderr=subprocess.DEVNULL,
            bufsize=0,
        )
    except FileNotFoundError as exc:
        tool = "docker" if in_room else "nsenter"
        raise SandboxOpError("port_unreachable", 502, f"{tool} is not installed on this hotel") from exc
    assert proc.stdout is not None and proc.stdin is not None
    deadline = time.monotonic() + max(float(timeout_seconds), 0.1)
    buf = b""
    while b"\n" not in buf:
        room_left = _WS_HEAD_MAX + 1 - len(buf)
        if room_left <= 0:
            _kill_and_reap(proc)
            raise SandboxOpError("port_unreachable", 502, "hotel dial returned a broken handshake")
        chunk = _read_pipe_chunk(proc.stdout, min(4096, room_left), deadline)
        if chunk is None:
            _kill_and_reap(proc)
            raise SandboxOpError("port_unreachable", 502, f"dial timed out on 127.0.0.1:{port}")
        if not chunk:
            _kill_and_reap(proc)
            raise SandboxOpError("port_unreachable", 502, f"nothing answered on 127.0.0.1:{port}")
        buf += chunk
    head_line, _, already_rest = buf.partition(b"\n")
    if len(head_line) > _WS_HEAD_MAX:
        _kill_and_reap(proc)
        raise SandboxOpError("port_unreachable", 502, "hotel dial returned a broken handshake")
    try:
        meta = json.loads(head_line.decode("utf-8"))
        status = int(meta["status"])
        rest_len = int(meta.get("rest_len", 0))
        answer = {str(k).lower(): str(v) for k, v in dict(meta.get("headers") or {}).items()}
        if rest_len < 0 or rest_len > _WS_HEAD_MAX:
            raise ValueError("rest_len out of range")
        if any(_BAD_HEADER.search(k) or _BAD_HEADER.search(v) for k, v in answer.items()):
            raise ValueError("control character in a guest header")
    except (KeyError, TypeError, ValueError, AttributeError, json.JSONDecodeError) as exc:
        _kill_and_reap(proc)
        raise SandboxOpError("port_unreachable", 502, "hotel dial returned a broken handshake") from exc
    if status != 101:
        _kill_and_reap(proc)
        raise SandboxOpError("port_ws_refused", 502, "the guest service refused the WebSocket handshake")
    rest_buf = bytearray(already_rest)
    while len(rest_buf) < rest_len:
        chunk = _read_pipe_chunk(proc.stdout, min(4096, rest_len - len(rest_buf)), deadline)
        if chunk is None:
            _kill_and_reap(proc)
            raise SandboxOpError("port_unreachable", 502, f"dial timed out on 127.0.0.1:{port}")
        if not chunk:
            _kill_and_reap(proc)
            raise SandboxOpError("port_unreachable", 502, "hotel dial returned a broken handshake")
        rest_buf.extend(chunk)
    return GuestWsDial(sock=_SubprocessWsSocket(proc, bytes(rest_buf)), rest=b"", headers=answer)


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
        # Kill first: a thread blocked reading stdout then sees EOF at once.
        try:
            self._proc.kill()
        except OSError:
            pass
        try:
            if self._stdin:
                self._stdin.close()
        except OSError:
            pass
        try:
            self._proc.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass
        try:
            if self._stdout:
                self._stdout.close()
        except OSError:
            pass

    def shutdown(self, _how: int) -> None:
        self.close()

    def settimeout(self, _value: float | None) -> None:
        pass


def _close_both_ends(sock) -> None:
    """Unblock any thread reading *sock*, then close it.

    shutdown() first: on Linux, close() from one thread does not wake a recv()
    blocked in another.
    """
    shutdown = getattr(sock, "shutdown", None)
    if shutdown is not None:
        try:
            shutdown(socket.SHUT_RDWR)
        except (OSError, ValueError):
            pass
    try:
        sock.close()
    except OSError:
        pass


def pump_ws(
    guest,
    guest_read,
    upstream: GuestWsDial,
    *,
    idle_seconds: float = 600.0,
    max_session_seconds: float = PORT_WS_MAX_SESSION_SECONDS,
    still_valid: Callable[[], bool] | None = None,
    recheck_seconds: float = PORT_WS_RECHECK_SECONDS,
) -> str:
    """Copy raw WebSocket bytes between the guest connection and the room dial.

    Ends, and closes BOTH sides, as soon as one of these happens, and returns
    why ("peer_closed", "idle", "session_bound", "revoked"):
    either direction ends; no byte moved for *idle_seconds*; *max_session_seconds*
    passed since the start (busy or not); *still_valid* (asked every
    *recheck_seconds*, on the calling thread) answered False or raised.
    Closing the far side is what unblocks the other direction's read, so an
    abandoned socket never pins a thread or an nsenter process.
    """
    done = threading.Event()
    started = time.monotonic()
    last_moved = [started]
    last_check = [started]

    def pipe(dst, src) -> None:
        try:
            while not done.is_set():
                try:
                    data = src.read(32 << 10) if hasattr(src, "read") else src.recv(32 << 10)
                except (OSError, ValueError):
                    break
                if not data:
                    break
                last_moved[0] = time.monotonic()
                try:
                    if hasattr(dst, "sendall"):
                        dst.sendall(data)
                    else:
                        dst.write(data)
                        if hasattr(dst, "flush"):
                            dst.flush()
                except (OSError, ValueError):
                    break
        finally:
            done.set()

    # Bytes already past the guest localhost handshake head.
    if upstream.rest:
        try:
            if hasattr(guest, "sendall"):
                guest.sendall(upstream.rest)
            else:
                guest.write(upstream.rest)
        except OSError:
            _close_both_ends(upstream.sock)
            return "peer_closed"

    from_client = guest if guest_read is guest else guest_read
    threading.Thread(target=pipe, args=(upstream.sock, from_client), daemon=True).start()
    threading.Thread(target=pipe, args=(guest, upstream.sock), daemon=True).start()
    reason = "peer_closed"
    while not done.is_set():
        now = time.monotonic()
        if now - started >= max_session_seconds:
            reason = "session_bound"
            break
        if now - last_moved[0] >= idle_seconds:
            reason = "idle"
            break
        wait = min(
            max_session_seconds - (now - started),
            idle_seconds - (now - last_moved[0]),
            1.0,
        )
        if still_valid is not None:
            if now - last_check[0] >= recheck_seconds:
                last_check[0] = now
                try:
                    ok = still_valid()
                except Exception:  # noqa: BLE001 a check that cannot answer ends the socket
                    ok = False
                if not ok:
                    reason = "revoked"
                    break
            wait = min(wait, max(recheck_seconds - (now - last_check[0]), 0.01))
        done.wait(timeout=max(wait, 0.01))
    done.set()
    _close_both_ends(upstream.sock)
    # The client socket is closed by the request handler once we return; shut it
    # down here so its reader thread (if still blocked) ends now.
    _close_both_ends(guest)
    return reason
