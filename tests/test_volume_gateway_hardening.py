"""Hardening tests for cathedral.volume_gateway (F-20)."""

from __future__ import annotations

import base64
import http.client
import socket
import threading
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cathedral import volume_chain as vc
from cathedral import volume_gateway as vg
from cathedral import volume_subtoken as st

OBJ_ID = "a" * 64


def _make_auth_header(reg_key: Ed25519PrivateKey) -> str:
    now = int(time.time())
    registry = vc.VolumeRegistry(reg_key, now=lambda: now, lease_seconds=600)
    registry.create("vol-1", "cust-1")
    holder = Ed25519PrivateKey.generate()
    lease = registry.grant(
        "vol-1",
        {
            "schema": vc.SEALED_BINDING_SCHEMA,
            "hotel": "h",
            "boot_id": "b",
            "receipt_key_ed25519_b64": vc.public_b64(holder),
            "measurement": "aa" * 48,
        },
    )
    tok = st.issue(
        reg_key,
        lease,
        prefix="volumes/vol-1/",
        source_ip="127.0.0.1",
        ttl_seconds=300,
        now=lambda: now,
    )
    raw = f"u:{vg.encode_token(tok)}".encode()
    return "Basic " + base64.b64encode(raw).decode()


def _start_gateway(tmp_path: Path, *, max_refusals: int = vg.MAX_REFUSALS):
    reg_key = Ed25519PrivateKey.generate()
    gw = vg.Gateway(tmp_path, vc.public_b64(reg_key), max_refusals=max_refusals)
    srv = vg.ThreadingHTTPServer(("127.0.0.1", 0), vg.make_handler(gw))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, gw, _make_auth_header(reg_key)


def test_refusals_ring_buffer_is_bounded(tmp_path: Path) -> None:
    srv, gw, _ = _start_gateway(tmp_path, max_refusals=5)
    try:
        port = srv.server_address[1]
        for _ in range(12):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", f"/volumes/vol-1/data/{OBJ_ID}")
            resp = conn.getresponse()
            resp.read()
            assert resp.status == 401
            conn.close()
        assert len(gw.refusals) == 5
    finally:
        srv.shutdown()
        srv.server_close()


def test_put_head_range_get_streaming_and_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fsync_calls: list[int] = []
    real_fsync = vg.os.fsync

    def _spy_fsync(fd: int) -> None:
        fsync_calls.append(fd)
        real_fsync(fd)

    monkeypatch.setattr(vg.os, "fsync", _spy_fsync)
    srv, _gw, auth = _start_gateway(tmp_path)
    try:
        port = srv.server_address[1]
        payload = b"0123456789abcdef"

        # Positive control: POST writes durably with fsync.
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            f"/volumes/vol-1/data/{OBJ_ID}",
            body=payload,
            headers={"Authorization": auth},
        )
        r = conn.getresponse()
        r.read()
        assert r.status == 200
        assert len(fsync_calls) == 1
        conn.close()

        # HEAD and Range GET must not call Path.read_bytes().
        def _forbid_read_bytes(self):
            raise AssertionError("volume_gateway must stream instead of calling read_bytes()")

        monkeypatch.setattr(Path, "read_bytes", _forbid_read_bytes)

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("HEAD", f"/volumes/vol-1/data/{OBJ_ID}", headers={"Authorization": auth})
        r = conn.getresponse()
        assert r.status == 200
        assert r.getheader("Content-Length") == str(len(payload))
        assert r.read() == b""
        conn.close()

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "GET",
            f"/volumes/vol-1/data/{OBJ_ID}",
            headers={"Authorization": auth, "Range": "bytes=4-9"},
        )
        r = conn.getresponse()
        body = r.read()
        assert r.status == 206
        assert r.getheader("Content-Range") == f"bytes 4-9/{len(payload)}"
        assert body == b"456789"
        conn.close()

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", f"/volumes/vol-1/data/{OBJ_ID}", headers={"Authorization": auth})
        r = conn.getresponse()
        assert r.status == 200
        assert r.read() == payload
        conn.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_put_cleans_up_temp_file_on_replace_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    srv, _gw, auth = _start_gateway(tmp_path)
    try:
        def _boom(src, dst):
            raise OSError("disk full")

        monkeypatch.setattr(vg.os, "replace", _boom)
        port = srv.server_address[1]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            f"/volumes/vol-1/data/{OBJ_ID}",
            body=b"hello",
            headers={"Authorization": auth},
        )
        try:
            conn.getresponse()
        except Exception:
            pass
        conn.close()
        data_dir = tmp_path / "volumes" / "vol-1" / "data"
        assert list(data_dir.iterdir()) == []
    finally:
        srv.shutdown()
        srv.server_close()


def test_invalid_content_length_and_truncated_body_rejected(tmp_path: Path) -> None:
    srv, _gw, auth = _start_gateway(tmp_path)
    try:
        port = srv.server_address[1]
        # Malformed Content-Length: 400 bad_length (not a token error).
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            req = (
                f"POST /volumes/vol-1/data/{OBJ_ID} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Authorization: {auth}\r\n"
                "Content-Length: notanumber\r\n\r\n"
            ).encode()
            s.sendall(req)
            # The headers and the JSON body can arrive in separate reads: read until the gateway closes.
            resp = b""
            while chunk := s.recv(4096):
                resp += chunk
            assert resp.startswith(b"HTTP/1.1 400") and b'"bad_length"' in resp

        # Truncated body must not create target file.
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            req = (
                f"POST /volumes/vol-1/data/{OBJ_ID} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Authorization: {auth}\r\n"
                "Content-Length: 100\r\n\r\n"
                "short"
            ).encode()
            s.sendall(req)
            s.shutdown(socket.SHUT_WR)
            # The headers and the JSON body can arrive in separate reads: read until the gateway closes.
            resp = b""
            while chunk := s.recv(4096):
                resp += chunk
            assert resp.startswith(b"HTTP/1.1 400") and b'"truncated"' in resp
        assert not (tmp_path / "volumes" / "vol-1" / "data" / OBJ_ID).exists()
    finally:
        srv.shutdown()
        srv.server_close()


def test_undecodable_token_is_an_auth_failure_not_a_body_error():
    """Review: a token that does not decode is 401 malformed, as before, not 400 bad_length."""
    import base64

    import pytest

    from cathedral import volume_gateway as vg
    header = "Basic " + base64.b64encode(b"user:%%%not-base64%%%").decode()
    with pytest.raises(vg.VolumeRefused) as refused:
        vg.decode_token(header)
    assert refused.value.code == "malformed"
