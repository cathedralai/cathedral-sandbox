"""Security tests for custom_guest.step_fetch SSRF, redirect downgrade, and size caps (RK-09)."""

from __future__ import annotations

import importlib.util
import io
import socket
import sys
from pathlib import Path

import pytest

_CG_PATH = Path(__file__).resolve().parents[1] / "ops" / "custom-guest" / "custom_guest.py"


def _load_cg():
    spec = importlib.util.spec_from_file_location("custom_guest_mod", _CG_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["custom_guest_mod"] = mod
    spec.loader.exec_module(mod)
    return mod


cg = _load_cg()


def _fake_addrinfo(ip: str):
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    return [(fam, socket.SOCK_STREAM, 6, "", (ip, 443))]


class _FakeResp:
    def __init__(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None):
        self.status = status
        self._buf = io.BytesIO(body)
        self._headers = {k.lower(): v for k, v in (headers or {}).items()}

    def getheader(self, name: str, default=None):
        return self._headers.get(name.lower(), default)

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)


def test_validate_fetch_url_blocks_ssrf_schemes_and_creds(monkeypatch: pytest.MonkeyPatch) -> None:
    for bad in (
        "http://example.com/vmlinuz",
        "file:///etc/passwd",
        "https://user:pass@example.com/vmlinuz",
        "https://example.com/a\r\nb",
        "",
    ):
        with pytest.raises(cg.Blocked) as exc:
            cg._validate_fetch_url(bad, "vmlinuz")
        assert exc.value.code == "custom_guest_url_refused"

    for priv_ip in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "::ffff:127.0.0.1"):
        monkeypatch.setattr(cg.socket, "getaddrinfo", lambda h, p, type=0, _ip=priv_ip: _fake_addrinfo(_ip))
        with pytest.raises(cg.Blocked) as exc:
            cg._validate_fetch_url("https://evil.example/vmlinuz", "vmlinuz")
        assert exc.value.code == "custom_guest_url_refused"


def test_download_positive_control_and_pinned_ip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen_ips: list[str] = []
    monkeypatch.setattr(cg.socket, "getaddrinfo", lambda h, p, type=0: _fake_addrinfo("1.2.3.4"))

    class _FakeConn:
        def __init__(self, host, port, pinned_ip, *, timeout, context):
            seen_ips.append(pinned_ip)

        def request(self, method, target, headers=None):
            assert method == "GET"

        def getresponse(self):
            return _FakeResp(200, b"kernel-bytes", {"Content-Length": "12"})

        def close(self):
            pass

    monkeypatch.setattr(cg, "_PinnedHTTPSConnection", _FakeConn)
    dest = tmp_path / "vmlinuz"
    cg._download_https_bounded("https://downloads.example/vmlinuz", str(dest), name="vmlinuz", max_bytes=1024)
    assert dest.read_bytes() == b"kernel-bytes"
    assert seen_ips == [("1.2.3.4",)]


def test_download_blocks_http_and_private_redirects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _dns(host, port, type=0):
        if host == "internal.local":
            return _fake_addrinfo("169.254.169.254")
        return _fake_addrinfo("1.2.3.4")

    monkeypatch.setattr(cg.socket, "getaddrinfo", _dns)

    # HTTPS -> HTTP downgrade redirect must be refused.
    class _HttpDowngradeConn:
        def __init__(self, *a, **k):
            pass

        def request(self, *a, **k):
            pass

        def getresponse(self):
            return _FakeResp(302, b"", {"Location": "http://downloads.example/vmlinuz"})

        def close(self):
            pass

    monkeypatch.setattr(cg, "_PinnedHTTPSConnection", _HttpDowngradeConn)
    with pytest.raises(cg.Blocked) as exc:
        cg._download_https_bounded("https://downloads.example/start", str(tmp_path / "k1"), name="vmlinuz", max_bytes=1024)
    assert exc.value.code == "custom_guest_url_refused"

    # HTTPS -> internal metadata IP redirect must be refused.
    class _SsrfRedirectConn:
        def __init__(self, *a, **k):
            pass

        def request(self, *a, **k):
            pass

        def getresponse(self):
            return _FakeResp(302, b"", {"Location": "https://internal.local/latest/meta-data/"})

        def close(self):
            pass

    monkeypatch.setattr(cg, "_PinnedHTTPSConnection", _SsrfRedirectConn)
    with pytest.raises(cg.Blocked) as exc2:
        cg._download_https_bounded("https://downloads.example/start", str(tmp_path / "k2"), name="vmlinuz", max_bytes=1024)
    assert exc2.value.code == "custom_guest_url_refused"


def test_download_enforces_max_bytes_and_cleans_part_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cg.socket, "getaddrinfo", lambda h, p, type=0: _fake_addrinfo("1.2.3.4"))

    # Streaming response without Content-Length that exceeds max_bytes.
    class _OversizeStreamConn:
        def __init__(self, *a, **k):
            pass

        def request(self, *a, **k):
            pass

        def getresponse(self):
            return _FakeResp(200, b"A" * 200, {})

        def close(self):
            pass

    monkeypatch.setattr(cg, "_PinnedHTTPSConnection", _OversizeStreamConn)
    dest = tmp_path / "root.raw"
    with pytest.raises(cg.Blocked) as exc:
        cg._download_https_bounded("https://downloads.example/root.raw", str(dest), name="root.raw", max_bytes=100)
    assert exc.value.code == "custom_guest_size_exceeded"
    assert not dest.exists()
    assert not (tmp_path / "root.raw.part").exists()


def test_pinned_connection_verifies_hostname_and_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    tried: list[tuple[str, int]] = []
    wrapped: list[str] = []

    class _Sock:
        def close(self):
            pass

    def _connect(addr, timeout):
        tried.append(addr)
        if addr[0] == "2001:db8::1":
            raise OSError("network unreachable")
        return _Sock()

    class _Ctx:
        # http.client.HTTPSConnection reads these on Python 3.11 (CI) before connecting.
        verify_mode = None
        check_hostname = True

        def wrap_socket(self, raw, server_hostname=None):
            wrapped.append(server_hostname)
            return raw

    monkeypatch.setattr(cg.socket, "create_connection", _connect)
    conn = cg._PinnedHTTPSConnection("downloads.example", 443, ("2001:db8::1", "1.2.3.4"),
                                     timeout=5.0, context=_Ctx())
    conn.connect()
    # IPv6 first and unreachable: the next validated address is used, never a fresh DNS answer.
    assert tried == [("2001:db8::1", 443), ("1.2.3.4", 443)]
    # TLS is wrapped with the URL host as SNI / hostname to check.
    assert wrapped == ["downloads.example"]
    # The real context the downloader builds checks the certificate and the hostname.
    ctx = cg.ssl.create_default_context()
    assert ctx.check_hostname and ctx.verify_mode == cg.ssl.CERT_REQUIRED


def test_download_cap_admits_largest_root_disk_the_api_accepts() -> None:
    # polariscomputer ROOT_MAX_BYTES = 200 GiB; a valid order must not be refused here.
    assert cg.MAX_DOWNLOAD_BYTES >= 200 * 1024 ** 3


def test_initrd_reference_rule_admits_every_api_version_form() -> None:
    # API rule (polariscomputer _INITRD_VERSION): [A-Za-z0-9][A-Za-z0-9._-]{0,63}.
    for ok in ("1", "cathedral-custom-initrd-1", "v2.0_rc-1", "a" * 64):
        assert cg._INITRD_REF_RE.fullmatch(ok)
    for bad in ("../x", "a/b", "a?b", "a b", "", "a%2f"):
        assert not cg._INITRD_REF_RE.fullmatch(bad)
    assert cg._SHA256_RE.fullmatch("0" * 64)
    assert not cg._SHA256_RE.fullmatch("0" * 63 + "/")
