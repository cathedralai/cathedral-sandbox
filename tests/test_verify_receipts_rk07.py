"""Tests for RK-07 fixes in room-kit/verify_receipts.py: InvalidSignature -> Fail, opt-in VMPL 0, atomic KDS cache."""

from __future__ import annotations

import datetime
import importlib.util
import io
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

_VR_PATH = Path(__file__).resolve().parents[1] / "room-kit" / "verify_receipts.py"


def _load_vr():
    spec = importlib.util.spec_from_file_location("verify_receipts_rk07", _VR_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["verify_receipts_rk07"] = mod
    spec.loader.exec_module(mod)
    return mod


vr = _load_vr()


def test_pss_verify_raises_fail_not_unhandled_invalid_signature() -> None:
    now = datetime.datetime.now(datetime.timezone.utc)
    k1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    k2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    cert1 = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(k1.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(k1, hashes.SHA384())
    )
    cert2 = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(k2.public_key())
        .serial_number(2)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(k2, hashes.SHA384())
    )
    with pytest.raises(vr.Fail, match="not signed by the one above"):
        vr.pss_verify(cert1, cert2)


def test_verify_amd_require_vmpl0_refuses_nonzero_vmpl() -> None:
    report = bytearray(0x4A0)
    report[0:4] = (3).to_bytes(4, "little")
    report[0x30:0x34] = (1).to_bytes(4, "little")
    rep = vr.parse_report(bytes(report))
    with pytest.raises(vr.Fail, match="VMPL 1"):
        vr.verify_amd(bytes(report), rep, "Genoa", "/nonexistent", None, require_vmpl0=True)


def test_fetch_writes_kds_cache_atomically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    replace_calls: list[tuple[str, str]] = []
    real_replace = vr.os.replace

    def _spy_replace(src: str, dst: str) -> None:
        replace_calls.append((src, dst))
        real_replace(src, dst)

    class _FakeResp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(vr.os, "replace", _spy_replace)
    monkeypatch.setattr(vr.urllib.request, "urlopen", lambda url, timeout=30: _FakeResp(b"cert-data"))

    cache = tmp_path / "kds"
    data = vr.fetch("https://kdsintf.amd.com/vcek/v1/Genoa/cert_chain", str(cache), "Genoa-cert_chain.pem")
    assert data == b"cert-data"
    assert len(replace_calls) == 1
    assert (cache / "Genoa-cert_chain.pem").read_bytes() == b"cert-data"
    assert not any(p.name.startswith(".kds-") for p in cache.iterdir())
