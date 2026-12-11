"""Key handover wrap: derive_key and build_wrap."""

from __future__ import annotations

import base64
import hashlib
import re
import stat
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / "room-kit"
sys.path.insert(0, str(KIT))
sys.path.insert(0, str(ROOT))

import handover_wrap as hw

from cathedral import snapshot_seal as ss

NONCE = b"\x07" * 32
KEY = bytes(range(1, 33))
HOTEL = "fra-1"
DETAILS = {"hotel": HOTEL}
SNAP = "snap_" + NONCE.hex()


def _pair():
    priv = X25519PrivateKey.generate()
    return (
        priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()),
        priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
    )


def _open(wrap, priv, **kw):
    args = {
        "source_hotel": HOTEL,
        "target_hotel": HOTEL,
        "snapshot_id": SNAP,
        "purpose": hw.PURPOSE,
    }
    args["target_binding_sha256"] = kw.pop("binding", None)
    args.update(kw)
    return ss.open_dek_x25519(wrap, priv, **args)


@pytest.fixture
def made():
    priv, pub = _pair()
    wrap = hw.build_wrap(bytearray(KEY), DETAILS, pub, NONCE)
    return wrap, priv, pub, hashlib.sha256(pub).hexdigest()


def test_round_trip(made):
    wrap, priv, _pub, binding = made
    assert _open(wrap, priv, binding=binding) == KEY


def test_wrap_fields_and_lengths(made):
    wrap, _, _pub, binding = made
    assert wrap["schema"] == ss.X25519_WRAP_SCHEMA
    assert wrap["source_hotel"] == HOTEL and wrap["target_hotel"] == HOTEL
    assert wrap["target_binding_sha256"] == binding
    assert len(base64.b64decode(wrap["ephemeral_public_b64"], validate=True)) == 32
    assert re.fullmatch(r"[0-9a-f]{24}", wrap["nonce"])
    assert re.fullmatch(r"[0-9a-f]{96}", wrap["ciphertext"])
    assert set(wrap) == {
        "schema",
        "source_hotel",
        "target_hotel",
        "target_binding_sha256",
        "ephemeral_public_b64",
        "nonce",
        "ciphertext",
    }


@pytest.mark.parametrize(
    "change",
    [
        {"purpose": None},
        {"purpose": "another-purpose"},
        {"source_hotel": "ams-2", "target_hotel": "ams-2"},
        {"snapshot_id": "snap_" + (b"\x08" * 32).hex()},
        {"binding": hashlib.sha256(b"other").hexdigest()},
    ],
)
def test_open_fails_when_context_differs(made, change):
    wrap, priv, _, binding = made
    kw = {"binding": binding}
    kw.update(change)
    with pytest.raises(ss.SnapshotSealError):
        _open(wrap, priv, **kw)


def test_open_fails_with_another_private_key(made):
    wrap, _, _, binding = made
    other, _ = _pair()
    with pytest.raises(ss.SnapshotSealError):
        _open(wrap, other, binding=binding)


def _tool(tmp_path, body):
    p = tmp_path / "tool.py"
    p.write_text("#!/usr/bin/env python3\nimport sys, time\n" + body)
    p.chmod(p.stat().st_mode | stat.S_IXUSR)
    return str(p)


def test_derive_key_ok(tmp_path):
    t = _tool(tmp_path, "sys.stdout.buffer.write(bytes(range(1,33)))\n")
    k = hw.derive_key(t)
    assert isinstance(k, bytearray) and bytes(k) == KEY


LEAK = "SECRETWORD-hunter2"


@pytest.mark.parametrize(
    "body,kw",
    [
        ("sys.stdout.buffer.write(bytes(range(1,33)))\nsys.exit(1)\n", {}),
        ("sys.stdout.buffer.write(b'a'*31)\n", {}),
        ("sys.stdout.buffer.write(b'a'*33)\n", {}),
        ("sys.stdout.buffer.write(bytes(32))\n", {}),
        ("time.sleep(10)\n", {"timeout_s": 1}),
    ],
)
def test_derive_key_failures(tmp_path, body, kw):
    t = _tool(tmp_path, f"sys.stderr.write('{LEAK}')\n" + body)
    with pytest.raises(hw.WrapError) as e:
        hw.derive_key(t, **kw)
    assert str(e.value) == "key_tool_failed" and LEAK not in str(e.value)
    assert e.value.__cause__ is None and (
        e.value.__context__ is None or e.value.__suppress_context__
    )


def test_derive_key_missing_tool(tmp_path):
    with pytest.raises(hw.WrapError) as e:
        hw.derive_key(str(tmp_path / "nope"))
    assert str(e.value) == "key_tool_failed"


@pytest.mark.parametrize(
    "key,pub",
    [
        ("a" * 32, b"\x09" * 32),
        (bytearray(KEY), b"\x09" * 31),
        (bytearray(KEY), bytes(32)),
        (bytearray(31), b"\x09" * 32),
    ],
)
def test_build_wrap_failures(key, pub):
    with pytest.raises(hw.WrapError) as e:
        hw.build_wrap(key, DETAILS, pub, NONCE)
    assert str(e.value) == "wrap_failed"


def test_build_wrap_bad_nonce_and_details():
    _, pub = _pair()
    for args in (
        (DETAILS, pub, b"\x01" * 31),
        ({}, pub, NONCE),
        ({"hotel": "bad hotel!"}, pub, NONCE),
    ):
        with pytest.raises(hw.WrapError) as e:
            hw.build_wrap(bytearray(KEY), *args)
        assert str(e.value) == "wrap_failed"


def test_wipe():
    b = bytearray(KEY)
    hw.wipe(b)
    assert bytes(b) == bytes(32)


def test_no_log_no_print_in_source():
    src = (KIT / "handover_wrap.py").read_text()
    assert not re.search(
        r"\bprint\s*\(|\blog(ging)?\b|\blogger\b|\.(debug|info|warning|error|exception)\s*\(", src
    )
