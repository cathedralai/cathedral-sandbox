"""Key-handover successor piece 3: the blob in sealed_data_key.py (stdlib only, no hardware)."""

from __future__ import annotations

import base64
import importlib.util
import io
import stat
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SEALED = ROOT / "room-kit" / "sealed"
sys.path.insert(0, str(ROOT / "room-kit"))
sys.path.insert(0, str(ROOT))

import handover_wrap as hw

from cathedral import snapshot_seal as ss


def _load():
    spec = importlib.util.spec_from_file_location("sealed_data_key_blob", SEALED / "sealed_data_key.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


kt = _load()
CHIP = bytes(range(0x40, 0x60))
HOST_DATA = bytes.fromhex("11" * 32)
ROOT_A = kt.volume_key(CHIP, kt.FIELD_SELECT, HOST_DATA)
HOTEL = "fra-1"
SECRET = bytes(range(1, 33))


def _flip(b: bytes, i: int) -> bytes:
    return b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]


def test_round_trip():
    blob = kt.blob_seal(ROOT_A, HOTEL, SECRET)
    assert len(blob) == kt.BLOB_BYTES == 97 and blob[:1] == b"\x01"
    assert kt.blob_open(ROOT_A, HOTEL, blob) == SECRET


@pytest.mark.parametrize("i", [0, 1, 32, 33, 64, 65, 96])  # version, salt, ct, tag edges
def test_one_flipped_byte_fails(i):
    blob = kt.blob_seal(ROOT_A, HOTEL, SECRET)
    with pytest.raises(kt.BlobError) as e:
        kt.blob_open(ROOT_A, HOTEL, _flip(blob, i))
    assert str(e.value) == "bad_blob"


def test_wrong_length_fails():
    blob = kt.blob_seal(ROOT_A, HOTEL, SECRET)
    for bad in (blob[:-1], blob + b"\0", b""):
        with pytest.raises(kt.BlobError):
            kt.blob_open(ROOT_A, HOTEL, bad)


def test_wrong_hotel_fails():
    blob = kt.blob_seal(ROOT_A, HOTEL, SECRET)
    with pytest.raises(kt.BlobError):
        kt.blob_open(ROOT_A, "fra-2", blob)


def test_other_host_data_or_measurement_or_chip_fails():
    blob = kt.blob_seal(ROOT_A, HOTEL, SECRET)
    others = [
        kt.volume_key(CHIP, kt.FIELD_SELECT, bytes.fromhex("22" * 32)),  # other HOST_DATA
        kt.volume_key(bytes(range(0x50, 0x70)), kt.FIELD_SELECT, HOST_DATA),  # other chip root (measurement/policy change it)
    ]
    for root in others:
        with pytest.raises(kt.BlobError):
            kt.blob_open(root, HOTEL, blob)


@pytest.mark.parametrize("n", [0, 1, 31, 33, 64])
def test_secret_not_32_bytes_refused(n):
    with pytest.raises(kt.BlobError) as e:
        kt.blob_seal(ROOT_A, HOTEL, b"\x07" * n)
    assert str(e.value) == "bad_secret"


@pytest.mark.parametrize("hotel", ["", "a b", "../x", "x" * 65, "é"])
def test_bad_hotel_refused(hotel):
    with pytest.raises(kt.BlobError):
        kt.blob_seal(ROOT_A, hotel, SECRET)


def test_two_seals_differ_and_both_open():
    a, b = kt.blob_seal(ROOT_A, HOTEL, SECRET), kt.blob_seal(ROOT_A, HOTEL, SECRET)
    assert a != b
    assert kt.blob_open(ROOT_A, HOTEL, a) == kt.blob_open(ROOT_A, HOTEL, b) == SECRET


def test_blob_keys_differ_from_luks_key_and_snapshot_kek():
    salt = b"\x09" * 32
    ctx = kt._blob_context(HOTEL)
    k_enc, k_mac = kt._blob_keys(ROOT_A, salt, ctx)
    kek = ss.kek_from_root(ROOT_A)
    assert k_enc != k_mac
    others = {ROOT_A, kek}
    assert not ({k_enc, k_mac} & others)
    # the passphrase label with the same chip key and context is another key
    assert kt.hkdf(CHIP, kt.SALT, b"luks2-passphrase\0" + kt._context(kt.FIELD_SELECT, HOST_DATA), 32) not in (k_enc, k_mac)


class _Std:
    def __init__(self, data=b""):
        self.buffer = io.BytesIO(data)


def _run(monkeypatch, capfd, cmd, hotel, stdin, root=ROOT_A):
    monkeypatch.setattr(kt, "material", lambda *a, **k: (root, {}))
    monkeypatch.setattr(sys, "stdin", _Std(stdin))
    out = _Std()
    monkeypatch.setattr(sys, "stdout", out)
    rc = kt.main(["sealed_data_key.py", cmd, hotel])
    return rc, out.buffer.getvalue(), capfd.readouterr().err


def test_cli_round_trip_and_nothing_secret_on_stderr(monkeypatch, capfd):
    rc, blob, err = _run(monkeypatch, capfd, "blob-seal", HOTEL, SECRET)
    assert rc == 0 and err == "" and base64.b64decode(blob.strip(), validate=True)
    rc, secret, err = _run(monkeypatch, capfd, "blob-open", HOTEL, blob)
    assert rc == 0 and secret == SECRET and err == ""


def test_cli_failures_one_code_word_empty_stdout(monkeypatch, capfd):
    rc, blob, _ = _run(monkeypatch, capfd, "blob-seal", HOTEL, SECRET)
    cases = [
        ("blob-seal", HOTEL, SECRET[:-1], ROOT_A, "bad_secret"),
        ("blob-seal", HOTEL, SECRET + b"\n", ROOT_A, "bad_secret"),
        ("blob-open", HOTEL, b"not base64!!", ROOT_A, "bad_blob"),
        ("blob-open", HOTEL, blob.replace(blob[:4], b"AAAA", 1), ROOT_A, "bad_blob"),
        ("blob-open", "fra-2", blob, ROOT_A, "bad_blob"),
        ("blob-open", HOTEL, blob, kt.volume_key(CHIP, kt.FIELD_SELECT, b"\x22" * 32), "bad_blob"),
        ("blob-seal", "bad hotel", SECRET, ROOT_A, "bad_hotel"),
    ]
    for cmd, hotel, stdin, root, word in cases:
        rc, out, err = _run(monkeypatch, capfd, cmd, hotel, stdin, root)
        assert rc != 0 and out == b"" and err.strip() == word, (cmd, word, err)
        assert SECRET.hex() not in err and base64.b64encode(SECRET).decode() not in err


def test_cli_no_key_and_bad_usage(monkeypatch, capfd):
    def boom(*a, **k):
        raise kt.SealedKeyError("cannot open /dev/sev-guest: secret?")
    monkeypatch.setattr(kt, "material", boom)
    monkeypatch.setattr(sys, "stdin", _Std(SECRET))
    out = _Std()
    monkeypatch.setattr(sys, "stdout", out)
    assert kt.main(["x", "blob-seal", HOTEL]) == 1
    assert out.buffer.getvalue() == b"" and capfd.readouterr().err.strip() == "key_unavailable"
    assert kt.main(["x", "blob-seal"]) == 1 and capfd.readouterr().err.strip() == "bad_usage"
    # existing usage behaviour unchanged
    assert kt.main(["x", "nope"]) == 2


def test_form_end_to_end_derive_key_to_passphrase(tmp_path, monkeypatch, capfd):
    """(a) old side: derive_key returns the raw 32 bytes of `key` stdout (bytearray). (b) sealed-data.sh
    gives cryptsetup the raw 32 bytes of `key` stdout. Same form, so no conversion: the blob carries it as is."""
    tool = tmp_path / "fake_key_tool.py"
    tool.write_text(f"#!{sys.executable}\nimport sys\nsys.stdout.buffer.write(bytes.fromhex('{ROOT_A.hex()}'))\n")
    tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
    old = hw.derive_key(str(tool))
    assert isinstance(old, bytearray) and len(old) == 32
    # successor guest: another root (its own chip/host data), seal the old key, open it, compare
    new_root = kt.volume_key(CHIP, kt.FIELD_SELECT, bytes.fromhex("33" * 32))
    rc, blob, _ = _run(monkeypatch, capfd, "blob-seal", HOTEL, bytes(old), new_root)
    assert rc == 0
    rc, out, _ = _run(monkeypatch, capfd, "blob-open", HOTEL, blob, new_root)
    assert rc == 0 and out == ROOT_A == bytes(old) and len(out) == 32  # no newline, raw, same as `key`
