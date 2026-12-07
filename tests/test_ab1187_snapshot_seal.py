"""AB#1187 step 1: sealed snapshot objects, data key wraps, manifest and the switch (docs/specs/snapshots-hippius.md)."""
from __future__ import annotations

import hashlib
import io
import os
import subprocess
import sys
from pathlib import Path

import pytest

from cathedral import snapshot_seal as ss

SNAP = "snap_0123456789ab"
HOTEL = "nc-sealed-2"
CHUNK = ss.MIN_CHUNK  # small chunks, so a few KiB spans many


def seal(data: bytes, *, dek: bytes, snap: str = SNAP, name: str = "work.tar.gz.sealed", chunk: int = CHUNK):
    out = io.BytesIO()
    info = ss.seal_stream(io.BytesIO(data), out, dek=dek, snapshot_id=snap, name=name, chunk_size=chunk)
    return out.getvalue(), info


def open_(sealed: bytes, *, dek: bytes, snap: str = SNAP, name: str = "work.tar.gz.sealed", **kw):
    out = io.BytesIO()
    info = ss.open_stream(io.BytesIO(sealed), out, dek=dek, snapshot_id=snap, name=name, **kw)
    return out.getvalue(), info


class Trickle(io.RawIOBase):
    """A pipe-like reader that returns at most 7 bytes per read."""

    def __init__(self, data: bytes):
        self._buf = io.BytesIO(data)

    def readable(self) -> bool:
        return True

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(min(7, n if n >= 0 else 7))


# ---------------------------------------------------------------------------------------------- round trip


@pytest.mark.parametrize("size", [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 3 * CHUNK + 17])
def test_round_trip(size):
    dek = ss.new_dek()
    data = os.urandom(size)
    sealed, info = seal(data, dek=dek)
    assert info["plain_bytes"] == size
    assert info["plain_sha256"] == hashlib.sha256(data).hexdigest()
    assert info["sealed_bytes"] == len(sealed)
    assert info["sealed_sha256"] == hashlib.sha256(sealed).hexdigest()
    plain, opened = open_(sealed, dek=dek)
    assert plain == data
    assert opened == info


def test_short_reads_from_a_pipe_still_open():
    dek = ss.new_dek()
    data = os.urandom(2 * CHUNK + 5)
    sealed, _ = seal(data, dek=dek)
    out = io.BytesIO()
    ss.open_stream(Trickle(sealed), out, dek=dek, snapshot_id=SNAP, name="work.tar.gz.sealed")
    assert out.getvalue() == data


def test_no_plaintext_in_the_sealed_stream():
    dek = ss.new_dek()
    data = b"customer secret line\n" * 1000
    sealed, _ = seal(data, dek=dek)
    assert b"customer secret" not in sealed


def test_each_seal_uses_a_new_salt():
    dek = ss.new_dek()
    a, _ = seal(b"same", dek=dek)
    b, _ = seal(b"same", dek=dek)
    assert a != b


# ---------------------------------------------------------------------------------------------- tampering


def three_chunks():
    dek = ss.new_dek()
    data = os.urandom(3 * CHUNK)
    sealed, _ = seal(data, dek=dek)
    head = ss.HEADER.size
    block = CHUNK + ss.TAG_BYTES
    chunks = [sealed[head + i * block: head + (i + 1) * block] for i in range(3)]
    assert b"".join([sealed[:head], *chunks]) == sealed
    return dek, sealed, sealed[:head], chunks


def refused(sealed: bytes, dek: bytes, **kw) -> str:
    with pytest.raises(ss.SnapshotSealError) as exc:
        open_(sealed, dek=dek, **kw)
    return exc.value.code


def test_flipped_bit_refused():
    dek, sealed, _, _ = three_chunks()
    bad = bytearray(sealed)
    bad[len(bad) // 2] ^= 1
    assert refused(bytes(bad), dek) == "snapshot_corrupt"


def test_dropped_last_chunk_refused():
    # A stream cut at a chunk boundary: the new last chunk was sealed as "not last".
    dek, _, head, chunks = three_chunks()
    assert refused(head + chunks[0] + chunks[1], dek) == "snapshot_corrupt"


def test_dropped_middle_chunk_refused():
    dek, _, head, chunks = three_chunks()
    assert refused(head + chunks[0] + chunks[2], dek) == "snapshot_corrupt"


def test_swapped_chunks_refused():
    dek, _, head, chunks = three_chunks()
    assert refused(head + chunks[1] + chunks[0] + chunks[2], dek) == "snapshot_corrupt"


def test_trailing_bytes_refused():
    dek, sealed, _, _ = three_chunks()
    assert refused(sealed + b"\0" * 20, dek) == "snapshot_corrupt"


def test_appended_copy_of_a_chunk_refused():
    dek, sealed, _, chunks = three_chunks()
    assert refused(sealed + chunks[2], dek) == "snapshot_corrupt"


def test_changed_header_refused():
    dek, sealed, head, _ = three_chunks()
    magic, size, salt = ss.HEADER.unpack(head)
    other = ss.HEADER.pack(magic, size, bytes(b ^ 1 for b in salt))
    assert refused(other + sealed[len(head):], dek) == "snapshot_corrupt"
    assert refused(ss.HEADER.pack(b"CSNAP0", size, salt) + sealed[len(head):], dek) == "snapshot_corrupt"


def test_truncated_header_refused():
    dek, sealed, _, _ = three_chunks()
    assert refused(sealed[:5], dek) == "snapshot_corrupt"
    assert refused(b"", dek) == "snapshot_corrupt"


def test_wrong_key_name_or_snapshot_refused():
    dek, sealed, _, _ = three_chunks()
    assert refused(sealed, ss.new_dek()) == "snapshot_corrupt"
    assert refused(sealed, dek, name="image.tar.sealed") == "snapshot_corrupt"
    assert refused(sealed, dek, snap="snap_ffffffffffff") == "snapshot_corrupt"


def test_object_of_another_snapshot_cannot_be_moved_in():
    dek = ss.new_dek()
    theirs, _ = seal(b"other room's work", dek=dek, snap="snap_aaaaaaaaaaaa")
    assert refused(theirs, dek) == "snapshot_corrupt"


def test_plain_cap():
    dek = ss.new_dek()
    sealed, _ = seal(os.urandom(2 * CHUNK), dek=dek)
    assert refused(sealed, dek, max_plain_bytes=CHUNK) == "snapshot_too_large"
    assert open_(sealed, dek=dek, max_plain_bytes=2 * CHUNK)[1]["plain_bytes"] == 2 * CHUNK


def test_bad_arguments():
    dek = ss.new_dek()
    with pytest.raises(ss.SnapshotSealError):
        seal(b"x", dek=dek, name="other")
    with pytest.raises(ss.SnapshotSealError):
        seal(b"x", dek=dek, snap="../etc")
    with pytest.raises(ss.SnapshotSealError):
        seal(b"x", dek=b"short")
    with pytest.raises(ss.SnapshotSealError):
        seal(b"x", dek=dek, chunk=16)


# ---------------------------------------------------------------------------------------------- key wrap


def test_wrap_round_trip_and_bindings():
    kek = ss.kek_from_root(os.urandom(32))
    dek = ss.new_dek()
    wrap = ss.wrap_dek(dek, kek, hotel=HOTEL, snapshot_id=SNAP)
    assert dek.hex() not in str(wrap)
    assert ss.unwrap_dek(wrap, kek, hotel=HOTEL, snapshot_id=SNAP) == dek
    with pytest.raises(ss.SnapshotSealError) as exc:
        ss.unwrap_dek(wrap, kek, hotel="nc-sealed-3", snapshot_id=SNAP)
    assert exc.value.code == "wrap_does_not_open"
    with pytest.raises(ss.SnapshotSealError) as exc:
        ss.unwrap_dek(wrap, kek, hotel=HOTEL, snapshot_id="snap_ffffffffffff")
    assert exc.value.code == "wrap_does_not_open"


def test_wrap_under_another_key_says_wrong_kek():
    dek = ss.new_dek()
    wrap = ss.wrap_dek(dek, ss.kek_from_root(os.urandom(32)), hotel=HOTEL, snapshot_id=SNAP)
    with pytest.raises(ss.SnapshotSealError) as exc:
        ss.unwrap_dek(wrap, ss.kek_from_root(os.urandom(32)), hotel=HOTEL, snapshot_id=SNAP)
    assert exc.value.code == "wrong_kek"


def test_wrap_with_a_forged_kek_id_does_not_open():
    kek = ss.kek_from_root(os.urandom(32))
    other = ss.kek_from_root(os.urandom(32))
    wrap = dict(ss.wrap_dek(ss.new_dek(), other, hotel=HOTEL, snapshot_id=SNAP), kek_id=ss.kek_id(kek))
    with pytest.raises(ss.SnapshotSealError) as exc:
        ss.unwrap_dek(wrap, kek, hotel=HOTEL, snapshot_id=SNAP)
    assert exc.value.code == "wrap_does_not_open"


def test_kek_is_not_the_root():
    root = os.urandom(32)
    assert ss.kek_from_root(root) != root
    assert ss.kek_from_root(root) == ss.kek_from_root(root)


# ---------------------------------------------------------------------------------------------- manifest


def manifest_args(**over):
    dek = ss.new_dek()
    work_data = os.urandom(100)
    _, work = seal(work_data, dek=dek)
    _, image = seal(os.urandom(200), dek=dek, name="image.tar.sealed")
    args = dict(
        hotel=HOTEL, snapshot_id=SNAP, name="before-upgrade", labels={"team": "a"},
        created_at="2026-12-07T10:00:00+00:00", ttl_seconds=7 * 86400, size_bytes=300,
        owner_id="guest:abc", api_key_sha256="a" * 64, committed_image_id="sha256:" + "b" * 64,
        work_archive_sha256=hashlib.sha256(work_data).hexdigest(), work=work, image=image,
    )
    args.update(over)
    return args


def test_manifest_round_trip():
    raw = ss.build_manifest(**manifest_args())
    doc = ss.parse_manifest(raw, hotel=HOTEL, snapshot_id=SNAP)
    assert doc["name"] == "before-upgrade"
    assert set(doc["objects"]) == {"work.tar.gz.sealed", "image.tar.sealed"}


def test_manifest_names_this_hotel_and_snapshot():
    raw = ss.build_manifest(**manifest_args())
    with pytest.raises(ss.SnapshotSealError):
        ss.parse_manifest(raw, hotel="nc-sealed-3", snapshot_id=SNAP)
    with pytest.raises(ss.SnapshotSealError):
        ss.parse_manifest(raw, hotel=HOTEL, snapshot_id="snap_ffffffffffff")


def test_manifest_work_hash_must_match_the_object():
    with pytest.raises(ss.SnapshotSealError):
        ss.build_manifest(**manifest_args(work_archive_sha256="c" * 64))


def test_manifest_refuses_non_canonical_and_extra_fields():
    raw = ss.build_manifest(**manifest_args())
    with pytest.raises(ss.SnapshotSealError):
        ss.parse_manifest(raw.replace(b",", b", ", 1), hotel=HOTEL, snapshot_id=SNAP)
    import json
    doc = json.loads(raw)
    doc["extra"] = 1
    with pytest.raises(ss.SnapshotSealError):
        ss.parse_manifest(ss.canonical(doc), hotel=HOTEL, snapshot_id=SNAP)
    with pytest.raises(ss.SnapshotSealError):
        ss.parse_manifest(b"not json", hotel=HOTEL, snapshot_id=SNAP)


def test_manifest_sealed_and_opened_as_its_own_object():
    dek = ss.new_dek()
    raw = ss.build_manifest(**manifest_args())
    sealed, _ = seal(raw, dek=dek, name="manifest.sealed")
    plain, _ = open_(sealed, dek=dek, name="manifest.sealed")
    assert ss.parse_manifest(plain, hotel=HOTEL, snapshot_id=SNAP)["snapshot_id"] == SNAP


# ---------------------------------------------------------------------------------------------- names, switch


def test_object_key():
    assert ss.object_key(HOTEL, SNAP, "image.tar.sealed") == f"snap/{HOTEL}/{SNAP}/image.tar.sealed"
    for hotel, snap, name in [("../x", SNAP, "image.tar.sealed"), (HOTEL, "snap_../x", "image.tar.sealed"),
                              (HOTEL, SNAP, "other"), ("", SNAP, "manifest.sealed")]:
        with pytest.raises(ss.SnapshotSealError):
            ss.object_key(hotel, snap, name)


@pytest.mark.parametrize("env,on", [({}, False), ({"ROOM_SNAPSHOT_OFFLOAD": "0"}, False),
                                    ({"ROOM_SNAPSHOT_OFFLOAD": "true"}, False), ({"ROOM_SNAPSHOT_OFFLOAD": "yes"}, False),
                                    ({"ROOM_SNAPSHOT_OFFLOAD": "1"}, True), ({"ROOM_SNAPSHOT_OFFLOAD": " 1\n"}, True)])
def test_switch_defaults_off(env, on):
    assert ss.offload_enabled(env) is on


def test_marks_default_and_bounds():
    assert ss.offload_marks({}) == (75, 24 * 3600)
    assert ss.offload_marks({"ROOM_SNAPSHOT_OFFLOAD_PCT": "60", "ROOM_SNAPSHOT_COLD_AFTER_SECONDS": "3600"}) == (60, 3600)
    for env in [{"ROOM_SNAPSHOT_OFFLOAD_PCT": "59"}, {"ROOM_SNAPSHOT_OFFLOAD_PCT": "91"},
                {"ROOM_SNAPSHOT_OFFLOAD_PCT": "-5"}, {"ROOM_SNAPSHOT_OFFLOAD_PCT": "75.5"},
                {"ROOM_SNAPSHOT_COLD_AFTER_SECONDS": "60"}, {"ROOM_SNAPSHOT_COLD_AFTER_SECONDS": "x"}]:
        with pytest.raises(ss.SnapshotSealError):
            ss.offload_marks(env)


def test_hotel_api_does_not_import_the_module_yet():
    """Step 1 is not wired: the hotel API process never loads it, so merging changes no hotel."""
    root = Path(__file__).resolve().parents[1]
    code = "import sys, cathedral.sandbox_guest, cathedral.sandbox_server; print('cathedral.snapshot_seal' in sys.modules)"
    out = subprocess.run([sys.executable, "-c", code], cwd=root, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr[-2000:]
    assert out.stdout.strip() == "False"
