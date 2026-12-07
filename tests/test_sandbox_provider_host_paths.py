"""Room-planted FIFOs and symlinks must not hang or mislead the hotel API.

The hotel API runs as poolroom on the hotel's own Linux kernel (not inside
gVisor), next to the room's /work bind mount. The room can write /work at any
time, so it can plant a FIFO where the API will write, point a symlink at a
hotel file, or swap a folder for a symlink while a disk walk runs.
"""

from __future__ import annotations

import os
import threading

import pytest

from cathedral import sandbox_api as api
from cathedral import sandbox_provider as sp
from cathedral.sandbox_api import CreateSandboxRequest, ImageSource
from cathedral.sandbox_provider import InMemorySandboxProvider, SandboxOpError


def _room(p: InMemorySandboxProvider) -> str:
    req = CreateSandboxRequest(
        image=ImageSource(image="repo/tool:latest"), resources=api.Resources(vcpu=1, memory_gib=2, disk_gib=5)
    )
    return p.create(req, api_key="k1", idempotency=None, body_digest="x")["id"]


def test_write_file_onto_a_planted_fifo_is_refused_not_hung() -> None:
    p = InMemorySandboxProvider()
    sid = _room(p)
    fifo = p._sandboxes[sid].root / "work" / "pipe"
    fifo.parent.mkdir(parents=True, exist_ok=True)
    os.mkfifo(fifo)
    outcome: list[object] = []

    def run() -> None:
        try:
            p._ctx.api_key = "k1"
            p.write_file(sid, "/work/pipe", b"data", None)
            outcome.append("written")
        except BaseException as exc:  # noqa: BLE001
            outcome.append(exc)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(5)
    hung = t.is_alive()
    if hung:  # free the stuck writer so the test run can end
        fd = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
        t.join(5)
        os.close(fd)
    assert not hung, "write_file hung on a FIFO the room planted"
    assert len(outcome) == 1 and isinstance(outcome[0], SandboxOpError)
    assert outcome[0].code == "not_a_file" and outcome[0].http_status == 400


def test_write_file_normal_path_unchanged() -> None:
    p = InMemorySandboxProvider()
    sid = _room(p)
    p._ctx.api_key = "k1"
    p.write_file(sid, "/work/a/b.txt", b"hello", 0o640)
    target = p._sandboxes[sid].root / "work" / "a" / "b.txt"
    assert target.read_bytes() == b"hello"
    assert target.stat().st_mode & 0o777 == 0o640
    p.write_file(sid, "/work/a/b.txt", b"hi", None)
    assert target.read_bytes() == b"hi"


def test_disk_bytes_does_not_count_a_file_behind_a_symlink(tmp_path) -> None:
    p = InMemorySandboxProvider()
    sid = _room(p)
    root = p._sandboxes[sid].root
    (root / "work").mkdir(parents=True, exist_ok=True)
    (root / "work" / "f").write_bytes(b"a" * 100)
    hotel_file = tmp_path / "hotel-file"
    hotel_file.write_bytes(b"s" * 50_000)
    (root / "work" / "link").symlink_to(hotel_file)
    assert p._disk_bytes(p._sandboxes[sid]) == 100


def test_disk_bytes_missing_root_is_zero(tmp_path) -> None:
    p = InMemorySandboxProvider()
    sid = _room(p)
    sandbox = p._sandboxes[sid]
    sandbox.root = tmp_path / "gone"
    assert p._disk_bytes(sandbox) == 0


def test_walk_size_does_not_follow_a_folder_swapped_for_a_symlink(tmp_path, monkeypatch) -> None:
    root = tmp_path / "room"
    (root / "d").mkdir(parents=True)
    (root / "d" / "f").write_bytes(b"a" * 10)
    outside = tmp_path / "hotel"
    outside.mkdir()
    (outside / "big").write_bytes(b"s" * 40_000)
    real_scandir = os.scandir
    swapped: list[bool] = []

    class _Listed:
        def __init__(self, entries):
            self._entries = entries

        def __enter__(self):
            return iter(self._entries)

        def __exit__(self, *exc):
            return False

        def __iter__(self):
            return iter(self._entries)

        def close(self) -> None:
            pass

    def racing_scandir(target=None):
        it = real_scandir(target) if target is not None else real_scandir()
        if swapped:
            return it
        with it:
            entries = list(it)
        # The room swaps d for a link to a hotel folder after the listing.
        (root / "d" / "f").unlink()
        (root / "d").rmdir()
        (root / "d").symlink_to(outside)
        swapped.append(True)
        return _Listed(entries)

    monkeypatch.setattr(sp.os, "scandir", racing_scandir)
    assert sp._walk_size(root, None) == 0
    assert swapped


def test_symlink_loop_is_a_400_not_a_crash() -> None:
    p = InMemorySandboxProvider()
    sid = _room(p)
    work = p._sandboxes[sid].root / "work"
    work.mkdir(parents=True, exist_ok=True)
    (work / "x").symlink_to(work / "y")
    (work / "y").symlink_to(work / "x")
    p._ctx.api_key = "k1"
    with pytest.raises(SandboxOpError) as err:
        p.write_file(sid, "/work/x/z", b"data", None)
    assert err.value.http_status == 400
