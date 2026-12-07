"""AB#1204: the room list never waits on a disk walk.

On a hotel, one room with a huge file tree made each list walk past the
broker's 10 s timeout; the broker retried and the walks piled up, so the list
never answered. In background mode (CATHEDRAL_SANDBOX_DISK_BACKGROUND=1) a
list or GET returns the last known size, at most one walk per room runs at a
time in a small pool, and each walk has a time limit.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from cathedral import sandbox_provider as sp
from cathedral import sandbox_api as api
from cathedral.sandbox_api import CreateSandboxRequest, ImageSource
from cathedral.sandbox_provider import InMemorySandboxProvider

REPO = Path(__file__).resolve().parents[1]
SLOW = 3.0  # a "huge" room: its walk takes this long


def _sid(p: InMemorySandboxProvider) -> str:
    req = CreateSandboxRequest(
        image=ImageSource(image="repo/tool:latest"), resources=api.Resources(vcpu=1, memory_gib=2, disk_gib=5)
    )
    return p.create(req, api_key="k1", idempotency=None, body_digest="x")["id"]


@pytest.fixture
def bg() -> InMemorySandboxProvider:
    p = InMemorySandboxProvider(disk_background=True)
    try:
        yield p
    finally:
        p.close()


def _slow_walk(p: InMemorySandboxProvider, monkeypatch, *, release: threading.Event, calls: list[str]) -> None:
    real = p._measure_disk

    def slow(sandbox, deadline):
        calls.append(sandbox.id)
        release.wait(SLOW)
        return real(sandbox, deadline)

    monkeypatch.setattr(p, "_measure_disk", slow)


def _wait_until(cond, timeout: float = 5.0) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return
        time.sleep(0.01)
    raise AssertionError("condition not met in time")


def test_flag_defaults_off_and_reads_the_env(monkeypatch) -> None:
    monkeypatch.delenv(sp.DISK_BACKGROUND_ENV, raising=False)
    p = InMemorySandboxProvider()
    try:
        assert p.disk_walk_stats()["background"] is False
    finally:
        p.close()
    monkeypatch.setenv(sp.DISK_BACKGROUND_ENV, "1")
    monkeypatch.setenv(sp.DISK_MAX_AGE_ENV, "120")
    monkeypatch.setenv(sp.DISK_WALK_SECONDS_ENV, "nonsense")
    p = InMemorySandboxProvider()
    try:
        stats = p.disk_walk_stats()
        assert stats["background"] is True
        assert stats["max_age_seconds"] == 120.0
        assert stats["walk_seconds"] == sp._DISK_BG_WALK_SECONDS  # a bad value keeps the default
    finally:
        p.close()


def test_a_slow_room_does_not_delay_the_list(bg, monkeypatch) -> None:
    sid = _sid(bg)
    release, calls = threading.Event(), []
    _slow_walk(bg, monkeypatch, release=release, calls=calls)
    t0 = time.monotonic()
    docs = bg.list(labels=[], state=None)
    took = time.monotonic() - t0
    release.set()
    assert [d["id"] for d in docs] == [sid]
    assert took < 1.0, f"list took {took:.2f}s behind a slow disk walk"
    assert docs[0]["metrics"]["disk_bytes_measured_at"] is None  # not measured yet
    t0 = time.monotonic()
    bg.get(sid)
    assert time.monotonic() - t0 < 1.0 + sp._DISK_BG_GET_WAIT


def test_positive_control_old_path_waits_for_the_walk(monkeypatch) -> None:
    # Background mode off (today's behaviour): the same slow room holds the list.
    p = InMemorySandboxProvider(disk_background=False)
    try:
        _sid(p)
        real = p._disk_bytes

        def slow(sandbox):
            time.sleep(1.5)
            return real(sandbox)

        monkeypatch.setattr(p, "_disk_bytes", slow)
        t0 = time.monotonic()
        p.list(labels=[], state=None)
        assert time.monotonic() - t0 >= 1.5
    finally:
        p.close()


def test_concurrent_lists_start_one_walk_per_room(bg, monkeypatch) -> None:
    sid = _sid(bg)
    release, calls = threading.Event(), []
    _slow_walk(bg, monkeypatch, release=release, calls=calls)
    threads = [threading.Thread(target=bg.list, kwargs={"labels": [], "state": None}) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(2.0)
        assert not t.is_alive(), "a list call blocked on the walk"
    bg.get(sid)  # a GET joins the running walk too
    assert calls == [sid]
    assert bg.disk_walk_stats()["running"] == 1
    release.set()
    _wait_until(lambda: bg.disk_walk_stats()["running"] == 0)
    # Inside the max age: no new walk, however many lists come.
    for _ in range(5):
        bg.list(labels=[], state=None)
    assert calls == [sid]
    assert bg.disk_walk_stats()["started"] == 1


def test_sizes_update_after_the_walk(bg) -> None:
    sid = _sid(bg)
    bg.write_file(sid, "/work/a.bin", b"x" * 8192, None)
    _wait_until(lambda: (bg.list(labels=[], state=None)[0]["metrics"]["disk_bytes"] >= 8192))
    doc = bg.list(labels=[], state=None)[0]
    assert doc["metrics"]["disk_bytes_measured_at"] is not None
    # Field names stay the same as before; only the measured_at field is new.
    assert {"cpu_seconds", "memory_peak_bytes", "disk_bytes", "network_bytes", "started_at", "deleted_at"} <= set(doc["metrics"])
    bg.write_file(sid, "/work/b.bin", b"y" * 8192, None)
    bg._sandboxes[sid].disk_tried_at -= 1000  # noqa: SLF001 - past the max age
    _wait_until(lambda: bg.list(labels=[], state=None)[0]["metrics"]["disk_bytes"] >= 16384)


def test_a_walk_past_its_time_limit_keeps_the_old_size_and_backs_off(bg) -> None:
    sid = _sid(bg)
    bg.write_file(sid, "/work/a.bin", b"x" * 4096, None)
    _wait_until(lambda: bg.get(sid)["metrics"]["disk_bytes"] >= 4096)
    known = bg.get(sid)["metrics"]["disk_bytes"]
    many = bg._sandboxes[sid].root / "work" / "many"  # noqa: SLF001
    many.mkdir()
    for i in range(3000):
        (many / f"f{i}").write_bytes(b"z" * 10)
    bg._disk_walk_seconds = 1e-9  # noqa: SLF001 - every walk times out
    bg._sandboxes[sid].disk_tried_at -= 1000  # noqa: SLF001
    bg.list(labels=[], state=None)
    _wait_until(lambda: bg.disk_walk_stats()["timed_out"] == 1 and bg.disk_walk_stats()["running"] == 0)
    assert bg.list(labels=[], state=None)[0]["metrics"]["disk_bytes"] == known
    assert bg.disk_walk_stats()["timed_out"] == 1  # the next list did not walk again at once


def test_a_room_deleted_mid_walk_is_not_listed_and_the_walk_is_dropped(bg, monkeypatch) -> None:
    a, b = _sid(bg), _sid(bg)
    release, calls = threading.Event(), []
    _slow_walk(bg, monkeypatch, release=release, calls=calls)
    bg.list(labels=[], state=None)
    bg.delete(b)
    bg.finish_delete(b)
    release.set()
    _wait_until(lambda: bg.disk_walk_stats()["running"] == 0)
    assert [d["id"] for d in bg.list(labels=[], state=None)] == [a]


def test_walk_size_counts_files_and_skips_symlinks(tmp_path) -> None:
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "f").write_bytes(b"a" * 100)
    (tmp_path / "g").write_bytes(b"b" * 50)
    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    outside.write_bytes(b"c" * 10_000)
    try:
        (tmp_path / "link").symlink_to(outside)
        assert sp._walk_size(tmp_path, None) == 150
    finally:
        outside.unlink()
    with pytest.raises(OSError):
        sp._walk_size(tmp_path / "gone", None)


def test_close_stops_the_pool(monkeypatch) -> None:
    p = InMemorySandboxProvider(disk_background=True)
    _sid(p)
    release, calls = threading.Event(), []
    _slow_walk(p, monkeypatch, release=release, calls=calls)
    p.list(labels=[], state=None)
    p.close()
    release.set()
    assert p._disk_pool is None  # noqa: SLF001


def test_kit_turns_background_disk_sizes_on() -> None:
    profile = (REPO / "room-kit/profiles/v1.sh").read_text()
    assert "CATHEDRAL_SANDBOX_DISK_BACKGROUND=1" in profile
