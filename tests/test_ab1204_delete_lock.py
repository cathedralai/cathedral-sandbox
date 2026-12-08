"""AB#1204: the room list never waits on a room delete or template disk walk.

InMemorySandboxProvider.finish_delete (and delete / sweep) previously ran
shutil.rmtree(sandbox.root) while holding self._lock, and publish_template
ran _disk_bytes(sandbox) twice while holding self._lock. Any slow room
removal or template walk stalled list(), quota(), and every other call
waiting on self._lock.
"""

from __future__ import annotations

import shutil
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from cathedral import sandbox_api as api
from cathedral import sandbox_provider as sp
from cathedral.sandbox_api import CreateSandboxRequest, ImageSource
from cathedral.sandbox_provider import InMemorySandboxProvider, SandboxOpError

SLOW = 2.5  # fake rmtree / disk-walk hold when lock is contended


def _create_room(p: InMemorySandboxProvider) -> str:
    req = CreateSandboxRequest(
        image=ImageSource(image="repo/tool:latest"),
        resources=api.Resources(vcpu=1, memory_gib=2, disk_gib=5),
    )
    return p.create(req, api_key="k1", idempotency=None, body_digest="x")["id"]


@pytest.fixture
def provider() -> InMemorySandboxProvider:
    p = InMemorySandboxProvider(disk_background=True)
    try:
        yield p
    finally:
        p.close()


def _install_slow_rmtree(
    monkeypatch, target: Path, *, entered: threading.Event, release: threading.Event
) -> list[Path]:
    real = shutil.rmtree
    seen: list[Path] = []

    def slow(path, *args, **kwargs):
        p = Path(path)
        if p == target:
            seen.append(p)
            entered.set()
            release.wait(SLOW)
        return real(path, *args, **kwargs)

    monkeypatch.setattr(sp.shutil, "rmtree", slow)
    return seen


def test_list_returns_fast_during_slow_finish_delete(provider, monkeypatch) -> None:
    keep = _create_room(provider)
    victim = _create_room(provider)
    victim_root = provider._sandboxes[victim].root  # noqa: SLF001
    provider.begin_delete(victim)

    entered, release = threading.Event(), threading.Event()
    seen = _install_slow_rmtree(monkeypatch, victim_root, entered=entered, release=release)

    err: list[BaseException] = []

    def run() -> None:
        try:
            provider.finish_delete(victim)
        except BaseException as exc:  # pragma: no cover
            err.append(exc)

    t = threading.Thread(target=run)
    t.start()
    try:
        assert entered.wait(2.0), "finish_delete did not reach rmtree"
        t0 = time.monotonic()
        docs = provider.list(labels=[], state=None)
        took = time.monotonic() - t0
        print(f"finish_delete list() took {took:.4f}s")
    finally:
        release.set()
        t.join(5.0)

    assert not err
    assert not t.is_alive()
    assert seen == [victim_root]
    assert not victim_root.exists()
    assert not provider.has_record(victim)
    assert [d["id"] for d in docs] == [keep]
    assert took < 1.0, f"list() waited {took:.3f}s on finish_delete rmtree"


def test_list_returns_fast_during_slow_delete(provider, monkeypatch) -> None:
    keep = _create_room(provider)
    victim = _create_room(provider)
    victim_root = provider._sandboxes[victim].root  # noqa: SLF001

    entered, release = threading.Event(), threading.Event()
    seen = _install_slow_rmtree(monkeypatch, victim_root, entered=entered, release=release)

    t = threading.Thread(target=provider.delete, args=(victim,))
    t.start()
    try:
        assert entered.wait(2.0), "delete did not reach rmtree"
        t0 = time.monotonic()
        docs = provider.list(labels=[], state=None)
        took = time.monotonic() - t0
        print(f"delete list() took {took:.4f}s")
    finally:
        release.set()
        t.join(5.0)

    assert not t.is_alive()
    assert seen == [victim_root]
    assert not victim_root.exists()
    assert [d["id"] for d in docs] == [keep]
    assert took < 1.0, f"list() waited {took:.3f}s on delete rmtree"


def test_list_returns_fast_during_slow_sweep(provider, monkeypatch) -> None:
    keep = _create_room(provider)
    victim = _create_room(provider)
    victim_root = provider._sandboxes[victim].root  # noqa: SLF001
    provider._sandboxes[victim].expires_at = datetime(2020, 1, 1, tzinfo=timezone.utc)  # noqa: SLF001

    entered, release = threading.Event(), threading.Event()
    seen = _install_slow_rmtree(monkeypatch, victim_root, entered=entered, release=release)
    removed: list[int] = []

    t = threading.Thread(target=lambda: removed.append(provider.sweep()))
    t.start()
    try:
        assert entered.wait(2.0), "sweep did not reach rmtree"
        t0 = time.monotonic()
        docs = provider.list(labels=[], state=None)
        took = time.monotonic() - t0
        print(f"sweep list() took {took:.4f}s")
    finally:
        release.set()
        t.join(5.0)

    assert not t.is_alive()
    assert removed == [1]
    assert seen == [victim_root]
    assert not victim_root.exists()
    assert [d["id"] for d in docs] == [keep]
    assert took < 1.0, f"list() waited {took:.3f}s on sweep rmtree"


def test_list_returns_fast_during_slow_publish_template(provider, monkeypatch) -> None:
    sid = _create_room(provider)
    other = _create_room(provider)
    provider.write_file(sid, "/work/hello.txt", b"hello world", None)

    real = provider._disk_bytes  # noqa: SLF001
    entered, release = threading.Event(), threading.Event()
    calls: list[str] = []

    def slow_disk(sandbox):
        calls.append(sandbox.id)
        entered.set()
        release.wait(SLOW)
        return real(sandbox)

    monkeypatch.setattr(provider, "_disk_bytes", slow_disk)
    out: list[dict] = []
    err: list[BaseException] = []

    def run() -> None:
        try:
            out.append(provider.publish_template(sid, name="tpl-slow"))
        except BaseException as exc:  # pragma: no cover
            err.append(exc)

    t = threading.Thread(target=run)
    t.start()
    try:
        assert entered.wait(2.0), "publish_template did not reach _disk_bytes"
        t0 = time.monotonic()
        docs = provider.list(labels=[], state=None)
        took = time.monotonic() - t0
        print(f"publish_template list() took {took:.4f}s")
    finally:
        release.set()
        t.join(5.0)

    assert not err
    assert not t.is_alive()
    assert len(out) == 1 and out[0]["status"] == "READY"
    assert calls == [sid]  # walked once, not twice
    assert {d["id"] for d in docs} == {sid, other}
    assert provider.image_status(out[0]["uid"])["size_bytes"] >= 11
    assert provider.image_status(out[0]["image_ref"])["size_bytes"] == provider.image_status(out[0]["uid"])["size_bytes"]
    assert took < 1.0, f"list() waited {took:.3f}s on publish_template disk walk"


def test_publish_template_fails_cleanly_if_room_deleted_mid_walk(provider, monkeypatch) -> None:
    sid = _create_room(provider)
    real = provider._disk_bytes  # noqa: SLF001
    entered, release = threading.Event(), threading.Event()

    def slow_disk(sandbox):
        entered.set()
        release.wait(SLOW)
        return real(sandbox)

    monkeypatch.setattr(provider, "_disk_bytes", slow_disk)
    caught: list[SandboxOpError] = []

    def run() -> None:
        try:
            provider.publish_template(sid, name="tpl-race")
        except SandboxOpError as exc:
            caught.append(exc)

    t = threading.Thread(target=run)
    t.start()
    try:
        assert entered.wait(2.0)
        provider.delete(sid)
    finally:
        release.set()
        t.join(5.0)

    assert not t.is_alive()
    assert len(caught) == 1
    assert caught[0].code == "sandbox_not_found" and caught[0].http_status == 404
    assert provider.list_templates() == []
