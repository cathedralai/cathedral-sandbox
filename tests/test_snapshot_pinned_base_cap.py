"""Tests for counting deduplicated pinned base-image bytes in the snapshot cap (Task 104b).

Default OFF (CATHEDRAL_SANDBOX_SNAPSHOT_COUNT_BASE_BYTES unset or "0"):
  snapshot cap counts only stored layer + /work archive bytes (existing behavior).
Opt-in ON (CATHEDRAL_SANDBOX_SNAPSHOT_COUNT_BASE_BYTES="1"):
  snapshot cap counts stored layer + /work archive bytes PLUS deduplicated
  pinned base-image bytes across all live snapshots (and in-flight captures/imports),
  refusing new snapshots with 429 snapshot_store_sold_out (Retry-After: 30)
  before pausing or committing when the cap would be exceeded.
"""

from __future__ import annotations

import datetime as _dt
import json

import pytest

from cathedral import sandbox_provider
from cathedral.sandbox_api import ApiKey, CreateSandboxRequest, ImageSource, Resources
from cathedral.sandbox_guest import DockerGuestProvider
from cathedral.sandbox_provider import (
    SNAPSHOT_COUNT_BASE_BYTES_ENV,
    InMemorySandboxProvider,
    SandboxOpError,
)
from cathedral.sandbox_server import SandboxApplication
from cathedral.sandbox_snapshot_store import SnapshotIndexStore
from tests.fake_docker_cli import FakeDocker, install

RES = Resources(vcpu=1, memory_gib=1, disk_gib=5)
GIB = 1 << 30


@pytest.fixture
def fake(tmp_path, monkeypatch) -> FakeDocker:
    docker = install(tmp_path, monkeypatch)
    docker.add_image("base-a:latest")
    docker.add_image("base-b:latest")
    docker.add_image("base-c:latest")
    docker.set(
        image_sizes={
            "base-a:latest": 40 * GIB,
            "base-b:latest": 40 * GIB,
            "base-c:latest": 40 * GIB,
        }
    )
    return docker


def _small_work_writer(payload: bytes = b"x" * 1024):
    def _write(work_dir, dest, *, max_bytes=None, deadline=None):
        dest.write_bytes(payload)

    return _write


def _room(provider: DockerGuestProvider, image: str, digest: str, api_key: str = "k") -> str:
    req = CreateSandboxRequest(image=ImageSource(image=image), resources=RES)
    return provider.create(req, api_key=api_key, idempotency=None, body_digest=digest)["id"]


def _snap(provider: DockerGuestProvider, sid: str, **kw) -> dict:
    return provider.get_operation(provider.snapshot(sid, **kw))["result"]


def test_default_off_ignores_pinned_base_bytes(fake, monkeypatch) -> None:
    """Default OFF: 3 snapshots on 3 x 40 GiB bases succeed under a 100 GiB cap."""
    monkeypatch.delenv(SNAPSHOT_COUNT_BASE_BYTES_ENV, raising=False)
    monkeypatch.setattr(sandbox_provider, "_write_work_archive", _small_work_writer())
    p = DockerGuestProvider(inner=InMemorySandboxProvider(max_snapshot_bytes=100 * GIB, enforce_disk=True))
    try:
        assert p._inner.count_base_bytes is False  # noqa: SLF001
        r1 = _room(p, "base-a:latest", "d1")
        r2 = _room(p, "base-b:latest", "d2")
        r3 = _room(p, "base-c:latest", "d3")
        _snap(p, r1)
        _snap(p, r2)
        _snap(p, r3)
        assert len(p.list_snapshots()) == 3
    finally:
        p.close()


def test_count_base_bytes_env_refuses_new_base_and_deduplicates_shared_base(fake, monkeypatch) -> None:
    """ON via env: shared base counted once; distinct bases hitting cap return 429 before pause."""
    monkeypatch.setenv(SNAPSHOT_COUNT_BASE_BYTES_ENV, "1")
    monkeypatch.setattr(sandbox_provider, "_write_work_archive", _small_work_writer())
    p = DockerGuestProvider(inner=InMemorySandboxProvider(max_snapshot_bytes=100 * GIB, enforce_disk=True))
    try:
        assert p._inner.count_base_bytes is True  # noqa: SLF001
        r_a1 = _room(p, "base-a:latest", "a1")
        r_a2 = _room(p, "base-a:latest", "a2")
        r_b = _room(p, "base-b:latest", "b1")
        r_c = _room(p, "base-c:latest", "c1")

        # Snap 1 on base-a: ~40 GiB pinned <= 100 GiB -> allowed.
        s1 = _snap(p, r_a1)
        # Snap 2 on SAME base-a: still ~40 GiB pinned (deduplicated!) -> allowed.
        s2 = _snap(p, r_a2)
        # Snap 3 on base-b: ~80 GiB pinned <= 100 GiB -> allowed.
        s3 = _snap(p, r_b)
        assert len(p.list_snapshots()) == 3
        # Public list_snapshots contract must not leak internal base-accounting fields.
        for doc in p.list_snapshots():
            assert "base_image_key" not in doc
            assert "base_image_bytes" not in doc

        pauses_before = len(fake.calls_of("pause"))
        # Snap 4 on base-c: 40+40+40 = 120 GiB > 100 GiB -> 429 BEFORE pausing!
        with pytest.raises(SandboxOpError) as err:
            p.snapshot(r_c)
        assert (err.value.code, err.value.http_status, err.value.retry_after) == (
            "snapshot_store_sold_out",
            429,
            30,
        )
        assert len(fake.calls_of("pause")) == pauses_before
        assert fake.status_of(r_c) == "running"

        # Another snapshot on ALREADY-PINNED base-a still fits (~80 GiB <= 100 GiB)!
        s4 = _snap(p, r_a1)
        assert s4["snapshot_id"]

        # Deleting s1 alone does NOT free base-a (s2 and s4 still pin base-a).
        assert p.delete_snapshot(s1["snapshot_id"]) is True
        with pytest.raises(SandboxOpError) as err2:
            p.snapshot(r_c)
        assert (err2.value.code, err2.value.http_status) == ("snapshot_store_sold_out", 429)

        # Deleting ALL snapshots pinning base-a frees base-a's 40 GiB -> base-c now succeeds!
        assert p.delete_snapshot(s2["snapshot_id"]) is True
        assert p.delete_snapshot(s4["snapshot_id"]) is True
        s5 = _snap(p, r_c)
        assert s5["snapshot_id"]
        assert {d["snapshot_id"] for d in p.list_snapshots()} == {s3["snapshot_id"], s5["snapshot_id"]}
    finally:
        p.close()


def test_http_429_when_pinned_base_exceeds_cap(fake, monkeypatch) -> None:
    """Over HTTP, exceeding cap via pinned base bytes returns 429 snapshot_store_sold_out + Retry-After: 30."""
    monkeypatch.setenv(SNAPSHOT_COUNT_BASE_BYTES_ENV, "1")
    monkeypatch.setattr(sandbox_provider, "_write_work_archive", _small_work_writer())
    p = DockerGuestProvider(inner=InMemorySandboxProvider(max_snapshot_bytes=50 * GIB, enforce_disk=True))
    try:
        app = SandboxApplication(p)
        r_a = _room(p, "base-a:latest", "a1")
        r_b = _room(p, "base-b:latest", "b1")
        ok = app.dispatch("POST", f"/v1/sandboxes/{r_a}/snapshot", {"Authorization": "Bearer k"}, b"{}")
        assert ok.status == 202
        full = app.dispatch("POST", f"/v1/sandboxes/{r_b}/snapshot", {"Authorization": "Bearer k"}, b"{}")
        assert full.status == 429
        assert json.loads(full.body)["error"]["code"] == "snapshot_store_sold_out"
        assert full.headers["Retry-After"] == "30"
    finally:
        p.close()


def test_expired_snapshot_releases_pinned_base_bytes(fake, monkeypatch) -> None:
    """When the last snapshot pinning a base expires, the sweep releases its base bytes."""
    monkeypatch.setenv(SNAPSHOT_COUNT_BASE_BYTES_ENV, "1")
    monkeypatch.setattr(sandbox_provider, "_write_work_archive", _small_work_writer())
    p = DockerGuestProvider(inner=InMemorySandboxProvider(max_snapshot_bytes=50 * GIB, enforce_disk=True))
    try:
        r_a = _room(p, "base-a:latest", "a1")
        r_b = _room(p, "base-b:latest", "b1")
        s1 = _snap(p, r_a, ttl_seconds=60)

        with pytest.raises(SandboxOpError) as err:
            p.snapshot(r_b)
        assert (err.value.code, err.value.http_status) == ("snapshot_store_sold_out", 429)

        # Backdate s1's creation time past its TTL so the next sweep drops it.
        with p._inner._lock:  # noqa: SLF001
            tar_path, rec = p._inner._snapshots[s1["snapshot_id"]]  # noqa: SLF001
            p._inner._snapshots[s1["snapshot_id"]] = (  # noqa: SLF001
                tar_path,
                type(rec)(
                    snapshot_id=rec.snapshot_id,
                    size_bytes=rec.size_bytes,
                    ttl_seconds=rec.ttl_seconds,
                    created_at=rec.created_at - _dt.timedelta(seconds=120),
                    name=rec.name,
                    labels=rec.labels,
                ),
            )

        # Next snapshot triggers sweep -> s1 expires -> base-a's 40 GiB is freed -> r_b succeeds!
        s2 = _snap(p, r_b)
        assert s2["snapshot_id"]
    finally:
        p.close()


def test_fork_chain_inherits_root_base_image_without_double_counting(fake, monkeypatch) -> None:
    """A snapshot of a room forked from a snapshot inherits the root base key (no double count)."""
    monkeypatch.setenv(SNAPSHOT_COUNT_BASE_BYTES_ENV, "1")
    p = DockerGuestProvider(inner=InMemorySandboxProvider(max_snapshot_bytes=50 * GIB, enforce_disk=True))
    try:
        r_a = _room(p, "base-a:latest", "a1")
        s1 = _snap(p, r_a)
        forked = p.create(
            CreateSandboxRequest(snapshot_id=s1["snapshot_id"], resources=RES),
            api_key="k",
            idempotency=None,
            body_digest="fork1",
        )["id"]
        # Snapshot of forked room should deduplicate to base-a (40 GiB <= 50 GiB), NOT 80 GiB.
        s2 = _snap(p, forked)
        assert s2["snapshot_id"]
        assert len(p.list_snapshots()) == 2
    finally:
        p.close()


def test_default_off_matches_main_with_inflight_import_and_store_limited_413(monkeypatch) -> None:
    """Default OFF matches main: begin_snapshot ignores in-flight imports, and store-limited finish returns 413."""
    monkeypatch.delenv(SNAPSHOT_COUNT_BASE_BYTES_ENV, raising=False)
    # 10 GiB cap, 8 GiB import in flight, 5 GiB room -> main gives capture 5 GiB (not 2 GiB).
    inner_off = InMemorySandboxProvider(max_snapshot_bytes=10 * GIB, enforce_disk=True)
    sid_off = inner_off.create(
        CreateSandboxRequest(image=ImageSource(image="base-a:latest"), resources=RES),
        api_key="k",
        idempotency=None,
        body_digest="off-imp",
    )["id"]
    inner_off.begin_import("snap_inflight01", size_bytes=8 * GIB, ttl_seconds=600)
    _, cap_off = inner_off.begin_snapshot(sid_off)
    assert cap_off is not None
    assert cap_off.max_bytes == 5 * GIB
    assert cap_off.store_limited is False
    inner_off.abort_snapshot(cap_off)
    inner_off.end_import("snap_inflight01")

    # Contrast: with switch ON, the same in-flight import leaves 2 GiB (store_limited=True).
    inner_on = InMemorySandboxProvider(max_snapshot_bytes=10 * GIB, count_base_bytes=True, enforce_disk=True)
    sid_on = inner_on.create(
        CreateSandboxRequest(image=ImageSource(image="base-a:latest"), resources=RES),
        api_key="k",
        idempotency=None,
        body_digest="on-imp",
    )["id"]
    inner_on.begin_import("snap_inflight02", size_bytes=8 * GIB, ttl_seconds=600)
    _, cap_on = inner_on.begin_snapshot(sid_on)
    assert cap_on is not None
    assert cap_on.max_bytes == 2 * GIB
    assert cap_on.store_limited is True
    # Switch ON: store-limited finish exceeding capture.max_bytes (<= disk_cap) raises 429 sold-out.
    with pytest.raises(SandboxOpError) as err_on:
        inner_on.finish_snapshot(
            cap_on, size_bytes=3 * GIB, work_archive_bytes=1024, work_archive_sha256="0" * 64
        )
    assert (err_on.value.code, err_on.value.http_status) == ("snapshot_store_sold_out", 429)
    inner_on.abort_snapshot(cap_on)
    inner_on.end_import("snap_inflight02")

    # Switch OFF: store-limited finish exceeding capture.max_bytes (<= disk_cap) returns 413 just like main.
    inner_small = InMemorySandboxProvider(max_snapshot_bytes=3 * GIB, enforce_disk=True)
    sid_small = inner_small.create(
        CreateSandboxRequest(image=ImageSource(image="base-a:latest"), resources=RES),
        api_key="k",
        idempotency=None,
        body_digest="off-413",
    )["id"]
    _, cap_small = inner_small.begin_snapshot(sid_small)
    assert cap_small is not None
    assert cap_small.max_bytes == 3 * GIB
    assert cap_small.store_limited is True
    with pytest.raises(SandboxOpError) as err_off:
        inner_small.finish_snapshot(
            cap_small, size_bytes=4 * GIB, work_archive_bytes=1024, work_archive_sha256="0" * 64
        )
    assert (err_off.value.code, err_off.value.http_status) == ("snapshot_too_large", 413)
    inner_small.abort_snapshot(cap_small)


def test_fork_chain_after_parent_deleted_preserves_root_base_without_double_counting(fake, monkeypatch) -> None:
    """With switch ON, deleting a parent snapshot after forking does not double-count base bytes on later snapshot."""
    monkeypatch.setenv(SNAPSHOT_COUNT_BASE_BYTES_ENV, "1")
    p = DockerGuestProvider(inner=InMemorySandboxProvider(max_snapshot_bytes=50 * GIB, enforce_disk=True))
    try:
        r_a = _room(p, "base-a:latest", "a1")
        s_parent = _snap(p, r_a)
        s_keep = _snap(p, r_a)
        forked = p.create(
            CreateSandboxRequest(snapshot_id=s_parent["snapshot_id"], resources=RES),
            api_key="k",
            idempotency=None,
            body_digest="fork-del-parent",
        )["id"]
        # Delete the parent snapshot while s_keep still pins base-a (40 GiB).
        assert p.delete_snapshot(s_parent["snapshot_id"]) is True
        # Snapshotting the forked room must still inherit base-a's key/size (40 GiB <= 50 GiB), not double-count.
        s_child = _snap(p, forked)
        assert s_child["snapshot_id"]
        assert {d["snapshot_id"] for d in p.list_snapshots()} == {s_keep["snapshot_id"], s_child["snapshot_id"]}
    finally:
        p.close()


def test_persisted_snapshot_recovery_preserves_pinned_base_cap(fake, tmp_path, monkeypatch) -> None:
    """After API restart with Spec 070 v2 scratch persistence, recovered snapshots still count pinned base bytes."""
    monkeypatch.setenv(SNAPSHOT_COUNT_BASE_BYTES_ENV, "1")
    monkeypatch.setattr(sandbox_provider, "_write_work_archive", _small_work_writer())
    store_dir = tmp_path / "snap-store"
    keys = [ApiKey(key="k", project="p1")]
    store1 = SnapshotIndexStore(store_dir)
    p1 = DockerGuestProvider(
        inner=InMemorySandboxProvider(
            keys=keys, max_snapshot_bytes=50 * GIB, enforce_disk=True, snapshot_dir=store1.tars_dir
        ),
        snapshot_store=store1,
    )
    try:
        r_a = _room(p1, "base-a:latest", "a1")
        s1 = _snap(p1, r_a)
        assert s1["snapshot_id"]
    finally:
        p1.close()

    # Restart API process: recover persisted snapshot and verify cap still counts base-a (40 GiB).
    store2 = SnapshotIndexStore(store_dir)
    p2 = DockerGuestProvider(
        inner=InMemorySandboxProvider(
            keys=keys, max_snapshot_bytes=50 * GIB, enforce_disk=True, snapshot_dir=store2.tars_dir
        ),
        snapshot_store=store2,
    )
    try:
        assert len(p2.list_snapshots()) == 1
        r_b = _room(p2, "base-b:latest", "b1")
        with pytest.raises(SandboxOpError) as err:
            p2.snapshot(r_b)
        assert (err.value.code, err.value.http_status) == ("snapshot_store_sold_out", 429)
    finally:
        p2.close()
