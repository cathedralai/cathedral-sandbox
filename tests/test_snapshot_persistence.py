"""Tests for Spec 070 v2 PR B: per-boot scratch snapshot persistence & receipts list filter."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import stat
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cathedral import sandbox_provider
from cathedral.sandbox_api import ApiKey, CreateSandboxRequest, ImageSource, Resources, SnapshotRecord
from cathedral.sandbox_guest import DockerClient, DockerGuestProvider
from cathedral.sandbox_owner import owner_id
from cathedral.sandbox_provider import InMemorySandboxProvider, QuotaLimits
from cathedral.sandbox_server import SandboxApplication
from cathedral.sandbox_snapshot_store import (
    INDEX_FILENAME,
    SCHEMA_VERSION,
    SnapshotIndexStore,
    api_key_sha256,
)
from tests.fake_docker_cli import install as install_fake_docker

REPO_ROOT = Path(__file__).resolve().parent.parent
KIT = REPO_ROOT / "room-kit"
SEALED = KIT / "sealed"
RES = Resources(vcpu=1, memory_gib=1, disk_gib=5)

KEY1 = "k1_secret_hotel_key_for_persistence_test"
KEY2 = "k2_other_hotel_key_for_persistence_test"


def _make_provider(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    keys: tuple[str, ...] = (KEY1, KEY2),
    store_dir: Path | None = None,
    owners_file: Path | None = None,
    sweep_stale_bases: bool = False,
) -> DockerGuestProvider:
    work_tmp = tmp_path / "work-tmp"
    work_tmp.mkdir(exist_ok=True)
    monkeypatch.setenv("TMPDIR", str(work_tmp))
    monkeypatch.setattr(tempfile, "tempdir", str(work_tmp))
    if store_dir is not None:
        monkeypatch.setenv("CATHEDRAL_SNAPSHOT_STORE_DIR", str(store_dir))
    else:
        monkeypatch.delenv("CATHEDRAL_SNAPSHOT_STORE_DIR", raising=False)
    if owners_file is not None:
        monkeypatch.setenv("CATHEDRAL_IMAGE_OWNERS_PATH", str(owners_file))
    if sweep_stale_bases:
        monkeypatch.setenv("CATHEDRAL_SANDBOX_SWEEP_STALE_BASES", "1")
    else:
        monkeypatch.delenv("CATHEDRAL_SANDBOX_SWEEP_STALE_BASES", raising=False)
    monkeypatch.setenv("CATHEDRAL_SANDBOX_KEYS", ",".join(f"{k}:proj{i}" for i, k in enumerate(keys)))
    return DockerGuestProvider()


def _create_and_snapshot(
    provider: DockerGuestProvider,
    *,
    api_key: str = KEY1,
    guest: str = "g1",
    work_file: tuple[str, bytes] = ("/work/hello.txt", b"hello-persisted-snapshot\n"),
    name: str | None = None,
    ttl_seconds: int = 3600,
) -> tuple[str, dict]:
    owner = owner_id(api_key, guest)
    app = SandboxApplication(provider)
    hdrs = {"Authorization": f"Bearer {api_key}", "X-Cathedral-Guest": guest}
    create_resp = app.dispatch(
        "POST",
        "/v1/sandboxes",
        hdrs,
        json.dumps({"image": "alpine:3.20", "resources": {"vcpu": 1, "memory_gib": 1, "disk_gib": 5}}).encode(),
    )
    assert create_resp.status == 202, create_resp.body
    sid = json.loads(create_resp.body)["id"]
    path, content = work_file
    put_resp = app.dispatch("PUT", f"/v1/sandboxes/{sid}/files?path={path}", hdrs, content)
    assert put_resp.status == 200, put_resp.body
    snap_body: dict = {"ttl_seconds": ttl_seconds}
    if name:
        snap_body["name"] = name
    snap_resp = app.dispatch("POST", f"/v1/sandboxes/{sid}/snapshot", hdrs, json.dumps(snap_body).encode())
    assert snap_resp.status == 202, snap_resp.body
    result = json.loads(snap_resp.body)["result"]
    assert provider._snapshot_owners[result["snapshot_id"]] == owner  # noqa: SLF001
    return sid, result


# ---------------------------------------------------------------- 1. Default OFF & atomic 0600 write, zero secrets


def test_default_off_creates_no_snapshot_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    docker = install_fake_docker(tmp_path, monkeypatch)
    docker.add_image("alpine:3.20")
    owners = tmp_path / "image-owners" / "image-owners.json"
    p = _make_provider(tmp_path, monkeypatch, store_dir=None, owners_file=owners)
    try:
        assert p._snapshot_store is None  # noqa: SLF001
    finally:
        p.close()


def test_atomic_0600_write_and_zero_raw_api_key_on_disk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    docker = install_fake_docker(tmp_path, monkeypatch)
    docker.add_image("alpine:3.20")
    store_dir = tmp_path / "snapshots"
    owners = tmp_path / "image-owners" / "image-owners.json"
    p = _make_provider(tmp_path, monkeypatch, store_dir=store_dir, owners_file=owners)
    try:
        _, snap = _create_and_snapshot(p, api_key=KEY1, guest="cust-a", name="snap-one")
        snap_id = snap["snapshot_id"]
        index_path = store_dir / INDEX_FILENAME
        tar_path = store_dir / "tars" / f"{snap_id}.tar.gz"
        assert index_path.is_file()
        assert tar_path.is_file()
        assert stat.S_IMODE(index_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(tar_path.stat().st_mode) == 0o600

        raw = index_path.read_text(encoding="utf-8")
        assert KEY1 not in raw
        assert KEY2 not in raw
        doc = json.loads(raw)
        assert doc["schema_version"] == SCHEMA_VERSION
        entry = doc["snapshots"][snap_id]
        assert entry["api_key_sha256"] == api_key_sha256(KEY1)
        assert entry["owner_id"] == owner_id(KEY1, "cust-a")
        assert entry["committed_image_id"] == snap["committed_image_id"]
        assert entry["work_archive_relpath"] == f"tars/{snap_id}.tar.gz"
        assert entry["name"] == "snap-one"
    finally:
        p.close()


def test_unwritable_snapshot_store_fails_closed_at_startup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("file")
    with pytest.raises(RuntimeError, match="snapshot store is not writable"):
        SnapshotIndexStore(blocker)


# ---------------------------------------------------------------- 2. API crash simulation + reconcile + fork SHA-256


def test_api_crash_preserves_snapshot_across_sweep_and_reconcile_and_fork(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    docker = install_fake_docker(tmp_path, monkeypatch)
    docker.add_image("alpine:3.20")
    store_dir = tmp_path / "snapshots"
    owners = tmp_path / "image-owners" / "image-owners.json"

    p1 = _make_provider(tmp_path, monkeypatch, store_dir=store_dir, owners_file=owners)
    _, snap = _create_and_snapshot(p1, api_key=KEY1, guest="g1", work_file=("/work/data.bin", b"payload-12345"))
    snap_id = snap["snapshot_id"]
    image_name = f"cathedral-snap-{snap_id}:latest"
    # Simulate SIGKILL: do NOT call p1.close(); start a new provider with sweep_stale_bases=1.
    # Also simulate image-owners.json missing a flush (Finding 15): verify re-grant on reload.
    owners.unlink()

    p2 = _make_provider(tmp_path, monkeypatch, store_dir=store_dir, owners_file=owners, sweep_stale_bases=True)
    try:
        p2.sweep()
        p2._reconcile_snapshot_images()  # noqa: SLF001
        assert image_name in docker.state["images"]

        app2 = SandboxApplication(p2)
        hdrs = {"Authorization": f"Bearer {KEY1}", "X-Cathedral-Guest": "g1"}
        listed = json.loads(app2.dispatch("GET", "/v1/snapshots", hdrs, b"").body)["snapshots"]
        assert [s["snapshot_id"] for s in listed] == [snap_id]

        # Fork from the reloaded snapshot and verify /work content passes SHA-256 check.
        fork_resp = app2.dispatch(
            "POST",
            "/v1/sandboxes",
            hdrs,
            json.dumps({"snapshot_id": snap_id, "resources": {"vcpu": 1, "memory_gib": 1, "disk_gib": 5}}).encode(),
        )
        assert fork_resp.status == 202, fork_resp.body
        fork_id = json.loads(fork_resp.body)["id"]
        read_resp = app2.dispatch("GET", f"/v1/sandboxes/{fork_id}/files?path=/work/data.bin", hdrs, b"")
        assert read_resp.status == 200
        assert read_resp.body == b"payload-12345"
    finally:
        p2.close()
        p1.close()


# ---------------------------------------------------------------- 3. Graceful SIGTERM (close) preserves tars & index


def test_graceful_close_preserves_tars_and_index(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    docker = install_fake_docker(tmp_path, monkeypatch)
    docker.add_image("alpine:3.20")
    store_dir = tmp_path / "snapshots"
    owners = tmp_path / "image-owners" / "image-owners.json"

    p1 = _make_provider(tmp_path, monkeypatch, store_dir=store_dir, owners_file=owners)
    _, snap = _create_and_snapshot(p1, api_key=KEY1, guest="g1")
    snap_id = snap["snapshot_id"]
    base1 = p1._inner._base  # noqa: SLF001
    p1.close()

    assert not base1.exists()
    assert (store_dir / INDEX_FILENAME).is_file()
    assert (store_dir / "tars" / f"{snap_id}.tar.gz").is_file()

    p2 = _make_provider(tmp_path, monkeypatch, store_dir=store_dir, owners_file=owners)
    try:
        app2 = SandboxApplication(p2)
        hdrs = {"Authorization": f"Bearer {KEY1}", "X-Cathedral-Guest": "g1"}
        listed = json.loads(app2.dispatch("GET", "/v1/snapshots", hdrs, b"").body)["snapshots"]
        assert [s["snapshot_id"] for s in listed] == [snap_id]
    finally:
        p2.close()


# ---------------------------------------------------------------- 4. Kill-9 during capture (Finding 13)


def test_kill9_during_capture_never_persists_uncommitted_entry_and_cleans_orphan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    docker = install_fake_docker(tmp_path, monkeypatch)
    docker.add_image("alpine:3.20")
    store_dir = tmp_path / "snapshots"
    owners = tmp_path / "image-owners" / "image-owners.json"

    p1 = _make_provider(tmp_path, monkeypatch, store_dir=store_dir, owners_file=owners)
    app1 = SandboxApplication(p1)
    hdrs = {"Authorization": f"Bearer {KEY1}", "X-Cathedral-Guest": "g1"}
    sid = json.loads(
        app1.dispatch(
            "POST",
            "/v1/sandboxes",
            hdrs,
            json.dumps({"image": "alpine:3.20", "resources": {"vcpu": 1, "memory_gib": 1, "disk_gib": 5}}).encode(),
        ).body
    )["id"]

    # Abort right inside docker commit (simulates crash before commit completes).
    def boom_commit(*args, **kwargs):
        raise RuntimeError("simulated kill-9 before commit completed")

    monkeypatch.setattr(p1._client, "commit", boom_commit)  # noqa: SLF001
    with pytest.raises(RuntimeError, match="simulated kill-9"):
        p1.snapshot(sid)

    # index.json either does not exist or has 0 snapshots.
    idx = store_dir / INDEX_FILENAME
    assert not idx.exists() or json.loads(idx.read_text())["snapshots"] == {}

    # Drop a brand-new (0s old, NOT aged) leftover partial .tmp from a mid-tar SIGKILL,
    # a brand-new (0s old, NOT aged) unindexed orphan .tar.gz from a mid-commit SIGKILL,
    # an uncommitted entry (missing committed_image_id), and an orphan cathedral-snap image.
    partial_tmp = store_dir / "tars" / ".snap_crashmid0001.tar.gz.99999.1.tmp"
    partial_tmp.write_bytes(b"half-written-gzip-stream")
    orphan_tar = store_dir / "tars" / "snap_orphan000001.tar.gz"
    orphan_tar.write_bytes(b"unindexed-tar")
    docker.add_image("cathedral-snap-snap_orphan000001:latest")
    idx.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "snapshots": {
                    "snap_orphan000001": {
                        "snapshot_id": "snap_orphan000001",
                        "api_key_sha256": api_key_sha256(KEY1),
                        "owner_id": owner_id(KEY1, "g1"),
                        "image_name": "cathedral-snap-snap_orphan000001:latest",
                        "committed_image_id": "",
                        "work_archive_relpath": "tars/snap_orphan000001.tar.gz",
                    }
                },
            }
        )
    )

    p2 = _make_provider(tmp_path, monkeypatch, store_dir=store_dir, owners_file=owners)
    try:
        p2._reconcile_snapshot_images()  # noqa: SLF001
        app2 = SandboxApplication(p2)
        assert json.loads(app2.dispatch("GET", "/v1/snapshots", hdrs, b"").body)["snapshots"] == []
        assert not partial_tmp.exists()
        assert not orphan_tar.exists()
        assert "cathedral-snap-snap_orphan000001:latest" not in docker.state["images"]
    finally:
        p2.close()
        p1.close()


def test_atomic_tmp_write_rename_and_cleanup_on_capture_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mid-capture writes go to a same-dir 0600 .tmp file and atomically rename on completion."""
    docker = install_fake_docker(tmp_path, monkeypatch)
    docker.add_image("alpine:3.20")
    store_dir = tmp_path / "snapshots"
    owners = tmp_path / "image-owners" / "image-owners.json"
    p = _make_provider(tmp_path, monkeypatch, store_dir=store_dir, owners_file=owners)
    try:
        app = SandboxApplication(p)
        hdrs = {"Authorization": f"Bearer {KEY1}", "X-Cathedral-Guest": "g1"}
        sid = json.loads(
            app.dispatch(
                "POST",
                "/v1/sandboxes",
                hdrs,
                json.dumps({"image": "alpine:3.20", "resources": {"vcpu": 1, "memory_gib": 1, "disk_gib": 5}}).encode(),
            ).body
        )["id"]
        assert app.dispatch("PUT", f"/v1/sandboxes/{sid}/files?path=/work/f.txt", hdrs, b"atomic-tar-payload").status == 200

        real_write = sandbox_provider._write_work_archive  # noqa: SLF001
        observed: dict = {}

        def spying_write(src: Path, dest: Path, **kw) -> None:
            observed["dest"] = dest
            observed["mode_before"] = stat.S_IMODE(dest.stat().st_mode)
            observed["tars_during"] = sorted(f.name for f in (store_dir / "tars").iterdir())
            real_write(src, dest, **kw)

        monkeypatch.setattr(sandbox_provider, "_write_work_archive", spying_write)
        snap_resp = app.dispatch("POST", f"/v1/sandboxes/{sid}/snapshot", hdrs, json.dumps({"ttl_seconds": 3600}).encode())
        assert snap_resp.status == 202, snap_resp.body
        snap_id = json.loads(snap_resp.body)["result"]["snapshot_id"]

        assert observed["dest"].parent == store_dir / "tars"
        assert observed["dest"].name.startswith(f".{snap_id}.tar.gz.")
        assert observed["dest"].name.endswith(".tmp")
        assert observed["mode_before"] == 0o600
        # Final .tar.gz did not exist while tar was being written.
        assert f"{snap_id}.tar.gz" not in observed["tars_during"]
        # After completion, tmp is gone and final .tar.gz is 0600.
        assert not observed["dest"].exists()
        final_tar = store_dir / "tars" / f"{snap_id}.tar.gz"
        assert final_tar.is_file()
        assert stat.S_IMODE(final_tar.stat().st_mode) == 0o600

        # Error mid-tar must clean up .tmp and never leave a partial .tar.gz behind.
        failed_dest: list[Path] = []

        def failing_write(src: Path, dest: Path, **kw) -> None:
            failed_dest.append(dest)
            dest.write_bytes(b"partial-bytes-before-crash")
            raise OSError(errno.EIO, "simulated mid-tar disk error")

        monkeypatch.setattr(sandbox_provider, "_write_work_archive", failing_write)
        fail_resp = app.dispatch("POST", f"/v1/sandboxes/{sid}/snapshot", hdrs, json.dumps({"ttl_seconds": 3600}).encode())
        assert fail_resp.status == 502
        assert len(failed_dest) == 1
        assert not failed_dest[0].exists()
        # Only the first successful snapshot's tar exists; zero .tmp files left behind.
        assert sorted(f.name for f in (store_dir / "tars").iterdir()) == [f"{snap_id}.tar.gz"]
    finally:
        p.close()


def test_periodic_orphan_sweep_cleans_fresh_tmp_and_orphan_tar_without_touching_active_capture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Periodic sweep cleans 0s-old stale .tmp and unindexed .tar.gz without deleting an active capture's .tmp."""
    docker = install_fake_docker(tmp_path, monkeypatch)
    docker.add_image("alpine:3.20")
    store_dir = tmp_path / "snapshots"
    owners = tmp_path / "image-owners" / "image-owners.json"
    p = _make_provider(tmp_path, monkeypatch, store_dir=store_dir, owners_file=owners)
    try:
        app = SandboxApplication(p)
        hdrs = {"Authorization": f"Bearer {KEY1}", "X-Cathedral-Guest": "g1"}
        sid = json.loads(
            app.dispatch(
                "POST",
                "/v1/sandboxes",
                hdrs,
                json.dumps({"image": "alpine:3.20", "resources": {"vcpu": 1, "memory_gib": 1, "disk_gib": 5}}).encode(),
            ).body
        )["id"]
        assert app.dispatch("PUT", f"/v1/sandboxes/{sid}/files?path=/work/a.txt", hdrs, b"live-capture-data").status == 200

        real_write = sandbox_provider._write_work_archive  # noqa: SLF001
        entered = threading.Event()
        release = threading.Event()
        active_tmp: list[Path] = []
        outcome: list[dict] = []

        def gated_write(src: Path, dest: Path, **kw) -> None:
            active_tmp.append(dest)
            entered.set()
            assert release.wait(10)
            real_write(src, dest, **kw)

        monkeypatch.setattr(sandbox_provider, "_write_work_archive", gated_write)

        def run_snap() -> None:
            resp = app.dispatch("POST", f"/v1/sandboxes/{sid}/snapshot", hdrs, json.dumps({"ttl_seconds": 3600}).encode())
            outcome.append({"status": resp.status, "body": json.loads(resp.body)})

        worker = threading.Thread(target=run_snap, daemon=True)
        worker.start()
        try:
            assert entered.wait(10)
            assert len(active_tmp) == 1
            assert active_tmp[0].is_file()

            # Drop 0s-old stale .tmp, 0s-old unindexed orphan .tar.gz, and a symlink pointing outside.
            stale_tmp = store_dir / "tars" / ".snap_deadproc0001.tar.gz.42424.1.tmp"
            stale_tmp.write_bytes(b"stale-tmp-0s-old")
            orphan_tar = store_dir / "tars" / "snap_orphanlive01.tar.gz"
            orphan_tar.write_bytes(b"orphan-tar-0s-old")
            outside = tmp_path / "do-not-delete.bin"
            outside.write_bytes(b"keep-me")
            sym_tmp = store_dir / "tars" / ".snap_evil.tar.gz.1.1.tmp"
            os.symlink(outside, sym_tmp)

            # Periodic sweep while the active capture is mid-tar:
            p.sweep()

            assert not stale_tmp.exists(), "0s-old stale .tmp was not swept periodically"
            assert not orphan_tar.exists(), "0s-old unindexed orphan tar was not swept periodically"
            assert outside.read_bytes() == b"keep-me", "symlink target was modified/deleted"
            assert active_tmp[0].is_file(), "periodic sweep deleted an actively-being-written tmp file"
        finally:
            release.set()
            worker.join(10)

        assert len(outcome) == 1 and outcome[0]["status"] == 202, outcome
        snap_id = outcome[0]["body"]["result"]["snapshot_id"]
        assert (store_dir / "tars" / f"{snap_id}.tar.gz").is_file()
        assert not active_tmp[0].exists()
    finally:
        p.close()


# ---------------------------------------------------------------- 5. Unmatched api_key_sha256 negative test (Finding 4)


def test_unmatched_api_key_sha256_never_restored_or_exposed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    docker = install_fake_docker(tmp_path, monkeypatch)
    docker.add_image("alpine:3.20")
    store_dir = tmp_path / "snapshots"
    owners = tmp_path / "image-owners" / "image-owners.json"

    p1 = _make_provider(tmp_path, monkeypatch, keys=(KEY1,), store_dir=store_dir, owners_file=owners)
    _, snap = _create_and_snapshot(p1, api_key=KEY1, guest="g1")
    snap_id = snap["snapshot_id"]
    p1.close()

    # Restart with ONLY KEY2 configured — KEY1's hash matches no configured key.
    capsys.readouterr()
    p2 = _make_provider(tmp_path, monkeypatch, keys=(KEY2,), store_dir=store_dir, owners_file=owners)
    try:
        err_out = capsys.readouterr().err
        assert "ALERT" in err_out
        assert snap_id not in p2._inner._snapshots  # noqa: SLF001
        assert None not in p2._inner._snapshot_owner.values()  # noqa: SLF001
        app2 = SandboxApplication(p2)
        hdrs2 = {"Authorization": f"Bearer {KEY2}", "X-Cathedral-Guest": "g1"}
        assert json.loads(app2.dispatch("GET", "/v1/snapshots", hdrs2, b"").body)["snapshots"] == []
        fork_resp = app2.dispatch(
            "POST",
            "/v1/sandboxes",
            hdrs2,
            json.dumps({"snapshot_id": snap_id, "resources": {"vcpu": 1, "memory_gib": 1, "disk_gib": 5}}).encode(),
        )
        assert fork_resp.status == 404
    finally:
        p2.close()


def test_unmatched_key_expired_pruned_and_non_expired_kept_until_ttl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TTL check runs before unmatched-key skip: expired unmatched entries are pruned; non-expired stay unloaded until TTL."""
    docker = install_fake_docker(tmp_path, monkeypatch)
    docker.add_image("alpine:3.20")
    store_dir = tmp_path / "snapshots"
    owners = tmp_path / "image-owners" / "image-owners.json"

    p1 = _make_provider(tmp_path, monkeypatch, keys=(KEY1,), store_dir=store_dir, owners_file=owners)
    _, snap_exp = _create_and_snapshot(p1, api_key=KEY1, guest="g1", ttl_seconds=60)
    _, snap_live = _create_and_snapshot(p1, api_key=KEY1, guest="g1", ttl_seconds=3600)
    exp_id = snap_exp["snapshot_id"]
    live_id = snap_live["snapshot_id"]
    p1.close()

    # Backdate snap_exp past its TTL in index.json while leaving snap_live unexpired.
    index_path = store_dir / INDEX_FILENAME
    doc = json.loads(index_path.read_text(encoding="utf-8"))
    doc["snapshots"][exp_id]["created_at"] = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    index_path.write_text(json.dumps(doc), encoding="utf-8")

    # Restart with ONLY KEY2 configured — neither snapshot's api_key_sha256 matches a configured key.
    p2 = _make_provider(tmp_path, monkeypatch, keys=(KEY2,), store_dir=store_dir, owners_file=owners)
    try:
        # Expired unmatched-key entry MUST be pruned immediately (tar + image + index entry).
        assert not (store_dir / "tars" / f"{exp_id}.tar.gz").exists()
        assert f"cathedral-snap-{exp_id}:latest" not in docker.state["images"]
        persisted = json.loads(index_path.read_text(encoding="utf-8"))["snapshots"]
        assert exp_id not in persisted

        # Non-expired unmatched-key entry MUST NOT be restored/exposed, and MUST remain on disk until TTL expires.
        assert live_id in persisted
        assert (store_dir / "tars" / f"{live_id}.tar.gz").is_file()
        assert f"cathedral-snap-{live_id}:latest" in docker.state["images"]
        assert live_id not in p2._inner._snapshots  # noqa: SLF001
        app2 = SandboxApplication(p2)
        hdrs2 = {"Authorization": f"Bearer {KEY2}", "X-Cathedral-Guest": "g1"}
        assert json.loads(app2.dispatch("GET", "/v1/snapshots", hdrs2, b"").body)["snapshots"] == []

        # Periodic sweep while snap_live is still within TTL must keep it intact.
        p2.sweep()
        assert (store_dir / "tars" / f"{live_id}.tar.gz").is_file()
        assert live_id in json.loads(index_path.read_text(encoding="utf-8"))["snapshots"]

        # Once snap_live passes its TTL while running, periodic sweep prunes it too.
        assert p2._snapshot_store is not None  # noqa: SLF001
        p2._snapshot_store._entries[live_id]["created_at"] = (  # noqa: SLF001
            datetime.now(timezone.utc) - timedelta(hours=2)
        ).isoformat()
        p2.sweep()
        assert not (store_dir / "tars" / f"{live_id}.tar.gz").exists()
        assert f"cathedral-snap-{live_id}:latest" not in docker.state["images"]
        assert live_id not in json.loads(index_path.read_text(encoding="utf-8"))["snapshots"]
    finally:
        p2.close()


# ---------------------------------------------------------------- 5b. Disk-full (ENOSPC) resilience on delete & GC sweep


def test_store_delete_unlinks_tar_first_and_survives_enospc_without_500(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """store.delete unlinks the tar before rewriting index.json and handles ENOSPC without returning 500."""
    docker = install_fake_docker(tmp_path, monkeypatch)
    docker.add_image("alpine:3.20")
    store_dir = tmp_path / "snapshots"
    owners = tmp_path / "image-owners" / "image-owners.json"

    p1 = _make_provider(tmp_path, monkeypatch, store_dir=store_dir, owners_file=owners)
    try:
        _, snap_direct = _create_and_snapshot(p1, api_key=KEY1, guest="g1", ttl_seconds=3600)
        _, snap_api = _create_and_snapshot(p1, api_key=KEY1, guest="g1", ttl_seconds=3600)
        _, snap_keep = _create_and_snapshot(p1, api_key=KEY1, guest="g1", ttl_seconds=3600)
        direct_id = snap_direct["snapshot_id"]
        api_id = snap_api["snapshot_id"]
        keep_id = snap_keep["snapshot_id"]

        store = p1._snapshot_store  # noqa: SLF001
        assert store is not None
        direct_tar = store_dir / "tars" / f"{direct_id}.tar.gz"
        api_tar = store_dir / "tars" / f"{api_id}.tar.gz"
        assert direct_tar.is_file() and api_tar.is_file()

        real_write = store._write_locked  # noqa: SLF001
        tar_deleted_before_index_write: list[bool] = []

        def enospc_write(entries: dict) -> None:
            tar_deleted_before_index_write.append(not direct_tar.exists())
            raise OSError(errno.ENOSPC, "No space left on device")

        monkeypatch.setattr(store, "_write_locked", enospc_write)
        capsys.readouterr()

        # 1) Direct store.delete: must unlink tar BEFORE attempting index write, and must not raise on ENOSPC.
        ok = store.delete(direct_id)
        assert ok is False
        assert tar_deleted_before_index_write == [True]
        assert not direct_tar.exists()
        assert direct_id not in store._entries  # noqa: SLF001
        assert f"cathedral-snap-{direct_id}:latest" not in store.named_images()
        assert f"{direct_id}.tar.gz" not in store.referenced_tar_names()
        assert store._dirty is True  # noqa: SLF001
        assert "ALERT" in capsys.readouterr().err

        # 2) HTTP DELETE /v1/snapshots/{id} under ENOSPC: must return 200 (never 500), remove tar + image.
        app1 = SandboxApplication(p1)
        hdrs = {"Authorization": f"Bearer {KEY1}", "X-Cathedral-Guest": "g1"}
        del_resp = app1.dispatch("DELETE", f"/v1/snapshots/{api_id}", hdrs, b"")
        assert del_resp.status == 200, del_resp.body
        assert json.loads(del_resp.body)["deleted"] is True
        assert not api_tar.exists()
        assert f"cathedral-snap-{api_id}:latest" not in docker.state["images"]
        assert api_id not in store._entries  # noqa: SLF001

        # Also clean direct_id from live state so we can simulate a clean restart with stale on-disk index.json.
        p1.delete_snapshot(direct_id, owner=owner_id(KEY1, "g1"))

        # Confirm on-disk index.json is still stale (disk was full during deletes).
        index_path = store_dir / INDEX_FILENAME
        stale_doc = json.loads(index_path.read_text(encoding="utf-8"))["snapshots"]
        assert api_id in stale_doc and direct_id in stale_doc and keep_id in stale_doc

        # 3) Reload on restart handles stale entries (missing tars) cleanly and keeps surviving snapshot.
        monkeypatch.setattr(store, "_write_locked", real_write)
        p2 = _make_provider(tmp_path, monkeypatch, store_dir=store_dir, owners_file=owners)
        try:
            app2 = SandboxApplication(p2)
            listed = json.loads(app2.dispatch("GET", "/v1/snapshots", hdrs, b"").body)["snapshots"]
            assert [s["snapshot_id"] for s in listed] == [keep_id]
            cleaned_doc = json.loads(index_path.read_text(encoding="utf-8"))["snapshots"]
            assert list(cleaned_doc.keys()) == [keep_id]
        finally:
            p2.close()
    finally:
        p1.close()


def test_gc_sweep_continues_after_enospc_on_index_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An ENOSPC / OSError on index writes during GC sweep must not abort sweeping remaining expired snapshots."""
    docker = install_fake_docker(tmp_path, monkeypatch)
    docker.add_image("alpine:3.20")
    store_dir = tmp_path / "snapshots"
    owners = tmp_path / "image-owners" / "image-owners.json"

    p = _make_provider(tmp_path, monkeypatch, store_dir=store_dir, owners_file=owners)
    try:
        snaps = [
            _create_and_snapshot(p, api_key=KEY1, guest="g1", ttl_seconds=60)[1]["snapshot_id"]
            for _ in range(3)
        ]
        # Expire all 3 snapshots in memory.
        past = datetime.now(timezone.utc) - timedelta(hours=2)
        with p._inner._lock:  # noqa: SLF001
            for sid in snaps:
                tar_path, rec = p._inner._snapshots[sid]  # noqa: SLF001
                p._inner._snapshots[sid] = (  # noqa: SLF001
                    tar_path,
                    SnapshotRecord(
                        snapshot_id=rec.snapshot_id,
                        size_bytes=rec.size_bytes,
                        ttl_seconds=rec.ttl_seconds,
                        created_at=past,
                        name=rec.name,
                        labels=rec.labels,
                    ),
                )

        store = p._snapshot_store  # noqa: SLF001
        assert store is not None
        real_write = store._write_locked  # noqa: SLF001

        def enospc_write(entries: dict) -> None:
            raise OSError(errno.ENOSPC, "No space left on device")

        monkeypatch.setattr(store, "_write_locked", enospc_write)
        capsys.readouterr()

        # Sweep must NOT raise and must finish cleaning ALL 3 expired snapshots.
        p.sweep()
        err_out = capsys.readouterr().err
        assert "ALERT" in err_out
        for sid in snaps:
            assert not (store_dir / "tars" / f"{sid}.tar.gz").exists()
            assert f"cathedral-snap-{sid}:latest" not in docker.state["images"]
            assert sid not in p._snapshot_images  # noqa: SLF001
            assert sid not in store._entries  # noqa: SLF001
        assert store._dirty is True  # noqa: SLF001

        # Once disk space returns, next sweep flushes the deferred empty index to disk.
        monkeypatch.setattr(store, "_write_locked", real_write)
        p.sweep()
        assert store._dirty is False  # noqa: SLF001
        assert json.loads((store_dir / INDEX_FILENAME).read_text(encoding="utf-8"))["snapshots"] == {}

        # Defense-in-depth: even if store.delete itself raises OSError on one entry, GC still sweeps the rest.
        snaps2 = [
            _create_and_snapshot(p, api_key=KEY1, guest="g1", ttl_seconds=60)[1]["snapshot_id"]
            for _ in range(2)
        ]
        with p._inner._lock:  # noqa: SLF001
            for sid in snaps2:
                tar_path, rec = p._inner._snapshots[sid]  # noqa: SLF001
                p._inner._snapshots[sid] = (  # noqa: SLF001
                    tar_path,
                    SnapshotRecord(
                        snapshot_id=rec.snapshot_id,
                        size_bytes=rec.size_bytes,
                        ttl_seconds=rec.ttl_seconds,
                        created_at=past,
                        name=rec.name,
                        labels=rec.labels,
                    ),
                )
        real_delete = store.delete
        failed_once = {"done": False}

        def flaky_delete(sid: str) -> bool:
            if not failed_once["done"]:
                failed_once["done"] = True
                raise OSError(errno.ENOSPC, "simulated direct store.delete OSError")
            return real_delete(sid)

        monkeypatch.setattr(store, "delete", flaky_delete)
        p.sweep()
        for sid in snaps2:
            assert not (store_dir / "tars" / f"{sid}.tar.gz").exists()
            assert f"cathedral-snap-{sid}:latest" not in docker.state["images"]
            assert sid not in p._snapshot_images  # noqa: SLF001
    finally:
        p.close()


# ---------------------------------------------------------------- 6. Corrupt index & unknown schema fail-safe


@pytest.mark.parametrize("mode", ["corrupt_json", "unknown_schema"])
def test_corrupt_or_unknown_schema_skips_image_reconcile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], mode: str
) -> None:
    docker = install_fake_docker(tmp_path, monkeypatch)
    docker.add_image("alpine:3.20")
    store_dir = tmp_path / "snapshots"
    owners = tmp_path / "image-owners" / "image-owners.json"

    p1 = _make_provider(tmp_path, monkeypatch, store_dir=store_dir, owners_file=owners)
    _, snap = _create_and_snapshot(p1, api_key=KEY1, guest="g1")
    snap_id = snap["snapshot_id"]
    image_name = f"cathedral-snap-{snap_id}:latest"
    p1.close()

    index_path = store_dir / INDEX_FILENAME
    if mode == "corrupt_json":
        index_path.write_text("{not valid json", encoding="utf-8")
    else:
        raw_future = json.dumps({"schema_version": 99, "snapshots": {"snap_future": {}}})
        index_path.write_text(raw_future, encoding="utf-8")

    capsys.readouterr()
    calls_before = len(docker.calls)
    p2 = _make_provider(tmp_path, monkeypatch, store_dir=store_dir, owners_file=owners)
    try:
        err_out = capsys.readouterr().err
        assert "ALERT" in err_out
        assert p2._snapshot_store is not None and p2._snapshot_store.corrupt is True  # noqa: SLF001
        p2.sweep()
        p2._reconcile_snapshot_images()  # noqa: SLF001
        new_calls = docker.calls[calls_before:]
        rm_calls = [c for c in new_calls if len(c) >= 2 and c[0] == "image" and c[1] == "rm"]
        assert rm_calls == []
        assert image_name in docker.state["images"]
        assert (store_dir / "tars" / f"{snap_id}.tar.gz").is_file()

        if mode == "corrupt_json":
            backups = list(store_dir.glob(f"{INDEX_FILENAME}.corrupt.*"))
            assert len(backups) == 1
        else:
            # Unknown schema_version file MUST remain untouched on disk.
            assert index_path.is_file()
            assert json.loads(index_path.read_text())["schema_version"] == 99
    finally:
        p2.close()


# ---------------------------------------------------------------- 7. Expired snapshot, missing image (T3), and delete


def test_expired_snapshot_and_missing_image_pruned_on_reload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    docker = install_fake_docker(tmp_path, monkeypatch)
    docker.add_image("alpine:3.20")
    store_dir = tmp_path / "snapshots"
    owners = tmp_path / "image-owners" / "image-owners.json"

    p1 = _make_provider(tmp_path, monkeypatch, store_dir=store_dir, owners_file=owners)
    _, snap_exp = _create_and_snapshot(p1, api_key=KEY1, guest="g1", ttl_seconds=60)
    _, snap_t3 = _create_and_snapshot(p1, api_key=KEY1, guest="g1", ttl_seconds=3600)
    _, snap_del = _create_and_snapshot(p1, api_key=KEY1, guest="g1", ttl_seconds=3600)
    # Delete snap_del before restart: must stay deleted after restart.
    app1 = SandboxApplication(p1)
    hdrs = {"Authorization": f"Bearer {KEY1}", "X-Cathedral-Guest": "g1"}
    del_resp = app1.dispatch("DELETE", f"/v1/snapshots/{snap_del['snapshot_id']}", hdrs, b"")
    assert del_resp.status == 200
    p1.close()

    # Backdate snap_exp past its TTL in index.json.
    index_path = store_dir / INDEX_FILENAME
    doc = json.loads(index_path.read_text())
    assert snap_del["snapshot_id"] not in doc["snapshots"]
    doc["snapshots"][snap_exp["snapshot_id"]]["created_at"] = (
        datetime.now(timezone.utc) - timedelta(hours=2)
    ).isoformat()
    index_path.write_text(json.dumps(doc))

    # Remove snap_t3's image from Docker (T3 reboot simulation).
    st = docker.state
    st["images"].remove(f"cathedral-snap-{snap_t3['snapshot_id']}:latest")
    docker._save(st)  # noqa: SLF001

    p2 = _make_provider(tmp_path, monkeypatch, store_dir=store_dir, owners_file=owners)
    try:
        app2 = SandboxApplication(p2)
        assert json.loads(app2.dispatch("GET", "/v1/snapshots", hdrs, b"").body)["snapshots"] == []
        assert f"cathedral-snap-{snap_exp['snapshot_id']}:latest" not in docker.state["images"]
        assert not (store_dir / "tars" / f"{snap_exp['snapshot_id']}.tar.gz").exists()
        assert not (store_dir / "tars" / f"{snap_t3['snapshot_id']}.tar.gz").exists()
        assert json.loads(index_path.read_text())["snapshots"] == {}
    finally:
        p2.close()


# ---------------------------------------------------------------- 8. Cross-owner isolation & path-traversal/symlink


def test_cross_owner_isolation_and_symlink_traversal_rejected_after_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    docker = install_fake_docker(tmp_path, monkeypatch)
    docker.add_image("alpine:3.20")
    store_dir = tmp_path / "snapshots"
    owners = tmp_path / "image-owners" / "image-owners.json"

    p1 = _make_provider(tmp_path, monkeypatch, store_dir=store_dir, owners_file=owners)
    _, snap = _create_and_snapshot(p1, api_key=KEY1, guest="g1")
    snap_id = snap["snapshot_id"]
    p1.close()

    # Inject two malicious entries: path traversal and symlink tar.
    outside = tmp_path / "outside-secret.tar.gz"
    outside.write_bytes(b"do-not-read-or-delete")
    sym_tar = store_dir / "tars" / "snap_symlink00001.tar.gz"
    os.symlink(outside, sym_tar)
    docker.add_image("cathedral-snap-snap_trav00000001:latest")
    docker.add_image("cathedral-snap-snap_symlink00001:latest")

    index_path = store_dir / INDEX_FILENAME
    doc = json.loads(index_path.read_text())
    base_entry = dict(doc["snapshots"][snap_id])
    doc["snapshots"]["snap_trav00000001"] = {
        **base_entry,
        "snapshot_id": "snap_trav00000001",
        "image_name": "cathedral-snap-snap_trav00000001:latest",
        "committed_image_id": "sha256:" + hashlib.sha256(b"cathedral-snap-snap_trav00000001:latest").hexdigest(),
        "work_archive_relpath": "../outside-secret.tar.gz",
    }
    doc["snapshots"]["snap_symlink00001"] = {
        **base_entry,
        "snapshot_id": "snap_symlink00001",
        "image_name": "cathedral-snap-snap_symlink00001:latest",
        "committed_image_id": "sha256:" + hashlib.sha256(b"cathedral-snap-snap_symlink00001:latest").hexdigest(),
        "work_archive_relpath": "tars/snap_symlink00001.tar.gz",
        "work_archive_bytes": outside.stat().st_size,
    }
    index_path.write_text(json.dumps(doc))

    p2 = _make_provider(tmp_path, monkeypatch, store_dir=store_dir, owners_file=owners)
    try:
        app2 = SandboxApplication(p2)
        # Outside target was untouched; malicious entries not restored.
        assert outside.read_bytes() == b"do-not-read-or-delete"
        hdrs_owner = {"Authorization": f"Bearer {KEY1}", "X-Cathedral-Guest": "g1"}
        listed = json.loads(app2.dispatch("GET", "/v1/snapshots", hdrs_owner, b"").body)["snapshots"]
        assert [s["snapshot_id"] for s in listed] == [snap_id]

        # Another guest on same key and another key cannot see, fork, or delete it.
        for bad_hdrs in (
            {"Authorization": f"Bearer {KEY1}", "X-Cathedral-Guest": "g2"},
            {"Authorization": f"Bearer {KEY2}", "X-Cathedral-Guest": "g1"},
        ):
            assert json.loads(app2.dispatch("GET", "/v1/snapshots", bad_hdrs, b"").body)["snapshots"] == []
            fork_r = app2.dispatch(
                "POST",
                "/v1/sandboxes",
                bad_hdrs,
                json.dumps({"snapshot_id": snap_id, "resources": {"vcpu": 1, "memory_gib": 1, "disk_gib": 5}}).encode(),
            )
            assert fork_r.status in (403, 404)
            del_r = app2.dispatch("DELETE", f"/v1/snapshots/{snap_id}", bad_hdrs, b"")
            assert del_r.status == 404
    finally:
        p2.close()


# ---------------------------------------------------------------- 9. Receipts front GET /v1/snapshots filter (Finding 5)


def test_receipts_front_filters_unforkable_snapshots_from_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.room_front_support import Front

    front = Front(tmp_path, monkeypatch)
    try:
        st, _h, out = front.create()
        assert st == 200, out
        sid = json.loads(out)["id"]

        img1 = "sha256:" + hashlib.sha256(b"img1").hexdigest()
        img2 = "sha256:" + hashlib.sha256(b"img2").hexdigest()
        arch1 = hashlib.sha256(b"a1").hexdigest()
        arch2 = hashlib.sha256(b"a2").hexdigest()

        # Sign two snapshots through the front: snap_kept and snap_deleted.
        for snap_id, img, arch in (("snap_kept00000001", img1, arch1), ("snap_del00000002", img2, arch2)):
            front.api.replies.clear()
            front.api.reply(
                r"POST /v1/sandboxes/[^/]+/snapshot",
                202,
                {
                    "operation_id": f"op_{snap_id}",
                    "status": "done",
                    "result": {
                        "snapshot_id": snap_id,
                        "size_bytes": 1024,
                        "committed_image_id": img,
                        "work_archive_sha256": arch,
                    },
                },
            )
            st, _h, body = front.call("POST", f"/v1/sandboxes/{sid}/snapshot", {})
            assert st == 202, body

        # Delete snap_del00000002 through the front.
        front.api.replies.clear()
        front.api.reply(r"DELETE /v1/snapshots/[^/]+", 200, {"deleted": True})
        st, _h, body = front.call("DELETE", "/v1/snapshots/snap_del00000002")
        assert st == 200, body

        # Upstream API lists all three: snap_kept, snap_deleted, and snap_unrecognized (e.g. from pre-restart index).
        front.api.replies.clear()
        front.api.reply(
            r"GET /v1/snapshots",
            200,
            {
                "snapshots": [
                    {"snapshot_id": "snap_kept00000001", "size_bytes": 1024},
                    {"snapshot_id": "snap_del00000002", "size_bytes": 1024},
                    {"snapshot_id": "snap_unrecognized3", "size_bytes": 1024},
                ]
            },
        )
        st, _h, body = front.call("GET", "/v1/snapshots")
        assert st == 200, body
        listed_ids = [item["snapshot_id"] for item in json.loads(body)["snapshots"]]
        assert listed_ids == ["snap_kept00000001"]
    finally:
        front.close()


# ---------------------------------------------------------------- 10. Kit wiring tests (default OFF, scratch only)


def test_kit_wiring_default_off_byte_for_byte_and_scratch_only(tmp_path: Path) -> None:
    install_text = (KIT / "install.sh").read_text(encoding="utf-8")
    profile_text = (KIT / "profiles" / "v1.sh").read_text(encoding="utf-8")
    build_text = (SEALED / "build-guest.sh").read_text(encoding="utf-8")
    sealed_data_text = (SEALED / "sealed-data.sh").read_text(encoding="utf-8")
    guest_boot_text = (SEALED / "guest-boot.sh").read_text(encoding="utf-8")

    # Zero snapshot persistence changes on persistent LUKS2 data volume scripts (Finding 1).
    assert "ROOM_SNAPSHOTS_PERSIST" not in sealed_data_text
    assert "CATHEDRAL_SNAPSHOT_STORE_DIR" not in sealed_data_text
    assert "ROOM_SNAPSHOTS_PERSIST" not in guest_boot_text
    assert "CATHEDRAL_SNAPSHOT_STORE_DIR" not in guest_boot_text

    # install.sh wires ROOM_SNAPSHOTS_PERSIST, creates 0700 dir, preserves existing ReadWritePaths line.
    assert "ROOM_SNAPSHOTS_PERSIST" in install_text
    assert 'install -d -m 0700 -o poolroom -g poolroom "$ROOM_DATA_DIR/snapshots" "$ROOM_DATA_DIR/snapshots/tars"' in install_text
    assert "ReadWritePaths=$ROOM_DATA_DIR/work $ROOM_DATA_DIR/image-owners /var/lib/pool-room\n" in install_text
    assert 'echo "ReadWritePaths=$ROOM_DATA_DIR/snapshots"' in install_text

    # profiles/v1.sh emits CATHEDRAL_SNAPSHOT_STORE_DIR only when ROOM_SNAPSHOTS_PERSIST=1.
    def run_profile_env(persist: str) -> str:
        script = (
            f'source "{KIT / "profiles" / "v1.sh"}"\n'
            'ROOM_ID=rm1 ROOM_API_PORT=8080 SIZE_QUOTA=10:10:10 ROOM_DATA_DIR=/srv/room-sealed '
            f'ROOM_SNAPSHOTS_PERSIST={persist} profile_env\n'
        )
        proc = subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, check=True)
        return proc.stdout

    env_off = run_profile_env("0")
    env_on = run_profile_env("1")
    assert "CATHEDRAL_SNAPSHOT_STORE_DIR" not in env_off
    assert "CATHEDRAL_SNAPSHOT_STORE_DIR=/srv/room-sealed/snapshots" in env_on
    assert "ROOM_SNAPSHOTS_PERSIST" in profile_text

    # build-guest.sh: default OFF writes nothing to room.env; =1 appends ROOM_SNAPSHOTS_PERSIST=1; invalid rejected.
    parse_start = build_text.index("SNAPSHOTS_PERSIST=${SEALED_ROOM_SNAPSHOTS_PERSIST:-0}")
    parse_end = build_text.index("esac", parse_start) + 4
    parse_slice = build_text[parse_start:parse_end]
    append_line = '[ "$SNAPSHOTS_PERSIST" != 1 ] || echo "ROOM_SNAPSHOTS_PERSIST=1" >> "$R/opt/room-kit/room.env"'
    assert append_line in build_text

    def run_build_slice(extra_env: dict[str, str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
        root = tmp_path / f"b-{len(extra_env)}-{extra_env.get('SEALED_ROOM_SNAPSHOTS_PERSIST', 'unset')}"
        (root / "opt" / "room-kit").mkdir(parents=True, exist_ok=True)
        (root / "opt" / "room-kit" / "room.env").write_text("")
        script = root / "s.sh"
        script.write_text(f"set -euo pipefail\n{parse_slice}\n{append_line}\n")
        return subprocess.run(
            ["/bin/bash", str(script)],
            env={"PATH": "/usr/bin:/bin", "R": str(root), **extra_env},
            capture_output=True,
            text=True,
            check=check,
        )

    for env in ({}, {"SEALED_ROOM_SNAPSHOTS_PERSIST": "0"}):
        run_build_slice(env)
        root = tmp_path / f"b-{len(env)}-{env.get('SEALED_ROOM_SNAPSHOTS_PERSIST', 'unset')}"
        assert (root / "opt" / "room-kit" / "room.env").read_text() == ""

    run_build_slice({"SEALED_ROOM_SNAPSHOTS_PERSIST": "1"})
    root_on = tmp_path / "b-1-1"
    assert (root_on / "opt" / "room-kit" / "room.env").read_text().splitlines() == ["ROOM_SNAPSHOTS_PERSIST=1"]

    bad = run_build_slice({"SEALED_ROOM_SNAPSHOTS_PERSIST": "yes"}, check=False)
    assert bad.returncode != 0


# ---------------------------------------------------------------- 11. Measured create & claim/heartbeat latency (N >= 50)


def test_create_and_claim_heartbeat_latency_before_after(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR B touches zero code on create or claim/heartbeat; verify p50/p99 over N=50 iterations."""
    n = 50

    def percentile(samples: list[float], pct: float) -> float:
        ordered = sorted(samples)
        idx = min(len(ordered) - 1, max(0, int((pct / 100.0) * len(ordered) + 0.999999) - 1))
        return ordered[idx]

    def run_bench(persist_on: bool) -> dict[str, float]:
        # Fresh FakeDocker state per run so fake-docker-state.json call-log growth never biases the second run.
        dk = tmp_path / f"dk-{persist_on}"
        dk.mkdir()
        docker = install_fake_docker(dk, monkeypatch)
        docker.add_image("alpine:3.20")
        snaps_dir = tmp_path / f"snaps-bench-{persist_on}"
        if persist_on:
            monkeypatch.setenv("CATHEDRAL_SNAPSHOT_STORE_DIR", str(snaps_dir))
        else:
            monkeypatch.delenv("CATHEDRAL_SNAPSHOT_STORE_DIR", raising=False)
        monkeypatch.setenv("CATHEDRAL_IMAGE_OWNERS_PATH", str(tmp_path / f"owners-{persist_on}.json"))
        inner = InMemorySandboxProvider(
            limits=QuotaLimits(running_sandboxes=128, vcpu=256, memory_gib=256),
            keys=[ApiKey(key=KEY1, project="bench")],
            require_known_keys=True,
            enforce_disk=True,
            runtime_label="docker",
        )
        p = DockerGuestProvider(inner=inner, client=DockerClient())
        try:
            create_ms: list[float] = []
            claim_hb_ms: list[float] = []
            # Warm up 3 iterations to avoid first-call import/init jitter.
            for w in range(3):
                doc = p.create(
                    CreateSandboxRequest(image=ImageSource(image="alpine:3.20"), resources=RES),
                    api_key=KEY1,
                    idempotency=None,
                    body_digest=f"warm-{w}",
                    owner=owner_id(KEY1, "bench"),
                )
                p.heartbeat(doc["id"], 600)
                p.delete(doc["id"])
            for i in range(n):
                t0 = time.perf_counter()
                doc = p.create(
                    CreateSandboxRequest(image=ImageSource(image="alpine:3.20"), resources=RES),
                    api_key=KEY1,
                    idempotency=None,
                    body_digest=f"run-{i}",
                    owner=owner_id(KEY1, "bench"),
                )
                create_ms.append((time.perf_counter() - t0) * 1000.0)
                t1 = time.perf_counter()
                p.heartbeat(doc["id"], 600)
                claim_hb_ms.append((time.perf_counter() - t1) * 1000.0)
                p.delete(doc["id"])
            if persist_on:
                # Zero snapshot-store writes occurred on create or claim/heartbeat.
                assert not (snaps_dir / INDEX_FILENAME).exists()
                assert list((snaps_dir / "tars").iterdir()) == []
            return {
                "create_p50": percentile(create_ms, 50),
                "create_p99": percentile(create_ms, 99),
                "claim_hb_p50": percentile(claim_hb_ms, 50),
                "claim_hb_p99": percentile(claim_hb_ms, 99),
            }
        finally:
            p.close()

    off = run_bench(False)
    on = run_bench(True)
    print(f"\nLATENCY BENCH (N={n}): OFF={off} ON={on}")
    # Zero snapshot-store work on create or claim/heartbeat.
    assert on["claim_hb_p50"] - off["claim_hb_p50"] <= 5.0, (off, on)
    assert on["claim_hb_p99"] - off["claim_hb_p99"] <= 15.0, (off, on)
