"""Key handover 2C-2b task 12: sealed-data-quiesce.sh check, close and reopen on the real kernel.

Real LUKS (and dm-integrity when the setting is on), real xfs, real mount, umount and cryptsetup, on a loop
file, as root. The REAL room-kit/sealed/sealed-data.sh opens the volume, the REAL sealed-data-quiesce.sh runs
`check`, `close` and `reopen`, and `reopen` puts the volume back through the real sealed-data.sh again (and, in the
bind case, through the real room-kit/lib/room-data.sh). GitHub-hosted runners only (ci.yml job
key-handover-quiesce-root); never a hotel host or any machine with customer rooms.

Cases: (1) quiet volume, closed and reopened, LUKS header unchanged, both disk layouts; (2) busy volume: a child
holds a file open, check and close answer 20 and leave everything as it was, then close works; (3) the workspaces
bind: close unmounts it first, reopen brings both mounts back.

NOT in this file: `stop` and `rollback`. They drive systemd units and need a real systemd with the room units;
the fake-binary tests (test_key_handover_quiesce_stop.py and friends) cover them. Here systemctl is a fake that
says every unit is inactive, so `check` and `close` see no running unit and the test looks only at the disk side.

Skipped unless CATHEDRAL_ROOT_TESTS=1 and running as root with cryptsetup. The test key is a fixed test value
(from test_sealed_disk_integrity_root.py); nothing secret is printed.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

# The helpers and the loop-device fixture of the existing root test (same pattern, same cleanup).
from tests.test_sealed_disk_integrity_root import SEALED, _sealed_data, loop, sh  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
QUIESCE = SEALED / "sealed-data-quiesce.sh"
ROOM_DATA_SH = ROOT / "room-kit" / "lib" / "room-data.sh"
MAP = "/dev/mapper/sealed-data"
SIZE_MIB = int(os.environ.get("CATHEDRAL_INTEGRITY_TEST_MIB", "512"))

pytestmark = pytest.mark.skipif(
    os.environ.get("CATHEDRAL_ROOT_TESTS") != "1" or os.geteuid() != 0 or not shutil.which("cryptsetup"),
    reason="needs CATHEDRAL_ROOT_TESTS=1, root and cryptsetup (CI job key-handover-quiesce-root)")

# the layouts: today's plain one and the one with dm-integrity (the setting the existing root test selects)
LAYOUTS = [pytest.param(None, id="plain"), pytest.param("data", id="integrity")]


class Rig:
    """One test's paths and the quiesce script's environment."""

    def __init__(self, tmp_path: Path, dev: str, integrity: str | None, bind: bool = False) -> None:
        self.tmp, self.dev, self.integrity, self.bind = tmp_path, dev, integrity, bind
        self.mnt = tmp_path / "mnt"
        self.room_dir = tmp_path / "room"       # ROOM_DATA_DIR
        self.ws = self.room_dir / "workspaces"
        self.run = tmp_path / "run"
        self.status_file = self.run / "sealed-data.status"
        self.children: list[subprocess.Popen] = []
        fakes = tmp_path / "fakebin"
        fakes.mkdir()
        # systemctl is the one fake: no systemd units exist here, every unit counts as inactive
        (fakes / "systemctl").write_text("#!/bin/sh\n[ \"$1\" = show ] && echo inactive\nexit 0\n")
        (fakes / "systemctl").chmod(0o755)
        self.fakes = fakes
        # the guest build installs it 0755, build-guest.sh:493; the repo file is 0644. put_back runs it directly.
        self.sealed_data_sh = tmp_path / "sealed-data.sh"
        shutil.copyfile(SEALED / "sealed-data.sh", self.sealed_data_sh)
        self.sealed_data_sh.chmod(0o755)
        self.room_env = tmp_path / "quiesce-room.env"
        self.room_env.write_text(
            'ROOM_ID="room-sealed"\n'
            f"ROOM_DATA_DIR={self.room_dir}\n"
            + (f"ROOM_WORKSPACES=1\nROOM_WORKSPACES_SOURCE={self.mnt}/workspaces\nROOM_DATA_DEVICE=none\n" if bind else ""))

    def env(self) -> dict:
        return {**os.environ, "PATH": f"{self.fakes}:{os.environ['PATH']}",
                "SEALED_DATA_DEV": self.dev, "SEALED_DATA_MNT": str(self.mnt),
                "SEALED_DATA_STATUS": str(self.status_file), "SEALED_DATA_KEYTOOL": str(self.tmp / "keytool"),
                "SEALED_DATA_RUNDIR": str(self.run), "SEALED_DATA_ROOM_ENV": str(self.tmp / "room.env"),
                "QUIESCE_ROOM_ENV": str(self.room_env), "QUIESCE_STATE_FILE": str(self.tmp / "quiesce.units"),
                "QUIESCE_SEALED_DATA_SH": str(self.sealed_data_sh), "QUIESCE_ROOM_DATA_SH": str(ROOM_DATA_SH)}

    def quiesce(self, verb: str) -> subprocess.CompletedProcess:
        # udev may still probe the device for a moment after a mount (blkid); the script does not retry its open count
        sh("udevadm", "settle", check=False)
        got = sh("bash", str(QUIESCE), verb, check=False, env=self.env())
        print(f"[quiesce] {verb}: rc={got.returncode} {got.stderr.strip().replace(chr(10), ' | ')}")
        return got

    def open_volume(self) -> dict:
        """The real sealed-data.sh, first boot (new volume, mounted)."""
        proc, status = _sealed_data(self.tmp, self.dev, self.integrity)
        assert proc.returncode == 0 and status["state"] == "new", proc.stdout + proc.stderr
        return status

    def status(self) -> dict:
        return json.loads(self.status_file.read_text())

    def is_mount(self, path: Path) -> bool:
        return subprocess.run(["mountpoint", "-q", str(path)]).returncode == 0

    def header_sha(self, name: str) -> str:
        """sha256 of the LUKS header, taken with cryptsetup luksHeaderBackup (the file must not exist first)."""
        out = self.tmp / f"hdr-{name}.img"
        sh("cryptsetup", "luksHeaderBackup", self.dev, "--header-backup-file", str(out))
        return hashlib.sha256(out.read_bytes()).hexdigest()

    def bind_up(self) -> None:
        """The workspaces bind the way install makes it with ROOM_WORKSPACES=1: the real room-data.sh up.
        ROOM_DATA_DIR must be a mount for room-data.sh (it is its own volume in production), so a tmpfs stands
        in for it; ROOM_DATA_DEVICE=none keeps room-data.sh from trying to mount or grow a device."""
        self.room_dir.mkdir()
        sh("mount", "-t", "tmpfs", "tmpfs", str(self.room_dir))
        (self.mnt / "workspaces").mkdir(exist_ok=True)
        sh("bash", str(ROOM_DATA_SH), "up", str(self.room_env))

    def teardown(self) -> None:
        for c in self.children:
            c.kill()
            c.wait()
        for path in (self.ws, self.room_dir, self.mnt):
            sh("umount", "-l", str(path), check=False)
        sh("cryptsetup", "close", "sealed-data", check=False)
        sh("dmsetup", "remove", "--retry", "sealed-data_dif", check=False)


@pytest.fixture
def rig(tmp_path: Path, loop):
    made: list[Rig] = []

    def make(integrity: str | None, bind: bool = False) -> Rig:
        r = Rig(tmp_path, loop("data", SIZE_MIB), integrity, bind)
        made.append(r)
        return r

    yield make
    for r in made:  # runs also when an assert failed: the finally of every case
        r.teardown()


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.parametrize("integrity", LAYOUTS)
def test_quiet_volume_closes_and_reopens_with_the_same_header_and_bytes(rig, integrity) -> None:
    r = rig(integrity)
    r.open_volume()
    data = os.urandom(1 << 20)
    known = r.mnt / "known.bin"
    known.write_bytes(data)
    os.sync()
    before = r.header_sha("before")

    assert r.quiesce("check").returncode == 0

    got = r.quiesce("close")
    assert got.returncode == 0, got.stderr
    assert r.status()["state"] == "handed_over"
    assert not os.path.exists(MAP), "the mapper device is gone"
    assert not r.is_mount(r.mnt)
    assert r.header_sha("closed") == before, "close left the LUKS header as it was"

    got = r.quiesce("reopen")
    assert got.returncode == 0, got.stderr
    assert r.is_mount(r.mnt) and os.path.exists(MAP)
    assert known.read_bytes() == data, "the same bytes after reopen"
    assert r.status()["state"] != "handed_over" and r.status()["state"] == "open", r.status()
    assert r.header_sha("reopened") == before, "same key tool, same header"


def test_busy_volume_is_refused_with_20_and_left_whole_then_closes(rig) -> None:
    r = rig(None)
    r.open_volume()
    held = r.mnt / "held.bin"
    held.write_bytes(b"busy-bytes")
    os.sync()
    with open(held, "rb") as fh:
        child = subprocess.Popen(["sleep", "300"], stdin=fh)   # the child holds the file open; the parent closes its copy
    r.children.append(child)

    assert r.quiesce("check").returncode == 20
    got = r.quiesce("close")
    assert got.returncode == 20, got.stderr
    assert r.is_mount(r.mnt) and os.path.exists(MAP), "still mounted, mapper still there"
    assert held.read_bytes() == b"busy-bytes"
    assert r.status()["state"] != "handed_over", r.status()

    child.kill()
    child.wait()
    got = r.quiesce("close")
    assert got.returncode == 0, "the refusal left nothing broken: " + got.stderr
    assert r.status()["state"] == "handed_over" and not os.path.exists(MAP) and not r.is_mount(r.mnt)


def test_close_unmounts_the_workspaces_bind_first_and_reopen_brings_both_back(rig) -> None:
    r = rig(None, bind=True)
    r.open_volume()
    r.bind_up()   # the real room-data.sh up (workspaces bind of the sealed data volume)
    assert r.is_mount(r.ws), "the bind is present before close"
    marker = r.ws / "w1"
    marker.write_bytes(b"workspace-bytes")
    os.sync()
    assert (r.mnt / "workspaces" / "w1").read_bytes() == b"workspace-bytes", "the bind shows the data volume"

    got = r.quiesce("close")
    assert got.returncode == 0, got.stderr
    # order: the log lines come in the order the script did the steps
    err = got.stderr
    assert "unmounted workspaces" in err and "unmounted data" in err
    assert err.index("unmounted workspaces") < err.index("unmounted data")
    assert not r.is_mount(r.ws) and not r.is_mount(r.mnt) and not os.path.exists(MAP)
    assert r.status()["state"] == "handed_over"

    got = r.quiesce("reopen")
    assert got.returncode == 0, got.stderr
    assert r.is_mount(r.mnt) and r.is_mount(r.ws), "both mounts are back"
    assert marker.read_bytes() == b"workspace-bytes"
    assert r.status()["state"] == "open"
