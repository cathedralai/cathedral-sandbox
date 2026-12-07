"""Tamper check on room disks (AB#1176) on the real kernel: loop devices, dm-crypt,
dm-integrity and cryptsetup, as root. GitHub-hosted runners only (ci.yml job
sealed-disk-integrity-root); never a hotel host or any machine with customer rooms.

Runs the real sealed-data.sh and the real scratch block of guest-boot.sh, changes
disk bytes behind the mapping as a host would, and requires:

- with the setting on, the read of the changed blocks fails with an I/O error, the
  kernel logs INTEGRITY AEAD ERROR, and sealed-integrity-watch.py raises the alert;
- with the setting off (the negative control, today's layout), the same change is
  read back with no error: the gap the card is about.

Skipped unless CATHEDRAL_ROOT_TESTS=1 and running as root. Prints the measured
format and write times (-s) for the cost note in docs/SEALED_DISK_INTEGRITY.md.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SEALED = ROOT / "room-kit" / "sealed"
KEY_HEX = "c3" * 32
SIZE_MIB = int(os.environ.get("CATHEDRAL_INTEGRITY_TEST_MIB", "512"))  # mkfs.xfs needs 300 MB+

pytestmark = pytest.mark.skipif(
    os.environ.get("CATHEDRAL_ROOT_TESTS") != "1" or os.geteuid() != 0 or not shutil.which("cryptsetup"),
    reason="needs CATHEDRAL_ROOT_TESTS=1, root and cryptsetup (CI job sealed-disk-integrity-root)")


def sh(*args: str, check: bool = True, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(list(args), capture_output=True, text=True, check=check, timeout=600, **kw)


@pytest.fixture
def loop(tmp_path: Path):
    made: list[str] = []

    def make(name: str, mib: int = SIZE_MIB) -> str:
        f = tmp_path / f"{name}.raw"
        with open(f, "wb") as fh:
            fh.truncate(mib << 20)  # sparse, every byte zero: what launch-guest.sh makes
        dev = sh("losetup", "--find", "--show", str(f)).stdout.strip()
        made.append(dev)
        return dev

    yield make
    for name in ("sealed-data", "sealed-scratch"):
        sh("umount", "-l", str(tmp_path / "mnt"), check=False)
        sh("cryptsetup", "close", name, check=False)
    for dev in made:
        sh("losetup", "-d", dev, check=False)


def _kmsg_clear() -> None:
    sh("dmesg", "-C", check=False)


def _tamper(dev: str, size_mib: int) -> None:
    """A host changes 1 MiB of ciphertext past the middle of the disk (data and tag areas alike)."""
    fd = os.open(dev, os.O_WRONLY)
    try:
        os.pwrite(fd, os.urandom(1 << 20), (size_mib * 5 // 8) << 20)
        os.fsync(fd)
    finally:
        os.close(fd)
    sh("sh", "-c", "sync; echo 3 > /proc/sys/vm/drop_caches")


def _read_all(mapper: str) -> subprocess.CompletedProcess:
    """Read the whole mapping through the page cache, emptied first, so every block comes from the disk."""
    sh("blockdev", "--flushbufs", mapper, check=False)
    sh("sh", "-c", "sync; echo 3 > /proc/sys/vm/drop_caches")
    got = sh("dd", f"if={mapper}", "of=/dev/null", "bs=1M", check=False)
    if got.returncode != 0:
        print(f"[integrity] read of {mapper}: {got.stderr.strip()}")
        print("[integrity] dmesg tail:\n" + "\n".join(sh("dmesg").stdout.splitlines()[-12:]))
    return got


def _write_speed(mapper: str, mib: int = 64) -> float:
    t = time.monotonic()
    sh("dd", "if=/dev/zero", f"of={mapper}", "bs=1M", f"count={mib}", "oflag=direct", "conv=fsync")
    return mib / (time.monotonic() - t)


def _watch_once(tmp_path: Path, mode: str) -> tuple[subprocess.CompletedProcess, dict]:
    env_file = tmp_path / "watch-room.env"
    env_file.write_text(f"ROOM_DISK_INTEGRITY={mode}\n")
    status = tmp_path / "sealed-integrity.status"
    proc = sh(sys.executable, str(SEALED / "sealed-integrity-watch.py"), "--once", env={
        **os.environ, "SEALED_INTEGRITY_STATUS": str(status), "SEALED_INTEGRITY_ROOM_ENV": str(env_file)})
    return proc, json.loads(status.read_text())


def _sealed_data(tmp_path: Path, dev: str, integrity: str | None) -> tuple[subprocess.CompletedProcess, dict]:
    keytool = tmp_path / "keytool"
    keytool.write_text("#!/bin/bash\ncase \"$1\" in\n"
                       "  info) echo '{\"key_id\": \"id-test\", \"measurement\": \"ab\", \"policy\": \"0x30000\", \"host_data\": \"11\"}' ;;\n"
                       f"  key) python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(\"{KEY_HEX}\"))' ;;\nesac\n")
    keytool.chmod(0o755)
    room_env = tmp_path / "room.env"
    room_env.write_text("ROOM_ID=room-sealed\n" + (f"ROOM_DISK_INTEGRITY={integrity}\n" if integrity else ""))
    run = tmp_path / "run"
    run.mkdir(exist_ok=True)
    proc = sh("bash", str(SEALED / "sealed-data.sh"), check=False, env={
        **os.environ, "SEALED_DATA_DEV": dev, "SEALED_DATA_MNT": str(tmp_path / "mnt"),
        "SEALED_DATA_STATUS": str(run / "sealed-data.status"), "SEALED_DATA_KEYTOOL": str(keytool),
        "SEALED_DATA_RUNDIR": str(run), "SEALED_DATA_ROOM_ENV": str(room_env)})
    return proc, json.loads((run / "sealed-data.status").read_text())


def _close(name: str) -> None:
    """Close a mapping; udev may still hold it for a moment after a write (blkid probe)."""
    for _ in range(20):
        if not os.path.exists(f"/dev/mapper/{name}"):
            return  # already closed
        sh("udevadm", "settle", check=False)
        if sh("cryptsetup", "close", name, check=False).returncode == 0:
            return
        time.sleep(0.5)
    for cmd in (["findmnt", "-S", f"/dev/mapper/{name}"], ["dmsetup", "info", name], ["lsblk", f"/dev/mapper/{name}"],
                ["sh", "-c", f"ls -l /sys/block/$(basename $(readlink -f /dev/mapper/{name}))/holders"],
                ["fuser", "-vm", f"/dev/mapper/{name}"]):
        got = sh(*cmd, check=False)
        print(f"[integrity] {' '.join(cmd)}: {got.stdout.strip()} {got.stderr.strip()}")
    sh("cryptsetup", "close", name)


def _reopen(tmp_path: Path, dev: str, integrity: str | None) -> dict:
    um = sh("umount", str(tmp_path / "mnt"), check=False)
    if um.returncode != 0:
        print(f"[integrity] umount: {um.stderr.strip()}")
    _close("sealed-data")
    proc, status = _sealed_data(tmp_path, dev, integrity)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    sh("umount", str(tmp_path / "mnt"), check=False)
    return status


def test_data_volume_with_integrity_fails_a_tampered_read_loudly(tmp_path: Path, loop) -> None:
    dev = loop("data")
    t = time.monotonic()
    proc, status = _sealed_data(tmp_path, dev, "data")
    first = time.monotonic() - t
    assert proc.returncode == 0 and status["state"] == "new", proc.stdout + proc.stderr
    assert status["integrity"] == "hmac-sha256"
    print(f"\n[integrity] data volume {SIZE_MIB} MiB: first boot (blank read + format + tags + mkfs) {first:.1f} s")
    print("[integrity] " + sh("dmsetup", "table", "sealed-data").stdout.strip().replace(":96:logon", ":<key>:logon"))
    print("[integrity] " + sh("dmsetup", "table", "sealed-data_dif").stdout.strip())
    (tmp_path / "mnt" / "workspaces" / "w1").write_bytes(os.urandom(1 << 20))
    os.sync()
    # The same build opens it again (header and table checks pass on the real kernel).
    assert _reopen(tmp_path, dev, "data")["state"] == "open"
    ok = _read_all("/dev/mapper/sealed-data")
    assert ok.returncode == 0, "positive control: an untouched volume reads end to end: " + ok.stderr
    print(f"[integrity] direct write with integrity: {_write_speed('/dev/mapper/sealed-data'):.0f} MiB/s (journal on)")
    _close("sealed-data")

    _kmsg_clear()
    _tamper(dev, SIZE_MIB)
    status = _reopen(tmp_path, dev, "data")
    assert status["state"] in ("open", "broken"), status  # the header is untouched; xfs may or may not mount
    bad = _read_all("/dev/mapper/sealed-data")
    assert bad.returncode != 0 and "Input/output error" in bad.stderr, bad.stderr
    dmesg = sh("dmesg").stdout
    assert "INTEGRITY AEAD ERROR" in dmesg, dmesg[-2000:]
    watch, doc = _watch_once(tmp_path, "data")
    assert doc["alerts"] >= 1 and doc["devices"]["sealed-data"]["errors"] >= 1, doc
    assert "[sealed-integrity] ALERT tampered: sealed-data" in watch.stdout


def test_negative_control_the_plain_layout_reads_a_tampered_block_with_no_error(tmp_path: Path, loop) -> None:
    dev = loop("plain")
    t = time.monotonic()
    proc, status = _sealed_data(tmp_path, dev, None)
    first = time.monotonic() - t
    assert proc.returncode == 0 and status["state"] == "new" and "integrity" not in status, proc.stdout + proc.stderr
    print(f"\n[integrity] plain data volume {SIZE_MIB} MiB: first boot {first:.1f} s")
    assert _reopen(tmp_path, dev, None)["state"] == "open"
    print(f"[integrity] direct write plain: {_write_speed('/dev/mapper/sealed-data'):.0f} MiB/s")
    _close("sealed-data")
    _kmsg_clear()
    _tamper(dev, SIZE_MIB)
    _reopen(tmp_path, dev, None)
    got = _read_all("/dev/mapper/sealed-data")
    assert got.returncode == 0, "today's layout: the changed blocks read back as garbage, no error"
    assert "INTEGRITY AEAD ERROR" not in sh("dmesg").stdout


def test_scratch_with_all_fails_a_tampered_read_and_keeps_the_header_off_the_disk(tmp_path: Path, loop) -> None:
    dev = loop("scratch")
    text = (SEALED / "guest-boot.sh").read_text()
    block = text[text.index("# >>> scratch open"):text.index("# <<< scratch open")]
    env_file = tmp_path / "room.env"
    env_file.write_text("ROOM_DISK_INTEGRITY=all\n")
    run = tmp_path / "run-scratch"
    block = block.replace("/opt/room-kit/room.env", str(env_file)).replace("/run/sealed-scratch", str(run))
    t = time.monotonic()
    proc = sh("bash", "-c", f'set -euo pipefail\nlog() {{ echo "[sealed-hotel] $*"; }}\nDEV={dev}\n{block}', check=False)
    took = time.monotonic() - t
    assert proc.returncode == 0, proc.stdout + proc.stderr
    print(f"\n[integrity] scratch {SIZE_MIB} MiB: format + tags + open {took:.1f} s")
    dif = sh("dmsetup", "table", "sealed-scratch_dif").stdout.strip()
    print("[integrity] " + dif)
    assert dif.split()[6] == "D", "the scratch runs without the dm-integrity journal"
    with open(dev, "rb") as f:
        assert f.read(6) != b"LUKS\xba\xbe", "the scratch header stays in guest memory, never on the host disk"
    assert not (run / "key").exists()
    print(f"[integrity] direct write scratch (no journal): {_write_speed('/dev/mapper/sealed-scratch'):.0f} MiB/s")
    assert _read_all("/dev/mapper/sealed-scratch").returncode == 0, "positive control"
    _kmsg_clear()
    _tamper(dev, SIZE_MIB)
    bad = _read_all("/dev/mapper/sealed-scratch")
    assert bad.returncode != 0 and "Input/output error" in bad.stderr, bad.stderr
    watch, doc = _watch_once(tmp_path, "all")
    assert doc["devices"]["sealed-scratch"]["errors"] >= 1, doc
    assert "[sealed-integrity] ALERT tampered: sealed-scratch" in watch.stdout
