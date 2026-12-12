"""Key handover piece 8: launch-guest.sh (fake QEMU only, no KVM, no root).

The hotel name apart from the unit name, the successor guest H (no data disk, a mode entry),
the blob entry of the real boot, and the one-QEMU-per-data.raw lock. With every new variable
unset the QEMU command line is the one launch-guest.sh built before this piece.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

SEALED = Path(__file__).resolve().parents[1] / "room-kit" / "sealed"
BASH = shutil.which("bash")
pytestmark = pytest.mark.skipif(BASH is None or shutil.which("flock") is None, reason="needs bash and flock")

# The fake QEMU writes its argv, one element per line, to $FAKE_ARGV; with FAKE_HOLD it
# stays up until that file is gone. It reports whether it still holds the lock fd.
FAKE_QEMU = """#!/bin/bash
printf '%s\\n' "$@" > "$FAKE_ARGV"
echo $$ > "$FAKE_ARGV.pid"
if [ -n "${FAKE_HOLD:-}" ]; then while [ -e "$FAKE_HOLD" ]; do sleep 0.05; done; fi
"""


class Host:
    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        self.dir = tmp / "sealed"
        img = self.dir / "images" / "20260102T000000Z"
        img.mkdir(parents=True)
        for n, c in (("manifest.json", "{}"), ("cmdline", "console=ttyS0"), ("OVMF.amdsev.fd", ""),
                     ("vmlinuz", ""), ("initrd.cpio.zst", "")):
            (img / n).write_text(c)
        (self.dir / "images" / "current").symlink_to(img)
        (self.dir / "api.key").write_text("k")
        self.script = self.dir / "launch-guest.sh"
        text = (SEALED / "launch-guest.sh").read_text().replace("/usr/bin/qemu-system-x86_64", str(tmp / "fake-qemu"))
        assert str(tmp / "fake-qemu") in text
        self.script.write_text(text)
        self.script.chmod(0o755)
        (self.dir / "guest-constants.sh").write_text((SEALED / "guest-constants.sh").read_text())
        (tmp / "fake-qemu").write_text(FAKE_QEMU)
        (tmp / "fake-qemu").chmod(0o755)

    def env_file(self, name: str = "hotel", data_gib: int = 1, **extra: str) -> Path:
        v = {"SEALED_NAME": name, "SEALED_DIR": str(self.dir), "SEALED_API_KEY_FILE": str(self.dir / "api.key"),
             "SEALED_CPU_MODEL": "EPYC-Genoa-v1", "SEALED_VCPUS": "2", "SEALED_MEM_GIB": "4", "SEALED_SCRATCH_GIB": "1",
             "SEALED_DATA_GIB": str(data_gib), "SEALED_TAP": "tap-a", "SEALED_HOST_IP": "10.215.0.1",
             "SEALED_GUEST_IP": "10.215.0.2", "SEALED_GUEST_MAC": "52:54:00:5e:a1:ed"}
        v.update(extra)
        f = self.tmp / f"{name}.env"
        f.write_text("".join(f"{k}={v}\n" for k, v in v.items()))
        return f

    def launch(self, env_file: Path, argv: str = "argv", hold: Path | None = None, wait: bool = True):
        env = {"PATH": os.environ["PATH"], "FAKE_ARGV": str(self.tmp / argv)}
        if hold:
            env["FAKE_HOLD"] = str(hold)
        p = subprocess.Popen([BASH, str(self.script), str(env_file)], env=env, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
        if not wait:
            return p
        out, err = p.communicate(timeout=30)
        return subprocess.CompletedProcess(p.args, p.returncode, out, err)

    def argv(self, name: str = "argv") -> list[str]:
        return (self.tmp / name).read_text().splitlines()


@pytest.fixture
def host(tmp_path: Path) -> Host:
    return Host(tmp_path)


def _golden(h: Host) -> list[str]:
    """The command line launch-guest.sh built before this piece, for the default test env."""
    d = str(h.dir)
    hd = subprocess.run(["python3", "-c", 'import base64,hashlib,sys;print(base64.b64encode(hashlib.sha256(open(sys.argv[1],"rb").read()).digest()).decode())',
                         f"{d}/images/20260102T000000Z/manifest.json"], capture_output=True, text=True).stdout.strip()
    img = f"{d}/images/20260102T000000Z"
    return ["-no-user-config", "-nodefaults", "-name", "sealed-hotel", "-enable-kvm", "-cpu", "EPYC-Genoa-v1", "-smp", "2",
            "-m", "4G", "-machine", "q35,confidential-guest-support=sev0,memory-backend=ram1", "-object",
            "memory-backend-memfd,id=ram1,size=4G,share=true,prealloc=false", "-object",
            f"sev-snp-guest,id=sev0,policy=0x30000,cbitpos=51,reduced-phys-bits=1,kernel-hashes=on,host-data={hd}",
            "-bios", f"{img}/OVMF.amdsev.fd", "-kernel", f"{img}/vmlinuz", "-initrd", f"{img}/initrd.cpio.zst",
            "-append", "console=ttyS0", "-drive", f"if=none,id=scratch,format=raw,file={d}/scratch.raw,cache=none,aio=io_uring",
            "-device", "virtio-blk-pci,drive=scratch,serial=sealed-scratch,disable-legacy=on,iommu_platform=true",
            "-drive", f"if=none,id=data,format=raw,file={d}/data.raw,cache=none,aio=io_uring",
            "-device", "virtio-blk-pci,drive=data,serial=sealed-data,disable-legacy=on,iommu_platform=true",
            "-netdev", "tap,id=net0,ifname=tap-a,script=no,downscript=no,vhost=on", "-device",
            "virtio-net-pci,netdev=net0,mac=52:54:00:5e:a1:ed,disable-legacy=on,iommu_platform=true,romfile=",
            "-fw_cfg", f"name=opt/cathedral/room-api-key,file={d}/api.key", "-fw_cfg", "name=opt/cathedral/hotel-name,string=hotel",
            "-fw_cfg", "name=opt/cathedral/link,string=10.215.0.1 10.215.0.2", "-fw_cfg",
            "name=opt/cathedral/ingress-public-port,string=443", "-display", "none", "-vga", "none", "-monitor", "none",
            "-serial", f"file:{d}/run/serial.log"]


def test_default_launch_is_byte_identical_to_before(host: Host) -> None:
    p = host.launch(host.env_file())
    assert p.returncode == 0, p.stderr
    assert host.argv() == _golden(host)


def test_default_launch_without_data_disk_has_no_data_argument(host: Host) -> None:
    p = host.launch(host.env_file(data_gib=0))
    assert p.returncode == 0, p.stderr
    want = [a for a in _golden(host)]
    i = want.index(f"if=none,id=data,format=raw,file={host.dir}/data.raw,cache=none,aio=io_uring")
    del want[i - 1:i + 3]
    assert host.argv() == want
    assert not (host.dir / "data.raw.lock").exists()


def test_hotel_name_variable_changes_only_the_fw_cfg_name(host: Host) -> None:
    p = host.launch(host.env_file(name="hotel-h", SEALED_HOTEL_NAME="hotel"))
    assert p.returncode == 0, p.stderr
    want = _golden(host)
    want[want.index("sealed-hotel")] = "sealed-hotel-h"
    assert host.argv() == want  # name entry still "hotel": the unit and QEMU name moved, the hotel did not


def test_a_bad_hotel_name_or_mode_is_refused(host: Host) -> None:
    for extra in ({"SEALED_HOTEL_NAME": "Bad_Name"}, {"SEALED_HANDOVER_MODE": "predecessor"}):
        p = host.launch(host.env_file(**extra))
        assert p.returncode == 1 and not (host.tmp / "argv").exists(), extra


def test_h_launch_has_no_disk_a_mode_entry_and_its_own_run_and_scratch(host: Host) -> None:
    run, scratch = host.tmp / "h-run", host.tmp / "h-scratch.raw"
    env = host.env_file(name="hotel-h", SEALED_HOTEL_NAME="hotel", SEALED_HANDOVER_MODE="successor", SEALED_DATA_GIB=8,
                        SEALED_TAP="tap-h", SEALED_HOST_IP="10.215.0.5", SEALED_GUEST_IP="10.215.0.6",
                        SEALED_GUEST_MAC="52:54:00:5e:a1:ee", SEALED_RUN_DIR=str(run), SEALED_SCRATCH_FILE=str(scratch))
    p = host.launch(env)
    assert p.returncode == 0, p.stderr
    a = host.argv()
    assert not any("data" in x and "sealed-data" in x or "id=data" in x or "data.raw" in x for x in a)
    assert not (host.dir / "data.raw").exists() and not (host.dir / "data.raw.lock").exists()
    assert "name=opt/cathedral/handover-mode,string=successor" in a
    assert "name=opt/cathedral/hotel-name,string=hotel" in a
    assert f"if=none,id=scratch,format=raw,file={scratch},cache=none,aio=io_uring" in a
    assert f"file:{run}/serial.log" in a and "tap,id=net0,ifname=tap-h,script=no,downscript=no,vhost=on" in a
    assert "name=opt/cathedral/link,string=10.215.0.5 10.215.0.6" in a
    assert (run / "booted-image").is_symlink() and scratch.is_file()
    assert not (host.dir / "run").exists() and not (host.dir / "scratch.raw").exists()


def test_blob_entry_only_when_named(host: Host) -> None:
    blob = host.tmp / "blob.bin"
    blob.write_bytes(b"x")
    assert host.launch(host.env_file()).returncode == 0
    assert not any("handover" in x for x in host.argv())
    p = host.launch(host.env_file(SEALED_HANDOVER_BLOB_FILE=str(blob)))
    assert p.returncode == 0, p.stderr
    a = host.argv()
    assert f"name=opt/cathedral/handover-blob,file={blob}" in a and not any("handover-mode" in x for x in a)
    want = _golden(host)
    j = want.index("-display")
    assert a == want[:j] + ["-fw_cfg", f"name=opt/cathedral/handover-blob,file={blob}"] + want[j:]


def test_blob_is_refused_when_missing_or_with_the_successor_mode(host: Host) -> None:
    p = host.launch(host.env_file(SEALED_HANDOVER_BLOB_FILE=str(host.tmp / "nope")))
    assert p.returncode == 1 and "not a file" in p.stderr
    blob = host.tmp / "blob.bin"
    blob.write_bytes(b"x")
    p = host.launch(host.env_file(SEALED_HANDOVER_BLOB_FILE=str(blob), SEALED_HANDOVER_MODE="successor"))
    assert p.returncode == 1 and "real boot" in p.stderr


def _wait_for(path: Path) -> None:
    for _ in range(200):
        if path.exists():
            return
        time.sleep(0.05)
    raise AssertionError(f"{path} never appeared")


def test_second_launch_on_one_data_raw_fails_and_the_first_keeps_running(host: Host) -> None:
    hold = host.tmp / "hold"
    hold.write_text("")
    first = host.launch(host.env_file(), argv="argv1", hold=hold, wait=False)
    _wait_for(host.tmp / "argv1")
    # A second hotel name, tap and IP, same data.raw: only the lock stops it.
    second = host.launch(host.env_file(name="other", SEALED_TAP="tap-b"), argv="argv2")
    assert second.returncode != 0 and not (host.tmp / "argv2").exists()
    lines = [l for l in second.stderr.splitlines() if l.strip()]
    assert len(lines) == 1 and "data.raw is already in use" in lines[0], second.stderr
    assert first.poll() is None  # still running
    hold.unlink()
    assert first.wait(timeout=30) == 0
    # The lock is free again once the first one has ended.
    third = host.launch(host.env_file(name="other", SEALED_TAP="tap-b"), argv="argv3")
    assert third.returncode == 0, third.stderr


def test_the_lock_adds_no_wait_to_a_start(host: Host) -> None:
    t = time.monotonic()
    assert host.launch(host.env_file()).returncode == 0
    base = time.monotonic() - t
    hold = host.tmp / "hold"
    hold.write_text("")
    first = host.launch(host.env_file(), argv="argv1", hold=hold, wait=False)
    _wait_for(host.tmp / "argv1")
    t = time.monotonic()
    assert host.launch(host.env_file(), argv="argv2").returncode != 0
    assert time.monotonic() - t < base + 2  # flock -n: no waiting for the first to end
    hold.unlink()
    first.wait(timeout=30)


def test_a_lock_file_that_cannot_be_made_stops_the_start(host: Host) -> None:
    (host.dir / "data.raw.lock").mkdir()  # a directory in the way: it cannot be opened for writing
    p = host.launch(host.env_file())
    assert p.returncode == 1 and not (host.tmp / "argv").exists()
    assert [l for l in p.stderr.splitlines() if l.strip()] == [f"sealed: cannot make the lock file {host.dir}/data.raw.lock; not starting"]


def test_a_launch_without_a_data_disk_is_not_blocked_by_a_held_lock(host: Host) -> None:
    hold = host.tmp / "hold"
    hold.write_text("")
    first = host.launch(host.env_file(), argv="argv1", hold=hold, wait=False)
    _wait_for(host.tmp / "argv1")
    p = host.launch(host.env_file(name="hotel-h", SEALED_HANDOVER_MODE="successor", SEALED_RUN_DIR=str(host.tmp / "r"),
                                  SEALED_SCRATCH_FILE=str(host.tmp / "s.raw")), argv="argv2")
    assert p.returncode == 0, p.stderr
    hold.unlink()
    first.wait(timeout=30)
