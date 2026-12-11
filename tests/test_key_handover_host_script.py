"""Key handover piece 10, part a: room-kit/sealed/sealed-handover-host.sh (`attached` and `check`).

A fake host: fake `id`, `systemctl`, `curl`, `ip`, `cryptsetup` on PATH, ROOM_DESTDIR for /etc, a fake /proc.
The approval is a real one, signed here with a test key, and checked by the kit's own verify_handover_approval.py.
Every refusal test compares a file listing of the fake host before and after (nothing may change).
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

KIT = Path(__file__).resolve().parents[1] / "room-kit"
SCRIPT = KIT / "sealed" / "sealed-handover-host.sh"
BASH = shutil.which("bash")
pytestmark = pytest.mark.skipif(BASH is None or shutil.which("flock") is None, reason="needs bash and flock")
sys.path.insert(0, str(KIT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from handover_approval import SCHEMA, canonical  # noqa: E402

OLD_M, NEW_M = "a1" * 48, "b2" * 48
RID, CHIP = "c3" * 32, "d4" * 64
SEED = bytes(range(32))

FAKES = {
    "id": '#!/bin/bash\necho "${FAKE_UID:-0}"\n',
    "systemctl": '#!/bin/bash\n[ -z "${FAKE_UNIT_DOWN:-}" ]\n',
    "cryptsetup": "#!/bin/bash\nexit 0\n",
    "ip": '#!/bin/bash\nif [ "$1" = link ]; then case " ${FAKE_LINKS:-} " in *" $3 "*) exit 0;; esac; exit 1; fi\nexit 0\n',
    "curl": ('#!/bin/bash\n[ -z "${FAKE_CURL_FAIL:-}" ] || exit 22\n'
             'while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done\ncp "$FAKE_ATTEST" "$out"\n'),
}


def listing(root: Path) -> list[tuple[str, int, int]]:
    return sorted((str(p.relative_to(root)), p.lstat().st_size, p.lstat().st_mtime_ns) for p in root.rglob("*"))


class Host:
    def __init__(self, tmp: Path) -> None:
        self.root = tmp / "host"
        self.root.mkdir()
        self.tmpdir = tmp / "scratch"     # TMPDIR of the script: outside the compared tree, must end empty
        self.tmpdir.mkdir()
        self.bin = tmp / "bin"
        self.bin.mkdir()
        for n, t in FAKES.items():
            (self.bin / n).write_text(t)
            (self.bin / n).chmod(0o755)
        self.sdir = self.root / "sealed"
        self.old_img = self.sdir / "images" / "old"
        self.new_img = self.root / "staged" / "new"
        for img, m in ((self.old_img, OLD_M), (self.new_img, NEW_M)):
            img.mkdir(parents=True)
            (img / "expected-measurement").write_text(m + "\n")
        (self.sdir / "run").mkdir()
        (self.sdir / "run" / "booted-image").symlink_to(self.old_img)
        (self.sdir / "data.raw").write_bytes(b"x")
        report = bytearray(0x4A0)
        report[0x90:0xC0] = bytes.fromhex(OLD_M)
        report[0x140:0x160] = bytes.fromhex(RID)
        report[0x1A0:0x1E0] = bytes.fromhex(CHIP)
        self.attest = self.root / "attest.json"
        self.attest.write_text(json.dumps({"report_b64": base64.b64encode(bytes(report)).decode()}))
        self.pub = Ed25519PrivateKey.from_private_bytes(SEED).public_key().public_bytes_raw().hex()
        self.old_env = self.write_env("old.env", SEALED_NAME="hotel", SEALED_DIR=self.sdir, SEALED_DATA_GIB=1,
                                      SEALED_ROOM_KEY_HANDOVER=1, SEALED_ROOM_KEY_HANDOVER_APPROVAL_PUBKEY=self.pub,
                                      SEALED_TAP="tap-a", SEALED_HOST_IP="10.215.0.1", SEALED_GUEST_IP="10.215.0.2",
                                      SEALED_GUEST_MAC="52:54:00:5e:a1:ed")
        self.new_env = self.write_env("new.env", SEALED_NAME="hotel", SEALED_DIR=self.sdir, SEALED_ROOM_KEY_HANDOVER=1,
                                      SEALED_HANDOVER_TAP="tap-h", SEALED_HANDOVER_HOST_IP="10.215.0.5",
                                      SEALED_HANDOVER_GUEST_IP="10.215.0.6", SEALED_HANDOVER_GUEST_MAC="52:54:00:5e:a1:ee")
        self.approval, self.sig = self.sign()
        (self.root / "etc" / "cathedral").mkdir(parents=True)
        (self.root / "etc" / "systemd" / "system").mkdir(parents=True)

    def write_env(self, name: str, **v) -> Path:
        f = self.root / name
        f.write_text("".join(f"{k}={x}\n" for k, x in v.items()))
        return f

    def sign(self, hotel: str = "hotel", to: str = NEW_M) -> tuple[Path, Path]:
        now = datetime.now(UTC)
        fmt = "%Y-%m-%dT%H:%M:%SZ"
        doc = canonical({"schema": SCHEMA, "hotel": hotel, "from_measurements": [OLD_M], "from_report_id": RID,
                         "to_measurement": to, "chip_ids": [CHIP], "release": 1,
                         "not_before": (now - timedelta(hours=1)).strftime(fmt),
                         "not_after": (now + timedelta(hours=1)).strftime(fmt)})
        d, s = self.root / "approval.json", self.root / "approval.sig"
        d.write_bytes(doc)
        s.write_bytes(Ed25519PrivateKey.from_private_bytes(SEED).sign(doc))
        return d, s

    def run(self, *args, **env):
        e = {**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}", "ROOM_DESTDIR": str(self.root),
             "TMPDIR": str(self.tmpdir), "FAKE_ATTEST": str(self.attest), **{k: str(v) for k, v in env.items()}}
        return subprocess.run([BASH, str(SCRIPT), *args], capture_output=True, text=True, env=e, timeout=60)

    def check(self, **env):
        return self.run("check", str(self.old_env), str(self.new_env), str(self.new_img), str(self.approval), str(self.sig), **env)

    def refused(self, line: str, **env):
        before = listing(self.root)
        r = self.check(**env)
        assert r.returncode == 1, r.stdout + r.stderr
        assert line in r.stderr and r.stderr.count("\n") == 1, r.stderr
        assert listing(self.root) == before
        assert list(self.tmpdir.iterdir()) == []   # its own temp folder is gone too


@pytest.fixture
def h(tmp_path):
    return Host(tmp_path)


def test_check_passes_and_prints_the_plan(h):
    before = listing(h.root)
    r = h.check()
    assert r.returncode == 0, r.stderr
    for want in ("hotel", str(h.old_img), str(h.new_img), OLD_M, NEW_M, "hotel-h", str(h.sdir / "handover-h"),
                 "tap-h", "10.215.0.5", "10.215.0.6", str(h.sdir / "handover-blob")):
        assert want in r.stdout, want
    assert listing(h.root) == before and list(h.tmpdir.iterdir()) == []


def test_1_not_root_and_missing_tool(h):
    h.refused("must run as root", FAKE_UID=1000)
    (h.bin / "cryptsetup").unlink()
    # a PATH with only the fakes and the shell's own tools: cryptsetup is gone
    bare = h.root.parent / "bare"
    bare.mkdir()
    for n in ("id", "systemctl", "ip", "curl"):
        (bare / n).symlink_to(h.bin / n)
    for n in ("python3", "flock", "bash", "env", "dirname", "readlink", "tr", "cat", "mktemp", "rm", "date", "sed", "awk", "cut", "stat"):
        (bare / n).symlink_to(shutil.which(n))
    r = subprocess.run([BASH, str(SCRIPT), "check", str(h.old_env), str(h.new_env), str(h.new_img), str(h.approval), str(h.sig)],
                       capture_output=True, text=True, env={"PATH": str(bare), "ROOM_DESTDIR": str(h.root), "TMPDIR": str(h.tmpdir)})
    assert r.returncode == 1 and "needed tool missing: cryptsetup" in r.stderr


def test_2_locked_hotel(h):
    (h.root / "etc" / "cathedral" / "restart-lock-hotel.env").write_text("")
    h.refused("key handover is not built for a locked hotel yet")


@pytest.mark.parametrize("which", ["old", "new"])
def test_3_switch_not_1(h, which):
    f = h.old_env if which == "old" else h.new_env
    f.write_text(f.read_text().replace("SEALED_ROOM_KEY_HANDOVER=1", "SEALED_ROOM_KEY_HANDOVER=0"))
    h.refused(f"SEALED_ROOM_KEY_HANDOVER is not 1 in the {'installed' if which == 'old' else 'new'} sealed.env")


def test_4_unit_not_active(h):
    h.refused("is not active", FAKE_UNIT_DOWN=1)


def test_4_no_booted_image(h):
    (h.sdir / "run" / "booted-image").unlink()
    h.refused("run/booted-image is missing")


def test_4_staged_dir_missing_no_measurement_or_same(h):
    shutil.rmtree(h.new_img)
    h.refused("staged image dir is missing")
    h.new_img.mkdir()
    h.refused("staged image has no expected-measurement")
    h.new_img = h.old_img
    h.refused("same directory as the booted image")


def test_5_no_data_volume(h):
    (h.sdir / "data.raw").unlink()
    h.refused("no data volume")


@pytest.mark.parametrize("name,make", [
    ("data-on-new-build", lambda d: (d / "data-on-new-build").write_text("handover")),
    ("blob file", lambda d: (d / "handover-blob").write_text("x")),
    ("H folder", lambda d: (d / "handover-h").mkdir()),
])
def test_6_leftovers_are_named_and_kept(h, name, make):
    make(h.sdir)
    key = {"data-on-new-build": "data-on-new-build exists", "blob file": "blob file", "H folder": "H folder"}[name]
    h.refused(key)


def test_7_bad_signature_wrong_hotel_and_wrong_new_measurement(h):
    h.sig.write_bytes(bytes(64))
    h.refused("the approval does not verify offline: approval_invalid")
    h.approval, h.sig = h.sign(hotel="other")
    h.refused("the approval does not verify offline: hotel_mismatch")
    h.approval, h.sig = h.sign(to="e5" * 48)
    h.refused("the approval does not verify offline: measurement_unapproved")


def test_7_facts_that_cannot_be_read_are_named(h):
    h.old_env.write_text(h.old_env.read_text().replace(h.pub, ""))
    h.refused("pinned approval key cannot be read")


def test_7_old_guest_does_not_answer(h):
    h.refused("did not answer /room/attestation", FAKE_CURL_FAIL=1)


def test_8_missing_h_value(h):
    h.new_env.write_text(h.new_env.read_text().replace("SEALED_HANDOVER_TAP=tap-h\n", ""))
    h.refused("SEALED_HANDOVER_TAP is missing in the new sealed.env")


def test_8_name_over_59_bytes(h):
    long = "a" * 58
    for f in (h.old_env, h.new_env):
        f.write_text(f.read_text().replace("SEALED_NAME=hotel", f"SEALED_NAME={long}"))
    h.approval, h.sig = h.sign(hotel=long)
    h.refused("over 59 bytes")


@pytest.mark.parametrize("var,val,line", [
    ("SEALED_HANDOVER_TAP", "tap-a", "is the hotel's own tap"),
    ("SEALED_HANDOVER_HOST_IP", "10.215.0.1", "own host IP"),
    ("SEALED_HANDOVER_GUEST_IP", "10.215.0.2", "own guest IP"),
    ("SEALED_HANDOVER_GUEST_MAC", "52:54:00:5e:a1:ed", "own MAC"),
])
def test_8_value_equals_the_hotels_own(h, var, val, line):
    text = "".join(f"{var}={val}\n" if ln.startswith(var + "=") else ln + "\n" for ln in h.new_env.read_text().splitlines())
    h.new_env.write_text(text)
    h.refused(line)


def test_8_tap_already_exists(h):
    h.refused("a link named tap-h already exists", FAKE_LINKS="tap-h")


def test_8_clash_with_another_unit_is_refused_by_host_net_clash(h):
    other = h.write_env("other.env", SEALED_NAME="other", SEALED_TAP="tap-h", SEALED_HOST_IP="10.215.0.9", SEALED_GUEST_IP="10.215.0.10")
    (h.root / "etc" / "systemd" / "system" / "room-sealed-other.service").write_text(f"[Service]\nExecStart=/x/launch-guest.sh {other}\n")
    h.refused("H's link clashes with another guest or link")


def test_attached_reads_a_fake_proc(h, tmp_path):
    proc = tmp_path / "proc"
    data = (h.sdir / "data.raw")
    (proc / "1234" / "fd").mkdir(parents=True)
    (proc / "1234" / "fd" / "7").symlink_to(data)
    (proc / "1234" / "comm").write_text("qemu-system-x86\n")
    (proc / "55" / "fd").mkdir(parents=True)
    (proc / "55" / "fd" / "0").symlink_to("/dev/null")
    (proc / "55" / "comm").write_text("bash\n")
    lock = h.sdir / "data.raw.lock"
    lock.write_text("")
    (proc / "locks").write_text(f"1: FLOCK  ADVISORY  WRITE 1234 00:2a:{lock.stat().st_ino} 0 EOF\n")
    r = h.run("attached", str(h.old_env), HANDOVER_PROC=proc)
    assert r.returncode == 0, r.stderr
    assert "held by: pid 1234 qemu-system-x86" in r.stdout and "pid 55" not in r.stdout
    assert "processes with data.raw open: 1" in r.stdout and "flock file: HELD" in r.stdout
    (proc / "locks").write_text("")
    r = h.run("attached", str(h.old_env), HANDOVER_PROC=proc)
    assert r.returncode == 0 and "flock file: free" in r.stdout
    r = h.run("attached", str(h.old_env), HANDOVER_PROC=tmp_path / "nope")
    assert r.returncode == 1
