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
import signal
import subprocess
import sys
import time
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
    "curl": ('#!/bin/bash\nwhile [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; url=$1; shift; done\n'
             'case "$url" in *10.215.0.6*) [ -z "${FAKE_CURL_FAIL_H:-}" ] || exit 22; cp "$FAKE_ATTEST_H" "$out"; exit 0;; esac\n'
             '[ -z "${FAKE_CURL_FAIL:-}" ] || exit 22\ncp "$FAKE_ATTEST" "$out"\n'),
}


# H's fake launch: records what it was given, then lives until killed (bash, so its command line names the env).
LAUNCH = """#!/bin/bash
( source "$1"; echo "miner=${SEALED_MINER:-unset} mode=${SEALED_HANDOVER_MODE:-} dir=$SEALED_DIR" ) >> "$FAKE_LAUNCHLOG"
readlink "$(dirname "$1")/images/current" >> "$FAKE_LAUNCHLOG"
stat -c '%a' "$(dirname "$1")" "$1" >> "$FAKE_LAUNCHLOG"
echo $$ > "$FAKE_LAUNCHLOG.pid"
( source "$1"; echo "mem=$SEALED_MEM_GIB scratch=$SEALED_SCRATCH_GIB" ) > "$FAKE_LAUNCHLOG.mem"
( flock -n "$FAKE_LOCKFILE" true && echo free || echo held ) > "$FAKE_LAUNCHLOG.lock"
[ ! -e /proc/self/fd/9 ] && echo closed > "$FAKE_LAUNCHLOG.fd9"
if [ -n "${FAKE_NOISE:-}" ]; then
  for i in $(seq 25); do echo "launch line $i"; done
  for i in $(seq 8); do echo "serial line $i" >> "$(dirname "$1")/run/serial.log"; done
fi
trap 'exit 0' TERM
while :; do sleep 0.1; done
"""
NET = """#!/bin/bash
[ "$1" = clash ] && exit 0
echo "$1 $(basename "$(dirname "$2")")" >> "$FAKE_NETLOG"
"""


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
        self.attest = self.write_report("attest.json", OLD_M)
        self.attest_h = self.write_report("attest-h.json", NEW_M)
        self.logs = tmp / "logs"          # outside the compared tree
        self.logs.mkdir()
        self.lockdir = tmp / "lock"       # the host lock, outside the compared tree
        self.lockfile = self.lockdir / "cathedral-snp-host.lock"
        self.meminfo = self.write_meminfo(64)
        self.pub = Ed25519PrivateKey.from_private_bytes(SEED).public_key().public_bytes_raw().hex()
        self.old_env = self.write_env("old.env", SEALED_NAME="hotel", SEALED_DIR=self.sdir, SEALED_DATA_GIB=1,
                                      SEALED_ROOM_KEY_HANDOVER=1, SEALED_ROOM_KEY_HANDOVER_APPROVAL_PUBKEY=self.pub,
                                      SEALED_TAP="tap-a", SEALED_HOST_IP="10.215.0.1", SEALED_GUEST_IP="10.215.0.2",
                                      SEALED_GUEST_MAC="52:54:00:5e:a1:ed")
        self.new_env = self.write_env("new.env", SEALED_NAME="hotel", SEALED_DIR=self.sdir, SEALED_ROOM_KEY_HANDOVER=1,
                                      SEALED_ROOM_KEY_HANDOVER_APPROVAL_PUBKEY=self.pub, SEALED_HANDOVER_TAP="tap-h", SEALED_HANDOVER_HOST_IP="10.215.0.5",
                                      SEALED_HANDOVER_GUEST_IP="10.215.0.6", SEALED_HANDOVER_GUEST_MAC="52:54:00:5e:a1:ee")
        self.approval, self.sig = self.sign()
        self.fake_launch = tmp / "fake-launch.sh"
        self.fake_launch.write_text(LAUNCH)
        self.fake_net = tmp / "fake-host-net.sh"
        self.fake_net.write_text(NET)
        for f in (self.fake_launch, self.fake_net):
            f.chmod(0o755)
        (self.root / "etc" / "cathedral").mkdir(parents=True)
        (self.root / "etc" / "systemd" / "system").mkdir(parents=True)

    def write_report(self, name: str, measurement: str) -> Path:
        report = bytearray(0x4A0)
        report[0x90:0xC0] = bytes.fromhex(measurement)
        report[0x140:0x160] = bytes.fromhex(RID)
        report[0x1A0:0x1E0] = bytes.fromhex(CHIP)
        f = self.root / name
        f.write_text(json.dumps({"report_b64": base64.b64encode(bytes(report)).decode()}))
        return f

    def write_meminfo(self, gib) -> Path:
        f = self.logs.parent / "meminfo" if hasattr(self, "logs") else None
        f.write_text("MemTotal:       99999999 kB\n" + ("MemAvailable:   %d kB\n" % int(gib * 1024 * 1024) if gib is not None else "MemFree: 1 kB\n"))
        return f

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
             "TMPDIR": str(self.tmpdir), "FAKE_ATTEST": str(self.attest), "FAKE_ATTEST_H": str(self.attest_h),
             "FAKE_NETLOG": str(self.logs / "net.log"), "FAKE_LAUNCHLOG": str(self.logs / "launch.log"),
             "HANDOVER_H_STEPS": "3", "HANDOVER_H_STEP": "0.2", "HANDOVER_MEMINFO": str(self.meminfo),
             "CATHEDRAL_SNP_LOCK_DIR": str(self.lockdir), "CATHEDRAL_SNP_LOCK_WAIT": "1", "FAKE_LOCKFILE": str(self.lockfile),
             **{k: str(v) for k, v in env.items()}}
        return subprocess.run([BASH, str(SCRIPT), *args], capture_output=True, text=True, env=e, timeout=60)

    def check(self, **env):
        return self.run("check", str(self.old_env), str(self.new_env), str(self.new_img), str(self.approval), str(self.sig), **env)

    def htest(self, **env):
        return self.run("h-test", str(self.old_env), str(self.new_env), str(self.new_img), str(self.approval), str(self.sig),
                        HANDOVER_LAUNCH_GUEST=self.fake_launch, HANDOVER_HOST_NET=self.fake_net, **env)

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


# ---- the repairs to check

def test_pinned_key_in_the_new_env_must_be_the_same(h):
    h.new_env.write_text(h.new_env.read_text().replace(h.pub, "ab" * 32))
    h.refused("the new build pins another approval key: H would refuse this approval")


def test_live_measurement_must_equal_the_booted_images(h):
    (h.old_img / "expected-measurement").write_text("f6" * 48 + "\n")
    before = listing(h.root)
    r = h.check()
    assert r.returncode == 1 and OLD_M in r.stderr and "f6" * 48 in r.stderr and r.stderr.count("\n") == 1, r.stderr
    assert listing(h.root) == before


def test_checker_that_cannot_start_says_so(h):
    (h.bin / "python3").write_text('#!/bin/bash\n[ "$1" = -c ] && [ "$2" = "import cryptography" ] && exit 1\nexec %s "$@"\n' % sys.executable)
    (h.bin / "python3").chmod(0o755)
    h.refused("the approval checker cannot start: the python module cryptography is missing")


def test_the_hotels_own_venv_python_is_used_when_it_can_import(h):
    (h.bin / "python3").write_text('#!/bin/bash\n[ "$1" = -c ] && [ "$2" = "import cryptography" ] && exit 1\nexec %s "$@"\n' % sys.executable)
    (h.bin / "python3").chmod(0o755)
    venv = h.sdir / "venv" / "bin"
    venv.mkdir(parents=True)
    (venv / "python").symlink_to(sys.executable)
    r = h.check()
    assert r.returncode == 0, r.stderr


def test_plan_says_the_snp_slot_is_not_checked(h):
    assert "SNP slot: not checked; a full host makes H's start fail before the old guest is asked anything" in " ".join(h.check().stdout.split())


# ---- H's env, launch and net

@pytest.mark.parametrize("miner", ["0", "1"])
def test_h_keeps_the_hotels_own_miner_value_and_the_env_is_a_flat_file(h, miner):
    h.new_env.write_text(h.new_env.read_text() + f"SEALED_MINER={miner}\n")
    if miner == "1":   # a miner hotel's H is pinned (guest_endpoint): its attestation names the pin and this curl can pin
        for f in (h.attest, h.attest_h):
            f.write_text(json.dumps({**json.loads(f.read_text()), "binding": {"tls_spki_sha256": "ab" * 32}}))
        shutil.copy(h.bin / "curl", h.bin / "curl-fake")
        (h.bin / "curl").write_text('#!/bin/bash\n[ "$1" != --help ] || { echo "  --pinnedpubkey <hashes>"; exit 0; }\nexec "$(dirname "$0")/curl-fake" "$@"\n')
    r = h.htest()
    assert r.returncode == 0, r.stderr
    launch = (h.logs / "launch.log").read_text()
    assert f"miner={miner} mode=successor dir={h.sdir / 'handover-h'}" in launch


NETFAKES = {
    "iptables": '#!/bin/bash\necho "iptables $*" >> "$FAKE_IPLOG"\n[ "$1" = -N ] && exit 1\nexit 0\n',
    "ip": '#!/bin/bash\necho "ip $*" >> "$FAKE_IPLOG"\nexit 0\n',
    "sysctl": "#!/bin/bash\nexit 0\n",
}


@pytest.mark.parametrize("miner", ["0", "1"])
def test_host_net_in_successor_mode_opens_the_link_only(h, tmp_path, miner):
    nb = tmp_path / "netbin"
    nb.mkdir()
    for n, t in NETFAKES.items():
        (nb / n).write_text(t)
        (nb / n).chmod(0o755)
    env = h.write_env("hnet.env", SEALED_NAME="hotel-h", SEALED_TAP="tap-h", SEALED_HOST_IP="10.215.0.5",
                      SEALED_GUEST_IP="10.215.0.6", SEALED_GUEST_MAC="52:54:00:5e:a1:ee", SEALED_MINER=miner,
                      SEALED_MINER_PUBLIC_PORT=9443, SEALED_GUEST_INGRESS=1, SEALED_ROOM_IMAGE_CACHE=1,
                      SEALED_HANDOVER_MODE="successor")
    e = {**os.environ, "PATH": f"{nb}:{os.environ['PATH']}", "FAKE_IPLOG": str(h.logs / "ip.log"),
         "ROOM_DESTDIR": str(h.root), "SEALED_IPV6_CONF_DIR": str(tmp_path / "no-v6")}
    for action in ("up", "down"):
        r = subprocess.run([BASH, str(KIT / "sealed" / "host-net.sh"), action, str(env)], capture_output=True, text=True, env=e, timeout=30)
        assert r.returncode == 0, r.stderr
    log = (h.logs / "ip.log").read_text()
    assert "MASQUERADE" in log and "tap-h" in log                    # the link itself is there
    for bad in ("DNAT", "9443", "8443", "5101", "5102", "10.215.255.254", "--dport 443"):
        assert bad not in log, bad
    assert not (h.root / "run" / "lock" / "sealed-hotel-dnat.lock").exists()   # no DNAT lock taken


# ---- h-test

def files_only(root: Path) -> list[tuple[str, int, int]]:
    return sorted((str(p.relative_to(root)), p.lstat().st_size, p.lstat().st_mtime_ns) for p in root.rglob("*") if not p.is_dir())


def test_h_test_on_a_good_fake_leaves_the_hotel_as_it_was(h):
    before, names = files_only(h.root), sorted(str(p.relative_to(h.root)) for p in h.root.rglob("*"))
    r = h.htest()
    assert r.returncode == 0, r.stderr
    assert f"H measurement: {NEW_M}" in r.stdout and "H mode front answered" in r.stdout
    launch = (h.logs / "launch.log").read_text().splitlines()
    assert launch[1] == str(h.new_img)                               # images/current is the staged image
    assert launch[2:4] == ["700", "600"]                             # folder 0700, env 0600
    assert (h.logs / "net.log").read_text().split() == ["up", "handover-h", "down", "handover-h"]
    pid = int((h.logs / "launch.log.pid").read_text())
    assert not Path(f"/proc/{pid}").exists() or Path(f"/proc/{pid}/cmdline").read_bytes() == b""
    assert not (h.sdir / "handover-h").exists()
    assert files_only(h.root) == before and list(h.tmpdir.iterdir()) == []
    assert sorted(str(p.relative_to(h.root)) for p in h.root.rglob("*")) == names   # the same tree; only a dir's mtime moved


def test_h_never_answers_is_stopped_and_cleaned(h):
    before = files_only(h.root)
    r = h.htest(FAKE_CURL_FAIL_H=1)
    assert r.returncode == 1 and "H did not answer" in r.stderr, r.stderr
    assert (h.logs / "net.log").read_text().split() == ["up", "handover-h", "down", "handover-h"]
    assert not (h.sdir / "handover-h").exists() and files_only(h.root) == before and list(h.tmpdir.iterdir()) == []


def test_h_measurement_differs_is_stopped_and_cleaned(h):
    h.attest_h = h.write_report("attest-h.json", "e5" * 48)
    before = files_only(h.root)
    r = h.htest()
    assert r.returncode == 1 and "H's measurement" in r.stderr and NEW_M in r.stderr, r.stderr
    assert (h.logs / "net.log").read_text().split() == ["up", "handover-h", "down", "handover-h"]
    assert not (h.sdir / "handover-h").exists() and files_only(h.root) == before


def test_h_stop_twice_is_safe_and_stops_only_its_own_pid(h, tmp_path):
    # Source the script's functions in a shell: start a fake H, stop it twice, and check an unrelated process lives.
    other = subprocess.Popen(["sleep", "30"])
    try:
        script = f"""
        set -e
        source <(sed -n '/^# report_measurement/,/^cmd_h_test/p' {SCRIPT} | sed '$d')
        PROC=/proc; H_NAME=hotel-h; H_DIR={tmp_path}/handover-h; H_NET=0; H_MADE=1; HOST_NET=/bin/true
        mkdir "$H_DIR"; echo x > "$H_DIR/sealed.env"
        bash -c 'while :; do sleep 0.1; done' "$H_DIR/sealed.env" & H_PID=$!
        H_START=$(h_starttime "$H_PID")
        sleep 0.3
        h_stop; h_stop
        [ ! -e "$H_DIR" ]
        """
        r = subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stderr
        assert other.poll() is None
    finally:
        other.kill()
        other.wait()


def test_h_launch_that_execs_late_is_still_ours(h, tmp_path):
    # The fork has the script's own command line until it execs: the identity is the start time, which exec does not change.
    slow = tmp_path / "slow-launch.sh"
    slow.write_text(f'#!/bin/bash\nif [ -z "${{SLOW_DONE:-}}" ]; then sleep 0.5; SLOW_DONE=1 exec "$0" "$@"; fi\nexec {h.fake_launch} "$@"\n')
    slow.chmod(0o755)
    h.fake_launch = slow
    r = h.htest(HANDOVER_H_STEPS="10")
    assert r.returncode == 0, r.stderr
    assert (h.logs / "net.log").read_text().split() == ["up", "handover-h", "down", "handover-h"]
    assert not (h.sdir / "handover-h").exists() and list(h.tmpdir.iterdir()) == []


def test_h_pid_with_another_start_time_is_not_ours_and_is_never_signalled(tmp_path):
    other = subprocess.Popen(["sleep", "30"])
    try:
        script = f"""
        set -e
        source <(sed -n '/^# report_measurement/,/^cmd_h_test/p' {SCRIPT} | sed '$d')
        PROC=/proc; H_NAME=hotel-h; H_DIR={tmp_path}/handover-h; H_NET=0; H_MADE=1; HOST_NET=/bin/true
        mkdir "$H_DIR"
        H_PID={other.pid}; H_START=$(( $(h_starttime "$H_PID") + 1 ))
        ! h_is_ours "$H_PID"
        h_stop
        [ ! -e "$H_DIR" ]
        """
        r = subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stderr
        assert other.poll() is None
    finally:
        other.kill()
        other.wait()


# ---- task 51: H's memory, the MemAvailable refusal, the host lock, failure evidence

def lock_is_free(h) -> bool:
    return not h.lockfile.exists() or subprocess.run(["flock", "-n", str(h.lockfile), "true"]).returncode == 0


def test_h_memory_default_is_4_and_scratch_is_2(h):
    r = h.htest()
    assert r.returncode == 0, r.stderr
    assert (h.logs / "launch.log.mem").read_text().strip() == "mem=4 scratch=2"
    assert "H memory, scratch: 4 GiB, 2 GiB" in " ".join(h.check().stdout.split())


@pytest.mark.parametrize("val", ["2", "16"])
def test_h_memory_bounds_inside(h, val):
    h.new_env.write_text(h.new_env.read_text() + f"SEALED_HANDOVER_MEM_GIB={val}\nSEALED_MEM_GIB=64\nSEALED_SCRATCH_GIB=900\n")
    r = h.htest()
    assert r.returncode == 0, r.stderr
    assert (h.logs / "launch.log.mem").read_text().strip() == f"mem={val} scratch=2"   # not the hotel's own 64 and 900


@pytest.mark.parametrize("val", ["1", "17", "0", "08", "abc", "4.5", "-3"])
def test_h_memory_bounds_outside(h, val):
    h.new_env.write_text(h.new_env.read_text() + f"SEALED_HANDOVER_MEM_GIB={val}\n")
    h.refused("SEALED_HANDOVER_MEM_GIB in the new sealed.env must be an integer from 2 to 16")


def test_memavailable_below_h_plus_4_is_refused_with_both_numbers(h):
    h.meminfo = h.write_meminfo(7)
    h.refused("MemAvailable 7 GiB, needed 8 GiB (H 4 GiB + 4 GiB")


def test_memavailable_exactly_enough_passes_and_unreadable_is_a_refusal(h):
    h.meminfo = h.write_meminfo(8)
    assert h.check().returncode == 0
    h.meminfo = h.write_meminfo(None)
    h.refused("cannot read MemAvailable")
    h.meminfo = h.logs / "no-such-meminfo"
    h.refused("cannot read MemAvailable")


def test_check_and_attached_take_no_lock(h):
    assert h.check().returncode == 0
    assert not h.lockdir.exists()
    r = h.run("attached", str(h.old_env), HANDOVER_PROC=str(h.logs / "no-proc"))
    assert not h.lockdir.exists() and "cannot read" in r.stderr


def test_h_test_holds_the_lock_while_h_runs_and_releases_it_on_success(h):
    r = h.htest()
    assert r.returncode == 0, r.stderr
    assert (h.logs / "launch.log.lock").read_text().strip() == "held"      # during H's life
    assert (h.logs / "launch.log.fd9").exists()                            # H's launch does not inherit fd 9
    assert lock_is_free(h) and not (h.lockdir / "cathedral-snp-host.owner").exists()


def test_h_test_refuses_when_the_lock_is_held_and_starts_nothing(h):
    h.lockdir.mkdir()
    holder = subprocess.Popen(["flock", str(h.lockfile), "sleep", "20"])
    try:
        for _ in range(50):
            if h.lockfile.exists():
                break
            time.sleep(0.1)
        time.sleep(0.3)
        r = h.htest()
        assert r.returncode == 1 and "custom_guest_lifecycle_busy" in r.stderr and "nothing was started" in r.stderr, r.stderr
        assert not (h.logs / "net.log").exists() and not (h.sdir / "handover-h").exists()
    finally:
        holder.kill()
        holder.wait()


def test_lock_is_released_after_a_failed_start(h):
    r = h.htest(FAKE_CURL_FAIL_H=1)
    assert r.returncode == 1 and "H did not answer" in r.stderr
    assert lock_is_free(h) and not (h.lockdir / "cathedral-snp-host.owner").exists()


def test_ctrl_c_during_the_wait_stops_h_downs_the_link_removes_the_folder_and_frees_the_lock(h):
    cmd = [BASH, str(SCRIPT), "h-test", str(h.old_env), str(h.new_env), str(h.new_img), str(h.approval), str(h.sig)]
    e = {**os.environ, "PATH": f"{h.bin}:{os.environ['PATH']}", "ROOM_DESTDIR": str(h.root), "TMPDIR": str(h.tmpdir),
         "FAKE_ATTEST": str(h.attest), "FAKE_ATTEST_H": str(h.attest_h), "FAKE_NETLOG": str(h.logs / "net.log"),
         "FAKE_LAUNCHLOG": str(h.logs / "launch.log"), "FAKE_CURL_FAIL_H": "1", "HANDOVER_H_STEPS": "200", "HANDOVER_H_STEP": "0.2",
         "HANDOVER_MEMINFO": str(h.meminfo), "CATHEDRAL_SNP_LOCK_DIR": str(h.lockdir), "FAKE_LOCKFILE": str(h.lockfile),
         "HANDOVER_LAUNCH_GUEST": str(h.fake_launch), "HANDOVER_HOST_NET": str(h.fake_net)}
    p = subprocess.Popen(cmd, env=e, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        pidfile = h.logs / "launch.log.pid"
        for _ in range(900):  # up to 90 s: a loaded runner is slow to reach the step
            if pidfile.exists() and (h.logs / "launch.log.fd9").exists():
                break
            time.sleep(0.1)
        time.sleep(0.5)
        p.send_signal(signal.SIGINT)
        out, err = p.communicate(timeout=30)
    finally:
        if p.poll() is None:
            p.kill()
    assert p.returncode == 130, (p.returncode, err)
    assert (h.logs / "net.log").read_text().split() == ["up", "handover-h", "down", "handover-h"]
    assert not (h.sdir / "handover-h").exists()
    pid = int(pidfile.read_text())
    assert not Path(f"/proc/{pid}").exists() or Path(f"/proc/{pid}/cmdline").read_bytes() == b""
    assert lock_is_free(h) and not (h.lockdir / "cathedral-snp-host.owner").exists() and list(h.tmpdir.iterdir()) == []


def test_failure_evidence_is_printed_before_the_folder_is_removed(h):
    r = h.htest(FAKE_CURL_FAIL_H=1, FAKE_NOISE=1, HANDOVER_H_STEPS=15)
    assert r.returncode == 1, r.stderr
    err = r.stderr
    assert "launch line 25" in err and "launch line 6" in err and "launch line 5\n" not in err   # the last 20 only
    assert "serial line 8" in err and "serial line 4" in err and "serial line 3" not in err         # the last 5 only
    assert err.index("serial line 8") < err.index("H did not answer")                              # evidence first, then the refusal
    last = err.strip().splitlines()[-1]
    assert "launch.log" not in last and str(h.sdir / "handover-h") not in last                      # no pointer to a file that is gone
    assert not (h.sdir / "handover-h").exists()
