"""Key handover successor piece 5: H mode in the guest (guest-boot.sh and install.sh), flag off.

guest-boot.sh runs whole against a temporary root and fake binaries (cryptsetup, sealed-data.sh, the installer):
- flag off: the mode file is never read, and the boot is today's boot (the same script text as before the change,
  proved by a hash of the text with the new lines taken out, and by the same calls and files);
- flag on, no file or any value but `successor`: the normal boot;
- flag on, `successor`: no data volume call, nothing opened, formatted or tamper-stopped (with or without a disk),
  status handover_successor, and the installer gets the H mode mark.
install.sh runs on the fake host of the installer behaviour tests:
- flag off: every unit and room.env equal today's bytes (the golden file);
- H mode: only the receipts unit, with the mark; no room daemon, API, health, reaper, image cleanup, egress, Caddy.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_room_kit_installer_behaviour import BASH, FakeHost, KIT  # noqa: E402

SEALED = KIT / "sealed"
TEXT = (SEALED / "guest-boot.sh").read_text(encoding="utf-8")
# sha256 of guest-boot.sh as it was before piece 5 (commit 1248fc7)
GUEST_BOOT_BEFORE_SHA256 = "9ad3e2b153ded52d3ae2b0b65209999ddf07e3b0d98302543256a149526dab14"
MODE_FILE = "/sys/firmware/qemu_fw_cfg/by_name/opt/cathedral/handover-mode/raw"
PUBKEY = "ab" * 32
TCB = "genoa:bl=12,tee=0,snp=30,ucode=88"
ON = {"ROOM_KEY_HANDOVER": "1", "ROOM_KEY_HANDOVER_APPROVAL_PUBKEY": PUBKEY, "ROOM_KEY_HANDOVER_MIN_TCB": TCB}
GOLDEN = Path(__file__).resolve().parent / "golden"

needs_bash = pytest.mark.skipif(BASH is None, reason="needs bash 4+")


def _before_text() -> str:
    """guest-boot.sh with the piece 5 lines taken out: today's script."""
    a = TEXT.index("# Handover mode (key handover successor")
    b = TEXT.index("DEV=/dev/disk/by-id/virtio-sealed-scratch")
    text = TEXT[:a] + TEXT[b:]
    c = text.index('if [ "$H_MODE" = 1 ]; then\n  # H mode: the data volume')
    d = text.index("elif grep -q '^ROOM_WORKSPACES_SOURCE=/'")
    text = text[:c] + text[d + 2:]
    e = text.index("# H mode: the mark install.sh")
    f = text.index("/opt/room-kit/install.sh /opt/room-kit/room.env\n")
    return text[:e] + text[f:]


def test_taking_the_new_lines_out_gives_exactly_todays_script() -> None:
    assert hashlib.sha256(_before_text().encode()).hexdigest() == GUEST_BOOT_BEFORE_SHA256


def test_the_mode_is_one_constant_and_read_only_behind_the_flag() -> None:
    assert TEXT.count("HANDOVER_MODE_SUCCESSOR=successor") == 1 and TEXT.count(MODE_FILE) == 1
    cond = TEXT[TEXT.index("if grep -qx 'ROOM_KEY_HANDOVER=1'"):TEXT.index("  H_MODE=1\n")]
    assert cond.index("ROOM_KEY_HANDOVER=1") < cond.index('"$HANDOVER_MODE_FILE"') and "&&" in cond  # the flag decides first
    assert TEXT.count("HANDOVER_MODE_FILE") == 3  # defined once, tested once, read once


# ---------------------------------------------------------------- guest-boot.sh, whole, on a fake root

def _fake(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"#!{BASH}\n" + body)
    path.chmod(0o755)


def _boot(tmp_path: Path, name: str, script: str, room_env: str, mode: str | None, *, data_tool: bool = True,
          status: str | None = None) -> tuple[subprocess.CompletedProcess[str], list[str], Path]:
    root = tmp_path / name
    log = root / "calls.log"
    bins = root / "bin"
    root.mkdir()
    log.write_text("")
    for rel, content in (("sys/firmware/qemu_fw_cfg/by_name/opt/cathedral/hotel-name/raw", "testhotel"),
                         ("sys/firmware/qemu_fw_cfg/by_name/opt/cathedral/room-api-key/raw", "ZqTestKey0" * 4),
                         ("run/sealed-link/link.env", "SEALED_LINK_GUEST_IP=10.9.0.2\n"),
                         ("opt/room-kit/room.env", room_env), ("dev/scratch", "")):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(content)
    if mode is not None:
        (root / MODE_FILE.lstrip("/")).parent.mkdir(parents=True, exist_ok=True)
        (root / MODE_FILE.lstrip("/")).write_text(mode)
    if status is not None:
        (root / "run/sealed-data.status").write_text(status)
    # fake binaries: each logs its argv; cat also logs, then does the real thing
    real_cat = shutil.which("cat", path="/usr/bin:/bin")
    _fake(bins / "cat", f'echo "cat $*" >> "{log}"\nexec {real_cat} "$@"\n')
    _fake(bins / "hostname", f'echo "hostname $*" >> "{log}"\n')
    _fake(bins / "sleep", "exit 0\n")
    _fake(bins / "mountpoint", "exit 1\n")
    _fake(bins / "blockdev", 'echo 1073741824\n')
    _fake(bins / "dmsetup", 'echo "capi:authenc(hmac(sha256),xts(aes))-plain64"\n')
    _fake(bins / "cryptsetup", f'echo "cryptsetup $*" >> "{log}"\n[ "$1" = open ] && : > "{root}/dev/mapper-sealed-scratch"\nexit 0\n')
    if data_tool:
        _fake(root / "usr/local/sbin/sealed-data.sh", f'echo "sealed-data.sh" >> "{log}"\nexit 0\n')
    _fake(root / "opt/room-kit/install.sh",
          f'echo "install.sh $* SUCCESSOR=${{ROOM_KEY_HANDOVER_SUCCESSOR-unset}} HOTEL=$ROOM_HOTEL_NAME" >> "{log}"\n')
    body = (script.replace("/sys/firmware/", f"{root}/sys/firmware/").replace("/run/", f"{root}/run/")
            .replace("/opt/room-kit/", f"{root}/opt/room-kit/").replace("/usr/local/sbin/", f"{root}/usr/local/sbin/")
            .replace("/srv/sealed-data", f"{root}/srv/sealed-data")
            .replace("/dev/disk/by-id/virtio-sealed-scratch", f"{root}/dev/scratch")
            .replace("/dev/mapper/sealed-scratch", f"{root}/dev/mapper-sealed-scratch")
            .replace('-b "$DEV"', '-e "$DEV"'))
    sh = root / "guest-boot.sh"
    sh.write_text(body)
    proc = subprocess.run([BASH, str(sh)], capture_output=True, text=True, timeout=60,
                          env={"PATH": f"{bins}:/usr/bin:/bin", "LC_ALL": "C"})
    calls = [ln.replace(str(root), "<ROOT>") for ln in log.read_text().splitlines()]
    return proc, calls, root


WS = "ROOM_WORKSPACES_SOURCE=/srv/sealed-data/workspaces\n"
FLAG = "ROOM_KEY_HANDOVER=1\n"


def _norm(proc: subprocess.CompletedProcess[str], root: Path) -> tuple[int, str]:
    return proc.returncode, proc.stdout.replace(str(root), "<ROOT>")


@needs_bash
@pytest.mark.parametrize("room_env, mode", [
    (WS, "successor"),              # flag off, mode file present with the one value: never read
    (WS, None),                     # flag off, no file
    (WS + FLAG, None),              # flag on, no file
    (WS + FLAG, "normal"),          # flag on, another value
    (WS + FLAG, "Successor"),
    (WS + FLAG, "successor "),
    (WS + FLAG, ""),
    (WS + FLAG, "successor-x"),
])
def test_everything_but_flag_on_with_successor_is_todays_boot(tmp_path, room_env, mode) -> None:
    now = _boot(tmp_path, "now", TEXT, room_env, mode)
    before = _boot(tmp_path, "before", _before_text(), room_env, mode)
    assert now[0].returncode == 0, now[0].stdout + now[0].stderr
    assert _norm(now[0], now[2]) == _norm(before[0], before[2])
    assert [c for c in now[1] if not c.startswith("cat ")] == [c for c in before[1] if not c.startswith("cat ")]
    assert "sealed-data.sh" in now[1] and any(c.startswith("install.sh") and "SUCCESSOR=unset" in c for c in now[1])
    assert not (now[2] / "run/sealed-data.status").exists()  # the fake sealed-data.sh writes none; H mode would
    assert "handover" not in now[0].stdout


@needs_bash
def test_flag_off_never_reads_the_mode_file(tmp_path) -> None:
    proc, calls, root = _boot(tmp_path, "off", TEXT, WS, "successor")
    assert proc.returncode == 0
    assert not any("handover-mode" in c for c in calls), calls
    assert not any(c.startswith("cat ") and "handover" in c for c in calls)


def _hmode(tmp_path, name, room_env=WS + FLAG, **kw):
    return _boot(tmp_path, name, TEXT, room_env, "successor", **kw)


@needs_bash
def test_h_mode_calls_no_data_volume_and_marks_the_installer(tmp_path) -> None:
    proc, calls, root = _hmode(tmp_path, "h")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "sealed-data.sh" not in calls                                             # the data volume step is skipped whole
    assert [c for c in calls if c.startswith("cryptsetup")] == [c for c in calls if c.startswith("cryptsetup open --type plain")]
    assert len([c for c in calls if c.startswith("cryptsetup")]) == 1                # the scratch open only
    assert sum(c.startswith("install.sh") for c in calls) == 1
    assert next(c for c in calls if c.startswith("install.sh")) == "install.sh <ROOT>/opt/room-kit/room.env SUCCESSOR=1 HOTEL=testhotel"
    doc = json.loads((root / "run/sealed-data.status").read_text())
    assert doc["state"] == "handover_successor" and doc["persistent"] is False and doc["key_id"] is None
    assert "handover successor (H mode)" in proc.stdout and "sealed-data.sh failed" not in proc.stdout
    assert (root / "run/room-api-key").exists() is False                              # removed after the install, as before


@needs_bash
def test_h_mode_without_a_data_disk_does_not_fail_and_does_not_format(tmp_path) -> None:
    proc, calls, _ = _hmode(tmp_path, "nodisk", data_tool=False)                      # not even the tool is there
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "sealed-data.sh failed" not in proc.stdout and "No such file" not in proc.stderr
    assert not any(w in " ".join(calls) for w in ("luksFormat", "mkfs", "sealed-data"))


@needs_bash
def test_h_mode_is_not_stopped_by_a_tampered_status_and_the_same_status_stops_the_normal_boot(tmp_path) -> None:
    tampered = json.dumps({"state": "tampered"})
    env = WS + FLAG + "ROOM_DISK_INTEGRITY=data\n"
    proc, calls, root = _hmode(tmp_path, "tamper-h", room_env=env, status=tampered)
    assert proc.returncode == 0 and "ALERT tampered" not in proc.stdout
    assert json.loads((root / "run/sealed-data.status").read_text())["state"] == "handover_successor"
    # control: without H mode the same status stops the boot, so the stop above is live
    ctl, _, _ = _boot(tmp_path, "tamper-n", TEXT, env, None, status=tampered)
    assert ctl.returncode == 1 and "ALERT tampered" in ctl.stdout


@needs_bash
def test_h_mode_with_no_workspaces_setting_is_the_same(tmp_path) -> None:
    proc, calls, root = _hmode(tmp_path, "h-nows", room_env=FLAG)
    assert proc.returncode == 0 and "sealed-data.sh" not in calls
    assert json.loads((root / "run/sealed-data.status").read_text())["state"] == "handover_successor"


# ---------------------------------------------------------------- install.sh on the fake host

needs_host = pytest.mark.skipif(BASH is None or shutil.which("bzip2") is None, reason="needs bash 4+ and bzip2")
H_ENV = {"ROOM_KEY_HANDOVER_SUCCESSOR": "1"}
RECEIPTS = "room-a-receipts.service"


def _units(host: FakeHost) -> dict[str, str]:
    return {f.name: f.read_text() for f in sorted(host.units.glob("*"))}


@needs_host
def test_install_flag_off_is_todays_bytes_even_with_the_mark_in_the_environment(tmp_path) -> None:
    host = FakeHost(tmp_path)
    proc = host.install(str(host.room_env()), env=H_ENV)  # the mark alone, flag off: ignored
    assert proc.returncode == 0, proc.stdout + proc.stderr[-3000:]
    want = json.loads((GOLDEN / "install_flag_off.json").read_text())
    got = {f"unit/{n}": t.replace(str(tmp_path), "<TMP>") for n, t in _units(host).items()}
    got["etc/room.env"] = (host.etc / "room.env").read_text().replace(str(tmp_path), "<TMP>")
    assert got == want
    assert "ROOM_KEY_HANDOVER_SUCCESSOR" not in "".join(got.values())


@needs_host
def test_install_flag_on_without_the_mark_is_the_normal_flag_on_install(tmp_path) -> None:
    host = FakeHost(tmp_path)
    proc = host.install(str(host.room_env(**ON)))
    assert proc.returncode == 0, proc.stdout + proc.stderr[-3000:]
    assert "ROOM_KEY_HANDOVER_SUCCESSOR" not in host.unit(RECEIPTS)
    assert {"room-a.service", "room-a-health.service", "room-a-docker.service", "room-a-egress.service"} <= set(_units(host))


@needs_host
def test_install_h_mode_installs_and_starts_only_the_receipts_front(tmp_path) -> None:
    host = FakeHost(tmp_path)
    proc = host.install(str(host.room_env(**ON)), env=H_ENV)
    assert proc.returncode == 0, proc.stdout + proc.stderr[-3000:]
    assert list(_units(host)) == [RECEIPTS]                                        # no data, docker, API, health, reaper, gc, egress, caddy unit
    unit = host.unit(RECEIPTS)
    assert "Environment=ROOM_KEY_HANDOVER_SUCCESSOR=1\n" in unit and "Environment=ROOM_KEY_HANDOVER=1 " in unit
    assert unit.index("ROOM_KEY_HANDOVER_SUCCESSOR=1") < unit.index("ExecStart=")
    started = [c for c in host.calls("systemctl") if " restart " in c or " start " in c or "--now" in c]
    assert started == [f"systemctl restart {RECEIPTS}"], started
    assert not host.calls("docker") and not host.calls("dockerd") and not host.calls("mkfs") and not host.calls("curl http")
    assert not any("containerd" in c for c in host.calls("systemctl"))
    assert "ROOM_KEY_HANDOVER_SUCCESSOR" not in (host.etc / "room.env").read_text()  # never in room.env (it is measured)
    assert not host.data_img.exists()                                              # no room image store file made
    assert (host.etc / "api.key").exists()                                         # the front's bearer key is still installed


@needs_host
def test_install_h_mode_needs_the_receipts_front(tmp_path) -> None:
    host = FakeHost(tmp_path)
    proc = host.install(str(host.room_env(**ON, ROOM_RECEIPTS="0")), env=H_ENV)
    assert proc.returncode != 0 and "needs ROOM_RECEIPTS=1" in proc.stderr


SUCCESSOR_MODULES = ("handover_prepare.py", "handover_receive.py", "handover_successor.py")


@needs_host
def test_install_h_mode_installs_the_successor_modules_beside_room_receipts_and_they_import(tmp_path) -> None:
    """room_receipts.py imports handover_prepare and handover_receive "installed beside this file". A guest
    without them printed "successor routes NOT serving" and every real handover failed at prepare."""
    host = FakeHost(tmp_path)
    proc = host.install(str(host.room_env(**ON)), env=H_ENV)
    assert proc.returncode == 0, proc.stdout + proc.stderr[-3000:]
    bin_dir = host.root / "opt" / "pool-room" / "bin"
    for name in SUCCESSOR_MODULES:
        f = bin_dir / name
        assert f.is_file(), name
        assert f.stat().st_mode & 0o777 == 0o644, name
        assert f.read_bytes() == (KIT / name).read_bytes(), name
    # The guest's path when room_receipts.py runs: its own folder first, then /opt/pool-room/src (the pinned
    # cathedral package; here the repo checkout stands in for it) and the venv's cryptography (the test python).
    code = ("import sys; sys.path[:0] = [sys.argv[1], sys.argv[2]]; "
            "import handover_prepare, handover_receive; "
            "print(handover_prepare.__file__, handover_receive.__file__)")
    out = subprocess.run([sys.executable, "-c", code, str(bin_dir), str(KIT.parent)], capture_output=True, text=True,
                         check=False, cwd=tmp_path)
    assert out.returncode == 0, out.stderr[-2000:]
    assert str(bin_dir) in out.stdout and str(KIT) not in out.stdout.replace(str(bin_dir), "")


@needs_host
def test_install_flag_off_installs_none_of_the_successor_modules(tmp_path) -> None:
    for env in ({}, H_ENV):
        host = FakeHost(tmp_path / ("h" if env else "n"))
        proc = host.install(str(host.room_env()), env=env)
        assert proc.returncode == 0, proc.stdout + proc.stderr[-3000:]
        for name in SUCCESSOR_MODULES:
            assert not (host.root / "opt" / "pool-room" / "bin" / name).exists(), name
