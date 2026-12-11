"""Key handover 2C-2b task 5b: sealed-data-quiesce.sh close. Fakes on PATH for umount, mountpoint, dmsetup,
cryptsetup, systemctl; the two put-back scripts are replaced by fakes through the QUIESCE_*_SH overrides."""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "room-kit" / "sealed" / "sealed-data-quiesce.sh"
BASH = shutil.which("bash") or "/bin/bash"
STOP = ["room-a-image-gc.timer", "room-a-reaper.timer", "room-a-image-gc.service", "room-a-reaper.service",
        "room-a.service", "room-a-egress.service", "room-a-docker.service"]
SEALED = "/srv/sealed-data"
DATA = "/srv/room-a"
WS = DATA + "/workspaces"
SELF = 4242
LEAK = "/secret/ACME-private/leaked-path"   # every fake prints this on stderr/stdout when it fails or runs

# FAKE_FAIL holds words: umount_ws umount_data dminfo close remove put_sealed put_sealed_nomount put_room put_room_nomount
FAKE_SYSTEMCTL = """#!/bin/sh
echo "systemctl $*" >> "$FAKE_LOG"
[ "$1" = show ] && { echo inactive; exit 0; }
exit 0
"""
FAKE_MOUNTPOINT = """#!/bin/sh
echo "mountpoint $*" >> "$FAKE_LOG"
grep -qxF -- "$2" "$FAKE_MOUNTS"
"""
FAKE_UMOUNT = """#!/bin/sh
echo "umount $*" >> "$FAKE_LOG"
echo "umount: LEAK: busy" >&2
echo "LEAK" 
case "$1" in
  */workspaces) case " $FAKE_FAIL " in *" umount_ws "*) exit 32;; esac;;
  *) case " $FAKE_FAIL " in *" umount_data "*) exit 32;; esac;;
esac
grep -vxF -- "$1" "$FAKE_MOUNTS" > "$FAKE_MOUNTS.new"; mv "$FAKE_MOUNTS.new" "$FAKE_MOUNTS"
exit 0
""".replace("LEAK", LEAK)
FAKE_DMSETUP = """#!/bin/sh
echo "dmsetup $*" >> "$FAKE_LOG"
echo "LEAK" >&2
case "$1" in
  info)
    case "$*" in
      *"-o open sealed-data") case " $FAKE_FAIL " in *" dminfo "*) exit 1;; esac; echo "  $FAKE_OPEN"; exit 0;;
      *) [ "$FAKE_DIF_EXISTS" = 1 ]; exit $?;;
    esac;;
  remove) case " $FAKE_FAIL " in *" remove "*) exit 1;; esac; exit 0;;
esac
exit 0
""".replace("LEAK", LEAK)
FAKE_CRYPTSETUP = """#!/bin/sh
echo "cryptsetup $*" >> "$FAKE_LOG"
echo "LEAK" >&2
case "$1" in close) case " $FAKE_FAIL " in *" close "*) exit 5;; esac;; esac
exit 0
""".replace("LEAK", LEAK)
FAKE_SEALED_SH = """#!/bin/sh
echo "sealed-data.sh${*:+ $*}" >> "$FAKE_LOG"
echo "[sealed-data] LEAK" 
case " $FAKE_FAIL " in *" put_sealed "*) exit 1;; esac
case " $FAKE_FAIL " in *" put_sealed_nomount "*) exit 0;; esac     # exits 0 and leaves the volume unmounted (as it does in "locked")
echo "SEALED" >> "$FAKE_MOUNTS"
exit 0
""".replace("LEAK", LEAK).replace("SEALED", SEALED)
FAKE_ROOM_SH = """#!/bin/sh
echo "room-data.sh $*" >> "$FAKE_LOG"
echo "LEAK" >&2
case " $FAKE_FAIL " in *" put_room "*) exit 1;; esac
case " $FAKE_FAIL " in *" put_room_nomount "*) exit 0;; esac
echo "WS" >> "$FAKE_MOUNTS"
exit 0
""".replace("LEAK", LEAK).replace("WS", WS)

OPEN_STATUS = {"state": "open", "persistent": True, "key_id": "abc123", "detail": "LUKS2 volume mounted"}


class Env:
    def __init__(self, tmp: Path, integrity: bool = False):
        self.tmp = tmp
        bindir = tmp / "bin"
        bindir.mkdir()
        for name, text in (("systemctl", FAKE_SYSTEMCTL), ("mountpoint", FAKE_MOUNTPOINT), ("umount", FAKE_UMOUNT),
                           ("dmsetup", FAKE_DMSETUP), ("cryptsetup", FAKE_CRYPTSETUP),
                           ("sealed-data-fake.sh", FAKE_SEALED_SH), ("room-data-fake.sh", FAKE_ROOM_SH)):
            f = bindir / name
            f.write_text(text)
            f.chmod(f.stat().st_mode | stat.S_IXUSR)
        self.bin = bindir
        self.log = tmp / "calls.log"
        self.log.write_text("")
        self.mounts = tmp / "mounts"
        self.mounts.write_text(f"{SEALED}\n{WS}\n")
        self.proc = tmp / "proc"
        self.proc.mkdir()
        self.status = tmp / "sealed-data.status"
        self.status.write_text(json.dumps(OPEN_STATUS, sort_keys=True) + "\n")
        self.room_env = tmp / "room.env"
        self.room_env.write_text("ROOM_ID=room-a\n")
        self.sealed_env = tmp / "sealed-room.env"
        self.sealed_env.write_text("ROOM_DISK_INTEGRITY=data\n" if integrity else "ROOM_X=1\n")
        self.state = tmp / "units.state"
        self.add_proc(1, 0)
        self.add_proc(SELF, 1)

    def add_proc(self, pid, ppid, cwd="/"):
        d = self.proc / str(pid)
        d.mkdir()
        (d / "stat").write_text(f"{pid} (x) S {ppid} 0 0\n")
        (d / "cwd").symlink_to(cwd)
        (d / "root").symlink_to("/")
        (d / "fd").mkdir()
        (d / "maps").write_text("")

    def run(self, *args: str, fail=(), open_count="0", dif_exists="0", **extra) -> subprocess.CompletedProcess[str]:
        env = {
            **os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}", "FAKE_LOG": str(self.log), "FAKE_MOUNTS": str(self.mounts),
            "FAKE_FAIL": " ".join(fail), "FAKE_OPEN": open_count, "FAKE_DIF_EXISTS": dif_exists,
            "ROOM_ID": "room-a", "ROOM_DATA_DIR": DATA, "QUIESCE_STATE_FILE": str(self.state), "QUIESCE_ROOM_ENV": str(self.room_env),
            "QUIESCE_PROC_DIR": str(self.proc), "QUIESCE_SELF_PID": str(SELF),
            "QUIESCE_SEALED_DATA_SH": str(self.bin / "sealed-data-fake.sh"), "QUIESCE_ROOM_DATA_SH": str(self.bin / "room-data-fake.sh"),
            "SEALED_DATA_STATUS": str(self.status), "SEALED_DATA_ROOM_ENV": str(self.sealed_env), **extra,
        }
        env.pop("SEALED_DATA_MNT", None)
        return subprocess.run([BASH, str(SCRIPT), *args], env=env, capture_output=True, text=True, timeout=30)

    def close(self, **kw):
        return self.run("close", **kw)

    def calls(self) -> list[str]:
        return self.log.read_text().splitlines()

    def non_check_calls(self) -> list[str]:
        return [c for c in self.calls() if not c.startswith("systemctl show ")]

    def doc(self) -> dict:
        return json.loads(self.status.read_text())

    def mounted(self) -> list[str]:
        return self.mounts.read_text().split()


@pytest.fixture
def e(tmp_path):
    return Env(tmp_path)


@pytest.fixture
def ei(tmp_path):
    return Env(tmp_path, integrity=True)


OPEN_BYTES = json.dumps(OPEN_STATUS, sort_keys=True) + "\n"
UMOUNT_WS = f"umount {WS}"
UMOUNT_DATA = f"umount {SEALED}"
INFO = "dmsetup info -c --noheadings -o open sealed-data"
CLOSE = "cryptsetup close sealed-data"
REMOVE = "dmsetup remove sealed-data_dif"
PUT_SEALED = "sealed-data.sh"


def put_room(e: Env) -> str:
    return f"room-data.sh up {e.room_env}"


# ---------------------------------------------------------------- success

def test_success_call_order_integrity_off(e):
    r = e.close()
    assert r.returncode == 0, r.stderr
    calls = e.calls()
    assert [c.split()[-1] for c in calls[:7]] == STOP and all(c.startswith("systemctl show") for c in calls[:7])
    assert calls[7:] == [f"mountpoint -q {WS}", UMOUNT_WS, UMOUNT_DATA, INFO, CLOSE]
    assert e.mounted() == []


def test_success_call_order_integrity_on(ei):
    r = ei.close()
    assert r.returncode == 0, r.stderr
    assert ei.calls()[7:] == [f"mountpoint -q {WS}", UMOUNT_WS, UMOUNT_DATA, INFO, CLOSE, REMOVE]


def test_integrity_layer_already_removed_by_close_is_fine(ei):
    # remove says no such device and the layer is gone: not a failure
    r = ei.close(fail=["remove"], dif_exists="0")
    assert r.returncode == 0, r.stderr
    assert ei.calls()[-2:] == [REMOVE, "dmsetup info sealed-data_dif"]


def test_bind_not_mounted_is_skipped_and_not_put_back(e):
    e.mounts.write_text(f"{SEALED}\n")
    r = e.close(open_count="1")        # a failure after the unmount: only the data volume goes back
    assert r.returncode == 20
    assert [c for c in e.non_check_calls() if c.startswith(("sealed-data.sh", "room-data.sh"))] == [PUT_SEALED]
    assert e.mounted() == [SEALED]


def test_never_starts_or_stops_a_unit(e):
    for kw in ({}, {"fail": ["close"]}, {"fail": ["umount_data"]}, {"fail": ["close", "put_sealed"]}):
        e.log.write_text("")
        e.mounts.write_text(f"{SEALED}\n{WS}\n")
        e.close(**kw)
        for c in e.calls():
            if c.startswith("systemctl"):
                assert c.startswith("systemctl show -p ActiveState --value "), c


def test_status_on_success_integrity_off(e):
    assert e.close().returncode == 0
    doc = e.doc()
    assert set(doc) == {"state", "persistent", "key_id", "detail"}
    assert doc["state"] == "handed_over" and doc["persistent"] is False and doc["key_id"] == "abc123"
    assert doc["detail"]
    assert not (e.tmp / "sealed-data.status.tmp").exists()


def test_status_on_success_integrity_on(ei):
    assert ei.close().returncode == 0
    doc = ei.doc()
    assert doc["state"] == "handed_over" and doc["persistent"] is False and doc["integrity"] == "hmac-sha256"
    assert set(doc) == {"state", "persistent", "key_id", "detail", "integrity"}


def test_status_without_an_old_status_file_has_null_key_id(e):
    e.status.unlink()
    assert e.close().returncode == 0
    assert e.doc()["key_id"] is None and e.doc()["state"] == "handed_over"


# ---------------------------------------------------------------- step 1: not quiet

def test_not_quiet_exits_20_and_touches_nothing(e):
    e.add_proc(100, 1, cwd=SEALED + "/x")
    r = e.close()
    assert r.returncode == 20
    assert "pid 100 holds cwd" in r.stderr
    assert e.non_check_calls() == []
    assert e.status.read_text() == OPEN_BYTES and e.mounted() == [SEALED, WS]


def test_unit_still_active_is_not_quiet(e):
    (e.bin / "systemctl").write_text(FAKE_SYSTEMCTL.replace("echo inactive", "echo active"))
    r = e.close()
    assert r.returncode == 20 and e.non_check_calls() == []


# ---------------------------------------------------------------- failing steps, put back ok (20 / 21)

def test_bind_umount_fails_exit_20_nothing_to_put_back(e):
    r = e.close(fail=["umount_ws"])
    assert r.returncode == 20
    assert e.non_check_calls() == [f"mountpoint -q {WS}", UMOUNT_WS]          # no second try, no data umount
    assert e.status.read_text() == OPEN_BYTES and e.mounted() == [SEALED, WS]


def test_data_umount_fails_exit_20_bind_comes_back(e):
    r = e.close(fail=["umount_data"])
    assert r.returncode == 20
    assert e.non_check_calls()[:4] == [f"mountpoint -q {WS}", UMOUNT_WS, UMOUNT_DATA, put_room(e)]
    assert PUT_SEALED not in e.calls()                       # the data mount never went away
    assert sorted(e.mounted()) == sorted([SEALED, WS])
    assert e.status.read_text() == OPEN_BYTES


@pytest.mark.parametrize("how", ["busy", "dminfo"])
def test_open_count_fails_exit_20_put_back_in_order(e, how):
    r = e.close(open_count="1") if how == "busy" else e.close(fail=["dminfo"])
    assert r.returncode == 20
    calls = e.non_check_calls()
    assert calls[:4] == [f"mountpoint -q {WS}", UMOUNT_WS, UMOUNT_DATA, INFO]
    assert [c for c in calls if c.startswith(("sealed-data.sh", "room-data.sh"))] == [PUT_SEALED, put_room(e)]
    assert CLOSE not in calls
    assert sorted(e.mounted()) == sorted([SEALED, WS])
    assert e.status.read_text() == OPEN_BYTES


@pytest.mark.parametrize("integrity", [False, True])
def test_close_fails_exit_21_put_back_in_order(tmp_path, integrity):
    e = Env(tmp_path, integrity=integrity)
    r = e.close(fail=["close"])
    assert r.returncode == 21
    calls = e.non_check_calls()
    assert calls[:5] == [f"mountpoint -q {WS}", UMOUNT_WS, UMOUNT_DATA, INFO, CLOSE]
    assert REMOVE not in calls                                # nothing after a failed close
    assert [c for c in calls if c.startswith(("sealed-data.sh", "room-data.sh"))] == [PUT_SEALED, put_room(e)]
    assert sorted(e.mounted()) == sorted([SEALED, WS])
    assert e.status.read_text() == OPEN_BYTES


def test_integrity_layer_remove_fails_exit_21(ei):
    r = ei.close(fail=["remove"], dif_exists="1")
    assert r.returncode == 21
    assert [c for c in ei.calls() if c.startswith(("sealed-data.sh", "room-data.sh"))] == [PUT_SEALED, put_room(ei)]
    assert ei.status.read_text() == OPEN_BYTES


def test_status_write_failure_puts_back_and_exits_21(e):
    r = e.close(SEALED_DATA_STATUS=str(e.tmp / "no-such-dir" / "status"))
    assert r.returncode == 21
    assert [c for c in e.calls() if c.startswith(("sealed-data.sh", "room-data.sh"))] == [PUT_SEALED, put_room(e)]
    assert sorted(e.mounted()) == sorted([SEALED, WS])


# ---------------------------------------------------------------- put back fails (22)

BROKEN_VOLUME = "key handover: volume closed and not reopened; run reopen"


@pytest.mark.parametrize("fail", [
    ["put_sealed"],              # sealed-data.sh exits non zero
    ["put_sealed_nomount"],      # sealed-data.sh exits 0 but the volume is not mounted (it does that in locked, broken ...)
])
@pytest.mark.parametrize("first", ["dminfo", "close"])
def test_put_back_of_the_volume_fails_exit_22(e, fail, first):
    r = e.close(fail=[first] + fail)
    assert r.returncode == 22, r.stderr
    assert e.doc() == {"state": "broken", "persistent": False, "key_id": "abc123", "detail": BROKEN_VOLUME}
    assert "room-data.sh" not in " ".join(e.calls())        # the bind needs the volume: not tried
    assert "handed_over" not in e.status.read_text()


@pytest.mark.parametrize("fail", [["put_room"], ["put_room_nomount"]])
@pytest.mark.parametrize("first", ["dminfo", "close"])
def test_put_back_of_the_bind_fails_exit_22(e, fail, first):
    r = e.close(fail=[first] + fail)
    assert r.returncode == 22, r.stderr
    doc = e.doc()
    assert doc["state"] == "broken" and doc["persistent"] is False and doc["key_id"] == "abc123"
    assert "run reopen" in doc["detail"]
    assert "handed_over" not in e.status.read_text()


def test_data_umount_fails_and_bind_put_back_fails_exit_22(e):
    r = e.close(fail=["umount_data", "put_room"])
    assert r.returncode == 22
    assert e.doc()["state"] == "broken"
    assert PUT_SEALED not in e.calls()


def test_put_back_failure_on_integrity_build_adds_integrity_key(ei):
    r = ei.close(fail=["close", "put_sealed"])
    assert r.returncode == 22
    assert ei.doc()["integrity"] == "hmac-sha256" and ei.doc()["state"] == "broken"


def test_handed_over_is_written_only_after_the_close(e):
    # on every failing path the file never says handed_over
    for kw in ({"fail": ["umount_ws"]}, {"fail": ["umount_data"]}, {"open_count": "2"}, {"fail": ["close"]},
               {"fail": ["close", "put_sealed"]}, {"fail": ["umount_data", "put_room"]}):
        e.mounts.write_text(f"{SEALED}\n{WS}\n")
        r = e.close(**kw)
        assert r.returncode in (20, 21, 22)
        assert "handed_over" not in e.status.read_text()


# ---------------------------------------------------------------- logs, words, usage

ALL_CASES = [{}, {"fail": ["umount_ws"]}, {"fail": ["umount_data"]}, {"open_count": "1"}, {"fail": ["close"]},
             {"fail": ["close", "put_sealed"]}, {"fail": ["close", "put_room"]}, {"fail": ["dminfo", "put_sealed_nomount"]}]


@pytest.mark.parametrize("kw", ALL_CASES)
@pytest.mark.parametrize("integrity", [False, True])
def test_no_log_line_holds_a_path(tmp_path, kw, integrity):
    e = Env(tmp_path, integrity=integrity)
    r = e.close(**kw)
    assert LEAK not in r.stdout + r.stderr and "ACME" not in r.stdout + r.stderr
    assert r.stdout == ""
    for line in r.stderr.splitlines():
        assert line.startswith("quiesce: "), line
        assert "/" not in line, line


def test_no_path_in_the_not_quiet_lines(e):
    e.add_proc(100, 1, cwd=SEALED + "/ACME")
    r = e.close()
    assert "ACME" not in r.stderr and all("/" not in ln for ln in r.stderr.splitlines())


def test_script_has_no_lazy_force_or_kill_words():
    text = SCRIPT.read_text()
    for word in ("kill", "--lazy", "--force"):
        assert word not in text, word
    # the short flags, as whole words: -l and -f (not "-qxF", "local", "pool-room" ...)
    assert not re.search(r"(?<![\w./$-])-[lf](?![\w-])", text)
    assert "set -euo pipefail" in text


def test_umount_is_called_without_any_option(e):
    e.close()
    for c in e.calls():
        if c.startswith("umount "):
            assert len(c.split()) == 2, c


def test_syntax_is_clean():
    assert subprocess.run([BASH, "-n", str(SCRIPT)]).returncode == 0


def test_usage_lists_close(e):
    r = e.run("bogus")
    assert r.returncode == 2 and "close" in r.stderr


# ---------------------------------------------------------------- task 6: reopen

BOOT = ["room-a-docker.service", "room-a-egress.service", "room-a.service", "room-a-reaper.timer", "room-a-image-gc.timer"]
DATA_BROKEN = "key handover: volume closed and not reopened; run reopen"
BIND_BROKEN = "key handover: workspaces bind not mounted again; run reopen"
FAKE_SYSTEMCTL_START_FAILS = FAKE_SYSTEMCTL.replace('[ "$1" = show ]', '[ "$1" = start ] && [ "$2" = room-a-egress.service ] && exit 1\n[ "$1" = show ]')
# a fake sealed-data.sh that writes its own status, as the real one does
FAKE_SEALED_WRITES = FAKE_SEALED_SH.replace(f'echo "{SEALED}" >> "$FAKE_MOUNTS"', f'echo "{SEALED}" >> "$FAKE_MOUNTS"\necho \'{{"state": "open", "persistent": true, "key_id": "abc123", "detail": "by sealed-data.sh"}}\' > "$SEALED_DATA_STATUS"')


def with_bind(e: Env, line="ROOM_WORKSPACES=1"):
    """room.env says the install makes the workspaces bind, so reopen expects it."""
    e.room_env.write_text(f"ROOM_ID=room-a\n{line}\n")


def starts(e: Env) -> list[str]:
    return [c.split()[-1] for c in e.calls() if c.startswith("systemctl start ")]


def after_close(e: Env, units=BOOT):
    e.state.write_text("\n".join(units) + "\n")
    assert e.close().returncode == 0
    e.log.write_text("")


def test_reopen_after_full_close_puts_back_then_starts_in_boot_order(e):
    with_bind(e)
    (e.bin / "sealed-data-fake.sh").write_text(FAKE_SEALED_WRITES)   # the real sealed-data.sh writes the status
    after_close(e, list(reversed(BOOT)))
    r = e.run("reopen")
    assert r.returncode == 0, r.stderr
    calls = e.non_check_calls()
    assert [c for c in calls if not c.startswith("systemctl start")] == [
        f"mountpoint -q {SEALED}", f"mountpoint -q {WS}", PUT_SEALED, f"mountpoint -q {SEALED}", put_room(e), f"mountpoint -q {WS}"]
    assert starts(e) == BOOT and calls[-5:] == [f"systemctl start {u}" for u in BOOT]
    assert e.mounted() == [SEALED, WS]
    assert e.doc()["state"] != "handed_over"
    assert not e.state.exists()


def test_reopen_after_close_status_is_open_when_sealed_data_writes_it(e):
    (e.bin / "sealed-data-fake.sh").write_text(FAKE_SEALED_WRITES)
    after_close(e)
    assert e.run("reopen").returncode == 0
    assert e.doc()["state"] == "open" and e.doc()["detail"] == "by sealed-data.sh"


def test_reopen_after_close_without_status_writer_marks_open_when_already_mounted(e):
    # the fake sealed-data.sh writes no status: the file still says handed_over, but the volume was NOT mounted
    # at the start, so sealed-data.sh owns the status and reopen does not touch it
    after_close(e)
    assert e.run("reopen").returncode == 0
    assert e.doc()["state"] == "handed_over"


@pytest.mark.parametrize("state,persistent,detail", [
    ("handed_over", False, "key handover: the data volume is closed and handed over; the room is not serving until reopen"),
    ("broken", False, DATA_BROKEN), ("broken", False, BIND_BROKEN)])
def test_reopen_already_mounted_calls_no_script_and_corrects_status(e, state, persistent, detail):
    e.status.write_text(json.dumps({"state": state, "persistent": persistent, "key_id": "abc123", "detail": detail}))
    e.state.write_text("\n".join(BOOT) + "\n")
    r = e.run("reopen")
    assert r.returncode == 0, r.stderr
    assert not any(c.startswith(("sealed-data.sh", "room-data.sh")) for c in e.calls())
    assert e.doc() == {"state": "open", "persistent": True, "key_id": "abc123", "detail": "key handover: reopened"}
    assert starts(e) == BOOT


def test_reopen_already_mounted_leaves_other_status_alone(e):
    e.state.write_text(BOOT[0] + "\n")
    r = e.run("reopen")
    assert r.returncode == 0
    assert e.status.read_text() == OPEN_BYTES and starts(e) == [BOOT[0]]


def test_reopen_only_bind_missing_runs_room_data_only(e):
    with_bind(e)
    e.mounts.write_text(f"{SEALED}\n")
    e.status.write_text(json.dumps({"state": "broken", "persistent": False, "key_id": "abc123", "detail": BIND_BROKEN}))
    e.state.write_text(BOOT[0] + "\n")
    r = e.run("reopen")
    assert r.returncode == 0, r.stderr
    scripts = [c for c in e.calls() if c.startswith(("sealed-data.sh", "room-data.sh"))]
    assert scripts == [put_room(e)]
    assert e.doc()["state"] == "open" and e.doc()["detail"] == "key handover: reopened"


@pytest.mark.parametrize("fail,mounts,detail,scripts", [
    ("put_sealed", [], DATA_BROKEN, [PUT_SEALED]),
    ("put_sealed_nomount", [], DATA_BROKEN, [PUT_SEALED]),
    ("put_room", [SEALED], BIND_BROKEN, [PUT_SEALED, "ROOM"]),
    ("put_room_nomount", [SEALED], BIND_BROKEN, [PUT_SEALED, "ROOM"]),
])
def test_reopen_failing_part_exit_22_broken_and_no_unit_start(e, fail, mounts, detail, scripts):
    with_bind(e)
    after_close(e)
    r = e.run("reopen", fail=[fail])
    assert r.returncode == 22
    assert starts(e) == [] and e.state.exists()
    doc = e.doc()
    assert doc["state"] == "broken" and doc["persistent"] is False and doc["detail"] == detail
    got = [c for c in e.calls() if c.startswith(("sealed-data.sh", "room-data.sh"))]
    assert got == [put_room(e) if s == "ROOM" else s for s in scripts]    # no second try, no bind try after a failed data put back
    assert not any(c.startswith(("systemctl stop", "umount", "cryptsetup")) for c in e.calls())


def test_reopen_bind_failure_alone_gives_22(e):
    with_bind(e)
    e.mounts.write_text(f"{SEALED}\n")
    e.state.write_text(BOOT[0] + "\n")
    r = e.run("reopen", fail=["put_room"])
    assert r.returncode == 22 and starts(e) == [] and e.doc()["detail"] == BIND_BROKEN


def test_reopen_no_state_file_starts_nothing(e):
    r = e.run("reopen")
    assert r.returncode == 0
    assert "no state file" in r.stderr
    assert starts(e) == []


def test_reopen_no_state_file_still_fixes_status(e):
    e.status.write_text(json.dumps({"state": "handed_over", "persistent": False, "key_id": None, "detail": "x"}))
    assert e.run("reopen").returncode == 0
    assert e.doc()["state"] == "open"


def test_reopen_failed_start_gives_11_and_keeps_state_file(e):
    (e.bin / "systemctl").write_text(FAKE_SYSTEMCTL_START_FAILS)
    e.state.write_text("\n".join(BOOT) + "\n")
    r = e.run("reopen")
    assert r.returncode == 11
    assert starts(e) == BOOT          # the other units are still tried, as rollback does
    assert e.state.exists()


def test_reopen_never_stops_unmounts_or_closes(e):
    e.state.write_text("\n".join(BOOT) + "\n")
    e.run("reopen")
    after = [c for c in e.calls() if not c.startswith(("systemctl start", "mountpoint"))]
    assert after == []


@pytest.mark.parametrize("kw", [{}, {"fail": ["put_sealed"]}, {"fail": ["put_room"]}])
def test_reopen_no_path_in_any_log_line(e, kw):
    with_bind(e)
    after_close(e)
    r = e.run("reopen", **kw)
    for token in ("/secret", "ACME", "/srv", "/run", "/etc", e.tmp.name, "[sealed-data]"):
        assert token not in r.stderr, (token, r.stderr)
    assert r.stdout == ""


# ---------------------------------------------------------------- task 6b: the bind is expected only with ROOM_WORKSPACES=1

@pytest.mark.parametrize("line", [None, "ROOM_WORKSPACES=0", "ROOM_WORKSPACES=", 'ROOM_WORKSPACES="0"', "ROOM_WORKSPACES=2", "ROOM_WORKSPACES=true"])
def test_reopen_without_bind_flag_never_calls_room_data_and_is_not_broken(e, line):
    if line:
        with_bind(e, line)
    (e.bin / "sealed-data-fake.sh").write_text(FAKE_SEALED_WRITES)
    after_close(e)
    e.mounts.write_text("")          # volume closed, no bind
    r = e.run("reopen", fail=["put_room"])      # would fail if it were called
    assert r.returncode == 0, r.stderr
    scripts = [c for c in e.calls() if c.startswith(("sealed-data.sh", "room-data.sh"))]
    assert scripts == [PUT_SEALED]
    assert starts(e) == BOOT and not e.state.exists()
    assert e.doc()["state"] == "open"


def test_reopen_without_bind_flag_and_volume_mounted_calls_no_script(e):
    e.mounts.write_text(f"{SEALED}\n")
    e.state.write_text(BOOT[0] + "\n")
    r = e.run("reopen", fail=["put_room"])
    assert r.returncode == 0, r.stderr
    assert not any(c.startswith(("sealed-data.sh", "room-data.sh")) for c in e.calls())
    assert starts(e) == [BOOT[0]]


@pytest.mark.parametrize("line", ["ROOM_WORKSPACES=1", 'ROOM_WORKSPACES="1"'])
def test_reopen_with_bind_flag_expects_the_bind_ok_path(e, line):
    with_bind(e, line)
    e.mounts.write_text(f"{SEALED}\n")
    e.state.write_text(BOOT[0] + "\n")
    r = e.run("reopen")
    assert r.returncode == 0, r.stderr
    assert [c for c in e.calls() if c.startswith(("sealed-data.sh", "room-data.sh"))] == [put_room(e)]
    assert e.mounted() == [SEALED, WS]


@pytest.mark.parametrize("line", ["ROOM_WORKSPACES=1", 'ROOM_WORKSPACES="1"'])
def test_reopen_with_bind_flag_expects_the_bind_failure_gives_22(e, line):
    with_bind(e, line)
    e.mounts.write_text(f"{SEALED}\n")
    e.state.write_text(BOOT[0] + "\n")
    r = e.run("reopen", fail=["put_room"])
    assert r.returncode == 22 and starts(e) == [] and e.doc()["detail"] == BIND_BROKEN


def test_reopen_reads_the_bind_flag_from_the_file_not_the_environment(e):
    e.mounts.write_text(f"{SEALED}\n")
    e.state.write_text(BOOT[0] + "\n")
    r = e.run("reopen", ROOM_WORKSPACES="1", fail=["put_room"])
    assert r.returncode == 0 and not any(c.startswith("room-data.sh") for c in e.calls())


# ---------------------------------------------------------------- mark-broken (answer 125 of the hook)

CHILD_TEXT = ("key handover: a timed-out step left a process running; volume state not proved; "
              "restart the guest from the host")


def test_mark_broken_writes_only_the_status(e):
    r = e.run("mark-broken")
    assert r.returncode == 0, r.stderr
    assert e.doc() == {"state": "broken", "persistent": False, "key_id": "abc123", "detail": CHILD_TEXT}
    # no stop, unmount, close, start or check: no fake was called at all
    assert e.calls() == []
    assert e.mounted() == [SEALED, WS]
    assert not e.state.exists()


def test_mark_broken_status_write_failure_exits_1(e, tmp_path):
    r = e.run("mark-broken", SEALED_DATA_STATUS=str(tmp_path / "no-such-dir" / "sealed-data.status"))
    assert r.returncode == 1
    assert e.calls() == []
    assert LEAK not in r.stderr


def test_reopen_does_not_correct_the_third_broken_text(e):
    assert e.run("mark-broken").returncode == 0
    before = e.status.read_text()
    r = e.run("reopen")                       # volume and bind are mounted, status holds the new text
    assert r.returncode == 0, r.stderr
    assert e.status.read_text() == before and e.doc()["detail"] == CHILD_TEXT
