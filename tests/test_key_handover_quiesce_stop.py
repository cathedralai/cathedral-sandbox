"""Key handover 2C-2b task 4: sealed-data-quiesce.sh stop / rollback, with a fake systemctl and timeout on PATH."""
from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "room-kit" / "sealed" / "sealed-data-quiesce.sh"
BASH = shutil.which("bash") or "/bin/bash"
ORDER = ["room-a-egress.service", "room-a.service", "room-a-docker.service", "room-a-reaper.timer", "room-a-image-gc.timer"]

FAKE_SYSTEMCTL = """#!/bin/sh
echo "systemctl $*" >> "$FAKE_LOG"
case "$1" in
  is-active) case " $FAKE_ACTIVE " in *" $3 "*) exit 0;; esac; exit 3;;
  stop) case " $FAKE_FAIL_STOP " in *" $2 "*) exit 1;; esac; exit 0;;
  start) case " $FAKE_FAIL_START " in *" $2 "*) exit 1;; esac; exit 0;;
esac
exit 0
"""
FAKE_TIMEOUT = """#!/bin/sh
echo "timeout $1" >> "$FAKE_LOG"
secs=$1; shift
case " $FAKE_TIMEOUT_UNITS " in *" $3 "*) if [ "$2" = stop ]; then echo "systemctl stop $3" >> "$FAKE_LOG"; exit 124; fi;; esac
exec "$@"
"""


class Env:
    def __init__(self, tmp: Path, active=ORDER, fail_stop=(), fail_start=(), timeout_units=()):
        self.tmp = tmp
        bindir = tmp / "bin"
        bindir.mkdir()
        for name, text in (("systemctl", FAKE_SYSTEMCTL), ("timeout", FAKE_TIMEOUT)):
            f = bindir / name
            f.write_text(text)
            f.chmod(f.stat().st_mode | stat.S_IXUSR)
        self.log = tmp / "calls.log"
        self.log.write_text("")
        self.state = tmp / "units.state"
        self.env = {
            **os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "FAKE_LOG": str(self.log),
            "FAKE_ACTIVE": " ".join(active), "FAKE_FAIL_STOP": " ".join(fail_stop), "FAKE_FAIL_START": " ".join(fail_start),
            "FAKE_TIMEOUT_UNITS": " ".join(timeout_units), "ROOM_ID": "room-a", "QUIESCE_STATE_FILE": str(self.state),
        }

    def run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([BASH, str(SCRIPT), *args], env=self.env, capture_output=True, text=True, timeout=30)

    def calls(self, prefix: str) -> list[str]:
        return [c.split(" ", 1)[1] for c in self.log.read_text().splitlines() if c.startswith(prefix + " ")]

    def stops(self) -> list[str]:
        return [c.split()[1] for c in self.calls("systemctl") if c.startswith("stop ")]

    def starts(self) -> list[str]:
        return [c.split()[1] for c in self.calls("systemctl") if c.startswith("start ")]

    def saved(self) -> list[str]:
        return self.state.read_text().split()


def test_stop_order_and_state_file(tmp_path):
    e = Env(tmp_path)
    r = e.run("stop", "100")
    assert r.returncode == 0, r.stderr
    assert e.stops() == ORDER
    assert e.saved() == ORDER
    assert e.starts() == []


def test_only_active_units_are_stopped(tmp_path):
    e = Env(tmp_path, active=["room-a.service", "room-a-reaper.timer"])
    assert e.run("stop", "100").returncode == 0
    assert e.stops() == ["room-a.service", "room-a-reaper.timer"]
    assert e.saved() == ["room-a.service", "room-a-reaper.timer"]


@pytest.mark.parametrize("pos", range(5))
@pytest.mark.parametrize("how", ["fail", "timeout"])
def test_a_failing_stop_restarts_the_stopped_units_in_reverse(tmp_path, pos, how):
    bad = ORDER[pos]
    e = Env(tmp_path, fail_stop=[bad] if how == "fail" else [], timeout_units=[bad] if how == "timeout" else [])
    r = e.run("stop", "100")
    assert r.returncode == 10, r.stderr
    assert e.stops() == ORDER[: pos + 1]
    assert e.starts() == list(reversed(ORDER[:pos]))
    assert not e.state.exists()


def test_a_failing_restart_gives_11_and_keeps_the_state_file(tmp_path):
    e = Env(tmp_path, fail_stop=["room-a-docker.service"], fail_start=["room-a.service"])
    r = e.run("stop", "100")
    assert r.returncode == 11
    assert e.starts() == ["room-a.service", "room-a-egress.service"]  # the failed one does not stop the rest
    assert e.state.exists() and e.saved() == ORDER[:2]


def test_rollback_restarts_in_reverse_and_removes_the_state_file(tmp_path):
    e = Env(tmp_path)
    e.state.write_text("\n".join(ORDER[:3]) + "\n")
    r = e.run("rollback")
    assert r.returncode == 0, r.stderr
    assert e.starts() == list(reversed(ORDER[:3]))
    assert not e.state.exists()


def test_rollback_with_a_failing_start_keeps_the_state_file(tmp_path):
    e = Env(tmp_path, fail_start=["room-a.service"])
    e.state.write_text("\n".join(ORDER[:2]) + "\n")
    assert e.run("rollback").returncode == 11
    assert e.state.exists()


def test_rollback_without_a_state_file_does_nothing(tmp_path):
    e = Env(tmp_path)
    assert e.run("rollback").returncode == 0
    assert e.log.read_text() == ""


def test_an_old_state_file_refuses_a_new_stop(tmp_path):
    e = Env(tmp_path)
    e.state.write_text("room-a.service\n")
    assert e.run("stop", "100").returncode == 12
    assert e.stops() == [] and e.saved() == ["room-a.service"]


def test_the_time_limit_is_passed_to_every_stop(tmp_path):
    e = Env(tmp_path)
    assert e.run("stop", "100").returncode == 0
    secs = [int(c) for c in e.calls("timeout")]
    assert len(secs) == 5
    assert all(1 <= s <= 100 for s in secs)
    # instant fake stops: remaining / units left, minus at most a second if the clock ticked during the run
    assert all(w - 1 <= g <= w for g, w in zip(secs, [20, 25, 33, 50, 100]))


@pytest.mark.parametrize("arg", ["", "0", "abc", "-5"])
def test_a_bad_time_limit_is_refused_and_nothing_runs(tmp_path, arg):
    e = Env(tmp_path)
    assert e.run("stop", arg).returncode == 2
    assert e.log.read_text() == "" and not e.state.exists()


def test_no_stop_or_start_without_a_plain_room_id(tmp_path):
    e = Env(tmp_path)
    e.env["ROOM_ID"] = "a b"
    assert e.run("stop", "10").returncode == 2


def test_the_script_has_no_forbidden_words():
    text = SCRIPT.read_text()
    for word in ("kill", "systemctl kill", "--force", "umount", "cryptsetup", "dmsetup"):
        assert word not in text, word
    assert "set -euo pipefail" in text


def test_syntax_is_clean():
    assert subprocess.run([BASH, "-n", str(SCRIPT)]).returncode == 0
