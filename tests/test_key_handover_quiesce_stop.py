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
# stop order (all seven); the state file lists only the five recorded units, the two oneshot services are never recorded
STOP = ["room-a-image-gc.timer", "room-a-reaper.timer", "room-a-image-gc.service", "room-a-reaper.service",
        "room-a.service", "room-a-egress.service", "room-a-docker.service"]
ONESHOT = ["room-a-image-gc.service", "room-a-reaper.service"]
ORDER = [u for u in STOP if u not in ONESHOT]          # recorded units, in stop order
BOOT = ["room-a-docker.service", "room-a-egress.service", "room-a.service", "room-a-reaper.timer", "room-a-image-gc.timer"]

FAKE_SYSTEMCTL = """#!/bin/sh
echo "systemctl $*" >> "$FAKE_LOG"
case "$1" in
  show) for kv in $FAKE_STATES; do case "$kv" in "$5="*) echo "${kv#*=}"; exit 0;; esac; done
        case " $FAKE_ACTIVE " in *" $5 "*) echo active; exit 0;; esac; echo inactive; exit 0;;
  stop) case " $FAKE_FAIL_STOP " in *" $2 "*) exit 1;; esac; exit 0;;
  start) case " $FAKE_FAIL_START " in *" $2 "*) exit 1;; esac; exit 0;;
esac
exit 0
"""
# docker ps -q on the room docker socket: FAKE_ROOMS lines are the container ids, FAKE_DOCKER_FAIL makes it fail.
# Each call also records the stop count so far (the room API unit must already be stopped, the room docker not yet).
FAKE_DOCKER = """#!/bin/sh
echo "docker $*" >> "$FAKE_LOG"
echo "docker-saw-stops $(grep -c '^systemctl stop ' "$FAKE_LOG")" >> "$FAKE_LOG"
[ -z "$FAKE_DOCKER_FAIL" ] || exit 1
for id in $FAKE_ROOMS; do echo "$id"; done
exit 0
"""
FAKE_TIMEOUT = """#!/bin/sh
if [ "$2" = docker ]; then echo "docker-timeout $1" >> "$FAKE_LOG"; else echo "timeout $1" >> "$FAKE_LOG"; fi
secs=$1; shift
case " $FAKE_TIMEOUT_UNITS " in *" $3 "*) if [ "$2" = stop ]; then echo "systemctl stop $3" >> "$FAKE_LOG"; exit 124; fi;; esac
case " $FAKE_TIMEOUT_START " in *" $3 "*) if [ "$2" = start ]; then echo "systemctl start $3" >> "$FAKE_LOG"; exit 124; fi;; esac
exec "$@"
"""


class Env:
    def __init__(self, tmp: Path, active=STOP, fail_stop=(), fail_start=(), timeout_units=(), timeout_start=(), states=()):
        self.tmp = tmp
        bindir = tmp / "bin"
        bindir.mkdir()
        for name, text in (("systemctl", FAKE_SYSTEMCTL), ("timeout", FAKE_TIMEOUT), ("docker", FAKE_DOCKER)):
            f = bindir / name
            f.write_text(text)
            f.chmod(f.stat().st_mode | stat.S_IXUSR)
        self.log = tmp / "calls.log"
        self.log.write_text("")
        self.state = tmp / "units.state"
        self.env = {
            **os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "FAKE_LOG": str(self.log),
            "FAKE_ACTIVE": " ".join(active), "FAKE_FAIL_STOP": " ".join(fail_stop), "FAKE_FAIL_START": " ".join(fail_start),
            "FAKE_TIMEOUT_UNITS": " ".join(timeout_units), "FAKE_TIMEOUT_START": " ".join(timeout_start),
            "FAKE_STATES": " ".join(f"{u}={st}" for u, st in states), "ROOM_ID": "room-a", "QUIESCE_STATE_FILE": str(self.state),
            "FAKE_ROOMS": "", "FAKE_DOCKER_FAIL": "", "ROOM_DOCKER_SOCK": "/run/test/docker.sock",
            "QUIESCE_ROOM_ENV": str(tmp / "no-room.env"),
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
    assert e.stops() == STOP
    assert e.saved() == ORDER          # oneshot services stopped but never recorded
    assert e.starts() == []


def docker_calls(e):
    return [c for c in e.log.read_text().splitlines() if c.startswith("docker ")]


def test_no_rooms_goes_on_and_the_check_runs_after_the_api_stop_before_the_docker_stop(tmp_path):
    e = Env(tmp_path)
    r = e.run("stop", "100")
    assert r.returncode == 0, r.stderr
    assert docker_calls(e) == ["docker -H unix:///run/test/docker.sock ps -q"]
    assert e.calls("docker-timeout") == ["30"]
    assert "docker-saw-stops 5" in e.log.read_text()      # four timers/services and the room API, not yet egress or docker
    assert e.stops() == STOP and e.starts() == []
    assert "rooms after api stop" not in r.stderr


def test_the_check_runs_even_when_the_api_unit_was_already_stopped(tmp_path):
    e = Env(tmp_path, active=["room-a-docker.service"])
    assert e.run("stop", "100").returncode == 0
    assert len(docker_calls(e)) == 1


def test_a_room_after_the_api_stop_gives_13_and_starts_the_units_again(tmp_path):
    e = Env(tmp_path)
    e.env["FAKE_ROOMS"] = "secretid1 secretid2"
    r = e.run("stop", "100")
    assert r.returncode == 13, r.stderr
    assert e.stops() == STOP[:5]                           # nothing after the room API was stopped
    assert e.starts() == [u for u in BOOT if u in ORDER[:3]]
    assert not e.state.exists()
    assert "rooms after api stop: 2" in r.stderr and "secretid" not in r.stderr


def test_docker_ps_failing_gives_13_and_starts_the_units_again(tmp_path):
    e = Env(tmp_path)
    e.env["FAKE_DOCKER_FAIL"] = "1"
    r = e.run("stop", "100")
    assert r.returncode == 13, r.stderr
    assert e.starts() and not e.state.exists()
    assert "rooms after api stop: unreadable" in r.stderr


def test_a_failing_start_after_a_room_found_gives_11_and_keeps_the_state_file(tmp_path):
    e = Env(tmp_path, fail_start=["room-a.service"])
    e.env["FAKE_ROOMS"] = "x1"
    r = e.run("stop", "100")
    assert r.returncode == 11, r.stderr
    assert e.state.exists()


def test_the_socket_comes_from_room_env_when_the_environment_has_none(tmp_path):
    e = Env(tmp_path)
    del e.env["ROOM_DOCKER_SOCK"]
    env_file = tmp_path / "room.env"
    env_file.write_text('ROOM_ID="room-a"\nROOM_DOCKER_SOCK="/run/from-file/docker.sock"\n')
    e.env["QUIESCE_ROOM_ENV"] = str(env_file)
    assert e.run("stop", "100").returncode == 0
    assert docker_calls(e) == ["docker -H unix:///run/from-file/docker.sock ps -q"]


def test_the_socket_default_is_the_install_path(tmp_path):
    e = Env(tmp_path)
    del e.env["ROOM_DOCKER_SOCK"]
    assert e.run("stop", "100").returncode == 0
    assert docker_calls(e) == ["docker -H unix:///run/pool-room/docker.sock ps -q"]


def test_timers_stop_before_docker_and_api_before_egress():
    pos = {u: i for i, u in enumerate(STOP)}
    for t in ("room-a-image-gc.timer", "room-a-reaper.timer", "room-a-image-gc.service", "room-a-reaper.service"):
        assert pos[t] < pos["room-a-docker.service"]
    assert pos["room-a.service"] < pos["room-a-egress.service"] < pos["room-a-docker.service"]


def test_only_active_units_are_stopped(tmp_path):
    e = Env(tmp_path, active=["room-a.service", "room-a-reaper.timer"])
    assert e.run("stop", "100").returncode == 0
    assert e.stops() == ["room-a-reaper.timer", "room-a.service"]
    assert e.saved() == ["room-a-reaper.timer", "room-a.service"]


@pytest.mark.parametrize("state", ["activating", "reloading", "deactivating"])
def test_a_unit_in_a_transition_state_is_stopped(tmp_path, state):
    e = Env(tmp_path, active=[], states=[("room-a.service", state)])
    assert e.run("stop", "100").returncode == 0
    assert e.stops() == ["room-a.service"] and e.saved() == ["room-a.service"]


@pytest.mark.parametrize("state", ["inactive", "failed"])
def test_inactive_and_failed_units_are_skipped(tmp_path, state):
    e = Env(tmp_path, active=[], states=[(u, state) for u in STOP])
    assert e.run("stop", "100").returncode == 0
    assert e.stops() == [] and e.saved() == []


def test_an_empty_state_answer_counts_as_needs_stop(tmp_path):
    # systemctl itself failed (empty ActiveState): the unit is stopped, not skipped
    e = Env(tmp_path, active=[], states=[("room-a.service", "")])
    assert e.run("stop", "100").returncode == 0
    assert e.stops() == ["room-a.service"] and e.saved() == ["room-a.service"]


def test_running_oneshot_services_are_stopped_but_never_recorded(tmp_path):
    e = Env(tmp_path, active=ONESHOT)
    assert e.run("stop", "100").returncode == 0
    assert e.stops() == ONESHOT and e.saved() == []
    # and a later rollback never starts them, even if the file were to name them
    e.state.write_text("\n".join(ONESHOT + ["room-a.service"]) + "\n")
    assert e.run("rollback").returncode == 0
    assert e.starts() == ["room-a.service"]


@pytest.mark.parametrize("pos", range(len(STOP)))
@pytest.mark.parametrize("how", ["fail", "timeout"])
def test_a_failing_stop_restarts_every_recorded_unit_in_boot_order(tmp_path, pos, how):
    bad = STOP[pos]
    e = Env(tmp_path, fail_stop=[bad] if how == "fail" else [], timeout_units=[bad] if how == "timeout" else [])
    r = e.run("stop", "100")
    assert r.returncode == 10, r.stderr
    assert e.stops() == STOP[: pos + 1]
    stopped = set(STOP[: pos + 1]) - set(ONESHOT)      # the failed unit is included when it is recorded
    assert e.starts() == [u for u in BOOT if u in stopped]
    assert not e.state.exists()


def test_the_unit_whose_stop_failed_is_started_again(tmp_path):
    e = Env(tmp_path, fail_stop=["room-a-docker.service"])
    assert e.run("stop", "100").returncode == 10
    assert "room-a-docker.service" in e.starts()


def test_a_failing_restart_gives_11_and_keeps_the_state_file(tmp_path):
    e = Env(tmp_path, fail_stop=["room-a-docker.service"], fail_start=["room-a-egress.service"])
    r = e.run("stop", "100")
    assert r.returncode == 11
    assert e.starts() == BOOT  # the failed one does not stop the rest
    assert e.state.exists() and e.saved() == ORDER


def test_rollback_starts_in_boot_order_and_removes_the_state_file(tmp_path):
    e = Env(tmp_path)
    e.state.write_text("\n".join(ORDER) + "\n")
    r = e.run("rollback")
    assert r.returncode == 0, r.stderr
    assert e.starts() == BOOT
    assert not e.state.exists()


def test_rollback_starts_only_names_in_the_state_file(tmp_path):
    e = Env(tmp_path)
    e.state.write_text("room-a-image-gc.timer\nroom-a-docker.service\n")
    assert e.run("rollback").returncode == 0
    assert e.starts() == ["room-a-docker.service", "room-a-image-gc.timer"]


def test_rollback_with_a_failing_start_keeps_the_state_file(tmp_path):
    e = Env(tmp_path, fail_start=["room-a.service"])
    e.state.write_text("room-a-egress.service\nroom-a.service\n")
    assert e.run("rollback").returncode == 11
    assert e.state.exists()


def test_a_timed_out_start_that_is_active_counts_as_ok(tmp_path):
    e = Env(tmp_path, active=[], timeout_start=["room-a-docker.service"], states=[("room-a-docker.service", "active")])
    e.state.write_text("room-a-docker.service\nroom-a.service\n")
    assert e.run("rollback").returncode == 0
    assert e.starts() == ["room-a-docker.service", "room-a.service"]
    assert not e.state.exists()


def test_a_timed_out_start_that_is_not_active_gives_11(tmp_path):
    e = Env(tmp_path, active=[], timeout_start=["room-a-docker.service"], states=[("room-a-docker.service", "activating")])
    e.state.write_text("room-a-docker.service\nroom-a.service\n")
    assert e.run("rollback").returncode == 11
    assert e.starts() == ["room-a-docker.service", "room-a.service"]
    assert e.state.exists()


def test_the_start_limit_is_150_seconds_and_not_the_stop_budget(tmp_path):
    e = Env(tmp_path)
    e.state.write_text("room-a-docker.service\n")
    assert e.run("rollback").returncode == 0
    assert e.calls("timeout") == ["150"]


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
    assert len(secs) == 7
    assert all(1 <= s <= 100 for s in secs)
    # instant fake stops: remaining / units left, minus at most a second if the clock ticked during the run
    assert all(w - 1 <= g <= w for g, w in zip(secs, [14, 16, 20, 25, 33, 50, 100]))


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
    for word in ("kill", "systemctl kill", "--force"):
        assert word not in text, word
    assert "set -euo pipefail" in text


def test_syntax_is_clean():
    assert subprocess.run([BASH, "-n", str(SCRIPT)]).returncode == 0
