"""Key handover 2C-2b task 5a: sealed-data-quiesce.sh check, on a made-up /proc tree. Fakes only."""
from __future__ import annotations

import os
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

FAKE_SYSTEMCTL = """#!/bin/sh
echo "systemctl $*" >> "$FAKE_LOG"
case "$1" in
  show) for kv in $FAKE_STATES; do case "$kv" in "$5="*) echo "${kv#*=}"; exit 0;; esac; done; echo inactive; exit 0;;
esac
exit 0
"""
FAKE_OTHER = """#!/bin/sh
echo "$0 $*" >> "$FAKE_LOG"
exit 0
"""


class Env:
    def __init__(self, tmp: Path, states=()):
        self.tmp = tmp
        bindir = tmp / "bin"
        bindir.mkdir()
        f = bindir / "systemctl"
        f.write_text(FAKE_SYSTEMCTL)
        f.chmod(f.stat().st_mode | stat.S_IXUSR)
        for name in ("umount", "cryptsetup", "dmsetup", "timeout", "mount", "rm", "kill"):
            g = bindir / name
            g.write_text(FAKE_OTHER)
            g.chmod(g.stat().st_mode | stat.S_IXUSR)
        self.log = tmp / "calls.log"
        self.log.write_text("")
        self.proc = tmp / "proc"
        self.proc.mkdir()
        self.state = tmp / "units.state"
        self.extra = {}
        self.states = states
        self.add_proc(1, ppid=0, cwd="/")
        self.add_proc(SELF, ppid=1, cwd="/tmp")

    def add_proc(self, pid, ppid=1, cwd="/", root="/", fds=(), maps=(), state="S"):
        d = self.proc / str(pid)
        d.mkdir()
        (d / "stat").write_text(f"{pid} (some name) {state} {ppid} 0 0\n")
        (d / "cwd").symlink_to(cwd)
        (d / "root").symlink_to(root)
        (d / "fd").mkdir()
        for i, t in enumerate(fds):
            (d / "fd" / str(i + 3)).symlink_to(t)
        (d / "maps").write_text("".join(
            f"7f0000000000-7f0000001000 r--p 00000000 08:01 12345    {m}\n" for m in maps))
        return d

    def run(self, *args: str, **env) -> subprocess.CompletedProcess[str]:
        e = {
            **{k: v for k, v in os.environ.items() if k != "SEALED_DATA_MNT"}, "PATH": f"{self.tmp / 'bin'}:{os.environ['PATH']}", "FAKE_LOG": str(self.log),
            "FAKE_STATES": " ".join(f"{u}={st}" for u, st in self.states), "ROOM_ID": "room-a",
            "ROOM_DATA_DIR": DATA, "QUIESCE_STATE_FILE": str(self.state), "QUIESCE_PROC_DIR": str(self.proc),
            "QUIESCE_SELF_PID": str(SELF), **env,
        }
        return subprocess.run([BASH, str(SCRIPT), *args], env=e, capture_output=True, text=True, timeout=30)

    def check(self, **env):
        return self.run("check", **env)




@pytest.fixture
def e(tmp_path):
    return Env(tmp_path)


def test_quiet_tree(e):
    e.add_proc(100, cwd="/home/x", fds=["/var/log/a", "socket:[1]"], maps=["/usr/lib/libc.so"])
    r = e.check()
    assert r.returncode == 0, r.stderr
    assert "quiet" in r.stderr
    assert not e.state.exists()


@pytest.mark.parametrize("state", ["inactive", "failed"])
def test_unit_states_that_are_quiet(tmp_path, state):
    env = Env(tmp_path, states=[(u, state) for u in STOP])
    assert env.check().returncode == 0


@pytest.mark.parametrize("state", ["active", "activating", "reloading", "deactivating", "maintenance", ""])
@pytest.mark.parametrize("unit", STOP)
def test_every_unit_state_that_is_not_quiet(tmp_path, unit, state):
    env = Env(tmp_path, states=[(unit, state)] if state else [(unit, "")])
    r = env.check()
    assert r.returncode == 20
    assert unit in r.stderr
    assert state in r.stderr or state == ""


def test_only_the_seven_units_are_read(e):
    e.check()
    shown = [c.split()[-1] for c in e.log.read_text().splitlines()]
    assert shown == STOP


@pytest.mark.parametrize("mnt", [SEALED, WS])
@pytest.mark.parametrize("kind", ["cwd", "root", "fd", "map"])
def test_each_kind_on_each_mount(e, mnt, kind):
    target = mnt + "/customer-secret-name/file.txt"
    kw = {"cwd": {"cwd": target}, "root": {"root": mnt}, "fd": {"fds": [target]}, "map": {"maps": [target]}}[kind]
    e.add_proc(100, **kw)
    r = e.check()
    assert r.returncode == 20
    assert f"pid 100 holds {kind}" in r.stderr
    assert "customer-secret-name" not in r.stderr and mnt not in r.stderr


def test_mount_point_itself_counts(e):
    e.add_proc(100, cwd=SEALED)
    assert e.check().returncode == 20


def test_deleted_file_still_counts(e):
    e.add_proc(100, maps=[WS + "/a b/c (deleted)"])
    assert "pid 100 holds map" in e.check().stderr


@pytest.mark.parametrize("path", ["/srv/sealed-data-old/x", "/srv/sealed-data2", DATA + "/workspaces-old/x",
                                  DATA + "/other", DATA])
def test_same_letters_path_is_not_under(e, path):
    e.add_proc(100, cwd=path, root=path, fds=[path], maps=[path])
    r = e.check()
    assert r.returncode == 0, r.stderr


def test_sealed_mnt_override_and_trailing_slash(e):
    e.add_proc(100, cwd="/mnt/x/y")
    assert e.check().returncode == 0
    assert e.check(SEALED_DATA_MNT="/mnt/x/").returncode == 20


def test_room_data_dir_read_from_room_env(e):
    env_file = e.tmp / "room.env"
    env_file.write_text('ROOM_ID="room-a"\nROOM_DATA_DIR="/data/other"\n')
    e.add_proc(100, cwd="/data/other/workspaces/w")
    r = e.run("check", ROOM_DATA_DIR="", QUIESCE_ROOM_ENV=str(env_file))
    assert r.returncode == 20
    assert "pid 100 holds cwd" in r.stderr
    env_file.write_text("ROOM_ID=room-a\nROOM_DATA_DIR=/data/other\n")
    assert e.run("check", ROOM_DATA_DIR="", QUIESCE_ROOM_ENV=str(env_file)).returncode == 20


def test_room_data_dir_missing_is_bad_use(e):
    r = e.run("check", ROOM_DATA_DIR="", QUIESCE_ROOM_ENV=str(e.tmp / "none"))
    assert r.returncode == 2


def test_vanished_pid_is_fine(e):
    e.add_proc(100, cwd=SEALED)
    shutil.rmtree(e.proc / "100" / "fd")     # a pid dir that is gone part way: nothing readable, no stat
    (e.proc / "100" / "stat").unlink()
    r = e.check()
    assert r.returncode == 0, r.stderr


def test_pid_dir_without_anything_is_fine(e):
    (e.proc / "100").mkdir()
    assert e.check().returncode == 0


def test_zombie_is_fine(e):
    d = e.add_proc(100, state="Z")
    (d / "cwd").unlink()
    (d / "root").unlink()
    assert e.check().returncode == 0


def test_fd_closed_during_read_is_fine(e):
    d = e.add_proc(100, fds=["/var/x"])
    (d / "fd" / "9").symlink_to("/nowhere")   # dangling link: readlink still reads it
    assert e.check().returncode == 0


@pytest.mark.parametrize("what", ["cwd", "root", "fd", "maps"])
def test_unreadable_entry_is_not_quiet(e, what):
    d = e.add_proc(100)
    if what in ("cwd", "root"):
        (d / what).unlink()
        (d / what).write_text("not a link")        # exists, cannot be read as a link
    elif what == "fd":
        (d / "fd" / "5").write_text("x")                 # an entry that is no link: readlink fails, process is alive
    else:
        (d / "maps").unlink()
        (d / "maps").symlink_to("/nowhere/gone")   # cannot be opened, the process is alive
    r = e.check()
    assert r.returncode == 20, r.stderr
    assert "pid 100 unreadable" in r.stderr


def test_own_process_and_children_are_ignored(e):
    e.add_proc(SELF + 1, ppid=SELF, cwd=SEALED)
    e.add_proc(SELF + 2, ppid=SELF + 1, fds=[WS + "/x"])
    assert e.check().returncode == 0
    e.add_proc(SELF + 3, ppid=1, cwd=SEALED)       # not a child
    assert e.check().returncode == 20


def test_a_parent_of_the_script_is_not_skipped(e):
    # the receipts front calls this script: if it holds a file under the mount, check says so
    e.add_proc(4000, ppid=1, fds=[WS + "/x"])
    (e.proc / str(SELF) / "stat").write_text(f"{SELF} (quiesce) S 4000 0 0\n")
    r = e.check()
    assert r.returncode == 20, r.stderr
    assert "pid 4000 holds fd" in r.stderr
    assert f"pid {SELF}" not in r.stderr


def test_own_pid_dir_itself_ignored(e):
    d = e.proc / str(SELF)
    (d / "cwd").unlink()
    (d / "cwd").symlink_to(SEALED)
    assert e.check().returncode == 0


def test_no_log_line_holds_a_path_or_name(e):
    secret = "ACME-private-project"
    e.add_proc(100, cwd=f"{SEALED}/{secret}", fds=[f"{WS}/{secret}/f"], maps=[f"{WS}/{secret}/lib.so"])
    e.add_proc(101, root=WS)
    r = e.check()
    assert r.returncode == 20
    assert secret not in r.stderr and secret not in r.stdout
    for line in r.stderr.splitlines():
        assert "/" not in line.replace("quiesce:", ""), line
        assert line.startswith("quiesce: ")
    assert {"pid 100 holds cwd", "pid 100 holds fd", "pid 100 holds map", "pid 101 holds root"} <= set(
        ln.removeprefix("quiesce: ") for ln in r.stderr.splitlines())


def test_check_calls_only_systemctl_show(e):
    e.add_proc(100, cwd=SEALED)
    e.check()
    calls = e.log.read_text().splitlines()
    assert calls and all(c.startswith("systemctl show -p ActiveState --value ") for c in calls), calls
    assert not e.state.exists()


def test_check_writes_no_file(e):
    before = sorted(p for p in e.tmp.rglob("*") if p.is_file() and "proc" not in p.parts)
    e.check()
    e.check()
    after = sorted(p for p in e.tmp.rglob("*") if p.is_file() and "proc" not in p.parts)
    assert before == after


def test_script_still_has_no_forbidden_words():
    text = SCRIPT.read_text()
    for word in ("kill", "systemctl kill", "--force"):
        assert word not in text, word
    assert "set -euo pipefail" in text


def test_syntax_is_clean():
    assert subprocess.run([BASH, "-n", str(SCRIPT)]).returncode == 0


def test_usage_lists_check(e):
    r = e.run("bogus")
    assert r.returncode == 2 and "check" in r.stderr
