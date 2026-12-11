"""Key handover 2C-2b task 5c: handover_quiet_scan.py run directly, on a made-up /proc tree. Fakes only."""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCAN = Path(__file__).resolve().parent.parent / "room-kit" / "sealed" / "handover_quiet_scan.py"
SEALED = "/srv/sealed-data"
WS = "/srv/room-a/workspaces"
SELF = 4242


class Tree:
    def __init__(self, tmp: Path):
        self.proc = tmp / "proc"
        self.proc.mkdir()
        self.add(1, ppid=0, cwd="/")
        self.add(SELF, ppid=1, cwd="/tmp")

    def add(self, pid, ppid=1, cwd="/", root="/", fds=(), maps=(), state="S"):
        d = self.proc / str(pid)
        d.mkdir()
        (d / "stat").write_text(f"{pid} (some name) {state} {ppid} 0 0\n")
        (d / "cwd").symlink_to(cwd)
        (d / "root").symlink_to(root)
        (d / "fd").mkdir()
        for i, t in enumerate(fds):
            (d / "fd" / str(i + 3)).symlink_to(t)
        (d / "maps").write_text("".join(f"7f0000000000-7f0000001000 r--p 00000000 08:01 12345    {m}\n" for m in maps))
        return d

    def scan(self, *mounts, self_pid=SELF):
        mounts = mounts or (SEALED, WS)
        return subprocess.run([sys.executable, "-I", str(SCAN), str(self.proc), str(self_pid), *mounts],
                              capture_output=True, text=True, timeout=30)


@pytest.fixture
def t(tmp_path):
    return Tree(tmp_path)


def lines(r):
    return r.stdout.splitlines()


def test_clean(t):
    t.add(100, cwd="/home/x", fds=["/var/log/a", "socket:[1]"], maps=["/usr/lib/libc.so"])
    r = t.scan()
    assert r.returncode == 0 and r.stdout == "" and r.stderr == ""


def test_kernel_thread_shape_is_clean(t):
    # Measured on Linux 7.0 as root: 545 of 545 kernel threads answer cwd "/", root "/", 0 fds.
    # No exe link either; the scan does not read exe.
    d = t.add(2, ppid=0, cwd="/", root="/")
    assert not (d / "exe").exists() and list((d / "fd").iterdir()) == []
    r = t.scan()
    assert r.returncode == 0 and r.stdout == "" and r.stderr == ""


@pytest.mark.parametrize("mount", [SEALED, WS])
@pytest.mark.parametrize("kind", ["cwd", "root", "fd", "map"])
@pytest.mark.parametrize("where", ["equal", "below"])
def test_each_kind_on_each_mount(t, kind, mount, where):
    path = mount if where == "equal" else mount + "/deep/file"
    kw = {"cwd": {"cwd": path}, "root": {"root": path}, "fd": {"fds": [path]}, "map": {"maps": [path]}}[kind]
    t.add(100, **kw)
    r = t.scan()
    assert r.returncode == 20, r.stderr
    assert lines(r) == [f"pid 100 holds {kind}"]


def test_several_kinds_in_one_pid_and_several_pids(t):
    t.add(100, cwd=SEALED, root=WS, fds=[WS + "/a"], maps=[SEALED + "/b"])
    t.add(101, root=WS)
    r = t.scan()
    assert r.returncode == 20
    assert lines(r) == ["pid 100 holds cwd", "pid 100 holds root", "pid 100 holds fd", "pid 100 holds map",
                        "pid 101 holds root"]


@pytest.mark.parametrize("path", [SEALED + "-old", SEALED + "x/a", "/srv/sealed", WS + "-old/a", "/srv/room-a/workspacesX",
                                  "/srv/room-a", "/data" + SEALED])
def test_same_letters_path_is_not_under(t, path):
    t.add(100, cwd=path, root=path, fds=[path], maps=[path])
    r = t.scan()
    assert r.returncode == 0 and r.stdout == ""


def test_mount_given_once_is_the_only_one_checked(t):
    t.add(100, cwd=WS)
    assert t.scan(SEALED).returncode == 0
    assert t.scan(WS).returncode == 20


def test_map_path_with_spaces(t):
    t.add(100, maps=[WS + "/my file (1).so"])
    assert lines(t.scan()) == ["pid 100 holds map"]


def test_vanished_pid_is_fine(t):
    t.add(100, cwd=SEALED)
    shutil.rmtree(t.proc / "100" / "fd")
    (t.proc / "100" / "stat").unlink()
    r = t.scan()
    assert r.returncode == 0 and r.stdout == ""


def test_pid_dir_without_anything_is_fine(t):
    (t.proc / "100").mkdir()
    assert t.scan().returncode == 0


def test_zombie_is_fine(t):
    d = t.add(100, state="Z")
    (d / "cwd").unlink()
    (d / "root").unlink()
    assert t.scan().returncode == 0


def test_fd_closed_during_read_is_fine(t):
    d = t.add(100, fds=["/var/x"])
    (d / "fd" / "9").symlink_to("/nowhere")
    assert t.scan().returncode == 0


@pytest.mark.parametrize("what", ["cwd", "root", "fd", "maps"])
def test_unreadable_entry(t, what):
    d = t.add(100)
    if what in ("cwd", "root"):
        (d / what).unlink()
        (d / what).write_text("not a link")
    elif what == "fd":
        (d / "fd" / "5").write_text("x")
    else:
        (d / "maps").unlink()
        (d / "maps").symlink_to("/nowhere/gone")
    r = t.scan()
    assert r.returncode == 20, r.stderr
    assert lines(r) == ["pid 100 unreadable"]


def test_unreadable_wins_over_a_hold_found_earlier_in_that_pid(t):
    d = t.add(100, cwd=SEALED)
    (d / "fd" / "5").write_text("x")
    assert lines(t.scan()) == ["pid 100 unreadable"]


def test_self_and_children_skipped(t):
    t.add(SELF + 1, ppid=SELF, cwd=SEALED)
    t.add(SELF + 2, ppid=SELF + 1, fds=[WS + "/x"])
    assert t.scan().returncode == 0
    t.add(SELF + 3, ppid=1, cwd=SEALED)
    assert lines(t.scan()) == [f"pid {SELF + 3} holds cwd"]


def test_self_itself_skipped(t):
    d = t.proc / str(SELF)
    (d / "cwd").unlink()
    (d / "cwd").symlink_to(SEALED)
    assert t.scan().returncode == 0


def test_parents_count(t):
    t.add(4000, ppid=1, fds=[WS + "/x"])
    (t.proc / str(SELF) / "stat").write_text(f"{SELF} (quiesce) S 4000 0 0\n")
    r = t.scan()
    assert r.returncode == 20
    assert lines(r) == ["pid 4000 holds fd"]


def test_parent_loop_does_not_hang(t):
    t.add(100, ppid=101, cwd=SEALED)
    t.add(101, ppid=100)
    r = t.scan()
    assert r.returncode == 20 and lines(r) == ["pid 100 holds cwd"]


def test_stat_name_with_brackets_and_spaces(t):
    t.add(100, ppid=SELF, cwd=SEALED)
    (t.proc / "100" / "stat").write_text(f"100 (a) S )) S {SELF} 0 0\n")
    assert t.scan().returncode == 0


def test_non_numeric_entries_ignored(t):
    (t.proc / "self").symlink_to(t.proc / "1")
    (t.proc / "cpuinfo").write_text("x")
    assert t.scan().returncode == 0


def test_no_path_or_name_in_any_output(t):
    secret = "ACME-private-project"
    t.add(100, cwd=f"{SEALED}/{secret}", fds=[f"{WS}/{secret}/f"], maps=[f"{WS}/{secret}/lib.so"])
    t.add(101, root=WS)
    d = t.add(102)
    (d / "fd" / "5").write_text(secret)
    r = t.scan()
    assert r.returncode == 20
    assert secret not in r.stdout and secret not in r.stderr
    for ln in lines(r):
        assert ln.startswith("pid ") and "/" not in ln


@pytest.mark.parametrize("args", [[], ["x"], ["x", "1"], ["x", "abc", "/m"], ["/nonexistent-proc", "1", "/m"], ["x", "1", "relative"]])
def test_bad_use_is_exit_2(tmp_path, args):
    r = subprocess.run([sys.executable, "-I", str(SCAN), *([str(tmp_path)] + args[1:] if args[:1] == ["x"] else args)],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 2 and r.stdout == ""


def test_writes_nothing(t, tmp_path):
    before = sorted(p for p in tmp_path.rglob("*"))
    t.add(100, cwd=SEALED)
    t.scan()
    t.scan()
    assert sorted(p for p in tmp_path.rglob("*") if "100" not in p.parts) == [p for p in before]


def test_standard_library_only():
    text = SCAN.read_text()
    imports = {ln.split()[1].split(".")[0] for ln in text.splitlines() if ln.startswith(("import ", "from "))}
    assert imports <= {"__future__", "os", "sys"}
    for word in ("subprocess", "kill", "open(f\"{proc}/{pid}/stat\", \"w", "unlink", "remove"):
        assert word not in text, word
