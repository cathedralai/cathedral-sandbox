"""AB#1162: a room whose sentry hangs is killed from the guest, and a stuck delete is visible.

On 2 Dec a room ran a FUSE server under `unshare -Urm` that wedged its gVisor sentry. Every
docker kill then timed out, the record stayed "deleting" (hidden, counted, holding a slot)
for 48 h, and only a guest restart ended it. Now a delete whose docker kill is still not
confirmed CATHEDRAL_SANDBOX_FORCE_KILL_AFTER seconds in SIGKILLs the room's runsc processes
from the guest, and /v1/quota counts rooms deleting over 10 minutes.

The provider tests run the real GC against the fake docker CLI, a fake /proc tree and a
recorded kill; one test kills a real process through the real /proc (Linux only).
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
import uuid
from datetime import timedelta
from pathlib import Path

import pytest

import cathedral.sandbox_guest as guest
from cathedral.sandbox_api import CreateSandboxRequest, ImageSource, Resources
from cathedral.sandbox_guest import DockerGuestProvider, kill_runsc_room, runsc_room_processes
from tests.fake_docker_cli import FakeDocker, install

REPO = Path(__file__).resolve().parents[1]


def _cid() -> str:
    return uuid.uuid4().hex + uuid.uuid4().hex


class FakeProc:
    """A /proc tree with only the files the scan reads, and a kill that ends what it signals."""

    def __init__(self, root: Path) -> None:
        self.root = root
        root.mkdir()
        self.signals: list[tuple[int, int]] = []
        self.survivors: set[int] = set()  # pids a SIGKILL does not end (stuck in the host kernel)
        self.refuse = False

    def add(self, pid: int, argv: list[str], *, start: str = "4242", state: str = "S") -> None:
        d = self.root / str(pid)
        d.mkdir()
        (d / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
        name = Path(argv[0]).name[:15]
        rest = [state] + ["0"] * 18 + [start] + ["0"] * 10
        (d / "stat").write_text(f"{pid} ({name}) {' '.join(rest)}\n")

    def add_room(self, cid: str, *, sentry: int, gofer: int) -> None:
        bundle = f"--bundle=/run/containerd/io.containerd.runtime.v2.task/pool-room-r1/{cid}"
        self.add(sentry, ["runsc-sandbox", "--root=/run/containerd/runc/pool-room-r1", "boot", bundle, cid])
        self.add(gofer, ["runsc-gofer", "--root=/run/containerd/runc/pool-room-r1", "gofer", bundle])

    def kill(self, proc: Path, pid: int, start: str) -> None:
        """The _sigkill_pinned contract on this tree: only the process that started at *start*."""
        assert proc == self.root
        if self.refuse:
            raise PermissionError(1, "Operation not permitted")
        if guest._proc_start_time(proc, pid) != start:  # noqa: SLF001
            return
        self.signals.append((pid, signal.SIGKILL))
        if pid not in self.survivors:
            # The parent has not reaped it yet: a zombie, which holds no memory.
            stat = self.root / str(pid) / "stat"
            head, _, tail = stat.read_text().rpartition(")")
            stat.write_text(head + ") Z" + tail[2:])


# ---------------------------------------------------------------- the /proc scan and kill

def test_scan_finds_only_this_rooms_runsc_processes(tmp_path) -> None:
    proc = FakeProc(tmp_path / "proc")
    cid, other = _cid(), _cid()
    proc.add_room(cid, sentry=100, gofer=101)
    proc.add_room(other, sentry=200, gofer=201)
    proc.add(300, ["sleep", cid])  # names the room but is not runsc
    proc.add(301, ["/usr/local/bin/runsc", "kill", cid, "9"])  # the runsc CLI a hung docker kill left
    proc.add(302, ["runsc-sandbox", "boot", cid], state="Z")  # already a zombie
    (proc.root / "self").mkdir()
    assert runsc_room_processes(cid, proc=proc.root) == {100: "4242", 101: "4242"}
    # A short ref could be a prefix of another room's id: never a match.
    assert runsc_room_processes(cid[:12], proc=proc.root) == {}
    assert runsc_room_processes(cid, proc=tmp_path / "no-proc") == {}


def test_scan_drops_a_pid_recycled_while_it_read_the_cmdline(tmp_path, monkeypatch) -> None:
    proc = FakeProc(tmp_path / "proc")
    cid = _cid()
    proc.add_room(cid, sentry=100, gofer=101)
    real = guest._proc_start_time  # noqa: SLF001
    reads: dict[int, int] = {}

    def start_time(root: Path, pid: int) -> str | None:
        # pid 100: the sentry when its argv was read, another process by the next stat read.
        reads[pid] = reads.get(pid, 0) + 1
        return "9999" if pid == 100 and reads[pid] > 1 else real(root, pid)

    monkeypatch.setattr(guest, "_proc_start_time", start_time)
    assert runsc_room_processes(cid, proc=proc.root) == {101: "4242"}


def test_kill_signals_both_and_waits_for_them_to_go(tmp_path) -> None:
    proc = FakeProc(tmp_path / "proc")
    cid = _cid()
    proc.add_room(cid, sentry=100, gofer=101)
    proc.add_room(_cid(), sentry=200, gofer=201)
    assert kill_runsc_room(cid, timeout=1.0, proc=proc.root, kill=proc.kill) == "killed"
    assert sorted(proc.signals) == [(100, signal.SIGKILL), (101, signal.SIGKILL)]


@pytest.mark.parametrize(
    ("setup", "outcome"),
    [
        ("none", "not_found"),
        ("refuse", "refused"),
        ("survive", "outlived"),
    ],
)
def test_kill_says_why_it_did_not_free_the_room(tmp_path, setup, outcome) -> None:
    proc = FakeProc(tmp_path / "proc")
    cid = _cid()
    if setup != "none":
        proc.add_room(cid, sentry=100, gofer=101)
    proc.refuse = setup == "refuse"
    if setup == "survive":
        proc.survivors = {100}
    assert kill_runsc_room(cid, timeout=0.3, proc=proc.root, kill=proc.kill) == outcome


def test_a_pid_taken_by_another_process_is_never_signalled(tmp_path) -> None:
    proc = FakeProc(tmp_path / "proc")
    cid = _cid()
    proc.add_room(cid, sentry=100, gofer=101)
    seen: list[tuple[int, str]] = []

    def kill(root: Path, pid: int, start: str) -> None:
        if pid == 100:
            # Between the scan and the kill the sentry exits and its pid goes to another process.
            (root / "100" / "stat").write_text("100 (bash) S " + " ".join(["0"] * 18 + ["9999"] + ["0"] * 10) + "\n")
        seen.append((pid, start))
        proc.kill(root, pid, start)

    assert kill_runsc_room(cid, timeout=1.0, proc=proc.root, kill=kill) == "killed"
    # The kill gets the start time of the scan, so the new owner of pid 100 is spared.
    assert sorted(seen) == [(100, "4242"), (101, "4242")]
    assert proc.signals == [(101, signal.SIGKILL)]


@pytest.mark.skipif(not Path("/proc/self/stat").exists(), reason="needs a Linux /proc")
def test_kill_ends_a_real_process_named_like_a_sentry(tmp_path) -> None:
    cid = _cid()
    sentry = tmp_path / "runsc-sandbox"  # argv[0] as runsc names its sandbox process
    sentry.symlink_to(Path(sys.executable).resolve())
    child = subprocess.Popen([str(sentry), "-c", "import time; time.sleep(120)", f"--bundle=/run/x/{cid}", cid])
    try:
        deadline = time.monotonic() + 10
        while not runsc_room_processes(cid) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert list(runsc_room_processes(cid)) == [child.pid]
        assert kill_runsc_room(cid, timeout=5.0) == "killed"
        assert child.wait(timeout=5) == -signal.SIGKILL
    finally:
        child.kill()
        child.wait()


@pytest.mark.skipif(not hasattr(os, "pidfd_open"), reason="needs Linux pidfds")
def test_pinned_kill_spares_a_process_with_another_start_time() -> None:
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    try:
        start = guest._proc_start_time(Path("/proc"), child.pid)  # noqa: SLF001
        assert start is not None
        # The pid now names a process that started at another time: never signalled.
        guest._sigkill_pinned(Path("/proc"), child.pid, str(int(start) + 1))  # noqa: SLF001
        with pytest.raises(subprocess.TimeoutExpired):
            child.wait(timeout=0.5)
        guest._sigkill_pinned(Path("/proc"), child.pid, start)  # noqa: SLF001
        assert child.wait(timeout=5) == -signal.SIGKILL
    finally:
        child.kill()
        child.wait()


# ---------------------------------------------------------------- the GC

@pytest.fixture
def fake(tmp_path, monkeypatch) -> FakeDocker:
    docker = install(tmp_path, monkeypatch)
    docker.add_image("alpine:3.20")
    monkeypatch.setenv("CATHEDRAL_SANDBOX_KILL_TIMEOUT", "0.3")
    monkeypatch.setenv("CATHEDRAL_SANDBOX_RM_TIMEOUT", "0.5")
    monkeypatch.setenv("CATHEDRAL_SANDBOX_FORCE_KILL_TIMEOUT", "1")
    monkeypatch.delenv("CATHEDRAL_SANDBOX_FORCE_KILL_AFTER", raising=False)
    return docker


def _provider(tmp_path: Path) -> tuple[DockerGuestProvider, FakeProc]:
    provider = DockerGuestProvider()
    proc = FakeProc(tmp_path / "proc")
    provider._proc_root = proc.root  # noqa: SLF001
    provider._kill_process = proc.kill  # noqa: SLF001
    return provider, proc


def _create(provider: DockerGuestProvider) -> str:
    req = CreateSandboxRequest(
        image=ImageSource(image="alpine:3.20"), resources=Resources(vcpu=1, memory_gib=1), labels={}
    )
    return provider.create(req, api_key="k", idempotency=None, body_digest=uuid.uuid4().hex)["id"]


def _age(provider: DockerGuestProvider, sid: str, seconds: float) -> None:
    """Move a leaving record's delete *seconds* into the past."""
    with provider._inner._lock:  # noqa: SLF001
        rec = provider._inner._sandboxes[sid]  # noqa: SLF001
        rec.deleted_at = rec.deleted_at - timedelta(seconds=seconds)


def _usage(provider: DockerGuestProvider) -> dict:
    return provider.quota()["usage"]


def test_wedged_room_is_force_killed_and_frees_its_slot(fake: FakeDocker, tmp_path) -> None:
    provider, proc = _provider(tmp_path)
    try:
        sid = _create(provider)
        (cid,) = fake.containers
        proc.add_room(cid, sentry=100, gofer=101)
        proc.add_room(_cid(), sentry=200, gofer=201)  # another room, never touched
        # The sentry hangs: docker kill never returns, docker rm -f (which kills first) neither.
        fake.set(kill_hang={cid: 1000}, rm_hang={cid: 2})

        provider.delete(sid)
        # Inside the grace: the DELETE itself never escalates.
        assert proc.signals == []
        usage = _usage(provider)
        assert usage["deleting_sandboxes"] == 1 and usage["resident_sandboxes"] == 1

        _age(provider, sid, 61)
        provider.sweep()

        assert sorted(proc.signals) == [(100, signal.SIGKILL), (101, signal.SIGKILL)]
        usage = _usage(provider)
        # The kill is confirmed from /proc: the room leaves resident quota as after a docker kill.
        assert usage["deleting_sandboxes"] == 0
        assert usage["resident_sandboxes"] == 0
        assert usage["removing_sandboxes"] == 1
        assert provider.has_record(sid)  # docker rm has not confirmed yet (AB#815)

        provider.sweep()  # a stopped room is not killed again; docker rm now confirms
        assert sorted(proc.signals) == [(100, signal.SIGKILL), (101, signal.SIGKILL)]
        assert not provider.has_record(sid) and fake.containers == {}
    finally:
        provider.close()


@pytest.mark.parametrize("setup", ["no_runsc_process", "refused", "outlived"])
def test_unproven_forced_kill_keeps_the_room_deleting_and_counted(fake: FakeDocker, tmp_path, setup) -> None:
    provider, proc = _provider(tmp_path)
    try:
        sid = _create(provider)
        (cid,) = fake.containers
        if setup != "no_runsc_process":
            proc.add_room(cid, sentry=100, gofer=101)
        proc.refuse = setup == "refused"
        if setup == "outlived":
            proc.survivors = {100}
        fake.set(kill_hang={cid: 1000}, rm_hang={cid: 1000})
        provider.delete(sid)
        _age(provider, sid, 61)
        provider.sweep()
        usage = _usage(provider)
        assert usage["deleting_sandboxes"] == 1 and usage["resident_sandboxes"] == 1
        assert usage["removing_sandboxes"] == 0
    finally:
        provider.close()


def test_a_confirmed_docker_kill_never_escalates(fake: FakeDocker, tmp_path) -> None:
    provider, proc = _provider(tmp_path)
    try:
        sid = _create(provider)
        (cid,) = fake.containers
        proc.add_room(cid, sentry=100, gofer=101)
        fake.set(rm_hang={cid: 1})
        provider.delete(sid)
        _age(provider, sid, 3600)
        provider.sweep()
        assert proc.signals == []
        assert not provider.has_record(sid)
    finally:
        provider.close()


# ---------------------------------------------------------------- the alert signal

def test_quota_reports_rooms_stuck_deleting(fake: FakeDocker, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("CATHEDRAL_SANDBOX_FORCE_KILL_AFTER", "100000")  # the forced kill stays out of it
    provider, _proc = _provider(tmp_path)
    try:
        usage = _usage(provider)
        assert usage["deleting_stuck_sandboxes"] == 0 and usage["oldest_deleting_seconds"] == 0
        old, young = _create(provider), _create(provider)
        fake.set(kill_hang={c: 1000 for c in fake.containers}, rm_hang={c: 1000 for c in fake.containers})
        provider.delete(old)
        provider.delete(young)
        _age(provider, old, 11 * 60)
        _age(provider, young, 5 * 60)
        usage = _usage(provider)
        assert usage["deleting_sandboxes"] == 2
        assert usage["deleting_stuck_sandboxes"] == 1
        assert 11 * 60 <= usage["oldest_deleting_seconds"] < 12 * 60
        assert isinstance(usage["oldest_deleting_seconds"], int)
    finally:
        provider.close()


def test_a_stopped_room_is_not_stuck_deleting(fake: FakeDocker, tmp_path) -> None:
    provider, _proc = _provider(tmp_path)
    try:
        sid = _create(provider)
        (cid,) = fake.containers
        fake.set(rm_hang={cid: 1000})  # killed, but docker rm never ends: out of quota, not stuck
        provider.delete(sid)
        _age(provider, sid, 3600)
        usage = _usage(provider)
        assert usage["removing_sandboxes"] == 1
        assert usage["deleting_stuck_sandboxes"] == 0 and usage["oldest_deleting_seconds"] == 0
    finally:
        provider.close()


# ---------------------------------------------------------------- the kit

def test_the_api_unit_may_kill_a_rooms_sandbox() -> None:
    unit = (REPO / "room-kit/install.sh").read_text()
    assert "AmbientCapabilities=CAP_SYS_ADMIN CAP_KILL\n" in unit
    assert "CapabilityBoundingSet=CAP_SYS_ADMIN CAP_KILL\n" in unit
