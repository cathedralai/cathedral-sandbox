"""A room stuck in "deleting" frees its slot once its runsc processes are proven gone.

AB#1162 kills a wedged room's runsc sentry and gofer from the guest, but it counts the kill
only when the processes are gone inside FORCE_KILL_TIMEOUT. When the sentry outlived that
wait (a large room takes time to unmap), or when mark_stopped refused the move (the
stopped_deleting cap), every later forced kill found no runsc process and answered
"not_found", which never counted. docker kill kept timing out, so the record stayed
"deleting": hidden from the list, counted in quota, holding a slot until a guest restart.

Now the guest remembers which runsc processes it saw for each leaving room. A later drain
that finds none of them alive, and no runsc process naming the room, counts the room as
killed ("gone"). A room whose processes were never seen still stays counted, and a room
deleting past DELETING_STUCK_AFTER logs one ALERT line.
"""

from __future__ import annotations

import signal

import pytest

from cathedral.sandbox_guest import kill_runsc_room
from tests.fake_docker_cli import FakeDocker, install
from tests.test_ab1162_wedged_room_forced_kill import FakeProc, _age, _cid, _create, _provider, _usage


@pytest.fixture
def fake(tmp_path, monkeypatch) -> FakeDocker:
    docker = install(tmp_path, monkeypatch)
    docker.add_image("alpine:3.20")
    monkeypatch.setenv("CATHEDRAL_SANDBOX_KILL_TIMEOUT", "0.3")
    monkeypatch.setenv("CATHEDRAL_SANDBOX_RM_TIMEOUT", "0.5")
    monkeypatch.setenv("CATHEDRAL_SANDBOX_FORCE_KILL_TIMEOUT", "0.3")
    monkeypatch.delenv("CATHEDRAL_SANDBOX_FORCE_KILL_AFTER", raising=False)
    return docker


def _exit(proc: FakeProc, pid: int) -> None:
    """The process ends late: a zombie now, so it holds no memory."""
    stat = proc.root / str(pid) / "stat"
    head, _, tail = stat.read_text().rpartition(")")
    stat.write_text(head + ") Z" + tail[2:])


# ---------------------------------------------------------------- kill_runsc_room with a memory

def test_seen_processes_all_gone_is_proof(tmp_path) -> None:
    proc = FakeProc(tmp_path / "proc")
    cid = _cid()
    proc.add_room(cid, sentry=100, gofer=101)
    proc.survivors = {100}
    seen: dict[int, str] = {}
    assert kill_runsc_room(cid, timeout=0.2, proc=proc.root, kill=proc.kill, seen=seen) == "outlived"
    assert seen == {100: "4242", 101: "4242"}
    _exit(proc, 100)
    assert kill_runsc_room(cid, timeout=0.2, proc=proc.root, kill=proc.kill, seen=seen) == "gone"


def test_never_seen_is_not_proof(tmp_path) -> None:
    proc = FakeProc(tmp_path / "proc")
    proc.add_room(_cid(), sentry=200, gofer=201)  # another room only
    seen: dict[int, str] = {}
    assert kill_runsc_room(_cid(), timeout=0.2, proc=proc.root, kill=proc.kill, seen=seen) == "not_found"
    assert seen == {}
    assert proc.signals == []


def test_unreadable_proc_is_not_proof(tmp_path) -> None:
    cid = _cid()
    seen = {100: "4242", 101: "4242"}
    assert kill_runsc_room(cid, timeout=0.2, proc=tmp_path / "no-proc", seen=seen) == "not_found"


def test_a_seen_pid_still_alive_is_not_proof(tmp_path) -> None:
    proc = FakeProc(tmp_path / "proc")
    cid = _cid()
    proc.add(100, ["sleep", "1"])  # pid 100 with start 4242 still runs, its argv no longer names the room
    assert kill_runsc_room(cid, timeout=0.2, proc=proc.root, kill=proc.kill, seen={100: "4242"}) == "not_found"
    assert proc.signals == []


# ---------------------------------------------------------------- the GC

def test_sentry_that_outlived_the_forced_kill_frees_the_slot_on_a_later_drain(fake: FakeDocker, tmp_path) -> None:
    provider, proc = _provider(tmp_path)
    try:
        sid = _create(provider)
        (cid,) = fake.containers
        proc.add_room(cid, sentry=100, gofer=101)
        proc.add_room(_cid(), sentry=200, gofer=201)  # another room, never touched
        proc.survivors = {100}  # the sentry takes longer than FORCE_KILL_TIMEOUT to exit
        fake.set(kill_hang={cid: 1000}, rm_hang={cid: 3})
        provider.delete(sid)
        _age(provider, sid, 61)

        provider.sweep()
        usage = _usage(provider)
        assert usage["deleting_sandboxes"] == 1 and usage["resident_sandboxes"] == 1  # not proven yet

        _exit(proc, 100)  # it ends after the wait; docker kill still hangs
        provider.sweep()
        usage = _usage(provider)
        assert usage["deleting_sandboxes"] == 0
        assert usage["resident_sandboxes"] == 0
        assert usage["removing_sandboxes"] == 1
        assert provider.has_record(sid)  # the record goes only when docker rm confirms (AB#815)
        assert {pid for pid, _ in proc.signals} == {100, 101}  # never the other room

        provider.sweep()
        assert not provider.has_record(sid) and fake.containers == {}
    finally:
        provider.close()


def test_a_capped_mark_stopped_is_retried_once_the_kill_is_proven(fake: FakeDocker, tmp_path, monkeypatch) -> None:
    provider, proc = _provider(tmp_path)
    try:
        sid = _create(provider)
        (cid,) = fake.containers
        proc.add_room(cid, sentry=100, gofer=101)
        fake.set(kill_hang={cid: 1000}, rm_hang={cid: 1000})
        provider.delete(sid)
        _age(provider, sid, 61)
        real = provider._inner.mark_stopped  # noqa: SLF001
        monkeypatch.setattr(provider._inner, "mark_stopped", lambda _sid: False)  # noqa: SLF001 - the cap is full
        provider.sweep()
        assert _usage(provider)["deleting_sandboxes"] == 1
        monkeypatch.setattr(provider._inner, "mark_stopped", real)  # noqa: SLF001 - a slot of the cap frees
        provider.sweep()
        usage = _usage(provider)
        assert usage["deleting_sandboxes"] == 0 and usage["resident_sandboxes"] == 0
        assert usage["removing_sandboxes"] == 1
    finally:
        provider.close()


def test_a_room_never_seen_stays_counted_and_alerts_once(fake: FakeDocker, tmp_path, capsys) -> None:
    provider, _proc = _provider(tmp_path)
    try:
        sid = _create(provider)
        (cid,) = fake.containers
        fake.set(kill_hang={cid: 1000}, rm_hang={cid: 1000})
        provider.delete(sid)
        _age(provider, sid, 61)
        provider.sweep()
        assert "ALERT" not in capsys.readouterr().err  # stuck, but not yet past DELETING_STUCK_AFTER
        _age(provider, sid, 600)
        provider.sweep()
        provider.sweep()
        err = capsys.readouterr().err
        assert err.count("ALERT") == 1 and sid in err
        usage = _usage(provider)
        assert usage["deleting_sandboxes"] == 1 and usage["resident_sandboxes"] == 1
    finally:
        provider.close()


def test_the_memory_goes_with_the_record(fake: FakeDocker, tmp_path) -> None:
    provider, proc = _provider(tmp_path)
    try:
        sid = _create(provider)
        (cid,) = fake.containers
        proc.add_room(cid, sentry=100, gofer=101)
        proc.survivors = {100}
        fake.set(kill_hang={cid: 1000}, rm_hang={cid: 2})
        provider.delete(sid)
        _age(provider, sid, 61)
        provider.sweep()
        assert sid in provider._doomed_runsc  # noqa: SLF001
        provider.sweep()  # docker rm confirms
        assert not provider.has_record(sid)
        assert sid not in provider._doomed_runsc and sid not in provider._doomed_alerted  # noqa: SLF001
        assert signal.SIGKILL in {s for _, s in proc.signals}
    finally:
        provider.close()
