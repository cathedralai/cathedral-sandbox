"""Key handover 2C-2b task 3: VolumeAgent.freeze / thaw / has_rooms. No restic, no network."""

from __future__ import annotations

import threading

import pytest

from cathedral import volume_agent as va


@pytest.fixture
def agent(monkeypatch, tmp_path):
    monkeypatch.setattr(va, "restic_version", lambda _: va.RESTIC_VERSION)
    a = va.VolumeAgent(None, None, None, "http://127.0.0.1:1", "stubbed", str(tmp_path))
    a.calls = []
    a._attach = lambda grant, target, workspace_root=None: a.calls.append("attach") or {"ok": 1}
    a._commit = lambda volume_id: a.calls.append("commit") or {"ok": 1}
    return a


def _timer(agent):
    t = va.CommitTimer(agent, 3600)
    agent.timer = t
    return t


def _run(fn):
    done = threading.Event()
    threading.Thread(target=lambda: (fn(), done.set()), daemon=True).start()
    return done


def test_freeze_blocks_attach_and_commit_and_thaw_restores_both(agent):
    timer = _timer(agent)
    assert agent.freeze(1) is True
    assert timer._paused.is_set()
    a, c = _run(lambda: agent.attach({}, "t")), _run(lambda: agent.commit("v"))
    assert not a.wait(0.3) and not c.wait(0.1)
    assert agent.calls == []
    agent.thaw()
    assert a.wait(5) and c.wait(5)
    assert sorted(agent.calls) == ["attach", "commit"]
    assert not timer._paused.is_set()


def test_freeze_timeout_when_another_holder_has_lock_restarts_timer(agent):
    timer = _timer(agent)
    with agent._lock:
        assert agent.freeze(0.2) is False
    assert not timer._paused.is_set()
    assert agent._frozen is False
    assert agent.freeze(1) is True  # nothing left half stopped: a later freeze works
    agent.thaw()


def test_freeze_lock_acquire_raises_resumes_timer_and_later_freeze_works(agent):
    timer = _timer(agent)
    real = agent._lock

    class Boom:
        def acquire(self, timeout=-1):
            raise RuntimeError("acquire failed")

    agent._lock = Boom()
    with pytest.raises(RuntimeError):
        agent.freeze(1)
    assert not timer._paused.is_set()
    assert agent._frozen is False
    agent._lock = real
    assert agent.freeze(1) is True
    agent.thaw()


def test_freeze_timeout_keeps_a_timer_paused_by_someone_else(agent):
    timer = _timer(agent)
    timer.pause()
    with agent._lock:
        assert agent.freeze(0.1) is False
    assert timer._paused.is_set()


def test_double_thaw_and_thaw_when_not_frozen(agent):
    timer = _timer(agent)
    agent.thaw()
    assert agent._lock.acquire(timeout=0.1)
    agent._lock.release()
    assert agent.freeze(1)
    agent.thaw()
    agent.thaw()
    assert agent._lock.acquire(timeout=0.1)
    agent._lock.release()
    assert not timer._paused.is_set()


def test_freeze_twice_is_true_and_one_thaw_frees(agent):
    timer = _timer(agent)
    assert agent.freeze(1) and agent.freeze(0.1)
    agent.thaw()
    assert agent._lock.acquire(timeout=0.1)
    agent._lock.release()
    assert not timer._paused.is_set()


def test_freeze_without_a_timer(agent):
    assert agent.timer is None
    assert agent.freeze(1) is True
    agent.thaw()
    assert agent.attach({}, "t") == {"ok": 1}


def test_paused_timer_tick_commits_nothing(agent):
    timer = _timer(agent)
    agent.mounts["v"] = {}
    agent.commit_if_changed = lambda vid: agent.calls.append("tick")
    timer.pause()
    timer.tick()
    assert agent.calls == []
    timer.resume()
    timer.tick()
    assert agent.calls == ["tick"]


def test_has_rooms(agent):
    assert agent.has_rooms() is False
    assert agent.has_rooms(lambda: []) is False
    assert agent.has_rooms(lambda: ["room-1"]) is True
    agent.mounts["v"] = {}
    assert agent.has_rooms() is True


def test_front_routes_wire_timer_to_agent(agent):
    t = va.CommitTimer(agent, 0)
    va.FrontRoutes(agent, "/tmp", t)
    assert agent.timer is t
