"""Key handover 2C-2b task 3b: precheck, freeze_checked, Budget. Real VolumeAgent, fake clock, no sleeps."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("handover_precheck", ROOT / "room-kit" / "handover_precheck.py")
hp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hp)

from cathedral import volume_agent as va  # noqa: E402


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


@pytest.fixture
def agent(monkeypatch, tmp_path):
    monkeypatch.setattr(va, "restic_version", lambda _: va.RESTIC_VERSION)
    a = va.VolumeAgent(None, None, None, "http://127.0.0.1:1", "stubbed", str(tmp_path))
    a._attach = lambda grant, target, workspace_root=None: {"ok": 1}
    a.freeze_calls = 0
    real = a.freeze

    def counted(timeout_s=20):
        a.freeze_calls += 1
        return real(timeout_s=timeout_s)

    a.freeze = counted
    return a


def _ok():
    return True


def _no():
    return False


def _boom():
    raise RuntimeError("x")


# Budget
def test_budget_fake_clock():
    c = Clock()
    b = hp.Budget(120, clock=c)
    assert b.remaining() == 120 and not b.expired()
    assert b.step(20) == 20
    c.t += 110
    assert b.remaining() == 10 and b.step(20) == 10 and b.step(5) == 5
    c.t += 10
    assert b.remaining() == 0 and b.expired()
    c.t += 1000
    assert b.remaining() == 0 and b.step(20) == 0


def test_budget_default_is_120():
    assert 119 < hp.Budget().remaining() <= 120


# precheck
def test_answers_shape():
    assert hp.NOT_READY == (503, {"error": "handover_not_ready"})
    assert hp.ROOMS_RUNNING == (409, {"error": "handover_rooms_running"})
    assert hp.QUIESCE_FAILED("x") == (503, {"error": "handover_quiesce_failed", "stage": "x"})


def test_precheck_ready(agent):
    assert hp.precheck(agent, lambda: [], _ok, _ok) is None


def test_precheck_not_mounted_or_api_down(agent):
    assert hp.precheck(agent, lambda: [], _no, _ok) == hp.NOT_READY
    assert hp.precheck(agent, lambda: [], _ok, _no) == hp.NOT_READY


def test_precheck_rooms_running_container_or_mount(agent):
    assert hp.precheck(agent, lambda: ["room-1"], _ok, _ok) == hp.ROOMS_RUNNING
    agent.mounts["v"] = {}
    assert hp.precheck(agent, lambda: [], _ok, _ok) == hp.ROOMS_RUNNING


def test_precheck_not_ready_beats_rooms(agent):
    assert hp.precheck(agent, lambda: ["r"], _no, _ok) == hp.NOT_READY


@pytest.mark.parametrize("which", ["mounted", "api", "containers"])
def test_precheck_exception_is_not_ready(agent, which):
    args = {"mounted": _ok, "api": _ok, "containers": lambda: []}
    args[which] = _boom
    assert hp.precheck(agent, args["containers"], args["mounted"], args["api"]) == hp.NOT_READY


def test_precheck_touches_nothing(agent):
    assert hp.precheck(agent, lambda: [], _ok, _ok) is None
    assert hp.precheck(agent, lambda: ["r"], _ok, _ok) == hp.ROOMS_RUNNING
    assert agent.freeze_calls == 0 and agent._frozen is False
    assert agent._lock.acquire(timeout=0.1)
    agent._lock.release()


# freeze_checked
def test_freeze_checked_frozen_and_empty(agent):
    assert hp.freeze_checked(agent, lambda: [], hp.Budget(120)) is None
    assert agent._frozen is True
    agent.thaw()
    assert agent._frozen is False


def test_freeze_checked_budget_expired_no_freeze(agent):
    c = Clock()
    b = hp.Budget(5, clock=c)
    c.t += 5
    assert hp.freeze_checked(agent, lambda: [], b) == hp.QUIESCE_FAILED("budget")
    assert agent.freeze_calls == 0


def test_freeze_checked_uses_step_of_budget(agent):
    seen = []
    agent.freeze = lambda timeout_s=20: seen.append(timeout_s) or True
    agent.thaw = lambda: None
    c = Clock()
    b = hp.Budget(120, clock=c)
    c.t += 110
    assert hp.freeze_checked(agent, lambda: [], b) is None
    assert seen == [10]


def test_freeze_timeout_short_budget_timer_running(agent):
    timer = va.CommitTimer(agent, 3600)
    agent.timer = timer
    c = Clock()
    b = hp.Budget(0.2, clock=c)  # fake clock never moves: not expired, step = 0.2
    with agent._lock:
        assert hp.freeze_checked(agent, lambda: [], b) == hp.QUIESCE_FAILED("freeze")
    assert not timer._paused.is_set()
    assert agent._frozen is False


def test_freeze_exception_is_freeze_failed(agent):
    agent.freeze = lambda timeout_s=20: _boom()
    assert hp.freeze_checked(agent, lambda: [], hp.Budget(120)) == hp.QUIESCE_FAILED("freeze")


def test_freeze_exception_leaves_agent_usable(agent):
    timer = va.CommitTimer(agent, 3600)
    agent.timer = timer
    agent.freeze = lambda timeout_s=20: _boom()
    assert hp.freeze_checked(agent, lambda: [], hp.Budget(120)) == hp.QUIESCE_FAILED("freeze")
    assert not timer._paused.is_set()
    assert agent._frozen is False
    assert agent._lock.acquire(timeout=1)  # lock is free: attach would work
    agent._lock.release()
    assert agent._attach(None, None) == {"ok": 1}


def test_race_room_lands_between_checks_ends_thawed(agent):
    timer = va.CommitTimer(agent, 3600)
    agent.timer = timer
    assert hp.precheck(agent, lambda: [], _ok, _ok) is None  # first check: zero rooms
    state = {"n": 0}

    def containers():
        state["n"] += 1
        return ["room-late"] if state["n"] >= 1 else []

    assert hp.freeze_checked(agent, containers, hp.Budget(120)) == hp.ROOMS_RUNNING
    assert agent._frozen is False
    assert not timer._paused.is_set()
    assert agent.attach({}, "t") == {"ok": 1}  # attach works again


def test_race_attach_mount_lands_between_checks_ends_thawed(agent):
    real = agent.freeze

    def freeze_then_mount(timeout_s=20):
        ok = real(timeout_s=timeout_s)
        agent.mounts["v"] = {}
        return ok

    agent.freeze = freeze_then_mount
    assert hp.freeze_checked(agent, lambda: [], hp.Budget(120)) == hp.ROOMS_RUNNING
    assert agent._frozen is False
    assert agent.attach({}, "t") == {"ok": 1}


def test_second_check_exception_thaws_and_not_ready(agent):
    calls = {"n": 0}

    def containers():
        calls["n"] += 1
        raise RuntimeError("docker down")

    assert hp.freeze_checked(agent, containers, hp.Budget(120)) == hp.NOT_READY
    assert agent._frozen is False
    assert agent.attach({}, "t") == {"ok": 1}


# package_missing: the installed cathedral package must have what a handover calls.
def test_package_missing_is_empty_for_the_checkouts_real_package():
    from cathedral import snapshot_seal
    assert hp.package_missing(snapshot_seal, va.VolumeAgent) == []


def test_package_missing_names_all_four_for_an_old_package():
    class OldSeal:
        @staticmethod
        def seal_dek_x25519(dek, recipient_public_b64, *, source_hotel):
            return {}

        @staticmethod
        def open_dek_x25519(wrap, private_raw, *, source_hotel):
            return b""

    class OldAgent:
        pass

    assert hp.package_missing(OldSeal, OldAgent) == [
        "seal_dek_x25519(purpose)", "open_dek_x25519(purpose)", "freeze", "has_rooms"]


def test_package_missing_never_raises_on_what_it_cannot_inspect():
    class Opaque:
        def __getattr__(self, name):
            raise RuntimeError("no")

    assert hp.package_missing(Opaque(), Opaque()) == [
        "seal_dek_x25519(purpose)", "open_dek_x25519(purpose)", "freeze", "has_rooms"]
    assert len(hp.package_missing(None, None)) == 4
    assert len(hp.package_missing(object(), 5)) == 4
