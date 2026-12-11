"""Key handover 2C-2b task 8: handover_hook. Fakes only; every call goes into ONE ordered list."""

from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import signal
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "room-kit"))
_spec = importlib.util.spec_from_file_location("handover_hook", ROOT / "room-kit" / "handover_hook.py")
hh = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hh)

KEY = b"KEYBYTES-SECRET-0123456789abcdef"
NONCE = bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90")
SUCC = b"SUCCESSOR-PUBKEY-MARKER-xyz"
CT = "WRAPCIPHERTEXT-MARKER"
WRAP = {"ct": CT, "v": 1}
DETAILS = {"hotel": "h1", "release": "r1"}


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


class Env:
    def __init__(self, rcs=None, rooms=(False, False, False), mounted=True, active=True):
        self.calls = []
        self.logs = []
        self.clock = Clock()
        self.rcs = dict(rcs or {})  # sub -> rc or Exception or callable
        self.rooms = list(rooms)
        self.mounted, self.active = mounted, active
        self.key = bytearray(KEY)
        self.derive_exc = None
        self.wrap_exc = None
        self.thaw_exc = None
        self.freeze_ok = True
        self.agent = self

    # agent
    def has_rooms(self, containers):
        self.calls.append("has_rooms")
        v = self.rooms.pop(0)
        if isinstance(v, Exception):
            raise v
        return v

    def freeze(self, timeout_s=None):
        self.calls.append("freeze")
        return self.freeze_ok

    def thaw(self):
        self.calls.append("thaw")
        if self.thaw_exc:
            raise self.thaw_exc

    # injected
    def data_mounted(self):
        self.calls.append("data_mounted")
        return self.mounted

    def api_active(self):
        self.calls.append("api_active")
        return self.active

    def derive_key(self, timeout_s=None):
        self.calls.append("derive_key")
        if self.derive_exc:
            raise self.derive_exc
        return self.key

    def build_wrap(self, key, details, pub, nonce):
        self.calls.append("build_wrap")
        if self.wrap_exc:
            raise self.wrap_exc
        return WRAP

    def wipe(self, buf):
        self.calls.append("wipe")
        for i in range(len(buf)):
            buf[i] = 0

    def quiesce(self, sub, args, timeout_s):
        self.calls.append(sub)
        v = self.rcs.get(sub, 0)
        if callable(v):
            return v(self)
        if isinstance(v, Exception):
            raise v
        return v

    def hook(self, **kw):
        return hh.make_hook(
            agent=self, containers=["c"], data_mounted=self.data_mounted, api_active=self.api_active,
            quiesce=self.quiesce, derive_key=self.derive_key, build_wrap=self.build_wrap, wipe=self.wipe,
            log=self.logs.append, clock=self.clock, **kw,
        )

    def run(self, details=DETAILS, **kw):
        return self.hook(**kw)(details, SUCC, NONCE)


def after_freeze(e):
    """Calls after the freeze and its room check, without the room check that follows the stop (own tests)."""
    c = e.calls[e.calls.index("freeze") + 2:]
    if c[:2] == ["stop", "has_rooms"]:
        del c[1]
    return c


def qf(stage):
    return (503, {"error": "handover_quiesce_failed", "stage": stage})


def no_secret(env, answer):
    blob = json.dumps(answer[1]) + "|".join(env.logs)
    for bad in (KEY.decode(), NONCE.hex(), SUCC.decode(), CT):
        assert bad not in blob
    assert len(env.logs) == 1


def test_success_order_and_doc():
    e = Env()
    st, doc = e.run()
    assert e.calls == ["data_mounted", "api_active", "has_rooms", "derive_key", "build_wrap", "wipe",
                       "freeze", "has_rooms", "stop", "has_rooms", "close"]
    assert st == 200
    assert doc == {"schema": "cathedral.key-handover/v1", "hotel": "h1", "release": "r1", "wrap": WRAP}
    assert doc["wrap"] is WRAP
    assert "thaw" not in e.calls
    assert set(e.key) == {0}
    assert e.logs == ["handover_ok"]


def test_derive_fails():
    e = Env()
    e.derive_exc = RuntimeError(KEY.decode())
    a = e.run()
    assert a == (503, {"error": "handover_wrap_failed"})
    assert "freeze" not in e.calls and "wipe" not in e.calls
    assert e.logs == ["handover_wrap_failed"]
    no_secret(e, a)


def test_wrap_fails_wipes_before_freeze():
    e = Env()
    e.wrap_exc = RuntimeError(CT)
    a = e.run()
    assert a == (503, {"error": "handover_wrap_failed"})
    assert e.calls[-1] == "wipe" and "freeze" not in e.calls
    assert set(e.key) == {0}
    no_secret(e, a)


def test_wipe_raises():
    e = Env()
    e.wipe = lambda b: (_ for _ in ()).throw(RuntimeError("x"))
    a = e.run()
    assert a == (503, {"error": "handover_wrap_failed"})
    assert "freeze" not in e.calls


@pytest.mark.parametrize("kw,ans", [
    ({"mounted": False}, (503, {"error": "handover_not_ready"})),
    ({"active": False}, (503, {"error": "handover_not_ready"})),
    ({"rooms": (True,)}, (409, {"error": "handover_rooms_running"})),
])
def test_precheck_answers(kw, ans):
    e = Env(**kw)
    assert e.run() == ans
    assert "derive_key" not in e.calls and "freeze" not in e.calls
    assert e.logs == [ans[1]["error"]]


def test_rooms_after_freeze():
    e = Env(rooms=(False, True))
    assert e.run() == (409, {"error": "handover_rooms_running"})
    assert e.calls.count("wipe") == 1 and "stop" not in e.calls


def test_room_appears_before_stop_ends_it():
    """A room made after the freeze check: the stop ends it. Re-check sees it: rollback once, 409, no close."""
    e = Env(rooms=(False, False, True))
    assert e.run() == (409, {"error": "handover_rooms_running"})
    assert e.calls[e.calls.index("freeze"):] == ["freeze", "has_rooms", "stop", "has_rooms", "rollback", "thaw"]
    assert e.calls.count("rollback") == 1 and e.calls.count("thaw") == 1
    assert "close" not in e.calls and "reopen" not in e.calls
    assert e.logs == ["handover_rooms_running"]


def test_second_room_check_unreadable_refuses_the_same_way():
    e = Env(rooms=(False, False, OSError("docker ps: secret-path")))
    assert e.run() == (409, {"error": "handover_rooms_running"})
    assert e.calls[e.calls.index("stop"):] == ["stop", "has_rooms", "rollback", "thaw"]
    assert "close" not in e.calls
    assert e.logs == ["handover_rooms_running"]


def test_second_room_check_rollback_bad_is_not_a_409():
    e = Env({"rollback": 3}, rooms=(False, False, True))
    assert e.run() == qf("rollback")
    assert e.calls.count("thaw") == 1 and "close" not in e.calls


def test_second_room_check_rollback_125_is_broken():
    e = Env({"rollback": 125}, rooms=(False, False, True))
    assert e.run() == qf("broken")
    assert "close" not in e.calls and e.calls.count("mark-broken") == 1


def test_freeze_fails():
    e = Env()
    e.freeze_ok = False
    assert e.run() == qf("freeze")
    assert "stop" not in e.calls


def check_fail(e, ans, expect_calls_after_freeze, stage):
    assert ans == qf(stage)
    i = e.calls.index("freeze")
    assert after_freeze(e) == expect_calls_after_freeze
    assert e.calls.count("thaw") == 1
    assert e.logs == [f"handover_quiesce_failed:{stage}"]


def test_stop_10():
    e = Env({"stop": 10})
    check_fail(e, e.run(), ["stop", "thaw"], "stop")


@pytest.mark.parametrize("rc", [11, 12, 2, 124, 127])
def test_stop_other_rollback_ok(rc):
    e = Env({"stop": rc})
    check_fail(e, e.run(), ["stop", "rollback", "thaw"], "stop")


def test_stop_other_rollback_bad():
    e = Env({"stop": 11, "rollback": 3})
    check_fail(e, e.run(), ["stop", "rollback", "thaw"], "rollback")


def test_rollback_raises_counts_as_failure():
    e = Env({"stop": 11, "rollback": OSError("p")})
    check_fail(e, e.run(), ["stop", "rollback", "thaw"], "rollback")


@pytest.mark.parametrize("rc,stage", [(20, "check"), (21, "close")])
def test_close_20_21(rc, stage):
    e = Env({"close": rc})
    check_fail(e, e.run(), ["stop", "close", "rollback", "thaw"], stage)
    assert "reopen" not in e.calls


@pytest.mark.parametrize("rc,stage", [(20, "rollback"), (21, "rollback")])
def test_close_20_21_rollback_bad(rc, stage):
    e = Env({"close": rc, "rollback": 1})
    check_fail(e, e.run(), ["stop", "close", "rollback", "thaw"], stage)


def test_close_22():
    e = Env({"close": 22})
    check_fail(e, e.run(), ["stop", "close", "thaw"], "broken")
    assert "rollback" not in e.calls and "reopen" not in e.calls


@pytest.mark.parametrize("rc", [124, 127, 5])
def test_close_other_reopen_ok(rc):
    e = Env({"close": rc})
    check_fail(e, e.run(), ["stop", "close", "reopen", "thaw"], "close")
    assert "rollback" not in e.calls


def test_close_other_reopen_bad():
    e = Env({"close": 124, "reopen": 1})
    check_fail(e, e.run(), ["stop", "close", "reopen", "thaw"], "broken")


def test_budget_spent_before_stop():
    e = Env()
    orig = e.freeze

    def slow(timeout_s=None):
        e.clock.t += 500
        return orig(timeout_s)

    e.freeze = slow
    # freeze_checked itself refuses only before freezing; spent after freeze reaches step 5
    a = e.run()
    check_fail(e, a, ["thaw"], "budget")


def test_budget_spent_between_stop_and_close():
    e = Env({"stop": lambda s: s.clock.__setattr__("t", s.clock.t + 500) or 0})
    check_fail(e, e.run(), ["stop", "rollback", "thaw"], "budget")
    assert "close" not in e.calls


def test_budget_spent_rollback_bad():
    e = Env({"stop": lambda s: s.clock.__setattr__("t", s.clock.t + 500) or 0, "rollback": 1})
    check_fail(e, e.run(), ["stop", "rollback", "thaw"], "rollback")


def test_stop_exception():
    e = Env({"stop": RuntimeError("secret path /x")})
    a = e.run()
    assert a == (500, {"error": "handover_failed"})
    i = e.calls.index("freeze")
    assert after_freeze(e) == ["stop", "rollback", "thaw"]
    assert e.logs == ["handover_failed"]


def test_close_exception():
    e = Env({"close": RuntimeError("x")})
    assert e.run() == (500, {"error": "handover_failed"})
    assert e.calls[-3:] == ["close", "reopen", "thaw"]
    assert "rollback" not in e.calls
    assert e.calls.count("thaw") == 1


def test_stop_seconds_never_zero():
    seen = []
    e = Env()
    orig = e.quiesce

    def q(sub, args, t):
        seen.append((sub, args))
        return orig(sub, args, t)

    e.quiesce = q
    orig_f = e.freeze

    def f(timeout_s=None):
        e.clock.t += 119.6  # leaves 0.4 s of the 120 s budget
        return orig_f(timeout_s)

    e.freeze = f
    e.run()
    assert ("stop", ("1",)) in seen


def test_doc_build_exception_after_close_ok():
    e = Env()
    a = e.run(details={"hotel": "h1"})
    assert a == (500, {"error": "handover_failed"})
    assert e.calls[-3:] == ["close", "reopen", "thaw"]
    assert "rollback" not in e.calls
    no_secret(e, a)


def test_cleanup_raises_too():
    e = Env({"close": RuntimeError("x"), "reopen": RuntimeError("y")})
    e.thaw_exc = RuntimeError("z")
    assert e.run() == (500, {"error": "handover_failed"})
    assert e.calls[-3:] == ["close", "reopen", "thaw"]


def test_reopen_and_thaw_raise_after_doc_failure():
    e = Env({"reopen": RuntimeError("y")})
    e.thaw_exc = RuntimeError("z")
    assert e.run(details={}) == (500, {"error": "handover_failed"})


def test_unexpected_precheck_exception():
    e = Env()
    e.data_mounted = lambda: (_ for _ in ()).throw(RuntimeError("boom"))
    assert e.run() == (503, {"error": "handover_not_ready"})


def test_log_raises_is_ignored():
    e = Env()
    h = hh.make_hook(agent=e, containers=[], data_mounted=e.data_mounted, api_active=e.api_active,
                     quiesce=e.quiesce, derive_key=e.derive_key, build_wrap=e.build_wrap, wipe=e.wipe,
                     log=lambda c: 1 / 0, clock=e.clock)
    assert h(DETAILS, SUCC, NONCE)[0] == 200


def test_log_none():
    e = Env()
    h = hh.make_hook(agent=e, containers=[], data_mounted=e.data_mounted, api_active=e.api_active,
                     quiesce=e.quiesce, derive_key=e.derive_key, build_wrap=e.build_wrap, wipe=e.wipe,
                     clock=e.clock)
    assert h(DETAILS, SUCC, NONCE)[0] == 200


# run_quiesce with small fake scripts
def script(tmp_path, body):
    p = tmp_path / "q.sh"
    p.write_text("#!/bin/sh\n" + body)
    p.chmod(0o755)
    return str(p)


def test_run_quiesce_exit_code_and_argv(tmp_path):
    out = tmp_path / "argv"
    s = script(tmp_path, f'printf "%s\\n" "$@" > {out}\nexit 21\n')
    assert hh.run_quiesce(s, "stop", ("55", "x y")) == 21
    assert out.read_text().split("\n")[:-1] == ["stop", "55", "x y"]
    assert hh.run_quiesce(script(tmp_path, "exit 0\n"), "close") == 0


def test_run_quiesce_timeout(tmp_path):
    assert hh.run_quiesce(script(tmp_path, "exec sleep 5\n"), "stop", timeout_s=0.3) == 124


def test_run_quiesce_missing(tmp_path):
    assert hh.run_quiesce(str(tmp_path / "nope"), "stop") == 127


def test_run_quiesce_argv_exact(monkeypatch):
    seen = {}

    class P:
        pid = 1
        returncode = 0

        def wait(self, timeout=None):
            return 0

    def fake(argv, **kw):
        seen["argv"], seen["kw"] = argv, kw
        return P()

    monkeypatch.setattr(hh.subprocess, "Popen", fake)
    hh.run_quiesce("/s", "stop", ("1", "2"), timeout_s=9)
    assert seen["argv"] == ["/s", "stop", "1", "2"]
    assert seen["kw"]["shell"] is False and seen["kw"]["start_new_session"] is True
    assert seen["kw"]["stdin"] == hh.subprocess.DEVNULL and seen["kw"]["stdout"] == hh.subprocess.DEVNULL
    assert len(seen["kw"]["pass_fds"]) == 1


def _gone(pid, tries=50):
    for _ in range(tries):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        try:
            if Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "Z":
                return True
        except OSError:
            return True
        time.sleep(0.1)
    return False


def test_run_quiesce_timeout_kills_children(tmp_path):
    pidf = tmp_path / "pid"
    s = script(tmp_path, f"sleep 300 &\necho $! > {pidf}\nsleep 300\n")
    assert hh.run_quiesce(s, "stop", timeout_s=1) == 124
    pid = int(pidf.read_text())
    try:
        assert _gone(pid)
    finally:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


@contextlib.contextmanager
def _above_fd_1024():
    """Hold /dev/null descriptors until every new descriptor is >= 1024 (copy of tests/test_no_select_1024_limit.py)."""
    if os.name != "posix":
        pytest.skip("POSIX FD_SETSIZE regression requires Linux/POSIX")
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = 1250
    if hard != resource.RLIM_INFINITY and hard < want:
        pytest.skip(f"RLIMIT_NOFILE hard limit ({hard}) too low for FD >= 1024 test")
    raised = soft < want
    if raised:
        resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    held: list[int] = []
    try:
        while not held or held[-1] < 1050:
            held.append(os.open(os.devnull, os.O_RDONLY))
        yield held[-1]
    finally:
        for fd in held:
            os.close(fd)
        if raised:
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


def test_run_quiesce_timeout_above_fd_1024(tmp_path):
    """AB#1108: with every new descriptor >= 1024 the timeout answer is 124, not 127 (select.select would raise)."""
    pidf = tmp_path / "pid"
    s = script(tmp_path, f"sleep 300 &\necho $! > {pidf}\nsleep 300\n")
    try:
        with _above_fd_1024():
            assert hh.run_quiesce(s, "stop", timeout_s=1) == 124
    finally:
        if pidf.exists():
            try:
                os.kill(int(pidf.read_text()), signal.SIGKILL)
            except (OSError, ValueError):
                pass


def test_run_quiesce_escaped_child_gives_125(tmp_path):
    pidf = tmp_path / "pid"
    s = script(tmp_path, f"setsid sleep 300 &\necho $! > {pidf}\nsleep 300\n")
    try:
        assert hh.run_quiesce(s, "stop", timeout_s=1, grace_s=1) == 125
    finally:
        try:
            os.kill(int(pidf.read_text()), signal.SIGKILL)
        except (OSError, ValueError):
            pass


def test_close_125_broken_no_reopen():
    e = Env({"close": 125})
    check_fail(e, e.run(), ["stop", "close", "thaw", "mark-broken"], "broken")
    assert "rollback" not in e.calls and "reopen" not in e.calls


def test_stop_125_broken_no_rollback():
    e = Env({"stop": 125})
    check_fail(e, e.run(), ["stop", "thaw", "mark-broken"], "broken")
    assert "rollback" not in e.calls


def test_close_124_still_reopens():
    e = Env({"close": 124})
    check_fail(e, e.run(), ["stop", "close", "reopen", "thaw"], "close")


@pytest.mark.parametrize("sub,rcs", [("rollback", {"stop": 11}), ("rollback", {"close": 20}), ("reopen", {"close": 5})])
def test_cleanup_125_is_broken(sub, rcs):
    e = Env({**rcs, sub: 125})
    ans = e.run()
    assert ans == qf("broken")
    assert e.calls.count("thaw") == 1


_125_PATHS = [
    ("stop", {"stop": 125}, ["stop"]),
    ("close", {"close": 125}, ["stop", "close"]),
    ("rollback", {"stop": 11, "rollback": 125}, ["stop", "rollback"]),
    ("rollback_after_close", {"close": 20, "rollback": 125}, ["stop", "close", "rollback"]),
    ("reopen", {"close": 5, "reopen": 125}, ["stop", "close", "reopen"]),
]


@pytest.mark.parametrize("name,rcs,before", _125_PATHS, ids=[p[0] for p in _125_PATHS])
def test_125_ends_with_one_mark_broken(name, rcs, before):
    e = Env(rcs)
    ans = e.run()
    assert ans == qf("broken")
    i = e.calls.index("freeze")
    assert after_freeze(e) == [*before, "thaw", "mark-broken"]
    assert e.calls.count("thaw") == 1 and e.calls.count("mark-broken") == 1
    assert e.calls.count("rollback") == before.count("rollback")
    assert e.calls.count("reopen") == before.count("reopen")
    assert e.logs == ["handover_quiesce_failed:broken"]


@pytest.mark.parametrize("name,rcs,before", _125_PATHS, ids=[p[0] for p in _125_PATHS])
@pytest.mark.parametrize("mb", [1, 125, 127, OSError("p")])
def test_mark_broken_failure_keeps_stage_broken_and_is_not_retried(name, rcs, before, mb):
    e = Env({**rcs, "mark-broken": mb})
    ans = e.run()
    assert ans == qf("broken")
    assert e.calls.count("mark-broken") == 1
    assert e.calls.count("thaw") == 1
    assert e.calls[-1] == "mark-broken"
    assert e.logs == ["mark_broken_failed", "handover_quiesce_failed:broken"]


@pytest.mark.parametrize("rc,rcs", [(22, {"close": 22}), (10, {"stop": 10})])
def test_exit_22_and_10_do_not_call_mark_broken(rc, rcs):
    e = Env(rcs)
    e.run()
    assert "mark-broken" not in e.calls


_EXC_CLEANUP = [
    ("reopen", {"close": RuntimeError("x")}, ["close"]),
    ("rollback", {"stop": RuntimeError("x")}, ["stop"]),
]


@pytest.mark.parametrize("sub,rcs,before", _EXC_CLEANUP, ids=[p[0] for p in _EXC_CLEANUP])
def test_exception_cleanup_125_marks_broken(sub, rcs, before):
    e = Env({**rcs, sub: 125})
    assert e.run() == (500, {"error": "handover_failed"})
    assert e.calls[-3:] == [sub, "mark-broken", "thaw"]
    assert e.calls.count(sub) == 1 and e.calls.count("mark-broken") == 1
    assert e.calls.count("thaw") == 1
    assert e.logs == ["handover_failed"]


@pytest.mark.parametrize("sub,rcs,before", _EXC_CLEANUP, ids=[p[0] for p in _EXC_CLEANUP])
def test_exception_cleanup_125_mark_broken_failure_is_logged_once(sub, rcs, before):
    e = Env({**rcs, sub: 125, "mark-broken": 1})
    assert e.run() == (500, {"error": "handover_failed"})
    assert e.calls.count("mark-broken") == 1 and e.calls.count("thaw") == 1
    assert e.logs == ["mark_broken_failed", "handover_failed"]


@pytest.mark.parametrize("rc", [0, 21])
@pytest.mark.parametrize("sub,rcs,before", _EXC_CLEANUP, ids=[p[0] for p in _EXC_CLEANUP])
def test_exception_cleanup_not_125_no_mark_broken(sub, rcs, before, rc):
    e = Env({**rcs, sub: rc})
    assert e.run() == (500, {"error": "handover_failed"})
    assert "mark-broken" not in e.calls
    assert e.calls[-2:] == [sub, "thaw"]
