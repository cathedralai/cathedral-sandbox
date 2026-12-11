"""Key handover 2C-2b task 8: the hook sequence.

Everything outside this file is INJECTED (agent, quiesce, derive_key, build_wrap, wipe, log), so tests use fakes.
Not wired into room_receipts.py or install.sh yet (task 9).

make_hook(...) returns hook(details, successor_pubkey, nonce) -> (status, doc). The hook NEVER raises. Its answers
and its log carry only code words: no key, wrap part, nonce, successor key, path or exception text.

Sequence: budget; precheck; derive key + wrap + wipe key (before anything is stopped); shut the door for creates
(gate, if given) and wait for requests already inside; checked freeze (the last room count, door shut); quiesce
"stop"; quiesce "close"; answer. Every answer except 200 opens the door again; after 200 it stays shut.

ON SUCCESS THE AGENT IS NOT THAWED. The volume is closed, so nothing may commit; the agent stays frozen.
Every failure path thaws exactly once.
"""

from __future__ import annotations

import os
import selectors
import signal
import subprocess
import time

import handover_precheck as hp

SCHEMA = "cathedral.key-handover/v1"  # no existing constant in the handover files or spec 129
_ROLLBACK_S = 800
_CLOSE_S = 60
_GATE_WAIT_S = 20


def _pipe_closed(rfd, deadline):
    """True when every holder of the pipe's write end is gone (end-of-file on rfd) before the deadline."""
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return False
        with selectors.DefaultSelector() as sel:  # not select.select: it raises ValueError for fd >= 1024 (AB#1108)
            sel.register(rfd, selectors.EVENT_READ)
            ready = sel.select(left)
        if ready and os.read(rfd, 4096) == b"":
            return True


def run_quiesce(script, sub, args=(), timeout_s=60, grace_s=30):
    """Run [script, sub, *args] in its own process group: no shell, no stdin, no output captured.

    Exit code. On timeout the whole group is killed (SIGKILL), then we wait up to grace_s for every child that
    inherited the pipe's write end to be gone: 124 = all gone, 125 = something still runs (e.g. a child that
    left the group). 127 on OSError or anything odd. Never raises.
    """
    rfd = wfd = -1
    proc = None
    try:
        rfd, wfd = os.pipe()
        proc = subprocess.Popen(
            [script, sub, *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            shell=False,
            start_new_session=True,
            pass_fds=(wfd,),
        )
        os.close(wfd)  # the parent's copy: only the script and its children hold the write end now
        wfd = -1
        try:
            return proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(proc.pid, signal.SIGKILL)  # before wait(): the pid is not yet reaped, so the group id is ours
        except OSError:
            pass
        proc.wait()
        return 124 if _pipe_closed(rfd, time.monotonic() + grace_s) else 125
    except Exception:  # OSError and anything odd: never raise
        if proc is not None and proc.returncode is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            except Exception:
                pass
        return 127
    finally:
        for fd in (rfd, wfd):
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass


def make_hook(
    *,
    agent,
    containers,
    data_mounted,
    api_active,
    quiesce,
    derive_key,
    build_wrap,
    wipe,
    log=None,
    gate=None,
    budget_seconds=120,
    clock=time.monotonic,
):
    def _log(code):
        if log is None:
            return
        try:
            log(code)
        except Exception:
            pass

    def _thaw():
        try:
            agent.thaw()
        except Exception:
            pass

    def _q(sub, args, timeout_s):
        """Cleanup call: never raises; an exception counts as failure (127)."""
        try:
            return quiesce(sub, args, timeout_s)
        except Exception:
            return 127

    def _fail(stage):
        return hp.QUIESCE_FAILED(stage)

    def _broken_125():
        """Answer 125 (a killed step may have left a process running): thaw once, ask the script to write status
        broken (the script did not get to), stage broken. The answer of mark-broken does not change the stage. No
        rollback and no reopen."""
        _thaw()
        if _q("mark-broken", (), 15) != 0:
            _log("mark_broken_failed")
        return _fail("broken")

    def _undo(name, stage_if_ok, stage_if_bad):
        r = _q(name, (), _ROLLBACK_S)
        if r == 125:  # children may still run
            return _broken_125()
        _thaw()
        return _fail(stage_if_ok if r == 0 else stage_if_bad)

    def _run(details, successor_pubkey, nonce, state):
        budget = hp.Budget(budget_seconds, clock)
        early = hp.precheck(agent, containers, data_mounted, api_active)
        if early is not None:
            return early

        key = None
        try:
            key = derive_key(timeout_s=budget.step(20))
            wrap = build_wrap(key, details, successor_pubkey, nonce)
        except Exception:
            wrap = None
        finally:
            if key is not None:
                try:
                    wipe(key)
                except Exception:
                    wrap = None
        if wrap is None:
            return (503, {"error": "handover_wrap_failed"})

        if gate is not None:
            # The door for creates (room_receipts.HandoverGate). Shut before the last room count, and the requests
            # already inside are waited for: a create that got in first is counted by freeze_checked below. Every
            # answer that is not 200 opens it again, but only for a call that shut it (state["door"], see hook()).
            state["door"] = True  # set BEFORE close(): an exception inside close() still ends with open()
            gate.close()
            if not gate.wait_idle(budget.step(_GATE_WAIT_S)):
                return hp.NOT_READY

        state["frozen"] = True  # freeze_checked thaws itself on every answer it returns
        early = hp.freeze_checked(agent, containers, budget)
        if early is not None:
            state["frozen"] = False
            return early

        # Frozen from here on.
        if budget.expired():
            _thaw()
            return _fail("budget")
        state["stop"] = True
        rc = quiesce("stop", (str(max(1, int(budget.step(60)))),), budget.remaining() + 5)
        if rc == 10:  # the script undid its own stops
            _thaw()
            return _fail("stop")
        if rc == 125:  # children of the script may still run: no rollback
            return _broken_125()
        if rc != 0:
            return _undo("rollback", "stop", "rollback")

        if budget.expired():
            return _undo("rollback", "budget", "rollback")
        state["close_started"] = True  # from here on an exception needs reopen, not rollback
        rc = quiesce("close", (), _CLOSE_S)  # never cut short by the budget once started
        if rc == 20:
            return _undo("rollback", "check", "rollback")
        if rc == 21:
            return _undo("rollback", "close", "rollback")
        if rc == 125:  # children still running: no rollback, no reopen
            return _broken_125()
        if rc == 22:  # the script wrote status broken itself: no rollback, no reopen
            _thaw()
            return _fail("broken")
        if rc != 0:
            r = _q("reopen", (), _ROLLBACK_S)
            if r == 125:
                return _broken_125()
            _thaw()
            return _fail("close" if r == 0 else "broken")
        state["closed"] = True

        doc = {"schema": SCHEMA, "hotel": details["hotel"], "release": details["release"], "wrap": wrap}
        return (200, doc)  # agent stays frozen on purpose

    def hook(details, successor_pubkey, nonce):
        state = {"frozen": False, "stop": False, "close_started": False, "closed": False, "door": False}
        try:
            answer = _run(details, successor_pubkey, nonce, state)
        except Exception:
            r = None
            if state["closed"] or state["close_started"]:
                r = _q("reopen", (), _ROLLBACK_S)
            elif state["stop"]:
                r = _q("rollback", (), _ROLLBACK_S)
            if r == 125:  # children may still run: the script did not write status, so write broken (once)
                if _q("mark-broken", (), 15) != 0:
                    _log("mark_broken_failed")
            if state["frozen"]:
                _thaw()
            answer = (500, {"error": "handover_failed"})
        status, doc = answer
        if status != 200 and gate is not None and state["door"]:  # a call that never shut the door never opens it
            try:  # after any rollback or reopen above; the API is back (or down for good) when the door opens
                gate.open()
            except Exception:
                pass
        if status == 200:
            _log("handover_ok")
        else:
            code = doc.get("error", "handover_failed")
            if "stage" in doc:
                code = f"{code}:{doc['stage']}"
            _log(code)
        return answer

    return hook
