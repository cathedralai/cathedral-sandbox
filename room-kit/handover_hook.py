"""Key handover 2C-2b task 8: the hook sequence.

Everything outside this file is INJECTED (agent, quiesce, derive_key, build_wrap, wipe, log), so tests use fakes.
Not wired into room_receipts.py or install.sh yet (task 9).

make_hook(...) returns hook(details, successor_pubkey, nonce) -> (status, doc). The hook NEVER raises. Its answers
and its log carry only code words: no key, wrap part, nonce, successor key, path or exception text.

Sequence: budget; precheck; derive key + wrap + wipe key (before anything is stopped); checked freeze; quiesce
"stop"; quiesce "close"; answer.

ON SUCCESS THE AGENT IS NOT THAWED. The volume is closed, so nothing may commit; the agent stays frozen.
Every failure path thaws exactly once.
"""

from __future__ import annotations

import subprocess
import time

import handover_precheck as hp

SCHEMA = "cathedral.key-handover/v1"  # no existing constant in the handover files or spec 129
_ROLLBACK_S = 800
_CLOSE_S = 60


def run_quiesce(script, sub, args=(), timeout_s=60):
    """Run [script, sub, *args]: no shell, no stdin, no output captured. Exit code; 124 on timeout, 127 on OSError."""
    try:
        return subprocess.run(
            [script, sub, *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            shell=False,
            timeout=timeout_s,
            check=False,
        ).returncode
    except subprocess.TimeoutExpired:
        return 124
    except Exception:  # OSError and anything odd: never raise
        return 127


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

    def _undo(name, stage_if_ok, stage_if_bad):
        r = _q(name, (), _ROLLBACK_S)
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
        if rc == 22:  # broken: no rollback, no reopen
            _thaw()
            return _fail("broken")
        if rc != 0:
            r = _q("reopen", (), _ROLLBACK_S)
            _thaw()
            return _fail("close" if r == 0 else "broken")
        state["closed"] = True

        doc = {"schema": SCHEMA, "hotel": details["hotel"], "release": details["release"], "wrap": wrap}
        return (200, doc)  # agent stays frozen on purpose

    def hook(details, successor_pubkey, nonce):
        state = {"frozen": False, "stop": False, "close_started": False, "closed": False}
        try:
            answer = _run(details, successor_pubkey, nonce, state)
        except Exception:
            if state["closed"] or state["close_started"]:
                _q("reopen", (), _ROLLBACK_S)
            elif state["stop"]:
                _q("rollback", (), _ROLLBACK_S)
            if state["frozen"]:
                _thaw()
            answer = (500, {"error": "handover_failed"})
        status, doc = answer
        if status == 200:
            _log("handover_ok")
        else:
            code = doc.get("error", "handover_failed")
            if "stage" in doc:
                code = f"{code}:{doc['stage']}"
            _log(code)
        return answer

    return hook
