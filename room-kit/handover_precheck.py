"""Key handover 2C-2b task 3b: precheck and checked freeze, with a time budget.

Pure logic, standard library only. No flag read. Used by nobody yet (the hook comes in a later task).

precheck() touches nothing: it only asks. freeze_checked() freezes the agent, then asks again whether a
room slipped in (an attach can land between the first check and the lock). The caller owns thaw(), in a
finally block.
"""

from __future__ import annotations

import inspect
import time

NOT_READY = (503, {"error": "handover_not_ready"})
ROOMS_RUNNING = (409, {"error": "handover_rooms_running"})


def QUIESCE_FAILED(stage):
    return (503, {"error": "handover_quiesce_failed", "stage": stage})


class Budget:
    """A time budget on a monotonic clock. remaining() is never below 0."""

    def __init__(self, seconds=120, clock=time.monotonic):
        self._clock = clock
        self._end = clock() + seconds

    def remaining(self):
        return max(0.0, self._end - self._clock())

    def expired(self):
        return self.remaining() <= 0

    def step(self, limit):
        return min(limit, self.remaining())


def precheck(agent, containers, data_mounted, api_active):
    """None when ready and the room count is zero, else an answer. Any failure to ask is NOT_READY."""
    try:
        if not data_mounted() or not api_active():
            return NOT_READY
        if agent.has_rooms(containers):
            return ROOMS_RUNNING
    except Exception:
        return NOT_READY
    return None


def freeze_checked(agent, containers, budget):
    """None when frozen and empty (caller thaws in a finally), else an answer (already thawed)."""
    if budget.expired():
        return QUIESCE_FAILED("budget")
    try:
        frozen = agent.freeze(timeout_s=budget.step(20))
    except Exception:
        try:
            agent.thaw()  # no-op when not frozen; leaves the agent usable
        except Exception:
            pass
        return QUIESCE_FAILED("freeze")
    if not frozen:
        return QUIESCE_FAILED("freeze")
    try:
        rooms = agent.has_rooms(containers)
    except Exception:
        agent.thaw()
        return NOT_READY
    if rooms:
        agent.thaw()
        return ROOMS_RUNNING
    return None


def package_missing(seal_mod, agent_cls):
    """Names the installed cathedral package lacks for a key handover; [] when it has all of them.

    Checks the `purpose` parameter of seal_dek_x25519 and open_dek_x25519, and the freeze and has_rooms
    methods of the agent class. Never raises: anything it cannot inspect counts as missing.
    """
    missing = []
    for name in ("seal_dek_x25519", "open_dek_x25519"):
        try:
            ok = "purpose" in inspect.signature(getattr(seal_mod, name)).parameters
        except Exception:
            ok = False
        if not ok:
            missing.append(f"{name}(purpose)")
    for name in ("freeze", "has_rooms"):
        try:
            ok = callable(getattr(agent_cls, name))
        except Exception:
            ok = False
        if not ok:
            missing.append(f"{name}")
    return missing
