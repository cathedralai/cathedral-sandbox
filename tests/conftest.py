# TEMPORARY fd probe for PR 1095, remove before ready.
# Records open descriptors and live threads after each test FILE and prints the files that raised the
# descriptor count in the terminal summary. It only reads counts and thread names; it never fails a test.
import gc
import os
import threading
import time

import pytest

_PROBE = {"prev_fds": None, "prev_threads": None, "rows": []}


def _probe_fds() -> int:
    gc.collect()
    lowest = None
    for _ in range(5):
        n = len(os.listdir("/dev/fd"))
        lowest = n if lowest is None else min(lowest, n)
        time.sleep(0.01)
    return lowest


def _probe_threads() -> list:
    return [t.name for t in threading.enumerate()]


def _probe_mark() -> None:
    try:
        _PROBE["prev_fds"] = _probe_fds()
        _PROBE["prev_threads"] = _probe_threads()
    except Exception:
        pass


def pytest_collection_finish(session) -> None:
    _probe_mark()


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_teardown(item, nextitem):
    yield
    try:
        if nextitem is not None and nextitem.nodeid.split("::")[0] == item.nodeid.split("::")[0]:
            return
        if _PROBE["prev_fds"] is None:
            _probe_mark()
            return
        after = _probe_fds()
        names = _probe_threads()
        old = list(_PROBE["prev_threads"])
        new = []
        for name in names:
            if name in old:
                old.remove(name)
            else:
                new.append(name)
        if after - _PROBE["prev_fds"] >= 1:
            _PROBE["rows"].append((after - _PROBE["prev_fds"], item.nodeid.split("::")[0], _PROBE["prev_fds"], after, new))
        _PROBE["prev_fds"] = after
        _PROBE["prev_threads"] = names
    except Exception:
        pass


def pytest_terminal_summary(terminalreporter) -> None:
    rows = sorted(_PROBE["rows"], key=lambda r: -r[0])
    w = terminalreporter.write_line
    w("TEMPORARY fd probe for PR 1095: files that raised the open descriptor count (lowest of 5 samples)")
    if not rows:
        w("fd probe: no file raised the count")
        return
    for delta, path, before, after, new in rows[:28]:
        shown = ",".join(new[:6]) + ("+%d" % (len(new) - 6) if len(new) > 6 else "") if new else "none"
        w("fd probe: +%d %s %d->%d new threads: %s" % (delta, path, before, after, shown))
    if len(rows) > 28:
        w("fd probe: %d more files not shown" % (len(rows) - 28))
