"""Image cleanup starts well below the broker's create lines.

The broker refuses pool creates at poolDiskFullPct (broker/pool.go) and
customer creates at each hotel's disk_admit_used_pct (config; 86 on every
sealed hotel on 7 Dec 2026). A shared sealed guest starts image cleanup at
ROOM_IMAGE_GC_HIGH_PCT (build-guest.sh) and, at room_image_gc.py's urgent
mark, frees images idle for the urgent minutes. These tests hold the marks to
the lines, so a change to one side that closes the gap fails here.
"""
from __future__ import annotations

import importlib.util
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("room_image_gc", ROOT / "room-kit" / "room_image_gc.py")
gc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gc)

# The lowest disk_admit_used_pct on a shared sealed hotel (broker config, 7 Dec 2026).
ADMIT_LINE_PCT = 86.0
GAP = 10.0


def _go_float(path: str, name: str) -> float:
    m = re.search(rf"^\s*{name}\s*=\s*([0-9.]+)", (ROOT / path).read_text(), re.M)
    assert m, f"{name} not found in {path}"
    return float(m.group(1))


def _shared_marks() -> tuple[float, float]:
    text = (ROOT / "room-kit" / "sealed" / "build-guest.sh").read_text()
    m = re.search(r"ROOM_IMAGE_GC_HIGH_PCT=(\d+) ROOM_IMAGE_GC_LOW_PCT=(\d+)", text)
    assert m
    return float(m.group(1)), float(m.group(2))


def test_shared_cleanup_starts_at_least_10_points_under_the_admit_line() -> None:
    high, low = _shared_marks()
    assert high <= ADMIT_LINE_PCT - GAP
    assert low < high


def test_shared_cleanup_starts_under_the_pool_stop() -> None:
    assert _shared_marks()[0] < _go_float("broker/pool.go", "poolDiskFullPct")


def test_the_urgent_mark_is_at_or_under_the_pool_stop_and_the_admit_line() -> None:
    assert gc.URGENT_PCT <= _go_float("broker/pool.go", "poolDiskFullPct")
    assert gc.URGENT_PCT < ADMIT_LINE_PCT


def test_urgent_idle_outlives_the_brokers_warm_image_mark() -> None:
    m = re.search(r"^var createPullFresh = (\d+) \* time\.Minute", (ROOT / "broker" / "create_pull.go").read_text(), re.M)
    assert m
    assert gc.URGENT_MIN_IDLE_MIN > float(m.group(1))
