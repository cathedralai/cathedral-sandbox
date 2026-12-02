"""Shared sealed guests clean images below the broker's disk stops (AB#894).

The guest image cleanup started at 85% of the room data disk. The broker stops
pool creates at 80%, so a sealed hotel between 80 and 85 took no ready rooms and
cleaned nothing (2 Dec: nc-sealed-3 at 81.5%, nc-sealed-2 at 84.5%). Shared,
non-miner guests now start at 75% and stop at 60%. Dedicated and miner guests
keep install.sh's 85/70 and their room.env bytes. The idle minutes are a build
variable for every class; unset, room.env is unchanged.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest


REPO = Path(__file__).resolve().parents[1]
BUILD = REPO / "room-kit" / "sealed" / "build-guest.sh"
CHECK_START = "# Image cleanup idle minutes (AB#894)"
SHARED = {"TENANCY": "shared", "MINER": "0"}
DEDICATED = {"TENANCY": "dedicated", "MINER": "0"}
MINER = {"TENANCY": "shared", "MINER": "1"}


def _sealed_room_env(tmp_path: Path, **extra: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """Run the idle-minutes check and the room.env writes of build-guest.sh with sealed.env values."""
    text = BUILD.read_text()
    start = text.index(CHECK_START)
    check = text[start:text.index("esac\n", start) + 5]
    env = text[text.index('cat > "$R/opt/room-kit/room.env" <<EOF'):text.index("# Units: no logins")]
    root = tmp_path / "root"
    (root / "opt" / "room-kit").mkdir(parents=True)
    script = tmp_path / "slice.sh"
    script.write_text("set -eo pipefail\n" + check + env)
    values = {"R": str(root), "SEALED_GUEST_IP": "10.215.0.2", "SEALED_DNS": "1.1.1.1",
              "SEALED_ROOM_MAX_SLOTS": "1000", "SEALED_ROOM_NETS": "10.214.0.0/22", **extra}
    proc = subprocess.run(["bash", str(script)], capture_output=True, text=True, timeout=60,
                          env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", **values})
    out = root / "opt" / "room-kit" / "room.env"
    return proc, out.read_text().splitlines() if out.exists() else []


def _values(lines: list[str], key: str) -> list[str]:
    return [line.split("=", 1)[1] for line in lines if line.startswith(key + "=")]


def test_the_build_defaults_name_the_gate_variables() -> None:
    text = BUILD.read_text()
    assert "TENANCY=${SEALED_HOTEL_TENANCY:-shared}" in text
    assert "MINER=${SEALED_MINER:-0}" in text


def test_shared_guests_start_cleanup_below_the_pool_stop(tmp_path: Path) -> None:
    proc, lines = _sealed_room_env(tmp_path, **SHARED)
    assert proc.returncode == 0, proc.stderr
    assert _values(lines, "ROOM_IMAGE_GC_HIGH_PCT") == ["75"]
    assert _values(lines, "ROOM_IMAGE_GC_LOW_PCT") == ["60"]
    high, low = 75.0, 60.0
    assert 0 < low <= high <= 100  # room_image_gc.py's rule
    pool_stop = float(re.search(r"poolDiskFullPct\s*=\s*([0-9.]+)", (REPO / "broker" / "pool.go").read_text()).group(1))
    assert high < pool_stop
    # Unset idle minutes write no line: install.sh keeps its 60.
    assert _values(lines, "ROOM_IMAGE_GC_MIN_IDLE_MIN") == []


@pytest.mark.parametrize("cls", [DEDICATED, MINER], ids=["dedicated", "miner"])
def test_dedicated_and_miner_guests_keep_the_defaults_and_their_bytes(tmp_path: Path, cls: dict[str, str]) -> None:
    proc, lines = _sealed_room_env(tmp_path, **cls)
    assert proc.returncode == 0, proc.stderr
    assert [line for line in lines if line.startswith("ROOM_IMAGE_GC")] == []


@pytest.mark.parametrize("cls", [SHARED, DEDICATED, MINER], ids=["shared", "dedicated", "miner"])
def test_sealed_env_sets_the_idle_minutes_for_every_class(tmp_path: Path, cls: dict[str, str]) -> None:
    proc, lines = _sealed_room_env(tmp_path, SEALED_ROOM_IMAGE_GC_MIN_IDLE_MIN="20", **cls)
    assert proc.returncode == 0, proc.stderr
    assert _values(lines, "ROOM_IMAGE_GC_MIN_IDLE_MIN") == ["20"]


@pytest.mark.parametrize("bad", ["0", "020", "1.5", "an hour", "-5", "60 30"])
def test_bad_idle_minutes_stop_the_build(tmp_path: Path, bad: str) -> None:
    proc, lines = _sealed_room_env(tmp_path, SEALED_ROOM_IMAGE_GC_MIN_IDLE_MIN=bad, **SHARED)
    assert proc.returncode != 0
    assert "SEALED_ROOM_IMAGE_GC_MIN_IDLE_MIN" in proc.stderr
    assert lines == []


def test_install_passes_the_marks_to_the_cleanup_timer() -> None:
    text = (REPO / "room-kit" / "install.sh").read_text()
    keys = text.split('ROOM_KEYS="', 1)[1].split('"', 1)[0].split()
    assert {"ROOM_IMAGE_GC_HIGH_PCT", "ROOM_IMAGE_GC_LOW_PCT", "ROOM_IMAGE_GC_MIN_IDLE_MIN"} <= set(keys)
    assert ("--high-pct ${ROOM_IMAGE_GC_HIGH_PCT:-85} --low-pct ${ROOM_IMAGE_GC_LOW_PCT:-70} "
            "--min-idle-minutes ${ROOM_IMAGE_GC_MIN_IDLE_MIN:-60}") in text
