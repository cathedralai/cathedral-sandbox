"""Tests that, in a hotel guest, the room Docker daemon and the hotel API sit
behind the rooms in the OOM killer's ranking. When the guest runs out of
memory the kernel kills the process with the highest score. Rooms were started
at -1000 (never killed) while dockerd and the API sat at 0, so they were the
only candidates left, and killing dockerd ends every room."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / "room-kit" / "install.sh"


def unit_text(unit_name: str) -> str:
    """The heredoc install.sh writes for <unit_name>, e.g. '$ROOM_ID-docker.service'."""
    text = INSTALL.read_text()
    match = re.search(
        r'cat > "\$UNIT_DIR/' + re.escape(unit_name) + r'" <<EOF\n(.*?)\nEOF\n', text, re.S
    )
    assert match, f"install.sh no longer writes {unit_name}"
    return match.group(1)


def service_keys(unit: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    section = ""
    for line in unit.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("["):
            section = stripped
            continue
        if section == "[Service]":
            key, _, value = stripped.partition("=")
            out.setdefault(key, []).append(value)
    return out


def test_room_docker_daemon_is_protected_from_the_oom_killer():
    keys = service_keys(unit_text("$ROOM_ID-docker.service"))
    assert keys["OOMScoreAdjust"] == ["-900"]


def test_hotel_api_is_protected_from_the_oom_killer():
    keys = service_keys(unit_text("$ROOM_ID.service"))
    assert keys["OOMScoreAdjust"] == ["-900"]


def test_protected_units_stay_killable_as_a_last_resort():
    # -1000 would make them unkillable: a guest with nothing left to kill panics.
    for name in ("$ROOM_ID-docker.service", "$ROOM_ID.service"):
        score = int(service_keys(unit_text(name))["OOMScoreAdjust"][0])
        assert -1000 < score < 0


def test_rooms_rank_ahead_of_the_protected_units_in_the_oom_killer():
    from cathedral.sandbox_guest import ROOM_KERNEL_OOM_GUARD, ROOM_OOM_SCORE_ADJ

    assert ROOM_KERNEL_OOM_GUARD == ("--oom-score-adj", ROOM_OOM_SCORE_ADJ)
    room = int(ROOM_OOM_SCORE_ADJ)
    daemon = int(service_keys(unit_text("$ROOM_ID-docker.service"))["OOMScoreAdjust"][0])
    api = int(service_keys(unit_text("$ROOM_ID.service"))["OOMScoreAdjust"][0])
    assert room > daemon and room > api  # a room is killed first
    assert room > -1000  # -1000 is never killed, which left dockerd as the victim
