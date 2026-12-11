"""Key handover 2C-2b task 1: the two build settings in build-guest.sh's "key handover flag" block.

Flag off: room.env is byte for byte what it was. Flag on: the approval PUBLIC key (64 hex) and the
chip firmware floor are both required, checked early (before the base build), and written to room.env.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

KIT = Path(__file__).resolve().parents[1] / "room-kit"
TEXT = (KIT / "sealed" / "build-guest.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
PARSE = TEXT[TEXT.index("# >>> key handover flag (settings check)"):TEXT.index("# <<< key handover flag (settings check)")]
APPEND = TEXT[TEXT.index('if [ "${KEY_HANDOVER:-0}" = 1 ]; then\n  echo "ROOM_KEY_HANDOVER=1"'):TEXT.index('if [ -n "$VOLUME_ENV" ]; then')]

PUBKEY = "0123456789abcdef" * 4
TCB = "genoa:bl=12,tee=0,snp=30,ucode=88"
ON = {"SEALED_ROOM_KEY_HANDOVER": "1", "SEALED_ROOM_KEY_HANDOVER_APPROVAL_PUBKEY": PUBKEY,
      "SEALED_ROOM_KEY_HANDOVER_MIN_TCB": TCB}


def run(tmp_path: Path, env: dict[str, str], name: str, with_block: bool = True):
    root = tmp_path / name
    (root / "opt" / "room-kit").mkdir(parents=True)
    room_env = root / "opt" / "room-kit" / "room.env"
    room_env.write_text("A=1\n", encoding="utf-8")
    body = f"{PARSE}\n{APPEND}\n" if with_block else ""
    sh = root / "slice.sh"
    sh.write_text(f'set -euo pipefail\nR="{root}"\nKIT="{KIT}"\n{body}', encoding="utf-8", newline="\n")
    p = subprocess.run(["/bin/bash", str(sh)], check=False, env={"PATH": "/usr/bin:/bin", **env}, capture_output=True, text=True)
    return p, room_env.read_bytes()


def test_flag_unset_room_env_is_byte_for_byte_the_same_as_without_the_block(tmp_path):
    _, without = run(tmp_path, {}, "none", with_block=False)
    for i, env in enumerate(({}, {"SEALED_ROOM_KEY_HANDOVER": "0"},
                             # the settings alone, flag off: still nothing written, nothing checked
                             {"SEALED_ROOM_KEY_HANDOVER_APPROVAL_PUBKEY": "zz", "SEALED_ROOM_KEY_HANDOVER_MIN_TCB": "!"})):
        p, data = run(tmp_path, env, f"off{i}")
        assert p.returncode == 0 and data == without == b"A=1\n"


def test_flag_on_with_both_settings_adds_exactly_these_lines(tmp_path):
    p, data = run(tmp_path, ON, "on")
    assert p.returncode == 0, p.stderr
    assert data == (b"A=1\nROOM_KEY_HANDOVER=1\n"
                    + f"ROOM_KEY_HANDOVER_APPROVAL_PUBKEY={PUBKEY}\n".encode()
                    + f'ROOM_KEY_HANDOVER_MIN_TCB="{TCB}"\n'.encode())


def test_flag_on_missing_pubkey_fails(tmp_path):
    env = {k: v for k, v in ON.items() if not k.endswith("APPROVAL_PUBKEY")}
    p, data = run(tmp_path, env, "nopub")
    assert p.returncode != 0 and "APPROVAL_PUBKEY" in p.stderr and data == b"A=1\n"


@pytest.mark.parametrize("bad", ["ab" * 31, "ab" * 33, "zz" * 32, "AB" * 32, "aB" * 32, "0" * 64, "ab" * 31 + "a\n", " " + "ab" * 32, "0x" + "ab" * 31])
def test_flag_on_bad_pubkey_fails(tmp_path, bad):
    p, data = run(tmp_path, {**ON, "SEALED_ROOM_KEY_HANDOVER_APPROVAL_PUBKEY": bad}, "badpub")
    assert p.returncode != 0 and "64 lowercase hex" in p.stderr and data == b"A=1\n"


def test_flag_on_missing_min_tcb_fails(tmp_path):
    env = {k: v for k, v in ON.items() if not k.endswith("MIN_TCB")}
    p, data = run(tmp_path, env, "notcb")
    assert p.returncode != 0 and "MIN_TCB" in p.stderr and "no default" in p.stderr and data == b"A=1\n"


@pytest.mark.parametrize("bad, why", [
    ("genoa:bl=12$(id)", "invalid characters"),
    ("genoa:bl=12,tee=0", "not a valid floor"),             # a component missing
    ("ice:bl=1,tee=0,snp=1,ucode=1", "not a valid floor"),  # unknown generation
    ("genoa:bl=300,tee=0,snp=30,ucode=88", "not a valid floor"),
    ("list", "not a valid floor"),
])
def test_flag_on_bad_min_tcb_fails(tmp_path, bad, why):
    p, data = run(tmp_path, {**ON, "SEALED_ROOM_KEY_HANDOVER_MIN_TCB": bad}, "badtcb")
    assert p.returncode != 0 and why in p.stderr and data == b"A=1\n"


def test_settings_are_checked_before_the_base_build_text_check():
    """A TEXT check (build-guest.sh cannot run here without mmdebstrap): the settings block sits before
    the base build step and before the 'Checked before the long build' snapshot block, and the flag is read once."""
    check = TEXT.index("# >>> key handover flag (settings check)")
    assert check < TEXT.index("# >>> pinned snapshot") < TEXT.index("mmdebstrap --variant")
    assert check < TEXT.index("log \"mmdebstrap")
    assert TEXT.count("KEY_HANDOVER=${SEALED_ROOM_KEY_HANDOVER:-0}") == 1
    assert TEXT.index('if [ "${KEY_HANDOVER:-0}" = 1 ]; then\n  echo "ROOM_KEY_HANDOVER=1"') > TEXT.index("mmdebstrap --variant")  # appends stay late
    assert "$KIT" in PARSE and TEXT.index("KIT=$(cd") < check


def test_flag_on_missing_setting_stops_before_a_following_long_step(tmp_path):
    """Behaviour: the early block, followed by a stand-in for the base build, exits before the stand-in runs."""
    root = tmp_path / "order"
    root.mkdir()
    sh = root / "slice.sh"
    sh.write_text(f'set -euo pipefail\nKIT="{KIT}"\n{PARSE}\ntouch "{root}/base-build-ran"\n', encoding="utf-8", newline="\n")
    env = {"PATH": "/usr/bin:/bin", "SEALED_ROOM_KEY_HANDOVER": "1", "SEALED_ROOM_KEY_HANDOVER_MIN_TCB": TCB}
    p = subprocess.run(["/bin/bash", str(sh)], check=False, env=env, capture_output=True, text=True)
    assert p.returncode != 0 and "APPROVAL_PUBKEY" in p.stderr and not (root / "base-build-ran").exists()
    p = subprocess.run(["/bin/bash", str(sh)], check=False, env={**env, "SEALED_ROOM_KEY_HANDOVER_APPROVAL_PUBKEY": PUBKEY}, capture_output=True, text=True)
    assert p.returncode == 0 and (root / "base-build-ran").exists()
