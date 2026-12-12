"""Wave 2A (task 12d B1): build-guest.sh can switch on sealed_only rooms and the dedicated post-create lock.

Off (unset or 0) must add no byte to room.env, so a build with both off keeps the room.env and the
measurement main writes. On, the lines are the keys install.sh reads for the receipts unit.
"""
from __future__ import annotations

import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SEALED = ROOT / "room-kit" / "sealed"
BASH = shutil.which("bash")
pytestmark = pytest.mark.skipif(BASH is None, reason="needs bash")
BUILD = (SEALED / "build-guest.sh").read_text()
BLOCK = BUILD[BUILD.index("# >>> sealed_only switch"):BUILD.index("# <<< sealed_only switch")]
BEFORE = "ROOM_SEALED_EXEC=0\nROOM_GUEST_INGRESS=0\n"


def _run(tmp_path: Path, env: dict[str, str]) -> str:
    (tmp_path / "opt" / "room-kit").mkdir(parents=True, exist_ok=True)
    room_env = tmp_path / "opt" / "room-kit" / "room.env"
    room_env.write_text(BEFORE)
    lines = "".join(f"{k}={shlex.quote(v)}\n" for k, v in env.items())
    script = f"set -euo pipefail\nR={shlex.quote(str(tmp_path))}\n{lines}{BLOCK}"
    proc = subprocess.run([BASH, "-c", script], check=False, capture_output=True, text=True, timeout=30,
                          env={"PATH": "/usr/bin:/bin"})
    assert proc.returncode == 0, proc.stderr
    return room_env.read_text()


@pytest.mark.parametrize("env", [
    {},
    {"SEALED_ROOM_SEALED_ONLY": "0"},
    {"SEALED_ROOM_SEALED_ONLY": "0", "SEALED_ROOM_DEDICATED_POST_CREATE_LOCK": "0"},
    {"SEALED_ROOM_SEALED_ONLY": "yes"},
    {"SEALED_ROOM_DEDICATED_POST_CREATE_LOCK": "1"},  # the lock alone has no watermark store: not written
])
def test_off_leaves_room_env_byte_for_byte(tmp_path, env) -> None:
    assert _run(tmp_path, env) == BEFORE


def test_sealed_only_on_writes_one_line(tmp_path) -> None:
    assert _run(tmp_path, {"SEALED_ROOM_SEALED_ONLY": "1"}) == BEFORE + "ROOM_SEALED_ONLY_ENABLED=1\n"


def test_both_on_write_the_two_keys_install_sh_reads(tmp_path) -> None:
    out = _run(tmp_path, {"SEALED_ROOM_SEALED_ONLY": "1", "SEALED_ROOM_DEDICATED_POST_CREATE_LOCK": "1"})
    assert out == BEFORE + "ROOM_SEALED_ONLY_ENABLED=1\nROOM_DEDICATED_POST_CREATE_LOCK=1\n"
    install = (ROOT / "room-kit" / "install.sh").read_text()
    for key in ("ROOM_SEALED_ONLY_ENABLED", "ROOM_DEDICATED_POST_CREATE_LOCK"):
        assert f'"${{{key}:-0}}" = 1' in install
        assert f"Environment={key}=1" in install


def test_the_heredoc_main_writes_is_unchanged() -> None:
    room_env = BUILD.split('cat > "$R/opt/room-kit/room.env" <<EOF')[1]
    heredoc, after = room_env.split("\nEOF\n", 1)
    assert "SEALED_ONLY" not in heredoc and "POST_CREATE_LOCK" not in heredoc
    assert "# >>> sealed_only switch" in after


def test_the_example_names_both_switches_off() -> None:
    example = (SEALED / "sealed.env.example").read_text().splitlines()
    assert "SEALED_ROOM_SEALED_ONLY=0" in example
    assert "SEALED_ROOM_DEDICATED_POST_CREATE_LOCK=0" in example
