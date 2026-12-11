"""Key handover 2C-2b task 2: install.sh, inside the "key handover flag (install.sh)" block only.

Golden files were captured from the UNMODIFIED install.sh (same fake host as the behaviour tests):
  golden/install_flag_off.json        flag off: room.env and every unit file
  golden/install_flag_on_before.json  flag on (3 settings given), before the change
Flag off: byte for byte equal to the golden. Flag on: the golden plus exactly two room.env lines
(the two settings) and exactly one unit line changed (Requires= to Wants= for the room API in the receipts unit).
"""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_room_kit_installer_behaviour import BASH, FakeHost, KIT  # noqa: E402

import pytest  # noqa: E402

NEEDS_BASH = pytest.mark.skipif(BASH is None or shutil.which("bzip2") is None, reason="needs bash 4+ and bzip2")
TEXT_ONLY = {"test_the_change_is_only_inside_the_marked_block", "test_receipts_env_block_is_inside_a_flag_block_after_the_unit_is_created", "test_sealed_data_scripts_are_installed_with_the_run_bit"}  # read install.sh only; run without bzip2

GOLDEN = Path(__file__).resolve().parent / "golden"
PUBKEY = "ab" * 32
TCB = "genoa:bl=12,tee=0,snp=30,ucode=88"
ON = {"ROOM_KEY_HANDOVER": "1", "ROOM_KEY_HANDOVER_APPROVAL_PUBKEY": PUBKEY, "ROOM_KEY_HANDOVER_MIN_TCB": TCB}
RECEIPTS = "unit/room-a-receipts.service"
ENV_LINES = [f"Environment=ROOM_KEY_HANDOVER=1 ROOM_ID=room-a ROOM_KEY_HANDOVER_APPROVAL_PUBKEY={PUBKEY}",
             f'Environment="ROOM_KEY_HANDOVER_MIN_TCB={TCB}"']


def _capture(tmp_path: Path, **env: str) -> dict[str, str]:
    host = FakeHost(tmp_path)
    proc = host.install(str(host.room_env(**env)))
    assert proc.returncode == 0, proc.stdout + proc.stderr[-4000:]
    out = {f"unit/{f.name}": f.read_text().replace(str(tmp_path), "<TMP>") for f in sorted(host.units.glob("*"))}
    out["etc/room.env"] = (host.etc / "room.env").read_text().replace(str(tmp_path), "<TMP>")
    return out


def _golden(name: str) -> dict[str, str]:
    return json.loads((GOLDEN / name).read_text())


def test_flag_off_every_unit_and_room_env_equal_todays_bytes(tmp_path):
    got, want = _capture(tmp_path), _golden("install_flag_off.json")
    assert sorted(got) == sorted(want)
    for k in want:
        assert got[k] == want[k], k
    assert "Requires=room-a.service\n" in got[RECEIPTS] and "Wants=room-a.service" not in got[RECEIPTS]
    assert "ROOM_KEY_HANDOVER_APPROVAL_PUBKEY" not in got["etc/room.env"]


def test_flag_off_ignores_the_two_settings(tmp_path):
    got = _capture(tmp_path, ROOM_KEY_HANDOVER_APPROVAL_PUBKEY=PUBKEY, ROOM_KEY_HANDOVER_MIN_TCB=TCB)
    want = _golden("install_flag_off.json")
    assert got == want


def test_flag_on_adds_exactly_two_keys_and_changes_exactly_one_unit_line(tmp_path):
    got, before = _capture(tmp_path, **ON), _golden("install_flag_on_before.json")
    assert sorted(got) == sorted(before)
    for k in before:
        if k not in (RECEIPTS, "etc/room.env"):
            assert got[k] == before[k], k
    # room.env: the old text plus exactly the two settings, at the end of the key list
    assert got["etc/room.env"] == before["etc/room.env"] + f'ROOM_KEY_HANDOVER_APPROVAL_PUBKEY="{PUBKEY}"\nROOM_KEY_HANDOVER_MIN_TCB="{TCB}"\n'
    # receipts unit: the one dependency line differs, plus the two Environment lines the front reads (task 9b)
    old, new = before[RECEIPTS].splitlines(), got[RECEIPTS].splitlines()
    i = new.index(ENV_LINES[0])
    assert new[i:i + 2] == ENV_LINES                                  # both lines, next to each other, in this order
    assert i < next(n for n, ln in enumerate(new) if ln.startswith("ExecStart="))
    rest = new[:i] + new[i + 2:]
    assert len(rest) == len(old)
    assert [(a, b) for a, b in zip(old, rest) if a != b] == [("Requires=room-a.service", "Wants=room-a.service")]


def test_flag_on_room_api_unit_and_others_still_require_their_deps(tmp_path):
    got = _capture(tmp_path, **ON)
    assert got["unit/room-a.service"] == _golden("install_flag_on_before.json")["unit/room-a.service"]
    assert "Requires=room-a-docker.service" in got["unit/room-a.service"]


def test_the_change_is_only_inside_the_marked_block():
    text = (KIT / "install.sh").read_text()
    block = text[text.index("# >>> key handover flag (install.sh)"):text.index("# <<< key handover flag (install.sh)")]
    assert 'ROOM_KEY_HANDOVER:-0}" = 1' in block and "Wants" in block
    # the only other touch is the one variable in the receipts unit line
    assert text.count("$RECEIPTS_API_DEP=$ROOM_ID.service") == 1
    assert text.count("RECEIPTS_API_DEP") == 3


def test_sealed_data_scripts_are_installed_with_the_run_bit():
    # guest-boot.sh and the quiesce put_back run these directly: mode 0644 would fail with rc=126
    build = (KIT / "sealed" / "build-guest.sh").read_text()
    assert 'install -m 0755 "$KIT/sealed/sealed-data.sh" ' in build
    assert 'install -m 0755 "$KIT/sealed/sealed-data-quiesce.sh" ' in (KIT / "install.sh").read_text()


QUIESCE = "sealed-data-quiesce.sh"


def test_quiesce_script_is_not_installed_with_the_flag_off(tmp_path):
    host = FakeHost(tmp_path)
    proc = host.install(str(host.room_env()))
    assert proc.returncode == 0, proc.stdout + proc.stderr[-4000:]
    assert not (host.opt / "bin" / QUIESCE).exists()
    assert not any(QUIESCE in c for c in host.calls())


def test_quiesce_script_is_installed_executable_with_the_flag_on(tmp_path):
    host = FakeHost(tmp_path)
    proc = host.install(str(host.room_env(**ON)))
    assert proc.returncode == 0, proc.stdout + proc.stderr[-4000:]
    dst = host.opt / "bin" / QUIESCE
    assert dst.read_bytes().split(b"\n", 1)[1] == (KIT / "sealed" / QUIESCE).read_bytes().split(b"\n", 1)[1]
    assert dst.stat().st_mode & 0o777 == 0o755


SCAN = "handover_quiet_scan.py"


def test_quiet_scan_is_not_installed_with_the_flag_off(tmp_path):
    host = FakeHost(tmp_path)
    assert host.install(str(host.room_env())).returncode == 0
    assert not (host.opt / "bin" / SCAN).exists()


def test_quiet_scan_is_installed_beside_the_script_with_the_flag_on(tmp_path):
    host = FakeHost(tmp_path)
    proc = host.install(str(host.room_env(**ON)))
    assert proc.returncode == 0, proc.stdout + proc.stderr[-4000:]
    dst = host.opt / "bin" / SCAN
    assert dst.read_bytes() == (KIT / "sealed" / SCAN).read_bytes()
    assert dst.parent == (host.opt / "bin" / QUIESCE).parent


def test_flag_on_receipts_unit_holds_exactly_the_two_environment_lines(tmp_path):
    unit = _capture(tmp_path, **ON)[RECEIPTS].splitlines()
    assert [ln for ln in unit if "ROOM_KEY_HANDOVER" in ln or "ROOM_ID=" in ln] == ENV_LINES


def test_flag_off_receipts_unit_has_no_handover_text_and_no_room_id(tmp_path):
    unit = _capture(tmp_path)[RECEIPTS]
    assert "ROOM_KEY_HANDOVER" not in unit and "ROOM_ID=" not in unit


def test_flag_on_refuses_a_bad_min_tcb_pubkey_or_room_id(tmp_path):
    cases = [({"ROOM_KEY_HANDOVER_MIN_TCB": "genoa:bl=1|x"}, "ROOM_KEY_HANDOVER_MIN_TCB"),
             ({"ROOM_KEY_HANDOVER_MIN_TCB": "genoa:bl=1%h"}, "ROOM_KEY_HANDOVER_MIN_TCB"),
             ({"ROOM_KEY_HANDOVER_MIN_TCB": ""}, "ROOM_KEY_HANDOVER_MIN_TCB"),
             ({"ROOM_KEY_HANDOVER_APPROVAL_PUBKEY": "AB" * 32}, "ROOM_KEY_HANDOVER_APPROVAL_PUBKEY"),
             ({"ROOM_KEY_HANDOVER_APPROVAL_PUBKEY": "00" * 32}, "ROOM_KEY_HANDOVER_APPROVAL_PUBKEY"),
             ({"ROOM_ID": "room/a"}, "ROOM_ID")]
    for n, (bad, name) in enumerate(cases):
        host = FakeHost(tmp_path / f"case{n}")
        proc = host.install(str(host.room_env(**{**ON, **bad})))
        assert proc.returncode != 0, bad
        assert name in proc.stderr, (bad, proc.stderr[-500:])


def test_receipts_env_block_is_inside_a_flag_block_after_the_unit_is_created():
    text = (KIT / "install.sh").read_text()
    start = text.index("# >>> key handover receipts env (install.sh)")
    end = text.index("# <<< key handover receipts env (install.sh)")
    block = text[start:end]
    assert block.count('if [ "${ROOM_KEY_HANDOVER:-0}" = 1 ]; then') == 1 and block.rstrip().endswith("fi")
    assert "ROOM_KEY_HANDOVER_MIN_TCB=$ROOM_KEY_HANDOVER_MIN_TCB" in block and "ROOM_ID=$ROOM_ID" in block
    assert start > text.index('cat > "$UNIT_DIR/$ROOM_ID-receipts.service"')
    assert start < text.index('ExecStart=$ROOM_OPT/venv/bin/python $ROOM_OPT/bin/room_receipts.py')
    assert text.count("# >>> key handover receipts env (install.sh)") == 1


for _name, _fn in list(globals().items()):
    if _name.startswith("test_") and _name not in TEXT_ONLY:
        globals()[_name] = NEEDS_BASH(_fn)
