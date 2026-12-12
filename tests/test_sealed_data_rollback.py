"""Rollback check on the sealed data volume (SEC-05 A5/F7, docs/SEALED_DISK_INTEGRITY.md).

- sealed_data_generation.py alone: a fresh volume starts at 1 and counts up; a stale
  header, a stale volume record, a forged or 1-byte-flipped header token, a token for
  another volume and a stripped record all fail closed (exit 3); a power cut between
  the header and the volume write is accepted; a whole-file rollback agrees with
  itself and is caught only with an attested floor (a positive control for the limit).
- sealed-data.sh with ROOM_DATA_ROLLBACK=1 on the fake cryptsetup of
  tests/test_sealed_disk_integrity.py: the generation is in the status, a header or
  volume put back closes the volume as tampered (guest-boot.sh then stops the hotel),
  and with the setting off nothing new runs and the status has no new key.
- build-guest.sh: the setting needs the integrity layout and the data volume, and is
  one room.env line only when on.

The fake models the mount point as a plain directory (the "volume") and the
generation token as a file in its state directory (the "header"): putting either
back is what a host can do to data.raw. The real kernel path for 1-byte flips in
ciphertext is tests/test_sealed_disk_integrity_root.py.
"""
from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from test_room_kit_installer_behaviour import BASH
from test_sealed_disk_integrity import _disk, STOP

ROOT = Path(__file__).resolve().parents[1]
SEALED = ROOT / "room-kit" / "sealed"
TOOL = SEALED / "sealed_data_generation.py"
UUID = "0b1c2d3e-0000-4000-8000-000000000001"


def _mod():
    spec = importlib.util.spec_from_file_location("sealed_data_generation", TOOL)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


G = _mod()


def boot(mnt: Path, token: str, created: bool = False, floor: int | None = None) -> tuple[int, str]:
    """One boot as sealed-data.sh runs it: check, header write, volume write. Returns (gen, new token)."""
    out = G.check(mnt, token, UUID, created, floor)
    G.commit(mnt, out["generation"])
    return out["generation"], json.dumps(out["token"])


# ---------------------------------------------------------------- the tool

def test_a_new_volume_starts_at_one_and_counts_up_each_boot(tmp_path: Path) -> None:
    g, tok = boot(tmp_path, "", created=True)
    assert g == 1
    for want in (2, 3, 4):
        g, tok = boot(tmp_path, tok)
        assert g == want
    assert (tmp_path / ".cathedral" / "generation.key").stat().st_mode & 0o777 == 0o600


def test_a_stale_header_over_a_newer_volume_fails_closed(tmp_path: Path) -> None:
    _, t1 = boot(tmp_path, "", created=True)
    _, t2 = boot(tmp_path, t1)
    _, t3 = boot(tmp_path, t2)
    with pytest.raises(G.Rollback, match="stale header"):
        G.check(tmp_path, t1, UUID, False, None)


def test_a_stale_volume_under_a_newer_header_fails_closed(tmp_path: Path) -> None:
    _, t1 = boot(tmp_path, "", created=True)
    old = (tmp_path / ".cathedral" / "generation").read_bytes()
    _, t2 = boot(tmp_path, t1)
    _, t3 = boot(tmp_path, t2)
    (tmp_path / ".cathedral" / "generation").write_bytes(old)  # the host puts the volume blocks back
    with pytest.raises(G.Rollback, match="stale volume"):
        G.check(tmp_path, t3, UUID, False, None)


def test_a_power_cut_after_the_header_write_is_accepted_once(tmp_path: Path) -> None:
    _, t1 = boot(tmp_path, "", created=True)
    out = G.check(tmp_path, t1, UUID, False, None)  # header written (gen 2), volume never committed
    t2 = json.dumps(out["token"])
    g, _ = boot(tmp_path, t2)
    assert g == 3


def test_a_power_cut_in_the_first_boot_is_accepted(tmp_path: Path) -> None:
    out = G.check(tmp_path, "", UUID, True, None)  # key made, header written, volume never committed
    g, _ = boot(tmp_path, json.dumps(out["token"]))
    assert g == 2


@pytest.mark.parametrize("field", ["mac", "generation"])
def test_a_one_byte_flip_in_the_header_token_fails_closed(tmp_path: Path, field: str) -> None:
    _, t1 = boot(tmp_path, "", created=True)
    _, t2 = boot(tmp_path, t1)
    tok = json.loads(t2)
    if field == "mac":
        tok["mac"] = ("0" if tok["mac"][0] != "0" else "1") + tok["mac"][1:]
    else:
        tok["generation"] += 5  # the host raises the number to push the volume forward
    with pytest.raises(G.Rollback, match="MAC does not verify"):
        G.check(tmp_path, json.dumps(tok), UUID, False, None)


def test_a_token_from_another_volume_fails_closed(tmp_path: Path) -> None:
    _, t1 = boot(tmp_path, "", created=True)
    with pytest.raises(G.Rollback, match="another volume"):
        G.check(tmp_path, t1, UUID.replace("1", "2"), False, None)


def test_a_stripped_record_on_an_old_volume_fails_closed(tmp_path: Path) -> None:
    _, t1 = boot(tmp_path, "", created=True)
    with pytest.raises(G.Rollback, match="header has no generation token"):
        G.check(tmp_path, "", UUID, False, None)
    shutil.rmtree(tmp_path / ".cathedral")
    with pytest.raises(G.Rollback, match="no generation key"):
        G.check(tmp_path, "", UUID, False, None)


def test_positive_control_a_whole_file_rollback_agrees_with_itself_without_a_floor(tmp_path: Path) -> None:
    # The limit, stated as a test: header and volume put back from the same earlier time.
    _, t1 = boot(tmp_path, "", created=True)
    old_vol = (tmp_path / ".cathedral" / "generation").read_bytes()
    _, t2 = boot(tmp_path, t1)
    boot(tmp_path, t2)
    (tmp_path / ".cathedral" / "generation").write_bytes(old_vol)
    assert G.check(tmp_path, t1, UUID, False, None)["generation"] == 2  # unseen without a witness
    with pytest.raises(G.Rollback, match="below the attested floor 3"):
        G.check(tmp_path, t1, UUID, False, 3)  # a witness that saw 3 catches it


def test_positive_control_a_volume_from_the_last_boot_is_accepted_two_boots_is_not(tmp_path: Path) -> None:
    # The second limit, stated as a test: the count moves once per boot, and the power-cut
    # allowance (header = volume + 1) means a volume copy from the last boot still agrees.
    _, t1 = boot(tmp_path, "", created=True)
    vol1 = (tmp_path / ".cathedral" / "generation").read_bytes()
    _, t2 = boot(tmp_path, t1)
    vol2 = (tmp_path / ".cathedral" / "generation").read_bytes()
    _, t3 = boot(tmp_path, t2)
    (tmp_path / ".cathedral" / "generation").write_bytes(vol2)  # one boot back: unseen
    assert G.check(tmp_path, t3, UUID, False, None)["generation"] == 4
    (tmp_path / ".cathedral" / "generation").write_bytes(vol1)  # two boots back: caught
    with pytest.raises(G.Rollback, match="stale volume"):
        G.check(tmp_path, t3, UUID, False, None)


def test_the_cli_exits_3_on_rollback_and_0_on_success(tmp_path: Path) -> None:
    mnt = tmp_path / "mnt"
    mnt.mkdir()
    run = lambda *a: subprocess.run(["python3", "-I", str(TOOL), *a], capture_output=True, text=True, timeout=30)
    p = run("check", "--mnt", str(mnt), "--uuid", UUID, "--created")
    assert p.returncode == 0, p.stderr
    out = json.loads(p.stdout)
    assert out["generation"] == 1 and out["token"]["type"] == "cathedral-sealed-data-generation"
    assert run("commit", "--mnt", str(mnt), "--generation", "1").returncode == 0
    p = run("check", "--mnt", str(mnt), "--uuid", UUID)
    assert p.returncode == 3 and p.stderr.startswith("rollback: the header has no generation token")


# ---------------------------------------------------------------- sealed-data.sh

# A wrapper over the shared fake cryptsetup: the generation token (id 1) in its own file,
# luksUUID, and umount. Everything else goes to the shared fake unchanged.
WRAP = r"""#!@BASH@
args=("$@")
if [ "$1" = luksUUID ]; then printf 'cryptsetup %s\n' "$*" >> "$FAKE_LOG"; echo "@UUID@"; exit 0; fi
if [ "$1" = token ] && printf '%s\n' "$@" | grep -qx -- 1; then
  printf 'cryptsetup %s\n' "$*" >> "$FAKE_LOG"
  case "$2" in
    export) cat "$FAKE_STATE/gentoken" 2>/dev/null || exit 1 ;;
    import) cat > "$FAKE_STATE/gentoken" ;;
  esac
  exit 0
fi
exec "$(dirname "$0")/cryptsetup.inner" "$@"
"""


def _rdisk(tmp_path: Path):
    d = _disk(tmp_path)
    bin_ = tmp_path / "bin"
    (bin_ / "cryptsetup").rename(bin_ / "cryptsetup.inner")
    (bin_ / "cryptsetup").write_text(WRAP.replace("@BASH@", BASH).replace("@UUID@", UUID))
    (bin_ / "cryptsetup").chmod(0o755)
    (bin_ / "umount").write_text(f'#!{BASH}\nprintf "umount %s\\n" "$*" >> "$FAKE_LOG"; rm -f "$FAKE_STATE/mounted"\n')
    (bin_ / "umount").chmod(0o755)
    orig = d.boot
    rb_env = tmp_path / "room-rb.env"

    def boot_rb(integrity: str = "data", **extra: str):
        # _disk.boot writes its own room.env; point the script at one with the rollback line.
        rb_env.write_text(f"ROOM_ID=room-sealed\nROOM_DISK_INTEGRITY={integrity}\nROOM_DATA_ROLLBACK=1\n")
        return orig(integrity, SEALED_DATA_GENTOOL=str(TOOL), SEALED_DATA_ROOM_ENV=str(rb_env), **extra)

    d.boot_rb = boot_rb
    d.boot_off = lambda integrity="data": orig(integrity, SEALED_DATA_GENTOOL=str(TOOL))
    d.mnt = tmp_path / "mnt"
    d.gentoken = d.state / "gentoken"
    return d


def test_rollback_on_counts_up_in_the_status_and_both_copies(tmp_path: Path) -> None:
    d = _rdisk(tmp_path)
    proc, st = d.boot_rb()
    assert proc.returncode == 0, proc.stderr
    assert st["state"] == "new" and st["generation"] == 1 and st["persistent"] is True
    proc, st = d.boot_rb()
    assert proc.returncode == 0, proc.stderr
    assert st["state"] == "open" and st["generation"] == 2
    assert json.loads(d.gentoken.read_text())["generation"] == 2
    assert json.loads((d.mnt / ".cathedral" / "generation").read_text())["generation"] == 2
    assert "generation 2 (header and volume agree)" in proc.stdout


def test_a_header_put_back_closes_the_volume_as_tampered(tmp_path: Path) -> None:
    d = _rdisk(tmp_path)
    d.boot_rb()
    old = d.gentoken.read_text()
    d.boot_rb()
    d.boot_rb()
    d.gentoken.write_text(old)
    proc, st = d.boot_rb()
    assert proc.returncode == 0
    assert st["state"] == "tampered" and st["persistent"] is False
    assert st["detail"].startswith("rollback: stale header") and st["generation"] is None
    assert d.calls("umount") and d.calls("cryptsetup close")
    assert json.loads((d.mnt / ".cathedral" / "generation").read_text())["generation"] == 3, "volume left untouched"


def test_volume_blocks_put_back_close_the_volume_as_tampered(tmp_path: Path) -> None:
    d = _rdisk(tmp_path)
    d.boot_rb()
    old = (d.mnt / ".cathedral" / "generation").read_bytes()
    d.boot_rb()
    d.boot_rb()
    (d.mnt / ".cathedral" / "generation").write_bytes(old)
    proc, st = d.boot_rb()
    assert st["state"] == "tampered" and st["detail"].startswith("rollback: stale volume")


def test_a_flipped_token_byte_closes_the_volume_as_tampered(tmp_path: Path) -> None:
    d = _rdisk(tmp_path)
    d.boot_rb()
    d.boot_rb()
    raw = bytearray(d.gentoken.read_bytes())
    i = raw.index(b'"mac": "') + 8
    raw[i] = ord("0") if raw[i] != ord("0") else ord("1")
    d.gentoken.write_bytes(bytes(raw))
    proc, st = d.boot_rb()
    assert st["state"] == "tampered" and "MAC does not verify" in st["detail"]


def test_a_stripped_token_closes_the_volume_as_tampered(tmp_path: Path) -> None:
    d = _rdisk(tmp_path)
    d.boot_rb()
    d.gentoken.unlink()
    proc, st = d.boot_rb()
    assert st["state"] == "tampered" and "header has no generation token" in st["detail"]


def test_rollback_off_runs_nothing_new_and_writes_no_new_status_key(tmp_path: Path) -> None:
    d = _rdisk(tmp_path)
    for want in ("new", "open"):
        proc, st = d.boot_off()
        assert proc.returncode == 0, proc.stderr
        assert st["state"] == want and "generation" not in st
        assert not d.calls("cryptsetup luksUUID") and not d.calls("cryptsetup token export --token-id 1")
    assert not d.gentoken.exists() and not (d.mnt / ".cathedral").exists()


def test_guest_boot_stops_the_hotel_on_a_rollback_status(tmp_path: Path) -> None:
    if BASH is None:
        pytest.skip("needs bash 4+")
    env_file = tmp_path / "room.env"
    env_file.write_text("ROOM_WORKSPACES_SOURCE=/srv/sealed-data/workspaces\nROOM_DISK_INTEGRITY=data\nROOM_DATA_ROLLBACK=1\n")
    st = tmp_path / "sealed-data.status"
    st.write_text(json.dumps({"state": "tampered", "persistent": False, "key_id": None, "generation": None,
                              "detail": "rollback: stale header"}))
    block = STOP.replace("/opt/room-kit/room.env", str(env_file)).replace("/run/sealed-data.status", str(st))
    proc = subprocess.run([BASH, "-c", "set -euo pipefail\n" + block + "echo continued"], capture_output=True, text=True, timeout=10)
    assert proc.returncode == 1 and "continued" not in proc.stdout
    assert "not the latest" in proc.stdout


def test_the_rollback_check_runs_after_the_mount_and_before_workspaces_are_made() -> None:
    text = (SEALED / "sealed-data.sh").read_text()
    assert text.index('mount -t xfs -o nosuid') < text.index("# >>> data volume rollback check")
    assert text.index("# <<< data volume rollback check") < text.index('install -d -m 0700 "$MNT/workspaces"')
    block = text[text.index("# >>> data volume rollback check"):text.index("# <<< data volume rollback check")]
    # Header first, then the volume (crash order the tool accepts).
    assert block.index("token import --token-id") < block.index('"$GENTOOL" commit')


# ---------------------------------------------------------------- build-guest.sh

BUILD = (SEALED / "build-guest.sh").read_text()
BUILD_BLOCK = BUILD[BUILD.index("# >>> disk integrity"):BUILD.index("# <<< disk integrity")]


@pytest.mark.parametrize("integrity,rollback,data_gib,ok,message", [
    (None, None, "0", True, ""), ("data", "0", "8", True, ""), ("data", "1", "8", True, ""),
    ("all", "1", "8", True, ""), ("off", "1", "8", False, "needs the data volume"),
    ("all", "1", "0", False, "needs the data volume"), ("data", "yes", "8", False, "must be 0 or 1"),
])
def test_build_checks_the_rollback_setting(integrity, rollback, data_gib, ok, message) -> None:
    if BASH is None:
        pytest.skip("needs bash 4+")
    env = {"PATH": "/usr/bin:/bin", "DATA_GIB": data_gib}
    if integrity is not None:
        env["SEALED_DISK_INTEGRITY"] = integrity
    if rollback is not None:
        env["SEALED_DATA_ROLLBACK"] = rollback
    proc = subprocess.run([BASH, "-c", "set -euo pipefail\n" + BUILD_BLOCK + 'echo "rb=$DATA_ROLLBACK"'],
                          capture_output=True, text=True, timeout=10, env=env)
    assert (proc.returncode == 0) is ok, proc.stderr
    if ok:
        assert proc.stdout.strip() == f"rb={rollback or '0'}"
    else:
        assert message in proc.stderr


def test_build_writes_the_room_env_line_and_tool_only_when_on() -> None:
    room_env = BUILD[BUILD.index('cat > "$R/opt/room-kit/room.env" <<EOF'):]
    assert "ROLLBACK" not in room_env[:room_env.index("\nEOF\n")]
    assert '[ "$DATA_ROLLBACK" = 0 ] || echo "ROOM_DATA_ROLLBACK=1" >> "$R/opt/room-kit/room.env"' in BUILD
    assert ('[ "$DATA_ROLLBACK" = 0 ] || install -m 0755 "$KIT/sealed/sealed_data_generation.py" '
            '"$R/usr/local/sbin/sealed_data_generation.py"') in BUILD


# ---------------------------------------------------------------- room_health.py

def test_health_shows_the_generation_only_when_the_status_has_it(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ROOM_DOCKER_SOCK", "/nonexistent.sock")
    spec = importlib.util.spec_from_file_location("room_health_sec05", ROOT / "room-kit" / "room_health.py")
    h = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(h)
    env = {"ROOM_WORKSPACES": "1", "ROOM_WORKSPACES_SOURCE": "/srv/sealed-data/workspaces"}
    st = tmp_path / "s"
    st.write_text(json.dumps({"state": "open", "persistent": True, "key_id": "k", "detail": "d"}))
    assert h.workspaces_storage(env, st) == {"state": "open", "persistent": True, "key_id": "k", "detail": "d"}
    st.write_text(json.dumps({"state": "open", "persistent": True, "key_id": "k", "detail": "d", "generation": 7}))
    assert h.workspaces_storage(env, st)["generation"] == 7


def test_positive_control_without_the_check_a_header_put_back_goes_unseen(tmp_path: Path) -> None:
    text = (SEALED / "sealed-data.sh").read_text()
    cut = text[:text.index("# >>> data volume rollback check")] + text[text.index("# <<< data volume rollback check"):]
    d = _disk(tmp_path, cut)
    rb = tmp_path / "rb.env"
    rb.write_text("ROOM_ID=room-sealed\nROOM_DISK_INTEGRITY=data\nROOM_DATA_ROLLBACK=1\n")
    d.boot("data", SEALED_DATA_ROOM_ENV=str(rb))
    proc, st = d.boot("data", SEALED_DATA_ROOM_ENV=str(rb))
    assert st["state"] == "open", "the tamper tests above fail only because of the rollback block"
