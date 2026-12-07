"""Tamper check on room disks (AB#1176, docs/SEALED_DISK_INTEGRITY.md): checks that need no root.

- sealed-data.sh with ROOM_DISK_INTEGRITY on: a new volume is LUKS2 + hmac-sha256,
  verify_header requires that layout (a host that strips the integrity from the
  header is caught), and with the setting off nothing changes;
- guest-boot.sh's scratch block: off and data keep the plain per-boot open byte for
  byte; all makes LUKS2 + hmac-sha256 with the header in guest memory;
- build-guest.sh's setting check, room.env line and watcher unit;
- sealed-integrity-watch.py turns the kernel's tamper lines into an alert line and
  a status file; room_health.py shows it.

The real kernel path (loop devices, dm-integrity, a flipped block read back as an
I/O error) is tests/test_sealed_disk_integrity_root.py, run as root in CI.
"""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from test_room_kit_installer_behaviour import BASH
from test_room_kit_sealed_data import FAKE_CRYPTSETUP, FAKE_KEYTOOL, FAKE_SIMPLE, KEY_A

ROOT = Path(__file__).resolve().parents[1]
SEALED = ROOT / "room-kit" / "sealed"
AUTHENC = "capi:authenc(hmac(sha256),xts(aes))-plain64"

# The shared fake cryptsetup, taught what luksFormat --integrity and open do: the header
# gets the integrity object and a 96-byte key slot; the active mapping gets the AEAD cipher.
INTEGRITY_CRYPTSETUP = FAKE_CRYPTSETUP.replace(
    """      "tokens":{}}, open(sys.argv[1],"w"))' "$H" ;;""",
    """      "tokens":{}}, open(sys.argv[1],"w"))' "$H"
    if printf '%s\\n' "${args[@]}" | grep -qx -- --integrity; then
      python3 -c 'import json,sys; h=json.load(open(sys.argv[1]))
h["keyslots"]["0"]["key_size"]=96
h["segments"]["0"]["integrity"]={"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"none"}
json.dump(h, open(sys.argv[1],"w"))' "$H"
    fi ;;""").replace(
    """open(sys.argv[2]+"-sector","w").write(str(s.get("sector_size","")))' "$H" "$FAKE_STATE/map\"""",
    """open(sys.argv[2]+"-sector","w").write(str(s.get("sector_size","")))
open(sys.argv[2]+"-integrity","w").write("1" if s.get("integrity") else "")' "$H" "$FAKE_STATE/map\"""")
assert INTEGRITY_CRYPTSETUP.count("--integrity") == 1 and "map-integrity" not in INTEGRITY_CRYPTSETUP

# The header copy in guest memory (integrity on): luksHeaderBackup copies the host's header
# (and its token) to a file; open --header, luksDump and token export on that file read the
# copy, never the host's header. FAKE_SWAP_AFTER_BACKUP: the host rewrites its on-disk header
# to a null cipher right after the copy (the TOCTOU swap).
INTEGRITY_CRYPTSETUP = INTEGRITY_CRYPTSETUP.replace(
    """H=$FAKE_STATE/header.json
""",
    """H=$FAKE_STATE/header.json
for ((i = 0; i < ${#args[@]}; i++)); do [ "${args[$i]}" = --header ] && H=${args[$((i + 1))]}; done
target=${args[-1]}
""").replace(
    """  luksDump) [ "$2" = --dump-json-metadata ] && cat "$H" ;;""",
    """  luksDump) [ "$2" = --dump-json-metadata ] || exit 9
            if [ "$target" != "$SEALED_DATA_DEV" ]; then cat "$target"; else cat "$H"; fi ;;
  luksHeaderBackup)
    for ((i = 0; i < ${#args[@]}; i++)); do [ "${args[$i]}" = --header-backup-file ] && out=${args[$((i + 1))]}; done
    [ ! -e "$out" ] || exit 1
    cp "$H" "$out"; cp "$FAKE_STATE/token" "$out.token" 2>/dev/null || true
    if [ -n "${FAKE_SWAP_AFTER_BACKUP:-}" ]; then
      python3 -c 'import json,sys; h=json.load(open(sys.argv[1])); h["segments"]["0"]["encryption"]="cipher_null-ecb"
h["segments"]["0"].pop("integrity", None); json.dump(h, open(sys.argv[1],"w"))' "$H"
    fi ;;""").replace(
    """           export) cat "$FAKE_STATE/token" 2>/dev/null || exit 1 ;;""",
    """           export) if [ "$target" != "$SEALED_DATA_DEV" ]; then cat "$target.token" 2>/dev/null || exit 1
                   else cat "$FAKE_STATE/token" 2>/dev/null || exit 1; fi ;;""")
assert "luksHeaderBackup)" in INTEGRITY_CRYPTSETUP and "$target.token" in INTEGRITY_CRYPTSETUP

INTEGRITY_DMSETUP = (
    'printf "dmsetup %s\\n" "$*" >> "$FAKE_LOG"; [ "$1" = table ] || exit 0; '
    'c=$(cat "$FAKE_STATE/map-cipher" 2>/dev/null); s=$(cat "$FAKE_STATE/map-sector" 2>/dev/null); '
    'i=$(cat "$FAKE_STATE/map-integrity" 2>/dev/null); [ -n "$c" ] || exit 1; '
    'if [ "$2" = sealed-data_dif ]; then [ -n "$i" ] || exit 1; '
    '  echo "0 8100000 integrity 7:0 32768 32 J 1 block_size:4096"; exit 0; fi; '
    'if [ -n "$i" ]; then echo "0 8100000 crypt ' + AUTHENC + ' :96:logon:cryptsetup:x-d0 0 253:0 0 2 integrity:32:aead sector_size:$s"; '
    'else echo "0 8216576 crypt $c 0000 0 7:0 32768 1 sector_size:$s"; fi')


def _disk(tmp_path: Path, script_text: str | None = None):
    if BASH is None:
        pytest.skip("needs bash 4+")
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    bodies = {**{k: f"#!{BASH}\n{v}\n" for k, v in FAKE_SIMPLE.items()},
              "dmsetup": f"#!{BASH}\n{INTEGRITY_DMSETUP}\n",
              "cryptsetup": INTEGRITY_CRYPTSETUP.replace("@BASH@", BASH),
              "keytool": FAKE_KEYTOOL.replace("@BASH@", BASH)}
    for name, body in bodies.items():
        (bin_ / name).write_text(body)
        (bin_ / name).chmod(0o755)
    state, run = tmp_path / "state", tmp_path / "run"
    state.mkdir()
    run.mkdir()
    dev = tmp_path / "data.raw"
    dev.write_bytes(bytes(1 << 16))
    room_env = tmp_path / "room.env"
    mapfile = tmp_path / "mapper-sealed-data"
    script = tmp_path / "sealed-data.sh"
    text = script_text if script_text is not None else (SEALED / "sealed-data.sh").read_text()
    script.write_text(f"#!{BASH}\n" + text[len("#!/bin/bash\n"):])
    script.chmod(0o755)
    log = state / "calls.log"

    class Disk:
        def __init__(self) -> None:
            self.state, self.dev, self.room_env, self.log = state, dev, room_env, log

        def header(self) -> dict:
            return json.loads((state / "header.json").read_text())

        def write_header(self, h: dict) -> None:
            (state / "header.json").write_text(json.dumps(h))

        def boot(self, integrity: str | None, **extra: str) -> tuple[subprocess.CompletedProcess, dict]:
            room_env.write_text("ROOM_ID=room-sealed\n" + (f"ROOM_DISK_INTEGRITY={integrity}\n" if integrity else ""))
            for f in ("mounted", "map-cipher", "map-sector", "map-integrity"):
                (state / f).unlink(missing_ok=True)
            mapfile.unlink(missing_ok=True)
            log.write_text("")
            proc = subprocess.run([str(script)], capture_output=True, text=True, timeout=60, env={
                "PATH": f"{bin_}:/usr/bin:/bin:/usr/sbin:/sbin", "FAKE_LOG": str(log), "FAKE_STATE": str(state),
                "FAKE_KEY": KEY_A, "SEALED_DATA_DEV": str(dev), "SEALED_DATA_MNT": str(tmp_path / "mnt"),
                "SEALED_DATA_MAP": str(mapfile), "SEALED_DATA_STATUS": str(run / "sealed-data.status"),
                "SEALED_DATA_KEYTOOL": str(bin_ / "keytool"), "SEALED_DATA_RUNDIR": str(run),
                "SEALED_DATA_FAKE_DISK": "1", "SEALED_DATA_ROOM_ENV": str(room_env), **extra})
            st = run / "sealed-data.status"
            return proc, (json.loads(st.read_text()) if st.exists() else {})

        def calls(self, prefix: str) -> list[str]:
            return [c for c in log.read_text().splitlines() if c.startswith(prefix)]

    return Disk()


# ---------------------------------------------------------------- sealed-data.sh

@pytest.mark.parametrize("mode", ["data", "all"])
def test_integrity_on_formats_a_new_volume_with_hmac_sha256_and_reopens_it(tmp_path: Path, mode: str) -> None:
    d = _disk(tmp_path)
    proc, status = d.boot(mode)
    assert proc.returncode == 0, proc.stderr
    assert status["state"] == "new" and status["integrity"] == "hmac-sha256"
    fmt = d.calls("cryptsetup luksFormat")
    assert len(fmt) == 1 and "--integrity hmac-sha256" in fmt[0]
    assert "--integrity-no-wipe" not in fmt[0], "a never-written block must not read like a tampered one"
    assert "integrity tags written over the whole disk" in proc.stdout
    proc, status = d.boot(mode)
    assert proc.returncode == 0 and status["state"] == "open" and status["integrity"] == "hmac-sha256"
    assert not d.calls("cryptsetup luksFormat") and not d.calls("mkfs.xfs")
    assert d.calls("dmsetup table sealed-data_dif"), "the dm-integrity layer under the crypt target is checked"


def test_integrity_off_formats_exactly_as_before_and_writes_no_integrity_field(tmp_path: Path) -> None:
    d = _disk(tmp_path)
    proc, status = d.boot(None)
    assert proc.returncode == 0, proc.stderr
    assert status["state"] == "new" and "integrity" not in status
    fmt = d.calls("cryptsetup luksFormat")
    assert len(fmt) == 1 and "--integrity" not in fmt[0]
    assert fmt[0].startswith("cryptsetup luksFormat --type luks2 --batch-mode --cipher aes-xts-plain64 --key-size 512 "
                             "--sector-size 4096 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --hash sha256 "
                             "--label cathedral-sealed-data --key-file ")
    assert not d.calls("dmsetup table sealed-data_dif")
    proc, status = d.boot(None)
    assert status["state"] == "open"


def test_a_header_stripped_of_its_integrity_is_tampered_and_left_untouched(tmp_path: Path) -> None:
    # A host edits the on-disk header of an integrity volume to plain XTS (a downgrade:
    # the guest would then write blocks with no tags).
    d = _disk(tmp_path)
    d.boot("data")
    h = d.header()
    del h["segments"]["0"]["integrity"]
    h["keyslots"]["0"]["key_size"] = 64
    d.write_header(h)
    before = d.dev.read_bytes()
    proc, status = d.boot("data")
    assert proc.returncode == 0 and status["state"] == "tampered" and status["persistent"] is False
    assert "hmac-sha256 integrity" in status["detail"]
    assert not d.calls("mkfs.xfs") and not d.calls("mount") and d.calls("cryptsetup close")
    assert d.dev.read_bytes() == before


@pytest.mark.parametrize("edit", ["journal_crypt", "other_hash", "key_size"])
def test_an_integrity_header_with_another_layout_is_tampered(tmp_path: Path, edit: str) -> None:
    d = _disk(tmp_path)
    d.boot("data")
    h = d.header()
    if edit == "journal_crypt":
        h["segments"]["0"]["integrity"]["journal_integrity"] = "hmac(sha256)"
    elif edit == "other_hash":
        h["segments"]["0"]["integrity"]["type"] = "crc32c"  # an unkeyed tag the host can recompute
    else:
        h["segments"]["0"]["integrity"]["key_size"] = 16
    d.write_header(h)
    proc, status = d.boot("data")
    assert status["state"] == "tampered" and not d.calls("mount")


def test_an_off_build_refuses_a_header_that_names_integrity(tmp_path: Path) -> None:
    # Off keeps the plain layout as the only one: a header that suddenly names integrity is not ours.
    d = _disk(tmp_path)
    d.boot(None)
    h = d.header()
    h["segments"]["0"]["integrity"] = {"type": "hmac(sha256)", "journal_encryption": "none", "journal_integrity": "none"}
    d.write_header(h)
    proc, status = d.boot(None)
    assert status["state"] == "tampered"


def test_an_integrity_build_refuses_a_plain_volume(tmp_path: Path) -> None:
    # The setting is measured, so a build with it on only ever opens volumes it made with integrity.
    d = _disk(tmp_path)
    d.boot(None)
    proc, status = d.boot("data")
    assert status["state"] == "tampered" and not d.calls("mount")


def test_positive_control_without_the_integrity_check_the_downgrade_goes_unseen(tmp_path: Path) -> None:
    # Break the rule (verify_header accepts any layout) and the downgrade test above must fail.
    text = (SEALED / "sealed-data.sh").read_text()
    start, end = text.index("verify_header() {"), text.index("close_untouched() {")
    broken = text[:start] + "verify_header() { return 0; }\n\n" + text[end:]
    assert broken != text
    d = _disk(tmp_path, broken)
    d.boot("data")
    h = d.header()
    del h["segments"]["0"]["integrity"]
    h["keyslots"]["0"]["key_size"] = 64
    d.write_header(h)
    proc, status = d.boot("data")
    assert status["state"] == "open", "without the check the stripped header opens: the real test would catch it"


# ---------------------------------------------------------------- header copy and magic scan (integrity on)

def test_integrity_on_checks_and_opens_a_copy_of_the_header_in_guest_memory(tmp_path: Path) -> None:
    d = _disk(tmp_path)
    d.boot("data")
    proc, status = d.boot("data")
    assert status["state"] == "open", proc.stdout + proc.stderr
    backup = d.calls("cryptsetup luksHeaderBackup")
    assert len(backup) == 1 and backup[0].startswith(f"cryptsetup luksHeaderBackup {d.dev} --header-backup-file ")
    copy = backup[0].split("--header-backup-file ")[1]
    assert copy.startswith(str(tmp_path / "run" / "sealed-data.hdr.")), "the copy lives in /run (guest memory)"
    (opn,) = d.calls("cryptsetup open")
    assert opn.startswith(f"cryptsetup open --type luks2 --header {copy} ")
    assert d.calls(f"cryptsetup luksDump --dump-json-metadata {copy}") and not d.calls(f"cryptsetup luksDump --dump-json-metadata {d.dev}")
    assert d.calls(f"cryptsetup token export --token-id 0 {copy}")
    assert not list((tmp_path / "run").glob("sealed-data.hdr.*")), "the copy is removed at exit"


def test_a_header_swapped_on_disk_after_the_copy_is_never_used(tmp_path: Path) -> None:
    # The host rewrites its header to a null cipher right after the guest copied it. The guest
    # checks and opens only its copy, so the swapped header never reaches the mapping.
    d = _disk(tmp_path)
    d.boot("data")
    proc, status = d.boot("data", FAKE_SWAP_AFTER_BACKUP="1")
    assert status["state"] == "open", proc.stdout + proc.stderr
    assert (d.state / "map-cipher").read_text() == "aes-xts-plain64" and (d.state / "map-integrity").read_text() == "1"
    assert d.header()["segments"]["0"]["encryption"] == "cipher_null-ecb", "the host did swap its header"


def test_positive_control_opening_the_disk_header_lets_the_swap_through(tmp_path: Path) -> None:
    # Break the rule (open the host's header, not the copy): the swapped header is what opens,
    # and the mapping is built from it. Only verify_header then stands between it and a mount.
    text = (SEALED / "sealed-data.sh").read_text()
    broken = text.replace("""open_args() { [ -z "$HDR" ] || printf '%s\\0' --header "$HDR"; }""", "open_args() { :; }")
    assert broken != text
    d = _disk(tmp_path, broken)
    d.boot("data")
    proc, status = d.boot("data", FAKE_SWAP_AFTER_BACKUP="1")
    (opn,) = d.calls("cryptsetup open")
    assert "--header" not in opn
    # The null-cipher mapping was built (verify_header caught it this time and closed it):
    # the swap reached the mapping, which the real code never lets happen.
    assert status["state"] == "tampered"


def test_a_tampered_header_in_the_copy_is_refused(tmp_path: Path) -> None:
    d = _disk(tmp_path)
    d.boot("data")
    h = d.header()
    h["segments"]["0"]["encryption"] = "cipher_null-ecb"
    d.write_header(h)
    before = d.dev.read_bytes()
    proc, status = d.boot("data")
    assert status["state"] == "tampered" and not d.calls("mount") and not d.calls("mkfs.xfs")
    assert d.dev.read_bytes() == before


@pytest.mark.parametrize("off", [0x8000, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000])
def test_integrity_on_finds_a_secondary_header_at_every_luks2_offset(tmp_path: Path, off: int) -> None:
    # A disk cryptsetup cannot read but with a LUKS2 secondary magic at any offset is LUKS:
    # broken, left untouched, never formatted.
    d = _disk(tmp_path)
    with open(d.dev, "r+b") as f:
        f.truncate(8 << 20)
        f.seek(off)
        f.write(b"SKUL\xba\xbe")
    (d.state / "isluks-broken").touch()
    before = d.dev.read_bytes()
    proc, status = d.boot("data")
    assert status["state"] == "broken" and "cryptsetup cannot read" in status["detail"]
    assert not d.calls("cryptsetup luksFormat") and d.dev.read_bytes() == before


def test_integrity_off_keeps_the_old_two_offset_scan_and_the_disk_header(tmp_path: Path) -> None:
    # Off changes nothing: a magic at 1 MiB is not looked for (the blank-disk read then refuses
    # the format anyway, as before), and no header copy is made.
    d = _disk(tmp_path)
    with open(d.dev, "r+b") as f:
        f.truncate(8 << 20)
        f.seek(0x100000)
        f.write(b"SKUL\xba\xbe")
    (d.state / "isluks-broken").touch()
    proc, status = d.boot(None)
    assert status["state"] == "broken" and "not a LUKS2 volume" in status["detail"]
    (d.state / "isluks-broken").unlink()
    (tmp_path / "b").mkdir()
    d2 = _disk(tmp_path / "b")
    d2.boot(None)
    d2.boot(None)
    assert not d2.calls("cryptsetup luksHeaderBackup")
    (opn,) = d2.calls("cryptsetup open")
    assert opn.startswith("cryptsetup open --type luks2 --key-file ")


# ---------------------------------------------------------------- guest-boot.sh data volume tamper stop

STOP = GUEST_BOOT_TEXT = (SEALED / "guest-boot.sh").read_text()
STOP = STOP[STOP.index("  # >>> data volume tamper stop"):STOP.index("  # <<< data volume tamper stop")]


@pytest.mark.parametrize("integrity,state,stops", [
    ("data", "tampered", True), ("all", "tampered", True), ("data", "open", False), ("data", "locked", False),
    (None, "tampered", False),
])
def test_guest_boot_fails_closed_on_a_tampered_data_volume_only_with_integrity_on(tmp_path: Path, integrity, state, stops) -> None:
    if BASH is None:
        pytest.skip("needs bash 4+")
    env_file = tmp_path / "room.env"
    env_file.write_text("ROOM_WORKSPACES_SOURCE=/srv/sealed-data/workspaces\n" + (f"ROOM_DISK_INTEGRITY={integrity}\n" if integrity else ""))
    st = tmp_path / "sealed-data.status"
    st.write_text(json.dumps({"state": state, "persistent": False, "key_id": None, "detail": "x"}, sort_keys=True))
    block = STOP.replace("/opt/room-kit/room.env", str(env_file)).replace("/run/sealed-data.status", str(st))
    proc = subprocess.run([BASH, "-c", "set -euo pipefail\n" + block + "echo continued"], capture_output=True, text=True, timeout=10)
    if stops:
        assert proc.returncode == 1 and "continued" not in proc.stdout
        assert "[sealed-integrity] ALERT tampered: the data volume header" in proc.stdout
    else:
        assert proc.returncode == 0 and proc.stdout.strip() == "continued"


def test_the_tamper_stop_sits_after_the_data_volume_and_before_the_install() -> None:
    text = GUEST_BOOT_TEXT
    assert text.index("  /usr/local/sbin/sealed-data.sh || log ") < text.index("# >>> data volume tamper stop")
    assert text.index("# <<< data volume tamper stop") < text.index("/opt/room-kit/install.sh /opt/room-kit/room.env")


# ---------------------------------------------------------------- guest-boot.sh scratch block

GUEST_BOOT = (SEALED / "guest-boot.sh").read_text()
SCRATCH = GUEST_BOOT[GUEST_BOOT.index("# >>> scratch open"):GUEST_BOOT.index("# <<< scratch open")]


def _scratch(tmp_path: Path, integrity: str | None, dm_cipher: str = AUTHENC):
    if BASH is None:
        pytest.skip("needs bash 4+")
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    log = tmp_path / "calls.log"
    log.write_text("")
    (bin_ / "cryptsetup").write_text(f'#!{BASH}\nprintf "cryptsetup %s\\n" "$*" >> "{log}"\n')
    (bin_ / "dmsetup").write_text(f'#!{BASH}\necho "0 100 crypt {dm_cipher} :96:logon:x 0 253:0 0 2 integrity:32:aead"\n')
    for b in bin_.iterdir():
        b.chmod(0o755)
    run = tmp_path / "run"
    run.mkdir()
    env_file = tmp_path / "room.env"
    env_file.write_text("ROOM_ID=room-sealed\n" + (f"ROOM_DISK_INTEGRITY={integrity}\n" if integrity else ""))
    block = (SCRATCH.replace("/opt/room-kit/room.env", str(env_file)).replace("/run/sealed-scratch", str(run / "sealed-scratch"))
             .replace("/dev/mapper/sealed-scratch", str(tmp_path / "mapper-sealed-scratch")))
    script = f'set -euo pipefail\nlog() {{ echo "[sealed-hotel] $*"; }}\nDEV=/dev/vdb\n{block}'
    proc = subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=30,
                          env={"PATH": f"{bin_}:/usr/bin:/bin"})
    return proc, log.read_text().splitlines(), run


PLAIN_OPEN = ("cryptsetup open --type plain --cipher aes-xts-plain64 --key-size 512 --hash plain "
              "--key-file /dev/urandom --keyfile-size 64 --sector-size 4096 /dev/vdb sealed-scratch")


@pytest.mark.parametrize("integrity", [None, "data"])
def test_scratch_without_all_opens_plain_per_boot_exactly_as_before(tmp_path: Path, integrity) -> None:
    proc, calls, _ = _scratch(tmp_path, integrity)
    assert proc.returncode == 0, proc.stderr
    assert calls == [PLAIN_OPEN]


def test_scratch_with_all_is_luks2_hmac_sha256_with_the_header_in_guest_memory(tmp_path: Path) -> None:
    proc, calls, run = _scratch(tmp_path, "all")
    assert proc.returncode == 0, proc.stderr
    hdr = f"--header {run}/sealed-scratch/header"
    assert len(calls) == 2
    fmt, opn = calls
    assert fmt.startswith("cryptsetup luksFormat --type luks2 --batch-mode " + hdr)
    for opt in ("--cipher aes-xts-plain64", "--key-size 512", "--sector-size 4096", "--integrity hmac-sha256",
                "--integrity-no-journal", f"--key-file {run}/sealed-scratch/key", "--keyfile-size 32"):
        assert opt in fmt
    assert "--integrity-no-wipe" not in fmt
    assert fmt.endswith(" /dev/vdb")
    assert opn.startswith("cryptsetup open --type luks2 " + hdr + " --integrity-no-journal")  # an activation flag
    assert opn.endswith("/dev/vdb sealed-scratch")
    assert not (run / "sealed-scratch" / "key").exists(), "the key file is gone after open"
    assert "scratch integrity tags written in" in proc.stdout


def test_scratch_with_all_refuses_a_mapping_without_the_aead_cipher(tmp_path: Path) -> None:
    proc, calls, _ = _scratch(tmp_path, "all", dm_cipher="aes-xts-plain64")
    assert proc.returncode == 1 and "refusing to start" in proc.stdout


def test_guest_boot_keeps_the_scratch_before_the_data_volume() -> None:
    assert GUEST_BOOT.index("# <<< scratch open") < GUEST_BOOT.index("/usr/local/sbin/sealed-data.sh || log ")
    assert GUEST_BOOT.index("--key-file /dev/urandom") < GUEST_BOOT.index("/usr/local/sbin/sealed-data.sh || log ")


# ---------------------------------------------------------------- build-guest.sh

BUILD = (SEALED / "build-guest.sh").read_text()
BUILD_BLOCK = BUILD[BUILD.index("# >>> disk integrity"):BUILD.index("# <<< disk integrity")]


@pytest.mark.parametrize("value,data_gib,ok,message", [
    (None, "0", True, ""), ("off", "0", True, ""), ("all", "0", True, ""), ("data", "8", True, ""),
    ("data", "0", False, "needs the data volume"), ("on", "8", False, "must be off, data or all"),
    ("1", "8", False, "must be off, data or all"),
])
def test_build_checks_the_setting_before_the_long_build(value, data_gib, ok, message) -> None:
    if BASH is None:
        pytest.skip("needs bash 4+")
    env = {"PATH": "/usr/bin:/bin", "DATA_GIB": data_gib}
    if value is not None:
        env["SEALED_DISK_INTEGRITY"] = value
    proc = subprocess.run([BASH, "-c", "set -euo pipefail\n" + BUILD_BLOCK + 'echo "mode=$DISK_INTEGRITY"'],
                          capture_output=True, text=True, timeout=10, env=env)
    assert (proc.returncode == 0) is ok, proc.stderr
    if ok:
        assert proc.stdout.strip() == f"mode={value or 'off'}"
    else:
        assert message in proc.stderr
    assert BUILD.index("# <<< disk integrity") < BUILD.index("mmdebstrap")
    assert BUILD.index('DATA_GIB=${SEALED_DATA_GIB:-0}') < BUILD.index("# >>> disk integrity")


def test_build_writes_the_room_env_line_unit_and_modules_only_when_on() -> None:
    room_env = BUILD[BUILD.index('cat > "$R/opt/room-kit/room.env" <<EOF'):]
    heredoc = room_env[:room_env.index("\nEOF\n")]
    assert "DISK_INTEGRITY" not in heredoc, "never in the heredoc: an off build writes room.env as before"
    assert '[ "$DISK_INTEGRITY" = off ] || echo "ROOM_DISK_INTEGRITY=$DISK_INTEGRITY" >> "$R/opt/room-kit/room.env"' in BUILD
    unit = BUILD[BUILD.index('if [ "$DISK_INTEGRITY" != off ]; then\n  install -m 0755 "$KIT/sealed/sealed-integrity-watch.py"'):]
    assert unit.index("sealed-integrity-watch.service") < unit.index("\nfi\n")
    assert '[ "$DISK_INTEGRITY" = off ] || in_root systemctl enable -q sealed-integrity-watch.service' in BUILD
    mods = BUILD[BUILD.index("needs dm-integrity in kernel"):]
    assert "printf '%s\\n' dm-integrity authenc >> \"$R/etc/modules-load.d/sealed.conf\"" in mods[:400]
    # The modules file heredoc itself is unchanged.
    sealed_conf = BUILD[BUILD.index("cat > \"$R/etc/modules-load.d/sealed.conf\" <<'EOF'"):]
    assert "dm-integrity" not in sealed_conf[:sealed_conf.index("\nEOF\n")]


# ---------------------------------------------------------------- sealed-integrity-watch.py

def _watch(tmp_path: Path, kmsg_lines: list[str], mode: str = "all"):
    kmsg = tmp_path / "kmsg"
    kmsg.write_text("".join(line + "\n" for line in kmsg_lines))
    sysb = tmp_path / "sys"
    (sysb / "dm-3" / "dm").mkdir(parents=True)
    (sysb / "dm-3" / "dm" / "name").write_text("sealed-data_dif\n")  # dm-crypt names the layer under it
    env_file = tmp_path / "room.env"
    env_file.write_text(f"ROOM_DISK_INTEGRITY={mode}\n")
    status = tmp_path / "sealed-integrity.status"
    proc = subprocess.run([sys.executable, str(SEALED / "sealed-integrity-watch.py"), "--once"],
                          capture_output=True, text=True, timeout=30, env={
                              "SEALED_INTEGRITY_KMSG": str(kmsg), "SEALED_INTEGRITY_STATUS": str(status),
                              "SEALED_INTEGRITY_SYS_BLOCK": str(sysb), "SEALED_INTEGRITY_ROOM_ENV": str(env_file)})
    return proc, json.loads(status.read_text()), status


def test_watch_raises_an_alert_line_and_status_for_each_tampered_read(tmp_path: Path) -> None:
    proc, doc, status = _watch(tmp_path, [
        "6,100,5000,-;loop0: detected capacity change",
        "3,101,6000,-;device-mapper: crypt: dm-3: INTEGRITY AEAD ERROR, sector 41216",
        "3,102,6001,-;device-mapper: crypt: dm-3: INTEGRITY AEAD ERROR, sector 41224",
        "3,103,6002,-;device-mapper: crypt: dm-7: INTEGRITY AEAD ERROR, sector 8",
        "3,104,6003,-;device-mapper: integrity: dm-9: Checksum failed at sector 0x1f0",
        "3,105,6004,-;Buffer I/O error on dev dm-3, logical block 5152, async page read",
    ])
    assert proc.returncode == 0, proc.stderr
    alerts = [line for line in proc.stdout.splitlines() if "ALERT" in line]
    assert len(alerts) == 4
    assert alerts[0].startswith("[sealed-integrity] ALERT tampered: sealed-data (dm-3) sector 41216")
    assert "I/O error" in alerts[0]
    assert doc["mode"] == "all" and doc["alerts"] == 4
    assert doc["devices"]["sealed-data"]["errors"] == 2 and doc["devices"]["sealed-data"]["last_sector"] == 41224
    assert doc["devices"]["dm-7"]["errors"] == 1, "an unnamed device keeps its kernel name"
    assert doc["devices"]["dm-9"]["first_sector"] == 0x1F0
    assert oct(status.stat().st_mode & 0o777) == "0o644", "room_health runs as poolroom and must read it"


def test_watch_with_a_clean_log_writes_zero_alerts(tmp_path: Path) -> None:
    proc, doc, _ = _watch(tmp_path, ["6,1,1,-;xfs: mounting filesystem dm-3"], mode="data")
    assert proc.returncode == 0 and "ALERT" not in proc.stdout
    assert doc == {**doc, "mode": "data", "alerts": 0, "devices": {}}


# ---------------------------------------------------------------- room_health.py

def _health(monkeypatch):
    monkeypatch.setenv("ROOM_DOCKER_SOCK", "/nonexistent.sock")
    spec = importlib.util.spec_from_file_location("room_health_ab1176", ROOT / "room-kit" / "room_health.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_health_shows_disk_integrity_only_when_on(tmp_path: Path, monkeypatch) -> None:
    h = _health(monkeypatch)
    st = tmp_path / "sealed-integrity.status"
    assert h.disk_integrity({}, st) is None
    assert h.disk_integrity({"ROOM_DISK_INTEGRITY": "off"}, st) is None
    missing = h.disk_integrity({"ROOM_DISK_INTEGRITY": "all"}, st)
    assert missing["watching"] is False and missing["alerts"] is None, "no status is never shown as zero alerts"
    st.write_text(json.dumps({"mode": "all", "alerts": 3, "devices": {"sealed-data": {"errors": 3}}}))
    got = h.disk_integrity({"ROOM_DISK_INTEGRITY": "all"}, st)
    assert got == {"mode": "all", "watching": True, "alerts": 3, "devices": {"sealed-data": {"errors": 3}}}
    st.write_text("not json")
    assert h.disk_integrity({"ROOM_DISK_INTEGRITY": "data"}, st)["watching"] is False


def test_health_document_has_no_new_key_when_off() -> None:
    text = (ROOT / "room-kit" / "room_health.py").read_text()
    assert '**({"disk_integrity": di} if (di := disk_integrity(env)) is not None else {}),' in text
    assert os.path.exists(SEALED / "sealed-integrity-watch.py")
