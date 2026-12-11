"""Key handover successor piece 6: the rekey branch of room-kit/sealed/sealed-data.sh.

Fake cryptsetup and fake key tool only (no loop device: piece 7 is the loop test). The fake cryptsetup keeps
a key slot list (the "disk") and a header copy file (luksHeaderBackup), so a script that adds the key to the
copy instead of the disk, or reads a stale copy, fails here the way it would on a host.

Rows (Spock, task 36): a own key opens (blob ignored) / b own key fails, no blob / c blob does not open /
d opened key fails --test-passphrase / e add, prove, token, verify, mount / f proof fails after the add.
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

from test_room_kit_installer_behaviour import BASH
from test_room_kit_sealed_data import FAKE_SIMPLE

ROOT = Path(__file__).resolve().parents[1]
SEALED = ROOT / "room-kit" / "sealed"

OLD = "a1" * 32      # the volume key the old guest made (32 bytes, hex)
NEW = "b2" * 32      # this build's own key
OTHER = "c3" * 32    # a key no slot has
BLOB = "QkxPQi1URVNULUJMT0I="  # what the host puts in fw_cfg; the fake tool compares it, never decodes it
HOTEL = "hotel-one"
AUTHENC = "capi:authenc(hmac(sha256),xts(aes))-plain64"

FAKE_CRYPTSETUP = r"""#!@BASH@
printf 'cryptsetup %s\n' "$*" >> "$FAKE_LOG"
args=("$@"); keyfile=""; hdr=""; test=0
for ((i = 0; i < ${#args[@]}; i++)); do
  [ "${args[$i]}" = --key-file ] && keyfile=${args[$((i + 1))]}
  [ "${args[$i]}" = --header ] && hdr=${args[$((i + 1))]}
  [ "${args[$i]}" = --test-passphrase ] && test=1
done
H=$FAKE_STATE/header.json; SL=$FAKE_STATE/slots
[ -z "$hdr" ] || { H=$hdr; SL=$hdr.slots; }
hexof() { od -An -v -tx1 "$1" | tr -d ' \n'; }
case "$1" in
  --version) echo "cryptsetup 2.8.1 flags: UDEV BLKID" ;;
  isLuks) [ "$(head -c 6 "${args[-1]}" | od -An -tx1 | tr -d ' \n')" = 4c554b53babe ] ;;
  luksFormat)
    dev=${args[-1]}
    python3 -c 'import sys
with open(sys.argv[1], "r+b") as f:
    f.seek(0); f.write(b"LUKS\xba\xbe\x00\x02")' "$dev"
    hexof "$keyfile" > "$SL"; echo >> "$SL"
    ksize=64; integ=""
    if printf '%s\n' "${args[@]}" | grep -qx -- --integrity; then ksize=96; integ='{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"none"}'; fi
    python3 -c 'import json,sys; k=int(sys.argv[2]); i=sys.argv[3]
seg={"type":"crypt","offset":"16777216","size":"dynamic","encryption":"aes-xts-plain64","sector_size":4096}
if i: seg["integrity"]=json.loads(i)
json.dump({"keyslots":{"0":{"type":"luks2","key_size":k,"area":{"encryption":"aes-xts-plain64"}}},"segments":{"0":seg},"tokens":{}}, open(sys.argv[1],"w"))' "$H" "$ksize" "$integ" ;;
  open)
    [ -z "${FAKE_OPEN_CODE:-}" ] || exit "$FAKE_OPEN_CODE"   # another failure than a bad passphrase
    grep -qx "$(hexof "$keyfile")" "$SL" 2>/dev/null || exit 2
    [ "$test" = 1 ] && exit 0
    python3 -c 'import json,sys; s=json.load(open(sys.argv[1]))["segments"]["0"]
open(sys.argv[2]+"-cipher","w").write(s.get("encryption",""))
open(sys.argv[2]+"-sector","w").write(str(s.get("sector_size","")))
open(sys.argv[2]+"-integrity","w").write("1" if s.get("integrity") else "")' "$H" "$FAKE_STATE/map"
    touch "$SEALED_DATA_MAP" ;;
  luksAddKey)
    [ -z "${FAKE_ADD_FAILS:-}" ] || exit 1
    # the old key (--key-file) must open the header this call works on, as a real luksAddKey checks
    grep -qx "$(hexof "$keyfile")" "$SL" 2>/dev/null || exit 2
    stat -c %a "$keyfile" > "$FAKE_STATE/addkey-oldkey-mode"
    [ -n "${FAKE_ADD_SILENT:-}" ] && exit 0   # exits 0 but the new key is not there: only the proof catches it
    hexof "${args[-1]}" >> "$SL"; echo >> "$SL"
    n=$(( $(grep -c . "$SL") - 1 ))
    python3 -c 'import json,sys; h=json.load(open(sys.argv[1])); n=sys.argv[2]
h["keyslots"][n]=dict(h["keyslots"]["0"]); json.dump(h, open(sys.argv[1],"w"))' "$H" "$n" ;;
  luksHeaderBackup)
    for ((i = 0; i < ${#args[@]}; i++)); do [ "${args[$i]}" = --header-backup-file ] && out=${args[$((i + 1))]}; done
    [ ! -e "$out" ] || exit 1
    cp "$H" "$out"; cp "$SL" "$out.slots"; cp "$FAKE_STATE/token" "$out.token" 2>/dev/null || true ;;
  luksDump) [ "$2" = --dump-json-metadata ] || exit 9
            if [ "${args[-1]}" != "$SEALED_DATA_DEV" ]; then cat "${args[-1]}"; else cat "$H"; fi ;;
  close) rm -f "$SEALED_DATA_MAP" "$FAKE_STATE"/map-cipher "$FAKE_STATE"/map-sector "$FAKE_STATE"/map-integrity ;;
  token) case "$2" in
           export) if [ "${args[-1]}" != "$SEALED_DATA_DEV" ]; then cat "${args[-1]}.token" 2>/dev/null || exit 1
                   else cat "$FAKE_STATE/token" 2>/dev/null || exit 1; fi ;;
           import) [ -z "${FAKE_TOKEN_IMPORT_FAILS:-}" ] || exit 1
                   cat > "$FAKE_STATE/token" ;;
         esac ;;
  *) exit 9 ;;
esac
"""

# FAKE_OLD_KEY: what blob-open prints (hex). FAKE_BLOB_FAILS: it fails. The blob must arrive on stdin and equal
# FAKE_BLOB_EXPECT, or it fails like a blob this chip cannot open. The log holds the sub-command and the hotel only.
FAKE_KEYTOOL = r"""#!@BASH@
printf 'keytool %s\n' "$*" >> "$FAKE_LOG"
case "$1" in
  info) printf '{"key_id": "id-%s", "measurement": "ab", "policy": "0x30000", "host_data": "1133"}\n' "${FAKE_KEY:0:8}" ;;
  key) python3 -c 'import os, sys; sys.stdout.buffer.write(bytes.fromhex(os.environ["FAKE_KEY"]))' ;;
  blob-open)
    got=$(cat)
    printf '%s' "$got" > "$FAKE_STATE/blob-seen"
    [ -z "${FAKE_BLOB_FAILS:-}" ] || { echo bad_blob >&2; exit 1; }
    [ "$got" = "$FAKE_BLOB_EXPECT" ] || { echo bad_blob >&2; exit 1; }
    python3 -c 'import os, sys; sys.stdout.buffer.write(bytes.fromhex(os.environ["FAKE_OLD_KEY"]))' ;;
esac
"""

FAKE_DMSETUP = (
    'printf "dmsetup %s\\n" "$*" >> "$FAKE_LOG"; [ "$1" = table ] || exit 0; '
    'c=$(cat "$FAKE_STATE/map-cipher" 2>/dev/null); s=$(cat "$FAKE_STATE/map-sector" 2>/dev/null); '
    'i=$(cat "$FAKE_STATE/map-integrity" 2>/dev/null); [ -n "$c" ] || exit 1; '
    'if [ "$2" = sealed-data_dif ]; then [ -n "$i" ] || exit 1; '
    '  echo "0 8100000 integrity 7:0 32768 32 J 1 block_size:4096"; exit 0; fi; '
    'if [ -n "$i" ]; then echo "0 8100000 crypt ' + AUTHENC + ' :96:logon:cryptsetup:x-d0 0 253:0 0 2 integrity:32:aead sector_size:$s"; '
    'else echo "0 8216576 crypt $c 0000 0 7:0 32768 1 sector_size:$s"; fi')


class Rig:
    def __init__(self, tmp_path: Path) -> None:
        if BASH is None:
            pytest.skip("needs bash 4+")
        self.tmp = tmp_path
        bin_ = tmp_path / "bin"
        bin_.mkdir()
        bodies = {**{k: f"#!{BASH}\n{v}\n" for k, v in FAKE_SIMPLE.items()}, "dmsetup": f"#!{BASH}\n{FAKE_DMSETUP}\n",
                  "cryptsetup": FAKE_CRYPTSETUP.replace("@BASH@", BASH), "keytool": FAKE_KEYTOOL.replace("@BASH@", BASH)}
        for name, body in bodies.items():
            (bin_ / name).write_text(body)
            (bin_ / name).chmod(0o755)
        self.bin = bin_
        self.state = tmp_path / "state"
        self.state.mkdir()
        self.run_dir = tmp_path / "run"
        self.run_dir.mkdir()
        self.dev = tmp_path / "data.raw"
        self.dev.write_bytes(bytes(1 << 16))
        self.room_env = tmp_path / "room.env"
        self.blob = tmp_path / "fw_cfg-handover-blob"
        self.map = tmp_path / "mapper-sealed-data"
        self.mnt = tmp_path / "mnt"
        self.log = self.state / "calls.log"
        self.script = tmp_path / "sealed-data.sh"
        text = (SEALED / "sealed-data.sh").read_text()
        self.script.write_text(f"#!{BASH}\n" + text[len("#!/bin/bash\n"):])
        self.script.chmod(0o755)
        self.last: subprocess.CompletedProcess | None = None

    def boot(self, key: str = NEW, flag: bool = True, blob: str | None = BLOB, integrity: str | None = None,
             old_key: str = OLD, **extra: str) -> tuple[subprocess.CompletedProcess, dict]:
        lines = ["ROOM_ID=room-sealed"]
        if flag:
            lines.append("ROOM_KEY_HANDOVER=1")
        if integrity:
            lines.append(f"ROOM_DISK_INTEGRITY={integrity}")
        self.room_env.write_text("\n".join(lines) + "\n")
        if blob is None:
            self.blob.unlink(missing_ok=True)
        else:
            self.blob.write_text(blob)
        for f in ("mounted", "map-cipher", "map-sector", "map-integrity", "blob-seen"):
            (self.state / f).unlink(missing_ok=True)
        self.map.unlink(missing_ok=True)
        self.log.write_text("")
        env = {"PATH": f"{self.bin}:/usr/bin:/bin:/usr/sbin:/sbin", "FAKE_LOG": str(self.log), "FAKE_STATE": str(self.state),
               "FAKE_KEY": key, "FAKE_OLD_KEY": old_key, "FAKE_BLOB_EXPECT": BLOB, "ROOM_HOTEL_NAME": HOTEL,
               "SEALED_DATA_DEV": str(self.dev), "SEALED_DATA_MNT": str(self.mnt), "SEALED_DATA_MAP": str(self.map),
               "SEALED_DATA_STATUS": str(self.run_dir / "sealed-data.status"), "SEALED_DATA_KEYTOOL": str(self.bin / "keytool"),
               "SEALED_DATA_RUNDIR": str(self.run_dir), "SEALED_DATA_FAKE_DISK": "1", "SEALED_DATA_ROOM_ENV": str(self.room_env),
               **extra}
        if blob is not None:
            env["SEALED_DATA_HANDOVER_BLOB_FILE"] = str(self.blob)
        self.last = subprocess.run([str(self.script)], capture_output=True, text=True, timeout=60, env=env)
        st = self.run_dir / "sealed-data.status"
        return self.last, (json.loads(st.read_text()) if st.exists() else {})

    # --- the "disk"
    def slots(self) -> list[str]:
        return [x for x in (self.state / "slots").read_text().split("\n") if x]

    def token(self) -> dict:
        return json.loads((self.state / "token").read_text())

    def snapshot(self) -> tuple:
        return (self.dev.read_bytes(), self.slots(), (self.state / "token").read_text(), (self.state / "header.json").read_text())

    def calls(self, prefix: str = "") -> list[str]:
        return [c for c in self.log.read_text().splitlines() if c.startswith(prefix)]

    def norm_calls(self) -> list[str]:
        """The call list with the random key-file and header-copy names taken out."""
        out = []
        for c in self.log.read_text().splitlines():
            c = c.replace(str(self.dev), "DEV").replace(str(self.map), "MAP").replace(str(self.mnt), "MNT")
            c = re.sub(r"\S*sealed-data\.(key|old|hdr)\.\S+", "<tmp>", c)
            out.append(c)
        return out

    def volume_with(self, key: str = OLD, integrity: str | None = None) -> None:
        """A volume the old guest made with `key`: a first boot of this very script, flag off."""
        proc, st = self.boot(key=key, flag=False, blob=None, integrity=integrity)
        assert proc.returncode == 0 and st["state"] == "new", proc.stderr
        for f in ("mounted",):
            (self.state / f).unlink(missing_ok=True)

    def assert_clean(self, proc: subprocess.CompletedProcess | None = None) -> None:
        """Every exit path: no key file, no old-key file, no header copy left; no key, blob or path in any line."""
        assert not list(self.run_dir.glob("sealed-data.*.*")), list(self.run_dir.iterdir())
        proc = proc or self.last
        status = (self.run_dir / "sealed-data.status").read_text()
        for text in (proc.stdout, proc.stderr, status):
            for secret in (OLD, NEW, OTHER, BLOB):
                assert secret not in text
            for path in (str(self.blob), str(self.run_dir), str(self.state), "sealed-data.old", "sealed-data.key", "fw_cfg"):
                assert path not in text, path


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    return Rig(tmp_path)


def test_row_a_own_key_opens_the_volume_and_a_blob_is_ignored(rig: Rig) -> None:
    rig.volume_with(NEW)   # this build's own key made the volume: a retry after a good rekey looks like this
    proc, st = rig.boot(key=NEW)
    assert proc.returncode == 0 and st["state"] == "open" and st["persistent"] is True, proc.stderr
    assert not rig.calls("keytool blob-open"), "a blob must not be read when the own key opens the volume"
    assert not rig.calls("cryptsetup luksAddKey") and not [c for c in rig.calls() if "--test-passphrase" in c]
    assert not (rig.state / "blob-seen").exists()
    assert rig.calls("mount -t xfs")
    rig.assert_clean()


def test_row_b_own_key_fails_and_no_blob_is_locked_as_today(rig: Rig) -> None:
    rig.volume_with(OLD)
    before = rig.snapshot()
    for blob in (None, ""):   # no file, and an empty file: both are "no blob"
        proc, st = rig.boot(key=NEW, blob=blob)
        assert proc.returncode == 0 and st["state"] == "locked" and st["persistent"] is False
        assert st["detail"].endswith("(cryptsetup exit 2); left untouched"), st["detail"]
        assert not rig.calls("keytool blob-open") and not rig.calls("cryptsetup luksAddKey")
        assert rig.snapshot() == before
        rig.assert_clean()


def test_row_c_a_blob_that_does_not_open_is_locked_and_nothing_is_written(rig: Rig) -> None:
    rig.volume_with(OLD)
    before = rig.snapshot()
    proc, st = rig.boot(key=NEW, FAKE_BLOB_FAILS="1")
    assert proc.returncode == 0 and st["state"] == "locked" and "blob_open_failed" in st["detail"] and "left untouched" in st["detail"]
    assert len(rig.calls("keytool blob-open")) == 1
    assert not rig.calls("cryptsetup luksAddKey") and not rig.calls("cryptsetup token import")
    assert not [c for c in rig.calls() if "--test-passphrase" in c]
    assert not rig.calls("mount -t xfs")
    assert rig.snapshot() == before
    rig.assert_clean()
    # a blob of the wrong form for the tool (the fake compares it) is the same case
    proc, st = rig.boot(key=NEW, blob="dGhpcyBpcyBub3QgdGhlIGJsb2I=")
    assert st["state"] == "locked" and "blob_open_failed" in st["detail"] and rig.snapshot() == before
    rig.assert_clean()


def test_row_d_an_opened_key_that_does_not_pass_test_passphrase_is_locked_and_nothing_is_written(rig: Rig) -> None:
    rig.volume_with(OLD)
    before = rig.snapshot()
    proc, st = rig.boot(key=NEW, old_key=OTHER)   # the blob opens, to a key no slot has
    assert proc.returncode == 0 and st["state"] == "locked" and "old_key_rejected" in st["detail"] and "left untouched" in st["detail"]
    tests = [c for c in rig.calls() if "--test-passphrase" in c]
    assert len(tests) == 1
    assert not rig.calls("cryptsetup luksAddKey"), "no test-passphrase pass, no luksAddKey"
    assert not rig.calls("cryptsetup token import") and not rig.calls("mount -t xfs")
    assert rig.snapshot() == before
    rig.assert_clean()
    # a key tool that gives other than 32 bytes never reaches cryptsetup at all
    proc, st = rig.boot(key=NEW, old_key="aa" * 31)
    assert st["state"] == "locked" and "blob_bad_length" in st["detail"]
    assert not [c for c in rig.calls() if "--test-passphrase" in c] and not rig.calls("cryptsetup luksAddKey")
    assert rig.snapshot() == before
    rig.assert_clean()


def test_row_e_add_prove_token_verify_mount_in_this_order_and_slot_0_is_kept(rig: Rig) -> None:
    rig.volume_with(OLD)
    proc, st = rig.boot(key=NEW)
    assert proc.returncode == 0, proc.stderr
    assert st["state"] == "open" and st["persistent"] is True
    calls = rig.norm_calls()

    def at(prefix: str, nth: int = 0) -> int:
        return [i for i, c in enumerate(calls) if c.startswith(prefix)][nth]

    old_test = next(i for i, c in enumerate(calls) if "--test-passphrase" in c)
    add = at("cryptsetup luksAddKey")
    own_test = [i for i, c in enumerate(calls) if "--test-passphrase" in c][1]
    token = at("cryptsetup token import")
    real_open = next(i for i, c in enumerate(calls) if c.startswith("cryptsetup open") and "--test-passphrase" not in c and i > token)
    verify = at("dmsetup table sealed-data")
    mount = at("mount -t xfs")
    assert at("keytool blob-open") < old_test < add < own_test < token < real_open < verify < mount
    assert len(rig.calls("cryptsetup luksAddKey")) == 1
    # the blob went to the tool on stdin, with the hotel name, and nothing else
    assert rig.calls("keytool blob-open") == [f"keytool blob-open {HOTEL}"]
    assert (rig.state / "blob-seen").read_text() == BLOB
    # the old key carried to cryptsetup in a file of mode 0600, 32 bytes, the same carrier as the own key
    add_line = calls[add]
    assert add_line == ("cryptsetup luksAddKey --batch-mode --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --hash sha256 "
                        "--key-file <tmp> --keyfile-size 32 --new-keyfile-size 32 DEV <tmp>")
    assert (rig.state / "addkey-oldkey-mode").read_text().strip() == "600"
    # slot 0 kept, slot 1 is the own key; no kill and no remove anywhere
    assert rig.slots() == [OLD, NEW]
    assert "key handover: own key slot added" in st["detail"], st["detail"]   # the host script reads this later
    assert not any(w in " ".join(calls) for w in ("luksKillSlot", "luksRemoveKey", "luksChangeKey", "luksErase", "luksFormat"))
    # token: slot 0 and fs as they were, slot 1 written
    tok = rig.token()
    assert tok["fs"] == "xfs" and set(tok["slots"]) == {"0", "1"} and tok["slots"]["1"]["key_id"] == "id-" + NEW[:8]
    assert tok["slots"]["0"]["key_id"] == "id-" + OLD[:8]
    assert (rig.mnt / "workspaces").is_dir()
    rig.assert_clean()


def test_row_e_slot_0_still_opens_and_a_retry_adds_nothing(rig: Rig) -> None:
    rig.volume_with(OLD)
    rig.boot(key=NEW)
    assert rig.slots() == [OLD, NEW]
    # roll back to the old build: slot 0 opens it
    proc, st = rig.boot(key=OLD, blob=None)
    assert st["state"] == "open"
    # the unit gives the blob at every start while the file exists: the next boot of the new build ignores it
    proc, st = rig.boot(key=NEW)
    assert st["state"] == "open"
    assert not rig.calls("keytool blob-open") and not rig.calls("cryptsetup luksAddKey")
    assert rig.slots() == [OLD, NEW]
    rig.assert_clean()


def test_row_f_a_failed_proof_is_locked_with_its_own_word_and_slot_0_still_works(rig: Rig) -> None:
    rig.volume_with(OLD)
    proc, st = rig.boot(key=NEW, FAKE_ADD_SILENT="1")   # luksAddKey said yes, the own key still does not open
    assert proc.returncode == 0 and st["state"] == "locked" and st["persistent"] is False
    assert "rekey_proof_failed" in st["detail"] and "old key slot is kept" in st["detail"]
    assert len(rig.calls("cryptsetup luksAddKey")) == 1, "no second try in the same boot"
    assert len([c for c in rig.calls() if "--test-passphrase" in c]) == 2   # the old key before, the own key after
    assert len(rig.calls("keytool blob-open")) == 1
    assert not rig.calls("cryptsetup token import") and not rig.calls("mount -t xfs")
    assert len([c for c in rig.calls("cryptsetup open") if "--test-passphrase" not in c]) == 1, "only the first open, which failed"
    rig.assert_clean()
    proc, st = rig.boot(key=OLD, blob=None)
    assert st["state"] == "open", "slot 0 works after a failed proof"


def test_row_f_other_failures_after_the_start_keep_slot_0_and_stop(rig: Rig) -> None:
    rig.volume_with(OLD)
    proc, st = rig.boot(key=NEW, FAKE_ADD_FAILS="1")
    assert st["state"] == "locked" and "rekey_add_failed" in st["detail"] and rig.slots() == [OLD]
    assert len(rig.calls("cryptsetup luksAddKey")) == 1
    assert len([c for c in rig.calls() if "--test-passphrase" in c]) == 1   # no proof of a key that was not added
    assert not rig.calls("cryptsetup token import") and not rig.calls("mount -t xfs")
    rig.assert_clean()
    proc, st = rig.boot(key=NEW, FAKE_TOKEN_IMPORT_FAILS="1")
    assert st["state"] == "locked" and "rekey_token_failed" in st["detail"]
    assert not rig.calls("mount -t xfs") and len(rig.calls("cryptsetup luksAddKey")) == 1
    rig.assert_clean()
    proc, st = rig.boot(key=OLD, blob=None)
    assert st["state"] == "open", "slot 0 works after every failure"


def test_the_old_key_file_is_gone_after_every_row_and_no_line_has_a_key_blob_or_path(rig: Rig) -> None:
    rig.volume_with(OLD)
    cases = [dict(FAKE_BLOB_FAILS="1"), dict(old_key=OTHER), dict(old_key="aa" * 31), dict(FAKE_ADD_FAILS="1"),
             dict(FAKE_ADD_SILENT="1"), dict(FAKE_TOKEN_IMPORT_FAILS="1"), dict()]
    for extra in cases:
        proc, st = rig.boot(key=NEW, **extra)
        assert proc.returncode == 0
        rig.assert_clean()
        if not extra:
            assert st["state"] == "open"


def test_flag_off_is_todays_call_list_with_or_without_a_blob(rig: Rig) -> None:
    rig.volume_with(OLD)
    # Today's list (checked by hand against the script before this commit): the version check, the key tool's
    # info and key, isLuks twice (the magic guard, then the branch), then the open that fails.
    locked = ["cryptsetup --version", "keytool info", "keytool key", "cryptsetup isLuks DEV", "cryptsetup isLuks DEV",
              "cryptsetup open --type luks2 --key-file <tmp> --keyfile-size 32 DEV sealed-data"]
    for blob in (None, BLOB):
        proc, st = rig.boot(key=NEW, flag=False, blob=blob)
        assert st["state"] == "locked" and st["detail"].endswith("(cryptsetup exit 2); left untouched")
        assert rig.norm_calls() == locked, rig.norm_calls()
    # the same with the flag on and no blob: the call list is the same
    proc, st = rig.boot(key=NEW, flag=True, blob=None)
    assert rig.norm_calls() == locked
    # an open boot, flag off, blob present: the same list as with no blob, and no blob is read
    proc, st = rig.boot(key=OLD, flag=False, blob=BLOB)
    with_blob = rig.norm_calls()
    assert st["state"] == "open" and not any(c.startswith("keytool blob-open") for c in with_blob)
    proc, st = rig.boot(key=OLD, flag=False, blob=None)
    assert rig.norm_calls() == with_blob
    assert not (rig.state / "blob-seen").exists()


def test_flag_off_with_a_blob_never_reads_it_or_adds_a_key(rig: Rig) -> None:
    rig.volume_with(OLD)
    before = rig.snapshot()
    proc, st = rig.boot(key=NEW, flag=False, blob=BLOB)
    assert st["state"] == "locked"
    assert not rig.calls("keytool blob-open") and not rig.calls("cryptsetup luksAddKey")
    assert rig.snapshot() == before
    rig.assert_clean()


@pytest.mark.parametrize("mode", ["data", "all"])
def test_integrity_layout_adds_to_the_real_header_and_renews_the_copy(rig: Rig, mode: str) -> None:
    rig.volume_with(OLD, integrity=mode)
    proc, st = rig.boot(key=NEW, integrity=mode)
    assert proc.returncode == 0, proc.stderr
    assert st["state"] == "open" and st["integrity"] == "hmac-sha256", st
    calls = rig.norm_calls()
    add = next(i for i, c in enumerate(calls) if c.startswith("cryptsetup luksAddKey"))
    assert "--header" not in calls[add], "luksAddKey must reach the real header, not the copy"
    backups = [i for i, c in enumerate(calls) if c.startswith("cryptsetup luksHeaderBackup")]
    assert len(backups) == 3   # at the start, after luksAddKey (renewed), after the token write (renewed)
    assert backups[0] < add < backups[1] < backups[2]
    token = next(i for i, c in enumerate(calls) if c.startswith("cryptsetup token import"))
    assert backups[1] < token < backups[2], "the token goes to the disk, then the copy is taken again"
    # the proofs and the real open read the copy, not the disk
    tests = [c for c in calls if "--test-passphrase" in c]
    assert len(tests) == 2 and all("--header <tmp>" in c or "--header" in c for c in tests)
    real_open = [c for c in calls[token:] if c.startswith("cryptsetup open") and "--test-passphrase" not in c]
    assert len(real_open) == 1 and "--header" in real_open[0]
    # the disk got slot 1, slot 0 is kept, and the layout check ran on the renewed copy
    assert rig.slots() == [OLD, NEW]
    assert rig.token()["slots"].keys() == {"0", "1"}
    assert rig.calls("dmsetup table sealed-data_dif") and rig.calls("mount -t xfs")
    assert not any(w in " ".join(calls) for w in ("luksKillSlot", "luksRemoveKey"))
    rig.assert_clean()


def test_integrity_layout_a_copy_not_renewed_would_fail_the_proof(rig: Rig) -> None:
    """Positive control: the fake gives the new slot only to the disk, so a script that proved the key on the
    stale copy would stop at rekey_proof_failed. The real script does not."""
    rig.volume_with(OLD, integrity="data")
    text = (SEALED / "sealed-data.sh").read_text()
    # take out only the first renewal (the one right after the add)
    needle = "  snapshot_header || handover_locked rekey_header_copy_failed 1\n  mapfile -d '' HDR_ARGS < <(open_args)\n  # PROVE"
    assert needle in text
    stale = text.replace(needle, "  # PROVE", 1)
    rig.script.write_text(f"#!{BASH}\n" + stale[len("#!/bin/bash\n"):])
    proc, st = rig.boot(key=NEW, integrity="data")
    assert st["state"] == "locked" and "rekey_proof_failed" in st["detail"]
    rig.assert_clean()


def test_the_blob_file_name_is_one_variable_set_in_guest_boot_and_read_only_behind_the_flag() -> None:
    boot = (SEALED / "guest-boot.sh").read_text()
    data = (SEALED / "sealed-data.sh").read_text()
    assert boot.count("opt/cathedral/handover-blob/raw") == 1
    assert boot.count("export SEALED_DATA_HANDOVER_BLOB_FILE=") == 1
    assert "handover-blob" not in data and data.count("SEALED_DATA_HANDOVER_BLOB_FILE") == 1
    # the branch is reached only with the flag on
    assert 'if [ "$HANDOVER" = 1 ] && [ "$rc" = 2 ] && have_blob; then' in data and data.count("handover_rekey\n") == 1
    # nothing that removes a slot
    for word in ("luksKillSlot", "luksRemoveKey", "luksChangeKey", "luksErase"):
        assert not re.search(rf"^[^#\n]*{word}", data, re.M), word


# ---- repair 1: the rekey branch runs only for a bad passphrase (cryptsetup exit 2)
@pytest.mark.parametrize("code", ["1", "3", "4", "5", "255"])
def test_any_open_failure_but_exit_2_is_locked_as_today_and_the_blob_is_not_read(rig: Rig, code: str) -> None:
    rig.volume_with(OLD)
    before = rig.snapshot()
    proc, st = rig.boot(key=NEW, FAKE_OPEN_CODE=code)
    assert proc.returncode == 0 and st["state"] == "locked" and st["persistent"] is False
    assert st["detail"].endswith(f"(cryptsetup exit {code}); left untouched"), st["detail"]
    assert not rig.calls("keytool blob-open") and not rig.calls("cryptsetup luksAddKey")
    assert not [c for c in rig.calls() if "--test-passphrase" in c]
    assert not (rig.state / "blob-seen").exists()
    assert rig.snapshot() == before
    rig.assert_clean()


# ---- repair 2: the token must not stay without this build's slot entry (flag on, own key opened, normal path)
def _token_without_own_entry(rig: Rig) -> None:
    """A rekey that stopped at the token step: slot 1 is on the volume, the token only knows slot 0."""
    rig.volume_with(OLD)
    proc, st = rig.boot(key=NEW, FAKE_TOKEN_IMPORT_FAILS="1")
    assert st["state"] == "locked" and "rekey_token_failed" in st["detail"]
    assert rig.slots() == [OLD, NEW] and set(rig.token()["slots"]) == {"0"}


@pytest.mark.parametrize("blob", [BLOB, None])
def test_token_repair_adds_the_missing_entry_at_the_next_free_slot_and_stays_open(rig: Rig, blob: str | None) -> None:
    _token_without_own_entry(rig)
    proc, st = rig.boot(key=NEW, blob=blob)
    assert proc.returncode == 0 and st["state"] == "open" and st["persistent"] is True, proc.stderr
    tok = rig.token()
    assert tok["fs"] == "xfs" and set(tok["slots"]) == {"0", "1"}
    assert tok["slots"]["1"]["key_id"] == "id-" + NEW[:8] and tok["slots"]["0"]["key_id"] == "id-" + OLD[:8]
    assert len(rig.calls("cryptsetup token import")) == 1
    assert not rig.calls("keytool blob-open") and not rig.calls("cryptsetup luksAddKey"), "the blob is not used by the repair"
    assert "own key slot added" not in st["detail"]   # that sentence is for a rekey in this boot
    assert rig.slots() == [OLD, NEW]
    rig.assert_clean()


def test_token_repair_takes_the_next_free_number_not_one(rig: Rig) -> None:
    _token_without_own_entry(rig)
    tok = rig.token()
    tok["slots"]["1"] = {"measurement": "x", "policy": "x", "host_data": "x", "key_id": "id-other", "launch_id": "x"}
    (rig.state / "token").write_text(json.dumps(tok))
    proc, st = rig.boot(key=NEW)
    assert st["state"] == "open"
    tok = rig.token()
    assert set(tok["slots"]) == {"0", "1", "2"}
    assert tok["slots"]["1"]["key_id"] == "id-other" and tok["slots"]["2"]["key_id"] == "id-" + NEW[:8]
    rig.assert_clean()


def test_token_repair_failure_does_not_lock_and_the_next_boot_repairs(rig: Rig) -> None:
    _token_without_own_entry(rig)
    proc, st = rig.boot(key=NEW, FAKE_TOKEN_IMPORT_FAILS="1")
    assert proc.returncode == 0 and st["state"] == "open" and st["persistent"] is True
    assert "token_repair_failed" in proc.stderr + proc.stdout
    assert "token_repair_failed" not in st["detail"] and rig.calls("mount -t xfs")
    assert set(rig.token()["slots"]) == {"0"}
    rig.assert_clean()
    proc, st = rig.boot(key=NEW)
    assert st["state"] == "open" and set(rig.token()["slots"]) == {"0", "1"}
    rig.assert_clean()


@pytest.mark.parametrize("mode", [None, "data"])
def test_token_repair_is_a_noop_when_the_entry_is_there(rig: Rig, mode: str | None) -> None:
    rig.volume_with(OLD, integrity=mode)
    proc, st = rig.boot(key=NEW, integrity=mode)   # a good rekey: the entry is written
    assert st["state"] == "open"
    before = rig.snapshot()
    proc, st = rig.boot(key=NEW, integrity=mode)
    assert st["state"] == "open" and not rig.calls("cryptsetup token import") and not rig.calls("cryptsetup luksAddKey")
    assert len(rig.calls("cryptsetup luksHeaderBackup")) == (1 if mode else 0), "no renewal of the header copy"
    assert rig.snapshot() == before
    # a volume the own key made itself has the entry from the start
    rig.dev.write_bytes(bytes(1 << 16))
    for f in ("slots", "token", "header.json"):
        (rig.state / f).unlink(missing_ok=True)
    rig.volume_with(NEW, integrity=mode)
    token_before = (rig.state / "token").read_text()
    proc, st = rig.boot(key=NEW, integrity=mode)
    assert st["state"] == "open" and not rig.calls("cryptsetup token import")
    assert (rig.state / "token").read_text() == token_before
    rig.assert_clean()


def test_token_repair_renews_the_header_copy_with_the_integrity_layout(rig: Rig) -> None:
    rig.volume_with(OLD, integrity="data")
    proc, st = rig.boot(key=NEW, integrity="data", FAKE_TOKEN_IMPORT_FAILS="1")
    assert "rekey_token_failed" in st["detail"]
    proc, st = rig.boot(key=NEW, integrity="data")
    assert st["state"] == "open" and set(rig.token()["slots"]) == {"0", "1"}
    calls = rig.norm_calls()
    imp = next(i for i, c in enumerate(calls) if c.startswith("cryptsetup token import"))
    backups = [i for i, c in enumerate(calls) if c.startswith("cryptsetup luksHeaderBackup")]
    assert len(backups) == 2 and backups[0] < imp < backups[1]
    rig.assert_clean()


def test_token_repair_flag_off_is_todays_call_list(rig: Rig) -> None:
    _token_without_own_entry(rig)
    # flag off: today's open boot. The token is read once (the file system check), never to repair, never written.
    proc, st = rig.boot(key=NEW, flag=False, blob=None)
    assert st["state"] == "open"
    assert rig.calls("cryptsetup token export") == [f"cryptsetup token export --token-id 0 {rig.dev}"]
    assert not rig.calls("cryptsetup token import") and set(rig.token()["slots"]) == {"0"}
    assert "key handover" not in proc.stdout + proc.stderr
    # flag on, same disk: the repair reads the token once more and writes it once
    proc, st = rig.boot(key=NEW, flag=True, blob=None)
    assert len(rig.calls("cryptsetup token export")) == 2 and len(rig.calls("cryptsetup token import")) == 1
