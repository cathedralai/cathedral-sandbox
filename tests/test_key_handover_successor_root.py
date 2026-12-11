"""Key handover successor side, piece 7: the rekey branch of sealed-data.sh on the real kernel.

Real LUKS2 (and dm-integrity for the integrity layout), real xfs, real mount, real cryptsetup, on loop files, as root.
The REAL room-kit/sealed/sealed-data.sh runs with ROOM_KEY_HANDOVER=1 and a blob file; only the key tool is a fake
(info, key, blob-open: fixed test keys, no secure processor). GitHub-hosted runners only (ci.yml job
key-handover-successor-root); never a hotel host or any machine with customer rooms.

Cases, each on both layouts (plain and integrity):
 1. cryptsetup answers exit 2 for `open` with a wrong key file (the rekey branch depends on this code);
 2. rekey: old key A in slot 0 and a blob that holds A, the script runs as the build with key B: B is added, A and B
    both open, a file on the volume keeps its sha256, the token has B's key id at slot "1", slot "0" is unchanged,
    status open with "own key slot added";
 3. the next boot with key B and no blob: normal open, the token export is byte-equal;
 4. token repair: B's entry taken out of the token by hand, boot with key B: the entry is back at the next free number;
 5. the blob holds a wrong old key: locked with old_key_rejected, the header is byte-equal to before;
 6. kill test (plan section 7): luksAddKey killed at random points, slot 0 opens every time, a retry adds B once;
 7. (integrity only) the open question of plan section 6: luksAddKey writes the REAL header, then the script takes a
    new header copy and proves key B on it. This test decides it.

No key bytes in any output or assert message: the keys are fixed test values and only exit codes, status words and
hashes of non-key data are printed. Skipped unless CATHEDRAL_ROOT_TESTS=1 and running as root with cryptsetup.
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import shutil
import subprocess
import time
from pathlib import Path

import pytest

# The helpers and the loop-device fixture of the existing root tests (same pattern, same cleanup).
from tests.test_sealed_disk_integrity_root import SEALED, _close, loop, sh  # noqa: F401

SIZE_MIB = int(os.environ.get("CATHEDRAL_INTEGRITY_TEST_MIB", "512"))
KILL_ROUNDS = 20
NAME = "sealed-data"
MAP = f"/dev/mapper/{NAME}"
KEY_A, KEY_B, KEY_C = "c3" * 32, "5d" * 32, "9e" * 32   # fixed test values: A the old volume key, B ours, C a wrong one
ID_A, ID_B = "id-test-a", "id-test-b"

pytestmark = pytest.mark.skipif(
    os.environ.get("CATHEDRAL_ROOT_TESTS") != "1" or os.geteuid() != 0 or not shutil.which("cryptsetup"),
    reason="needs CATHEDRAL_ROOT_TESTS=1, root and cryptsetup (CI job key-handover-successor-root)")

LAYOUTS = [pytest.param(None, id="plain"), pytest.param("data", id="integrity")]

# The fake key tool: the key and its id come from files the test writes (TEST_KEY_FILE holds hex, TEST_KEY_ID the id);
# blob-open "opens" a blob that is the old key in hex.
KEYTOOL = r"""#!/bin/bash
case "$1" in
  info) printf '{"key_id": "%s", "measurement": "ab", "policy": "0x30000", "host_data": "11"}\n' "$(cat "$TEST_KEY_ID")" ;;
  key) python3 -c 'import os,sys; sys.stdout.buffer.write(bytes.fromhex(open(os.environ["TEST_KEY_FILE"]).read().strip()))' ;;
  blob-open) python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read().strip()))' ;;
  *) exit 1 ;;
esac
"""


class Rig:
    """One test's volume and the paths the script needs."""

    def __init__(self, tmp_path: Path, dev: str, integrity: str | None) -> None:
        self.tmp, self.dev, self.integrity = tmp_path, dev, integrity
        self.mnt = tmp_path / "mnt"
        self.run = tmp_path / "run"
        self.run.mkdir()
        self.status_file = self.run / "sealed-data.status"
        self.keytool = tmp_path / "keytool"
        self.keytool.write_text(KEYTOOL)
        self.keytool.chmod(0o755)
        self.room_env = tmp_path / "room.env"
        self.room_env.write_text("ROOM_ID=room-sealed\nROOM_KEY_HANDOVER=1\n"
                                 + (f"ROOM_DISK_INTEGRITY={integrity}\n" if integrity else ""))
        self.keyfiles: dict[str, Path] = {}
        for tag, hexkey in (("a", KEY_A), ("b", KEY_B), ("c", KEY_C)):
            f = tmp_path / f"key-{tag}.bin"
            f.write_bytes(bytes.fromhex(hexkey))
            f.chmod(0o600)
            self.keyfiles[tag] = f

    def boot(self, tag: str, key_id: str, blob_hex: str | None = None) -> tuple[subprocess.CompletedProcess, dict]:
        """The real sealed-data.sh as the build with key `tag` (a, b); blob_hex = the blob (the old key, hex) or none."""
        hexkey = {"a": KEY_A, "b": KEY_B}[tag]
        (self.tmp / "test-key-hex").write_text(hexkey)
        (self.tmp / "test-key-id").write_text(key_id)
        env = {**os.environ, "SEALED_DATA_DEV": self.dev, "SEALED_DATA_MNT": str(self.mnt),
               "SEALED_DATA_STATUS": str(self.status_file), "SEALED_DATA_KEYTOOL": str(self.keytool),
               "SEALED_DATA_RUNDIR": str(self.run), "SEALED_DATA_ROOM_ENV": str(self.room_env),
               "TEST_KEY_FILE": str(self.tmp / "test-key-hex"), "TEST_KEY_ID": str(self.tmp / "test-key-id")}
        if blob_hex is not None:
            blob = self.tmp / "blob"
            blob.write_text(blob_hex)
            env["SEALED_DATA_HANDOVER_BLOB_FILE"] = str(blob)
        sh("udevadm", "settle", check=False)
        proc = sh("bash", str(SEALED / "sealed-data.sh"), check=False, env=env)
        print(f"[successor] boot {tag}: rc={proc.returncode} {proc.stdout.strip().replace(chr(10), ' | ')}")
        return proc, json.loads(self.status_file.read_text())

    def shutdown(self) -> None:
        """Unmount and close, so the next boot starts from a closed volume as a reboot does."""
        sh("umount", str(self.mnt), check=False)
        _close(NAME)
        sh("dmsetup", "remove", "--retry", f"{NAME}_dif", check=False)

    def first_volume(self) -> bytes:
        """Boot 1: the build with key A makes the volume. Returns the bytes of a file written on it, then shuts down."""
        proc, status = self.boot("a", ID_A)
        assert proc.returncode == 0 and status["state"] == "new", status
        data = os.urandom(1 << 20)
        (self.mnt / "known.bin").write_bytes(data)
        os.sync()
        self.shutdown()
        return data

    def real_header(self) -> Path:
        out = self.tmp / f"hdr-{time.monotonic_ns()}.img"
        sh("cryptsetup", "luksHeaderBackup", self.dev, "--header-backup-file", str(out))
        return out

    def header_digests(self) -> tuple[str, str]:
        """(sha256 of luksHeaderBackup bytes, sha256 of the first 16 MiB of the device)."""
        backup = self.real_header()
        with open(self.dev, "rb") as fh:
            first = fh.read(16 << 20)
        return hashlib.sha256(backup.read_bytes()).hexdigest(), hashlib.sha256(first).hexdigest()

    def token_export(self) -> str:
        return sh("cryptsetup", "token", "export", "--token-id", "0", self.dev).stdout

    def luks_json(self) -> dict:
        return json.loads(sh("cryptsetup", "luksDump", "--dump-json-metadata", self.dev).stdout)

    def opens(self, tag: str) -> bool:
        """True when key `tag` opens a key slot of the real header (test only, no mapping)."""
        return sh("cryptsetup", "open", "--test-passphrase", "--type", "luks2", "--key-file", str(self.keyfiles[tag]),
                  "--keyfile-size", "32", self.dev, check=False).returncode == 0


@pytest.fixture
def rig(tmp_path: Path, loop):  # noqa: F811
    made: list[Rig] = []

    def make(integrity: str | None) -> Rig:
        r = Rig(tmp_path, loop("data", SIZE_MIB), integrity)
        made.append(r)
        return r

    yield make
    for r in made:  # runs also when an assert failed
        sh("umount", "-l", str(r.mnt), check=False)
        sh("cryptsetup", "close", NAME, check=False)
        sh("dmsetup", "remove", "--retry", f"{NAME}_dif", check=False)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.parametrize("integrity", LAYOUTS)
def test_open_with_a_wrong_key_file_answers_exit_2(rig, integrity) -> None:
    r = rig(integrity)
    r.first_volume()
    args = []
    if integrity:   # the script opens with the header copy on this layout
        copy = r.real_header()
        args = ["--header", str(copy)]
    got = sh("cryptsetup", "open", "--type", "luks2", *args, "--key-file", str(r.keyfiles["b"]), "--keyfile-size", "32",
             r.dev, NAME, check=False)
    print(f"[successor] open with a wrong key: rc={got.returncode} {got.stderr.strip()}")
    assert got.returncode == 2, f"a wrong key must give exit 2, got {got.returncode}"
    assert not os.path.exists(MAP), "nothing was opened"


@pytest.mark.parametrize("integrity", LAYOUTS)
def test_rekey_adds_our_key_keeps_slot_0_and_the_data(rig, integrity) -> None:
    r = rig(integrity)
    data = r.first_volume()
    sha_before = hashlib.sha256(data).hexdigest()
    token_before = json.loads(r.token_export())
    assert r.opens("a") and not r.opens("b")

    proc, status = r.boot("b", ID_B, blob_hex=KEY_A)
    assert proc.returncode == 0 and status["state"] == "open", status
    assert "own key slot added" in status["detail"], status
    assert status["key_id"] == ID_B
    assert _sha(r.mnt / "known.bin") == sha_before, "the file on the volume is the same"
    assert r.opens("a") and r.opens("b"), "A and B both open the real header"
    assert len(r.luks_json()["keyslots"]) == 2

    token = json.loads(r.token_export())
    assert token["slots"]["0"] == token_before["slots"]["0"], "slot 0 entry unchanged"
    assert token["slots"]["1"]["key_id"] == ID_B
    assert token["fs"] == "xfs" and token["type"] == token_before["type"]
    r.shutdown()


@pytest.mark.parametrize("integrity", LAYOUTS)
def test_next_boot_with_our_key_and_no_blob_is_a_normal_open(rig, integrity) -> None:
    r = rig(integrity)
    data = r.first_volume()
    proc, status = r.boot("b", ID_B, blob_hex=KEY_A)
    assert status["state"] == "open", status
    r.shutdown()
    token_before = r.token_export()

    proc, status = r.boot("b", ID_B)   # no blob
    assert proc.returncode == 0 and status["state"] == "open", status
    assert "own key slot added" not in status["detail"], "no rekey in this boot"
    assert (r.mnt / "known.bin").read_bytes() == data
    assert r.token_export() == token_before, "the token export is byte-equal"
    r.shutdown()


@pytest.mark.parametrize("integrity", LAYOUTS)
def test_token_repair_puts_our_entry_back_at_the_next_free_number(rig, integrity) -> None:
    r = rig(integrity)
    r.first_volume()
    _, status = r.boot("b", ID_B, blob_hex=KEY_A)
    assert status["state"] == "open", status
    r.shutdown()

    # a rekey that stopped at the token step: B's entry is not in the token
    token = json.loads(r.token_export())
    slot0 = token["slots"]["0"]
    del token["slots"]["1"]
    sh("cryptsetup", "token", "import", "--token-id", "0", "--token-replace", "--json-file", "-", r.dev,
       input=json.dumps(token))
    assert ID_B not in r.token_export()

    proc, status = r.boot("b", ID_B)   # no blob
    assert proc.returncode == 0 and status["state"] == "open", status
    repaired = json.loads(r.token_export())
    assert repaired["slots"]["0"] == slot0
    assert repaired["slots"]["1"]["key_id"] == ID_B, "the entry is back at the next free number"
    assert len(repaired["slots"]) == 2
    r.shutdown()


@pytest.mark.parametrize("integrity", LAYOUTS)
def test_blob_with_a_wrong_old_key_locks_and_leaves_the_header_whole(rig, integrity) -> None:
    r = rig(integrity)
    r.first_volume()
    before = r.header_digests()

    proc, status = r.boot("b", ID_B, blob_hex=KEY_C)
    assert proc.returncode == 0 and status["state"] == "locked", status
    assert "old_key_rejected" in status["detail"], status
    assert not os.path.exists(MAP), "nothing opened"
    assert r.header_digests() == before, "the header is byte-equal to before"
    assert r.opens("a") and not r.opens("b")


def _add_key_args(r: Rig, new_key: Path) -> list[str]:
    # the same call as handover_rekey step (e)
    return ["cryptsetup", "luksAddKey", "--batch-mode", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000",
            "--hash", "sha256", "--key-file", str(r.keyfiles["a"]), "--keyfile-size", "32", "--new-keyfile-size", "32",
            r.dev, str(new_key)]


@pytest.mark.parametrize("integrity", LAYOUTS)
def test_kill_luksaddkey_at_random_points_slot_0_always_opens_and_a_retry_adds_b_once(rig, integrity) -> None:
    r = rig(integrity)
    r.first_volume()
    saved = r.tmp / "header-clean.img"
    sh("cryptsetup", "luksHeaderBackup", r.dev, "--header-backup-file", str(saved))

    def restore() -> None:
        sh("cryptsetup", "luksHeaderRestore", "--batch-mode", r.dev, "--header-backup-file", str(saved))

    # how long one uninterrupted luksAddKey takes here, so the kill points cover the whole call
    t = time.monotonic()
    sh(*_add_key_args(r, r.keyfiles["b"]))
    full = time.monotonic() - t
    assert r.opens("b")
    restore()
    assert not r.opens("b") and r.opens("a")
    print(f"[successor] one luksAddKey takes {full:.3f} s; {KILL_ROUNDS} rounds, kill delay 0 to {full * 1.2:.3f} s")

    rng = random.Random(7)
    added_by_killed = 0
    for rnd in range(KILL_ROUNDS):
        restore()
        proc = subprocess.Popen(_add_key_args(r, r.keyfiles["b"]), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(rng.uniform(0, full * 1.2))
        proc.kill()
        proc.wait()
        assert r.opens("a"), f"round {rnd}: slot 0 must open after a kill"
        slots = r.luks_json()["keyslots"]
        assert len(slots) in (1, 2), f"round {rnd}: {len(slots)} key slots"
        added_by_killed += len(slots) - 1

        # the retry is the next boot: the real script, key B, blob A
        proc2, status = r.boot("b", ID_B, blob_hex=KEY_A)
        assert proc2.returncode == 0 and status["state"] == "open", f"round {rnd}: {status}"
        assert r.opens("a") and r.opens("b"), f"round {rnd}"
        assert len(r.luks_json()["keyslots"]) == 2, f"round {rnd}: B is added once"
        entries = [v for v in json.loads(r.token_export())["slots"].values() if v.get("key_id") == ID_B]
        assert len(entries) == 1, f"round {rnd}: one token entry for B"
        r.shutdown()
    print(f"[successor] {KILL_ROUNDS} rounds: the killed call had already added B in {added_by_killed}")


def test_integrity_layout_addkey_to_the_real_header_then_a_new_copy_proves_our_key(rig) -> None:
    """Plan section 6, open question: luksAddKey writes the REAL header, then the script takes a new copy of it.
    The proof of key B runs on that new copy. If this fails, sealed-data.sh is wrong; do not patch it in the test."""
    r = rig("data")
    r.first_volume()
    copy_before = r.real_header()
    _, status = r.boot("b", ID_B, blob_hex=KEY_A)
    print(f"[successor] integrity rekey status: {status['state']}: {status['detail'][:200]}")
    assert status["state"] == "open" and "rekey_" not in status["detail"], status
    assert status.get("integrity") == "hmac-sha256"
    # the real header has the second slot now, the copy taken before did not
    sh("cryptsetup", "open", "--test-passphrase", "--type", "luks2", "--header", str(copy_before),
       "--key-file", str(r.keyfiles["a"]), "--keyfile-size", "32", r.dev)
    not_in_old_copy = sh("cryptsetup", "open", "--test-passphrase", "--type", "luks2", "--header", str(copy_before),
                         "--key-file", str(r.keyfiles["b"]), "--keyfile-size", "32", r.dev, check=False)
    assert not_in_old_copy.returncode == 2, "the copy taken before the rekey does not know B"
    assert r.opens("b") and len(r.luks_json()["keyslots"]) == 2
    r.shutdown()
    # and the next boot, with B only, opens the layout on a fresh copy
    _, status = r.boot("b", ID_B)
    assert status["state"] == "open", status
    r.shutdown()
