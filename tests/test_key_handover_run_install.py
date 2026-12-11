"""Key handover piece 10, part c2: flip, installer, confirm, cleanup of `run` in room-kit/sealed/sealed-handover-host.sh.

The fakes of tasks 52 to 54 (test_key_handover_run.py: two real guest fronts, systemctl, cryptsetup, logger) plus a fake
install.sh in a fake kit (HANDOVER_INSTALL_KIT) that records its environment and arguments and plays one of five endings.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_key_handover_host_script as th  # noqa: E402
import test_key_handover_run as tr  # noqa: E402
from test_key_handover_run import h, log, w  # noqa: E402,F401  (fixtures)

pytestmark = pytest.mark.skipif(th.BASH is None or tr.tc.REAL_CURL is None, reason="needs bash and curl")

INSTALL = r"""#!/bin/bash
{
 echo "args=$*"; echo "pwd=$PWD"
 echo "SKIP=${SEALED_SKIP_BUILD-unset}"; echo "RWR=${SEALED_RESTART_WITH_ROOMS-unset}"
 echo "BLOB=${SEALED_HANDOVER_BLOB_FILE-unset}"
 echo "LOCKFD=${CATHEDRAL_SNP_LOCK_FD-unset}"; echo "LOCKOWNER=${CATHEDRAL_SNP_LOCK_OWNER-unset}"
 echo "FD9=$(readlink /proc/$$/fd/9 2>/dev/null || echo closed)"
 echo "CHOICE=$(cat "$FAKE_SDIR/data-on-new-build" 2>/dev/null || echo none)"
 echo "CURRENT=$(readlink "$FAKE_SDIR/images/current")"
 echo "BLOBEXISTS=$([ -f "$SEALED_HANDOVER_BLOB_FILE" ] && echo yes || echo no)"
} > "$FAKE_INSTALL_RECORD"
echo "sealed: expected measurement abc"; echo "sealed: data volume: handover; same data.raw"; echo "sealed: some secret-looking line"
hold() { local d=$FAKE_APROC/$1; mkdir -p "$d/fd"; ln -sfn "$FAKE_SDIR/data.raw" "$d/fd/7"; echo qemu > "$d/comm"; }
case "${FAKE_INSTALL_MODE:-good}" in
  good|twoholders|wrongm)
    cp "$2" "$FAKE_INSTALLED_ENV"; rm -f "$FAKE_SDIR/data-on-new-build"; echo active > "$FAKE_UNITSTATE"
    [ "$FAKE_INSTALL_MODE" = wrongm ] || cp "$FAKE_ATTEST_H" "$FAKE_ATTEST"
    hold 4301; [ "$FAKE_INSTALL_MODE" != twoholders ] || hold 4302
    exit 0 ;;
  rollback) echo "sealed: rolling back"; echo active > "$FAKE_UNITSTATE"; exit 1 ;;       # its own rollback ran: old env, old guest up
  early) cp "$2" "$FAKE_INSTALLED_ENV"; echo "sealed: refused before the guest"; exit 1 ;;  # new env left, unit still stopped
esac
"""


def go(w, mode="good", **env):
    h = w.h
    kit = h.root.parent / "fakekit"
    kit.mkdir(exist_ok=True)
    (kit / "install.sh").write_text(INSTALL)
    (kit / "install.sh").chmod(0o755)
    rec = h.root.parent / "install-record"
    # a start or restart of the unit brings the OLD guest (its old attestation) back, as a real restart on the old image does
    old_att = h.root.parent / "attest-old.json"
    old_att.write_bytes(h.attest.read_bytes())
    sc = tr.SYSTEMCTL.replace("start|restart) ", 'start|restart) [ -z "${FAKE_ATTEST_OLD:-}" ] || cp "$FAKE_ATTEST_OLD" "$FAKE_ATTEST"; ')
    (h.bin / "systemctl").write_text(sc)
    e = dict(HANDOVER_INSTALL_KIT=kit, FAKE_INSTALL_MODE=mode, FAKE_INSTALL_RECORD=rec, FAKE_SDIR=h.sdir,
             FAKE_INSTALLED_ENV=h.old_env, FAKE_APROC=h.root.parent / "aproc", FAKE_ATTEST_OLD=old_att)
    e.update(env)
    r = tr.run(w, **e)
    return r, (dict(l.split("=", 1) for l in rec.read_text().splitlines() if "=" in l) if rec.exists() else {})


def lock_free(h):
    return subprocess.run(["flock", "-n", str(h.lockfile), "true"]).returncode == 0


def back_ok(w, r, why):
    tr.way_back_done(w, r)
    assert why in r.stderr
    assert re.search(r"run: old guest answered 200 at \d+s; a guest answered again at \d+s; down for \d+ s", r.stdout), r.stdout


def test_installer_gets_its_environment_arguments_and_the_lock(w):
    r, rec = go(w)
    h = w.h
    assert r.returncode == 0, r.stdout + r.stderr
    assert rec["SKIP"] == "1" and rec["RWR"] == "1" and rec["BLOB"] == str(h.sdir / "handover-blob")
    assert rec["args"] == f"--sealed {h.new_env}"
    assert rec["pwd"] == str(h.root.parent / "fakekit")
    assert rec["FD9"].endswith("cathedral-snp-host.lock") and rec["LOCKFD"] == "9" and rec["LOCKOWNER"].startswith("sealed-handover-host:hotel:")
    assert rec["CHOICE"] == "handover" and rec["CURRENT"] == "new" and rec["BLOBEXISTS"] == "yes"


def test_good_path_end_to_end_leaves_nothing(w):
    r, _ = go(w)
    h = w.h
    assert r.returncode == 0, r.stdout + r.stderr
    assert not w.blob().exists() and not (h.sdir / "handover-run").exists() and not (h.sdir / "handover-h").exists()
    assert not (h.sdir / "data-on-new-build").exists()
    assert os.readlink(h.sdir / "images" / "current") == "new" and (h.sdir / "images" / "new" / "expected-measurement").exists()
    assert lock_free(h)
    ev = log(h, "logger.log")
    assert "-t cathedral-key-handover" in ev and "old image old" in ev and "new image new" in ev and th.NEW_M in ev
    assert "luksHeaderBackup" in log(h, "cryptsetup.log")
    w.assert_clean()


def test_output_prints_only_the_greped_lines_and_the_timing(w):
    r, _ = go(w)
    assert "expected measurement abc" in r.stdout and "handover; same data.raw" in r.stdout
    assert "secret-looking" not in r.stdout and "secret-looking" not in r.stderr
    for stage in ("checked", "h-up", "carried", "o-stopped", "proof", "flipped", "installing"):
        assert re.search(rf"run: stage {stage} at \d+s", r.stdout), stage
    assert re.search(r"old guest answered 200 at \d+s; a guest answered again at \d+s; down for \d+ s", r.stdout)


def test_installer_fails_after_its_own_rollback_is_exit_3_with_the_old_measurement(w):
    r, _ = go(w, "rollback")
    back_ok(w, r, "the installer exited 1")
    assert (w.h.sdir / "handover-installer.log").exists()
    assert lock_free(w.h)


def test_installer_refuses_early_and_leaves_the_new_settings_restore_old_puts_the_old_back(w):
    h = w.h
    old = h.old_env.read_text()
    (h.root.parent / "unit-state").write_text("active\n")
    r, _ = go(w, "early")
    back_ok(w, r, "the installer exited 1")
    assert h.old_env.read_text() == old
    assert h.root.parent.joinpath("logs", "write-units.log").read_text().count(str(h.old_env)) == 1
    assert os.readlink(h.sdir / "images" / "current") == str(h.old_img)


def test_two_holders_after_the_install_is_the_way_back(w):
    r, _ = go(w, "twoholders")
    back_ok(w, r, "2 processes hold data.raw")


def test_wrong_measurement_after_the_install_is_the_way_back(w):
    r, _ = go(w, "wrongm")
    back_ok(w, r, "does not give the new measurement")


def test_check_refuses_the_same_env_and_another_hotel_or_dir(h):
    r = h.run("check", str(h.old_env), str(h.old_env), str(h.new_img), str(h.approval), str(h.sig), **h.extra)
    assert r.returncode == 1 and "same file as the installed one" in r.stderr
    link = h.root / "link.env"
    link.symlink_to(h.old_env)
    r = h.run("check", str(h.old_env), str(link), str(h.new_img), str(h.approval), str(h.sig), **h.extra)
    assert r.returncode == 1 and "same file" in r.stderr
    for k, v in (("SEALED_NAME", "other"), ("SEALED_DIR", str(h.root / "elsewhere"))):
        e = h.write_env("n2.env", SEALED_NAME="hotel", SEALED_DIR=h.sdir, SEALED_ROOM_KEY_HANDOVER=1)
        e.write_text(h.new_env.read_text() + f"{k}={v}\n")
        r = h.run("check", str(h.old_env), str(e), str(h.new_img), str(h.approval), str(h.sig), **h.extra)
        assert r.returncode == 1 and f"{k} in the new sealed.env differs" in r.stderr, r.stderr


def test_check_prints_the_whole_plan(h):
    r = h.check(**h.extra)
    assert r.returncode == 0, r.stderr
    for part in ("The plan of run", "flipped", "installing", "SEALED_SKIP_BUILD=1 SEALED_RESTART_WITH_ROOMS=1 SEALED_HANDOVER_BLOB_FILE=",
                 f"./install.sh --sealed {h.new_env}", "The way back", "down for N s"):
        assert part in r.stdout, part


def test_failed_image_copy_leaves_no_folder_under_the_final_name_and_takes_the_way_back(w):
    h = w.h
    # a cp that dies half way into the part folder (only for that destination); every other cp is the real one
    (h.bin / "cp").write_text('#!/bin/bash\ncase "${@: -1}" in\n  *.part.*) mkdir -p "${@: -1}"; echo half > "${@: -1}/half"; exit 1 ;;\nesac\nexec /bin/cp "$@"\n')
    (h.bin / "cp").chmod(0o755)
    r, rec = go(w)
    back_ok(w, r, "the new image could not be copied")
    assert rec == {}  # the installer never ran
    assert not (h.sdir / "images" / "new").exists()
    assert not list((h.sdir / "images").glob(".new.part.*"))
    assert os.readlink(h.sdir / "images" / "current") == str(h.old_img)
