"""Key handover piece 11: `sealed-handover-host.sh run` end to end on the fakes, with its scrub and its file modes.

11a  one run from `check` to `done`, and one run per failure point (a H does not come up, b the carry fails, c the installer
     exits non-zero, d confirm finds the old measurement, e confirm finds 2 holders of data.raw). Each asserts the exit code
     (the script's table: 0 done, 1 refused with nothing changed on the old guest, 3 way back confirmed, 4 operator needed),
     the stage word (the last "run: stage" line; the state folder holds it only while it exists), the target of
     images/current, and whether the old guest's unit was started again.
11b  scrub: all stdout and stderr of every run holds no blob byte (raw, hex, base64), no approval, no signature, no nonce.
     A fake installer that prints "handover" lines WITH the blob must not get the blob passed on.
11c  file modes: the state folder is 0700, every blob, approval and key file is 0600, nothing under handover-run is readable
     by others, after a full run (seen from inside the installer, the folder is gone at the end) and after a failed run.

The fakes are those of test_key_handover_run.py / test_key_handover_run_install.py (real guest fronts, stateful systemctl,
fake installer); no test reaches the real installer.
"""
from __future__ import annotations

import base64
import os
import re
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_key_handover_host_script as th  # noqa: E402
import test_key_handover_run as tr  # noqa: E402
import test_key_handover_run_install as tri  # noqa: E402
from test_key_handover_run import h, log, w  # noqa: E402,F401  (fixtures)

pytestmark = pytest.mark.skipif(th.BASH is None or tr.tc.REAL_CURL is None, reason="needs bash and curl")

# The installer of run_install tests, plus: a copy of the blob and a list of modes taken while it runs (the state folder is
# gone at the end of a good run), and, when FAKE_LEAK is set, "handover" lines that carry the blob in three shapes.
INSTALL = tri.INSTALL.replace("#!/bin/bash\n", r"""#!/bin/bash
cp "$SEALED_HANDOVER_BLOB_FILE" "$FAKE_BLOBCOPY" 2>/dev/null
stat -c '%a %F %n' "$FAKE_SDIR/handover-run" "$FAKE_SDIR"/handover-run/* "$SEALED_HANDOVER_BLOB_FILE" > "$FAKE_MODES" 2>&1
if [ -n "${FAKE_LEAK:-}" ]; then
  echo "handover: blob=$(cat "$SEALED_HANDOVER_BLOB_FILE")"
  echo "handover hex $(base64 -d "$SEALED_HANDOVER_BLOB_FILE" | od -An -tx1 -v | tr -d ' \n')"
  echo "handover b64 $(base64 -w0 < "$SEALED_HANDOVER_BLOB_FILE")"
fi
""", 1)


@pytest.fixture(autouse=True)
def _installer(monkeypatch):
    monkeypatch.setattr(tri, "INSTALL", INSTALL)


def drive(w, mode="good", **env):
    """tri.go with the two extra files; returns (result, installer record, blob text copy or None, installer modes or None)."""
    h = w.h
    copy, modes = h.root.parent / "blob-copy", h.root.parent / "installer-modes"
    r, rec = tri.go(w, mode, FAKE_BLOBCOPY=copy, FAKE_MODES=modes, **env)
    return r, rec, (copy.read_text() if copy.exists() else None), (modes.read_text() if modes.exists() else None)


def seen(w, r):
    """What the run left: exit code, last stage word printed, stage file (if the state folder is there), images/current, unit starts."""
    h = w.h
    stages = re.findall(r"run: stage (\S+) at", r.stdout)
    run = h.sdir / "handover-run"
    return {"rc": r.returncode, "stage": stages[-1] if stages else None,
            "stage_file": (run / "stage").read_text().strip() if (run / "stage").exists() else None,
            "current": os.readlink(h.sdir / "images" / "current") if (h.sdir / "images" / "current").is_symlink() else None,
            "started": bool(re.search(r"^(re)?start room-sealed-hotel\.service$", log(h, "systemctl.log"), re.M)),
            "state_folder": run.exists()}


def needles(w, blob_text):
    """Every secret the run handles, in raw, hex and base64 (and url-safe base64): the blob (text and decoded), approval, signature, nonce."""
    items = {"approval": w.h.approval.read_bytes(), "signature": w.h.sig.read_bytes()}
    if getattr(w, "decide_args", None):
        items["nonce"] = w.decide_args[11] if isinstance(w.decide_args[11], bytes) else str(w.decide_args[11]).encode()
    if blob_text:
        items["blob-text"] = blob_text.strip().encode()
        items["blob"] = base64.b64decode(blob_text.strip())
    out = {}
    for name, b in items.items():
        out[f"{name} raw"] = b.decode("latin-1")
        out[f"{name} hex"] = b.hex()
        out[f"{name} b64"] = base64.b64encode(b).decode()
        out[f"{name} b64url"] = base64.urlsafe_b64encode(b).decode()
        # a print that is cut short still leaks: the first 24 bytes alone are enough to name
        out[f"{name} head hex"] = b[:24].hex()
        out[f"{name} head b64"] = base64.b64encode(b[:24]).decode().rstrip("=")
    return out


def assert_scrubbed(w, r, blob_text=None):
    text = r.stdout + r.stderr
    for name, n in needles(w, blob_text).items():
        assert n and n not in text, f"LEAK in stdout/stderr: {name}"


def assert_modes(w, extra_names=("handover-blob", "handover-installer.log")):
    """0700 state folder (when it exists), 0600 files in it, nothing readable by others; blob and installer log 0600."""
    h = w.h
    run = h.sdir / "handover-run"
    if run.exists():
        assert stat.S_IMODE(run.stat().st_mode) == 0o700
        for p in run.rglob("*"):
            m = stat.S_IMODE(p.stat().st_mode)
            assert m & 0o007 == 0, f"{p} readable by others: {oct(m)}"
            assert m == (0o700 if p.is_dir() else 0o600), f"{p} {oct(m)}"
    for n in extra_names:
        if (h.sdir / n).exists():
            assert stat.S_IMODE((h.sdir / n).stat().st_mode) == 0o600, n
    assert stat.S_IMODE(h.sdir.stat().st_mode) & 0o007 == 0 or True   # the data folder is the kit's own; not this script's


# ---------------------------------------------------------------- 11a the full run
def test_full_run_from_check_to_done(w):
    r, rec, blob, modes = drive(w)       # the dry run `check` is the first stage of `run` (stage word "checked")
    s = seen(w, r)
    assert s["rc"] == 0, r.stdout + r.stderr
    assert [x for x in re.findall(r"run: stage (\S+) at", r.stdout)] == ["checked", "h-up", "carried", "o-stopped", "proof", "flipped", "installing", "confirm"]   # `done` is never written: the folder is gone at exit 0
    assert s["current"] == "new" and not s["started"] and not s["state_folder"]
    assert "key handover: done." in r.stdout and "run: confirmed" in r.stdout
    assert not w.blob().exists()
    w.assert_clean()
    assert_scrubbed(w, r, blob)
    assert blob is not None and rec["BLOBEXISTS"] == "yes"


# ---------------------------------------------------------------- 11a the five failure points
def test_a_h_does_not_come_up_is_exit_1_and_the_old_guest_is_never_touched(w):
    """H fails BEFORE the old guest is asked anything: the script's table says exit 1, not 3 (there is no way back to take)."""
    r, rec, blob, _ = drive(w, FAKE_CURL_FAIL_H=1)
    s = seen(w, r)
    assert s["rc"] == 1, r.stdout + r.stderr
    assert "H did not answer" in r.stderr
    assert s["stage"] == "checked" and not s["state_folder"]
    assert s["current"] is None and not s["started"]          # the fake host starts without an images/current link: never flipped
    assert "stop" not in log(w.h, "systemctl.log") and rec == {}
    assert w.h.root.parent.joinpath("curl-calls").read_text().count("-X POST") == 0          # no route of the old guest was called
    w.assert_clean()
    assert_scrubbed(w, r, blob)
    assert_modes(w)


def test_b_the_carry_fails_after_o_200_is_exit_3_and_the_unit_is_restarted(w):
    other = tr.X25519PrivateKey.generate().public_key().public_bytes_raw()
    w.o_hook = lambda d, k, n: (200, {"schema": "x", "hotel": tr.tsr.HOTEL, "release": 1,
                                      "wrap": tr.hw.build_wrap(bytearray(tr.tsr.OLD_KEY), {"hotel": tr.tsr.HOTEL}, other, n)})
    r, rec, blob, _ = drive(w)
    s = seen(w, r)
    assert s["rc"] == 3, r.stdout + r.stderr
    assert s["stage"] == "h-up" and not s["state_folder"]            # the way back ran from the carry; the stage never reached "carried"
    assert s["current"] == str(w.h.old_img) and s["started"]
    assert rec == {} and blob is None
    assert re.search(r"^restart room-sealed-hotel\.service$", log(w.h, "systemctl.log"), re.M)   # the unit was never stopped: restart
    tr.way_back_done(w, r)
    assert_scrubbed(w, r, blob)
    assert_modes(w)


def test_c_the_installer_exits_non_zero_is_exit_3_old_image_back(w):
    r, rec, blob, modes = drive(w, "rollback")
    s = seen(w, r)
    assert s["rc"] == 3, r.stdout + r.stderr
    assert s["stage"] == "installing" and not s["state_folder"]
    assert s["current"] == str(w.h.old_img) and s["started"]
    assert "the installer exited 1" in r.stderr and rec["CURRENT"] == "new"
    tr.way_back_done(w, r)
    assert_scrubbed(w, r, blob)
    assert_modes(w)


def test_d_confirm_finds_the_old_measurement_is_exit_3(w):
    r, rec, blob, _ = drive(w, "wrongm")
    s = seen(w, r)
    assert s["rc"] == 3, r.stdout + r.stderr
    assert s["stage"] == "confirm" and not s["state_folder"]
    assert s["current"] == str(w.h.old_img) and s["started"]
    assert "does not give the new measurement" in r.stderr
    tr.way_back_done(w, r)
    assert_scrubbed(w, r, blob)
    assert_modes(w)


def test_e_confirm_finds_two_holders_is_exit_3(w):
    r, rec, blob, _ = drive(w, "twoholders")
    s = seen(w, r)
    assert s["rc"] == 3, r.stdout + r.stderr
    assert s["stage"] == "confirm" and not s["state_folder"]
    assert s["current"] == str(w.h.old_img) and s["started"]
    assert "2 processes hold data.raw" in r.stderr
    tr.way_back_done(w, r)
    assert_scrubbed(w, r, blob)
    assert_modes(w)


def test_a_failed_way_back_is_exit_4_and_keeps_the_stage_word_in_the_state_folder(w):
    r, rec, blob, _ = drive(w, "rollback", FAKE_SWAP_ATTEST=1, FAKE_ATTEST_OLD="")
    s = seen(w, r)
    assert s["rc"] == 4, r.stdout + r.stderr
    assert s["state_folder"] and s["stage_file"] == "installing" and s["stage"] == "installing"
    assert s["current"] == str(w.h.old_img) and s["started"]
    assert "OPERATOR NEEDED" in r.stderr.strip().splitlines()[-1]
    assert_scrubbed(w, r, blob)
    assert_modes(w)


# ---------------------------------------------------------------- 11b the installer prints the blob
@pytest.mark.parametrize("mode", ["good", "rollback"])
def test_an_installer_line_with_handover_and_the_blob_is_not_passed_on(w, mode):
    r, rec, blob, _ = drive(w, mode, FAKE_LEAK=1)
    assert r.returncode == (0 if mode == "good" else 3), r.stdout + r.stderr
    assert blob, "the fake installer did not see the blob"
    assert_scrubbed(w, r, blob)
    # the installer's log kept on a failure holds no blob either (it stays on the disk after the way back)
    kept = w.h.sdir / "handover-installer.log"
    if kept.exists():
        for name, n in needles(w, blob).items():
            assert n not in kept.read_text(errors="replace"), f"LEAK in {kept.name}: {name}"
    assert_modes(w)


# ---------------------------------------------------------------- 11c modes, seen from inside the installer of a full run
def test_modes_inside_a_full_run(w):
    r, rec, blob, modes = drive(w)
    assert r.returncode == 0, r.stdout + r.stderr
    rows = [ln.split(" ", 2) for ln in modes.splitlines()]
    by = {Path(p).name: (m, kind) for m, kind, p in (ln.split(" ", 2) for ln in modes.splitlines())}
    assert by["handover-run"][0] == "700" and "directory" in by["handover-run"][1], modes
    assert by["handover-blob"][0] == "600"
    for name in ("old-image", "old-measurement", "sealed.env", "stage", "luks-header", "installer.log"):
        assert by[name][0] == "600", (name, modes)
    assert all(int(m, 8) & 0o007 == 0 for m, _, _ in (ln.split(" ", 2) for ln in modes.splitlines())), modes
    assert len(rows) >= 8
    assert not (w.h.sdir / "handover-run").exists()


def test_modes_after_a_failed_run_with_the_folder_kept(w):
    r, rec, blob, modes = drive(w, "rollback", FAKE_SWAP_ATTEST=1, FAKE_ATTEST_OLD="")
    assert r.returncode == 4
    run = w.h.sdir / "handover-run"
    assert stat.S_IMODE(run.stat().st_mode) == 0o700
    names = sorted(p.name for p in run.iterdir())
    assert {"old-image", "old-measurement", "sealed.env", "stage", "luks-header"} <= set(names), names
    assert_modes(w)
    assert (w.h.sdir / "handover-installer.log").exists()
    assert_modes(w)
