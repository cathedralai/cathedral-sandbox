"""Key handover piece 10, part c1: `run` (up to the proof) and `restore` of room-kit/sealed/sealed-handover-host.sh.

Same fake host as test_key_handover_host_script.py plus a stateful systemctl (the unit is active or inactive; every call
is logged), a cryptsetup that writes a header copy, a logger and a write-units.sh that only record. The two guests are
the real fronts of test_key_handover_carry.py (World), so `run` drives the whole first half.
"""
from __future__ import annotations

import os
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_key_handover_carry as tc  # noqa: E402
import test_key_handover_host_script as th  # noqa: E402
from test_key_handover_carry import World, hw, tsr, X25519PrivateKey  # noqa: E402,F401

pytestmark = pytest.mark.skipif(th.BASH is None or tc.REAL_CURL is None, reason="needs bash and curl")

SYSTEMCTL = """#!/bin/bash
echo "$*" >> "$FAKE_SYSTEMCTL_LOG"
S=$FAKE_UNITSTATE
case "$1" in
  is-active) [ "$(cat "$S" 2>/dev/null)" = active ]; exit $? ;;
  stop) [ -z "${FAKE_SWAP_ATTEST:-}" ] || cp "$FAKE_ATTEST_H" "$FAKE_ATTEST"; [ -n "${FAKE_STOP_FAILS:-}" ] && exit 1; [ -n "${FAKE_STOP_STUCK:-}" ] || echo inactive > "$S" ;;
  start|restart) [ -n "${FAKE_START_FAILS:-}" ] && exit 1; echo active > "$S" ;;
esac
exit 0
"""
CRYPTSETUP = """#!/bin/bash
echo "$*" >> "$FAKE_CRYPTSETUP_LOG"
if [ "$1" = luksHeaderBackup ]; then
  f=${4:?}; head -c "${FAKE_HDR_BYTES:-4096}" /dev/zero > "$f"; chmod 644 "$f"
fi
exit 0
"""
LOGGER = '#!/bin/bash\necho "$*" >> "$FAKE_LOGGER_LOG"\n'
WRITE_UNITS = '#!/bin/bash\necho "$1 blobline=$(grep -c ^SEALED_HANDOVER_BLOB_FILE= "$1" || true)" >> "$FAKE_WRITE_UNITS_LOG"\n'


def dress(h: th.Host, state: str = "active") -> dict:
    """Put the extra fakes on the host; returns the env they need."""
    for name, text in (("systemctl", SYSTEMCTL), ("cryptsetup", CRYPTSETUP), ("logger", LOGGER)):
        (h.bin / name).write_text(text)
        (h.bin / name).chmod(0o755)
    wu = h.root.parent / "fake-write-units.sh"
    wu.write_text(WRITE_UNITS)
    wu.chmod(0o755)
    (h.root.parent / "unit-state").write_text(state + "\n")
    (h.root.parent / "aproc").mkdir(exist_ok=True)      # the scan for holders reads this small fake /proc (the real one is slow here)
    return {"FAKE_SYSTEMCTL_LOG": h.logs / "systemctl.log", "FAKE_UNITSTATE": h.root.parent / "unit-state",
            "FAKE_CRYPTSETUP_LOG": h.logs / "cryptsetup.log", "FAKE_LOGGER_LOG": h.logs / "logger.log",
            "FAKE_WRITE_UNITS_LOG": h.logs / "write-units.log", "HANDOVER_WRITE_UNITS": wu,
            "HANDOVER_ATTACHED_PROC": h.root.parent / "aproc", "HANDOVER_STOP_STEPS": 3, "HANDOVER_STOP_STEP": 0.1}


def holder(h: th.Host) -> None:
    """A process that holds data.raw open, in the fake /proc."""
    d = h.root.parent / "aproc" / "4242"
    (d / "fd").mkdir(parents=True, exist_ok=True)
    (d / "fd" / "7").symlink_to(h.sdir / "data.raw")
    (d / "comm").write_text("qemu-system-x86\n")


def log(h: th.Host, name: str) -> str:
    f = h.logs / name
    return f.read_text() if f.exists() else ""


STAGES = ["checked", "h-up", "carried", "o-stopped", "proof", "flipped", "installing", "done"]


def mkstate(h: th.Host, stage: str) -> Path:
    """The state folder as a run leaves it at `stage`, with the new build linked, a blob file and a choice file left over."""
    run = h.sdir / "handover-run"
    run.mkdir(mode=0o700)
    (run / "old-image").write_text(str(h.old_img) + "\n")
    (run / "old-measurement").write_text(th.OLD_M + "\n")
    (run / "sealed.env").write_text(h.old_env.read_text())
    (run / "stage").write_text(stage + "\n")
    cur = h.sdir / "images" / "current"
    cur.unlink(missing_ok=True)
    cur.symlink_to(h.new_img)
    (h.sdir / "handover-blob").write_text("blob\n")
    (h.sdir / "data-on-new-build").write_text("handover\n")
    return run


@pytest.fixture
def h(tmp_path):
    host = th.Host(tmp_path)
    host.extra = dress(host)
    return host


def restore(h, **env):
    return h.run("restore", str(h.old_env), **{**h.extra, **env})


# ---------------------------------------------------------------- restore
def test_restore_without_a_state_folder_refuses_and_touches_nothing(h):
    before = th.listing(h.root)
    r = restore(h)
    assert r.returncode == 1 and "no state folder" in r.stderr, r.stderr
    assert th.listing(h.root) == before and log(h, "systemctl.log") == ""


@pytest.mark.parametrize("stage", STAGES)
def test_restore_from_every_stage_word(h, stage):
    mkstate(h, stage)
    (h.root.parent / "unit-state").write_text("inactive\n")
    r = restore(h)
    assert r.returncode == 0, r.stderr
    assert os.readlink(h.sdir / "images" / "current") == str(h.old_img)                 # link back
    assert not (h.sdir / "handover-blob").exists() and not (h.sdir / "data-on-new-build").exists()
    assert not (h.sdir / "handover-run").exists()
    assert "start room-sealed-hotel.service" in log(h, "systemctl.log")
    assert "restart" not in log(h, "systemctl.log")                                    # inactive unit: start
    assert log(h, "write-units.log") == ""                                              # the env was not changed: no units call
    assert "restore: restored" in r.stdout


def test_restore_restarts_a_unit_that_runs_a_quiesced_guest(h):
    mkstate(h, "carried")
    r = restore(h)
    assert r.returncode == 0, r.stderr
    assert "restart room-sealed-hotel.service" in log(h, "systemctl.log")


def test_restore_puts_the_old_env_back_and_writes_the_units(h):
    run = mkstate(h, "installing")
    saved = (run / "sealed.env").read_text()
    h.old_env.write_text(saved + "SEALED_HANDOVER_BLOB_FILE=/x/handover-blob\nSEALED_NEW=1\n")
    r = restore(h)
    assert r.returncode == 0, r.stderr
    assert h.old_env.read_text() == saved
    assert stat.S_IMODE(h.old_env.stat().st_mode) == 0o600
    assert log(h, "write-units.log").strip() == f"{h.old_env} blobline=0"


def test_restore_not_restored_names_the_four_things_in_the_last_line(h):
    run = mkstate(h, "carried")
    r = restore(h, FAKE_ATTEST=h.attest_h)            # the guest answers, but with the NEW measurement
    assert r.returncode == 4, r.stdout + r.stderr
    last = r.stderr.strip().splitlines()[-1]
    for part in ("OPERATOR NEEDED", "room-sealed-hotel.service", str(h.old_img), str(run), "key-handover-old-guest.md section 5"):
        assert part in last, last
    assert run.exists()                                # kept for the operator
    assert "restore: not-restored" in r.stdout


def test_restore_not_restored_when_the_guest_never_answers(h):
    mkstate(h, "o-stopped")
    r = restore(h, FAKE_CURL_FAIL=1)
    assert r.returncode == 4 and "OPERATOR NEEDED" in r.stderr.strip().splitlines()[-1]


def test_check_refuses_while_a_state_folder_exists_and_names_restore(h):
    mkstate(h, "checked")
    (h.sdir / "handover-blob").unlink()
    (h.sdir / "data-on-new-build").unlink()
    r = h.check(**h.extra)
    assert r.returncode == 1 and "restore <installed sealed.env>" in r.stderr and "handover-run" in r.stderr


# ---------------------------------------------------------------- run, with the real fronts
@pytest.fixture
def w(monkeypatch, tmp_path):
    world = World(monkeypatch, tmp_path)
    world.h.extra = dress(world.h)
    yield world
    world.stop()


def failing_kit(h) -> Path:
    """A fake kit whose install.sh refuses (part c2: no test may reach the real installer)."""
    kit = h.root.parent / "failkit"
    kit.mkdir(exist_ok=True)
    (kit / "install.sh").write_text("#!/bin/bash\nexit 1\n")
    (kit / "install.sh").chmod(0o755)
    return kit


def run(w, **env):
    h = w.h
    e = dict(HANDOVER_INSTALL_KIT=failing_kit(h), HANDOVER_O_URL=w.o_url, FAKE_CURLCALLS=w.calls, FAKE_CURL_ATT=h.root.parent / "curl-att",
             FAKE_H_PORT=w.hsrv.server_address[1], REAL_CURL=tc.REAL_CURL, FAKE_BEARER=tc.BEAR,
             HANDOVER_LAUNCH_GUEST=h.fake_launch, HANDOVER_HOST_NET=h.fake_net, **h.extra)
    e.update(env)
    return h.run("run", str(h.old_env), str(h.new_env), str(h.new_img), str(h.approval), str(h.sig), **e)


def way_back_done(w, r):
    h = w.h
    assert r.returncode == 3, r.stdout + r.stderr
    assert "restore: restored" in r.stdout
    assert not (h.sdir / "handover-run").exists() and not w.blob().exists()
    assert os.readlink(h.sdir / "images" / "current") if (h.sdir / "images" / "current").exists() else True
    assert "start room-sealed-hotel.service" in log(h, "systemctl.log")
    w.assert_clean()


def test_run_class_1_removes_the_state_and_never_touches_the_unit(w):
    r = run(w, FAKE_BEARER="wrong")
    assert r.returncode == 1 and "nothing changed on the old guest" in r.stderr, r.stderr
    assert not (w.h.sdir / "handover-run").exists()
    assert "stop" not in log(w.h, "systemctl.log") and "restart" not in log(w.h, "systemctl.log")
    w.assert_clean()


def test_run_class_3_leads_to_the_way_back(w):
    other = X25519PrivateKey.generate().public_key().public_bytes_raw()
    w.o_hook = lambda d, k, n: (200, {"schema": "x", "hotel": tsr.HOTEL, "release": 1,
                                      "wrap": hw.build_wrap(bytearray(tsr.OLD_KEY), {"hotel": tsr.HOTEL}, other, n)})
    r = run(w)
    way_back_done(w, r)
    assert "this script restarts it now" in r.stderr
    assert "stop room-sealed-hotel.service" not in log(w.h, "systemctl.log")           # O was never stopped on purpose


def test_run_o_does_not_stop_in_time_is_the_way_back(w):
    r = run(w, FAKE_STOP_STUCK=1)
    way_back_done(w, r)
    assert "did not stop in time" in r.stderr
    assert "luksHeaderBackup" not in log(w.h, "cryptsetup.log") and log(w.h, "logger.log") == ""


def test_run_a_holder_on_data_raw_is_the_way_back_and_no_header_copy(w):
    holder(w.h)
    r = run(w)
    way_back_done(w, r)
    assert "a process still holds data.raw" in r.stderr
    assert "luksHeaderBackup" not in log(w.h, "cryptsetup.log") and log(w.h, "logger.log") == ""


def test_run_the_header_copy_size_mode_and_the_evidence_line(w):
    r = run(w, FAKE_HDR_BYTES=8192)
    way_back_done(w, r)
    assert "run: LUKS header copy 8192 bytes, mode 600" in r.stdout
    assert "installer exited 1" in r.stderr
    assert f"luksHeaderBackup {w.h.sdir}/data.raw --header-backup-file {w.h.sdir}/handover-run/luks-header" in log(w.h, "cryptsetup.log")
    ev = log(w.h, "logger.log")
    assert ev.startswith("-t cathedral-key-handover") and "hotel hotel" in ev and "no holder of data.raw" in ev and "old" in ev
    assert "stop room-sealed-hotel.service" in log(w.h, "systemctl.log")


def test_run_the_way_back_fails_gives_exit_4_with_the_four_names(w):
    r = run(w, FAKE_SWAP_ATTEST=1)
    assert r.returncode == 4, r.stdout + r.stderr
    last = r.stderr.strip().splitlines()[-1]
    for part in ("OPERATOR NEEDED", "room-sealed-hotel.service", str(w.h.old_img), str(w.h.sdir / "handover-run")):
        assert part in last, last
    assert (w.h.sdir / "handover-run").exists()


def test_run_int_after_o_200_is_the_way_back(w):
    h = w.h
    holder(h)
    e = dict(HANDOVER_O_URL=w.o_url, FAKE_CURLCALLS=w.calls, FAKE_CURL_ATT=h.root.parent / "curl-att",
             FAKE_H_PORT=w.hsrv.server_address[1], REAL_CURL=tc.REAL_CURL, FAKE_BEARER=tc.BEAR,
             HANDOVER_LAUNCH_GUEST=h.fake_launch, HANDOVER_HOST_NET=h.fake_net, **h.extra)
    e.update(HANDOVER_STOP_STEPS=100, HANDOVER_STOP_STEP=0.2)       # the wait for O to let go lasts 20 s unless interrupted
    env = {**os.environ, "PATH": f"{h.bin}:{os.environ['PATH']}", "ROOM_DESTDIR": str(h.root), "TMPDIR": str(h.tmpdir),
           "FAKE_ATTEST": str(h.attest), "FAKE_ATTEST_H": str(h.attest_h), "FAKE_NETLOG": str(h.logs / "net.log"),
           "FAKE_LAUNCHLOG": str(h.logs / "launch.log"), "HANDOVER_H_STEPS": "3", "HANDOVER_H_STEP": "0.2",
           "HANDOVER_MEMINFO": str(h.meminfo), "CATHEDRAL_SNP_LOCK_DIR": str(h.lockdir), "CATHEDRAL_SNP_LOCK_WAIT": "1",
           "FAKE_LOCKFILE": str(h.lockfile), **{k: str(v) for k, v in e.items()}}
    p = subprocess.Popen([th.BASH, str(th.SCRIPT), "run", str(h.old_env), str(h.new_env), str(h.new_img), str(h.approval), str(h.sig)],
                         env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        stage = h.sdir / "handover-run" / "stage"
        for _ in range(900):  # up to 90 s: a loaded runner is slow to reach the step
            if stage.exists() and stage.read_text().strip() == "carried":
                break
            time.sleep(0.1)
        else:
            pytest.fail("the run never reached the stage carried")
        time.sleep(0.5)
        p.send_signal(signal.SIGINT)
        out, err = p.communicate(timeout=30)
    finally:
        if p.poll() is None:
            p.kill()
    assert p.returncode == 3, out + err
    assert "interrupted after the old guest was asked to hand over" in err
    assert "start room-sealed-hotel.service" in log(h, "systemctl.log")
    assert not (h.sdir / "handover-run").exists()


# ---------------------------------------------------------------- restore after the host script was SIGKILLed while H ran
def sigkilled_h_test(h) -> int:
    """Start `h-test` (fake H up, never answers), SIGKILL the script, return H's pid. H lives on (setsid, own process)."""
    cmd = [th.BASH, str(th.SCRIPT), "h-test", str(h.old_env), str(h.new_env), str(h.new_img), str(h.approval), str(h.sig)]
    e = {**os.environ, "PATH": f"{h.bin}:{os.environ['PATH']}", "ROOM_DESTDIR": str(h.root), "TMPDIR": str(h.tmpdir),
         "FAKE_ATTEST": str(h.attest), "FAKE_ATTEST_H": str(h.attest_h), "FAKE_NETLOG": str(h.logs / "net.log"),
         "FAKE_LAUNCHLOG": str(h.logs / "launch.log"), "FAKE_CURL_FAIL_H": "1", "HANDOVER_H_STEPS": "200", "HANDOVER_H_STEP": "0.2",
         "HANDOVER_MEMINFO": str(h.meminfo), "CATHEDRAL_SNP_LOCK_DIR": str(h.lockdir), "FAKE_LOCKFILE": str(h.lockfile),
         "HANDOVER_LAUNCH_GUEST": str(h.fake_launch), "HANDOVER_HOST_NET": str(h.fake_net),
         **{k: str(v) for k, v in h.extra.items()}}
    p = subprocess.Popen(cmd, env=e, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    ident = h.sdir / "handover-h" / "h-identity"
    fd9 = h.logs / "launch.log.fd9"

    def running() -> bool:
        try:
            return "state=running\n" in ident.read_text()
        except OSError:
            return False

    # Up to 90 s (a loaded CI runner can be slow to reach h_start); the loop ends as soon as all is there. The kill waits for
    # state=running too, so it never lands before the parent's h_identity_write (no caller needs the earlier kill).
    for _ in range(900):
        if ident.exists() and fd9.exists() and running():
            break
        time.sleep(0.1)
    else:
        p.kill()
        missing = [str(f.name) for f in (ident, fd9) if not f.exists()] or ["none (h-identity never reached state=running)"]
        raise AssertionError(("missing after 90 s: " + ", ".join(missing),) + p.communicate(timeout=30))
    p.kill()
    p.communicate(timeout=30)
    return int((h.logs / "launch.log.pid").read_text())


def alive(pid: int) -> bool:
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes() != b""
    except OSError:
        return False


def wait_gone(pid: int) -> None:
    for _ in range(100):
        if not alive(pid):
            return
        time.sleep(0.1)


def restore_h(h, **env):
    return restore(h, HANDOVER_HOST_NET=h.fake_net, **env)


def test_restore_after_sigkill_stops_the_fake_h_and_removes_state(h):
    pid = sigkilled_h_test(h)
    try:
        ident = h.sdir / "handover-h" / "h-identity"
        assert stat.S_IMODE(ident.stat().st_mode) == 0o600 and f"pid={pid}\n" in ident.read_text()
        assert alive(pid)
        mkstate(h, "h-up")
        r = restore_h(h)
        assert r.returncode == 0, r.stderr
        assert not alive(pid)
        assert not (h.sdir / "handover-h").exists() and not (h.sdir / "handover-run").exists(), r.stderr + log(h, "net.log")
    finally:
        os.kill(pid, signal.SIGKILL) if alive(pid) else None


def test_restore_with_a_reused_pid_does_not_kill_and_fails_loud(h):
    pid = sigkilled_h_test(h)
    try:
        ident = h.sdir / "handover-h" / "h-identity"
        text = ident.read_text().splitlines()
        ident.write_text("\n".join(f"start={int(x[6:]) + 999}" if x.startswith("start=") else x for x in text) + "\n")
        mkstate(h, "h-up")
        r = restore_h(h)
        assert r.returncode != 0 and "H identity mismatch" in r.stderr, r.stderr
        assert alive(pid)                                                       # not killed
        assert (h.sdir / "handover-h").exists() and (h.sdir / "handover-run").exists()   # state kept
        assert "restart" not in log(h, "systemctl.log") and "start room-sealed" not in log(h, "systemctl.log")
    finally:
        os.kill(pid, signal.SIGKILL) if alive(pid) else None


def test_restore_when_h_is_already_gone_cleans_up_and_succeeds(h):
    pid = sigkilled_h_test(h)
    os.kill(pid, signal.SIGKILL)
    wait_gone(pid)
    mkstate(h, "h-up")
    r = restore_h(h)
    assert r.returncode == 0, r.stderr
    assert "already gone" in r.stderr
    assert not (h.sdir / "handover-h").exists() and not (h.sdir / "handover-run").exists()


# ---------------------------------------------------------------- SIGKILL between H's launch and its identity write
def marker(h) -> None:
    """The identity file as h_start leaves it right before the launch (pid and start not yet known)."""
    ident = h.sdir / "handover-h" / "h-identity"
    ident.write_text("pid=\nstart=\nhotel=hotel\nstate=launching\n")
    ident.chmod(0o600)


def test_the_launch_marker_is_on_disk_before_h_is_launched(h):
    # No race: the launcher runs in the background and the parent goes straight on to h_identity_write, so what the launcher
    # reads may already be state=running. The ORDER is proved by one log both sides append to: a fake `mv` (first on PATH)
    # logs each identity write synchronously, before the rename, and the launcher logs its start. The marker's rename finishes
    # before the background launch is forked, so its line is always first; the running write may land before or after "launch".
    order = h.root.parent / "order.log"
    real_mv = shutil.which("mv")
    assert real_mv
    fake_mv = h.bin / "mv"
    fake_mv.write_text(f'#!/bin/bash\nd=${{!#}}\n[ "${{d##*/}}" = h-identity ] && echo "identity $(grep ^state= "${{@: -2:1}}")" >> {order}\n'
                       f'exec {real_mv} "$@"\n')
    fake_mv.chmod(0o755)
    seen = h.root.parent / "identity-at-launch"
    wrap = h.root.parent / "peek-launch.sh"
    wrap.write_text(f'#!/bin/bash\necho launch >> {order}\ncat "$(dirname "$1")/h-identity" > {seen} 2>&1\nexec {h.fake_launch} "$@"\n')
    wrap.chmod(0o755)
    h.fake_launch = wrap
    pid = sigkilled_h_test(h)
    try:
        lines = order.read_text().splitlines()
        assert lines[0] == "identity state=launching" and "launch" in lines, lines
        assert lines.index("identity state=launching") < lines.index("launch"), lines
        assert "identity state=running" in lines, lines
        # What the launcher saw: the file exists (either version) and names this hotel.
        at_launch = seen.read_text()
        assert "hotel=hotel\n" in at_launch and ("state=launching\n" in at_launch or "state=running\n" in at_launch), at_launch
        assert "state=running" in (h.sdir / "handover-h" / "h-identity").read_text()
    finally:
        os.kill(pid, signal.SIGKILL) if alive(pid) else None


def test_restore_with_h_alive_but_only_the_launch_marker_kills_nothing(h):
    pid = sigkilled_h_test(h)
    try:
        marker(h)                                       # as if the SIGKILL landed before h_identity_write's rename
        mkstate(h, "h-up")
        r = restore_h(h)
        assert r.returncode == 4, r.stderr
        assert f"H identity incomplete: pid {pid} looks like H but was never recorded" in r.stderr, r.stderr
        assert "nothing was killed" in r.stderr
        assert alive(pid)                                                       # not killed
        assert (h.sdir / "handover-h").exists() and (h.sdir / "handover-run").exists()   # state kept
        assert "down handover-h" not in log(h, "net.log")                                # H's link left up
        assert "restart" not in log(h, "systemctl.log") and "start room-sealed" not in log(h, "systemctl.log")
    finally:
        os.kill(pid, signal.SIGKILL) if alive(pid) else None


def test_restore_with_the_launch_marker_and_no_h_process_cleans_up(h):
    pid = sigkilled_h_test(h)
    os.kill(pid, signal.SIGKILL)
    wait_gone(pid)
    marker(h)
    mkstate(h, "h-up")
    r = restore_h(h)
    assert r.returncode == 0, r.stderr
    assert "no H process is alive, so it never came up" in r.stderr
    assert not (h.sdir / "handover-h").exists() and not (h.sdir / "handover-run").exists()


def test_restore_with_an_h_folder_but_no_identity_file_cleans_up_as_before(h):
    hd = h.sdir / "handover-h"
    hd.mkdir(mode=0o700)
    (hd / "sealed.env").write_text(h.new_env.read_text())
    mkstate(h, "h-up")
    r = restore_h(h)
    assert r.returncode == 0, r.stderr
    assert "no identity file, so it was never launched" in r.stderr
    assert not hd.exists() and not (h.sdir / "handover-run").exists()
