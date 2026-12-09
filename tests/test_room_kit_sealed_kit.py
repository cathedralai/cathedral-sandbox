"""Sealed kit build and install scripts: checks that need no SNP host."""
from __future__ import annotations

import re
from pathlib import Path

SEALED = Path(__file__).resolve().parents[1] / "room-kit" / "sealed"


def test_debug_ssh_makes_host_keys_before_sshd_checks_them() -> None:
    # Ubuntu's ssh.service runs "sshd -t" first. The build removes host keys,
    # so the drop-in must reset ExecStartPre and make keys before the check.
    text = (SEALED / "build-guest.sh").read_text()
    m = re.search(r"printf '(\[Service\][^']*)' > \"\$R/etc/systemd/system/ssh\.service\.d/10-hostkeys\.conf\"", text)
    assert m, "no ssh host-key drop-in in build-guest.sh"
    pre = ["/usr/sbin/sshd -t"]  # the unit's own line
    for line in m.group(1).split("\\n"):
        if line == "ExecStartPre=":
            pre = []
        elif line.startswith("ExecStartPre="):
            pre.append(line.split("=", 1)[1])
    assert "/usr/bin/ssh-keygen -A" in pre and "/usr/sbin/sshd -t" in pre
    assert pre.index("/usr/bin/ssh-keygen -A") < pre.index("/usr/sbin/sshd -t")


def test_measurement_mismatch_fails_the_install() -> None:
    text = (SEALED / "install-sealed.sh").read_text()
    branch = text[text.index("MEASUREMENT DIFFERS"):text.index("MEASUREMENT DIFFERS") + 600]
    assert "exit 1" in branch


def test_sealed_install_refuses_a_restart_with_live_rooms() -> None:
    text = (SEALED / "install-sealed.sh").read_text()
    assert text.index("refuse_sealed_restart_with_rooms\n") < text.index("sealed_unit restart")
    assert "SEALED_RESTART_WITH_ROOMS" in text


def test_a_measurement_mismatch_stops_the_guest_and_keeps_the_old_image() -> None:
    text = (SEALED / "install-sealed.sh").read_text()
    branch = text[text.index("MEASUREMENT DIFFERS"):]
    assert "sealed_unit disable-now" in branch and 'ln -sfn "$PREV_IMG"' in branch
    assert text.index("PREV_IMG=$(readlink") < text.index('"$KIT/sealed/build-guest.sh"')


def test_a_verified_guest_boots_again_at_the_next_host_start() -> None:
    text = (SEALED / "install-sealed.sh").read_text()
    match = text[text.index("measurement matches the build"):text.index("MEASUREMENT DIFFERS")]
    assert 'systemctl enable -q "$UNIT"' in match
    # Never before the check: a mismatched image must not be set to boot.
    assert text.index('systemctl enable -q "$UNIT"') > text.index('if [ "$GOT" = "$EXPECTED" ]')


def test_host_link_rules_are_checked_every_minute() -> None:
    text = (SEALED / "write-units.sh").read_text()
    assert "-net.timer" in text and "OnUnitActiveSec=1min" in text and "host-net.sh check" in text
    install = (SEALED / "install-sealed.sh").read_text()
    assert '"$KIT/sealed/write-units.sh" "$SEALED_DIR/sealed.env"' in install
    assert 'systemctl enable -q --now "${UNIT%.service}-net.timer"' in install
    net = (SEALED / "host-net.sh").read_text()
    assert "check)" in net and 'exec "$0" up "$2"' in net


def test_firmware_is_checked_before_the_long_build() -> None:
    text = (SEALED / "install-sealed.sh").read_text()
    assert text.index("apt-get install") < text.index('[ -f "$SEALED_OVMF" ] || { echo "no AmdSev firmware') < text.index('"$KIT/sealed/build-guest.sh"')


def test_the_measured_initrd_takes_tracked_kit_files_only() -> None:
    text = (SEALED / "build-guest.sh").read_text()
    assert "git -C \"$KIT\" ls-files -z" in text
    assert 'install -m 0644 "$KIT/$CATHEDRAL_TARBALL" "$R/opt/room-kit/dist/"' in text


def _write_units(tmp_path: Path) -> str:
    import subprocess
    env = tmp_path / "sealed.env"
    env.write_text("SEALED_NAME=nc-sealed-9\nSEALED_DIR=/srv/sealed-hotel-9\n")
    dest = tmp_path / "root"
    proc = subprocess.run(["bash", str(SEALED / "write-units.sh"), str(env)], capture_output=True, text=True,
                          env={"ROOM_DESTDIR": str(dest), "PATH": "/usr/bin:/bin"})
    assert proc.returncode == 0, proc.stderr
    assert "no restart" in proc.stdout
    return (dest / "etc/systemd/system/room-sealed-nc-sealed-9.service").read_text()


def test_sealed_guest_restarts_after_a_failed_start(tmp_path: Path) -> None:
    # AB#824: 19 Nov 2026 the hotels stayed down after a host reboot (Restart=no, KVM late).
    unit = _write_units(tmp_path)
    assert "Restart=on-failure" in unit and "Restart=no" not in unit
    assert "RestartSec=15" in unit and "TimeoutStartSec=180" in unit
    head = unit.split("[Service]")[0]
    assert "StartLimitIntervalSec=900" in head and "StartLimitBurst=5" in head
    assert "After=network-online.target systemd-modules-load.service" in unit


def test_sealed_guest_waits_for_kvm_before_the_host_link_and_qemu(tmp_path: Path) -> None:
    unit = _write_units(tmp_path)
    pre = [line.split("=", 1)[1] for line in unit.splitlines() if line.startswith("ExecStartPre=")]
    # pre[0] is the custom guest hold guard (AB#1008; tests/test_custom_guest_kit_safety.py).
    assert "custom-guest.hold" in pre[0]
    assert pre[1] == "-/sbin/modprobe -q kvm_amd"
    # systemd turns $$ into a literal $ for the shell.
    assert "[ -c /dev/kvm ]" in pre[2] and "$$(seq 1 120)" in pre[2]
    assert pre[3] == "/srv/sealed-hotel-9/host-net.sh up /srv/sealed-hotel-9/sealed.env"
    assert "ExecStart=/srv/sealed-hotel-9/launch-guest.sh /srv/sealed-hotel-9/sealed.env" in unit


def test_write_units_never_starts_or_restarts_a_guest() -> None:
    text = (SEALED / "write-units.sh").read_text()
    for verb in ("restart", "start", "stop", "enable", "kill"):
        assert f"systemctl {verb}" not in text


def _locked_ctl_env(tmp_path: Path, *, active: bool, broker_ok: bool = True) -> tuple[Path, Path, dict[str, str]]:
    """Stand-alone installed sealed-guest-ctl.sh + host-lock.sh with RefuseManualStop-strict fakes."""
    import os
    import shutil

    root = tmp_path / "root"
    etc = root / "etc" / "cathedral"
    etc.mkdir(parents=True)
    key = etc / "guard.key"
    key.write_text("test-guard-key\n")
    (etc / "restart-lock-chi-sealed.env").write_text(
        f"BROKER_URL=http://127.0.0.1:18080\nGUARD_KEY_FILE={key}\n"
    )
    installed = root / "srv" / "sealed-hotel-chi-sealed"
    installed.mkdir(parents=True)
    ctl = installed / "sealed-guest-ctl.sh"
    shutil.copy2(SEALED / "sealed-guest-ctl.sh", ctl)
    ctl.chmod(0o755)
    shutil.copy2(SEALED / "host-lock.sh", installed / "host-lock.sh")
    (installed / "host-lock.sh").chmod(0o644)

    state = tmp_path / "state"
    state.mkdir()
    (state / "active").write_text("1" if active else "0")
    log = state / "calls.log"
    fbin = tmp_path / "bin"
    fbin.mkdir()

    # Fake systemctl enforcing RefuseManualStop=yes (systemd 259 returns rc 4 on manual stop/restart/disable --now).
    systemctl = fbin / "systemctl"
    systemctl.write_text(
        f"""#!/bin/bash
set -euo pipefail
echo "systemctl $*" >> "{log}"
case "${{1:-}}" in
  is-active)
    [ "$(cat "{state}/active")" = 1 ] && exit 0
    exit 3
    ;;
  start)
    echo 1 > "{state}/active"
    exit 0
    ;;
  disable)
    if [[ " $* " == *" --now "* ]]; then
      echo "Failed to disable unit: Operation refused, unit may not be stopped manually." >&2
      exit 4
    fi
    echo 1 > "{state}/disabled"
    exit 0
    ;;
  stop|restart)
    echo "Failed to ${{1}} unit: Operation refused, unit may not be stopped manually." >&2
    exit 4
    ;;
  *)
    exit 0
    ;;
esac
"""
    )
    systemctl.chmod(0o755)

    systemd_run = fbin / "systemd-run"
    systemd_run.write_text(
        f"""#!/bin/bash
set -euo pipefail
echo "systemd-run $*" >> "{log}"
echo 0 > "{state}/active"
exit 0
"""
    )
    systemd_run.chmod(0o755)

    curl = fbin / "curl"
    body = '{"restart_ok": true, "list_ok": true}\n200' if broker_ok else '{"restart_ok": false, "list_ok": false}\n200'
    curl.write_text(
        f"""#!/bin/bash
set -euo pipefail
echo "curl $*" >> "{log}"
printf '%s' '{body}'
"""
    )
    curl.chmod(0o755)

    env = {
        "PATH": f"{fbin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "ROOM_DESTDIR": str(root),
        "CATHEDRAL_SNP_LOCK_WAIT": "2",
    }
    return ctl, state, env


def test_sealed_guest_ctl_locked_restart_and_disable_never_manual_stop(tmp_path: Path) -> None:
    import subprocess

    ctl, state, env = _locked_ctl_env(tmp_path, active=True, broker_ok=True)
    log = state / "calls.log"

    # Restart on an active locked hotel stops via Conflicts= and starts via systemctl start (never restart).
    r = subprocess.run([str(ctl), "chi-sealed", "restart"], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    calls = log.read_text().splitlines()
    assert any(c.startswith("curl ") for c in calls)
    assert any(c.startswith("systemd-run ") and "Conflicts=room-sealed-chi-sealed.service" in c for c in calls)
    assert "systemctl start room-sealed-chi-sealed.service" in calls
    assert not any(c.startswith("systemctl restart ") or c.startswith("systemctl stop ") for c in calls)
    assert (state / "active").read_text().strip() == "1"

    # Disable-now on an active locked hotel stops via Conflicts= and disables without --now.
    log.write_text("")
    r = subprocess.run([str(ctl), "chi-sealed", "disable-now"], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    calls = log.read_text().splitlines()
    assert any(c.startswith("systemd-run ") and "Conflicts=room-sealed-chi-sealed.service" in c for c in calls)
    assert "systemctl disable room-sealed-chi-sealed.service" in calls
    assert not any("--now" in c for c in calls)
    assert (state / "active").read_text().strip() == "0"
    assert (state / "disabled").read_text().strip() == "1"

    # Stop on an active locked hotel uses Conflicts= only (never raw systemctl stop).
    (state / "active").write_text("1")
    log.write_text("")
    r = subprocess.run([str(ctl), "chi-sealed", "stop"], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    calls = log.read_text().splitlines()
    assert any(c.startswith("systemd-run ") and "Conflicts=room-sealed-chi-sealed.service" in c for c in calls)
    assert not any(c.startswith("systemctl stop ") for c in calls)
    assert (state / "active").read_text().strip() == "0"


def test_sealed_guest_ctl_inactive_guest_recovers_without_broker_check(tmp_path: Path) -> None:
    import subprocess

    ctl, state, env = _locked_ctl_env(tmp_path, active=False, broker_ok=False)
    log = state / "calls.log"

    # Rollback / recovery on an already stopped guest must start it without querying the offline guest's live rooms.
    r = subprocess.run([str(ctl), "chi-sealed", "restart"], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    calls = log.read_text().splitlines()
    assert not any(c.startswith("curl ") for c in calls)
    assert "systemctl start room-sealed-chi-sealed.service" in calls
    assert (state / "active").read_text().strip() == "1"

    # Stop and disable-now on an inactive unit succeed without querying the broker; the conflicts stop
    # still runs so a guest that is activating (auto-restart) cannot come back.
    (state / "active").write_text("0")
    log.write_text("")
    r = subprocess.run([str(ctl), "chi-sealed", "stop"], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    calls = log.read_text().splitlines()
    assert not any(c.startswith("curl ") for c in calls)

    log.write_text("")
    r = subprocess.run([str(ctl), "chi-sealed", "disable-now"], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    calls = log.read_text().splitlines()
    assert not any(c.startswith("curl ") for c in calls)
    assert "systemctl disable room-sealed-chi-sealed.service" in calls


def test_host_lock_installed_alongside_sealed_guest_ctl() -> None:
    install = (SEALED / "install-sealed.sh").read_text()
    assert 'install -m 0755 "$KIT/sealed/host-net.sh" "$KIT/sealed/launch-guest.sh" "$KIT/sealed/sealed-guest-ctl.sh" -t "$SEALED_DIR/"' in install
    assert 'install -m 0644 "$KIT/sealed/guest-constants.sh" "$KIT/sealed/host-lock.sh" -t "$SEALED_DIR/"' in install

    roll = (SEALED.parents[1] / "ops" / "roll" / "roll.sh").read_text()
    lock_fn = roll[roll.index("cmd_lock()"):]
    assert 'install -m 0755 "$KIT/sealed/host-net.sh" "$KIT/sealed/launch-guest.sh" "$KIT/sealed/sealed-guest-ctl.sh" -t "$D/"' in lock_fn
    assert 'install -m 0644 "$KIT/sealed/host-lock.sh" -t "$D/"' in lock_fn


def test_custom_guest_kit_guest_ctl_passes_lock_fd_9(tmp_path: Path) -> None:
    import subprocess
    import sys

    _, state, env = _locked_ctl_env(tmp_path, active=True, broker_ok=True)
    root = tmp_path / "root"
    cg_host = SEALED.parents[1] / "ops" / "custom-guest" / "custom_guest_host.py"
    probe = (
        "import importlib.util, sys\n"
        f"spec = importlib.util.spec_from_file_location('cgh', {str(cg_host)!r})\n"
        "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)\n"
        "ctx = mod.Ctx('hold-stop', 'chi-sealed', 'cg-0123456789ab', {}, {})\n"
        "owner = mod.take_lock(ctx, 'lock', 60)\n"
        "assert owner is not None\n"
        "mod.kit_guest_ctl(ctx, 'stop')\n"
    )
    run_env = dict(env, CG_ROOT=str(root), CG_LOCK_WAIT="2")
    run_env.pop("ROOM_DESTDIR", None)  # kit_guest_ctl propagates CG_ROOT -> ROOM_DESTDIR itself
    r = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, env=run_env)
    assert r.returncode == 0, f"stdout={r.stdout}\nstderr={r.stderr}"
    assert (state / "active").read_text().strip() == "0"


def test_locked_hotel_refuse_manual_stop_is_a_unit_option(tmp_path: Path) -> None:
    # RefuseManualStop is a [Unit] option; under [Service] systemd ignores it and a plain stop works.
    import subprocess
    env = tmp_path / "sealed.env"
    env.write_text("SEALED_NAME=nc-sealed-9\nSEALED_DIR=/srv/sealed-hotel-9\n")
    dest = tmp_path / "root"
    (dest / "etc/cathedral").mkdir(parents=True)
    (dest / "etc/cathedral/restart-lock-nc-sealed-9.env").write_text("HOTEL=nc-sealed-9\n")
    proc = subprocess.run(["bash", str(SEALED / "write-units.sh"), str(env)], capture_output=True, text=True,
                          env={"ROOM_DESTDIR": str(dest), "PATH": "/usr/bin:/bin"})
    assert proc.returncode == 0, proc.stderr
    unit = (dest / "etc/systemd/system/room-sealed-nc-sealed-9.service").read_text()
    head, service = unit.split("[Service]", 1)
    assert "RefuseManualStop=yes" in head
    assert "RefuseManualStop" not in service


def test_ctl_stop_cancels_an_activating_guest() -> None:
    # An activating guest (auto-restart, kvm wait) is not "active" but must still be stopped:
    # conflicts_stop runs in every state; the live-room check only for a running guest.
    text = (SEALED / "sealed-guest-ctl.sh").read_text()
    snippet = "    if unit_is_active; then\n      require_broker_ok\n    fi\n    conflicts_stop\n"
    assert text.count(snippet) == 3
