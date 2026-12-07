"""Host-side IPv6 lockdown tests for room-kit/sealed/host-net.sh (RK-05)."""

from __future__ import annotations

import json
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
HOST_NET = REPO / "room-kit" / "sealed" / "host-net.sh"

# Stateful fake iptables/ip6tables supporting -N/-F/-X/-A/-I/-C/-D/-S with -t nat.
FAKE_IPTABLES = """#!/usr/bin/env python3
import json, os, sys
state_file = os.environ["FAKE_IPT_STATE"]
log_file = os.environ["FAKE_TOOL_LOG"]
prog = os.path.basename(sys.argv[0])
with open(log_file, "a") as fh:
    fh.write(prog + " " + " ".join(sys.argv[1:]) + "\\n")
state = json.loads(open(state_file).read()) if os.path.exists(state_file) else {}
table = "filter"
args = sys.argv[1:]
if len(args) >= 2 and args[0] == "-t":
    table, args = args[1], args[2:]
key = f"{prog}:{table}"
chains = state.setdefault(key, {"INPUT": [], "FORWARD": [], "PREROUTING": [], "OUTPUT": [], "POSTROUTING": []})
op = args[0] if args else ""
def norm(rule_args):
    return " ".join(rule_args)
rc = 0
if op == "-N":
    if args[1] in chains:
        rc = 1
    else:
        chains[args[1]] = []
elif op == "-F":
    chains[args[1]] = []
elif op == "-X":
    chains.pop(args[1], None)
elif op == "-A":
    chains.setdefault(args[1], []).append(norm(args[2:]))
elif op == "-I":
    ch = args[1]
    rest = args[2:]
    if rest and rest[0].isdigit():
        rest = rest[1:]
    chains.setdefault(ch, []).insert(0, norm(rest))
elif op == "-C":
    ch = args[1]
    rule = norm(args[2:])
    rc = 0 if rule in chains.get(ch, []) else 1
elif op == "-D":
    ch = args[1]
    rule = norm(args[2:])
    if rule in chains.get(ch, []):
        chains[ch].remove(rule)
    else:
        rc = 1
elif op == "-S":
    targets = [args[1]] if len(args) > 1 else list(chains.keys())
    for ch in targets:
        for r in chains.get(ch, []):
            print(f"-A {ch} {r}")
with open(state_file, "w") as fh:
    fh.write(json.dumps(state))
sys.exit(rc)
"""

FAKE_LOG = """#!/bin/sh
printf '%s %s\\n' "$(basename "$0")" "$*" >> "$FAKE_TOOL_LOG"
exit 0
"""

FAKE_IP = """#!/bin/sh
printf 'ip %s\\n' "$*" >> "$FAKE_TOOL_LOG"
case "$*" in
  *"-4 -o addr show"*) exit 0 ;;
  *"link show"*) exit 1 ;;
esac
exit 0
"""

FAKE_SYSTEMCTL = """#!/bin/sh
case "$1" in
  is-active) exit 0 ;;
  show) echo "active"; exit 0 ;;
esac
exit 0
"""


def _write_exec(path: Path, body: str) -> None:
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


@pytest.fixture
def net_harness(tmp_path: Path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    ipv6_dir = tmp_path / "ipv6"
    (ipv6_dir / "sealed0").mkdir(parents=True)
    (ipv6_dir / "sealed0" / "disable_ipv6").write_text("1\n")
    destdir = tmp_path / "dest"
    (destdir / "etc" / "systemd" / "system").mkdir(parents=True)
    log_file = tmp_path / "tools.log"
    ipt_state = tmp_path / "ipt.json"
    env_file = tmp_path / "sealed.env"
    env_file.write_text(
        "SEALED_NAME=test-sealed-1\n"
        "SEALED_TAP=sealed0\n"
        "SEALED_HOST_IP=10.215.0.1\n"
        "SEALED_GUEST_IP=10.215.0.2\n"
    )
    _write_exec(bin_dir / "ip", FAKE_IP)
    _write_exec(bin_dir / "sysctl", FAKE_LOG)
    _write_exec(bin_dir / "iptables", FAKE_IPTABLES)
    _write_exec(bin_dir / "ip6tables", FAKE_IPTABLES)
    _write_exec(bin_dir / "systemctl", FAKE_SYSTEMCTL)

    def run(action: str) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "FAKE_TOOL_LOG": str(log_file),
            "FAKE_IPT_STATE": str(ipt_state),
            "SEALED_IPV6_CONF_DIR": str(ipv6_dir),
            "ROOM_DESTDIR": str(destdir),
        }
        return subprocess.run(
            ["bash", str(HOST_NET), action, str(env_file)],
            check=False,
            capture_output=True,
            text=True,
            env=env,
        )

    return run, bin_dir, ipv6_dir, log_file, ipt_state


def test_host_net_up_check_down_enforces_both_ipv6_layers(net_harness) -> None:
    run, _bin, _ipv6, log_file, _ipt_state = net_harness
    up = run("up")
    assert up.returncode == 0, up.stderr
    log = log_file.read_text()
    assert "sysctl -qw net.ipv6.conf.sealed0.disable_ipv6=1" in log
    assert "ip6tables -I INPUT 1 -i sealed0 -m comment --comment sealed-hotel:test-sealed-1 -j DROP" in log
    assert "ip6tables -I FORWARD 1 -i sealed0 -m comment --comment sealed-hotel:test-sealed-1 -j DROP" in log
    assert "ip6tables -I FORWARD 1 -o sealed0 -m comment --comment sealed-hotel:test-sealed-1 -j DROP" in log

    # Positive control: check passes without restoring when rules + disable_ipv6 hold.
    chk = run("check")
    assert chk.returncode == 0, chk.stderr
    assert "restoring" not in chk.stderr

    # Down cleans up the tagged ip6tables rules cleanly.
    dn = run("down")
    assert dn.returncode == 0, dn.stderr
    down_log = log_file.read_text()
    assert "ip6tables -D INPUT -i sealed0 -m comment --comment sealed-hotel:test-sealed-1 -j DROP" in down_log
    assert "ip6tables -D FORWARD -i sealed0 -m comment --comment sealed-hotel:test-sealed-1 -j DROP" in down_log
    assert "ip6tables -D FORWARD -o sealed0 -m comment --comment sealed-hotel:test-sealed-1 -j DROP" in down_log


def test_host_net_fails_closed_when_both_ipv6_layers_fail(net_harness) -> None:
    run, bin_dir, ipv6_dir, _log, _ipt = net_harness
    # ip6tables fails, disable_ipv6=1 holds -> still succeeds.
    _write_exec(bin_dir / "ip6tables", "#!/bin/sh\nexit 1\n")
    (ipv6_dir / "sealed0" / "disable_ipv6").write_text("1\n")
    assert run("up").returncode == 0

    # Both disable_ipv6=0 and ip6tables failing -> up MUST fail closed.
    (ipv6_dir / "sealed0" / "disable_ipv6").write_text("0\n")
    failed = run("up")
    assert failed.returncode != 0
    assert "could not shut IPv6 on sealed0" in failed.stderr


def test_host_net_check_restores_when_ipv6_rules_wiped(net_harness) -> None:
    run, _bin, ipv6_dir, _log, ipt_state = net_harness
    # Rely on ip6tables layer (disable_ipv6=0).
    (ipv6_dir / "sealed0" / "disable_ipv6").write_text("0\n")
    assert run("up").returncode == 0
    assert run("check").returncode == 0

    # Simulate firewall reload wiping ip6tables while IPv4 rules remain.
    state = json.loads(ipt_state.read_text())
    state["ip6tables:filter"] = {"INPUT": [], "FORWARD": [], "PREROUTING": [], "OUTPUT": [], "POSTROUTING": []}
    ipt_state.write_text(json.dumps(state))

    restored = run("check")
    assert restored.returncode == 0, restored.stderr
    assert "restoring" in restored.stderr
    state_after = json.loads(ipt_state.read_text())
    assert len(state_after["ip6tables:filter"]["INPUT"]) == 1
    assert len(state_after["ip6tables:filter"]["FORWARD"]) == 2


def test_host_net_up_passes_on_a_host_without_an_ipv6_stack(net_harness) -> None:
    # ipv6.disable=1: no /proc/sys/net/ipv6 and ip6tables cannot load. Nothing to shut,
    # so the hotel must still start and "check" must not loop on "restoring".
    run, bin_dir, ipv6_dir, _log, _ipt = net_harness
    _write_exec(bin_dir / "ip6tables", "#!/bin/sh\nexit 1\n")
    (ipv6_dir / "sealed0" / "disable_ipv6").unlink()
    (ipv6_dir / "sealed0").rmdir()
    ipv6_dir.rmdir()
    up = run("up")
    assert up.returncode == 0, up.stderr
    chk = run("check")
    assert chk.returncode == 0, chk.stderr
    assert "restoring" not in chk.stderr


def test_host_net_fails_closed_when_stack_present_but_tap_conf_missing(net_harness) -> None:
    # Positive control for the rule above: the stack exists (conf dir present) but the
    # tap's disable_ipv6 cannot be read and ip6tables fails -> still refuse.
    run, bin_dir, ipv6_dir, _log, _ipt = net_harness
    _write_exec(bin_dir / "ip6tables", "#!/bin/sh\nexit 1\n")
    (ipv6_dir / "sealed0" / "disable_ipv6").unlink()
    failed = run("up")
    assert failed.returncode != 0
    assert "could not shut IPv6 on sealed0" in failed.stderr
