"""vm-ctl status: the live SSH-banner probe (VM GA spec r2 5.1, sbx-6). Real sockets on loopback
stand in for the guest; systemd is faked. The reboot cases are Astra's finding 6: readiness
must not outlive the launch it was seen in."""
from __future__ import annotations

import importlib.util
import socket
import threading
import time

import pytest

from test_ab991_vm_runtime import CTL, KIT, host  # noqa: F401  (the fixture)

LAUNCH_A = "a" * 32
LAUNCH_B = "b" * 32


def _load(name, monkeypatch, host):
    for k, v in host.environ.items():
        monkeypatch.setenv(k, v)
    spec = importlib.util.spec_from_file_location(name, KIT / "vm_ctl.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Listener:
    """One-connection-at-a-time TCP server that sends `payload`, then holds the socket open
    for `hold` seconds (a silent guest when payload is empty)."""

    def __init__(self, payload: bytes, hold: float = 0.0):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.payload, self.hold = payload, hold
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            try:
                if self.payload:
                    c.sendall(self.payload)
                time.sleep(self.hold)
            except OSError:
                pass
            finally:
                c.close()

    def close(self):
        self.sock.close()


@pytest.fixture
def ctl(monkeypatch, host):
    assert host.create()[0] == 0
    return _load("vm_ctl_ssh_probe_test", monkeypatch, host)


def probe(ctl, payload, hold=0.0, timeout=0.3):
    srv = Listener(payload, hold)
    try:
        start = time.monotonic()
        up = ctl.ssh_banner_up("127.0.0.1", srv.port, timeout)
        return up, time.monotonic() - start
    finally:
        srv.close()


def test_an_ssh_2_banner_is_up(ctl):
    assert probe(ctl, b"SSH-2.0-OpenSSH_9.6\r\n")[0] is True


def test_the_banner_may_arrive_in_pieces(ctl):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def twice():
        c, _ = srv.accept()
        c.sendall(b"SSH-2.0-Open")
        time.sleep(0.05)
        c.sendall(b"SSH_9.6\n")
        c.close()
    threading.Thread(target=twice, daemon=True).start()
    assert ctl.ssh_banner_up("127.0.0.1", srv.getsockname()[1], 0.5) is True
    srv.close()


@pytest.mark.parametrize("payload", [b"HTTP/1.1 400 Bad Request\r\n", b"SSH-1.5-old\n", b"ssh-2.0-x\n", b"\n"])
def test_anything_else_is_not_a_banner(ctl, payload):
    assert probe(ctl, payload)[0] is False


def test_a_line_over_256_bytes_without_a_newline_is_not_a_banner(ctl):
    assert probe(ctl, b"SSH-2.0-" + b"A" * 400)[0] is False


def test_a_silent_listener_times_out_inside_the_bound(ctl):
    up, took = probe(ctl, b"", hold=2.0)
    assert up is False and took < 0.8


def test_a_slow_drip_cannot_stretch_the_bound(ctl):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def drip():
        c, _ = srv.accept()
        try:
            for b in b"SSH-2.0-slow":
                c.sendall(bytes([b]))
                time.sleep(0.1)
        except OSError:
            pass
        c.close()
    threading.Thread(target=drip, daemon=True).start()
    start = time.monotonic()
    assert ctl.ssh_banner_up("127.0.0.1", srv.getsockname()[1], 0.3) is False
    assert time.monotonic() - start < 0.8
    srv.close()


def test_a_closed_port_is_not_up(ctl):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert ctl.ssh_banner_up("127.0.0.1", port, 0.3) is False


# ---- ssh_view: the launch binding (finding 6) -------------------------------------------------

@pytest.fixture
def view(ctl, host):
    d = host.root / "vm1"
    env = ctl.read_env(d / "vm.env")
    state = {"launch": ("active", LAUNCH_A), "banner": True, "probes": 0}

    def fake_launch(_name):
        return state["launch"]

    def fake_banner(*_a, **_k):
        state["probes"] += 1
        after = state.get("flip_to")
        if after:  # the unit restarts while the probe runs
            state["launch"] = after
        return state["banner"]

    ctl.unit_launch, ctl.ssh_banner_up = fake_launch, fake_banner
    return lambda gen=1: ctl.ssh_view("vm1", d, env, gen), state, d, ctl


def test_ready_carries_its_launch_id_and_freshness(view):
    v, state, _, _ = view
    got = v()
    assert got["banner"] is True and got["launch_id"] == LAUNCH_A
    assert got["max_age_s"] == 10 and abs(got["checked_at"] - time.time()) < 5


def test_a_stopping_unit_is_never_ready(view):
    v, state, _, _ = view
    state["launch"] = ("deactivating", LAUNCH_A)
    assert v()["banner"] is False and state["probes"] == 0


def test_an_inactive_unit_is_not_probed(view):
    v, state, _, _ = view
    state["launch"] = ("inactive", None)
    got = v()
    assert got["banner"] is False and got["launch_id"] is None and state["probes"] == 0


def test_no_launch_id_means_not_ready(view):
    v, state, _, _ = view
    state["launch"] = ("active", None)
    assert v()["banner"] is False and state["probes"] == 0


def test_a_pending_reboot_is_not_ready_and_not_probed(view):
    """The old guest still answers on 22 while it powers down: its banner is not the next boot's."""
    v, state, d, ctl = view
    ctl.reboot_marker(d).write_text('{"generation": 1}\n')  # status_of is on generation 1 here
    got = v()
    assert got["banner"] is False and state["probes"] == 0


def test_a_marker_of_an_older_generation_is_inert(view):
    v, state, d, ctl = view
    ctl.reboot_marker(d).write_text('{"generation": 1}\n')
    got = v(2)
    assert got["banner"] is True and got["launch_id"] == LAUNCH_A


def test_an_unreadable_marker_is_not_ready(view):
    v, state, d, ctl = view
    ctl.reboot_marker(d).write_text("{not json")
    assert v()["banner"] is False and state["probes"] == 0


def test_an_activating_unit_is_not_probed(view):
    """The tap may not exist yet: a connect could follow the default route to another machine."""
    v, state, _, _ = view
    state["launch"] = ("activating", LAUNCH_A)
    got = v()
    assert got["banner"] is False and state["probes"] == 0


def test_a_restart_during_the_probe_discards_the_banner(view):
    v, state, _, _ = view
    state["flip_to"] = ("active", LAUNCH_B)
    got = v()
    assert got["banner"] is False and got["launch_id"] == LAUNCH_A


def test_same_generation_reboot_changes_launch_and_never_reads_ready_while_booting(view):
    v, state, _, _ = view
    first = v()
    assert first["banner"] is True
    # Reboot: same generation, new launch, guest not up yet.
    state["launch"], state["banner"] = ("active", LAUNCH_B), False
    booting = v()
    assert booting["banner"] is False and booting["launch_id"] != first["launch_id"]
    state["banner"] = True
    again = v()
    assert again["banner"] is True and again["launch_id"] == LAUNCH_B


# ---- through vm-ctl.sh ---------------------------------------------------------------------------

def test_status_has_ssh_for_a_running_vm_and_list_stays_a_pure_read(host):
    assert host.create()[0] == 0
    assert "ssh" not in host.ctl("status", "vm1")[1]  # not running: nothing to probe
    assert host.ctl("authorize", "vm1", str(int(time.time()) + 600), "1")[0] == 0
    code, st = host.ctl("start", "vm1")
    assert code == 0 and st["state"] == "running"
    # The fake systemctl has no InvocationID, so no launch can be named and nothing reads ready.
    assert st["ssh"]["banner"] is False and st["ssh"]["launch_id"] is None
    assert "ssh" in host.ctl("status", "vm1")[1]
    assert "ssh" not in host.ctl("list")[1]["vms"][0]


def test_a_failed_reboot_then_stop_and_a_new_run_does_not_stay_not_ready(host, monkeypatch):
    """The review's sequence: the relaunch fails and leaves reboot-pending.json for generation 1;
    stop; authorize 2; start. The new run must not read rebooting, and start clears the marker."""
    assert host.create()[0] == 0
    now = int(time.time())
    assert host.ctl("authorize", "vm1", str(now + 600), "1")[0] == 0
    assert host.ctl("start", "vm1")[0] == 0
    marker = host.root / "vm1" / "reboot-pending.json"
    marker.write_text('{"generation": 1, "at": 1}\n')  # what a cut or failed reboot leaves
    assert host.ctl("stop", "vm1")[0] == 0
    assert host.ctl("authorize", "vm1", str(now + 1200), "2")[0] == 0
    marker.write_text('{"generation": 1, "at": 1}\n')  # still there: stop leaves it inert, not gone
    mod = _load("vm_ctl_stale_marker_test", monkeypatch, host)
    env = mod.read_env(host.root / "vm1" / "vm.env")
    mod.unit_launch = lambda _n: ("active", LAUNCH_A)
    mod.ssh_banner_up = lambda *a, **k: True
    assert mod.ssh_view("vm1", host.root / "vm1", env, 2)["banner"] is True  # inert even before start clears it
    assert host.ctl("start", "vm1")[0] == 0
    assert not marker.exists()
