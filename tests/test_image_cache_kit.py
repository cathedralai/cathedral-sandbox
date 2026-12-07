"""Reboot-proof image store, phase 1 (docs/REBOOT_PROOF_IMAGE_STORE.md): the kit and host side.

- build-guest.sh: SEALED_ROOM_IMAGE_CACHE unset or 0 writes nothing (room.env byte for byte as
  before); 1 writes one measured ROOM_IMAGE_CACHE line naming the guest-constants endpoints.
- install.sh: daemon.json gets "insecure-registries" for the cache endpoints only, only when set;
  the API gets CATHEDRAL_SANDBOX_IMAGE_CACHE.
- guest-constants.sh: no guest link /30 may hold the cache address.
- host-net.sh: with the cache on, one INPUT accept, guest -> cache address, cache ports only.
- image-cache.sh net: the dummy address and the INPUT chain that drops non-private sources.
- image_cache_guard.py: LRU eviction above the cap, keep list, the host free-space floor.
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.test_room_kit_installer_behaviour import BASH, KIT, FakeHost, _clean_install

SEALED = KIT / "sealed"
BUILD = (SEALED / "build-guest.sh").read_text()
INSTALL = (KIT / "install.sh").read_text()
BLOCK = BUILD[BUILD.index("# >>> image cache"):BUILD.index("# <<< image cache")]
DAEMON_BLOCK = INSTALL[INSTALL.index("# >>> image cache daemon"):INSTALL.index("# <<< image cache daemon")]
ENTRIES = "ghcr.io=10.215.255.254:5101 docker.io=10.215.255.254:5102"
pytestmark = pytest.mark.skipif(BASH is None, reason="needs bash 4+")


def _bash(script: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=60, env={"PATH": "/usr/bin:/bin"})


# ---------------------------------------------------------------- build-guest.sh (measured room.env)
def _resolve(value: str | None) -> subprocess.CompletedProcess[str]:
    env_line = "" if value is None else f"SEALED_ROOM_IMAGE_CACHE={shlex.quote(value)}\n"
    script = (
        f"set -euo pipefail\n{env_line}source {shlex.quote(str(SEALED / 'guest-constants.sh'))}\n{BLOCK}\n"
        'printf "%s" "$IMAGE_CACHE_ENV"'
    )
    return _bash(script)


@pytest.mark.parametrize("value", [None, "0"])
def test_off_writes_nothing(value) -> None:
    proc = _resolve(value)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == ""


def test_on_writes_one_measured_line() -> None:
    proc = _resolve("1")
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == f'ROOM_IMAGE_CACHE="{ENTRIES}"'


@pytest.mark.parametrize("value", ["yes", "2", "1; touch /tmp/x", " "])
def test_bad_values_stop_the_build(value) -> None:
    proc = _resolve(value)
    assert proc.returncode != 0
    assert "SEALED_ROOM_IMAGE_CACHE" in proc.stderr


def test_line_is_appended_outside_the_room_env_heredoc() -> None:
    heredoc = BUILD.split('cat > "$R/opt/room-kit/room.env" <<EOF')[1].split("\nEOF\n")[0]
    assert "IMAGE_CACHE" not in heredoc
    assert '[ -z "$IMAGE_CACHE_ENV" ] || echo "$IMAGE_CACHE_ENV" >> "$R/opt/room-kit/room.env"' in BUILD
    # Checked before the long build.
    assert BUILD.index("# >>> image cache") < BUILD.index("DATA_GIB=${SEALED_DATA_GIB:-0}")


# ---------------------------------------------------------------- install.sh daemon.json and the API
def _daemon_line(value: str | None) -> subprocess.CompletedProcess[str]:
    env_line = "" if value is None else f"ROOM_IMAGE_CACHE={shlex.quote(value)}\n"
    return _bash(f"set -euo pipefail\n{env_line}{DAEMON_BLOCK}\nprintf '%s' \"$INSECURE_LINE\"")


def test_daemon_has_no_insecure_line_when_unset() -> None:
    proc = _daemon_line(None)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == ""


def test_daemon_trusts_the_cache_endpoints_only() -> None:
    proc = _daemon_line(ENTRIES)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == '  "insecure-registries": ["10.215.255.254:5101", "10.215.255.254:5102"],\n'


@pytest.mark.parametrize("value", ["ghcr.io=mirror.example:5101", "ghcr.io=10.0.0.1:5101/x", "GHCR=10.0.0.1:1"])
def test_daemon_refuses_a_bad_cache_value(value) -> None:
    assert _daemon_line(value).returncode != 0


def test_install_writes_the_cache_into_daemon_json_and_the_api(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    proc = host.install(str(host.room_env(ROOM_IMAGE_CACHE=ENTRIES)))
    assert proc.returncode == 0, proc.stdout + proc.stderr[-4000:]
    daemon = json.loads((host.etc / "daemon.json").read_text())
    assert daemon["insecure-registries"] == ["10.215.255.254:5101", "10.215.255.254:5102"]
    assert f'CATHEDRAL_SANDBOX_IMAGE_CACHE="{ENTRIES}"\n' in (host.etc / "api.env").read_text()
    # Not in ROOM_KEYS: the resolved room.env every hotel writes stays as it is.
    assert "ROOM_IMAGE_CACHE" not in (host.etc / "room.env").read_text()


def test_install_without_the_cache_is_unchanged(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    _clean_install(host)
    daemon = json.loads((host.etc / "daemon.json").read_text())
    assert "insecure-registries" not in daemon
    assert "CATHEDRAL_SANDBOX_IMAGE_CACHE" not in (host.etc / "api.env").read_text()


# ---------------------------------------------------------------- guest link and host firewall
def _link_check(host_ip: str, guest_ip: str) -> subprocess.CompletedProcess[str]:
    return _bash(
        f"SEALED_HOST_IP={host_ip} SEALED_GUEST_IP={guest_ip}\n"
        f"source {shlex.quote(str(SEALED / 'guest-constants.sh'))} && echo ok"
    )


def test_no_link_may_hold_the_cache_address() -> None:
    assert _link_check("10.215.0.1", "10.215.0.2").stdout.strip() == "ok"
    proc = _link_check("10.215.255.253", "10.215.255.254")
    assert proc.returncode != 0 and "image cache address" in proc.stderr


def _host_net_up(host: FakeHost, **sealed: str) -> list[str]:
    proc = host.run(host.kit / "sealed" / "host-net.sh", "up", str(host.sealed_env(**sealed)))
    assert proc.returncode == 0, proc.stderr[-3000:]
    return host.calls("iptables")


def test_host_net_opens_the_cache_ports_only_when_on(tmp_path: Path) -> None:
    rule = ("iptables -A SEALED-SNP0-IN -i snp0 -s 10.215.0.2 -d 10.215.255.254 -p tcp -m multiport "
            "--dports 5101,5102 -m conntrack --ctstate NEW -j ACCEPT")
    off = _host_net_up(FakeHost(tmp_path / "off"))
    assert not [c for c in off if "10.215.255.254" in c]
    on = _host_net_up(FakeHost(tmp_path / "on"), SEALED_ROOM_IMAGE_CACHE="1")
    assert rule in on
    # Before the chain's final drop.
    assert on.index(rule) < on.index("iptables -A SEALED-SNP0-IN -i snp0 -j DROP")


def test_image_cache_net_adds_the_address_and_the_source_check(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    proc = host.run(host.kit / "sealed" / "image-cache.sh", "net", str(host.sealed_env(SEALED_ROOM_IMAGE_CACHE="1")))
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert "ip addr replace 10.215.255.254/32 dev cathcache0" in host.calls("ip")
    ipt = host.calls("iptables")
    assert "iptables -A CATHEDRAL-IMAGE-CACHE -s 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16 -j RETURN" in ipt
    assert "iptables -A CATHEDRAL-IMAGE-CACHE -j DROP" in ipt


def test_image_cache_pins_the_registry_tarball() -> None:
    text = (SEALED / "image-cache.sh").read_text()
    assert "REGISTRY_VERSION=3.1.3\n" in text
    assert "REGISTRY_SHA256=f5aab6783c3cadcb8b9631a21455d7fd5c51cc19beccdac810231c39cc6c12be" in text
    assert 'sha256sum -c --quiet -' in text
    # The cache holds no upstream login and listens on the host-only address.
    assert "username" not in text and "password" not in text
    assert "addr: $SEALED_IMAGE_CACHE_IP:$port" in text


def test_install_sealed_never_fails_for_the_cache() -> None:
    text = (SEALED / "install-sealed.sh").read_text()
    assert '"$KIT/sealed/image-cache.sh" install "$ENV_FILE" \\\n    || log' in text


# ---------------------------------------------------------------- image_cache_guard.py
def _guard():
    import importlib.util

    spec = importlib.util.spec_from_file_location("image_cache_guard", SEALED / "image_cache_guard.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


GIB = 1 << 30


def _blob(root: Path, reg: str, hexd: str, size: int, at: float, body: bytes | None = None) -> str:
    d = root / reg / "docker" / "registry" / "v2" / "blobs" / "sha256" / hexd[:2] / hexd
    d.mkdir(parents=True)
    with open(d / "data", "wb") as f:
        if body is not None:
            f.write(body)
        f.write(b"x" * (size - (len(body) if body else 0)))
    os.utime(d / "data", (at, at))
    return "sha256:" + hexd


def _setup(tmp_path: Path, *, floor_gib=0, scratch_gib=0, cap_gib=1):
    root = tmp_path / "cache"
    root.mkdir()
    hotels = tmp_path / "hotels.d"
    hotels.mkdir()
    sealed = tmp_path / "sealed"
    sealed.mkdir()
    (hotels / "h1.json").write_text(json.dumps(
        {"sealed_dir": str(sealed), "scratch_gib": scratch_gib, "data_gib": 0, "min_host_free_gib": floor_gib}))
    keep = tmp_path / "keep.txt"
    keep.write_text("")
    config = {"root": str(root), "cap_gib": cap_gib, "hotels_dir": str(hotels), "keep_file": str(keep),
              "registries": ["ghcr.io", "docker.io"], "fill_margin_gib": 0}
    return root, keep, config


def _vfs(free_bytes: int):
    return lambda path: SimpleNamespace(f_bavail=free_bytes // 4096, f_frsize=4096)


def test_guard_evicts_least_recently_read_above_the_cap(tmp_path: Path) -> None:
    g = _guard()
    root, _, config = _setup(tmp_path)
    config["cap_bytes"] = 1 << 20
    kib = 1 << 10
    old = _blob(root, "ghcr.io", "a" * 64, 600 * kib, 1000)
    new = _blob(root, "docker.io", "b" * 64, 600 * kib, 2000)
    removed = []
    status = g.run(config, statvfs=_vfs(10_000 * GIB), systemctl=lambda *a: None,
                   remove=lambda p: removed.append("sha256:" + p.name))
    assert removed == [old]
    assert new not in removed
    assert status["state"] == "on" and status["evicted_blobs"] == 1


def test_guard_keeps_the_keep_list_with_its_layers(tmp_path: Path) -> None:
    g = _guard()
    root, keep, config = _setup(tmp_path)
    config["cap_bytes"] = 1 << 20
    kib = 1 << 10
    layer = _blob(root, "ghcr.io", "c" * 64, 700 * kib, 1000)
    manifest_body = json.dumps({"config": {"digest": "sha256:" + "d" * 64}, "layers": [{"digest": layer}]}).encode()
    manifest = _blob(root, "ghcr.io", "e" * 64, len(manifest_body), 1000, body=manifest_body)
    other = _blob(root, "ghcr.io", "f" * 64, 700 * kib, 3000)
    keep.write_text(manifest + "\n")
    removed = []
    g.run(config, statvfs=_vfs(10_000 * GIB), systemctl=lambda *a: None,
          remove=lambda p: removed.append("sha256:" + p.name))
    assert removed == [other]
    assert layer not in removed and manifest not in removed


def test_guard_counts_hotel_disk_growth_and_stops_under_the_floor(tmp_path: Path) -> None:
    g = _guard()
    root, _, config = _setup(tmp_path, floor_gib=600, scratch_gib=900, cap_gib=200)
    calls = []
    # 1400 GiB free, but the empty 900 GiB scratch may still grow: 500 < 600 floor.
    status = g.run(config, statvfs=_vfs(1400 * GIB), systemctl=lambda a, u: calls.append((a, u)))
    assert status["state"] == "stopped_floor"
    assert calls == [("stop", ["cathedral-image-cache@ghcr.io.service", "cathedral-image-cache@docker.io.service"])]
    assert (root / ".stopped-by-guard").exists()
    # Room again for the full cap: started once more.
    calls.clear()
    status = g.run(config, statvfs=_vfs(1800 * GIB), systemctl=lambda a, u: calls.append((a, u)))
    assert status["state"] == "on"
    assert calls == [("start", ["cathedral-image-cache@ghcr.io.service", "cathedral-image-cache@docker.io.service"])]


def test_guard_shrinks_the_cache_to_keep_the_floor(tmp_path: Path) -> None:
    g = _guard()
    root, _, config = _setup(tmp_path, floor_gib=600, cap_gib=200)
    kib = 1 << 10
    a = _blob(root, "ghcr.io", "1" * 64, 300 * kib, 1000)
    b = _blob(root, "ghcr.io", "2" * 64, 300 * kib, 2000)
    removed = []
    # 100 KiB under the 600 GiB floor with 600 KiB cached: the cache may keep 500 KiB, so it
    # drops to 90% of that (450 KiB): the older blob goes.
    free = 600 * GIB - 100 * kib
    status = g.run(config, statvfs=_vfs(free), systemctl=lambda *x: None,
                   remove=lambda p: removed.append("sha256:" + p.name))
    assert removed == [a]
    assert b not in removed and status["state"] == "on"
