"""The room kit installers run against a fake host (review round 6, reader R).

test_room_kit_installer.py and test_room_kit_sealed_kit.py assert on the
script text: they prove lines exist. These tests run install.sh, room-net.sh,
host-net.sh and the restart-and-measure step of install-sealed.sh:

- a PATH of fake host commands that log their argv (systemctl, docker, curl,
  iptables, ip, nft, id, chown, ...) and answer what a host would;
- the real bash, coreutils, tar and sha sums; the real size.py, net_plan.py,
  net_capacity.py, profiles/v1.sh and lib/*.sh from a copy of the kit;
- a directory of files in place of the pinned downloads, pinned in the copy's
  versions.lock with their real sums;
- ROOM_DESTDIR, which points every host path install.sh writes (/etc/pool-room,
  /opt/pool-room, /run/pool-room, /etc/systemd/system) at a temporary root.

No root, no Docker daemon, no network, no host is touched. assess.py is the one
kit file replaced by a stub: the real one reads /proc and /sys of this machine.
"""
from __future__ import annotations

import hashlib
import fcntl
import io
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / "room-kit"
GIB = 1 << 30
KEY = "ZqTestKey0" * 4  # 40 chars of [A-Za-z0-9]; the trace must never show it
CUSTOMER = "guest-1"
BIN_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"


def _bash() -> str | None:
    # host-net.sh uses ${TAP^^}, so bash 4 or newer; macOS ships 3.2 at /bin/bash.
    for candidate in ("/opt/homebrew/bin/bash", "/usr/local/bin/bash", shutil.which("bash")):
        if candidate and Path(candidate).exists():
            major = subprocess.run([candidate, "-c", 'echo "${BASH_VERSINFO[0]}"'], capture_output=True, text=True).stdout.strip()
            if major.isdigit() and int(major) >= 4:
                return candidate
    return None


BASH = _bash()
pytestmark = pytest.mark.skipif(BASH is None or shutil.which("bzip2") is None, reason="needs bash 4+ and bzip2")

# A 192-thread, 752 GiB host with nothing else on it: memory limits the room to
# floor(752 * 0.88 / 4) = 165 slots (CPU would give 190, disk 245).
FAKE_MACHINE = {
    "cpu": {"threads": 192},
    "memory": {"total_bytes": 752 * GIB, "hugepages_reserved_bytes": 0},
    "root_fs": {"mount": "/", "total_bytes": 3500 * GIB, "used_bytes": 1500 * GIB},
    "data_dir": {"mount": "DATA_DIR", "total_bytes": 3500 * GIB, "used_bytes": 0},
    "workloads": {
        "host_docker": {"running": 0, "cpu_limit_sum": 0, "mem_limit_sum_bytes": 0, "unlimited_cpu": 0, "unlimited_mem": 0},
        "vms": {"count": 0, "vcpus_sum": 0, "mem_sum_bytes": 0, "items": [],
                "sealed_hotel_count": 0, "sealed_hotel_vcpus_sum": 0, "sealed_hotel_mem_sum_bytes": 0},
    },
}
SLOTS = 165

PROLOGUE = r"""#!@BASH@
# Fake host command for the room kit behaviour tests: logs argv, answers canned.
me=${0##*/}
printf '%s\n' "$me $*" >> "$FAKE_LOG"
count() { local f=$FAKE_STATE/count-$1 n; n=$(cat "$f" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$f"; echo "$n"; }
pick() { # pick <n> <list>: the n-th word of the list; the last word repeats
  local n=$1; shift; local -a xs; read -r -a xs <<< "$*"
  [ ${#xs[@]} -gt 0 ] || return 0
  local i=$((n - 1)); [ $i -lt ${#xs[@]} ] || i=$((${#xs[@]} - 1)); printf '%s' "${xs[$i]}"; }
"""

FAKES = {
    "id": r"""case "${1:-}" in -u) echo 0 ;; *) exit 0 ;; esac""",
    "systemctl": r"""
ACTIVE=$FAKE_STATE/active-units; touch "$ACTIVE"
args=(); for a in "$@"; do [[ $a == -* ]] || args+=("$a"); done
cmd=${args[0]:-}; units=("${args[@]:1}")
drop() { grep -vxF -- "$1" "$ACTIVE" > "$ACTIVE.tmp" || true; mv "$ACTIVE.tmp" "$ACTIVE"; }
case "$cmd" in
  is-active) grep -qxF -- "${units[0]:-}" "$ACTIVE" && exit 0; exit 3 ;;
  # show -p ActiveState --value <unit>. FAKE_ACTIVE_STATE: a transient state ("activating") or "fail" (query fails).
  show) [ "${FAKE_ACTIVE_STATE:-}" = fail ] && exit 1
        if [ -n "${FAKE_ACTIVE_STATE:-}" ]; then echo "$FAKE_ACTIVE_STATE"
        elif grep -qxF -- "${args[-1]}" "$ACTIVE"; then echo active; else echo inactive; fi ;;
  restart|start|enable)
    [ "$cmd" = enable ] && [[ " $* " != *" --now "* ]] && exit 0
    for u in "${units[@]}"; do
      if [ "$u" = "${FAKE_RESTART_KILLS:-}" ]; then drop "$u"; else grep -qxF -- "$u" "$ACTIVE" || echo "$u" >> "$ACTIVE"; fi
    done ;;
  disable|stop) for u in "${units[@]}"; do drop "$u"; done ;;
esac
exit 0""",
    "docker": r"""
args=("$@"); [ "${args[0]:-}" = -H ] && args=("${args[@]:2}")
case "${args[0]:-}" in
  ps) n=$(count docker-ps); spec=$(pick "$n" "${FAKE_DOCKER_PS:-0}")
      [ "$spec" = fail ] && exit 1
      i=0; while [ "$i" -lt "$spec" ]; do printf 'room%03d\n' "$i"; i=$((i + 1)); done ;;
  info) [[ " $* " == *" --format "* ]] && echo "${FAKE_DOCKER_RUNTIME:-runsc}" ;;
esac
exit 0""",
    "curl": r"""
out=""; hdr=""; fmt=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift 2 ;; -H) hdr=$2; shift 2 ;; -w) fmt=$2; shift 2 ;;
    -m|--retry) shift 2 ;; -*) shift ;; *) url=$1; shift ;;
  esac
done
if [ -n "$fmt" ]; then # install.sh's final check: 200 only with the hotel's own key
  n=$(count curl-status)
  if [ -n "${FAKE_API_CODES:-}" ]; then code=$(pick "$n" "$FAKE_API_CODES")
  else code=401; case "$hdr" in @*) [ "$(cat "${hdr#@}")" = "Authorization: Bearer ${FAKE_API_KEY:-}" ] && code=200 ;; esac; fi
  # Like real curl: 000 means no connection, which curl also reports as exit 7.
  printf '%s' "$code"; [ "$code" = 000 ] && exit 7; exit 0
fi
case "$url" in
  */v1/sandboxes) # the sealed installer counts live rooms through the hotel API
    [ "${FAKE_SEALED_API:-up}" = up ] || exit 7
    n=${FAKE_SEALED_ROOMS:-0}; printf '{"sandboxes": ['; i=0
    while [ "$i" -lt "$n" ]; do [ "$i" -gt 0 ] && printf ','; printf '{"id": "sbx%d"}' "$i"; i=$((i + 1)); done
    printf ']}\n'; exit 0 ;;
  */room/attestation)
    n=$(count curl-attestation); [ "$n" -gt "${FAKE_ATT_FAILS:-0}" ] || exit 7
    printf '{"binding": {"measurement": "%s"}}\n' "${FAKE_MEASUREMENT:-}" > "$out"; exit 0 ;;
esac
src=$FAKE_WWW/${url##*/} # a pinned download: a directory of files stands in for the internet
[ -f "$src" ] || { echo "curl: (22) The requested URL returned error: 404" >&2; exit 22; }
cp "$src" "$out"
""",
    "sleep": "exit 0",
    "systemd-tmpfiles": "exit 0",
    "df": r"""printf '%s\n%s\n' 1B-blocks "${FAKE_DISK_BYTES:-3758096384000}" """,
    "du": r"""printf '0\t%s\n' "${2:-}" """,
    "ufw": r"""[ "${1:-}" = status ] && echo "Status: inactive"; exit 0""",
    "qemu-system-x86_64": r"""[ "${1:-}" = -object ] && printf '%s\n' "List of user creatable objects:" "  sev-snp-guest" "  sev-guest"; exit 0""",
    "iptables": r"""
t=filter; [ "${1:-}" = -t ] && { t=$2; shift 2; }
case "${1:-}" in
  -S) [ -n "${FAKE_IPTABLES_S_FAIL:-}" ] && exit 4
      chain=${2:-}
      [ "$chain" = INPUT ] && echo "-P INPUT ${FAKE_INPUT_POLICY:-ACCEPT}"
      if [ -z "$chain" ]; then v=FAKE_IPTABLES_TAGGED_$t; [ -n "${!v:-}" ] && printf '%s\n' "${!v}"; fi
      if [ "${FAKE_IPTABLES_RULES:-}" = present ] && [ -n "$chain" ] && [ "$chain" != INPUT ]; then
        for _ in $(seq "${FAKE_IPTABLES_RULE_COUNT:-5}"); do echo "-A $chain -j DROP"; done
      fi
      exit 0 ;;
  # FAKE_IPTABLES_MISSING: chains whose rule a firewall reload took ("OUTPUT").
  -C) case " ${FAKE_IPTABLES_MISSING:-} " in *" ${2:-} "*) exit 1 ;; esac
      [ "${FAKE_IPTABLES_RULES:-}" = present ]; exit ;;
esac
exit 0""",
    "ip6tables": "exit 0",
    # FAKE_HOSTS: "name=ip name=ip", what the resolver answers.
    "getent": r"""for x in ${FAKE_HOSTS:-}; do [ "${x%%=*}" = "${2:-}" ] && echo "${x#*=}  STREAM ${2}"; done; exit 0""",
    "ip": r"""
case "$*" in
  "-o route show") printf '%s\n' "${FAKE_IP_ROUTES:-}" ;;
  "route show "*) for r in ${FAKE_ROUTED:-}; do [ "$r" = "$3" ] && echo "$3 dev other0 scope link"; done ;;
  "link show "*) for l in ${FAKE_LINKS:-}; do [ "$l" = "$3" ] && exit 0; done; exit 1 ;;
  "-o link show type bridge") for l in ${FAKE_BRIDGES:-}; do echo "7: $l: <BROADCAST,MULTICAST,UP> mtu 1500"; done ;;
  # FAKE_IP_ADDRS: "dev=cidr dev=cidr", the host's IPv4 addresses (sealed link clash and running guest).
  "-4 -o addr show") for x in ${FAKE_IP_ADDRS:-}; do echo "3: ${x%%=*}    inet ${x#*=} scope global ${x%%=*}"; done ;;
  "-4 -o addr show dev "*) for x in ${FAKE_IP_ADDRS:-}; do [ "${x%%=*}" = "$6" ] && echo "3: $6    inet ${x#*=} scope global $6"; done ;;
esac
exit 0""",
}
for _name in ("chown", "useradd", "apt-get", "mkfs.xfs", "xfs_info", "xfs_growfs", "losetup", "mountpoint", "nft", "sysctl", "conntrack",
              "dockerd", "mmdebstrap", "zstd", "cpio"):
    FAKES[_name] = "exit 0"

# Wrappers around the real tools: the same bytes go through, two things change.
GREP_WRAPPER = r"""#!@BASH@
# install.sh reads /proc/mounts for the prjquota check; the fake host has its own.
args=(); for a in "$@"; do [ "$a" = /proc/mounts ] && a=$FAKE_STATE/proc-mounts; args+=("$a"); done
exec @REAL@ "${args[@]}"
"""
INSTALL_WRAPPER = r"""#!@BASH@
# install(1) with -o root -g poolroom needs root; the fake host drops the owner.
printf '%s\n' "install $*" >> "$FAKE_LOG"
args=(); while [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2 ;; *) args+=("$1"); shift ;; esac; done
exec @REAL@ "${args[@]}"
"""

# Programs the pinned archives carry; install.sh runs them at the end.
FAKE_UV = r"""#!@BASH@
printf '%s\n' "uv $*" >> "$FAKE_LOG"
case "${1:-}" in
  python) mkdir -p "${UV_PYTHON_INSTALL_DIR:?}/cpython-${*: -1}" ;;
  venv) dest=${*: -1}; mkdir -p "$dest/bin"; printf '#!@BASH@\necho "Python 3.12.0 (fake venv)"\n' > "$dest/bin/python"; chmod 0755 "$dest/bin/python" ;;
esac
exit 0
"""
FAKE_RUNSC = "#!@BASH@\n[ \"${1:-}\" = --version ] && echo 'runsc version release-fake'; exit 0\n"
FAKE_CADDY = "#!@BASH@\n[ \"${1:-}\" = version ] && echo 'v2.fake h1:fake'; exit 0\n"

ASSESS_STUB = """#!/usr/bin/env python3
\"\"\"Stand-in for assess.py: a fixed machine.json (the real one reads /proc and /sys).\"\"\"
import argparse, json, pathlib
ap = argparse.ArgumentParser()
ap.add_argument("--data-dir"); ap.add_argument("--room-socket"); ap.add_argument("--out")
a = ap.parse_args()
m = json.loads(%r)
m["data_dir"]["mount"] = a.data_dir
pathlib.Path(a.out).write_text(json.dumps(m, indent=2) + "\\n")
""" % json.dumps(FAKE_MACHINE)


def _tar_bytes(members: dict[str, bytes], mode: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755
            info.uid = info.gid = 1001  # the builders' uid, as in the real archives
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class FakeHost:
    """A kit copy, a fake PATH, a download directory and an empty root."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.root = tmp_path / "root"
        for sub in ("etc/systemd/system", "run/pool-room"):
            (self.root / sub).mkdir(parents=True)
        self.state = tmp_path / "state"
        self.state.mkdir()
        self.log = self.state / "calls.log"
        self.bin = tmp_path / "bin"
        self.bin.mkdir()
        self.www = tmp_path / "www"
        self.www.mkdir()
        self.kit = tmp_path / "kit"
        shutil.copytree(KIT, self.kit, ignore=shutil.ignore_patterns("dist", "__pycache__", "*.swp", "room.env", "sealed.env"))
        (self.kit / "assess.py").write_text(ASSESS_STUB)
        # The scripts exec each other through their shebang; Ubuntu's /bin/bash is 5, macOS's is 3.2.
        for script in self.kit.rglob("*.sh"):
            text = script.read_text()
            if text.startswith("#!/bin/bash\n"):
                script.write_text(f"#!{BASH}\n" + text[len("#!/bin/bash\n"):])
        self.key_file = tmp_path / "room-api-key"
        self.key_file.write_text(KEY + "\n")
        self.key_file.chmod(0o600)
        self.data_dir = tmp_path / "srv" / "room-a"
        self.data_img = tmp_path / "var" / "room-a-data.img"
        self.data_img.parent.mkdir()
        self._fakes()
        self._downloads()
        self.proc_mounts(prjquota=True)

    def _script(self, name: str, text: str) -> None:
        path = self.bin / name
        path.write_text(text.replace("@BASH@", BASH or "/bin/bash"))
        path.chmod(0o755)

    def _fakes(self) -> None:
        for name, body in FAKES.items():
            self._script(name, PROLOGUE + body.strip() + "\n")
        self._script("grep", GREP_WRAPPER.replace("@REAL@", shutil.which("grep", path=BIN_PATH) or "/usr/bin/grep"))
        self._script("install", INSTALL_WRAPPER.replace("@REAL@", shutil.which("install", path=BIN_PATH) or "/usr/bin/install"))
        (self.bin / "python3").symlink_to(sys.executable)
        (self.bin / "bzip2").symlink_to(shutil.which("bzip2") or "/usr/bin/bzip2")

    def _downloads(self) -> None:
        # Small archives with the same member layout as the pinned ones, served
        # under the pinned URLs' file names; the copied versions.lock pins them.
        lock = (self.kit / "versions.lock").read_text()
        urls = dict(re.findall(r"^(GVISOR_URL|UV_URL|CADDY_URL)=(\S+)$", lock, re.M))
        bash = BASH or "/bin/bash"
        self.archives = {
            "GVISOR": _tar_bytes({"runsc": FAKE_RUNSC.replace("@BASH@", bash).encode()}, "w:bz2"),
            "UV": _tar_bytes({"uv-x86_64-unknown-linux-gnu/uv": FAKE_UV.replace("@BASH@", bash).encode()}, "w:gz"),
            "CADDY": _tar_bytes({"caddy": FAKE_CADDY.replace("@BASH@", bash).encode(), "LICENSE": b"fake"}, "w:gz"),
        }
        sums = {"GVISOR": ("GVISOR_SHA512", hashlib.sha512), "UV": ("UV_SHA256", hashlib.sha256), "CADDY": ("CADDY_SHA512", hashlib.sha512)}
        for name, data in self.archives.items():
            (self.www / urls[name + "_URL"].rsplit("/", 1)[1]).write_bytes(data)
            var, algo = sums[name]
            lock = re.sub(rf"^{var}=.*$", f"{var}={algo(data).hexdigest()}", lock, flags=re.M)
        # The API tarball is a build product (dist/ is not tracked): a stand-in with the same shape.
        tarball = _tar_bytes({"cathedral-test/pyproject.toml": b"[project]\nname='cathedral'\n", "cathedral-test/cathedral/__init__.py": b""}, "w:gz")
        (self.kit / "dist").mkdir()
        (self.kit / "dist" / "cathedral-test.tar.gz").write_bytes(tarball)
        lock = re.sub(r"^CATHEDRAL_TARBALL=.*$", "CATHEDRAL_TARBALL=dist/cathedral-test.tar.gz", lock, flags=re.M)
        lock = re.sub(r"^CATHEDRAL_TARBALL_SHA256=.*$", f"CATHEDRAL_TARBALL_SHA256={hashlib.sha256(tarball).hexdigest()}", lock, flags=re.M)
        (self.kit / "versions.lock").write_text(lock)
        self.urls = urls

    def tamper(self, name: str) -> str:
        """Serve a different archive under a pinned URL; returns the URL."""
        url = self.urls[name + "_URL"]
        (self.www / url.rsplit("/", 1)[1]).write_bytes(self.archives[name] + b"\n")
        return url

    def proc_mounts(self, prjquota: bool) -> None:
        opts = "rw,relatime,attr2,inode64" + (",prjquota" if prjquota else "")
        (self.state / "proc-mounts").write_text(f"/dev/loop7 {self.data_dir} xfs {opts} 0 0\n")

    def room_env(self, **overrides: str) -> Path:
        # The shipped example, with the paths pointed at this host; later lines win.
        values = {
            "ROOM_API_KEY_FILE": str(self.key_file), "ROOM_CUSTOMER": CUSTOMER, "ROOM_DATA_DIR": str(self.data_dir),
            "ROOM_DATA_IMG": str(self.data_img), "ROOM_DATA_SIZE_GB": "1", **overrides,
        }
        path = self.tmp / "room.env"
        path.write_text((KIT / "room.env.example").read_text() + "\n" + "".join(f'{k}="{v}"\n' for k, v in values.items()))
        return path

    def sealed_env(self, **overrides: str) -> Path:
        sealed = self.tmp / "sealed"
        hotel_key = self.tmp / "hotel.key"
        hotel_key.write_text(KEY + "\n")
        values = {"SEALED_DIR": str(sealed), "SEALED_API_KEY_FILE": str(hotel_key), "SEALED_OVMF": str(self.tmp / "OVMF.amdsev.fd"), **overrides}
        path = self.tmp / "sealed.env"
        path.write_text((KIT / "sealed" / "sealed.env.example").read_text() + "\n" + "".join(f'{k}="{v}"\n' for k, v in values.items()))
        return path

    def live_socket(self) -> Path:
        """The room daemon's socket, so the live-room guard runs (a re-run host)."""
        sock_dir = self.root / "run" / "pool-room"
        cwd = os.getcwd()
        server = socket.socket(socket.AF_UNIX)
        try:
            os.chdir(sock_dir)  # AF_UNIX paths are capped near 104 bytes; bind relative
            server.bind("docker.sock")
        finally:
            os.chdir(cwd)
            server.close()
        return sock_dir / "docker.sock"

    def snapshot(self) -> set[Path]:
        return set(self.root.rglob("*"))

    def run(self, script: Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        self.log.write_text("")
        for f in self.state.glob("count-*"):
            f.unlink()
        full_env = {
            "PATH": f"{self.bin}:{BIN_PATH}", "HOME": str(self.tmp), "LC_ALL": "C",
            "ROOM_DESTDIR": str(self.root), "FAKE_LOG": str(self.log), "FAKE_STATE": str(self.state),
            "FAKE_WWW": str(self.www), "FAKE_API_KEY": KEY, **(env or {}),
        }
        trace = [] if (env or {}).get("FAKE_NO_XTRACE") else ["-x"]  # a side-by-side output comparison runs without it
        return subprocess.run([BASH, *trace, str(script), *args], capture_output=True, text=True, check=False, env=full_env, timeout=600)

    def calls(self, prefix: str = "") -> list[str]:
        return [ln for ln in self.log.read_text().splitlines() if ln.startswith(prefix)]

    def install(self, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        return self.run(self.kit / "install.sh", *args, env=env)

    # Paths of the fake root that install.sh writes.
    @property
    def etc(self) -> Path:
        return self.root / "etc" / "pool-room"

    @property
    def opt(self) -> Path:
        return self.root / "opt" / "pool-room"

    @property
    def units(self) -> Path:
        return self.root / "etc" / "systemd" / "system"

    def unit(self, name: str) -> str:
        return (self.units / name).read_text()


@pytest.fixture
def host(tmp_path: Path) -> FakeHost:
    return FakeHost(tmp_path)


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _clean_install(host: FakeHost, **env: str) -> subprocess.CompletedProcess[str]:
    proc = host.install(str(host.room_env()), env=env)
    assert proc.returncode == 0, proc.stdout + proc.stderr[-4000:]
    return proc


# ---------------------------------------------------------------- install.sh: refusals before any write

def test_live_rooms_refuse_the_install_before_any_write(host: FakeHost) -> None:
    host.live_socket()
    before = host.snapshot()
    proc = host.install(str(host.room_env()), env={"FAKE_DOCKER_PS": "2"})
    assert proc.returncode == 1
    assert "2 live room(s)" in proc.stderr and "ROOM_RESTART_WITH_ROOMS=1" in proc.stderr
    # Only the kit's directories exist; no file, no unit, no data image.
    new = host.snapshot() - before
    assert all(p.is_dir() for p in new), sorted(new)
    assert {str(p.relative_to(host.root)) for p in new} == {"etc/pool-room", "opt", "opt/pool-room", "opt/pool-room/cache", "opt/pool-room/bin"}
    assert not host.data_img.exists()
    # The only host commands run were the root check and the room count.
    assert [c.split()[0] for c in host.calls()] == ["id", "docker"]
    assert host.calls("docker") == [f"docker -H unix://{host.root}/run/pool-room/docker.sock ps -q --filter label=cathedral.sandbox.owner"]


def test_a_room_daemon_that_does_not_answer_refuses_with_a_reason(host: FakeHost) -> None:
    host.live_socket()
    proc = host.install(str(host.room_env()), env={"FAKE_DOCKER_PS": "fail"})
    assert proc.returncode == 1
    assert "does not answer" in proc.stderr and "ROOM_RESTART_WITH_ROOMS=1" in proc.stderr
    assert not any(c.startswith("systemctl") for c in host.calls())


def test_the_operator_override_lets_the_install_run_with_live_rooms(host: FakeHost) -> None:
    host.live_socket()
    proc = host.install(str(host.room_env()), env={"FAKE_DOCKER_PS": "2", "ROOM_RESTART_WITH_ROOMS": "1"})
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert "done." in proc.stdout
    assert "ps -q --filter" not in "\n".join(host.calls("docker"))  # the guard did not even count


@pytest.mark.parametrize("key_file", ["missing", "unreadable", "empty-name"])
def test_an_unreadable_key_file_refuses_before_any_write(host: FakeHost, key_file: str) -> None:
    if key_file == "missing":
        host.key_file.unlink()
    elif key_file == "unreadable":
        if os.geteuid() == 0:
            pytest.skip("root reads every file")
        host.key_file.chmod(0)
    env_file = host.room_env(**({"ROOM_API_KEY_FILE": ""} if key_file == "empty-name" else {}))
    before = host.snapshot()
    proc = host.install(str(env_file))
    assert proc.returncode == 1
    assert "ROOM_API_KEY_FILE" in proc.stderr and "must be a readable file" in proc.stderr
    assert host.snapshot() == before
    assert [c.split()[0] for c in host.calls()] == ["id"]


@pytest.mark.parametrize("customer", ["", "a,b", "a:b", "-x", ".x", "a" * 65, "a b"])
def test_a_bad_room_customer_refuses_before_any_write(host: FakeHost, customer: str) -> None:
    # A comma or colon would mint a second key in CATHEDRAL_SANDBOX_KEYS; empty closed the API.
    before = host.snapshot()
    proc = host.install(str(host.room_env(ROOM_CUSTOMER=customer)))
    assert proc.returncode == 1
    assert "ROOM_CUSTOMER must be 1 to 64" in proc.stderr
    assert host.snapshot() == before
    assert [c.split()[0] for c in host.calls()] == ["id"]


# ---------------------------------------------------------------- install.sh: pinned downloads

@pytest.mark.parametrize("archive", ["GVISOR", "UV", "CADDY"])
def test_a_download_with_the_wrong_checksum_is_refused_and_nothing_starts(host: FakeHost, archive: str) -> None:
    url = host.tamper(archive)
    proc = host.install(str(host.room_env()))
    assert proc.returncode == 1
    assert f"checksum mismatch: {url}" in proc.stderr
    cache = host.opt / "cache"
    assert not list(cache.glob("*.part")), "a refused download must not stay in the cache"
    assert not list(cache.glob(f"{archive.lower()}-*"))
    # Nothing that the archive carries is installed, and no unit is loaded or started.
    if archive == "GVISOR":
        assert not list(host.opt.glob("gvisor*"))
    if archive in ("GVISOR", "UV"):
        assert not (host.opt / "bin" / "uv").exists() and not (host.opt / "venv").exists()
    assert not (host.opt / "bin" / "caddy").exists()
    assert not (host.etc / "api.key").exists() and not (host.etc / "secret.env").exists()
    assert not (host.units / "room-a-docker.service").exists() and not (host.units / "room-a.service").exists()
    # Step 0 makes sure containerd runs; no room unit is reloaded, enabled or started.
    assert [c for c in host.calls("systemctl") if "containerd" not in c] == [], host.calls("systemctl")


def test_a_corrupt_pinned_tarball_leaves_the_running_api_source_alone(host: FakeHost) -> None:
    _clean_install(host)
    lock = host.kit / "versions.lock"
    # The pin moves with every hotel API release; read it rather than repeat it.
    pinned = re.search(r"^CATHEDRAL_COMMIT=(\S+)$", lock.read_text(), flags=re.M).group(1)
    assert (host.opt / "src" / "COMMIT").read_text().strip() == pinned
    lock.write_text(re.sub(r"^CATHEDRAL_TARBALL_SHA256=.*$", "CATHEDRAL_TARBALL_SHA256=" + "0" * 64, lock.read_text(), flags=re.M))
    proc = host.install(str(host.room_env()))
    assert proc.returncode != 0
    assert (host.opt / "src" / "COMMIT").read_text().strip() == pinned
    assert (host.opt / "src" / "cathedral" / "__init__.py").exists()
    assert not (host.opt / "src.new").exists()
    assert not any("restart" in c for c in host.calls("systemctl")), host.calls("systemctl")


def test_the_shipped_tarball_matches_the_lock() -> None:
    # dist/ is a build product; where it exists it must be the one the lock pins.
    lock = (KIT / "versions.lock").read_text()
    tarball = KIT / re.search(r"^CATHEDRAL_TARBALL=(.*)$", lock, re.M).group(1)
    if not tarball.exists():
        pytest.skip("no dist tarball in this checkout")
    pinned = re.search(r"^CATHEDRAL_TARBALL_SHA256=(.*)$", lock, re.M).group(1)
    assert hashlib.sha256(tarball.read_bytes()).hexdigest() == pinned


# ---------------------------------------------------------------- install.sh: a clean host

def test_a_clean_host_gets_the_units_the_key_store_and_the_daemon_config(host: FakeHost) -> None:
    proc = _clean_install(host)
    assert KEY not in proc.stderr and KEY not in proc.stdout, "the key reached the trace"
    # The fake API answers 200 only to the installed key in the header file: the
    # final check passing means the key went from ROOM_API_KEY_FILE to reaper.headers.
    assert "API status: 200" in proc.stdout and "done." in proc.stdout
    assert f"size: {SLOTS} slots, quota {SLOTS}:{SLOTS}:{SLOTS * 4}" in proc.stdout

    api = host.unit("room-a.service")
    assert "TimeoutStopSec=600" in api and "KillMode=mixed" in api
    assert "User=poolroom" in api and f"EnvironmentFile={host.etc}/secret.env" in api
    assert re.search(r"^ExecStart=\S+/opt/pool-room/venv/bin/python \S+/opt/pool-room/bin/room_api.py sandbox serve --host 127.0.0.1 --port 18090 --runtime docker$", api, re.M)
    assert re.search(f"^TMPDIR={re.escape(str(host.data_dir))}/work$", (host.etc / "api.env").read_text(), re.M)
    # Pull disk floor (AB#861): the API reads the room data volume from api.env.
    assert re.search(f"^CATHEDRAL_PULL_DATA_DIR={re.escape(str(host.data_dir))}$", (host.etc / "api.env").read_text(), re.M)
    # Image owner table (AB#650): a directory of its own that the API user owns,
    # and the path points into it. The fake host cannot chown: the owner is read
    # from the install(1) call, the mode from the directory itself.
    owners = host.data_dir / "image-owners"
    assert f"CATHEDRAL_IMAGE_OWNERS_PATH={owners}/image-owners.json\n" in (host.etc / "api.env").read_text()
    assert owners.is_dir() and _mode(owners) == 0o700
    assert f"install -d -m 0700 -o poolroom -g poolroom {owners}" in host.calls("install")
    assert re.search(f"^ReadWritePaths={re.escape(str(host.data_dir))}/work {re.escape(str(owners))} /var/lib/pool-room$", api, re.M)
    assert (host.etc / "secret.env").read_text() == f"CATHEDRAL_SANDBOX_KEYS={KEY}:{CUSTOMER}:{SLOTS}\n"
    assert (host.etc / "api.key").read_text() == KEY + "\n"
    assert (host.etc / "reaper.headers").read_text() == f"Authorization: Bearer {KEY}\n"
    assert _mode(host.etc / "api.key") == 0o640 and _mode(host.etc / "secret.env") == 0o600 and _mode(host.etc / "reaper.headers") == 0o600
    assert _mode(host.etc / "room.env") == 0o644 and _mode(host.etc / "Caddyfile") == 0o644

    daemon = json.loads((host.etc / "daemon.json").read_text())
    assert daemon["default-runtime"] == "runsc" and daemon["iptables"] is False and daemon["ip6tables"] is False
    assert daemon["hosts"] == [f"unix://{host.root}/run/pool-room/docker.sock"]
    assert daemon["runtimes"]["runsc"]["runtimeArgs"] == ["--platform=systrap", "--overlay2=none", "--net-raw"]
    # Per-room tunables: 16 runsc variants beside runsc; the default runtime is still runsc.
    assert len(daemon["runtimes"]) == 17
    assert daemon["runtimes"]["runsc-tun-d0-all-n4"] == {
        "path": daemon["runtimes"]["runsc"]["path"],
        "runtimeArgs": ["--platform=systrap", "--net-raw", "--directfs=false", "--overlay2=all:self",
                        "--num-network-channels=4"]}
    assert daemon["data-root"] == f"{host.data_dir}/docker"

    for name in ("room-a-data.service", "room-a-docker.service", "room-a-health.service", "room-a-reaper.service",
                 "room-a-reaper.timer", "room-a-egress.service", "room-a-receipts.service", "room-a-caddy.service"):
        assert (host.units / name).exists(), name
    assert "Before=room-a.service" in host.unit("room-a-egress.service")
    assert "KillMode=process" in host.unit("room-a-docker.service")
    caddy = (host.etc / "Caddyfile").read_text()
    assert "reverse_proxy 127.0.0.1:18092" in caddy and "reverse_proxy 127.0.0.1:18091" in caddy

    # Downloads went through the pinned URLs and were extracted; the state file lists what was added.
    downloads = [c for c in host.calls("curl") if "--retry" in c]
    assert [c.rsplit(" ", 1)[1] for c in downloads] == [host.urls["GVISOR_URL"], host.urls["UV_URL"], host.urls["CADDY_URL"]]
    assert (host.opt / "gvisor" / "runsc").exists() and (host.opt / "bin" / "caddy").exists()
    state = (host.etc / "install-state").read_text().splitlines()
    assert f"file:{host.data_img}" in state and "unit:room-a.service" in state and "unit:room-a-caddy.service" in state
    assert "user:poolroom" not in state  # the fake host already had the user

    # systemd: reload before enable, the API restarted once, the daemon never restarted on a first install
    sysd = host.calls("systemctl")
    assert sysd.index("systemctl daemon-reload") < sysd.index("systemctl enable --now room-a-data.service")
    assert sysd.count("systemctl restart room-a.service room-a-health.service") == 1
    assert "systemctl restart room-a-receipts.service" in sysd and "systemctl restart room-a-caddy.service" in sysd
    assert "systemctl start room-a-reaper.timer room-a-image-gc.timer" in sysd


def test_the_final_check_fails_the_install_when_the_api_never_answers_200(host: FakeHost) -> None:
    proc = host.install(str(host.room_env()), env={"FAKE_API_CODES": "401"})
    assert proc.returncode == 1
    assert "API did not answer 200 on /v1/status with its own key (got 401)" in proc.stderr
    assert "done." not in proc.stdout and "API status" not in proc.stdout
    status = [c for c in host.calls("curl") if "%{http_code}" in c]
    assert len(status) == 60, "the check keeps asking for 60 seconds"
    assert all(f"-H @{host.etc}/reaper.headers http://127.0.0.1:18090/v1/status" in c for c in status)


def test_the_final_check_waits_for_the_api_to_come_up(host: FakeHost) -> None:
    proc = host.install(str(host.room_env()), env={"FAKE_API_CODES": "000 000 200"})
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert len([c for c in host.calls("curl") if "%{http_code}" in c]) == 3


def test_a_data_volume_without_project_quota_is_refused(host: FakeHost) -> None:
    host.proc_mounts(prjquota=False)
    proc = host.install(str(host.room_env()))
    assert proc.returncode == 1
    assert f"prjquota missing on {host.data_dir}" in proc.stderr
    assert not (host.etc / "api.key").exists()
    assert "systemctl enable --now room-a-docker.service" not in host.calls("systemctl")


def test_auto_room_networks_skip_cidrs_other_host_routes_use(host: FakeHost) -> None:
    # 165 rooms do not fit a 100-port bridge: one room network of 1,000 from the
    # pool, past the /22 another device already routes and past this room's own bridge.
    routes = "default via 10.213.4.1 dev eth0\n10.214.0.0/22 dev br-other proto kernel scope link\n10.213.0.0/22 dev pqbr0 proto kernel scope link"
    proc = host.install(str(host.room_env(ROOM_BRIDGE_PORT_CAP="100")), env={"FAKE_IP_ROUTES": routes})
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert f"room networks (auto, {SLOTS} rooms by resources): 10.214.4.0/22" in proc.stdout
    assert 'ROOM_NETS="10.214.4.0/22"' in (host.etc / "room.env").read_text()
    assert (host.etc / "room.env").read_text() == (host.etc / "room.env.applied").read_text()
    api_env = (host.etc / "api.env").read_text()
    assert "CATHEDRAL_ROOM_NETWORKS=1\n" in api_env and "CATHEDRAL_ROOM_NETWORK_SUBNETS=10.214.4.0/22\n" in api_env
    assert "CATHEDRAL_ROOM_NETWORK_BRIDGE_PREFIX=rmnet\n" in api_env and 'CATHEDRAL_ROOM_NETWORK_DNS="1.1.1.1 8.8.8.8"\n' in api_env


# ---------------------------------------------------------------- install.sh: a re-run on an installed hotel (stage H)

def test_a_rerun_downloads_nothing_and_restarts_only_the_api(host: FakeHost) -> None:
    _clean_install(host)
    host.live_socket()
    table = host.data_dir / "image-owners" / "image-owners.json"
    table.write_text("{}\n")
    proc = host.install(str(host.room_env()), env={"FAKE_DOCKER_PS": "0"})
    assert proc.returncode == 0, proc.stderr[-3000:]
    # The image owner table (AB#650) outlives a second run.
    assert table.read_text() == "{}\n" and _mode(table.parent) == 0o700
    assert not [c for c in host.calls("curl") if "--retry" in c], "cached archives with the pinned sums are not fetched again"
    assert "room daemon config changed" not in proc.stdout
    sysd = host.calls("systemctl")
    assert "systemctl restart room-a-docker.service" not in sysd
    assert sysd.count("systemctl restart room-a.service room-a-health.service") == 1
    assert len(_room_counts(host)) == 2  # at the top and right before the API restart


def _room_counts(host: FakeHost) -> list[str]:
    return [c for c in host.calls("docker") if "ps -q --filter label=cathedral.sandbox.owner" in c]


def test_a_changed_bridge_setting_restarts_the_room_daemon_once(host: FakeHost) -> None:
    _clean_install(host)
    host.live_socket()
    proc = host.install(str(host.room_env(ROOM_BRIDGE_CIDR="10.213.8.1/22")), env={"FAKE_DOCKER_PS": "0"})
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert "room daemon config changed" in proc.stdout
    assert host.calls("systemctl").count("systemctl restart room-a-docker.service") == 1
    assert len(_room_counts(host)) == 3  # the daemon restart gets its own count


def test_rooms_that_open_before_a_daemon_restart_stop_it(host: FakeHost) -> None:
    _clean_install(host)
    host.live_socket()
    proc = host.install(str(host.room_env(ROOM_BRIDGE_CIDR="10.213.8.1/22")), env={"FAKE_DOCKER_PS": "0 1"})
    assert proc.returncode == 1 and "1 live room(s)" in proc.stderr
    assert not any("restart" in c for c in host.calls("systemctl")), host.calls("systemctl")
    assert len(_room_counts(host)) == 2


def test_a_refused_daemon_restart_is_done_by_the_next_run(host: FakeHost) -> None:
    # B150: room.env.applied used to be written before the restart guard
    # could refuse, so the next run saw no change and never restarted.
    # A bridge setting changed and a room opened before step 8: the daemon
    # restart is refused. The setting never reached the daemon, so the next
    # run with no rooms must restart it.
    _clean_install(host)
    host.live_socket()
    refused = host.install(str(host.room_env(ROOM_BRIDGE_CIDR="10.213.8.1/22")), env={"FAKE_DOCKER_PS": "0 1"})
    assert refused.returncode == 1 and "systemctl restart room-a-docker.service" not in host.calls("systemctl")
    proc = host.install(str(host.room_env(ROOM_BRIDGE_CIDR="10.213.8.1/22")), env={"FAKE_DOCKER_PS": "0"})
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert "systemctl restart room-a-docker.service" in host.calls("systemctl")


def test_a_first_install_does_not_restart_the_daemon_it_just_started(host: FakeHost) -> None:
    # B151: `enable --now` starts the daemon with the new config; a restart
    # seconds later served nothing and printed "config changed" on every
    # first install, because the no-previous-config guard could never be false.
    proc = host.install(str(host.room_env()))
    assert proc.returncode == 0, proc.stderr[-3000:]
    sysd = host.calls("systemctl")
    assert "systemctl enable --now room-a-docker.service" in sysd, sysd
    assert "systemctl restart room-a-docker.service" not in sysd, sysd
    assert "room daemon config changed" not in proc.stdout + proc.stderr


def test_rooms_that_open_during_the_install_stop_the_api_restart(host: FakeHost) -> None:
    # The guard at the top is minutes old by step 13: the room count is taken
    # again, and a room that opened since stops the restart.
    _clean_install(host)
    host.live_socket()
    proc = host.install(str(host.room_env()), env={"FAKE_DOCKER_PS": "0 1"})
    assert proc.returncode == 1
    assert "1 live room(s)" in proc.stderr
    sysd = host.calls("systemctl")
    assert not any("restart" in c for c in sysd), sysd
    assert "done." not in proc.stdout


# ---------------------------------------------------------------- room-net.sh

def _net_env(host: FakeHost, nets: str = "10.214.0.0/22 10.214.4.0/22") -> Path:
    env = host.tmp / "net.env"
    env.write_text(f'ROOM_ID=room-a\nROOM_BRIDGE=pqbr0\nROOM_BRIDGE_CIDR=10.213.0.1/22\nROOM_NETS="{nets}"\n'
                   f'ROOM_DATA_DIR={host.data_dir}\nROOM_NET_BRIDGE_PREFIX=rmnet\n')
    return env


def test_room_net_up_builds_every_bridge_guard_before_the_chain_is_reachable(host: FakeHost) -> None:
    kv = host.data_dir / "docker" / "network" / "files" / "local-kv.db"
    kv.parent.mkdir(parents=True)
    kv.write_text("stale subnet")
    proc = host.run(host.kit / "lib" / "room-net.sh", "up", str(_net_env(host)))
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert not kv.exists(), "the daemon's stored bridge subnet is dropped so a new CIDR takes effect"
    ipt = host.calls("iptables")
    assert ipt[-1] == "iptables -I FORWARD 1 -j ROOM-ROOM-A -m comment --comment pool-room:room-a", ipt[-1]
    for br, net in (("pqbr0", "10.213.0.0/22"), ("rmnet0", "10.214.0.0/22"), ("rmnet1", "10.214.4.0/22")):
        drops = [c for c in ipt if c.startswith(f"iptables -A ROOM-ROOM-A -i {br} -d ") and c.endswith("-j DROP")]
        assert [c.split()[6] for c in drops] == ["169.254.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"], br
        spoof = ipt.index(f"iptables -A ROOM-ROOM-A -i {br} ! -s {net} -j DROP")
        assert ipt.index(drops[-1]) < spoof < ipt.index(f"iptables -A ROOM-ROOM-A -i {br} ! -o {br} -j ACCEPT")
        assert f"iptables -A ROOM-ROOM-A -o {br} -j DROP" in ipt and f"iptables -A ROOM-ROOM-A -i {br} -j DROP" in ipt
        assert f"iptables -I ROOM-ROOM-A-IN 1 -i {br} -p udp --dport 15353 -j ACCEPT" in ipt
        assert f"iptables -I ROOM-ROOM-A-IN 1 -i {br} -p tcp -m multiport --dports 15353,15080,15443 -j ACCEPT" in ipt
        assert f"iptables -I INPUT 1 -i {br} -j ROOM-ROOM-A-IN -m comment --comment pool-room:room-a" in ipt
        assert f"iptables -t nat -A POSTROUTING -s {net} ! -o {br} -j MASQUERADE -m comment --comment pool-room:room-a" in ipt
        assert f"ip6tables -I FORWARD 1 -i {br} -j DROP -m comment --comment pool-room:room-a" in host.calls("ip6tables")
        assert f"nft add rule bridge pool_room_room_a forward meta ibrname {br} drop" in host.calls("nft")
    assert "ip link add pqbr0 type bridge" in host.calls("ip") and "ip addr add 10.213.0.1/22 dev pqbr0" in host.calls("ip")
    assert "sysctl -q -w net.ipv4.ip_forward=1" in host.calls("sysctl")
    # up runs down first: the old table goes, then the table and chain come before any rule.
    nft = host.calls("nft")
    assert nft[0] == "nft delete table bridge pool_room_room_a"
    assert host.calls("nft add")[:2] == ["nft add table bridge pool_room_room_a",
                                         "nft add chain bridge pool_room_room_a forward { type filter hook forward priority 0; policy accept; }"]


@pytest.mark.parametrize("routed, message", [("10.213.0.0/22", "room CIDR 10.213.0.0/22 already routed"),
                                             ("10.214.4.0/22", "room network 10.214.4.0/22 already routed")])
def test_room_net_up_refuses_a_cidr_another_route_uses(host: FakeHost, routed: str, message: str) -> None:
    proc = host.run(host.kit / "lib" / "room-net.sh", "up", str(_net_env(host)), env={"FAKE_ROUTED": routed})
    assert proc.returncode == 1
    assert message in proc.stderr
    assert "iptables -I FORWARD 1 -j ROOM-ROOM-A -m comment --comment pool-room:room-a" not in host.calls("iptables")


def test_room_net_down_removes_only_tagged_rules_and_room_bridges(host: FakeHost) -> None:
    tagged = ('-A FORWARD -j ROOM-ROOM-A -m comment --comment "pool-room:room-a"\n'
              '-A INPUT -i pqbr0 -j ROOM-ROOM-A-IN -m comment --comment "pool-room:room-a"\n'
              '-A FORWARD -i docker0 -j DOCKER-USER -m comment --comment "someone else"')
    proc = host.run(host.kit / "lib" / "room-net.sh", "down", str(_net_env(host)),
                    env={"FAKE_IPTABLES_TAGGED_filter": tagged, "FAKE_LINKS": "pqbr0", "FAKE_BRIDGES": "rmnet0 rmnet1 br-other"})
    assert proc.returncode == 0, proc.stderr[-3000:]
    ipt = host.calls("iptables")
    assert "iptables -t filter -D FORWARD -j ROOM-ROOM-A -m comment --comment pool-room:room-a" in ipt
    assert "iptables -t filter -D INPUT -i pqbr0 -j ROOM-ROOM-A-IN -m comment --comment pool-room:room-a" in ipt
    assert not any("DOCKER-USER" in c and " -D " in c for c in ipt), "another owner's rule was deleted"
    assert "iptables -F ROOM-ROOM-A" in ipt and "iptables -X ROOM-ROOM-A-IN" in ipt
    assert "nft delete table bridge pool_room_room_a" in host.calls("nft")
    deleted = [c.split()[-1] for c in host.calls("ip link del")]
    assert deleted == ["pqbr0", "rmnet0", "rmnet1"]


# ---------------------------------------------------------------- host-net.sh (sealed host link)

def _run_host_net(host: FakeHost, action: str, sealed: dict[str, str] | None = None,
                  **env: str) -> subprocess.CompletedProcess[str]:
    return host.run(host.kit / "sealed" / "host-net.sh", action, str(host.sealed_env(**(sealed or {}))), env=env)


def test_host_net_up_orders_the_guest_rules_and_down_removes_them(host: FakeHost) -> None:
    proc = _run_host_net(host, "up")
    assert proc.returncode == 0, proc.stderr[-3000:]
    ipt = host.calls("iptables")
    fwd = [c for c in ipt if c.startswith("iptables -A SEALED-SNP0-FWD ")]
    assert [c.split("SEALED-SNP0-FWD ")[1] for c in fwd] == [
        "-i snp0 -d 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,169.254.0.0/16 -j DROP",
        "-i snp0 -s 10.215.0.2 -j ACCEPT", "-i snp0 -j DROP",
        "-o snp0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", "-o snp0 -j DROP"]
    assert ipt.index(fwd[-1]) < ipt.index("iptables -I FORWARD 1 -m comment --comment sealed-hotel:sealed-1 -j SEALED-SNP0-FWD")
    assert "iptables -I INPUT 1 -m comment --comment sealed-hotel:sealed-1 -j SEALED-SNP0-IN" in ipt
    assert "iptables -t nat -A POSTROUTING -s 10.215.0.2/32 ! -o snp0 -m comment --comment sealed-hotel:sealed-1 -j MASQUERADE" in ipt
    assert "ip tuntap add dev snp0 mode tap" in host.calls("ip") and "ip addr replace 10.215.0.1/30 dev snp0" in host.calls("ip")

    proc = _run_host_net(host, "down")
    assert proc.returncode == 0, proc.stderr[-3000:]
    ipt = host.calls("iptables")
    assert "iptables -D FORWARD -m comment --comment sealed-hotel:sealed-1 -j SEALED-SNP0-FWD" in ipt
    assert "iptables -t nat -D POSTROUTING -s 10.215.0.2/32 ! -o snp0 -m comment --comment sealed-hotel:sealed-1 -j MASQUERADE" in ipt
    assert "iptables -X SEALED-SNP0-FWD" in ipt and "iptables -X SEALED-SNP0-IN" in ipt
    assert host.calls("ip link del") == ["ip link del snp0"]


def test_host_net_check_restores_missing_rules_and_leaves_present_ones(host: FakeHost) -> None:
    (host.state / "active-units").write_text("room-sealed-sealed-1.service\n")
    proc = _run_host_net(host, "check", FAKE_IPTABLES_RULES="present")
    assert proc.returncode == 0 and proc.stdout == ""
    assert not [c for c in host.calls("iptables") if " -A " in c or " -I " in c], "present rules were rewritten"
    proc = _run_host_net(host, "check")
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert "host link rules for snp0 were missing; restoring" in proc.stderr
    assert "iptables -I FORWARD 1 -m comment --comment sealed-hotel:sealed-1 -j SEALED-SNP0-FWD" in host.calls("iptables")


def test_host_net_up_uses_the_hotels_own_link(host: FakeHost) -> None:
    # AB#432: a second guest on the host keeps its own /30 from sealed.env.
    proc = _run_host_net(host, "up", {"SEALED_TAP": "snp1", "SEALED_HOST_IP": "10.215.0.5", "SEALED_GUEST_IP": "10.215.0.6"},
                         FAKE_IP_ADDRS="eth0=203.0.113.10/24 snp0=10.215.0.1/30 snp1=10.215.0.5/30 snp2=10.215.0.9/30")
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert "ip addr replace 10.215.0.5/30 dev snp1" in host.calls("ip")
    ipt = host.calls("iptables")
    assert "iptables -A SEALED-SNP1-FWD -i snp1 -s 10.215.0.6 -j ACCEPT" in ipt
    assert "iptables -t nat -A POSTROUTING -s 10.215.0.6/32 ! -o snp1 -m comment --comment sealed-hotel:sealed-1 -j MASQUERADE" in ipt


@pytest.mark.parametrize("action", ["up", "clash"])
@pytest.mark.parametrize("held", ["snp0=10.215.0.1/30", "br9=10.215.0.0/24", "snp0=10.215.0.2/32"])
def test_host_net_refuses_a_link_another_interface_holds(host: FakeHost, action: str, held: str) -> None:
    # The kit default 10.215.0.1/.2 on a second Frankfurt guest would share snp0's /30.
    proc = _run_host_net(host, action, {"SEALED_TAP": "snp1"}, FAKE_IP_ADDRS=f"eth0=203.0.113.10/24 {held}")
    assert proc.returncode == 1
    assert f"{held.split('=')[0]} already holds {held.split('=')[1]}" in proc.stderr
    assert "SEALED_HOST_IP and SEALED_GUEST_IP" in proc.stderr
    assert not host.calls("iptables") and not [c for c in host.calls("ip") if "addr replace" in c or "tuntap" in c]


def test_host_net_refuses_to_move_the_link_of_a_running_guest(host: FakeHost) -> None:
    # c46-sealed-2 runs on 10.231.78.5/.6; a sealed.env naming another pair must not
    # cut the running guest's NAT (the check timer would run "up" with the new pair).
    link = {"SEALED_TAP": "snpc46s1", "SEALED_HOST_IP": "10.231.78.13", "SEALED_GUEST_IP": "10.231.78.14"}
    (host.state / "active-units").write_text("room-sealed-sealed-1.service\n")
    for action in ("clash", "up", "check"):
        proc = _run_host_net(host, action, link, FAKE_IP_ADDRS="snpc46s1=10.231.78.5/30")
        assert proc.returncode == 1, action
        assert "snpc46s1 holds 10.231.78.5/30 but sealed.env names 10.231.78.13/30" in proc.stderr
        assert "retarget any broker tunnel to 10.231.78.14:18090" in proc.stderr
        assert not [c for c in host.calls("iptables") if " -A " in c or " -I " in c or " -F " in c], action
        assert not [c for c in host.calls("ip") if "addr replace" in c], action


def _sibling_unit(host: FakeHost, name: str, env: Path | None = None, **sealed: str) -> None:
    """A guest unit and its -net check unit, as install-sealed.sh writes them."""
    if env is None:
        env = host.tmp / f"{name}.env"
        env.write_text("".join(f"{k}={v}\n" for k, v in {"SEALED_NAME": name, **sealed}.items()))
    units = host.root / "etc" / "systemd" / "system"
    (units / f"room-sealed-{name}.service").write_text(
        f"[Service]\nExecStartPre=/srv/x/host-net.sh up {env}\nExecStart=/srv/x/launch-guest.sh {env}\n")
    (units / f"room-sealed-{name}-net.service").write_text(f"[Service]\nExecStart=/srv/x/host-net.sh check {env}\n")


def test_host_net_does_not_count_the_hotels_own_units_as_siblings(host: FakeHost) -> None:
    # Spec review: room-sealed-<name>-net.service names the hotel's own sealed.env. Matching
    # it would refuse every start of every hotel after install wrote the units.
    link = {"SEALED_TAP": "snp1", "SEALED_HOST_IP": "10.215.0.5", "SEALED_GUEST_IP": "10.215.0.6"}
    env = host.sealed_env(**link)
    _sibling_unit(host, "sealed-1", env=env)
    _sibling_unit(host, "renamed-copy", env=env)  # same sealed.env under another unit name
    for action in ("clash", "up"):
        proc = host.run(host.kit / "sealed" / "host-net.sh", action, str(env),
                        env={"FAKE_IP_ADDRS": "snp0=10.215.0.1/30 snp1=10.215.0.5/30"})
        assert proc.returncode == 0, (action, proc.stderr[-2000:])
    assert "ip addr replace 10.215.0.5/30 dev snp1" in host.calls("ip")


def test_host_net_check_leaves_a_stopped_guests_link_down(host: FakeHost) -> None:
    # The -net timer runs every minute. After "systemctl stop" (a link move) it must not
    # bring the old tap and NAT back, or install refuses the move it was asked to make.
    proc = _run_host_net(host, "check")
    assert proc.returncode == 0 and "restoring" not in proc.stderr
    assert not [c for c in host.calls("iptables") if " -A " in c or " -I " in c or " -D " in c]
    assert not [c for c in host.calls("ip") if "addr replace" in c or "tuntap" in c]


def test_host_net_refuses_the_link_a_stopped_sibling_hotel_is_set_to(host: FakeHost) -> None:
    # A stopped guest has no tap, but its unit still names its pair (the kit default here).
    _sibling_unit(host, "nc-sealed")
    _sibling_unit(host, "nc-sealed-3", SEALED_HOST_IP="10.215.0.9", SEALED_GUEST_IP="10.215.0.10")
    proc = _run_host_net(host, "clash", {"SEALED_TAP": "snp1"})
    assert proc.returncode == 1
    assert "room-sealed-nc-sealed.service is set to 10.215.0.1/30" in proc.stderr
    proc = _run_host_net(host, "clash", {"SEALED_TAP": "snp1", "SEALED_HOST_IP": "10.215.0.5", "SEALED_GUEST_IP": "10.215.0.6"})
    assert proc.returncode == 0, proc.stderr
    # The hotel's own unit is not a sibling.
    _sibling_unit(host, "sealed-1", SEALED_HOST_IP="10.215.0.5", SEALED_GUEST_IP="10.215.0.6")
    proc = _run_host_net(host, "clash", {"SEALED_TAP": "snp1", "SEALED_HOST_IP": "10.215.0.5", "SEALED_GUEST_IP": "10.215.0.6"})
    assert proc.returncode == 0, proc.stderr


def test_host_net_refuses_the_tap_a_stopped_sibling_hotel_is_set_to(host: FakeHost) -> None:
    # AB#432 link_clash: a stopped sibling unit with the same SEALED_TAP and another /30 used to pass,
    # so this hotel's "up" would readdress the sibling's tap and its "down" would delete it.
    _sibling_unit(host, "nc-sealed-3", SEALED_TAP="snp1", SEALED_HOST_IP="10.215.0.9", SEALED_GUEST_IP="10.215.0.10")
    link = {"SEALED_TAP": "snp1", "SEALED_HOST_IP": "10.215.0.5", "SEALED_GUEST_IP": "10.215.0.6"}
    # "check" on a stopped guest leaves its link down and never reaches the clash check.
    for action in ("clash", "up"):
        proc = _run_host_net(host, action, link)
        assert proc.returncode == 1, action
        assert "room-sealed-nc-sealed-3.service is set to tap snp1, the same SEALED_TAP" in proc.stderr
        assert not [c for c in host.calls("iptables") if " -A " in c or " -I " in c], action
        assert not [c for c in host.calls("ip") if "addr replace" in c or "tuntap" in c], action
    # Another tap and another /30: no clash.
    proc = _run_host_net(host, "clash", {**link, "SEALED_TAP": "snp2"})
    assert proc.returncode == 0, proc.stderr
    # A sibling that names no tap is compared by its /30 only, as before.
    _sibling_unit(host, "old-sibling", SEALED_HOST_IP="10.215.0.13", SEALED_GUEST_IP="10.215.0.14")
    proc = _run_host_net(host, "clash", {**link, "SEALED_TAP": "snp2"})
    assert proc.returncode == 0, proc.stderr


@pytest.mark.parametrize("link", [{"SEALED_HOST_IP": "10.215.0.4", "SEALED_GUEST_IP": "10.215.0.5"},
                                  {"SEALED_HOST_IP": "10.215.0.5"}, {"SEALED_GUEST_IP": "10.215.0.6"}])
def test_host_net_down_still_removes_the_tap_with_a_bad_link(host: FakeHost, link: dict[str, str]) -> None:
    proc = _run_host_net(host, "down", link)
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert host.calls("ip link del") == ["ip link del snp0"]
    if len(link) == 1:
        return
    proc = _run_host_net(host, "up", {"SEALED_HOST_IP": "10.215.0.4", "SEALED_GUEST_IP": "10.215.0.5"})
    assert proc.returncode == 1 and "one /30" in proc.stderr


def test_host_net_clash_passes_for_a_free_link(host: FakeHost) -> None:
    proc = _run_host_net(host, "clash", {"SEALED_TAP": "snp1", "SEALED_HOST_IP": "10.215.0.5", "SEALED_GUEST_IP": "10.215.0.6"},
                         FAKE_IP_ADDRS="snp0=10.215.0.1/30 snp1=10.215.0.5/30 snp2=10.215.0.9/30")
    assert proc.returncode == 0, proc.stderr
    assert not host.calls("iptables")


# ---------------------------------------------------------------- install-sealed.sh

def test_sealed_install_on_a_host_without_snp_refuses_at_the_first_check(host: FakeHost) -> None:
    # install.sh --sealed hands off to the sealed installer, which must stop at
    # its hardware check before it makes any directory.
    sealed_env = host.sealed_env()
    before = host.snapshot()
    proc = host.install("--sealed", str(sealed_env))
    assert proc.returncode == 1
    assert "SEV-SNP is not enabled in kvm_amd" in proc.stderr
    assert host.snapshot() == before and not (host.tmp / "sealed").exists()


def _sealed_step5(host: FakeHost, measurement: str, expected: str = "ab" * 48, prev: bool = True,
                  sealed: dict[str, str] | None = None, **env: str):
    """Run step 5 of install-sealed.sh (restart guard, attestation, measurement) verbatim.

    Steps 1 to 4 need /dev/sev (a builtin test on a device path), the guest
    build and sev-snp-measure; the slice sets the three values they produce.
    """
    text = (host.kit / "sealed" / "install-sealed.sh").read_text()
    head = text[:text.index("# ---------------------------------------------------------------- 1. assess")]
    tail = text[text.index("# ---------------------------------------------------------------- 5. start and check"):]
    script = host.kit / "sealed" / "step5-slice.sh"
    script.write_text(head + 'PREV_IMG=${SLICE_PREV_IMG}\nIMG=${SLICE_IMG}\nEXPECTED=${SLICE_EXPECTED}\n' + tail)
    sealed_env = host.sealed_env(**(sealed or {}))
    sealed = host.tmp / "sealed"
    shutil.rmtree(sealed, ignore_errors=True)
    images = sealed / "images"
    (images / "20260101T000000Z").mkdir(parents=True)
    (images / "20260102T000000Z").mkdir()
    (images / "current").symlink_to("20260102T000000Z")
    (sealed / "run").mkdir()
    prev_img = str(images / "20260101T000000Z") if prev else ""
    proc = host.run(script, str(sealed_env), env={
        "SLICE_PREV_IMG": prev_img, "SLICE_IMG": str(images / "20260102T000000Z"), "SLICE_EXPECTED": expected,
        "FAKE_MEASUREMENT": measurement, **env})
    return proc, images


def test_sealed_restart_with_live_rooms_is_refused_unless_overridden(host: FakeHost) -> None:
    (host.state / "active-units").write_text("room-sealed-sealed-1.service\n")
    proc, images = _sealed_step5(host, "ab" * 48, FAKE_SEALED_ROOMS="3")
    assert proc.returncode == 1
    assert "3 live room(s)" in proc.stderr and "SEALED_RESTART_WITH_ROOMS=1" in proc.stderr
    assert "systemctl restart room-sealed-sealed-1.service" not in host.calls("systemctl")
    assert os.readlink(images / "current") == "20260102T000000Z"
    assert KEY not in proc.stdout  # the key goes into the header of one curl call only
    (host.state / "active-units").write_text("room-sealed-sealed-1.service\n")
    proc, images = _sealed_step5(host, "ab" * 48, FAKE_SEALED_ROOMS="3", SEALED_RESTART_WITH_ROOMS="1")
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert "systemctl restart room-sealed-sealed-1.service" in host.calls("systemctl")
    assert "measurement matches the build" in proc.stdout and "done." in proc.stdout
    assert (host.tmp / "sealed" / "run" / "attestation.json").exists()
    assert list((images / "20260102T000000Z").glob("attestation-*.json"))


def test_sealed_locked_hotel_refuses_restart_with_rooms_override(host: FakeHost) -> None:
    # A locked hotel never honours SEALED_RESTART_WITH_ROOMS; the wrapper must be asked.
    lock_dir = host.root / "etc" / "cathedral"
    lock_dir.mkdir(parents=True, exist_ok=True)
    (lock_dir / "restart-lock-sealed-1.env").write_text("BROKER_URL=http://127.0.0.1:9\nGUARD_KEY_FILE=/dev/null\n")
    (host.state / "active-units").write_text("room-sealed-sealed-1.service\n")
    proc, _ = _sealed_step5(host, "ab" * 48, FAKE_SEALED_ROOMS="3", SEALED_RESTART_WITH_ROOMS="1")
    assert proc.returncode == 1
    assert "SEALED_RESTART_WITH_ROOMS is refused on a locked hotel" in proc.stderr
    assert "systemctl restart room-sealed-sealed-1.service" not in host.calls("systemctl")


def test_sealed_install_checks_the_link_before_the_build() -> None:
    text = (KIT / "sealed" / "install-sealed.sh").read_text()
    assert text.index('"$KIT/sealed/host-net.sh" clash "$ENV_FILE"') < text.index('"$KIT/sealed/build-guest.sh" "$ENV_FILE"')


def test_sealed_hotel_api_that_does_not_answer_refuses_the_restart(host: FakeHost) -> None:
    (host.state / "active-units").write_text("room-sealed-sealed-1.service\n")
    proc, _ = _sealed_step5(host, "ab" * 48, FAKE_SEALED_API="down")
    assert proc.returncode == 1
    assert "did not answer, so live rooms cannot be counted" in proc.stderr
    assert not host.calls("systemctl restart")


def test_sealed_first_start_asks_no_api_and_restarts(host: FakeHost) -> None:
    proc, _ = _sealed_step5(host, "ab" * 48, prev=False, FAKE_ATT_FAILS="2")
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert not [c for c in host.calls("curl") if "/v1/sandboxes" in c], "no guest runs yet: nothing to count"
    assert len([c for c in host.calls("curl") if "/room/attestation" in c]) == 3, "the attestation is polled until the guest answers"


def test_sealed_measurement_mismatch_disables_the_unit_and_restores_the_previous_image(host: FakeHost) -> None:
    proc, images = _sealed_step5(host, "cd" * 48)
    assert proc.returncode == 1
    assert "MEASUREMENT DIFFERS: report " + "cd" * 48 + ", build " + "ab" * 48 in proc.stdout
    sysd = host.calls("systemctl")
    assert sysd.index("systemctl restart room-sealed-sealed-1.service") < sysd.index("systemctl disable --now room-sealed-sealed-1.service")
    assert os.readlink(images / "current") == str(images / "20260101T000000Z")
    assert "done." not in proc.stdout
    assert list((images / "20260102T000000Z").glob("attestation-*.json")), "the differing report is kept with the build"


def test_sealed_guest_that_stops_fails_the_install_at_once(host: FakeHost) -> None:
    proc, _ = _sealed_step5(host, "ab" * 48, FAKE_ATT_FAILS="999", FAKE_RESTART_KILLS="room-sealed-sealed-1.service")
    assert proc.returncode == 1
    assert "guest stopped" in proc.stderr
    assert len([c for c in host.calls("curl") if "/room/attestation" in c]) == 1


# ---------------------------------------------------------------- miner hotel (SEALED_MINER=1, AB#57)

MINER_SIGNER = "y1i6isO+r0ERjm182z2I25hTk1cmAKtbr57TmEm2mEo="
MINER = {"SEALED_MINER": "1", "SEALED_HOTEL_KEY_INSTALL_SIGNERS": MINER_SIGNER}


def test_host_net_miner_forwards_one_public_port_to_the_guest_https_port(host: FakeHost) -> None:
    proc = _run_host_net(host, "up", MINER)
    assert proc.returncode == 0, proc.stderr[-3000:]
    ipt = host.calls("iptables")
    fwd = [c.split("SEALED-SNP0-FWD ")[1] for c in ipt if c.startswith("iptables -A SEALED-SNP0-FWD ")]
    assert fwd == [
        "-i snp0 -s 10.215.0.2 -p tcp --sport 18443 -m conntrack --ctstate ESTABLISHED -j ACCEPT",
        "-i snp0 -d 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,169.254.0.0/16 -j DROP",
        "-i snp0 -s 10.215.0.2 -j ACCEPT", "-i snp0 -j DROP",
        "-o snp0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
        "-o snp0 -d 10.215.0.2 -p tcp --dport 18443 -m conntrack --ctstate NEW -j ACCEPT",
        "-o snp0 -j DROP"]
    dnat = ("iptables -t nat -A PREROUTING -p tcp --dport 9443 -m addrtype --dst-type LOCAL -m comment "
            "--comment sealed-hotel:sealed-1 -j DNAT --to-destination 10.215.0.2:18443")
    assert dnat in ipt
    # The fake lists 5 rules per chain: enough for a config hotel, too few for a miner hotel (7).
    (host.state / "active-units").write_text("room-sealed-sealed-1.service\n")
    proc = _run_host_net(host, "check", MINER, FAKE_IPTABLES_RULES="present")
    assert proc.returncode == 0 and "were missing; restoring" in proc.stderr
    assert any(c.startswith("iptables -t nat -C PREROUTING -p tcp --dport 9443") for c in host.calls("iptables"))
    proc = _run_host_net(host, "down", MINER)
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert dnat.replace(" -A ", " -D ") in host.calls("iptables")


def _dnat(op: str, chain: str) -> str:
    return (f"iptables -t nat {op} {chain} -p tcp --dport 9443 -m addrtype --dst-type LOCAL -m comment "
            "--comment sealed-hotel:sealed-1 -j DNAT --to-destination 10.215.0.2:18443")


# What `iptables -t nat -S` prints for the miner forwards "up" made (AB#423 check counts them).
MINER_TAGGED = "\n".join(
    f'-A {chain} -p tcp -m tcp --dport 9443 -m addrtype --dst-type LOCAL -m comment '
    f'--comment "sealed-hotel:sealed-1" -j DNAT --to-destination 10.215.0.2:18443' for chain in ("PREROUTING", "OUTPUT"))


def test_host_net_miner_reaches_its_public_port_from_this_host_too(host: FakeHost) -> None:
    # AB#822 R2: the broker on the hotel's own host. PREROUTING never sees packets
    # the host sends itself, so the same DNAT sits in nat OUTPUT, on every path.
    proc = _run_host_net(host, "up", MINER)
    assert proc.returncode == 0, proc.stderr[-3000:]
    nat = [c for c in host.calls("iptables -t nat ") if "DNAT" in c]
    assert nat == [_dnat("-C", "PREROUTING"), _dnat("-A", "PREROUTING"), _dnat("-C", "OUTPUT"), _dnat("-A", "OUTPUT")]

    # Check: both rules present (and the 7 FWD rules) leaves everything alone.
    (host.state / "active-units").write_text("room-sealed-sealed-1.service\n")
    proc = _run_host_net(host, "check", MINER, FAKE_IPTABLES_RULES="present", FAKE_IPTABLES_RULE_COUNT="7",
                         FAKE_IPTABLES_TAGGED_nat=MINER_TAGGED)
    assert proc.returncode == 0 and "restoring" not in proc.stderr, proc.stderr[-3000:]
    ipt = host.calls("iptables")
    assert _dnat("-C", "PREROUTING") in ipt and _dnat("-C", "OUTPUT") in ipt
    assert not [c for c in ipt if " -A " in c or " -I " in c], "present rules were rewritten"

    # Check: a reload that took only the OUTPUT rule restores it.
    proc = _run_host_net(host, "check", MINER, FAKE_IPTABLES_RULES="present", FAKE_IPTABLES_RULE_COUNT="7",
                         FAKE_IPTABLES_MISSING="OUTPUT")
    assert proc.returncode == 0 and "were missing; restoring" in proc.stderr, proc.stderr[-3000:]
    ipt = host.calls("iptables")
    assert _dnat("-A", "OUTPUT") in ipt and _dnat("-A", "PREROUTING") not in ipt

    proc = _run_host_net(host, "down", MINER)
    assert proc.returncode == 0, proc.stderr[-3000:]
    nat = [c for c in host.calls("iptables -t nat ") if "DNAT" in c]
    assert nat == [_dnat("-D", "PREROUTING"), _dnat("-D", "OUTPUT")]


@pytest.mark.parametrize("action", ["up", "check", "down"])
def test_host_net_config_hotel_adds_no_forward(host: FakeHost, action: str) -> None:
    (host.state / "active-units").write_text("room-sealed-sealed-1.service\n")
    proc = _run_host_net(host, action, {"SEALED_MINER": "0"})
    assert proc.returncode == 0, proc.stderr[-3000:]
    ipt = host.calls("iptables")
    assert ipt, action
    assert not [c for c in ipt if "PREROUTING" in c or "OUTPUT" in c or "DNAT" in c or "18443" in c], action



# ---------------------------------------------------------------- Preview URL ingress (SEALED_GUEST_INGRESS=1, AB#423)

INGRESS = {"SEALED_GUEST_INGRESS": "1"}
INGRESS_DNAT = ("iptables -t nat -A PREROUTING -p tcp --dport 443 -m addrtype --dst-type LOCAL -m comment "
                "--comment sealed-hotel:sealed-1 -j DNAT --to-destination 10.215.0.2:8443")


def test_host_net_ingress_forwards_443_to_the_guest_ingress_port(host: FakeHost) -> None:
    proc = _run_host_net(host, "up", INGRESS)
    assert proc.returncode == 0, proc.stderr[-3000:]
    ipt = host.calls("iptables")
    fwd = [c.split("SEALED-SNP0-FWD ")[1] for c in ipt if c.startswith("iptables -A SEALED-SNP0-FWD ")]
    assert fwd == [
        "-i snp0 -s 10.215.0.2 -p tcp --sport 8443 -m conntrack --ctstate ESTABLISHED -j ACCEPT",
        "-i snp0 -d 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,169.254.0.0/16 -j DROP",
        "-i snp0 -s 10.215.0.2 -j ACCEPT", "-i snp0 -j DROP",
        "-o snp0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
        "-o snp0 -d 10.215.0.2 -p tcp --dport 8443 -m conntrack --ctstate NEW -j ACCEPT",
        "-o snp0 -j DROP"]
    assert INGRESS_DNAT in ipt
    assert not [c for c in ipt if "9443" in c or "18443" in c], "ingress alone adds no miner port"
    (host.state / "active-units").write_text("room-sealed-sealed-1.service\n")
    proc = _run_host_net(host, "check", INGRESS, FAKE_IPTABLES_RULES="present")
    assert proc.returncode == 0 and "were missing; restoring" in proc.stderr  # the fake lists 5 rules, ingress needs 7
    assert any(c.startswith("iptables -t nat -C PREROUTING -p tcp --dport 443 ") for c in host.calls("iptables"))
    proc = _run_host_net(host, "down", INGRESS)
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert INGRESS_DNAT.replace(" -A ", " -D ") in host.calls("iptables")


def test_host_net_ingress_lets_the_guest_reach_a_broker_on_this_host_only_on_its_address_and_port(host: FakeHost) -> None:
    # AB#422: nc-sealed-2 shares Frankfurt with the broker; live.cathedral.computer resolves to this host,
    # and the guest's DNS-01 PUT was dropped by the IN chain, so no certificate was ever ordered.
    # Only the broker's own address opens; the host's other addresses (bridge, tailscale) stay shut.
    addrs = {"FAKE_IP_ADDRS": "eth0=203.0.113.7/24 docker0=172.17.0.1/16 tailscale0=100.101.0.9/32"}
    for sealed, port in ((INGRESS, "443"), ({**INGRESS, "SEALED_INGRESS_BROKER_URL": "https://broker.example:8443"}, "8443")):
        url = sealed.get("SEALED_INGRESS_BROKER_URL", "https://live.example")
        name = url.split("//")[1].split(":")[0]
        proc = _run_host_net(host, "up", {**sealed, "SEALED_INGRESS_BROKER_URL": url},
                             FAKE_HOSTS=f"{name}=203.0.113.7 other.example=198.51.100.1", **addrs)
        assert proc.returncode == 0, proc.stderr[-3000:]
        inn = [c.split("SEALED-SNP0-IN ")[1] for c in host.calls("iptables") if c.startswith("iptables -A SEALED-SNP0-IN ")]
        assert inn[-3:] == [
            "-i snp0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
            f"-i snp0 -s 10.215.0.2 -d 203.0.113.7 -p tcp --dport {port} -m conntrack --ctstate NEW -j ACCEPT",
            "-i snp0 -j DROP"], inn


def test_host_net_ingress_with_the_broker_elsewhere_keeps_the_guest_off_this_host(host: FakeHost) -> None:
    proc = _run_host_net(host, "up", {**INGRESS, "SEALED_INGRESS_BROKER_URL": "https://live.example"},
                         FAKE_HOSTS="live.example=198.51.100.1", FAKE_IP_ADDRS="eth0=203.0.113.7/24")
    assert proc.returncode == 0, proc.stderr[-3000:]
    inn = [c.split("SEALED-SNP0-IN ")[1] for c in host.calls("iptables") if c.startswith("iptables -A SEALED-SNP0-IN ")]
    assert inn[-2:] == ["-i snp0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", "-i snp0 -j DROP"], inn
    assert not any("--dport 443 -m conntrack --ctstate NEW" in c for c in inn)


def test_host_net_without_ingress_keeps_the_guest_off_this_host(host: FakeHost) -> None:
    proc = _run_host_net(host, "up", {})
    assert proc.returncode == 0, proc.stderr[-3000:]
    inn = [c.split("SEALED-SNP0-IN ")[1] for c in host.calls("iptables") if c.startswith("iptables -A SEALED-SNP0-IN ")]
    assert inn == ["-i snp0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", "-i snp0 -j DROP"]


def test_host_net_miner_with_ingress_keeps_both_ways_in(host: FakeHost) -> None:
    proc = _run_host_net(host, "up", {**MINER, **INGRESS})
    assert proc.returncode == 0, proc.stderr[-3000:]
    ipt = host.calls("iptables")
    fwd = [c.split("SEALED-SNP0-FWD ")[1] for c in ipt if c.startswith("iptables -A SEALED-SNP0-FWD ")]
    assert len(fwd) == 9
    assert fwd.index("-i snp0 -s 10.215.0.2 -p tcp --sport 8443 -m conntrack --ctstate ESTABLISHED -j ACCEPT") < fwd.index(
        "-i snp0 -d 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,169.254.0.0/16 -j DROP")
    assert fwd[-1] == "-o snp0 -j DROP"
    assert INGRESS_DNAT in ipt and any("--dport 9443" in c and "PREROUTING" in c for c in ipt)


# What `iptables -t nat -S` prints for the ingress forward an earlier `up` made.
STALE_INGRESS = ('-A PREROUTING -p tcp -m tcp --dport 443 -m addrtype --dst-type LOCAL -m comment '
                 '--comment "sealed-hotel:sealed-1" -j DNAT --to-destination 10.215.0.2:8443')
STALE_INGRESS_DELETE = ("iptables -t nat -D PREROUTING -p tcp -m tcp --dport 443 -m addrtype --dst-type LOCAL "
                        "-m comment --comment sealed-hotel:sealed-1 -j DNAT --to-destination 10.215.0.2:8443")
OTHER_DNAT = '-A PREROUTING -p tcp -m tcp --dport 80 -m comment --comment "someone else" -j DNAT --to-destination 10.0.0.9:80'


def test_host_net_down_removes_the_ingress_forward_after_the_flag_is_turned_off(host: FakeHost) -> None:
    proc = _run_host_net(host, "up", INGRESS)
    assert proc.returncode == 0 and INGRESS_DNAT in host.calls("iptables")
    # sealed.env edited to ingress off, then down: the forward made by up must still go.
    proc = _run_host_net(host, "down", None, FAKE_IPTABLES_TAGGED_nat=STALE_INGRESS + "\n" + OTHER_DNAT)
    assert proc.returncode == 0, proc.stderr[-3000:]
    ipt = host.calls("iptables")
    assert STALE_INGRESS_DELETE in ipt
    assert not [c for c in ipt if "someone else" in c and " -D " in c], "another owner's rule was deleted"


def test_host_net_check_and_up_drop_a_forward_the_config_no_longer_wants(host: FakeHost) -> None:
    # Ingress off now, but the old 443 forward is still on the host: check must not call that healthy.
    (host.state / "active-units").write_text("room-sealed-sealed-1.service\n")
    proc = _run_host_net(host, "check", None, FAKE_IPTABLES_RULES="present", FAKE_IPTABLES_TAGGED_nat=STALE_INGRESS)
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert "were missing; restoring" in proc.stderr
    assert STALE_INGRESS_DELETE in host.calls("iptables")
    assert not [c for c in host.calls("iptables") if " -A PREROUTING" in c]


def test_host_net_check_removes_a_stopped_guests_leftover_forward(host: FakeHost) -> None:
    proc = _run_host_net(host, "check", None, FAKE_IPTABLES_TAGGED_nat=STALE_INGRESS)
    assert proc.returncode == 0 and "restoring" not in proc.stderr
    assert STALE_INGRESS_DELETE in host.calls("iptables")
    assert not [c for c in host.calls("iptables") if " -A " in c or " -I " in c]


def test_host_net_check_fails_when_a_stopped_guests_forwards_cannot_be_listed(host: FakeHost) -> None:
    # Stopped guest, and the cleanup of its public forwards keeps failing: the timer must see a failure.
    proc = _run_host_net(host, "check", None, FAKE_IPTABLES_S_FAIL="1")
    assert proc.returncode == 1, proc.stderr[-3000:]
    assert "is stopped but its public port forwards" in proc.stderr
    assert not [c for c in host.calls("iptables") if " -A " in c or " -I " in c]


def test_host_net_up_refuses_to_forward_when_it_cannot_list_other_hotels_forwards(host: FakeHost) -> None:
    proc = _run_host_net(host, "up", INGRESS, FAKE_IPTABLES_S_FAIL="1")
    assert proc.returncode == 1 and "could not list the nat rules" in proc.stderr, proc.stderr[-3000:]
    assert not [c for c in host.calls("iptables") if " -A " in c or " -I " in c]


def test_host_net_up_waits_for_the_host_wide_forward_lock(host: FakeHost) -> None:
    # Two hotel units starting together: the clash check and the add run under one host-wide lock.
    lock_dir = host.root / "run" / "lock"
    lock_dir.mkdir(parents=True, exist_ok=True)
    with open(lock_dir / "sealed-hotel-dnat.lock", "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        proc = _run_host_net(host, "up", INGRESS, SEALED_DNAT_LOCK_WAIT="1")
        assert proc.returncode == 1 and "sealed-hotel-dnat.lock" in proc.stderr, proc.stderr[-3000:]
        assert not [c for c in host.calls("iptables") if " -A " in c or " -I " in c]
        # A hotel without a public forward does not wait on it.
        proc = _run_host_net(host, "up", {"SEALED_MINER": "0"}, SEALED_DNAT_LOCK_WAIT="1")
        assert proc.returncode == 0, proc.stderr[-3000:]
    proc = _run_host_net(host, "up", INGRESS, SEALED_DNAT_LOCK_WAIT="1")
    assert proc.returncode == 0 and INGRESS_DNAT in host.calls("iptables"), proc.stderr[-3000:]


@pytest.mark.parametrize("state", ["activating", "deactivating", "reloading", "fail"])
def test_host_net_check_leaves_the_forwards_alone_while_the_unit_is_not_settled(host: FakeHost, state: str) -> None:
    # Activating: the unit's own "up" is adding the forwards; deactivating: "down" removes them;
    # an unanswered query proves nothing. None of these is a stopped guest.
    proc = _run_host_net(host, "check", None, FAKE_ACTIVE_STATE=state, FAKE_IPTABLES_TAGGED_nat=STALE_INGRESS)
    assert proc.returncode == 0, proc.stderr[-3000:]
    ipt = host.calls("iptables")
    assert not [c for c in ipt if " -D " in c or " -A " in c or " -I " in c], (state, ipt)


@pytest.mark.parametrize("state", ["inactive", "failed"])
def test_host_net_check_purges_a_stopped_guests_forwards_under_the_forward_lock(host: FakeHost, state: str) -> None:
    lock_dir = host.root / "run" / "lock"
    lock_dir.mkdir(parents=True, exist_ok=True)
    with open(lock_dir / "sealed-hotel-dnat.lock", "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)  # an "up" holds it: the purge waits, and gives up rather than race
        proc = _run_host_net(host, "check", None, FAKE_ACTIVE_STATE=state, FAKE_IPTABLES_TAGGED_nat=STALE_INGRESS,
                             SEALED_DNAT_LOCK_WAIT="1")
        assert proc.returncode == 1 and "sealed-hotel-dnat.lock" in proc.stderr, proc.stderr[-3000:]
        assert STALE_INGRESS_DELETE not in host.calls("iptables")
    proc = _run_host_net(host, "check", None, FAKE_ACTIVE_STATE=state, FAKE_IPTABLES_TAGGED_nat=STALE_INGRESS,
                         SEALED_DNAT_LOCK_WAIT="1")
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert STALE_INGRESS_DELETE in host.calls("iptables")


def test_host_net_down_fails_loudly_when_it_cannot_list_the_forwards(host: FakeHost) -> None:
    proc = _run_host_net(host, "down", INGRESS, FAKE_IPTABLES_S_FAIL="1")
    assert proc.returncode == 1 and "could not list or delete the public port forwards" in proc.stderr
    assert host.calls("ip link del") == ["ip link del snp0"], "the rest of down still ran"


def test_host_net_refuses_a_public_port_another_hotel_forwards(host: FakeHost) -> None:
    other = STALE_INGRESS.replace("sealed-hotel:sealed-1", "sealed-hotel:other").replace("10.215.0.2", "10.215.0.6")
    proc = _run_host_net(host, "up", INGRESS, FAKE_IPTABLES_TAGGED_nat=other)
    assert proc.returncode == 1 and "already forwards public port 443" in proc.stderr
    assert not [c for c in host.calls("iptables") if " -A " in c or " -I " in c]
    proc = _run_host_net(host, "clash", INGRESS, FAKE_IPTABLES_TAGGED_nat=other)
    assert proc.returncode == 1
    # Another port, or our own earlier rule, is not a clash.
    proc = _run_host_net(host, "up", {**INGRESS, "SEALED_INGRESS_PUBLIC_PORT": "8444"}, FAKE_IPTABLES_TAGGED_nat=other)
    assert proc.returncode == 0, proc.stderr[-3000:]
    proc = _run_host_net(host, "up", INGRESS, FAKE_IPTABLES_TAGGED_nat=STALE_INGRESS)
    assert proc.returncode == 0, proc.stderr[-3000:]


def test_host_net_up_replaces_a_forward_whose_public_port_was_edited(host: FakeHost) -> None:
    proc = _run_host_net(host, "up", {**INGRESS, "SEALED_INGRESS_PUBLIC_PORT": "8444"}, FAKE_IPTABLES_TAGGED_nat=STALE_INGRESS)
    assert proc.returncode == 0, proc.stderr[-3000:]
    ipt = host.calls("iptables")
    added = INGRESS_DNAT.replace("--dport 443", "--dport 8444")
    assert STALE_INGRESS_DELETE in ipt and added in ipt
    assert ipt.index(STALE_INGRESS_DELETE) < ipt.index(added)


def test_host_net_ingress_refuses_clashing_ports_but_down_still_runs(host: FakeHost) -> None:
    for bad in ({"SEALED_INGRESS_TLS_PORT": "18090"}, {"SEALED_INGRESS_TLS_PORT": "70000"},
                {"SEALED_INGRESS_PUBLIC_PORT": "0"}, {**MINER, "SEALED_INGRESS_PUBLIC_PORT": "9443"},
                {**MINER, "SEALED_INGRESS_TLS_PORT": "18443"}):
        proc = _run_host_net(host, "up", {**INGRESS, **bad})
        assert proc.returncode == 1 and "SEALED_INGRESS_TLS_PORT" in proc.stderr, bad
    assert not [c for c in host.calls("iptables") if " -A " in c or " -I " in c]
    proc = _run_host_net(host, "down", {**INGRESS, "SEALED_INGRESS_TLS_PORT": "18090"})
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert host.calls("ip link del") == ["ip link del snp0"]

def test_sealed_miner_restart_never_sends_a_key_and_needs_the_override(host: FakeHost) -> None:
    (host.state / "active-units").write_text("room-sealed-sealed-1.service\n")
    proc, _ = _sealed_step5(host, "ab" * 48, sealed=MINER)
    assert proc.returncode == 1
    assert "miner hotel: the host holds no hotel key" in proc.stderr and "SEALED_RESTART_WITH_ROOMS=1" in proc.stderr
    assert not host.calls("curl") and "systemctl restart room-sealed-sealed-1.service" not in host.calls("systemctl")
    (host.state / "active-units").write_text("room-sealed-sealed-1.service\n")
    proc, _ = _sealed_step5(host, "ab" * 48, sealed=MINER, SEALED_RESTART_WITH_ROOMS="1")
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert "done. miner hotel: HTTPS https://10.215.0.2:18443 (public port 9443)" in proc.stdout
    assert not [c for c in host.calls("curl") if "Authorization" in c or "/v1/" in c]


def test_install_miner_mode_gives_the_receipts_front_its_tls_listen_and_signers(host: FakeHost) -> None:
    proc = host.install(str(host.room_env(ROOM_MINER="1", ROOM_RECEIPTS_LISTEN="10.215.0.2:18090",
                                          ROOM_RECEIPTS_TLS_LISTEN="10.215.0.2:18443",
                                          ROOM_HOTEL_KEY_INSTALL_SIGNERS=MINER_SIGNER)))
    assert proc.returncode == 0, proc.stdout + proc.stderr[-4000:]
    unit = host.unit("room-a-receipts.service")
    assert "Environment=ROOM_MINER=1 ROOM_RECEIPTS_TLS_LISTEN=10.215.0.2:18443\n" in unit
    assert f'Environment="ROOM_HOTEL_KEY_INSTALL_SIGNERS={MINER_SIGNER}"\n' in unit
    assert unit.index("ROOM_MINER=1") < unit.index("ExecStart=")


def test_install_config_hotel_receipts_unit_is_unchanged(host: FakeHost) -> None:
    _clean_install(host)
    unit = host.unit("room-a-receipts.service")
    assert "ROOM_MINER" not in unit and "ROOM_HOTEL_KEY_INSTALL_SIGNERS" not in unit
    env_line, exec_line = unit.splitlines()[5:7]
    assert env_line.startswith("Environment=ROOM_RECEIPTS_LISTEN=") and exec_line.startswith("ExecStart=")
    # Sealed secrets off (the default): no secrets setting anywhere (AB#417).
    assert "ROOM_SEALED_SECRETS" not in unit
    assert "CATHEDRAL_SEALED_SECRETS_DIR" not in (host.etc / "api.env").read_text()
    assert not (host.root / "etc" / "tmpfiles.d" / "pool-room-secrets.conf").exists()
    assert not host.calls("systemd-tmpfiles")


def test_install_sealed_secrets_wires_the_front_the_api_and_the_tmpfs_root(host: FakeHost) -> None:
    proc = host.install(str(host.room_env(ROOM_SEALED_SECRETS="1")))
    assert proc.returncode == 0, proc.stdout + proc.stderr[-4000:]
    unit = host.unit("room-a-receipts.service")
    assert "Environment=ROOM_SEALED_SECRETS=1 ROOM_SEALED_SECRETS_DIR=/run/room-secrets\n" in unit
    assert unit.index("ROOM_SEALED_SECRETS=1") < unit.index("ExecStart=")
    assert "CATHEDRAL_SEALED_SECRETS_DIR=/run/room-secrets\n" in (host.etc / "api.env").read_text()
    conf = host.root / "etc" / "tmpfiles.d" / "pool-room-secrets.conf"
    # Root and the API's user only; /run is tmpfs, so the values never touch the scratch disk.
    assert conf.read_text() == "d /run/room-secrets 0700 poolroom poolroom -\n"
    assert host.calls("systemd-tmpfiles") == [f"systemd-tmpfiles --create {conf}"]
    assert 'ROOM_SEALED_SECRETS="1"' in (host.etc / "room.env").read_text()


def test_install_in_room_attest_wires_dedicated_hotels(host: FakeHost) -> None:
    proc = host.install(str(host.room_env(CATHEDRAL_HOTEL_TENANCY="dedicated", ROOM_IN_ROOM_ATTEST="1")))
    assert proc.returncode == 0, proc.stdout + proc.stderr[-4000:]
    unit = host.unit("room-a-receipts.service")
    assert "Environment=ROOM_IN_ROOM_ATTEST=1 ROOM_ROOM_ATTEST_DIR=/run/room-attest\n" in unit
    assert unit.index("ROOM_IN_ROOM_ATTEST=1") < unit.index("ExecStart=")
    assert "CATHEDRAL_ROOM_ATTEST_DIR=/run/room-attest\n" in (host.etc / "api.env").read_text()
    conf = host.root / "etc" / "tmpfiles.d" / "pool-room-attest.conf"
    assert conf.read_text() == "d /run/room-attest 0700 poolroom poolroom -\n"
    assert host.calls("systemd-tmpfiles") == [f"systemd-tmpfiles --create {conf}"]
    assert 'ROOM_IN_ROOM_ATTEST="1"' in (host.etc / "room.env").read_text()


def test_install_in_room_attest_is_ignored_off_dedicated(host: FakeHost) -> None:
    proc = host.install(str(host.room_env(ROOM_IN_ROOM_ATTEST="1")))
    assert proc.returncode == 0, proc.stdout + proc.stderr[-4000:]
    assert "ATTEST" not in host.unit("room-a-receipts.service")
    assert "ATTEST" not in (host.etc / "api.env").read_text()
    assert not (host.root / "etc" / "tmpfiles.d" / "pool-room-attest.conf").exists()
    assert not host.calls("systemd-tmpfiles")


def test_install_in_room_attest_off_by_default_even_when_dedicated(host: FakeHost) -> None:
    proc = host.install(str(host.room_env(CATHEDRAL_HOTEL_TENANCY="dedicated")))
    assert proc.returncode == 0, proc.stdout + proc.stderr[-4000:]
    assert "ATTEST" not in host.unit("room-a-receipts.service")
    assert "ATTEST" not in (host.etc / "api.env").read_text()
    assert not (host.root / "etc" / "tmpfiles.d" / "pool-room-attest.conf").exists()


def test_install_sealed_exec_wires_the_front_only(host: FakeHost) -> None:
    default = host.install(str(host.room_env()))
    assert default.returncode == 0, default.stdout + default.stderr[-4000:]
    assert "ROOM_SEALED_EXEC" not in host.unit("room-a-receipts.service")
    assert 'ROOM_SEALED_EXEC="0"' in (host.etc / "room.env").read_text()
    proc = host.install(str(host.room_env(ROOM_SEALED_EXEC="1")))
    assert proc.returncode == 0, proc.stdout + proc.stderr[-4000:]
    unit = host.unit("room-a-receipts.service")
    assert "Environment=ROOM_SEALED_EXEC=1\n" in unit
    assert unit.index("ROOM_SEALED_EXEC=1") < unit.index("ExecStart=")
    # The front is the only part that changes: no API setting and no secrets directory.
    assert "SEALED" not in (host.etc / "api.env").read_text()
    assert "ROOM_SEALED_SECRETS=1" not in unit
    assert 'ROOM_SEALED_EXEC="1"' in (host.etc / "room.env").read_text()


def test_install_guest_ingress_wires_the_front_only(host: FakeHost) -> None:
    default = host.install(str(host.room_env()))
    assert default.returncode == 0, default.stdout + default.stderr[-4000:]
    assert "ROOM_GUEST_INGRESS" not in host.unit("room-a-receipts.service")
    assert 'ROOM_GUEST_INGRESS="0"' in (host.etc / "room.env").read_text()
    proc = host.install(str(host.room_env(ROOM_GUEST_INGRESS="1")))
    assert proc.returncode == 0, proc.stdout + proc.stderr[-4000:]
    unit = host.unit("room-a-receipts.service")
    assert "Environment=ROOM_GUEST_INGRESS=1\n" in unit
    assert unit.index("ROOM_GUEST_INGRESS=1") < unit.index("ExecStart=")
    # Only the front changes (AB#422): no API setting, no other sealed flag.
    assert "INGRESS" not in (host.etc / "api.env").read_text()
    assert "ROOM_SEALED_EXEC=1" not in unit and "ROOM_SEALED_SECRETS=1" not in unit
    assert 'ROOM_GUEST_INGRESS="1"' in (host.etc / "room.env").read_text()
    assert "ROOM_INGRESS_ZONE" not in unit  # the key only: nothing serves without a zone


def test_install_guest_ingress_with_a_zone_passes_the_serving_settings(host: FakeHost) -> None:
    proc = host.install(str(host.room_env(ROOM_GUEST_INGRESS="1", ROOM_INGRESS_ZONE="hotels.example.com",
                                          ROOM_INGRESS_BROKER_URL="https://broker.example",
                                          ROOM_INGRESS_TLS_LISTEN="10.215.0.2:8443")))
    assert proc.returncode == 0, proc.stdout + proc.stderr[-4000:]
    unit = host.unit("room-a-receipts.service")
    assert ("Environment=ROOM_INGRESS_ZONE=hotels.example.com ROOM_INGRESS_BROKER_URL=https://broker.example "
            "ROOM_INGRESS_TLS_LISTEN=10.215.0.2:8443 ROOM_INGRESS_PUBLIC_PORT=443\n") in unit
    assert "ROOM_ACME_DIRECTORY=https://acme-v02.api.letsencrypt.org/directory ROOM_ACME_DNS_WAIT=20" in unit
    assert unit.index("ROOM_INGRESS_ZONE=") < unit.index("ExecStart=")
    assert "INGRESS" not in (host.etc / "api.env").read_text()


@pytest.mark.parametrize("overrides,message", [
    ({"ROOM_MINER": "1", "ROOM_RECEIPTS_TLS_LISTEN": "10.215.0.2:18443"}, "ROOM_HOTEL_KEY_INSTALL_SIGNERS"),
    ({"ROOM_MINER": "1", "ROOM_HOTEL_KEY_INSTALL_SIGNERS": MINER_SIGNER}, "ROOM_RECEIPTS_TLS_LISTEN"),
    ({"ROOM_MINER": "1", "ROOM_RECEIPTS": "0", "ROOM_RECEIPTS_TLS_LISTEN": "x:1",
      "ROOM_HOTEL_KEY_INSTALL_SIGNERS": MINER_SIGNER}, "needs ROOM_RECEIPTS=1"),
    ({"ROOM_MINER": "yes"}, "ROOM_MINER must be 0 or 1"),
])
def test_install_refuses_an_incomplete_miner_config(host: FakeHost, overrides: dict, message: str) -> None:
    before = host.snapshot()
    proc = host.install(str(host.room_env(**overrides)))
    assert proc.returncode == 1 and message in proc.stderr
    # Refused with the other config checks, before any host command or write.
    assert not host.calls("systemctl") and not host.calls("apt-get")
    assert all(p.is_dir() for p in host.snapshot() - before)


# guest-boot.sh step 2 runs inside the guest; the slice runs it against files in a temporary root.
def _guest_boot_key_step(host: FakeHost, miner: bool, fw_cfg_key: str | None) -> tuple[subprocess.CompletedProcess[str], Path]:
    text = (host.kit / "sealed" / "guest-boot.sh").read_text()
    step = text[text.index("KEY=/sys/firmware/qemu_fw_cfg"):text.index('log "installing the room kit"')]
    root = host.tmp / "guest"
    (root / "fw").mkdir(parents=True, exist_ok=True)
    (root / "opt").mkdir(exist_ok=True)
    fw = root / "fw" / "raw"
    if fw_cfg_key is not None:
        fw.write_text(fw_cfg_key)
    (root / "opt" / "room.env").write_text("ROOM_ID=room-sealed\n" + ("ROOM_MINER=1\n" if miner else ""))
    step = (step.replace("/sys/firmware/qemu_fw_cfg/by_name/opt/cathedral/room-api-key/raw", str(fw))
            .replace("/opt/room-kit/room.env", str(root / "opt" / "room.env"))
            .replace("/run/room-api-key", str(root / "room-api-key")))
    script = root / "step.sh"
    script.write_text('set -euo pipefail\nlog() { echo "[sealed-hotel] $*"; }\n' + step)
    proc = subprocess.run([BASH, str(script)], capture_output=True, text=True, check=False, timeout=60,
                          env={"PATH": BIN_PATH, "LC_ALL": "C"})
    return proc, root / "room-api-key"


def test_guest_boot_config_hotel_takes_the_fw_cfg_key(host: FakeHost) -> None:
    proc, key = _guest_boot_key_step(host, miner=False, fw_cfg_key=KEY)
    assert proc.returncode == 0, proc.stderr
    assert key.read_text() == KEY and _mode(key) == 0o600


def test_guest_boot_miner_hotel_ignores_a_fw_cfg_key_and_makes_its_own(host: FakeHost) -> None:
    proc, key = _guest_boot_key_step(host, miner=True, fw_cfg_key=KEY)
    assert proc.returncode == 0, proc.stderr
    internal = key.read_text()
    assert internal != KEY and KEY not in internal and re.fullmatch(r"[A-Za-z0-9_-]{43}", internal)
    assert "a hotel key in fw_cfg is ignored" in proc.stdout and _mode(key) == 0o600
    proc, key = _guest_boot_key_step(host, miner=True, fw_cfg_key=None)  # no fw_cfg entry: no wait, own key
    assert proc.returncode == 0 and re.fullmatch(r"[A-Za-z0-9_-]{43}", key.read_text()) and key.read_text() != internal


# build-guest.sh section 3 (guest configuration): the guard rules and room.env that go into the measured initrd.
CONFIG_GUARD = """table inet sealed_guard {
  chain input {
    type filter hook input priority -10; policy accept;
    iifname "uplink" ct state established,related accept
    iifname "uplink" ip saddr @SEALED_HOST_IP@ tcp dport 18090 accept
    @RULES@
    iifname "uplink" drop
  }
  chain forward {
    type filter hook forward priority -10; policy accept;
    iifname "uplink" ct state established,related accept
    iifname "uplink" drop
  }
}
"""


def _guest_config(host: FakeHost, debug: bool, **sealed: str) -> tuple[subprocess.CompletedProcess[str], Path]:
    text = (host.kit / "sealed" / "build-guest.sh").read_text()
    top = text[text.index('log() { echo "[sealed-build] $*"; }'):text.index("B=$SEALED_DIR/build")]
    guard = text[text.index("DEBUG=0; [ -n"):text.index('cat > "$R/etc/systemd/system/sealed-guard.service"')]
    env = text[text.index('cat > "$R/opt/room-kit/room.env" <<EOF'):text.index("# Units: no logins")]
    root = host.tmp / ("guest-" + "-".join(f"{k}{v}" for k, v in sorted(sealed.items()))[:40] + str(debug))
    (root / "opt" / "room-kit").mkdir(parents=True)
    (root / "etc").mkdir()
    script = root / "slice.sh"
    script.write_text("set -euo pipefail\n" + top + guard + env)
    values = {"R": str(root), "SEALED_HOST_IP": "10.215.0.1", "SEALED_GUEST_IP": "10.215.0.2", "SEALED_NAME": "sealed-1",
              "SEALED_DNS": "1.1.1.1", "SEALED_ROOM_MAX_SLOTS": "1000", "SEALED_ROOM_NETS": "10.214.0.0/22",
              "SEALED_DEBUG_SSH_PUBKEY": "ssh-ed25519 AAAA debug" if debug else "", **sealed}
    proc = subprocess.run([BASH, str(script)], capture_output=True, text=True, check=False, timeout=60,
                          env={"PATH": f"{host.bin}:{BIN_PATH}", "LC_ALL": "C", **values})
    return proc, root


@pytest.mark.parametrize("debug", [False, True])
def test_build_config_hotel_guard_and_room_env_have_no_miner_lines(host: FakeHost, debug: bool) -> None:
    proc, root = _guest_config(host, debug)
    assert proc.returncode == 0, proc.stderr
    ssh = 'iifname "uplink" ip saddr @SEALED_HOST_IP@ tcp dport 22 accept' if debug else ""
    assert (root / "etc" / "sealed-guard.nft").read_text() == CONFIG_GUARD.replace("@RULES@", ssh)
    env = (root / "opt" / "room-kit" / "room.env").read_text()
    assert "ROOM_MINER" not in env and "ROOM_HOTEL_NAME" not in env.replace("# ROOM_HOTEL_NAME is not set here", "")


@pytest.mark.parametrize("debug", [False, True])
def test_build_miner_hotel_opens_its_https_port_and_pins_the_signers(host: FakeHost, debug: bool) -> None:
    proc, root = _guest_config(host, debug, SEALED_MINER="1", SEALED_HOTEL_KEY_INSTALL_SIGNERS=f" {MINER_SIGNER}  ")
    assert proc.returncode == 0, proc.stderr
    rules = 'iifname "uplink" tcp dport 18443 accept'
    if debug:
        rules = 'iifname "uplink" ip saddr @SEALED_HOST_IP@ tcp dport 22 accept\n    ' + rules
    assert (root / "etc" / "sealed-guard.nft").read_text() == CONFIG_GUARD.replace("@RULES@", rules)
    env = (root / "opt" / "room-kit" / "room.env").read_text()
    assert env.endswith(f'ROOM_MINER=1\nROOM_RECEIPTS_TLS_LISTEN=${{SEALED_LINK_GUEST_IP:?}}:18443\n'
                        f'ROOM_HOTEL_KEY_INSTALL_SIGNERS="{MINER_SIGNER}"\n')


@pytest.mark.parametrize("sealed,message", [
    ({"SEALED_MINER": "1"}, "needs SEALED_HOTEL_KEY_INSTALL_SIGNERS"),
    ({"SEALED_MINER": "1", "SEALED_HOTEL_KEY_INSTALL_SIGNERS": "not-a-key"}, "needs SEALED_HOTEL_KEY_INSTALL_SIGNERS"),
    ({"SEALED_MINER": "1", "SEALED_HOTEL_KEY_INSTALL_SIGNERS": MINER_SIGNER, "SEALED_MINER_TLS_PORT": "18090"},
     "SEALED_MINER_TLS_PORT"),
    ({"SEALED_MINER": "yes"}, "SEALED_MINER must be 0 or 1"),
])
def test_build_refuses_an_incomplete_miner_config(host: FakeHost, sealed: dict, message: str) -> None:
    proc, root = _guest_config(host, False, **sealed)
    assert proc.returncode == 1 and message in proc.stderr
    assert not (root / "etc" / "sealed-guard.nft").exists()


# ---------------------------------------------------------------- install.sh: image store size and cleanup (AB#819)

def test_a_rerun_with_a_larger_size_grows_the_image_store_in_place(host: FakeHost) -> None:
    with open(host.data_img, "wb") as f:
        f.truncate(1 * GIB)
    proc = host.install(str(host.room_env(ROOM_DATA_SIZE_GB="3")))
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert host.data_img.stat().st_size == 3 * GIB
    assert "grown from 1 to 3 GiB" in proc.stdout
    assert not any(c.startswith("mkfs.xfs") for c in host.calls())  # kept, never formatted again
    assert f"xfs_growfs {host.data_dir}" in host.calls("xfs_growfs")


def test_a_smaller_size_never_shrinks_the_image_store(host: FakeHost) -> None:
    with open(host.data_img, "wb") as f:
        f.truncate(3 * GIB)
    proc = host.install(str(host.room_env(ROOM_DATA_SIZE_GB="1")))
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert host.data_img.stat().st_size == 3 * GIB
    assert "xfs cannot shrink" in proc.stderr


def test_growth_the_host_disk_cannot_hold_is_refused(host: FakeHost) -> None:
    with open(host.data_img, "wb") as f:
        f.truncate(1 * GIB)
    proc = host.install(str(host.room_env(ROOM_DATA_SIZE_GB="300")), env={"FAKE_DISK_BYTES": str(100 * GIB)})
    assert proc.returncode == 1
    assert "only 100 GiB is free" in proc.stderr
    assert host.data_img.stat().st_size == 1 * GIB


def test_the_image_cleanup_timer_runs_on_the_room_socket(host: FakeHost) -> None:
    _clean_install(host)
    svc = host.unit("room-a-image-gc.service")
    assert f"--sock {host.root}/run/pool-room/docker.sock" in svc and f"--data-dir {host.data_dir}" in svc
    assert "--keep alpine:3.20" in svc and "--high-pct 85 --low-pct 70 --min-idle-minutes 60" in svc
    assert "User=poolroom" in svc and "--off" not in svc
    assert "OnUnitActiveSec=300" in host.unit("room-a-image-gc.timer")
    assert (host.opt / "bin" / "room_image_gc.py").exists()
    sysd = host.calls("systemctl")
    assert any("room-a-image-gc.timer" in c and c.startswith("systemctl enable") for c in sysd)
    assert "systemctl start room-a-reaper.timer room-a-image-gc.timer" in sysd
    state = (host.etc / "install-state").read_text().splitlines()
    assert "unit:room-a-image-gc.timer" in state and "unit:room-a-image-gc.service" in state


def test_image_cleanup_off_keeps_the_timer_and_does_nothing(host: FakeHost) -> None:
    proc = host.install(str(host.room_env(ROOM_IMAGE_GC="0")))
    assert proc.returncode == 0, proc.stderr[-3000:]
    exec_start = [ln for ln in host.unit("room-a-image-gc.service").splitlines() if ln.startswith("ExecStart=")]
    assert len(exec_start) == 1 and exec_start[0].endswith(" --off")


@pytest.mark.parametrize("tun", ["0", "1"])
def test_measured_dedicated_settings_reach_api_and_owner_front(host: FakeHost, tun: str) -> None:
    from test_ab938_measured_tun_config import measured_config
    measured = measured_config(SEALED_HOTEL_TENANCY="dedicated", SEALED_ROOM_ALLOW_TUN=tun)
    assert measured.returncode == 0, measured.stderr
    path = host.room_env()
    path.write_text(path.read_text() + "\n" + measured.stdout + "\n")
    proc = host.install(str(path))
    assert proc.returncode == 0, proc.stdout + proc.stderr[-4000:]
    api_env = (host.etc / "api.env").read_text()
    assert "CATHEDRAL_HOTEL_TENANCY=dedicated\n" in api_env
    assert f"ROOM_ALLOW_TUN={tun}\n" in api_env
    assert f"Environment=CATHEDRAL_HOTEL_TENANCY=dedicated ROOM_ALLOW_TUN={tun}\n" in host.unit("room-a-receipts.service")
    resolved = (host.etc / "room.env").read_text()
    assert 'CATHEDRAL_HOTEL_TENANCY="dedicated"\n' in resolved
    assert f'ROOM_ALLOW_TUN="{tun}"\n' in resolved


def test_measured_open_owner_gate_reaches_only_the_receipts_front(host: FakeHost) -> None:
    from test_ab938_measured_tun_config import measured_config
    measured = measured_config(SEALED_HOTEL_TENANCY="dedicated", SEALED_ROOM_ALLOW_TUN="1", SEALED_OWNER_GATE="open")
    assert measured.returncode == 0, measured.stderr
    path = host.room_env()
    path.write_text(path.read_text() + "\n" + measured.stdout + "\n")
    proc = host.install(str(path))
    assert proc.returncode == 0, proc.stdout + proc.stderr[-4000:]
    unit = host.unit("room-a-receipts.service")
    assert "Environment=CATHEDRAL_HOTEL_TENANCY=dedicated ROOM_ALLOW_TUN=1\nEnvironment=CATHEDRAL_OWNER_GATE=open\n" in unit
    assert "CATHEDRAL_OWNER_GATE" not in (host.etc / "api.env").read_text()


def test_default_install_does_not_enable_tun(host: FakeHost) -> None:
    _clean_install(host)
    for text in ((host.etc / "api.env").read_text(), host.unit("room-a-receipts.service")):
        assert "CATHEDRAL_HOTEL_TENANCY=" not in text
        assert "ROOM_ALLOW_TUN=" not in text
        assert "CATHEDRAL_OWNER_GATE=" not in text


@pytest.mark.parametrize("values", [
    {"ROOM_ALLOW_TUN": "1"},
    {"CATHEDRAL_HOTEL_TENANCY": "dedicated", "ROOM_RECEIPTS": "0"},
    {"CATHEDRAL_HOTEL_TENANCY": "dedicated", "ROOM_ALLOW_TUN": "yes"},
    {"CATHEDRAL_HOTEL_TENANCY": "wrong"},
    {"CATHEDRAL_OWNER_GATE": "open"},
    {"CATHEDRAL_HOTEL_TENANCY": "dedicated", "CATHEDRAL_OWNER_GATE": "Open"},
])
def test_invalid_dedicated_config_stops_before_service_changes(host: FakeHost, values) -> None:
    proc = host.install(str(host.room_env(**values)))
    assert proc.returncode != 0
    assert not host.calls("systemctl")
