"""SEC-06 / W3-C: reproducible sealed hotel builds with no download at boot.

SEALED_REPRO_BUILD=1 (build-guest.sh) bakes the pinned room kit downloads, the Python
runtime and the locked wheels into /opt/pool-room in the measured initrd and writes
ROOM_OFFLINE_INSTALL=1 into the measured room.env; install.sh then runs at boot with no
curl and uv offline. Default 0 leaves the build and install.sh as before.

These tests run without root or network:
- install.sh against the fake host of test_room_kit_installer_behaviour.py, with a curl
  that logs every call: offline, no download is ever asked for;
- the settings block of build-guest.sh with each bad and good setting;
- repro_relocate.py, pack_initrd's thread count and verify-reproducible.sh --compare;
- static checks that tie build-guest.sh's baked file names to install.sh's cache names.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_room_kit_installer_behaviour import BASH, FakeHost  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / "room-kit"
BUILD = KIT / "sealed" / "build-guest.sh"
INSTALL = KIT / "install.sh"
PACK = KIT / "sealed" / "pack-initrd.sh"
RELOCATE = KIT / "sealed" / "repro_relocate.py"
VERIFY = KIT / "sealed" / "verify-reproducible.sh"
needs_bash = pytest.mark.skipif(BASH is None, reason="needs bash 4+")
needs_installer = pytest.mark.skipif(BASH is None or shutil.which("bzip2") is None, reason="needs bash 4+ and bzip2")
needs_zstd = pytest.mark.skipif(not all(shutil.which(t) for t in ("zstd", "cpio")), reason="needs zstd and cpio")


def _block(text: str, start: str, end: str) -> str:
    i = text.index(start)
    return text[i:text.index(end, i)]


# ---------------------------------------------------------------- install.sh: offline at boot

def _cache_names(host: FakeHost) -> dict[str, str]:
    lock = dict(re.findall(r"^([A-Z_]+)=(\S*)$", (host.kit / "versions.lock").read_text(), re.M))
    return {
        "GVISOR": f"gvisor-{lock['GVISOR_RELEASE']}.tar.bz2",
        "UV": f"uv-{lock['UV_VERSION']}.tar.gz",
        "CADDY": f"caddy-{lock['CADDY_VERSION']}.tar.gz",
    }


def _bake(host: FakeHost, wheels: bool = True) -> None:
    """What build-guest.sh SEALED_REPRO_BUILD=1 leaves in /opt/pool-room: the pinned files under
    install.sh's cache names, and the wheel directory."""
    cache = host.opt / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    for name, file_name in _cache_names(host).items():
        (cache / file_name).write_bytes(host.archives[name])
    if wheels:
        (host.opt / "wheels").mkdir(parents=True, exist_ok=True)


def _downloads(host: FakeHost) -> list[str]:
    """curl calls that are not the installer's own local health checks."""
    return [c for c in host.calls("curl") if "127.0.0.1" not in c]


@needs_installer
def test_offline_install_with_a_baked_image_calls_no_curl_and_runs_uv_offline(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    _bake(host)
    proc = host.install(str(host.room_env(ROOM_OFFLINE_INSTALL="1")))
    assert proc.returncode == 0, proc.stdout + proc.stderr[-4000:]
    assert _downloads(host) == [], "an offline install must not download anything"
    pip = [c for c in host.calls("uv") if c.startswith("uv pip install")]
    assert len(pip) == 1
    assert f"--offline --no-index --find-links {host.opt}/wheels" in pip[0] and "--require-hashes" in pip[0]
    # uv's own switches, set before it runs (bash -x trace).
    assert "UV_OFFLINE=1" in proc.stderr and "UV_PYTHON_DOWNLOADS=never" in proc.stderr
    assert (host.opt / "gvisor" / "runsc").exists() and (host.opt / "bin" / "caddy").exists()


@needs_installer
def test_offline_install_with_a_missing_file_stops_without_curl(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    proc = host.install(str(host.room_env(ROOM_OFFLINE_INSTALL="1")))
    assert proc.returncode != 0
    assert "ROOM_OFFLINE_INSTALL=1" in proc.stderr and "SEALED_REPRO_BUILD=1" in proc.stderr
    assert host.calls("curl") == []


@needs_installer
def test_offline_install_with_a_wrong_baked_file_stops_without_curl(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    _bake(host)
    (host.opt / "cache" / _cache_names(host)["CADDY"]).write_bytes(b"not the pinned archive")
    proc = host.install(str(host.room_env(ROOM_OFFLINE_INSTALL="1")))
    assert proc.returncode != 0 and "not the pinned file" in proc.stderr
    assert host.calls("curl") == []


@needs_installer
def test_offline_install_without_baked_wheels_stops_before_uv_pip(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    _bake(host, wheels=False)
    proc = host.install(str(host.room_env(ROOM_OFFLINE_INSTALL="1")))
    assert proc.returncode != 0 and "no baked wheels" in proc.stderr
    assert not [c for c in host.calls("uv") if c.startswith("uv pip")]
    assert _downloads(host) == []


@needs_installer
def test_offline_install_refuses_a_bad_value_before_any_write(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    proc = host.install(str(host.room_env(ROOM_OFFLINE_INSTALL="yes")))
    assert proc.returncode != 0 and "ROOM_OFFLINE_INSTALL must be 0 or 1" in proc.stderr
    assert host.calls("curl") == [] and host.calls("uv") == [] and host.calls("apt-get") == []
    assert list(host.units.iterdir()) == [], "no unit is written"


@needs_installer
def test_default_install_still_downloads_and_runs_uv_online(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    proc = host.install(str(host.room_env()))
    assert proc.returncode == 0, proc.stderr[-4000:]
    assert len([c for c in host.calls("curl") if "--retry" in c]) == 3  # gVisor, uv, Caddy as before
    pip = [c for c in host.calls("uv") if c.startswith("uv pip install")]
    assert pip and "--offline" not in pip[0] and "--no-index" not in pip[0]
    assert "UV_OFFLINE=1" not in proc.stderr


def test_the_sealed_boot_scripts_fetch_nothing_themselves() -> None:
    # The guest's boot path is guest-boot.sh, then install.sh; the boot scripts download nothing.
    for name in ("guest-boot.sh", "guest-link.sh", "sealed-data.sh"):
        text = (KIT / "sealed" / name).read_text()
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        for word in ("curl ", "wget ", "urlopen", "apt-get "):
            assert word not in code, f"{name} runs {word.strip()} at boot"


def test_every_download_in_install_sh_goes_through_the_offline_guard() -> None:
    text = INSTALL.read_text()
    # Every curl that is not a local health check of this host's own API (127.0.0.1).
    downloads = [line for line in text.splitlines()
                 if re.search(r"\bcurl\b.*-o\b", line) and "127.0.0.1" not in line and not line.lstrip().startswith("#")]
    assert downloads == ['  curl -fsSL --retry 3 -o "$out.part" "$url"'], "a new curl download must go through fetch()"
    fetch = _block(text, "fetch() {", "\n}\n")
    assert fetch.index('if [ "$OFFLINE_INSTALL" = 1 ]') < fetch.index("curl ")


# ---------------------------------------------------------------- build-guest.sh: settings block

SETTINGS = _block(BUILD.read_text(), "# >>> reproducible build (tests/", "# <<< reproducible build\n")


def _settings(tmp_path: Path, **env: str) -> subprocess.CompletedProcess[str]:
    script = tmp_path / "block.sh"
    script.write_text("set -euo pipefail\n" + SETTINGS + 'echo "ZSTD_THREADS=$ZSTD_THREADS REPRO=$REPRO"\n')
    return subprocess.run([BASH or "bash", str(script)], capture_output=True, text=True, timeout=30,
                          env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), **env})


def _ovmf(tmp_path: Path) -> tuple[Path, str]:
    fw = tmp_path / "OVMF.amdsev.fd"
    fw.write_bytes(b"amdsev firmware" * 64)
    return fw, hashlib.sha256(fw.read_bytes()).hexdigest()


@needs_bash
def test_settings_default_is_off_and_keeps_all_cores(tmp_path: Path) -> None:
    proc = _settings(tmp_path)
    assert proc.returncode == 0 and proc.stdout.strip() == "ZSTD_THREADS=0 REPRO=0"


@needs_bash
def test_settings_good_repro_build_uses_one_zstd_thread(tmp_path: Path) -> None:
    fw, sha = _ovmf(tmp_path)
    proc = _settings(tmp_path, SEALED_REPRO_BUILD="1", SEALED_SNAPSHOT="20261101T000000Z", SEALED_OVMF=str(fw), SEALED_OVMF_SHA256=sha)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "ZSTD_THREADS=1 REPRO=1"


@needs_bash
@pytest.mark.parametrize("change, message", [
    ({"SEALED_REPRO_BUILD": "yes"}, "SEALED_REPRO_BUILD must be 0 or 1"),
    ({"SEALED_SNAPSHOT": ""}, "needs SEALED_SNAPSHOT"),
    ({"SEALED_PACKAGES_LOCK_UPDATE": "1"}, "checks the committed lock"),
    ({"SEALED_OVMF_SHA256": ""}, "needs SEALED_OVMF_SHA256"),
    ({"SEALED_OVMF_SHA256": "AB" * 32}, "needs SEALED_OVMF_SHA256"),
    ({"SEALED_OVMF_SHA256": "0" * 64}, "is not the firmware SEALED_OVMF_SHA256 pins"),
    ({"SEALED_OVMF": "/nonexistent/OVMF.fd"}, "no firmware at SEALED_OVMF"),
    ({"SEALED_REPRO_INPUTS": "/nonexistent/inputs"}, "SEALED_REPRO_INPUTS must be a directory"),
])
def test_settings_refuse_a_repro_build_that_cannot_be_reproduced(tmp_path: Path, change: dict[str, str], message: str) -> None:
    fw, sha = _ovmf(tmp_path)
    env = {"SEALED_REPRO_BUILD": "1", "SEALED_SNAPSHOT": "20261101T000000Z", "SEALED_OVMF": str(fw), "SEALED_OVMF_SHA256": sha, **change}
    proc = _settings(tmp_path, **env)
    assert proc.returncode != 0 and message in proc.stderr


# ---------------------------------------------------------------- build-guest.sh: what it bakes

def test_baked_cache_names_are_the_names_install_sh_looks_for() -> None:
    build, install = BUILD.read_text(), INSTALL.read_text()
    bake = _block(build, "# >>> reproducible build: bake /opt/pool-room", "# <<< reproducible build: bake /opt/pool-room")
    baked = re.findall(r'repro_input "\$(\w+)_URL" (\w+) "\$(\w+)" "([^"]+)"', bake)
    fetched = re.findall(r'fetch "\$(\w+)_URL" (\w+) "\$(\w+)" "\$ROOM_OPT/cache/([^"]+)"', install)
    assert sorted(baked) == sorted(fetched), "build-guest.sh must bake every file install.sh fetches, under the same name and pin"
    assert 'echo "ROOM_OFFLINE_INSTALL=1" >> "$R/opt/room-kit/room.env"' in bake
    assert "repro_relocate.py" in bake and "-I -B -m pip download" in bake and "--require-hashes" in bake


def test_off_by_default_room_env_and_initrd_flags_are_unchanged() -> None:
    build = BUILD.read_text()
    # ROOM_OFFLINE_INSTALL is written once, only inside the SEALED_REPRO_BUILD=1 branch.
    assert build.count('echo "ROOM_OFFLINE_INSTALL=1"') == 1
    bake = _block(build, "# >>> reproducible build: bake /opt/pool-room", "# <<< reproducible build: bake /opt/pool-room")
    assert bake.index('if [ "$REPRO" = 1 ]; then') < bake.index("ROOM_OFFLINE_INSTALL=1")
    assert 'pack_initrd "$R" "$OUT/initrd.cpio.zst" "$SOURCE_DATE_EPOCH" "$ZSTD_THREADS"' in build
    assert 'zstd -q -T"$threads" -10' in PACK.read_text() and "threads=${4:-0}" in PACK.read_text()
    assert 'm["reproducible"]' in build and 'if repro == "1":' in build


@needs_bash
def test_the_scrub_reuses_the_one_host_leaks_check_from_build_bundle(tmp_path: Path) -> None:
    build = BUILD.read_text()
    assert """eval "$(sed -n '/^host_leaks() {$/,/^}$/p' "$KIT/vm/build-bundle.sh")\"""" in build
    proc = subprocess.run([BASH or "bash", "-c", """set -e
die() { echo "$*" >&2; exit 1; }
eval "$(sed -n '/^host_leaks() {$/,/^}$/p' "$1")"
declare -F host_leaks
mkdir -p "$2/etc" "$2/var"
echo clean > "$2/etc/x"
host_leaks "$2" && echo passed""", "_", str(KIT / "vm" / "build-bundle.sh"), str(tmp_path / "root")],
        capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.splitlines() == ["host_leaks", "passed"]


# ---------------------------------------------------------------- repro_relocate.py

def _runtime(base: Path) -> Path:
    py = base / "opt" / "pool-room" / "python"
    (py / "cpython-3.12.15" / "lib").mkdir(parents=True)
    (py / "cpython-3.12.15" / "lib" / "_sysconfigdata.py").write_text(f'build_time_vars = {{"prefix": "{base}/opt/pool-room/python/cpython-3.12.15"}}\n')
    (py / "cpython-3.12.15" / "lib" / "libpython.so").write_bytes(b"\x7fELF\0\0 no path here")
    (py / "cpython-3.12").symlink_to(py / "cpython-3.12.15")  # uv's absolute minor-version link
    (py / "cpython-3.12.15" / "rel").symlink_to("lib")
    return base / "opt" / "pool-room"


def _tree_digest(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            h.update(f"L {rel} {os.readlink(p)}\n".encode())
        elif p.is_file():
            h.update(f"F {rel} ".encode() + p.read_bytes() + b"\n")
        else:
            h.update(f"D {rel}\n".encode())
    return h.hexdigest()


def _relocate(tree: Path, build_prefix: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-I", str(RELOCATE), str(tree), str(build_prefix), "/opt/pool-room"],
                          capture_output=True, text=True, timeout=30)


def test_relocate_makes_two_build_dirs_give_the_same_tree(tmp_path: Path) -> None:
    a, b = _runtime(tmp_path / "build-a"), _runtime(tmp_path / "second" / "build-b")
    assert _tree_digest(a) != _tree_digest(b)
    for ro in (a, b):
        proc = _relocate(ro, ro)
        assert proc.returncode == 0, proc.stderr
    assert _tree_digest(a) == _tree_digest(b)
    assert os.readlink(a / "python" / "cpython-3.12") == "cpython-3.12.15"
    assert '"/opt/pool-room/python/cpython-3.12.15"' in (a / "python" / "cpython-3.12.15" / "lib" / "_sysconfigdata.py").read_text()
    assert os.readlink(a / "python" / "cpython-3.12.15" / "rel") == "lib"
    # A second run changes nothing.
    before = _tree_digest(a)
    assert _relocate(a, a).returncode == 0 and _tree_digest(a) == before


def test_relocate_stops_on_a_link_out_of_the_image(tmp_path: Path) -> None:
    ro = _runtime(tmp_path / "b")
    (ro / "python" / "escape").symlink_to("/etc/passwd")
    proc = _relocate(ro, ro)
    assert proc.returncode == 1 and "absolute link out of the image" in proc.stderr


def test_relocate_stops_on_the_build_path_inside_a_binary(tmp_path: Path) -> None:
    ro = _runtime(tmp_path / "b")
    (ro / "python" / "bad.so").write_bytes(b"\x7fELF\0" + str(ro).encode() + b"\0")
    proc = _relocate(ro, ro)
    assert proc.returncode == 1 and "build path inside a binary file" in proc.stderr


def test_relocate_wants_absolute_prefixes(tmp_path: Path) -> None:
    proc = subprocess.run([sys.executable, "-I", str(RELOCATE), str(tmp_path), "relative", "/opt/pool-room"],
                          capture_output=True, text=True, timeout=30)
    assert proc.returncode == 2


# ---------------------------------------------------------------- pack_initrd thread count

@needs_bash
def test_pack_initrd_refuses_a_bad_thread_count(tmp_path: Path) -> None:
    (tmp_path / "root").mkdir()
    proc = subprocess.run([BASH or "bash", "-c", f'source "{PACK}"; pack_initrd "$1" "$2" 1 x', "_", str(tmp_path / "root"), str(tmp_path / "o.zst")],
                          capture_output=True, text=True, timeout=30)
    assert proc.returncode == 2 and "ZSTD_THREADS must be a whole number" in proc.stderr


@needs_zstd
@needs_bash
def test_pack_initrd_with_one_thread_is_reproducible(tmp_path: Path) -> None:
    def pack(name: str) -> bytes:
        root = tmp_path / name
        for rel in ("etc/a", "opt/pool-room/cache/x.tar.gz", "opt/room-kit/room.env"):
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_bytes(rel.encode() * 4096)
        out = tmp_path / f"{name}.zst"
        proc = subprocess.run([BASH or "bash", "-c", f'source "{PACK}"; pack_initrd "$1" "$2" 1700000000 1', "_", str(root), str(out)],
                              capture_output=True, text=True, timeout=60)
        assert proc.returncode == 0, proc.stderr
        return out.read_bytes()
    assert pack("one") == pack("two")


# ---------------------------------------------------------------- verify-reproducible.sh --compare

def _image(d: Path, room_env: str, manifest: dict, initrd: bytes | None = None) -> Path:
    d.mkdir(parents=True)
    for f in ("OVMF.amdsev.fd", "vmlinuz", "cmdline", "packages.lock"):
        (d / f).write_bytes(f.encode())
    (d / "manifest.json").write_text(json.dumps(manifest, sort_keys=True))
    if initrd is None:
        root = d.parent / f"{d.name}-root"
        (root / "opt" / "room-kit").mkdir(parents=True)
        (root / "opt" / "room-kit" / "room.env").write_text(room_env)
        subprocess.run([BASH or "bash", "-c", f'source "{PACK}"; pack_initrd "$1" "$2" 1700000000 1', "_", str(root), str(d / "initrd.cpio.zst")],
                       check=True, capture_output=True, timeout=60)
    else:
        (d / "initrd.cpio.zst").write_bytes(initrd)
    return d


OFFLINE_MANIFEST = {"schema": "cathedral_sealed_hotel_guest_v1", "reproducible": {"offline_boot": True, "zstd_threads": 1}}


@needs_bash
def test_compare_reports_a_differing_measured_file(tmp_path: Path) -> None:
    a = _image(tmp_path / "a", "", OFFLINE_MANIFEST, initrd=b"same")
    b = _image(tmp_path / "b", "", OFFLINE_MANIFEST, initrd=b"same")
    (b / "vmlinuz").write_bytes(b"another kernel")
    proc = subprocess.run([BASH or "bash", str(VERIFY), "--compare", str(a), str(b)], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 1 and "differs: vmlinuz" in proc.stderr


@needs_bash
def test_compare_refuses_an_image_that_is_not_an_offline_build(tmp_path: Path) -> None:
    manifest = {"schema": "cathedral_sealed_hotel_guest_v1"}
    a = _image(tmp_path / "a", "", manifest, initrd=b"same")
    b = _image(tmp_path / "b", "", manifest, initrd=b"same")
    proc = subprocess.run([BASH or "bash", str(VERIFY), "--compare", str(a), str(b)], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 1 and "reproducible.offline_boot" in proc.stderr


@needs_zstd
@needs_bash
def test_compare_passes_two_same_offline_images_and_fails_without_the_offline_line(tmp_path: Path) -> None:
    good = "ROOM_ID=room-sealed\nROOM_OFFLINE_INSTALL=1\n"
    a = _image(tmp_path / "a", good, OFFLINE_MANIFEST)
    b = _image(tmp_path / "b", good, OFFLINE_MANIFEST)
    proc = subprocess.run([BASH or "bash", str(VERIFY), "--compare", str(a), str(b)], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert "boot with no download" in proc.stdout
    c = _image(tmp_path / "c", "ROOM_ID=room-sealed\n", OFFLINE_MANIFEST)
    d = _image(tmp_path / "d", "ROOM_ID=room-sealed\n", OFFLINE_MANIFEST)
    proc = subprocess.run([BASH or "bash", str(VERIFY), "--compare", str(c), str(d)], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 1 and "ROOM_OFFLINE_INSTALL=1" in proc.stderr
