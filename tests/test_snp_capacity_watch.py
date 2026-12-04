"""Tests for the SNP host memory watch (docs/specs/sweeper.md, PR 1).

The host numbers are tonight's measured readings (2 Dec 2026).  No test needs
root or KVM.
"""

import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
KIT = REPO / "room-kit" / "vm"
FIXTURE = REPO / "tests" / "fixtures" / "snp_capacity" / "zoneinfo-7.0.0-42-768g.txt"
GIB = 1 << 30
MIB = 1 << 20


def load_capacity():
    spec = importlib.util.spec_from_file_location("vm_capacity_under_test", KIT / "vm_capacity.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # dataclasses look the module up while the class is made
    spec.loader.exec_module(mod)
    return mod


def zoneinfo(**normal) -> str:
    text = FIXTURE.read_text()
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if re.match(r"^Node 0, zone\s+Normal$", line))
    end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith("Node "))
    replaced = set()
    for i in range(start + 1, end):
        line = lines[i]
        for key, value in normal.items():
            if re.match(rf"^\s+{key}\s+\d+$", line):
                lines[i] = re.sub(rf"^(\s+){key}(\s+)\d+$", rf"\g<1>{key}\g<2>{value}", line)
                replaced.add(key)
    missing = set(normal) - replaced
    assert not missing, f"keys not replaced: {missing}"
    return "\n".join(lines) + "\n"


class FakeHost:
    def __init__(self, root: Path):
        self.root = root

    def zone(self, **normal):
        (self.root / "proc").mkdir(parents=True, exist_ok=True)
        (self.root / "proc" / "zoneinfo").write_text(zoneinfo(**normal))

    def meminfo(self, total_kib=788741744):
        (self.root / "proc").mkdir(parents=True, exist_ok=True)
        (self.root / "proc" / "meminfo").write_text(
            f"MemTotal:       {total_kib} kB\nMemAvailable:   1 kB\n"
        )

    def guest(self, pid, name, mem_arg, backend, cgroup, touched,
              argv0="/usr/bin/qemu-system-x86_64", snp=True, name_arg=None):
        argv = [argv0, "-name", name_arg or name, "-m", mem_arg]
        if backend is not None:
            argv += [
                "-machine", "q35,confidential-guest-support=sev0,memory-backend=ram1",
                "-object", f"memory-backend-memfd,id=ram1,size={backend},share=true,prealloc=false",
            ]
        if snp:
            argv += ["-object", "sev-snp-guest,id=sev0,policy=0x30000"]
        if mem_arg is None:
            argv = [argv0, "-name", name_arg or name]
            if backend is not None:
                argv += [
                    "-machine", "q35,confidential-guest-support=sev0,memory-backend=ram1",
                    "-object",
                    f"memory-backend-memfd,id=ram1,size={backend},share=true,prealloc=false",
                ]
            if snp:
                argv += ["-object", "sev-snp-guest,id=sev0,policy=0x30000"]
        proc = self.root / "proc" / str(pid)
        proc.mkdir(parents=True, exist_ok=True)
        (proc / "cmdline").write_bytes("\0".join(argv).encode() + b"\0")
        (proc / "cgroup").write_text(f"0::{cgroup}\n")
        if touched is not None:
            cg = self.root / "sys" / "fs" / "cgroup" / cgroup.lstrip("/")
            cg.mkdir(parents=True, exist_ok=True)
            (cg / "memory.current").write_text(f"{touched}\n")


@pytest.fixture
def frankfurt_a(tmp_path, monkeypatch):
    root = tmp_path / "host"
    monkeypatch.setenv("VM_CAPACITY_ROOT", str(root))
    host = FakeHost(root)
    host.meminfo()
    host.zone(
        nr_free_pages=66330764,
        nr_free_pages_blocks=4377805,
        nr_free_cma=12395270,
        min=618618,
        cma=12837888,
        nr_zone_inactive_file=150000,
        nr_zone_active_file=62337,
    )
    host.guest(101, "sealed-nc-sealed", "384G", "384G",
               "/system.slice/room-sealed-nc-sealed.service", int(171.3 * GIB))
    host.guest(102, "sealed-nc-sealed-2", "128G", "128G",
               "/system.slice/room-sealed-nc-sealed-2.service", int(128.0 * GIB))
    host.guest(103, "sealed-nc-sealed-3", "128G", "128G",
               "/system.slice/room-sealed-nc-sealed-3.service", int(128.1 * GIB))
    host.guest(104, "sealed-nc-sealed-4", "48G", "48G",
               "/system.slice/room-sealed-nc-sealed-4.service", int(48.1 * GIB))
    host.guest(105, "sealed-nc-miner-test", "16G", "16G",
               "/system.slice/room-sealed-nc-miner-test.service", int(5.7 * GIB))
    host.guest(106, "sealed-nc-signer-1", "4G", "4G",
               "/system.slice/room-sealed-nc-signer-1.service", int(3.8 * GIB))
    host.guest(107, "cathedral-sn94-miner-fra", "8G", None,
               "/system.slice/cathedral-sn94-miner-guest.service", int(0.3 * GIB))
    return host


def to_frankfurt_b(frankfurt_a):
    """Frankfurt 49 s later, at 03:23:46Z: nc-sealed grew 15.6 GiB."""
    frankfurt_a.zone(
        nr_free_pages=62326687,
        nr_free_pages_blocks=4377805,
        nr_free_cma=12410646,
        min=618618,
        cma=12837888,
        nr_zone_inactive_file=150000,
        nr_zone_active_file=62337,
    )
    frankfurt_a.guest(101, "sealed-nc-sealed", "384G", "384G",
                      "/system.slice/room-sealed-nc-sealed.service", 200703561728)
    frankfurt_a.guest(105, "sealed-nc-miner-test", "16G", "16G",
                      "/system.slice/room-sealed-nc-miner-test.service", 6073196544)
    return frankfurt_a


@pytest.fixture
def chicago_a(tmp_path, monkeypatch):
    root = tmp_path / "host"
    monkeypatch.setenv("VM_CAPACITY_ROOT", str(root))
    host = FakeHost(root)
    host.meminfo()
    host.zone(
        nr_free_pages=11615552,
        nr_free_cma=10878348,
        min=27059,
        cma=12837888,
        nr_zone_inactive_file=19800000,
        nr_zone_active_file=60029,
    )
    host.guest(201, "sealed-chi-sealed", "576G", "576G",
               "/system.slice/room-sealed-chi-sealed.service", int(580.0 * GIB))
    host.guest(202, "sealed-chi-escape", "96G", "96G",
               "/system.slice/room-sealed-chi-escape.service", int(10.7 * GIB))
    host.guest(203, "sealed-chi-ur", "24G", "24G",
               "/system.slice/room-sealed-chi-ur.service", int(24.2 * GIB))
    host.guest(204, "cathedral-vm-vm-642d96a052fe", "4096", None,
               "/system.slice/cathedral-vm-vm-642d96a052fe.service", int(4.1 * GIB))
    return host


@pytest.fixture
def ur_box(tmp_path, monkeypatch):
    root = tmp_path / "host"
    monkeypatch.setenv("VM_CAPACITY_ROOT", str(root))
    host = FakeHost(root)
    host.meminfo()
    host.zone()
    host.guest(301, "sealed-chi-ur-2", "640G", "640G",
               "/system.slice/room-sealed-chi-ur-2.service", 26672844800)
    return host


def test_parser_takes_exact_field_names_on_kernel_7_0():
    mod = load_capacity()
    zones = mod.parse_zoneinfo(FIXTURE.read_text())
    normal = next(z for z in zones if z["zone"] == "Normal")
    assert normal["fields"]["nr_free_pages"] == 41381246
    assert normal["fields"]["nr_free_pages_blocks"] == 39777280
    assert normal["fields"]["cma"] == 12837888
    assert normal["fields"]["nr_free_cma"] == 12837888
    assert normal["fields"]["min"] == 27064
    last_nr_free_pages = None
    for line in FIXTURE.read_text().splitlines():
        if "nr_free_pages" in line:
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit():
                last_nr_free_pages = int(parts[1])
    assert last_nr_free_pages == 39777280


def test_frankfurt_trap_nr_free_pages_blocks(frankfurt_a):
    mod = load_capacity()
    m = mod.snp_model()
    assert m["headroom"] / GIB == pytest.approx(203.39, abs=0.05)
    # The /nr_free_pages/ regex an operator script used on 2 Dec: last match wins.
    text = (frankfurt_a.root / "proc" / "zoneinfo").read_text()
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if re.match(r"^Node 0, zone\s+Normal$", line))
    end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith("Node "))
    naive = [int(line.split()[-1]) for line in lines[start:end] if "nr_free_pages" in line][-1]
    assert naive * 4096 / GIB == pytest.approx(16.70, abs=0.05)


def test_frankfurt_static_over_at_full_touch(frankfurt_a):
    mod = load_capacity()
    m = mod.snp_model()
    assert m["overcommit"] / GIB == pytest.approx(27.51, abs=0.05)
    assert m["growth"] / GIB == pytest.approx(230.9, abs=0.05)
    assert m["available"] / GIB == pytest.approx(203.39, abs=0.05)
    assert m["reclaim_credit"] == 0
    status = mod.watch(now=1000.0)
    assert status["level"] == "WARN"
    assert status["reasons"][0].startswith("STATIC: over at full touch by 27.5 GiB")
    assert status["rate"] is None
    assert status["ttf_min"] is None


def test_frankfurt_dynamic_crit_ten_minutes_ahead(frankfurt_a):
    mod = load_capacity()
    assert mod.watch(now=1000.0)["level"] == "WARN"
    to_frankfurt_b(frankfurt_a)
    status = mod.watch(now=1049.0)
    assert status["level"] == "CRIT"
    assert 9.5 <= status["ttf_min"] <= 10.5
    assert status["rate"] * 60 / GIB == pytest.approx(18.78, abs=0.1)
    assert status["overcommit"] / GIB == pytest.approx(27.27, abs=0.05)
    assert any(r.startswith("DYNAMIC: full in 10 min") for r in status["reasons"])


def test_chicago_a_static_without_crit(chicago_a):
    mod = load_capacity()
    m = mod.snp_model()
    assert m["headroom"] / GIB == pytest.approx(2.71, abs=0.05)
    assert m["reclaim_credit"] / GIB == pytest.approx(68.28, abs=0.05)
    assert m["available"] / GIB == pytest.approx(70.99, abs=0.05)
    assert m["growth"] / GIB == pytest.approx(85.3, abs=0.05)
    assert m["overcommit"] / GIB == pytest.approx(14.31, abs=0.05)
    status = mod.watch(now=1000.0)
    assert status["level"] == "WARN"
    assert status["level"] != "CRIT"
    vm = next(g for g in m["guests"] if g["pid"] == 204)
    assert vm["declared"] == 4 * GIB
    assert vm["declared_from"] == "-m"


def test_ur_box_fits(ur_box):
    mod = load_capacity()
    m = mod.snp_model()
    assert m["kho_scratch"] == 12837888 * 4096
    assert m["headroom"] / GIB == pytest.approx(108.78, abs=0.05)
    assert m["reclaim_credit"] / GIB == pytest.approx(559.47, abs=0.05)
    assert m["overcommit"] < 0
    status = mod.watch(now=1000.0)
    assert status["level"] == "OK"
    assert [g["name"] for g in m["guests"]] == ["sealed-chi-ur-2"]


def test_snp_qemu_without_size_or_name_counts_qemu_default(ur_box):
    """A QEMU started by hand, with no -m, backend size or -name, still counts."""
    proc = ur_box.root / "proc" / "302"
    proc.mkdir(parents=True, exist_ok=True)
    argv = [b"/usr/bin/qemu-system-x86_64", b"-machine", b"q35",
            b"-object", b"sev-snp-guest,id=sev0"]
    (proc / "cmdline").write_bytes(b"\x00".join(argv) + b"\x00")
    (proc / "cgroup").write_text("0::/user.slice/user-0.slice/session-1.scope\n")
    cg = ur_box.root / "sys" / "fs" / "cgroup" / "user.slice" / "user-0.slice" / "session-1.scope"
    cg.mkdir(parents=True, exist_ok=True)
    (cg / "memory.current").write_text("10137600\n")
    mod = load_capacity()
    hand = next(g for g in mod.snp_model()["guests"] if g["pid"] == 302)
    assert hand["declared"] == 128 * MIB
    assert hand["declared_from"] == "qemu-default"
    assert hand["name"] == "pid-302"


def test_non_qemu_and_non_snp_processes_are_ignored(tmp_path, monkeypatch):
    root = tmp_path / "host"
    monkeypatch.setenv("VM_CAPACITY_ROOT", str(root))
    host = FakeHost(root)
    host.meminfo()
    host.zone()
    proc = root / "proc" / "500"
    proc.mkdir(parents=True, exist_ok=True)
    (proc / "cmdline").write_bytes(b"/usr/bin/pgrep\0-f\0sev-snp-guest\0")
    (proc / "cgroup").write_text("0::/system.slice/foo.service\n")
    proc2 = root / "proc" / "501"
    proc2.mkdir(parents=True, exist_ok=True)
    (proc2 / "cmdline").write_bytes(b"\x00".join(
        [b"/usr/bin/qemu-system-x86_64", b"-name", b"foo", b"-m", b"1G"]))
    (proc2 / "cgroup").write_text("0::/system.slice/bar.service\n")
    mod = load_capacity()
    guests = mod.snp_guests()
    assert all(g["pid"] not in (500, 501) for g in guests)
    proc3 = root / "proc" / "502"
    proc3.mkdir(parents=True, exist_ok=True)
    (proc3 / "cmdline").write_bytes(b"\x00".join([
        b"/usr/bin/qemu-system-x86_64", b"-name", b"guest=foo,debug-threads=on", b"-m", b"1G",
        b"-object", b"sev-snp-guest,id=sev0"]))
    (proc3 / "cgroup").write_text("0::/system.slice/baz.service\n")
    guests = mod.snp_guests()
    assert any(g["pid"] == 502 and g["name"] == "foo" for g in guests)


def test_parse_size():
    mod = load_capacity()
    assert mod.parse_size("384G", 1 << 20) == 384 * GIB
    assert mod.parse_size("4096", 1 << 20) == 4 * GIB
    assert mod.parse_size("640G", 1) == 640 * GIB
    assert mod.parse_size("4096", 1) == 4096
    assert mod.parse_size("12x", 1 << 20) is None
    assert mod.parse_size("2t", 1) == 2 << 40


def test_touched_unreadable_counts_full_size(chicago_a):
    mod = load_capacity()
    (chicago_a.root / "sys" / "fs" / "cgroup" / "system.slice" / "room-sealed-chi-escape.service"
     / "memory.current").unlink()
    m = mod.snp_model()
    assert m["growth"] / GIB == pytest.approx(96.0, abs=0.05)
    status = mod.watch(now=1000.0)
    assert status["level"] in ("WARN", "CRIT", "STALE")
    assert any("touched unreadable" in r for r in status["reasons"])


def test_gap_over_three_minutes_is_stale(tmp_path, monkeypatch, frankfurt_a):
    root = tmp_path / "host"
    monkeypatch.setenv("VM_CAPACITY_ROOT", str(root))
    run = root / "run" / "cathedral"
    run.mkdir(parents=True, exist_ok=True)
    (run / "capacity-watch.json").write_text(json.dumps({
        "schema": "cathedral.snp.capacity-watch/v1",
        "at": 400.0,
        "available": 1,
        "rate": 5.0,
    }))
    mod = load_capacity()
    status = mod.watch(now=1000.0)
    assert status["level"] in ("STALE", "CRIT")
    assert status["rate"] is None
    assert status["reasons"][0].startswith("STALE: no sample for 600 s")


def test_unreadable_zoneinfo_is_stale(tmp_path, monkeypatch):
    root = tmp_path / "host"
    monkeypatch.setenv("VM_CAPACITY_ROOT", str(root))
    (root / "proc").mkdir(parents=True, exist_ok=True)
    (root / "proc" / "meminfo").write_text("MemTotal:       788741744 kB\nMemAvailable:   1 kB\n")
    mod = load_capacity()
    status = mod.watch(now=1.0)
    assert status["level"] == "STALE"
    assert status["reasons"][0].startswith("STALE: inputs unreadable")
    assert (root / "run" / "cathedral" / "capacity-watch.json").exists()


def test_watch_status_ages(tmp_path, monkeypatch, frankfurt_a):
    root = tmp_path / "host"
    monkeypatch.setenv("VM_CAPACITY_ROOT", str(root))
    mod = load_capacity()
    st = mod.watch_status(now=1000.0)
    assert st["level"] == "STALE"
    assert st["age_s"] is None
    mod.watch(now=1000.0)
    st = mod.watch_status(now=1010.0)
    assert st["level"] == "WARN"
    st = mod.watch_status(now=1200.0)
    assert st["level"] == "STALE"
    assert st["reasons"][0] == "STALE: last sample 200 s ago"


def test_watch_line_priorities():
    mod = load_capacity()
    line = mod.watch_line({"level": "CRIT", "reasons": ["x"]})
    assert line.startswith("<2>snp-capacity-watch CRIT: ")
    line = mod.watch_line({"level": "WARN", "reasons": ["x"]})
    assert line.startswith("<4>")
    line = mod.watch_line({"level": "OK", "reasons": []})
    assert line.startswith("<6>")
    assert "guests fit at full touch" in line


def test_units():
    mod = load_capacity()
    units = mod.watch_units(Path("/opt/kit"))
    service = units["snp-capacity-watch.service"]
    assert "Type=oneshot" in service
    assert "OOMScoreAdjust=-1000" in service
    assert "MemoryMax=64M" in service
    assert "ExecStart=/usr/bin/python3 -I /opt/kit/vm_capacity.py watch" in service
    timer = units["snp-capacity-watch.timer"]
    assert "OnUnitActiveSec=30s" in timer
    assert "WantedBy=timers.target" in timer


def test_cli_watch_writes_status_and_journal_line(tmp_path, monkeypatch, frankfurt_a):
    root = tmp_path / "host"
    monkeypatch.setenv("VM_CAPACITY_ROOT", str(root))
    env = {**os.environ, "VM_CAPACITY_ROOT": str(root)}
    result = subprocess.run(
        [sys.executable, "-I", str(KIT / "vm_capacity.py"), "watch"],
        check=False, env=env, capture_output=True, text=True,
    )
    assert result.returncode == 0
    assert result.stdout.startswith("<4>snp-capacity-watch WARN: STATIC")
    status_path = root / "run" / "cathedral" / "capacity-watch.json"
    assert status_path.exists()
    data = json.loads(status_path.read_text())
    assert data["level"] == "WARN"


def test_zone_totals_without_normal_zone():
    mod = load_capacity()
    with pytest.raises(ValueError):
        mod.zone_totals(mod.parse_zoneinfo("Node 0, zone      DMA\n      nr_free_pages 5\n"))
