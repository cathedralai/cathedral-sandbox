#!/usr/bin/env python3
"""Host admission ledger for customer VMs and sealed hotel kits (AB#999, VM spec r2 section 9).

One SNP host shares its memory, disks, SNP ASIDs and threads between the sealed hotel kits
(room-sealed-<name>.service) and the customer VMs (room-kit/vm). This module counts both and
answers whether one more VM may be created or started. vm_ctl.py calls it for create and start;
install-sealed.sh calls `vm_capacity.py assess-kit <sealed.env>` in its assess step.

What it counts:
- Kits: every room-sealed-<name>.service unit file in the systemd unit directory, enabled or not,
  except the -net check units and the escape slot supervisors, and the env file named on its
  ExecStart line (`<SEALED_DIR>/launch-guest.sh <SEALED_DIR>/sealed.env`, write-units.sh). No
  directory glob: SEALED_DIR is configurable. A -net check unit is skipped only when it is exactly
  what write-units.sh writes (oneshot, `host-net.sh check <env>`), and an escape supervisor only
  when it is exactly what scripts/escape_slots/write-escape-units.sh writes (simple,
  `/usr/bin/python3 -I <SEALED_DIR>/escape-slot/supervise_escape_slot.py --sealed-env
  <SEALED_DIR>/sealed.env`); any other unit is a kit and must parse. Plus the kits being
  installed, from /var/lib/cathedral-snp/kits/<name>.<install id>.json
  (below). The union is taken by kit name, each size the larger of the unit and every record.
- Kit records: one per install, kits/<name>.<install id>.json. install-sealed.sh holds the kit's
  install lock from its assess step to its exit (one install of a kit at a time), writes its
  record (the larger of the running build and the replacement) and gets the id back. A kit
  counts the larger of its unit env and every open record. A failed install's record stays (its
  env copy may have left the old guest running on a smaller env). commit-kit, after the new
  guest is verified running from the current sealed.env, drops every open record of the kit.
- Data-volume reset (assess-kit --data-reset, before data.raw moves): the volume set aside keeps
  its blocks and cannot grow once detached (data.raw.prev counts only what it holds); the fresh
  data.raw grows to the replacement's own size.
- VMs: every $VM_ROOT/<name>/vm.env. Its disk counts in any state. Its memory, vCPUs and ASID
  count while it HOLDS compute: every VM holds unless it is proven stopped, that is its unit is
  known disabled and inactive, its control group has no process left (no QEMU of any run
  survives), and its last started run has a close record (launch_unresolved, set by vm_ctl.py).
  Unknown unit state, an unreadable control group and unreadable history all hold: the ledger
  never frees what it cannot prove. A start takes the room again under the capacity lock.
- A kit unit, env file or record that cannot be read refuses every VM create and start
  (resource kit_unaccounted): the ledger never guesses a size.

Rules (spec section 9 table), on create (commit) and start (live):
- memory: create and start, kits + the VMs that hold compute + this VM once, each plus
  GUEST_OVERHEAD_MIB, plus the 32 GiB reserve (install-sealed.sh) <= MemTotal. Start also needs
  MemAvailable >= mem + overhead + reserve. An enabled VM is committed before QEMU allocates, so
  two starts in a row cannot both pass on memory the first has not taken yet.
- disk, per file system (by device): avail minus the remaining growth of every sparse file on it
  (logical size minus allocated: VM disks, kit scratch.raw and data.raw) minus the new VM's full
  size >= the reserve. Start: the same without the new VM.
- SNP ASIDs: create and start, one per kit (running or not, so a stopped kit can always restart)
  plus one per VM that holds compute plus this VM <= misc.capacity sev_es. An ASID is held by a
  QEMU process, so a VM whose process has not exited still holds its slot, and one whose launcher
  runs but has not allocated is already counted. Start then reads misc.current last: more in use
  than running kits plus VMs that hold compute means an ASID owned outside the ledger, or one a
  stopped guest has not given back (resource asid_unaccounted).
- vCPU: create and start, kits + the VMs that hold compute + this VM <= threads - 4 (ratio 1.0).
- A kit install (assess-kit) is refused on vCPUs or ASIDs only when it raises that commit: a
  like-for-like roll of a kit is never refused by a limit the host was already over.

The capacity lock (/run/lock/cathedral-snp-capacity.lock) is held only for check-and-record: by
VM create (until vm.env is written), VM start (until the unit is enabled) and install-sealed.sh's
assess step (until the kit record is written). stop, enforce, cancel and delete never take it, so
the credit cutoff never waits on it. Lock order: the host lifecycle lock (host-lock.sh), then the
kit's install lock, then this one; nothing that holds this one takes either of the others.

Off by default: admission runs only while the VM host switch /etc/cathedral/snp-vm-host.json
exists (VM spec r2 section 12). It is also the VM3 host config, so without it no VM can be created
and install-sealed.sh behaves as before. Turn it on only while no kit install is running: an
install that started before has no record and no install lock.
The custom-guest refusal (a dedicated custom-guest host never takes a VM) always runs on create.

VM_CAPACITY_ROOT (default /) prefixes the host paths above, for tests.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

GIB = 1 << 30
MIB = 1 << 20
KIB_PER_GIB = 1 << 20
KIB_PER_MIB = 1 << 10
MEM_RESERVE_GIB = 32  # the kit's margin, install-sealed.sh assess step
HOST_THREADS = 4  # vCPU rule: threads minus 4, ratio 1.0 (VM spec r2 Q7)
# Per-guest memory beyond the guest's own (QEMU, page tables, the SNP metadata). The spec leaves the
# figure to rehearsal A2; this default errs toward refusing until it is measured.
GUEST_OVERHEAD_MIB = int(os.environ.get("VM_GUEST_OVERHEAD_MIB", "1024"))
# Disk reserve on a file system that holds no kit (a kit's SEALED_MIN_HOST_FREE_GIB applies on its own).
VM_MIN_HOST_FREE_GIB = int(os.environ.get("VM_MIN_HOST_FREE_GIB", "64"))
LOCK_WAIT = float(os.environ.get("VM_CAPACITY_LOCK_WAIT", "60"))

# Resource names of a refusal. The broker passes only these on (broker/vms.go).
RESOURCES = ("memory", "disk", "asid", "asid_unaccounted", "vcpu", "kit_unaccounted", "vm_unaccounted",
             "custom_guest_host")

SWITCH = "etc/cathedral/snp-vm-host.json"
LOCK = "run/lock/cathedral-snp-capacity.lock"
KIT_RECORDS = "var/lib/cathedral-snp/kits"
CUSTOM_GUEST_ALLOW = "etc/cathedral/custom-guest.allow"
CUSTOM_GUEST_ROOT = "srv/custom-guest"
RECORD_SCHEMA = "cathedral.snp.kit-reservation/v1"
INSTALL_ID_RE = re.compile(r"^[0-9a-f]{16}$")

KIT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,58}$")  # install-sealed.sh SEALED_NAME rule
VM_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")  # vm_ctl.py NAME_RE
ACTIVE_STATES = ("active", "activating", "reloading", "deactivating")


class CapacityRefusal(Exception):
    def __init__(self, resource: str, detail: str):
        super().__init__(f"{resource}: {detail}")
        self.resource, self.detail = resource, detail


class CapacityBusy(Exception):
    pass


# ---- paths ----------------------------------------------------------------------

def host_root() -> Path:
    return Path(os.environ.get("VM_CAPACITY_ROOT", "/"))


def hp(rel: str) -> Path:
    return host_root() / rel


def unit_dir() -> Path:
    return Path(os.environ.get("SYSTEMD_UNIT_DIR", "/etc/systemd/system"))


def vm_root() -> Path:
    return Path(os.environ.get("VM_ROOT", "/srv/cathedral-vms"))


def enforced() -> bool:
    """The VM host switch: without it no admission runs and nothing changes for the kits."""
    return hp(SWITCH).exists()


@contextlib.contextmanager
def capacity_lock(wait: float | None = None):
    path = hp(LOCK)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    deadline = time.monotonic() + (LOCK_WAIT if wait is None else wait)
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > deadline:
                    raise CapacityBusy(f"{path} is held by another create, start or kit install") from None
                time.sleep(0.1)
        yield
    finally:
        os.close(fd)  # drops the flock


# ---- env files ---------------------------------------------------------------------

ASSIGN_RE = re.compile(r"(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)")
PLAIN_RE = re.compile(r"[A-Za-z0-9_./:@%+,=-]*")


def shell_value(raw: str) -> str | None:
    """The literal value of one assignment, or None when only a shell could read it."""
    if len(raw) >= 2 and raw[0] == raw[-1] == "'" and "'" not in raw[1:-1]:
        return raw[1:-1]
    if len(raw) >= 2 and raw[0] == raw[-1] == '"' and not re.search(r'[$`\\"]', raw[1:-1]):
        return raw[1:-1]
    if PLAIN_RE.fullmatch(raw):
        return raw
    return None


def parse_env(text: str) -> dict[str, str | None]:
    """KEY=value lines as sealed.env and vm.env hold them. A line that is not blank, a comment or an
    assignment could set anything when the file is sourced, so it makes the whole file unreadable."""
    env: dict[str, str | None] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = ASSIGN_RE.fullmatch(line)
        if not m:
            raise ValueError("a line is not KEY=value")
        env[m.group(1)] = shell_value(m.group(2))
    return env


def env_int(env: dict, key: str, default: int | None = None) -> int | None:
    """A decimal integer; unset or empty gives the default (None: required)."""
    if key not in env or env[key] == "":
        if default is None:
            raise ValueError(f"{key} is not set")
        return default
    v = env[key]
    if v is None or not re.fullmatch(r"[0-9]{1,7}", v):
        raise ValueError(f"{key} is not a decimal integer")
    return int(v)


# ---- kits ----------------------------------------------------------------------------

@dataclass
class Kit:
    name: str
    source: str  # unit, record, or both
    env: str
    dirs: list[str]
    vcpus: int
    mem_gib: int
    scratch_gib: int
    data_gib: int
    min_free_gib: int  # SEALED_MIN_HOST_FREE_GIB, -1 when the env does not set it
    unit: str | None = None
    active: bool = False
    # A pending data-volume reset: [st_dev, st_ino] of the data.raw it sets aside, and the
    # replacement's size. -1 when none.
    reset_file: list[int] | None = None
    reset_gib: int = -1
    install_id: str | None = None  # a record's own install (never merged)


def kit_from_env(name: str | None, env_path: str, source: str) -> Kit:
    if not env_path.startswith("/"):
        raise ValueError("the env path is not absolute")
    env = parse_env(Path(env_path).read_text())
    seal_name = env.get("SEALED_NAME")
    if name is None:
        name = seal_name
    elif seal_name not in (None, "", name):
        raise ValueError(f"SEALED_NAME {seal_name!r} is not the unit's name")
    if not name or not KIT_NAME_RE.fullmatch(name):
        raise ValueError("SEALED_NAME is missing or invalid")
    sealed_dir = env.get("SEALED_DIR")
    if not sealed_dir or not sealed_dir.startswith("/"):
        raise ValueError("SEALED_DIR is not an absolute literal path")
    return Kit(name=name, source=source, env=env_path, dirs=[sealed_dir],
               vcpus=env_int(env, "SEALED_VCPUS"), mem_gib=env_int(env, "SEALED_MEM_GIB"),
               scratch_gib=env_int(env, "SEALED_SCRATCH_GIB"), data_gib=env_int(env, "SEALED_DATA_GIB", 0),
               min_free_gib=env_int(env, "SEALED_MIN_HOST_FREE_GIB", -1))


def exec_start(text: str) -> list[str]:
    lines = [m.group(1).strip() for m in re.finditer(r"^\s*ExecStart\s*=(.*)$", text, re.M)]
    lines = [l for l in lines if l]
    if len(lines) != 1:
        raise ValueError(f"{len(lines)} ExecStart lines, need exactly one")
    return lines[0].lstrip("@-:+!").split()


def runs_launcher(argv: list[str]) -> bool:
    return bool(argv) and argv[0].rsplit("/", 1)[-1] == "launch-guest.sh"


def is_net_helper(name: str, text: str) -> bool:
    """Exactly the -net check unit write-units.sh writes: room-sealed-<X>-net.service, oneshot,
    one ExecStart `<dir>/host-net.sh check <env>`. A damaged unit with that name is not one."""
    if not name.endswith("-net.service") or not re.search(r"^\s*Type\s*=\s*oneshot\s*$", text, re.M):
        return False
    try:
        argv = exec_start(text)
    except ValueError:
        return False
    return (len(argv) == 3 and argv[0].startswith("/") and argv[0].rsplit("/", 1)[-1] == "host-net.sh"
            and argv[1] == "check" and argv[2].startswith("/"))


def is_escape_supervisor(name: str, text: str) -> bool:
    """Exactly the fresh slot supervisor write-escape-units.sh writes (AB#683, #496):
    room-sealed-<X>-escape.service, Type=simple and no other Type, one ExecStart
    `/usr/bin/python3 -I <dir>/escape-slot/supervise_escape_slot.py --sealed-env <dir>/sealed.env`.
    It runs no guest: it stops and starts kit X through X's own unit, which is counted as a kit.
    A damaged unit with that name, or any other command, is not one."""
    if not name.endswith("-escape.service"):
        return False
    if re.findall(r"^\s*Type\s*=\s*(\S*)\s*$", text, re.M) != ["simple"]:
        return False
    try:
        argv = exec_start(text)
    except ValueError:
        return False
    if len(argv) != 5 or argv[:2] != ["/usr/bin/python3", "-I"] or argv[3] != "--sealed-env":
        return False
    env = argv[4]
    sealed_dir = env[:-len("/sealed.env")] if env.endswith("/sealed.env") else ""
    return sealed_dir.startswith("/") and argv[2] == f"{sealed_dir}/escape-slot/supervise_escape_slot.py"


def kit_units() -> tuple[list[Kit], list[dict]]:
    kits, bad = [], []
    if not unit_dir().is_dir():
        return kits, bad
    for path in sorted(unit_dir().glob("room-sealed-*.service")):
        name = path.name[len("room-sealed-"):-len(".service")]
        try:
            text = path.read_text()
        except (OSError, UnicodeDecodeError) as e:
            bad.append({"unit": path.name, "name": name, "detail": f"unit file unreadable: {type(e).__name__}"})
            continue
        # Skipped only when it is exactly a -net check unit or an escape supervisor. A kit whose own
        # name ends in -net or -escape has the same file name pattern, and a damaged unit of any of
        # these kinds is a kit that must parse.
        if is_net_helper(path.name, text) or is_escape_supervisor(path.name, text):
            continue
        try:
            argv = exec_start(text)
            if not runs_launcher(argv) or len(argv) != 2:
                raise ValueError("ExecStart is not '<SEALED_DIR>/launch-guest.sh <env file>'")
            if not KIT_NAME_RE.fullmatch(name):
                raise ValueError("the unit name is not a kit name")
            kit = kit_from_env(name, argv[1], "unit")
        except (OSError, UnicodeDecodeError, ValueError) as e:
            detail = str(e) if isinstance(e, ValueError) else f"env file unreadable: {type(e).__name__}"
            bad.append({"unit": path.name, "name": name, "detail": detail})
            continue
        kit.unit = path.name
        kits.append(kit)
    return kits, bad


def kit_records() -> tuple[list[Kit], list[dict]]:
    kits, bad = [], []
    d = hp(KIT_RECORDS)
    if not d.is_dir():
        return kits, bad
    for path in sorted(d.glob("*.json")):
        name, _, install_id = path.stem.rpartition(".")
        try:
            rec = json.loads(path.read_text())
            ints = ("vcpus", "mem_gib", "scratch_gib", "data_gib")
            dirs = rec.get("sealed_dirs") if isinstance(rec, dict) else None
            reset = rec.get("data_reset_file") if isinstance(rec, dict) else None
            reset_gib = rec.get("data_reset_gib") if isinstance(rec, dict) else None
            if (not isinstance(rec, dict) or rec.get("schema") != RECORD_SCHEMA or rec.get("name") != name
                    or not KIT_NAME_RE.fullmatch(name) or not INSTALL_ID_RE.fullmatch(install_id)
                    or rec.get("install_id") != install_id
                    or (reset is None) != (reset_gib is None)
                    or not (reset_gib is None or (isinstance(reset_gib, int) and reset_gib >= 0))
                    or not all(isinstance(rec.get(k), int) and not isinstance(rec.get(k), bool) and rec[k] >= 0
                               for k in ints)
                    or not isinstance(dirs, list) or not dirs
                    or not all(isinstance(d, str) and d.startswith("/") for d in dirs)
                    or not (reset is None or (isinstance(reset, list) and len(reset) == 2
                                              and all(isinstance(x, int) for x in reset)))
                    or not (rec.get("min_host_free_gib") is None or isinstance(rec["min_host_free_gib"], int))):
                raise ValueError("not a kit reservation record")
        except (OSError, UnicodeDecodeError, ValueError) as e:
            bad.append({"record": str(path), "name": name or path.stem, "detail": str(e) if isinstance(e, ValueError)
                        else f"record unreadable: {type(e).__name__}"})
            continue
        kits.append(Kit(name=name, source="record", env=str(rec.get("env", "")), dirs=sorted(set(dirs)),
                        vcpus=rec["vcpus"], mem_gib=rec["mem_gib"], scratch_gib=rec["scratch_gib"],
                        data_gib=rec["data_gib"],
                        min_free_gib=-1 if rec.get("min_host_free_gib") is None else rec["min_host_free_gib"],
                        reset_file=reset, reset_gib=-1 if reset_gib is None else reset_gib,
                        install_id=install_id))
    return kits, bad


def merge_kit(into: Kit, other: Kit) -> None:
    """Union by name: a roll's record may be larger or smaller than the installed env; take the larger."""
    if into.source != other.source:
        into.source = "unit+record"
    into.vcpus, into.mem_gib = max(into.vcpus, other.vcpus), max(into.mem_gib, other.mem_gib)
    into.scratch_gib, into.data_gib = max(into.scratch_gib, other.scratch_gib), max(into.data_gib, other.data_gib)
    into.min_free_gib = max(into.min_free_gib, other.min_free_gib)
    into.dirs = sorted(set(into.dirs) | set(other.dirs))
    into.unit = into.unit or other.unit
    into.reset_file = into.reset_file or other.reset_file
    into.reset_gib = max(into.reset_gib, other.reset_gib)


# ---- VMs -------------------------------------------------------------------------------

@dataclass
class VM:
    name: str
    vcpus: int
    mem_gib: int
    disk_gib: int
    dir: str
    active: bool = False
    enabled: bool = False
    state_known: bool = False
    # Holds memory, vCPUs and an ASID (the module docstring). True until snapshot(states=True)
    # proves the VM stopped, so a ledger read without states counts every VM, the safe side.
    holds: bool = True

    @property
    def disk(self) -> Path:
        d = Path(self.dir)
        # root.raw is the v2 disk (VM spec r2 7.1); disk.qcow2 the v1 overlay it replaces.
        return d / "root.raw" if (d / "root.raw").exists() or not (d / "disk.qcow2").exists() else d / "disk.qcow2"


def vm_list() -> tuple[list[VM], list[dict]]:
    vms, bad = [], []
    if not vm_root().is_dir():
        return vms, bad
    for d in sorted(vm_root().iterdir()):
        if not VM_NAME_RE.fullmatch(d.name) or d.is_symlink() or not (d / "vm.env").is_file():
            continue
        try:
            env = parse_env((d / "vm.env").read_text())
            vms.append(VM(name=d.name, vcpus=env_int(env, "VM_VCPUS"), mem_gib=env_int(env, "VM_MEM_GIB"),
                          disk_gib=env_int(env, "VM_DISK_GIB"), dir=str(d)))
        except (OSError, UnicodeDecodeError, ValueError) as e:
            bad.append({"vm": d.name, "detail": str(e) if isinstance(e, ValueError) else type(e).__name__})
    return vms, bad


# ---- systemd -----------------------------------------------------------------------------

def unit_props(unit: str, timeout: float = 30) -> dict[str, str] | None:
    """One systemd read of the unit, or None when it did not answer within timeout seconds."""
    if timeout <= 0:
        return None
    try:
        p = subprocess.run(["systemctl", "show", "-p", "ActiveState", "-p", "UnitFileState", "-p", "ControlGroup",
                            unit], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    props = dict(l.split("=", 1) for l in p.stdout.splitlines() if "=" in l)
    return None if p.returncode != 0 or "ActiveState" not in props else props


INACTIVE_STATES = ("inactive", "failed")
ENABLED_STATES = ("enabled", "enabled-runtime", "linked", "linked-runtime")
# Every UnitFileState systemd prints for a unit that boot will not start by itself.
NOT_ENABLED_STATES = ("disabled", "static", "masked", "masked-runtime", "indirect", "generated", "transient",
                      "alias", "bad", "")


_READ = object()  # "no properties given: read them"


def unit_state(unit: str, props=_READ) -> tuple[bool, bool] | None:
    """(active, enabled), or None when systemd did not answer, did not say whether the unit is
    enabled, or said something this file does not know: unknown is never "stopped". props: one
    unit_props() answer to judge, for a caller that needs the state and the processes of one look."""
    props = unit_props(unit) if props is _READ else props
    if props is None or "UnitFileState" not in props:
        return None
    active, file_state = props["ActiveState"], props["UnitFileState"]
    if active not in ACTIVE_STATES + INACTIVE_STATES or file_state not in ENABLED_STATES + NOT_ENABLED_STATES:
        return None
    return active in ACTIVE_STATES, file_state in ENABLED_STATES


def unit_has_processes(unit: str, props=_READ) -> bool | None:
    """Does the unit's control group, with its children, still hold a process? None: not known.

    An inactive unit with a QEMU that has not exited yet still owns its memory and its ASID. Only
    the unified hierarchy at /sys/fs/cgroup is read; any other layout, a link on the way or a group
    without its cgroup.events file is unknown, never empty."""
    props = unit_props(unit) if props is _READ else props
    if props is None or "ControlGroup" not in props:
        return None
    group = props["ControlGroup"].strip()
    base = hp("sys/fs/cgroup")
    if not (base / "cgroup.controllers").is_file():
        return None  # not cgroup v2 mounted where this file looks
    if not group:
        return False  # systemd keeps no control group for it: nothing runs
    parts = group.strip("/").split("/")
    if not group.startswith("/") or any(p in ("", ".", "..") for p in parts):
        return None
    path = base
    for part in parts:
        path = path / part
        if path.is_symlink():
            return None
        if not path.exists():
            return False  # the group is gone, under a hierarchy that is there
    try:
        events = dict(l.split(None, 1) for l in (path / "cgroup.events").read_text().splitlines() if " " in l)
    except OSError:
        return None
    populated = events.get("populated", "").strip()
    return {"0": False, "1": True}.get(populated)


# vm_ctl.py's history reader: True while the VM's last started run has no close record, or its
# history cannot be read. vm_ctl.py sets it when it loads this file; this file's own command line
# (install-sealed.sh's assess step) loads it from vm_ctl.py beside it (load_history_reader). With
# no reader every VM counts as unresolved, which is the old every-VM-counts rule.
launch_unresolved = None


def load_history_reader() -> None:
    """For this file's own command line: take launch_unresolved from vm_ctl.py in this directory.

    A kit install must see the same holders a VM start sees, or stopped VMs that never ran would
    refuse a roll of a kit at its size. Any failure leaves the reader unset, the safe side."""
    global launch_unresolved
    if launch_unresolved is not None:
        return
    try:
        import importlib.util
        here = Path(__file__).resolve().parent
        spec = importlib.util.spec_from_file_location("vm_ctl_for_capacity", here / "vm_ctl.py")
        mod = importlib.util.module_from_spec(spec)
        sys.path.insert(0, str(here))
        try:
            spec.loader.exec_module(mod)
        finally:
            sys.path.remove(str(here))
        launch_unresolved = mod.launch_unresolved
    except Exception:  # noqa: BLE001
        launch_unresolved = None


def vm_holds(v: "VM") -> bool:
    """The hold rule of the module docstring, for a VM whose unit state snapshot() has read."""
    if not v.state_known or v.active or v.enabled:
        return True
    if unit_has_processes(f"cathedral-vm-{v.name}.service") is not False:
        return True
    if launch_unresolved is None:
        return True
    try:
        return bool(launch_unresolved(v.name))
    except Exception:  # noqa: BLE001 (any reader failure keeps the reservation)
        return True


# ---- host figures ---------------------------------------------------------------------------

@dataclass
class Host:
    mem_total_kib: int | None
    mem_available_kib: int | None
    threads: int | None
    asid_capacity: int
    asid_current: int | None


def read_text(rel: str) -> str | None:
    try:
        return hp(rel).read_text()
    except (OSError, UnicodeDecodeError):
        return None


def misc_value(text: str | None, key: str) -> int | None:
    """One key of a cgroup misc flat-keyed file (scripts/snp_host_check.py parse_misc_capacity)."""
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == key and parts[1].isdigit():
            return int(parts[1])
    return None


def host_facts() -> Host:
    mem = {}
    for line in (read_text("proc/meminfo") or "").splitlines():
        m = re.fullmatch(r"(\w+):\s+([0-9]+) kB", line.strip())
        if m:
            mem[m.group(1)] = int(m.group(2))
    cpuinfo = read_text("proc/cpuinfo")
    threads = len(re.findall(r"^processor\s*:", cpuinfo, re.M)) if cpuinfo else None
    # SNP guests draw from the SEV-ES ASID range (scripts/snp_host_check.py).
    capacity = misc_value(read_text("sys/fs/cgroup/misc.capacity"), "sev_es")
    return Host(mem_total_kib=mem.get("MemTotal"), mem_available_kib=mem.get("MemAvailable"),
                threads=threads or None, asid_capacity=capacity or 0,
                asid_current=misc_value(read_text("sys/fs/cgroup/misc.current"), "sev_es"))


# ---- disk ---------------------------------------------------------------------------------------

def existing(path: Path) -> Path:
    p = path
    while not p.exists() and p.parent != p:
        p = p.parent
    return p


def device_of(path: Path) -> int:
    """The file system a path is (or will be) on: its own device, or its nearest existing parent's."""
    return os.stat(existing(path)).st_dev


def fs_avail(path: Path) -> int:
    """Bytes available to an unprivileged writer, as `df --output=avail` (install-sealed.sh)."""
    st = os.statvfs(existing(path))
    return st.f_bavail * st.f_frsize


def file_facts(path: Path) -> tuple[int, int, int, int] | None:
    """(size, allocated bytes, st_dev, st_ino), or None when the file does not exist."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    return st.st_size, st.st_blocks * 512, st.st_dev, st.st_ino


def growth(path: Path, logical: int) -> int:
    """Remaining growth of a sparse file: its full size less what is allocated now."""
    facts = file_facts(path)
    if facts is None:
        return logical
    return max(0, max(logical, facts[0]) - facts[1])


@dataclass
class Sparse:
    path: Path
    logical: int
    owner: str
    # "grow": full size less allocated. "detached": data.raw.prev, no guest writes it, so only its
    # allocated blocks count (already out of avail). "replace": the data.raw a pending reset sets
    # aside: the larger of its own growth and the fresh volume's full size (replace_bytes).
    kind: str = "grow"
    replace_bytes: int = 0

    def remaining(self) -> int:
        if self.kind == "detached":
            return 0
        g = growth(self.path, self.logical)
        return max(g, self.replace_bytes) if self.kind == "replace" else g


# ---- the ledger ----------------------------------------------------------------------------------

@dataclass
class Ledger:
    kits: list[Kit]
    unaccounted: list[dict]
    vms: list[VM]
    vm_unaccounted: list[dict]
    host: Host
    overhead_kib: int = field(default_factory=lambda: GUEST_OVERHEAD_MIB * KIB_PER_MIB)

    def sparse_files(self) -> list[Sparse]:
        files = []
        for k in self.kits:
            for d in k.dirs:
                files.append(Sparse(Path(d) / "scratch.raw", k.scratch_gib * GIB, f"kit:{k.name}"))
                data = Path(d) / "data.raw"
                facts = file_facts(data)
                if k.reset_file is not None:
                    if facts is not None and [facts[2], facts[3]] == list(k.reset_file):
                        # Still the volume the reset sets aside. Its blocks stay (as data.raw.prev)
                        # and the fresh volume takes its place; its own growth is kept in the max
                        # because a roll that is not confirmed puts it back as data.raw.
                        files.append(Sparse(data, k.data_gib * GIB, f"kit:{k.name}", "replace", k.reset_gib * GIB))
                    else:
                        # The fresh volume (or its place before launch-guest.sh makes it): its own size.
                        files.append(Sparse(data, k.reset_gib * GIB, f"kit:{k.name}"))
                elif k.data_gib or facts is not None:
                    files.append(Sparse(data, k.data_gib * GIB, f"kit:{k.name}"))
                prev = Path(d) / "data.raw.prev"
                if file_facts(prev) is not None:
                    # Set aside by a reset roll until the operator removes it. Nothing opens it,
                    # so it holds its blocks and cannot grow.
                    files.append(Sparse(prev, 0, f"kit:{k.name}", "detached"))
        for v in self.vms:
            files.append(Sparse(v.disk, v.disk_gib * GIB, f"vm:{v.name}"))
        return files

    def reserve_bytes(self, dev: int) -> int:
        """A file system's disk reserve: the largest SEALED_MIN_HOST_FREE_GIB of a kit on it, and the
        VM floor."""
        gib = VM_MIN_HOST_FREE_GIB
        for k in self.kits:
            if k.min_free_gib > gib and any(device_of(Path(d)) == dev for d in k.dirs):
                gib = k.min_free_gib
        return gib * GIB

    def fs_left(self, path: Path, extra: int = 0) -> tuple[int, int, int, int]:
        """(left, avail, growth, reserve) in bytes for the file system of path, less extra bytes."""
        dev = device_of(path)
        grow = sum(f.remaining() for f in self.sparse_files() if device_of(f.path) == dev)
        avail, reserve = fs_avail(path), self.reserve_bytes(dev)
        return avail - grow - extra - reserve, avail, grow, reserve

    def holding(self, skip: str | None = None) -> list[VM]:
        """The VMs that hold compute, without the VM named skip (a start counts itself once)."""
        return [v for v in self.vms if v.holds and v.name != skip]

    def mem_commit_kib(self, skip: str | None = None) -> int:
        kits = sum(k.mem_gib * KIB_PER_GIB + self.overhead_kib for k in self.kits)
        vms = sum(v.mem_gib * KIB_PER_GIB + self.overhead_kib for v in self.holding(skip))
        return kits + vms + MEM_RESERVE_GIB * KIB_PER_GIB

    def cpu_commit(self, skip: str | None = None) -> int:
        return sum(k.vcpus for k in self.kits) + sum(v.vcpus for v in self.holding(skip))

    def asid_commit(self, skip: str | None = None) -> int:
        return len(self.kits) + len(self.holding(skip))

    def refuse_compute(self, vcpus: int, mem_gib: int, skip: str | None = None) -> None:
        """The commit rules for one VM of this size on top of what is held: memory, ASIDs, vCPUs."""
        h = self.host
        need = self.mem_commit_kib(skip) + mem_gib * KIB_PER_GIB + self.overhead_kib
        if h.mem_total_kib is None:
            raise CapacityRefusal("memory", "MemTotal unreadable")
        if need > h.mem_total_kib:
            raise CapacityRefusal("memory", f"kits, VMs, overhead and reserve with this VM need {gib(need, KIB_PER_GIB)}"
                                            f" of MemTotal {gib(h.mem_total_kib, KIB_PER_GIB)}")
        held = len(self.holding(skip))
        asids = self.asid_commit(skip) + 1
        if asids > h.asid_capacity:
            raise CapacityRefusal("asid", f"{len(self.kits)} kit(s) and {held + 1} VM(s) need {asids}"
                                          f" SNP ASIDs, misc.capacity sev_es is {h.asid_capacity}")
        if h.threads is None:
            raise CapacityRefusal("vcpu", "/proc/cpuinfo unreadable")
        cpus = self.cpu_commit(skip) + vcpus
        if cpus > h.threads - HOST_THREADS:
            raise CapacityRefusal("vcpu", f"kits and VMs with this VM need {cpus} vCPUs, the limit is"
                                          f" {h.threads} threads less {HOST_THREADS}")

    def refuse_unaccounted(self, skip_kit: str | None = None) -> None:
        bad = [b for b in self.unaccounted if b.get("name") != skip_kit]
        if bad:
            first = bad[0]
            raise CapacityRefusal("kit_unaccounted", f"{first.get('unit') or first.get('record')}: {first['detail']}")
        if self.vm_unaccounted:
            first = self.vm_unaccounted[0]
            raise CapacityRefusal("vm_unaccounted", f"VM {first['vm']}: {first['detail']}")


def snapshot(states: bool = False) -> Ledger:
    unit_kits, bad = kit_units()
    record_kits, bad_records = kit_records()
    merged: dict[str, Kit] = {}
    for k in unit_kits + record_kits:
        if k.name in merged:
            merge_kit(merged[k.name], k)
        else:
            merged[k.name] = k
    vms, bad_vms = vm_list()
    led = Ledger(kits=list(merged.values()), unaccounted=bad + bad_records, vms=vms, vm_unaccounted=bad_vms,
                 host=host_facts())
    if states:
        for k in led.kits:
            # Unknown counts as stopped: a stopped kit keeps its ASID reserved, the larger count.
            st = unit_state(k.unit) if k.unit else None
            k.active = bool(st and st[0])
        for v in led.vms:
            # Unknown counts as live for the others: it may hold memory and an ASID.
            st = unit_state(f"cathedral-vm-{v.name}.service")
            v.state_known = st is not None
            v.active, v.enabled = (True, True) if st is None else st
            v.holds = vm_holds(v)
    return led


def gib(kib_or_bytes: int, unit: int) -> str:
    return f"{kib_or_bytes / unit:.1f} GiB"


def check_create(vcpus: int, mem_gib: int, disk_gib: int, vm_dir: Path) -> None:
    """Commit rules for one new VM. Raises CapacityRefusal. Caller holds the capacity lock.

    Compute is checked against the VMs that hold it, although a new VM starts stopped: a host that
    could not start it now refuses it here, where the broker can still place it elsewhere."""
    led = snapshot(states=True)
    led.refuse_unaccounted()
    left, avail, grow, reserve = led.fs_left(vm_dir, disk_gib * GIB)
    if left < 0:
        raise CapacityRefusal("disk", f"avail {gib(avail, GIB)} less sparse growth {gib(grow, GIB)} less"
                                      f" {disk_gib} GiB is under the {gib(reserve, GIB)} reserve")
    led.refuse_compute(vcpus, mem_gib)


def check_start(name: str) -> None:
    """Commit and live rules for starting VM `name`. Raises CapacityRefusal. Caller holds the
    capacity lock until the unit is enabled, which is what makes this VM hold its room."""
    led = snapshot(states=True)
    me = next((v for v in led.vms if v.name == name), None)
    if me is None:
        raise CapacityRefusal("vm_unaccounted", f"VM {name} is not in the ledger")
    if me.state_known and me.active:
        return  # a repeated start of a running VM: it already holds what it needs
    led.refuse_unaccounted()
    h = led.host
    led.refuse_compute(me.vcpus, me.mem_gib, skip=name)
    need = me.mem_gib * KIB_PER_GIB + led.overhead_kib + MEM_RESERVE_GIB * KIB_PER_GIB
    if h.mem_available_kib is None:
        raise CapacityRefusal("memory", "MemAvailable unreadable")
    if h.mem_available_kib < need:
        raise CapacityRefusal("memory", f"MemAvailable {gib(h.mem_available_kib, KIB_PER_GIB)} is under"
                                        f" {gib(need, KIB_PER_GIB)} (guest, overhead and reserve)")
    left, avail, grow, reserve = led.fs_left(me.disk)
    if left < 0:
        raise CapacityRefusal("disk", f"avail {gib(avail, GIB)} less sparse growth {gib(grow, GIB)} is under"
                                      f" the {gib(reserve, GIB)} reserve")
    refuse_unaccounted_asids(led, name)


ASID_LOOKS = 3  # fresh looks at the kits and the counter before an ASID counts as unaccounted
ASID_LOOK_WAIT = float(os.environ.get("VM_ASID_LOOK_WAIT", "0.5"))


def asid_owners(led: Ledger, skip: str) -> int:
    """How many guests can own an ASID right now: a kit that runs, a kit with an open install and
    no unit yet (install-sealed.sh writes and starts it outside the capacity lock), and a VM that
    holds compute. A stopped kit keeps a slot in the commit and owns none."""
    return sum(k.active or k.unit is None for k in led.kits) + len(led.holding(skip=skip))


def refuse_unaccounted_asids(led: Ledger, name: str) -> None:
    """Refuse a start while misc.current shows more ASIDs in use than the ledger's guests can own:
    an allocation outside the ledger, or one a stopped guest has not given back.

    Kits start and stop without the capacity lock (an escape slot's supervisor, a kit install), so
    one look can pair a counter with unit states from a moment earlier. Each look reads the units
    first and the counter after them; a mismatch is looked at again, afresh, up to ASID_LOOKS times.
    Only a mismatch that stays is refused."""
    current = owners = 0
    for look in range(ASID_LOOKS):
        if look:
            time.sleep(ASID_LOOK_WAIT)
            led = snapshot(states=True)
        current = misc_value(read_text("sys/fs/cgroup/misc.current"), "sev_es")
        if current is None:
            raise CapacityRefusal("asid", "misc.current sev_es unreadable")
        owners = asid_owners(led, name)
        if current <= owners:
            return
    raise CapacityRefusal("asid_unaccounted", f"{current} SNP ASIDs are in use and the ledger counts"
                                              f" {owners} running kit(s) and VM(s) that can own one")


# ---- custom-guest hosts (dedicated spec r9 5.1, 5.2) ---------------------------------------------

def custom_guest_reasons() -> list[str]:
    """A dedicated custom-guest host never takes a VM: an allow file, a hold marker or a launch folder."""
    reasons = []
    if hp(CUSTOM_GUEST_ALLOW).exists() or hp(CUSTOM_GUEST_ALLOW).is_symlink():
        reasons.append(f"{CUSTOM_GUEST_ALLOW} exists")
    dirs = {Path(d) for k in kit_units()[0] + kit_records()[0] for d in k.dirs}
    dirs |= set(hp("srv").glob("sealed-hotel-*"))  # the dedicated spec's SEALED_DIR layout
    for d in sorted(dirs):
        if (d / "custom-guest.hold").exists():
            reasons.append(f"hold marker {d / 'custom-guest.hold'}")
    for pattern in ("*/cg-*", "*/inbox/cg-*", "*/staging/cg-*"):
        for p in sorted(hp(CUSTOM_GUEST_ROOT).glob(pattern)):
            if p.is_dir():
                reasons.append(f"launch folder {p}")
    return reasons


def custom_guest_folders() -> list[dict]:
    """Owner launch folders left on the host (Q5: a returned launch keeps its folder until the 72 h wipe).

    Their blocks are already out of every file system's avail (statvfs), so each rule above counts them; no unit can
    write the folder after the return's R15, so it has no growth to add. Listed so the ledger shows what holds the
    space until the wipe.
    """
    out = []
    for d in sorted(hp(CUSTOM_GUEST_ROOT).glob("*/cg-*")):
        if d.is_symlink() or not d.is_dir():
            continue
        held = os.lstat(d).st_blocks * 512
        for top, dirs, files in os.walk(d, followlinks=False):
            for name in dirs + files:
                with contextlib.suppress(OSError):
                    held += os.lstat(os.path.join(top, name)).st_blocks * 512
        out.append({"hotel": d.parent.name, "launch": d.name, "device": os.lstat(d).st_dev, "bytes": held})
    return out


def refuse_custom_guest_host() -> None:
    reasons = custom_guest_reasons()
    if reasons:
        raise CapacityRefusal("custom_guest_host", "; ".join(reasons))


# ---- install-sealed.sh assess step ----------------------------------------------------------------

def write_atomic(path: Path, data: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix="." + path.name + ".")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    dfd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def record_path(name: str, install_id: str) -> Path:
    return hp(KIT_RECORDS) / f"{name}.{install_id}.json"


def kit_record(kit: Kit, install_id: str) -> dict:
    return {"schema": RECORD_SCHEMA, "name": kit.name, "install_id": install_id, "env": kit.env,
            "sealed_dirs": list(kit.dirs), "vcpus": kit.vcpus, "mem_gib": kit.mem_gib,
            "scratch_gib": kit.scratch_gib, "data_gib": kit.data_gib,
            "min_host_free_gib": None if kit.min_free_gib < 0 else kit.min_free_gib,
            "data_reset_file": kit.reset_file, "data_reset_gib": None if kit.reset_file is None else kit.reset_gib,
            "recorded_at": int(time.time())}


def assess_kit(env_path: str, data_reset: bool = False, install_id: str | None = None) -> dict:
    """The kit's disk and memory checks with every VM and every other kit counted, then this
    install's record. Returns the install id: commit_kit removes only that record.

    Under the capacity lock, so a VM create cannot take the room between this check and the unit
    that install-sealed.sh writes after the 10 to 20 minute build. The record is the larger of the
    replacement and the installed env (the running guest keeps its size until this install's
    commit), and, on a re-assess (install_id given), this install's earlier record: by then its
    env copy has replaced the installed env. The check counts the kit at the larger of this record,
    the unit and every other open record.

    data_reset: install-sealed.sh is about to move data.raw aside as data.raw.prev and start an
    empty one of the replacement's size."""
    new = kit_from_env(None, os.path.abspath(env_path), "record")
    if install_id is not None and not INSTALL_ID_RE.fullmatch(install_id):
        raise ValueError(f"install id {install_id!r} is not 16 hex characters")
    with capacity_lock():
        led = snapshot(states=True)
        led.refuse_unaccounted(skip_kit=new.name)
        cpus_before, asids_before = led.cpu_commit(), led.asid_commit()
        mine = Kit(**{**new.__dict__, "dirs": list(new.dirs)})
        for k in kit_units()[0]:
            if k.name == new.name:
                merge_kit(mine, k)
        if install_id is not None:
            own = next((k for k in kit_records()[0] if k.name == new.name and k.install_id == install_id), None)
            if own is None:
                raise ValueError(f"no open record {record_path(new.name, install_id)}")
            merge_kit(mine, own)
        else:
            install_id = secrets.token_hex(8)
        mine.source, mine.unit, mine.install_id = "record", None, install_id
        if data_reset:
            facts = file_facts(Path(new.dirs[0]) / "data.raw")
            if facts is not None:
                mine.reset_file, mine.reset_gib = [facts[2], facts[3]], new.data_gib
        check = Kit(**{**mine.__dict__, "dirs": list(mine.dirs)})
        for k in led.kits:
            if k.name == new.name:
                merge_kit(check, k)
        if mine.reset_file is not None:
            check.reset_file, check.reset_gib = mine.reset_file, mine.reset_gib
        led.kits = [k for k in led.kits if k.name != new.name] + [check]
        h = led.host
        if h.mem_total_kib is None:
            raise CapacityRefusal("memory", "MemTotal unreadable")
        if led.mem_commit_kib() > h.mem_total_kib:
            raise CapacityRefusal("memory", f"kits, VMs, overhead and reserve need {gib(led.mem_commit_kib(), KIB_PER_GIB)}"
                                            f" of MemTotal {gib(h.mem_total_kib, KIB_PER_GIB)}")
        for d in check.dirs:
            left, avail, grow, reserve = led.fs_left(Path(d))
            if left < 0:
                raise CapacityRefusal("disk", f"{d}: avail {gib(avail, GIB)} less the growth of every kit and VM"
                                              f" disk {gib(grow, GIB)} is under the {gib(reserve, GIB)} reserve")
        # vCPUs and ASIDs: only an install that raises the commit is refused, so a roll of a kit
        # at its size always goes through, whatever the host already carries.
        cpus, asids = led.cpu_commit(), led.asid_commit()
        if asids > asids_before and asids > h.asid_capacity:
            raise CapacityRefusal("asid", f"kits and the VMs that hold compute need {asids} SNP ASIDs,"
                                          f" misc.capacity sev_es is {h.asid_capacity}")
        if cpus > cpus_before and (h.threads is None or cpus > h.threads - HOST_THREADS):
            raise CapacityRefusal("vcpu", f"kits and the VMs that hold compute need {cpus} vCPUs, the limit is"
                                          f" {h.threads} threads less {HOST_THREADS}")
        write_atomic(record_path(new.name, install_id),
                     json.dumps(kit_record(mine, install_id), sort_keys=True) + "\n")
    return {"kit": new.name, "install_id": install_id, "recorded": True, "vms": len(led.vms), "kits": len(led.kits)}


def open_records(name: str) -> list[Path]:
    """Every record file of this kit, readable or not (a damaged one is this kit's too)."""
    d = hp(KIT_RECORDS)
    return sorted(f for f in d.glob(f"{name}.*.json") if f.stem.rpartition(".")[0] == name) if d.is_dir() else []


def commit_kit(env_path: str, install_id: str) -> dict:
    """After install-sealed.sh verified the new guest running from the current sealed.env (its
    measurement matched), while it holds the kit's install lock: the guest now matches the unit
    env, so every open record of the kit goes, this install's and any a failed install left. An
    id with no open record is refused: it is not this kit's install. A data.raw.prev left by a
    reset counts its own blocks until the operator removes it."""
    kit = kit_from_env(None, os.path.abspath(env_path), "record")
    if not INSTALL_ID_RE.fullmatch(install_id):
        raise ValueError(f"install id {install_id!r} is not 16 hex characters")
    with capacity_lock():
        mine = record_path(kit.name, install_id)
        if not mine.exists():
            raise ValueError(f"no open record {mine}: not an install of {kit.name} on this host")
        dropped = open_records(kit.name)
        for f in dropped:
            f.unlink(missing_ok=True)
    return {"kit": kit.name, "install_id": install_id, "committed": True,
            "dropped": [f.stem.rpartition(".")[2] for f in dropped]}


# ---- the capacity read ------------------------------------------------------------------------------

def mib(n_bytes: int) -> int:
    return n_bytes // MIB


def watch_file() -> dict | None:
    """The memory watch's last status file, as written; None when it is missing or not a JSON object.
    The reader (the broker) judges its age from its "at"; this never fails the ledger read."""
    try:
        doc = json.loads(hp("run/cathedral/capacity-watch.json").read_text())
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def report(broker: dict[str, int] | None = None) -> dict:
    """Everything the ledger sees, the VM share left after the kits, and the broker config check."""
    led = snapshot(states=True)
    h = led.host
    kits_mem = sum(k.mem_gib * KIB_PER_GIB + led.overhead_kib for k in led.kits)
    kits_cpu = sum(k.vcpus for k in led.kits)
    by_dev: dict[int, list[Sparse]] = {}
    for f in led.sparse_files():
        by_dev.setdefault(device_of(f.path), []).append(f)
    vm_dev = device_of(vm_root())
    by_dev.setdefault(vm_dev, [])
    folders = custom_guest_folders()
    for f in folders:
        by_dev.setdefault(f["device"], [])
    filesystems = []
    vm_disk_share = None
    for dev, files in sorted(by_dev.items()):
        held = [f for f in folders if f["device"] == dev]
        probe = files[0].path if files else hp(CUSTOM_GUEST_ROOT) / held[0]["hotel"] if held else vm_root()
        avail, reserve = fs_avail(probe), led.reserve_bytes(dev)
        grow = sum(f.remaining() for f in files)
        filesystems.append({"device": dev, "avail_mib": mib(avail), "growth_mib": mib(grow),
                            "reserve_mib": mib(reserve), "left_mib": mib(avail - grow - reserve),
                            # Already out of avail: shown, not subtracted twice.
                            "custom_guest_mib": mib(sum(f["bytes"] for f in held)),
                            "files": [{"path": str(f.path), "owner": f.owner,
                                       "growth_mib": mib(f.remaining())} for f in files]})
        if dev == vm_dev:
            # All VM disks together, at full size, as the broker counts them: what is free now, less the
            # kits' growth and the reserve, plus what the VMs already hold.
            vm_held = sum(v.disk_gib * GIB - growth(v.disk, v.disk_gib * GIB) for v in led.vms
                          if device_of(v.disk) == dev)
            kit_grow = sum(f.remaining() for f in files if f.owner.startswith("kit:"))
            vm_disk_share = (avail - kit_grow - reserve + vm_held) // GIB
    share = {
        "vcpus": None if h.threads is None else h.threads - HOST_THREADS - kits_cpu,
        "mem_gib": None if h.mem_total_kib is None
        else (h.mem_total_kib - MEM_RESERVE_GIB * KIB_PER_GIB - kits_mem) // KIB_PER_GIB,
        "asids": h.asid_capacity - len(led.kits),
        "disk_gib": vm_disk_share,
    }
    out = {
        "enforced": enforced(),
        "host": {"mem_total_mib": None if h.mem_total_kib is None else h.mem_total_kib // KIB_PER_MIB,
                 "mem_available_mib": None if h.mem_available_kib is None else h.mem_available_kib // KIB_PER_MIB,
                 "threads": h.threads, "asid_capacity": h.asid_capacity, "asid_current": h.asid_current},
        "rules": {"mem_reserve_gib": MEM_RESERVE_GIB, "guest_overhead_mib": GUEST_OVERHEAD_MIB,
                  "host_threads": HOST_THREADS, "vm_min_host_free_gib": VM_MIN_HOST_FREE_GIB},
        "kits": [{"name": k.name, "source": k.source, "unit": k.unit, "env": k.env, "dirs": k.dirs,
                  "vcpus": k.vcpus, "mem_gib": k.mem_gib, "scratch_gib": k.scratch_gib, "data_gib": k.data_gib,
                  "active": k.active,
                  # Open install records: a confirmed install of the kit drops them all.
                  "open_installs": [f.stem.rpartition(".")[2] for f in open_records(k.name)]} for k in led.kits],
        "unaccounted": led.unaccounted + led.vm_unaccounted,
        "vms": [{"name": v.name, "vcpus": v.vcpus, "mem_gib": v.mem_gib, "disk_gib": v.disk_gib,
                 "active": v.active, "enabled": v.enabled, "holds_compute": v.holds} for v in led.vms],
        "commit": {"mem_mib": led.mem_commit_kib() // KIB_PER_MIB,
                   "vcpus": led.cpu_commit(),
                   "asids": led.asid_commit()},
        "filesystems": filesystems,
        "vm_share": share,
        "custom_guest_host": custom_guest_reasons(),
        "custom_guest_folders": [{k: f[k] for k in ("hotel", "launch", "bytes")} for f in folders],
        # The memory watch's last status as it wrote it (snp-capacity-watch.timer); the broker shows it.
        "watch": watch_file(),
    }
    if broker:
        over = []
        if "max_vcpus" in broker and (share["vcpus"] is None or broker["max_vcpus"] > share["vcpus"]):
            over.append("max_vcpus")
        if "max_mem_gib" in broker:
            # Each VM adds the overhead too; at most one VM per ASID and per vCPU.
            most_vms = max(0, min(share["asids"], broker.get("max_vcpus", share["asids"])))
            need = broker["max_mem_gib"] + -(-most_vms * GUEST_OVERHEAD_MIB // 1024)
            if share["mem_gib"] is None or need > share["mem_gib"]:
                over.append("max_mem_gib")
        if "max_disk_gib" in broker and (share["disk_gib"] is None or broker["max_disk_gib"] > share["disk_gib"]):
            over.append("max_disk_gib")
        out["broker_check"] = {"ok": not over, "over": over, "config": broker}
    return out


USAGE = ("usage: vm_capacity.py assess-kit [--install-id ID] [--data-reset] <sealed.env>"
         " | commit-kit --install-id ID <sealed.env>   (the read is vm-ctl.sh capacity)")


def main(argv: list[str]) -> int:
    load_history_reader()
    cmd, args = (argv[0], list(argv[1:])) if argv else ("", [])
    install_id, reset = None, False
    while args[:1] in (["--install-id"], ["--data-reset"]):
        if args[0] == "--data-reset":
            reset, args = True, args[1:]
        elif len(args) >= 2:
            install_id, args = args[1], args[2:]
        else:
            args = []
    if (cmd not in ("assess-kit", "commit-kit") or len(args) != 1
            or (cmd == "commit-kit" and (install_id is None or reset))):
        print(USAGE, file=sys.stderr)
        return 2
    try:
        if cmd == "assess-kit":
            res = assess_kit(args[0], data_reset=reset, install_id=install_id)
        else:
            res = commit_kit(args[0], install_id)
    except CapacityRefusal as e:
        print(f"sealed: VM host ledger: not enough {e.resource}: {e.detail}", file=sys.stderr)
        return 1
    except CapacityBusy as e:
        print(f"sealed: VM host ledger busy: {e}", file=sys.stderr)
        return 1
    except (OSError, UnicodeDecodeError, ValueError) as e:
        print(f"sealed: VM host ledger: {args[0]}: {e}", file=sys.stderr)
        return 1
    # stdout carries only the install id (install-sealed.sh keeps it for its commit); the log is stderr.
    if cmd == "commit-kit":
        print(f"[sealed] VM host ledger: install {install_id} of {res['kit']} committed; open records dropped:"
              f" {' '.join(res['dropped'])}; the kit counts its installed size", file=sys.stderr)
    else:
        what = ("with a fresh data volume next to data.raw.prev" if reset
                else f"with {res['vms']} VM(s) and {res['kits']} kit(s)")
        print(f"[sealed] VM host ledger: room for {res['kit']} {what}; recorded as install {res['install_id']}",
              file=sys.stderr)
        print(res["install_id"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
