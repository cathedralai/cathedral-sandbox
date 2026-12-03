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
- Extra SNP guests: an SNP guest that is neither a kit nor a VM (the SN94 miner guest,
  cathedral-sn94-miner-guest.service) counts only when the operator declares it in the host file
  (extra_snp_guests, below). A declared guest counts its memory, its vCPUs and one ASID in the
  commit while systemd says its unit is enabled or active: an enabled guest that is stopped for
  maintenance comes back, so it keeps its room, as a stopped kit does. Only a unit proven both
  disabled and inactive counts nothing. Unknown unit state keeps its room. It owns an ASID (the
  live check) only while its unit is active. A guest that is not declared is never guessed: its
  ASID stays asid_unaccounted.
- A kit unit, env file or record that cannot be read refuses every VM create and start
  (resource kit_unaccounted): the ledger never guesses a size. So does an extra_snp_guests entry
  that does not parse, and a host file that is not JSON.

Rules (spec section 9 table), on create (commit) and start (live):
- memory: create and start, kits + the VMs that hold compute + the extra guests that hold + this
  VM once, each plus GUEST_OVERHEAD_MIB, plus the 32 GiB reserve (install-sealed.sh) <= MemTotal less
  the CMA pages of /proc/zoneinfo (vm_mem_cap_kib): SNP guest memory cannot use CMA, and Ubuntu 7.0
  kernels hold about 49 GiB of KHO scratch there. The VM share is cut the same way. A kit's own
  assess still counts to MemTotal (its guard rule reads the scratch).
  Start also needs MemAvailable >= mem + overhead + reserve while the guest guard below only warns.
  An enabled VM is committed before QEMU allocates, so two starts in a row cannot both pass on
  memory the first has not taken yet.
- the guest guard, memory against what the host can back (sweeper spec PR 6): every RUNNING SNP
  guest at its declared size (QEMUs of any unit; VMs that hold compute, a start in flight) plus the
  new one <= touched + available (snp_model: KHO scratch and zone min left out). A stopped kit is
  not counted: it has touched nothing and starts only through install-sealed.sh, which checks it
  then. With the guard enforced, a start needs available (headroom plus reclaimable cache) >= mem +
  overhead + reserve instead of MemAvailable. A kit roll that does not grow the kit is never
  refused on this rule; it warns. WARN ONLY by default: it refuses only while
  /etc/cathedral/snp-guest-guard.enforce exists (GUARD_ENFORCE), on Toby's word per host.
- disk, per file system (by device): avail minus the remaining growth of every sparse file on it
  (logical size minus allocated: VM disks, kit scratch.raw and data.raw) minus the new VM's full
  size >= the reserve. Start: the same without the new VM.
- SNP ASIDs: create and start, one per kit (running or not, so a stopped kit can always restart)
  plus one per VM that holds compute plus one per extra guest that holds plus this VM <=
  misc.capacity sev_es. An ASID is held by a QEMU process, so a VM whose process has not exited
  still holds its slot, and one whose launcher runs but has not allocated is already counted.
  Start then reads misc.current last: more in use than running kits plus active extra guests
  plus VMs that hold compute means an ASID owned outside the ledger, or one a stopped guest has
  not given back (resource asid_unaccounted).
- vCPU: create and start, kits + the VMs that hold compute + the extra guests that hold + this VM
  <= threads - 4 (ratio 1.0).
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

The host file's optional extra_snp_guests key declares the SNP guests outside the kits and VMs
(vm_ctl.py, vm_gates.py and launch-vm.py ignore it):
  "extra_snp_guests": [{"unit": "cathedral-sn94-miner-guest.service", "mem_gib": 8, "vcpus": 4}]
unit: a plain .service name (lowercase letters, digits, '.', '_', '-'), listed once, and not a
room-sealed- or cathedral-vm- unit (those are counted as kits and VMs already). mem_gib and vcpus:
positive integers, the guest's QEMU -m and -smp. An entry holds exactly these three keys.

The custom-guest refusal (a dedicated custom-guest host never takes a VM) always runs on create.

VM_CAPACITY_ROOT (default /) prefixes the host paths above, for tests.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import math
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
GUARD_ENFORCE = "etc/cathedral/snp-guest-guard.enforce"  # the guest guard refuses only while this exists
EXTRA_GUESTS_KEY = "extra_snp_guests"  # in the host file SWITCH (the module docstring)
EXTRA_GUEST_FIELDS = {"unit", "mem_gib", "vcpus"}
EXTRA_UNIT_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,90}\.service$")
COUNTED_UNIT_PREFIXES = ("room-sealed-", "cathedral-vm-")  # kits and VMs, counted on their own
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


# ---- extra SNP guests ------------------------------------------------------------------

@dataclass
class ExtraGuest:
    """An SNP guest the operator declared in the host file that is neither a kit nor a VM."""
    unit: str
    vcpus: int
    mem_gib: int
    active: bool = False  # systemd says the unit is active: its QEMU can own an ASID
    # Counted in the commit. True until snapshot(states=True) proves the unit disabled and inactive.
    holds: bool = True


def extra_guest(entry: object) -> ExtraGuest:
    if not isinstance(entry, dict) or set(entry) != EXTRA_GUEST_FIELDS:
        raise ValueError("an entry must hold exactly unit, mem_gib and vcpus")
    unit = entry["unit"]
    if not isinstance(unit, str) or not EXTRA_UNIT_RE.fullmatch(unit):
        raise ValueError(f"unit {unit!r} is not a plain .service name")
    if unit.startswith(COUNTED_UNIT_PREFIXES):
        raise ValueError(f"{unit} is a kit or VM unit, which the ledger counts already")
    for key in ("mem_gib", "vcpus"):
        if type(entry[key]) is not int or entry[key] < 1:
            raise ValueError(f"{unit}: {key} is not a positive integer")
    return ExtraGuest(unit=unit, vcpus=entry["vcpus"], mem_gib=entry["mem_gib"])


def extra_guests() -> tuple[list[ExtraGuest], list[dict]]:
    """The host file's extra_snp_guests. No host file or no key declares none. A host file that is
    not a JSON object, or an entry that does not parse, is unaccounted: it is never skipped."""
    path = hp(SWITCH)
    where = f"{path} {EXTRA_GUESTS_KEY}"
    try:
        doc = json.loads(path.read_text())
    except FileNotFoundError:
        return [], []
    except (OSError, UnicodeDecodeError, ValueError) as e:
        detail = "not JSON" if isinstance(e, ValueError) else f"unreadable: {type(e).__name__}"
        return [], [{"record": where, "name": "", "detail": f"the host file is {detail}"}]
    entries = doc.get(EXTRA_GUESTS_KEY, []) if isinstance(doc, dict) else None
    if not isinstance(entries, list):
        return [], [{"record": where, "name": "", "detail": "not a list in a JSON object"}]
    guests, bad = [], []
    for i, entry in enumerate(entries):
        try:
            g = extra_guest(entry)
            if any(other.unit == g.unit for other in guests):
                raise ValueError(f"{g.unit} is listed twice")
        except ValueError as e:
            bad.append({"record": where, "name": "", "detail": f"entry {i}: {e}"})
            continue
        guests.append(g)
    return guests, bad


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
    cma_kib: int | None = None  # CMA pages of the Normal and Movable zones (KHO scratch); None if unreadable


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
    try:
        cma_kib = zone_totals(parse_zoneinfo(read_text("proc/zoneinfo") or ""))["cma"] * PAGE // 1024
    except ValueError:
        cma_kib = None
    return Host(mem_total_kib=mem.get("MemTotal"), mem_available_kib=mem.get("MemAvailable"),
                threads=threads or None, asid_capacity=capacity or 0,
                asid_current=misc_value(read_text("sys/fs/cgroup/misc.current"), "sev_es"), cma_kib=cma_kib)


def vm_mem_cap_kib(h: Host) -> int | None:
    """What the VM memory rules count to: MemTotal less the CMA pages. SNP guest memory
    (guest_memfd) cannot use CMA, and Ubuntu 7.0 kernels reserve about 49 GiB there as KHO scratch
    (measured 49.15 GiB on the Chicago VM host, 3 Dec 2026), so counting to MemTotal promised VMs
    memory that only the kits' headroom could give. None when either figure is unreadable."""
    if h.mem_total_kib is None or h.cma_kib is None:
        return None
    return h.mem_total_kib - h.cma_kib


# ---- SNP memory watch (docs/specs/sweeper.md, PR 1) ----------------------------------------------

# SNP guest memory (guest_memfd) cannot use CMA pageblocks, and Ubuntu 7.0 kernels reserve about
# 49 GiB as KHO scratch that shows up as CMA, not in /proc/meminfo CmaTotal. Guests take host
# memory on first touch and never return it, so the real headroom is free pages minus CMA minus
# the zone min. This watch reads that every 30 s, compares it to what the running guests can still
# touch, and writes a level to the journal and a JSON status file. It changes nothing on the host
# and sends nothing off it.

PAGE = 4096
WATCH_STATUS = "run/cathedral/capacity-watch.json"
WATCH_SCHEMA = "cathedral.snp.capacity-watch/v1"
# DMA and DMA32 are left out because the lowmem reserve keeps Normal-zone allocations (guest
# memory) out of them on a large host.
WATCH_ZONES = ("Normal", "Movable")
WATCH_STALE_S = 180
WATCH_RATE_TAU_S = 300.0
WATCH_WARN_MIN = 60.0
WATCH_CRIT_MIN = 15.0
QEMU_DEFAULT_RAM = 128 * MIB
# Rank order, lowest first.
WATCH_LEVELS = ("OK", "WARN", "STALE", "CRIT")
WATCH_UNIT = "snp-capacity-watch"


def parse_zoneinfo(text: str) -> list[dict]:
    """One dict per zone: {"node", "zone", "fields"} with pages as values.

    Only lines of exactly two tokens, a name matching [a-z_]+ and an all-digit value, are kept,
    first value wins. That skips "pages free 123" (three tokens), "protection: (...)", "high: 3"
    (colon) and "vm stats threshold: 14". Exact names matter: kernel 7.0 adds nr_free_pages_blocks
    after nr_free_pages, and cma and nr_free_cma are different fields.
    """
    head = re.compile(r"^Node\s+(\d+),\s+zone\s+(\S+)\s*$")
    name = re.compile(r"[a-z_]+")
    zones: list[dict] = []
    cur: dict | None = None
    for line in text.splitlines():
        m = head.match(line)
        if m:
            cur = {"node": int(m.group(1)), "zone": m.group(2), "fields": {}}
            zones.append(cur)
            continue
        if cur is None:
            continue
        parts = line.split()
        if len(parts) != 2 or not name.fullmatch(parts[0]) or not parts[1].isdigit():
            continue
        cur["fields"].setdefault(parts[0], int(parts[1]))
    return zones


def zone_totals(zones: list[dict]) -> dict[str, int]:
    """Sum pages over every WATCH_ZONES zone on every node; values are pages."""
    want = ("nr_free_pages", "nr_free_cma", "min", "cma",
            "nr_zone_inactive_file", "nr_zone_active_file", "managed")
    t = {k: 0 for k in want}
    seen_normal = False
    for z in zones:
        if z["zone"] not in WATCH_ZONES:
            continue
        if z["zone"] == "Normal":
            seen_normal = True
        f = z["fields"]
        if f.get("managed", 0) > 0:
            for k in ("nr_free_pages", "nr_free_cma", "min"):
                if k not in f:
                    raise ValueError(f"zoneinfo: {z['zone']} zone on node {z['node']} has no {k}")
        for k in want:
            t[k] += f.get(k, 0)
    if not seen_normal:
        raise ValueError("zoneinfo: no Normal zone")
    return t


def parse_size(text: str, default_unit: int) -> int | None:
    """QEMU size string to bytes; K/M/G/T are binary powers, no suffix means default_unit."""
    m = re.fullmatch(r"(\d+)([KMGTkmgt]?)", text.strip())
    if not m:
        return None
    mult = {"": default_unit, "k": 1 << 10, "m": 1 << 20,
            "g": 1 << 30, "t": 1 << 40}[m.group(2).lower()]
    return int(m.group(1)) * mult


def snp_guests() -> list[dict]:
    """Running SNP guests with declared memory, cgroup and touched (charged) memory, in bytes."""
    out: list[dict] = []
    for pid in sorted(int(p) for p in os.listdir(hp("proc")) if p.isdigit()):
        try:
            raw = hp(f"proc/{pid}/cmdline").read_bytes()
        except OSError:
            continue
        argv = [a.decode(errors="replace") for a in raw.split(b"\0") if a]
        if not argv:
            continue
        if "qemu-system" not in os.path.basename(argv[0]):
            continue
        if not any("sev-snp-guest" in a for a in argv):
            continue
        declared = None
        declared_from = None
        for i, a in enumerate(argv[:-1]):
            if a == "-object" and argv[i + 1].startswith("memory-backend-"):
                for item in argv[i + 1].split(","):
                    if item.startswith("size="):
                        v = parse_size(item[len("size="):], 1)
                        if v is not None:
                            declared, declared_from = v, "memory-backend"
                break
        if declared is None:
            for i, a in enumerate(argv[:-1]):
                if a == "-m":
                    v = parse_size(argv[i + 1].split(",")[0].removeprefix("size="), MIB)
                    if v is not None:
                        declared, declared_from = v, "-m"
                    break
        if declared is None:
            declared, declared_from = QEMU_DEFAULT_RAM, "qemu-default"
        name = None
        for i, a in enumerate(argv[:-1]):
            if a == "-name":
                name = argv[i + 1].split(",")[0].removeprefix("guest=")
                break
        if name is None:
            name = f"pid-{pid}"
        cgroup = None
        cg_text = read_text(f"proc/{pid}/cgroup")
        if cg_text:
            for line in cg_text.splitlines():
                if line.startswith("0::"):
                    cgroup = line[len("0::"):].strip()
                    break
        # guest_memfd pages are charged to the QEMU's cgroup and are not in its RSS
        # (2 Dec 2026: the sum matched Unevictable within 0.5 GiB).
        touched = None
        if cgroup:
            cur = read_text("sys/fs/cgroup/" + cgroup.lstrip("/") + "/memory.current")
            if cur is not None and cur.strip().isdigit():
                touched = int(cur.strip())
        out.append({"name": name, "pid": pid, "cgroup": cgroup, "declared": declared,
                    "declared_from": declared_from, "touched": touched})
    return out


def snp_model() -> dict:
    """Headroom against what the running SNP guests can still touch; all results in bytes."""
    text = read_text("proc/zoneinfo")
    if text is None:
        raise ValueError("proc/zoneinfo unreadable")
    t = zone_totals(parse_zoneinfo(text))
    guests = snp_guests()
    h = host_facts()
    headroom = (t["nr_free_pages"] - t["nr_free_cma"] - t["min"]) * PAGE
    kho_scratch = t["cma"] * PAGE
    free_cma = t["nr_free_cma"] * PAGE
    zone_min = t["min"] * PAGE
    cma_used = max(0, t["cma"] - t["nr_free_cma"])
    # Clean file cache outside CMA can be reclaimed for guest memory; every CMA page in use is
    # assumed to be file cache, the low side.
    reclaim_credit = max(0, t["nr_zone_inactive_file"] + t["nr_zone_active_file"] - cma_used) * PAGE
    available = headroom + reclaim_credit
    declared = 0
    touched = 0
    growth = 0
    seen: set[str] = set()
    for g in guests:
        declared += g["declared"]
        if g["touched"] is None:
            growth += g["declared"]
        else:
            growth += max(0, g["declared"] - g["touched"])
            if g["cgroup"] not in seen:
                seen.add(g["cgroup"])
                touched += g["touched"]
    return {
        "mem_total": h.mem_total_kib * 1024 if h.mem_total_kib is not None else None,
        "kho_scratch": kho_scratch,
        "free_cma": free_cma,
        "zone_min": zone_min,
        "headroom": headroom,
        "reclaim_credit": reclaim_credit,
        "available": available,
        "declared": declared,
        "touched": touched,
        "growth": growth,
        "backable": touched + available,
        "overcommit": growth - available,
        "asid_capacity": h.asid_capacity,
        "asid_current": h.asid_current,
        "guests": guests,
    }


def watch(now: float | None = None) -> dict:
    """Sample once, smooth the fall rate against the previous sample, write and return the status."""
    if now is None:
        now = time.time()
    path = hp(WATCH_STATUS)
    prev = None
    try:
        p = json.loads(path.read_text())
        if isinstance(p, dict) and p.get("schema") == WATCH_SCHEMA \
                and isinstance(p.get("at"), (int, float)):
            prev = p
    except (OSError, ValueError):
        prev = None
    reasons: list[str] = []
    level = "OK"

    def raise_level(new: str) -> None:
        nonlocal level
        if WATCH_LEVELS.index(new) > WATCH_LEVELS.index(level):
            level = new

    try:
        m = snp_model()
    except (OSError, ValueError) as e:
        status = {"schema": WATCH_SCHEMA, "at": now, "level": "STALE",
                  "reasons": [f"STALE: inputs unreadable: {e}"]}
        write_atomic(path, json.dumps(status, sort_keys=True) + "\n")
        return status

    rate = None
    if prev is not None and isinstance(prev.get("available"), (int, float)):
        dt = now - prev["at"]
        if 0 < dt <= WATCH_STALE_S:
            inst = (prev["available"] - m["available"]) / dt
            if isinstance(prev.get("rate"), (int, float)):
                a = 1 - math.exp(-dt / WATCH_RATE_TAU_S)
                rate = prev["rate"] + a * (inst - prev["rate"])
            else:
                rate = inst
        elif dt > WATCH_STALE_S:
            reasons.append(f"STALE: no sample for {int(dt)} s before this one")
            raise_level("STALE")
    ttf_min = None
    if rate is not None and rate > 0:
        ttf_min = m["available"] / rate / 60 if m["available"] > 0 else 0.0
    if m["overcommit"] > 0:
        raise_level("WARN")
        reasons.append(f"STATIC: over at full touch by {m['overcommit'] / GIB:.1f} GiB")
        if ttf_min is not None:
            if ttf_min < WATCH_CRIT_MIN:
                raise_level("CRIT")
            elif ttf_min < WATCH_WARN_MIN:
                raise_level("WARN")
            reasons.append(f"DYNAMIC: full in {ttf_min:.0f} min at {rate * 60 / GIB:.1f} GiB/min")
    for g in m["guests"]:
        if g["touched"] is None:
            raise_level("WARN")
            reasons.append(f"guest {g['name']}: touched unreadable, counted at full size")
    status = {"schema": WATCH_SCHEMA, "at": now, "level": level, "reasons": reasons,
              "rate": rate, "ttf_min": ttf_min, **{k: v for k, v in m.items()}}
    write_atomic(path, json.dumps(status, sort_keys=True) + "\n")
    return status


def watch_line(status: dict) -> str:
    """One journal line; systemd reads the <N> priority prefix on stdout."""
    level = status.get("level", "OK")
    prefix = {"CRIT": "<2>", "WARN": "<4>", "STALE": "<4>"}.get(level, "<6>")
    line = f"{prefix}{WATCH_UNIT} {level}: " + \
        "; ".join(status.get("reasons") or ["guests fit at full touch"])
    if "available" in status:
        line += (f" | available {status['available'] / GIB:.1f} GiB,"
                 f" growth {status['growth'] / GIB:.1f} GiB,"
                 f" over {status['overcommit'] / GIB:+.1f} GiB")
    return line


def watch_status(now: float | None = None) -> dict:
    """Read the status file for the sweeper and operators; STALE when missing or old."""
    if now is None:
        now = time.time()
    try:
        data = json.loads(hp(WATCH_STATUS).read_text())
        age = now - data["at"]
        file_level = data.get("level", "STALE")
        file_reasons = list(data.get("reasons") or [])
    except (OSError, ValueError, TypeError, KeyError):
        return {"level": "STALE", "age_s": None, "reasons": ["STALE: no status file"]}
    if age > WATCH_STALE_S:
        return {"level": "STALE", "age_s": age,
                "reasons": [f"STALE: last sample {int(age)} s ago"] + file_reasons}
    return {"level": file_level, "age_s": age, "reasons": file_reasons}


def watch_units(kit: Path) -> dict[str, str]:
    """Systemd service and timer units for the watch."""
    service = f"""[Unit]
Description=SNP host memory watch: headroom against what the guests can still touch (read-only)
[Service]
Type=oneshot
# Never the OOM victim: guest memory is invisible to the OOM killer's ranking, so it picks small processes first.
OOMScoreAdjust=-1000
MemoryMax=64M
TimeoutStartSec=25
ExecStart=/usr/bin/python3 -I {kit}/vm_capacity.py watch
"""
    timer = """[Unit]
Description=SNP host memory watch every 30 s
[Timer]
OnBootSec=30s
OnUnitActiveSec=30s
AccuracySec=1s
[Install]
WantedBy=timers.target
"""
    return {f"{WATCH_UNIT}.service": service, f"{WATCH_UNIT}.timer": timer}


def install_watch() -> None:
    """Write the units and enable the timer; touches nothing about host or guest memory."""
    kit = Path(__file__).resolve().parent
    for name, text in watch_units(kit).items():
        write_atomic(unit_dir() / name, text)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "--now", f"{WATCH_UNIT}.timer"], check=True)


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
    extras: list[ExtraGuest] = field(default_factory=list)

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

    def held_extras(self) -> list[ExtraGuest]:
        """The declared extra SNP guests that are not proven disabled and inactive."""
        return [e for e in self.extras if e.holds]

    def mem_commit_kib(self, skip: str | None = None) -> int:
        kits = sum(k.mem_gib * KIB_PER_GIB + self.overhead_kib for k in self.kits)
        vms = sum(v.mem_gib * KIB_PER_GIB + self.overhead_kib for v in self.holding(skip))
        extras = sum(e.mem_gib * KIB_PER_GIB + self.overhead_kib for e in self.held_extras())
        return kits + vms + extras + MEM_RESERVE_GIB * KIB_PER_GIB

    def cpu_commit(self, skip: str | None = None) -> int:
        return (sum(k.vcpus for k in self.kits) + sum(v.vcpus for v in self.holding(skip))
                + sum(e.vcpus for e in self.held_extras()))

    def asid_commit(self, skip: str | None = None) -> int:
        return len(self.kits) + len(self.holding(skip)) + len(self.held_extras())

    def refuse_compute(self, vcpus: int, mem_gib: int, skip: str | None = None) -> None:
        """The commit rules for one VM of this size on top of what is held: memory, ASIDs, vCPUs."""
        h = self.host
        need = self.mem_commit_kib(skip) + mem_gib * KIB_PER_GIB + self.overhead_kib
        if h.mem_total_kib is None:
            raise CapacityRefusal("memory", "MemTotal unreadable")
        cap = vm_mem_cap_kib(h)
        if cap is None:
            raise CapacityRefusal("memory", "proc/zoneinfo unreadable: the CMA (KHO scratch) SNP guests cannot use is unknown")
        if need > cap:
            raise CapacityRefusal("memory", f"kits, VMs, extra SNP guests, overhead and reserve with this VM need"
                                            f" {gib(need, KIB_PER_GIB)} of MemTotal {gib(h.mem_total_kib, KIB_PER_GIB)}"
                                            f" less CMA (KHO scratch) {gib(h.mem_total_kib - cap, KIB_PER_GIB)}")
        held = len(self.holding(skip))
        asids = self.asid_commit(skip) + 1
        if asids > h.asid_capacity:
            raise CapacityRefusal("asid", f"{len(self.kits)} kit(s), {len(self.held_extras())} extra SNP guest(s)"
                                          f" and {held + 1} VM(s) need {asids} SNP ASIDs, misc.capacity sev_es"
                                          f" is {h.asid_capacity}")
        if h.threads is None:
            raise CapacityRefusal("vcpu", "/proc/cpuinfo unreadable")
        cpus = self.cpu_commit(skip) + vcpus
        if cpus > h.threads - HOST_THREADS:
            raise CapacityRefusal("vcpu", f"kits, VMs and extra SNP guests with this VM need {cpus} vCPUs, the limit is"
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
    extras, bad_extras = extra_guests()
    led = Ledger(kits=list(merged.values()), unaccounted=bad + bad_records + bad_extras, vms=vms,
                 vm_unaccounted=bad_vms, host=host_facts(), extras=extras)
    if states:
        for k in led.kits:
            # Unknown counts as stopped: a stopped kit keeps its ASID reserved, the larger count.
            st = unit_state(k.unit) if k.unit else None
            k.active = bool(st and st[0])
        for e in led.extras:
            # Only proven disabled and inactive frees its room; only proven active owns an ASID.
            st = unit_state(e.unit)
            e.active = bool(st and st[0])
            e.holds = st is None or st[0] or st[1]
        for v in led.vms:
            # Unknown counts as live for the others: it may hold memory and an ASID.
            st = unit_state(f"cathedral-vm-{v.name}.service")
            v.state_known = st is not None
            v.active, v.enabled = (True, True) if st is None else st
            v.holds = vm_holds(v)
    return led


def gib(kib_or_bytes: int, unit: int) -> str:
    return f"{kib_or_bytes / unit:.1f} GiB"


# ---- the guest guard (sweeper spec PR 6, section 3.2) ---------------------------------------------
# MemTotal and MemAvailable both count the KHO scratch (CMA), which SNP guest memory cannot use, and
# guests never give touched memory back. So the commit is checked against what the host can back now
# (B = touched + available, snp_model) with every SNP guest at its declared size, kit, VM or other.


def guest_model() -> dict:
    """snp_model(), or a refusal: the guard never guesses."""
    try:
        return snp_model()
    except (OSError, ValueError) as e:
        raise CapacityRefusal("memory", f"host memory model unreadable: {e}") from None


def guest_unit(cgroup: str | None) -> tuple[str | None, str | None]:
    """(kit, vm) that owns a QEMU's cgroup, from its last path part; (None, None) for any other."""
    unit = (cgroup or "").rstrip("/").rpartition("/")[2]
    if unit.endswith(".service"):
        stem = unit[: -len(".service")]
        if stem.startswith("room-sealed-"):
            return stem[len("room-sealed-"):], None
        if stem.startswith("cathedral-vm-"):
            return None, stem[len("cathedral-vm-"):]
    return None, None


def guard_enforced() -> bool:
    """The guest guard's switch. Without the file every guest guard rule only warns and the start
    keeps the MemAvailable rule of before: nothing changes on a host until Toby says so."""
    return hp(GUARD_ENFORCE).exists()


def guard(rule):
    """Run one guest guard rule: its refusal stands only while the guard is enforced; otherwise it
    is printed as a warning and None is returned."""
    try:
        return rule()
    except CapacityRefusal as e:
        if guard_enforced():
            raise
        print(f"vm_capacity: WARNING: guest guard, warn only (/{GUARD_ENFORCE} absent): {e.detail}",
              file=sys.stderr)
        return None
    except Exception as e:  # warn only: a guard that cannot run never stops what main lets through
        if guard_enforced():
            raise
        print(f"vm_capacity: WARNING: guest guard did not run (warn only): {type(e).__name__}: {e}",
              file=sys.stderr)
        return None


def guest_declared(led: Ledger, model: dict, skip_kit: str | None = None, skip_vm: str | None = None) -> int:
    """Bytes the running SNP guests declare: each QEMU at max(declared, its ledger size), plus the
    VMs that hold compute with no QEMU yet (a start in flight). A stopped kit counts nothing: it
    has touched nothing and starts only through install-sealed.sh, which checks it then."""
    kit_size = {k.name: k.mem_gib * GIB for k in led.kits}
    vm_size = {v.name: v.mem_gib * GIB for v in led.holding(skip_vm)}
    total = 0
    seen_vms: set[str] = set()
    for g in model["guests"]:
        kit, vm = guest_unit(g["cgroup"])
        if kit and kit == skip_kit:
            continue
        if vm and vm == skip_vm:
            continue
        if kit:
            total += max(g["declared"], kit_size.get(kit, 0))
        elif vm:
            seen_vms.add(vm)
            total += max(g["declared"], vm_size.get(vm, 0))
        else:
            total += g["declared"]
    for name, size in vm_size.items():
        if name not in seen_vms:
            total += size
    return total


def refuse_backable(led: Ledger, model: dict, add: int, what: str, skip_kit: str | None = None, skip_vm: str | None = None) -> None:
    """Refuse when every SNP guest at its declared size plus the new one exceeds what the host can back."""
    total = guest_declared(led, model, skip_kit=skip_kit, skip_vm=skip_vm) + add
    if total > model["backable"]:
        raise CapacityRefusal("memory", f"{what}: SNP guests would declare {gib(total, GIB)}, the host can back {gib(model['backable'], GIB)}"
                                        f" (KHO scratch and zone min left out); over by {gib(total - model['backable'], GIB)}")


def kit_backable(led: Ledger, model: dict, name: str, mem_gib: int, held_gib: int) -> dict:
    """The kit memory rule: a roll that does not grow the kit warns instead of refusing (like for like)."""
    total = guest_declared(led, model, skip_kit=name) + mem_gib * GIB
    over = total - model["backable"]
    res = {"kit": name, "declared_gib": round(total / GIB, 1), "backable_gib": round(model["backable"] / GIB, 1),
           "over_gib": round(over / GIB, 1), "warning": None}
    if over > 0:
        if mem_gib > held_gib:
            raise CapacityRefusal("memory", f"kit {name} at {mem_gib} GiB: SNP guests would declare {gib(total, GIB)}, the host can back"
                                            f" {gib(model['backable'], GIB)}; over by {gib(over, GIB)}")
        res["warning"] = (f"kit {name} rolls at {mem_gib} GiB on a host over at full touch by {gib(over, GIB)}:"
                          " allowed (like for like), shrink a guest")
    return res


def running_gib(model: dict, name: str) -> int:
    """GiB the kit's running QEMU declares: what it holds now. Never the unit env, which an
    install may have edited in place to a new size before it runs."""
    sizes = [g["declared"] for g in model["guests"] if guest_unit(g["cgroup"])[0] == name]
    return math.ceil(max(sizes) / GIB) if sizes else 0


def kit_memory_rule(led: Ledger, name: str, mem_gib: int, own_gib: int = 0) -> dict:
    """kit_backable with what the kit holds now: its running QEMU, or this install's own record
    on a re-assess. A stopped kit holds nothing, so its start is growth."""
    model = guest_model()
    return kit_backable(led, model, name, mem_gib, max(running_gib(model, name), own_gib))


def check_kit_memory(env_path: str) -> dict:
    """Read only kit memory check for install-sealed.sh: no lock, no record. Warn only unless the
    guard is enforced: a refusal then comes back as the warning."""
    new = kit_from_env(None, os.path.abspath(env_path), "record")
    led = snapshot(states=True)
    enforced = guard_enforced()
    try:
        res = kit_memory_rule(led, new.name, new.mem_gib)
    except CapacityRefusal as e:
        if enforced:
            raise
        res = {"kit": new.name, "warning": f"warn only, not enforced (/{GUARD_ENFORCE} absent): {e.detail}"}
    res["enforced"] = enforced
    return res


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
    guard(lambda: refuse_backable(led, guest_model(), mem_gib * GIB + GUEST_OVERHEAD_MIB * MIB, "VM create"))


def start_memory(led: Ledger, me: VM, name: str) -> None:
    """The guest guard's start rules: the commit against what the host can back, and usable memory
    now, not MemAvailable, which counts the KHO scratch that guest memory cannot use."""
    model = guest_model()
    refuse_backable(led, model, me.mem_gib * GIB + GUEST_OVERHEAD_MIB * MIB, "VM start", skip_vm=name)
    need = me.mem_gib * GIB + GUEST_OVERHEAD_MIB * MIB + MEM_RESERVE_GIB * GIB
    if model["available"] < need:
        raise CapacityRefusal("memory", f"usable now {gib(model['available'], GIB)} (headroom outside the KHO scratch"
                                        f" plus reclaimable cache) is under {gib(need, GIB)} (guest, overhead and reserve)")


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
    led.refuse_compute(me.vcpus, me.mem_gib, skip=name)
    if guard_enforced():
        start_memory(led, me, name)
    else:
        guard(lambda: start_memory(led, me, name))  # warns only
        h = led.host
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
    no unit yet (install-sealed.sh writes and starts it outside the capacity lock), a declared
    extra SNP guest whose unit is active, and a VM that holds compute. A stopped kit keeps a slot
    in the commit and owns none. An SNP guest the host file does not declare is never an owner."""
    return (sum(k.active or k.unit is None for k in led.kits) + sum(e.active for e in led.extras)
            + len(led.holding(skip=skip)))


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
                                              f" {owners} running kit(s), declared extra SNP guest(s) and"
                                              f" VM(s) that can own one")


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
        own_gib = 0
        mine = Kit(**{**new.__dict__, "dirs": list(new.dirs)})
        for k in kit_units()[0]:
            if k.name == new.name:
                merge_kit(mine, k)
        if install_id is not None:
            own = next((k for k in kit_records()[0] if k.name == new.name and k.install_id == install_id), None)
            if own is None:
                raise ValueError(f"no open record {record_path(new.name, install_id)}")
            merge_kit(mine, own)
            own_gib = own.mem_gib  # judged by this install's first assess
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
        memory = guard(lambda: kit_memory_rule(led, new.name, check.mem_gib, own_gib))
        for d in check.dirs:
            left, avail, grow, reserve = led.fs_left(Path(d))
            if left < 0:
                raise CapacityRefusal("disk", f"{d}: avail {gib(avail, GIB)} less the growth of every kit and VM"
                                              f" disk {gib(grow, GIB)} is under the {gib(reserve, GIB)} reserve")
        # vCPUs and ASIDs: only an install that raises the commit is refused, so a roll of a kit
        # at its size always goes through, whatever the host already carries.
        cpus, asids = led.cpu_commit(), led.asid_commit()
        if asids > asids_before and asids > h.asid_capacity:
            raise CapacityRefusal("asid", f"kits and the VMs and extra SNP guests that hold compute need {asids}"
                                          f" SNP ASIDs, misc.capacity sev_es is {h.asid_capacity}")
        if cpus > cpus_before and (h.threads is None or cpus > h.threads - HOST_THREADS):
            raise CapacityRefusal("vcpu", f"kits and the VMs and extra SNP guests that hold compute need {cpus}"
                                          f" vCPUs, the limit is"
                                          f" {h.threads} threads less {HOST_THREADS}")
        write_atomic(record_path(new.name, install_id),
                     json.dumps(kit_record(mine, install_id), sort_keys=True) + "\n")
    return {"kit": new.name, "install_id": install_id, "recorded": True, "vms": len(led.vms), "kits": len(led.kits),
            "memory_warning": memory["warning"] if memory else None}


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
    # The VM share is what is left after the kits and the extra SNP guests that hold.
    kits_mem = sum(k.mem_gib * KIB_PER_GIB + led.overhead_kib for k in led.kits)
    kits_mem += sum(e.mem_gib * KIB_PER_GIB + led.overhead_kib for e in led.held_extras())
    kits_cpu = sum(k.vcpus for k in led.kits) + sum(e.vcpus for e in led.held_extras())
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
        "mem_gib": None if vm_mem_cap_kib(h) is None
        else (vm_mem_cap_kib(h) - MEM_RESERVE_GIB * KIB_PER_GIB - kits_mem) // KIB_PER_GIB,
        "asids": h.asid_capacity - len(led.kits) - len(led.held_extras()),
        "disk_gib": vm_disk_share,
    }
    out = {
        "enforced": enforced(),
        "host": {"mem_total_mib": None if h.mem_total_kib is None else h.mem_total_kib // KIB_PER_MIB,
                 "mem_available_mib": None if h.mem_available_kib is None else h.mem_available_kib // KIB_PER_MIB,
                 "cma_mib": None if h.cma_kib is None else h.cma_kib // KIB_PER_MIB,
                 "threads": h.threads, "asid_capacity": h.asid_capacity, "asid_current": h.asid_current},
        "rules": {"mem_reserve_gib": MEM_RESERVE_GIB, "guest_overhead_mib": GUEST_OVERHEAD_MIB,
                  "host_threads": HOST_THREADS, "vm_min_host_free_gib": VM_MIN_HOST_FREE_GIB},
        "kits": [{"name": k.name, "source": k.source, "unit": k.unit, "env": k.env, "dirs": k.dirs,
                  "vcpus": k.vcpus, "mem_gib": k.mem_gib, "scratch_gib": k.scratch_gib, "data_gib": k.data_gib,
                  "active": k.active,
                  # Open install records: a confirmed install of the kit drops them all.
                  "open_installs": [f.stem.rpartition(".")[2] for f in open_records(k.name)]} for k in led.kits],
        "extra_snp_guests": [{"unit": e.unit, "vcpus": e.vcpus, "mem_gib": e.mem_gib, "active": e.active,
                              "holds_compute": e.holds} for e in led.extras],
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
         " | commit-kit --install-id ID <sealed.env>   (the read is vm-ctl.sh capacity)"
         " | check-kit-memory <sealed.env>"
         " | watch | watch-status | install-watch")


def main(argv: list[str]) -> int:
    # The watch must not import vm_ctl.py, so these run before load_history_reader().
    if argv == ["watch"]:
        try:
            status = watch()
        except OSError as e:
            print(f"<3>{WATCH_UNIT}: status not written: {e}")
            return 1
        print(watch_line(status))
        return 0
    if argv == ["watch-status"]:
        print(json.dumps(watch_status(), sort_keys=True))
        return 0
    if argv == ["install-watch"]:
        install_watch()
        return 0
    load_history_reader()
    if argv[:1] == ["check-kit-memory"]:
        if len(argv) != 2:
            print(USAGE, file=sys.stderr)
            return 2
        try:
            res = check_kit_memory(argv[1])
        except CapacityRefusal as e:
            print(f"sealed: not enough memory on this host: {e.detail}", file=sys.stderr)
            return 1
        except Exception as e:
            if not guard_enforced():
                # Warn only: a check that cannot run never stops an install that main lets through.
                print(f"sealed: WARNING: memory check did not run (warn only): {argv[1]}:"
                      f" {type(e).__name__}: {e}", file=sys.stderr)
                print(json.dumps({"enforced": False, "warning": "memory check did not run"}, sort_keys=True))
                return 0
            if not isinstance(e, (OSError, UnicodeDecodeError, ValueError)):
                raise
            print(f"sealed: memory check: {argv[1]}: {e}", file=sys.stderr)
            return 1
        if res["warning"]:
            print(f"sealed: WARNING: {res['warning']}", file=sys.stderr)
        print(json.dumps(res, sort_keys=True))
        return 0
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
        if res.get("memory_warning"):
            print(f"sealed: WARNING: {res['memory_warning']}", file=sys.stderr)
        print(res["install_id"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
