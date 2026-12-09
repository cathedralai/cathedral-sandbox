"""Linux guest sandboxes for customer Sandbox / Image / DinD definitions.

The customer checklist defines a sandbox as an isolated Linux container or
micro-VM with its own filesystem, network and process tree, started from an OCI
image (or Dockerfile), with optional Docker-in-Docker for compose tasks.

This module talks to a real Docker daemon only. There is no fake client, no stub
guest, and no path that pretends Kata or DinD when they are absent.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
import io
import json
import math
import os
import posixpath
import re
import selectors
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from cathedral import exec_cancel
from cathedral.agent_pty import PtyProcess
from cathedral.exec_spill import StreamSpill, close_spill, open_spill, read_spill, spill_path_parts
from cathedral.image_cache import MISMATCH as _CACHE_MISMATCH
from cathedral.image_cache import ImageCache, run_idle_bounded, split_ref
from cathedral.sandbox_api import (
    CreateSandboxRequest,
    ExecRecord,
    ExecRequest,
    ExecResult,
    FileGet,
    NetworkPatch,
    PrefetchRequest,
    canonical_network_mode,
    canonical_network_policy,
    network_policy_sha256,
    ProcessHandle,
    SandboxContractError,
    SnapshotRecord,
    StatResult,
    StatusReport,
    validated_env_overlay,
    TarGet,
)
from cathedral.sandbox_egress import EgressClient
from cathedral.sandbox_image_owners import ImageOwnerStore, normalize_image_id, refuse_shared_hotel_build
from cathedral.sandbox_image_pins import ImagePinStore, hotel_ceiling_bytes, pins_path
from cathedral.sandbox_snapshot_store import (
    SnapshotIndexStore,
    api_key_sha256,
    is_valid_committed_image_id,
    is_valid_sha256_hex,
    is_valid_snapshot_id,
    resolve_safe_tar_path,
    safe_tar_relpath,
    stat_regular_nofollow,
)
from cathedral.start_commands import (
    READY_TIMEOUT_MAX_SECONDS,
    ReadyProbe,
    StartCommandsError,
    image_config_argv,
    image_digest_for_allowlist,
    load_start_commands,
    start_command_sha256,
)
from cathedral.sandbox_workspaces import WorkspaceStore
from cathedral.sandbox_quota import GIB, ROOM_IDS, QuotaUnavailable, XfsProjectQuota, pick_id
from cathedral.sandbox_owner import owner_hash, owner_id
from cathedral.sandbox_provider import (
    _LEAVING,
    DELETING_STUCK_AFTER,
    InMemorySandboxProvider,
    SandboxOpError,
    _parse_label_filters,
    _render_cmd,
    looks_like_snapshot_id,
    provider_from_environment,
    read_log_page,
    validated_log_page,
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def docker_cli_available() -> bool:
    return shutil.which("docker") is not None


def docker_daemon_ready(*, timeout_seconds: float = 2.0) -> bool:
    if not docker_cli_available():
        return False
    try:
        completed = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return completed.returncode == 0 and bool(completed.stdout.strip())


# Docker labels on every guest container. The reconcile pass uses them to find
# containers that have no live sandbox record.
LABEL_OWNER = "cathedral.sandbox.owner"
LABEL_SANDBOX_ID = "cathedral.sandbox.id"
# Customer-sealed secrets inside a room (AB#417); room-kit room_receipts.SECRETS_IN_ROOM.
SECRETS_IN_ROOM = "/run/secrets"
# In-room SNP report call (AB#1001, docs/IN_ROOM_REPORT_CALL.md). On a dedicated hotel the
# receipts front serves <CATHEDRAL_ROOM_ATTEST_DIR>/<room>/attest.sock; the room sees that
# one directory here, read-only.
ATTEST_IN_ROOM = "/run/cathedral"
# -v also removes the room's anonymous volumes. An image that declares VOLUME
# (docker:dind has VOLUME /var/lib/docker) gets one per room on the hotel data
# disk, outside the room's quota. Without -v every deleted DinD room left its
# whole image store behind until the next boot (c46-sealed-2, 19 Nov 2026:
# 99 of 100 GiB). Named volumes are never removed by -v; rooms get none.
ROOM_RM_FLAGS = ("-f", "-v")
SECRETS_DROP_TRIES = 5  # rmtree again while a write of the receipts front races a retire


def _fresh_room_dir(path: Path, code: str, message: str) -> None:
    """A new, empty per-room directory: nothing from an earlier room survives."""
    shutil.rmtree(path, ignore_errors=True)
    try:
        path.mkdir(mode=0o755)
        path.chmod(0o755)  # the room's own user may not be root
    except OSError as exc:
        raise SandboxOpError(code, 503, message, retry_after=30) from exc


def _remove_room_dir(path: Path) -> None:
    """rmtree until the directory is gone.

    The receipts front may add a file (a secret, a socket) while rmtree runs, and then
    the last rmdir fails (ENOTEMPTY, ignored). Try again a few times; reconcile drops
    whatever is still left.
    """
    for _ in range(SECRETS_DROP_TRIES):
        shutil.rmtree(path, ignore_errors=True)
        if not os.path.lexists(path):
            return


def _env_int(name: str, default: int, *, minimum: int = 0) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(int(raw), minimum)
    except ValueError:
        return default


def _env_float(name: str, default: float, *, minimum: float = 0.0) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(float(raw), minimum)
    except ValueError:
        return default


DIND_DOCKERD_ARGS_DEFAULT = (
    "--host=unix:///var/run/docker.sock",
    "--default-address-pool",
    "base=172.28.0.0/16,size=24",
)


# AB#920: the liveness docker ps answers within this or is skipped for one window.
LIVENESS_PS_TIMEOUT_SECONDS = 2.0
# The label the receipts front puts on a pool (ready room) create
# (room-kit/room_receipts.py POOL_LABEL).
POOL_LABEL = "cathedral_pool"


@dataclass(frozen=True)
class DindConfig:
    """Operator settings for Docker-in-Docker guests.

    CATHEDRAL_DIND_RUNTIME: OCI runtime for DinD guests (for example
    runsc-netraw, a runsc entry with --net-raw). Not used with Kata.
    CATHEDRAL_DIND_DOCKERD_ARGS: inner dockerd arguments (shell words). They
    replace the default arguments.
    CATHEDRAL_DIND_ENV: extra guest environment as shell words of KEY=VALUE.
    """

    runtime: str | None = None
    dockerd_args: tuple[str, ...] = DIND_DOCKERD_ARGS_DEFAULT
    env: tuple[tuple[str, str], ...] = ()

    @classmethod
    def from_env(cls) -> "DindConfig":
        raw_args = os.environ.get("CATHEDRAL_DIND_DOCKERD_ARGS", "").strip()
        env: list[tuple[str, str]] = []
        for word in shlex.split(os.environ.get("CATHEDRAL_DIND_ENV", "")):
            key, sep, value = word.partition("=")
            if not sep or not key:
                raise ValueError(f"CATHEDRAL_DIND_ENV entry is not KEY=VALUE: {word!r}")
            env.append((key, value))
        return cls(
            runtime=os.environ.get("CATHEDRAL_DIND_RUNTIME", "").strip() or None,
            dockerd_args=tuple(shlex.split(raw_args)) if raw_args else DIND_DOCKERD_ARGS_DEFAULT,
            env=tuple(env),
        )


def runtime_has_kernel_isolation(runtime: str) -> bool:
    """True for OCI runtimes that put a separate kernel under the guest.

    runsc (gVisor) runs a user-space kernel; Kata runs a micro-VM. runc shares
    the host kernel.
    """
    name = runtime.strip().lower()
    return name.startswith("runsc") or "kata" in name


def runtime_is_gvisor(runtime: str | None) -> bool:
    """True for runsc and its variants (per-room tunables, runsc-netraw)."""
    return bool(runtime) and runtime.strip().lower().startswith("runsc")


# A gVisor room is one host cgroup holding the sentry (runsc-sandbox), the
# gofer and one systrap stub process per application address space. The
# sentry writes the bytes a read() returns into the application's memory
# itself, so a process that reads a lot (`head -c 6G /dev/zero | tail`)
# grows the sentry's resident set, not its own stub's. At the room's memory
# limit the host OOM killer then picks the sentry and the whole room dies
# (AB#238). Inside gVisor nothing can stop that: its memory cgroup files are
# stubs and it has no OOM killer of its own. runsc copies the room's
# oom_score_adj to the sentry and the gofer only; the stubs keep their own
# (1), so with -1000 the host kills the runaway application's stub, gVisor
# ends that process, and the room lives on.
ROOM_KERNEL_OOM_GUARD = ("--oom-score-adj", "-1000")
# How long an exec answer waits for docker to catch up with a room killed
# under it, and how often it asks (DockerClient.container_death).
ROOM_DEATH_SETTLE_SECONDS = 3.0
ROOM_DEATH_POLL_SECONDS = 0.25

# AB#1162: a room can hang its own sentry. On 2 Dec a room's FUSE server, run under
# `unshare -Urm`, answered a rename cycle; from then on every exec and every docker kill of
# that room timed out, as both reach the room through the sentry, and its delete never
# confirmed until a guest restart 48 h later. The guest ends such a room without the sentry:
# SIGKILL to the room's runsc host processes. runsc gives them these argv[0] names, and the
# argv of each carries the room's full container id (the bundle path, the sandbox id).
RUNSC_HOST_PROCESS_NAMES = ("runsc-sandbox", "runsc-gofer")
_FULL_CONTAINER_ID = re.compile(r"[0-9a-f]{64}")
FORCE_KILL_POLL_SECONDS = 0.2


def _proc_start_time(proc: Path, pid: int) -> str | None:
    """Start time of a live process (field 22 of /proc/<pid>/stat); None once gone or a zombie.

    A pid whose start time changed is another process: the one asked about is gone.
    """
    try:
        line = (proc / str(pid) / "stat").read_text()
    except OSError:
        return None
    # The command name (field 2) may hold spaces and ")": the fields after it follow the last ")".
    fields = line.rpartition(")")[2].split()
    if len(fields) < 20 or fields[0] in ("Z", "X"):
        return None
    return fields[19]


def _proc_readable(proc: Path) -> bool:
    """True when *proc* lists at least one process: an absent or unreadable /proc proves nothing gone."""
    try:
        return any(e.name.isdigit() for e in proc.iterdir())
    except OSError:
        return False


def runsc_room_processes(container_id: str, *, proc: Path = Path("/proc")) -> dict[int, str]:
    """pid -> start time of each runsc host process (sentry, gofer) of the room *container_id*.

    Empty for anything but a full 64-hex container id, so a short ref never matches another
    room, and empty where /proc cannot be read.
    """
    if not _FULL_CONTAINER_ID.fullmatch(container_id):
        return {}
    needle = container_id.encode()
    try:
        entries = [e for e in proc.iterdir() if e.name.isdigit()]
    except OSError:
        return {}
    found: dict[int, str] = {}
    for entry in entries:
        pid = int(entry.name)
        # The start time before and after the cmdline read: the same only when both reads saw
        # one process, so a pid recycled mid-scan never pairs a sentry's argv with another start.
        before = _proc_start_time(proc, pid)
        if before is None:
            continue
        try:
            argv = (entry / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        if os.path.basename(argv[0]).decode("utf-8", "replace") not in RUNSC_HOST_PROCESS_NAMES:
            continue
        if not any(needle in arg for arg in argv[1:]):
            continue
        if _proc_start_time(proc, pid) == before:
            found[pid] = before
    return found


def _sigkill_pinned(proc: Path, pid: int, start: str) -> None:
    """SIGKILL *pid* only while it is the process that started at *start*.

    The pidfd pins one process: once it is open a recycled pid cannot take the signal, and
    the start time read after the open proves the pinned process is the one scanned. A
    process gone or replaced is skipped. PermissionError: the kernel refused the signal.
    """
    try:
        fd = os.pidfd_open(pid)
    except ProcessLookupError:
        return
    try:
        if _proc_start_time(proc, pid) != start:
            return
        try:
            signal.pidfd_send_signal(fd, signal.SIGKILL)
        except ProcessLookupError:
            pass
    finally:
        os.close(fd)


def kill_runsc_room(
    container_id: str,
    *,
    timeout: float,
    proc: Path = Path("/proc"),
    kill: Callable[[Path, int, str], None] = _sigkill_pinned,
    seen: dict[int, str] | None = None,
) -> str:
    """SIGKILL a room's runsc sentry and gofer from the guest, then wait up to *timeout* for them to go.

    One word for the log: "killed" (found, signalled, all gone), "not_found" (no runsc
    process names this container: not a gVisor room, or already gone), "refused" (the kernel
    refused a signal: the API unit lacks CAP_KILL) or "outlived" (one still ran at *timeout*).

    *seen* is this room's memory across drains: pid -> start time of every runsc process an
    earlier call found; this call adds what it finds. When this call finds none and every
    process in a non-empty *seen* is gone from a readable /proc, the answer is "gone": the
    processes that were the room have ended since (a sentry that outlived the wait of an
    earlier call). Only "killed" and "gone" prove the room's CPU and memory are free.
    """
    targets = runsc_room_processes(container_id, proc=proc)
    if seen is not None:
        seen.update(targets)
    if not targets:
        if seen and _proc_readable(proc) and not any(
            _proc_start_time(proc, pid) == start for pid, start in seen.items()
        ):
            return "gone"
        return "not_found"
    refused = False
    for pid, start in targets.items():
        try:
            kill(proc, pid, start)
        except PermissionError:
            refused = True
    if refused:
        return "refused"
    deadline = time.monotonic() + timeout
    while any(_proc_start_time(proc, pid) == start for pid, start in targets.items()):
        if time.monotonic() >= deadline:
            return "outlived"
        time.sleep(FORCE_KILL_POLL_SECONDS)
    return "killed"


# The image probe (AB#732): the same checks as the single probes, in one sh.
# bash: `bash -c :` runs. timeout: GNU `timeout 5 true` first, then BusyBox
# `timeout -t 5 true`, as _timeout_form tries them. Only "true" and ":" run.
IMAGE_PROBE_SCRIPT = (
    "b=0; t=none; "
    "if bash -c : >/dev/null 2>&1; then b=1; fi; "
    "if timeout 5 true >/dev/null 2>&1; then t=gnu; "
    "elif timeout -t 5 true >/dev/null 2>&1; then t=busybox; fi; "
    'echo "cathedral-image-probe bash=$b timeout=$t"'
)
_IMAGE_PROBE_LINE = re.compile(r"cathedral-image-probe bash=([01]) timeout=(gnu|busybox|none)")


def parse_image_probe(code: int, out: str) -> tuple[bool, str] | None:
    """(has_bash, timeout form) from the probe's answer; None when it cannot be read."""
    if code != 0:
        return None
    match = _IMAGE_PROBE_LINE.fullmatch(out.strip())
    if match is None:
        return None
    return match.group(1) == "1", match.group(2)


# Official Docker Hub "docker" library images with a DinD tag: dind, <ver>-dind,
# optionally -rootless and/or -alpine<ver>, optionally pinned by digest.
_OFFICIAL_DIND_IMAGE_RE = re.compile(
    r"^(?:(?:docker\.io|index\.docker\.io)/)?(?:library/)?docker:"
    r"(?:[0-9][0-9a-z._]*-)?dind(?:-rootless)?(?:-alpine[0-9.]+)?"
    r"(?:@sha256:[0-9a-f]{64})?$"
)


def is_dind_image(image: str) -> bool:
    """True when the image is a Docker-in-Docker base used for compose tasks.

    A DinD image starts --privileged (inside the room runtime). By default any
    reference holding "docker:" and "dind" counts, as before.
    CATHEDRAL_DIND_STRICT_IMAGES=1 (F-17) narrows that to the official Docker
    Hub docker library DinD tags plus the exact references listed in
    CATHEDRAL_DIND_IMAGE_ALLOWLIST (comma separated); any other image then
    starts as a plain room.
    """
    lowered = image.strip().lower()
    if not lowered:
        return False
    if os.environ.get("CATHEDRAL_DIND_STRICT_IMAGES") != "1":
        return "docker:" in lowered and "dind" in lowered
    if _OFFICIAL_DIND_IMAGE_RE.fullmatch(lowered) is not None:
        return True
    allow_raw = os.environ.get("CATHEDRAL_DIND_IMAGE_ALLOWLIST", "")
    allowed = {entry.strip().lower() for entry in allow_raw.split(",") if entry.strip()}
    return lowered in allowed


class RoomNetworkPool:
    """Spread guests with a network over several Docker bridge networks.

    One Linux bridge takes at most 1,024 ports ("exchange full"), so one
    network holds at most about 1,000 guests. With a pool, every guest with
    network "public" goes to the least used pool network that has a free
    port. Guests with network "none" or "allowlist" use no port.

    Settings (all optional; with CATHEDRAL_ROOM_NETWORKS unset or 0 the pool
    is off and guests use the daemon's default bridge, as before):
    CATHEDRAL_ROOM_NETWORKS: number of networks.
    CATHEDRAL_ROOM_NETWORK_SIZE: guests per network (default 1000, max 1023).
    CATHEDRAL_ROOM_NETWORK_PREFIX: Docker network name prefix (default
      "cathedral-room"); networks are <prefix>-0, <prefix>-1, ...
    CATHEDRAL_ROOM_NETWORK_SUBNETS: comma-separated subnets, one per network.
    CATHEDRAL_ROOM_NETWORK_BRIDGE_PREFIX: Linux bridge name prefix; bridge i
      is <prefix><i> (so the host firewall can name it).
    CATHEDRAL_ROOM_NETWORK_DNS: name servers (space or comma separated). On a
      user-defined network Docker points the guest at its embedded resolver
      127.0.0.11, which gVisor guests cannot reach. With this set, each guest
      on a room network gets its own resolv.conf with these servers.
    A missing network is created; an existing one is reused.
    """

    MAX_PORTS = 1023

    def __init__(
        self,
        *,
        count: int,
        size: int = 1000,
        prefix: str = "cathedral-room",
        subnets: tuple[str, ...] = (),
        bridge_prefix: str | None = None,
        dns: tuple[str, ...] = (),
    ) -> None:
        if subnets and len(subnets) != count:
            raise ValueError("CATHEDRAL_ROOM_NETWORK_SUBNETS needs one subnet per network")
        self.size = max(1, min(size, self.MAX_PORTS))
        self.names = [f"{prefix}-{i}" for i in range(count)]
        self.subnets = subnets
        self.bridge_prefix = bridge_prefix
        self.dns = dns
        self.used: dict[str, int] = {n: 0 for n in self.names}
        self._lock = threading.Lock()
        self._ready = False

    @classmethod
    def from_env(cls) -> "RoomNetworkPool | None":
        count = _env_int("CATHEDRAL_ROOM_NETWORKS", 0)
        if count <= 0:
            return None
        subnets = tuple(s.strip() for s in os.environ.get("CATHEDRAL_ROOM_NETWORK_SUBNETS", "").split(",") if s.strip())
        return cls(
            count=count,
            size=_env_int("CATHEDRAL_ROOM_NETWORK_SIZE", 1000, minimum=1),
            prefix=os.environ.get("CATHEDRAL_ROOM_NETWORK_PREFIX", "").strip() or "cathedral-room",
            subnets=subnets,
            bridge_prefix=os.environ.get("CATHEDRAL_ROOM_NETWORK_BRIDGE_PREFIX", "").strip() or None,
            dns=tuple(os.environ.get("CATHEDRAL_ROOM_NETWORK_DNS", "").replace(",", " ").split()),
        )

    @property
    def capacity(self) -> int:
        return self.size * len(self.names)

    def ensure(self, client: "DockerClient") -> None:
        """Create missing networks once; count guests already attached."""
        with self._lock:
            if self._ready:
                return
            for i, name in enumerate(self.names):
                found = client.run(["docker", "network", "inspect", "--format", "{{len .Containers}}", name], timeout=30.0)
                if found.returncode == 0:
                    try:
                        self.used[name] = int((found.stdout or "0").strip() or 0)
                    except ValueError:
                        self.used[name] = 0
                    continue
                argv = ["docker", "network", "create", "--driver", "bridge"]
                if self.subnets:
                    argv += ["--subnet", self.subnets[i]]
                if self.bridge_prefix:
                    argv += ["-o", f"com.docker.network.bridge.name={self.bridge_prefix}{i}"]
                created = client.run(argv + [name], timeout=60.0)
                if created.returncode != 0:
                    raise SandboxOpError(
                        "network_setup_failed",
                        502,
                        f"docker network create {name} failed: {(created.stderr or '').strip()[:300]}",
                        retry_after=30,
                    )
            self._ready = True

    def acquire(self) -> str:
        """Reserve one port on the least used network with a free port."""
        with self._lock:
            free = [n for n in self.names if self.used[n] < self.size]
            if not free:
                raise SandboxOpError(
                    "network_capacity_exhausted",
                    503,
                    f"all {len(self.names)} room networks are full ({self.capacity} guests with a network); "
                    "retry later or use network none",
                    retry_after=10,
                )
            name = min(free, key=lambda n: self.used[n])
            self.used[name] += 1
            return name

    def release(self, name: str | None) -> None:
        if not name:
            return
        with self._lock:
            if name in self.used and self.used[name] > 0:
                self.used[name] -= 1

    def recount(self, held: Iterable[str | None]) -> None:
        """Reset usage from the networks that live guests and queued removals hold."""
        counts = {n: 0 for n in self.names}
        for name in held:
            if name in counts:
                counts[name] += 1
        with self._lock:
            self.used = counts

    def document(self) -> dict[str, Any]:
        with self._lock:
            return {"networks": dict(self.used), "size": self.size, "capacity": self.capacity,
                    "used": sum(self.used.values())}


@dataclass
class GuestRecord:
    sandbox_id: str
    container_id: str
    image: str
    dind: bool
    work_mount: Path
    network_mode: str = "public"
    network: str | None = None  # room network that holds the guest's port (pool only)
    # The guest has a network interface (a bridge port). With an egress daemon
    # its policy can switch live; a guest started with "none" has no interface.
    attached: bool = True
    policy: dict[str, Any] | None = None  # canonical policy the egress daemon applied
    policy_sha256: str | None = None
    guest_processes: dict[str, Path] = field(default_factory=dict)
    # How this guest's image runs a command under a time limit: "gnu"
    # (timeout N), "busybox" (timeout -t N) or "none". None: not probed yet.
    timeout_form: str | None = None
    # Whether the image can run ``bash``. None: not probed yet.
    has_bash: bool | None = None
    # Whether the image can run ``sh`` (the cancel wrapper needs it). None: not probed yet.
    has_sh: bool | None = None
    # The one-exec image probe (AB#732) has run (a paused refusal aside), so it is not asked again.
    image_probed: bool = False
    # (owner, name, path, version_on_delete) of the mounted workspace (#305).
    workspace: tuple[str, str, str, bool] | None = None
    # Owner of the room (sandbox_owner.owner_id). The egress proxy reads the
    # room's secrets under its hash (#304).
    owner: str | None = None
    # Per-room tunables the room started under (room_tunables.room_view), or None.
    tunables: dict[str, Any] | None = None
    # AB#709: argv the hotel started when start:image was used; None for sleep infinity.
    start_command: tuple[str, ...] | None = None
    # AB#414: the room's env overlay, set after create only through a sealed envelope
    # the receipts front opened. Merged under each exec's own env; never in a doc or log.
    env_overlay: dict[str, str] = field(default_factory=dict, repr=False)
    # AB#791: unix ns of the room's first customer-sealed secret install (a file
    # or a non-empty env overlay), taken before the install lands. Set once; from
    # it on the room's entrypoint log is withheld. None: never sealed.
    sealed_since_ns: int | None = None
    # Task 104b: root (base_image_key, base_image_bytes) inherited on fork from a snapshot,
    # preserved even if the parent snapshot is deleted before this room is snapshotted.
    snapshot_base: tuple[str, int] | None = None


# A room's exec output, process log and the API's own log record are capped
# here: the API reads a room's bytes into memory, and a room is not trusted
# with the API's memory. The hotel's catalog states this limit.
EXEC_OUTPUT_CAP = 16 * 1024 * 1024
BUILD_CONTEXT_CAP = 256 << 20
BUILD_CONTEXT_EXPANDED_CAP = 1 << 30

# docker run errors that name the request, not the hotel.
_GUEST_START_FAULTS = (
    ("executable file not found", "invalid_entrypoint"),
    ("exec format error", "invalid_entrypoint"),
    ("no such file or directory", "invalid_entrypoint"),
    ("permission denied", "invalid_entrypoint"),
    ("unable to find user", "invalid_user"),
    ("unable to find group", "invalid_user"),
    ("chdir to cwd", "invalid_workdir"),
    ("not a directory", "invalid_workdir"),
)


def _guest_start_fault(stderr: str) -> str | None:
    """The error code for a docker run failure the request caused, or None."""
    text = (stderr or "").lower()
    for needle, code in _GUEST_START_FAULTS:
        if needle in text:
            return code
    return None


# After the command exits, output still in its pipes is read for at most this long. A
# process the command left behind can hold a pipe open forever; the call must still end.
RUN_BOUNDED_EXIT_DRAIN_SECONDS = 2.0
# Exit check interval where pidfd_open is missing (non-Linux or a kernel before 5.3).
_RUN_BOUNDED_POLL_SECONDS = 0.05


def _run_bounded(
    argv,
    *,
    timeout,
    input_bytes,
    env,
    cap: int,
    on_stdout: Callable[[bytes], None] | None = None,
    on_stderr: Callable[[bytes], None] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """subprocess.run with each output stream kept to cap + 1 bytes.

    ``on_stdout`` and ``on_stderr`` see each retained chunk up to ``cap`` bytes,
    not the extra overflow byte, while the process is still running.

    One thread does all of it with a selector (AB#877): the pipes, stdin and the
    exit (a pidfd, so the answer comes when the command ends, not at a poll
    point). The old form started three helper threads per call; at 1,000
    concurrent execs that was 3,000 extra threads fighting for the GIL, and
    each start cost the request path a GIL handoff.
    """
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    out_fd, err_fd = proc.stdout.fileno(), proc.stderr.fileno()
    kept = {out_fd: bytearray(), err_fd: bytearray()}
    hooks = {out_fd: on_stdout, err_fd: on_stderr}
    deadline = None if timeout is None else time.monotonic() + timeout
    sel = selectors.DefaultSelector()
    pidfd = None
    try:
        for stream in (proc.stdout, proc.stderr):
            sel.register(stream, selectors.EVENT_READ)
        pending = memoryview(input_bytes) if input_bytes else None
        if proc.stdin is not None:
            if pending:
                os.set_blocking(proc.stdin.fileno(), False)
                sel.register(proc.stdin, selectors.EVENT_WRITE)
            else:
                _close_quietly(proc.stdin)
        try:
            pidfd = os.pidfd_open(proc.pid)
            sel.register(pidfd, selectors.EVENT_READ)
        except (AttributeError, OSError):
            pidfd = None
        drain_until = None  # set once the command has exited
        while True:
            now = time.monotonic()
            if drain_until is None and pidfd is None and proc.poll() is not None:
                drain_until = now + RUN_BOUNDED_EXIT_DRAIN_SECONDS
            readers_open = any(key.fd in kept for key in sel.get_map().values())
            if drain_until is not None and (not readers_open or now >= drain_until):
                break
            if drain_until is None and deadline is not None and now >= deadline:
                proc.kill()
                proc.wait()
                raise subprocess.TimeoutExpired(argv, timeout)
            if drain_until is not None:
                # The limit is over once the command has exited: wait for the drain only.
                limits = [drain_until - now]
            else:
                limits = [] if deadline is None else [deadline - now]
                if pidfd is None:
                    limits.append(_RUN_BOUNDED_POLL_SECONDS)
            for key, _events in sel.select(max(0.0, min(limits)) if limits else None):
                if key.fd == pidfd:
                    sel.unregister(pidfd)
                    if drain_until is None:
                        drain_until = time.monotonic() + RUN_BOUNDED_EXIT_DRAIN_SECONDS
                    continue
                if proc.stdin is not None and key.fileobj is proc.stdin:
                    try:
                        pending = pending[os.write(key.fd, pending[:65536]):]
                    except BlockingIOError:
                        continue
                    except OSError:  # the command closed its stdin
                        pending = None
                    if not pending:
                        sel.unregister(proc.stdin)
                        _close_quietly(proc.stdin)
                    continue
                chunk = os.read(key.fd, 65536)
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                buf = kept[key.fd]
                if len(buf) <= cap:
                    before = len(buf)
                    buf.extend(chunk[: cap + 1 - len(buf)])
                    publish_end = min(len(buf), cap)
                    hook = hooks[key.fd]
                    if hook is not None and publish_end > before:
                        hook(bytes(buf[before:publish_end]))
        proc.wait()
    except BaseException:
        # A hook or read failed: the command must not outlive the call.
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        raise
    finally:
        sel.close()
        if pidfd is not None:
            os.close(pidfd)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                _close_quietly(stream)
    return subprocess.CompletedProcess(argv, proc.returncode, bytes(kept[out_fd]), bytes(kept[err_fd]))


def _close_quietly(stream) -> None:
    try:
        stream.close()
    except OSError:
        pass


def _auth_pulled_path() -> Path:
    return Path(os.environ.get("CATHEDRAL_SANDBOX_AUTH_PULLED_FILE") or Path(os.environ.get("HOME", "/tmp")) / ".cathedral-auth-pulled.json")


def _load_auth_pulled() -> set[str]:
    """Images pulled with registry credentials. Kept on disk: after a restart
    a key without credentials must still not start another key's private image."""
    try:
        data = json.loads(_auth_pulled_path().read_text())
        return {x for x in data if isinstance(x, str)}
    except (OSError, ValueError):
        return set()


def _save_auth_pulled(refs: set[str]) -> None:
    try:
        path = _auth_pulled_path()
        path.write_text(json.dumps(sorted(refs)))
    except OSError:
        pass


def _gc_last_used() -> dict[str, str]:
    """Image id -> last use (UTC) from the room kit image GC state (AB#860).

    The GC writes it every run; unset, missing or unreadable: no times.
    """
    raw = os.environ.get("CATHEDRAL_IMAGE_GC_STATE", "").strip()
    if not raw:
        return {}
    try:
        images = json.loads(Path(raw).read_text()).get("images")
    except (OSError, ValueError, AttributeError):
        return {}
    if not isinstance(images, dict):
        return {}
    out = {}
    for iid, seen in images.items():
        last = seen.get("last_used") if isinstance(seen, dict) else None
        if isinstance(last, (int, float)) and last > 0:
            out[iid] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(last))
    return out


# How long a create of an image waits for that image's removal before it goes on (delete_image).
_IMAGE_DELETE_WAIT_SECONDS = 30.0
# delete_image's whole budget: its checks stop at this, and each docker image rm gets what is left (at least
# _IMAGE_RM_MIN_SECONDS, so a started removal is never cut short to a partial untag). The broker waits longer
# (imageDeleteTimeout in broker/guest_images.go).
_IMAGE_DELETE_BUDGET_SECONDS = 90.0
_IMAGE_RM_MIN_SECONDS = 5.0
# The image the health probe runs (room_health.py ROOM_PROBE_IMAGE, room-kit/versions.lock PROBE_IMAGE). The
# image GC keeps it (--keep), and so does delete_image.
_PROBE_IMAGE_DEFAULT = "alpine:3.20"
# A committed snapshot image carries this label; the image GC keeps it (room_image_gc.py OWNER_LABEL).
_SNAPSHOT_OWNER_LABEL = "cathedral.sandbox.owner"


def normalize_image_name(name: str) -> str:
    """Docker's reference normalization of *name*, so two spellings of one image compare equal.

    "alpine:3.20" and "docker.io/library/alpine:3.20" -> "docker.io/library/alpine:3.20"; "alpine" ->
    "docker.io/library/alpine:latest"; "index.docker.io/acme/x:1" -> "docker.io/acme/x:1". An image id
    (sha256:...) is returned as it is.
    """
    if not name or name.startswith("sha256:"):
        return name
    rest, at, digest = name.partition("@")
    first, slash, path = rest.partition("/")
    if slash and ("." in first or ":" in first or first == "localhost"):
        domain = "docker.io" if first == "index.docker.io" else first
    else:
        domain, path = "docker.io", rest
    if domain == "docker.io" and "/" not in path:
        path = "library/" + path
    if not at and ":" not in path.rsplit("/", 1)[-1]:
        path += ":latest"
    return f"{domain}/{path}{at}{digest}"


class PullGate:
    """Disk floor for image pulls (AB#861).

    A pull writes to the room data volume the rooms write to. Before a pull,
    free space on that volume, less a reservation for each pull already in
    flight, must stay at or above the floor; otherwise the pull is refused
    with 507 image_store_full and a burst of pulls cannot fill the volume
    under running rooms. The in-flight count is taken under one lock, so
    parallel pulls cannot all pass on the same reading.

    CATHEDRAL_PULL_DATA_DIR: the volume (room-kit sets it to ROOM_DATA_DIR);
    unset: no check. CATHEDRAL_PULL_MIN_FREE_GIB: the floor (default 10; 0:
    off). CATHEDRAL_PULL_RESERVE_GIB: held per pull in flight (default 4).
    """

    def __init__(self, data_dir: str | None, min_free_gib: float, reserve_gib: float, statvfs=None) -> None:
        self.data_dir = data_dir or None
        self.min_free = int(max(0.0, min_free_gib) * (1 << 30))
        self.reserve = int(max(0.0, reserve_gib) * (1 << 30))
        self._statvfs = statvfs
        self._lock = threading.Lock()
        self._inflight = 0

    @classmethod
    def from_env(cls) -> "PullGate":
        def gib(name: str, default: float) -> float:
            try:
                return float(os.environ.get(name, "").strip() or default)
            except ValueError:
                return default

        return cls(
            os.environ.get("CATHEDRAL_PULL_DATA_DIR", "").strip() or None,
            gib("CATHEDRAL_PULL_MIN_FREE_GIB", 10.0),
            gib("CATHEDRAL_PULL_RESERVE_GIB", 4.0),
        )

    @contextlib.contextmanager
    def admit(self, image: str, *, refuse: bool = True):
        """Hold a reservation for one pull. refuse=False: count it, never refuse."""
        if self.data_dir is None or self.min_free <= 0:
            yield
            return
        with self._lock:
            try:
                st = (self._statvfs or os.statvfs)(self.data_dir) if refuse else None
            except OSError:
                st = None  # no volume to read: no check, as before
            if st is not None:
                free = st.f_bavail * st.f_frsize
                # The incoming pull holds a reservation too.
                if free - (self._inflight + 1) * self.reserve < self.min_free:
                    raise SandboxOpError(
                        "image_store_full",
                        507,
                        f"hotel image store is full: {free / (1 << 30):.1f} GiB free, "
                        f"{self._inflight} pulls in flight, floor {self.min_free / (1 << 30):.0f} GiB; "
                        f"{image} was not pulled; retry later or on another hotel",
                    )
            self._inflight += 1
        try:
            yield
        finally:
            with self._lock:
                self._inflight -= 1


DOCKER_SOCKET_DEFAULT = "/var/run/docker.sock"
REGISTRY_CHECK_TIMEOUT_S = 60.0
# dockerd's text for a registry that refused the caller (any HTTP status).
_REGISTRY_REFUSED = re.compile(
    r"unauthorized|denied|authentication required|not found|manifest unknown|no such image|access to the resource",
    re.IGNORECASE,
)


def _docker_socket_path(image: str) -> str:
    """The unix socket of the dockerd the docker CLI talks to.

    CATHEDRAL_DOCKER_SOCKET first, then DOCKER_HOST as the CLI reads it (a
    room-kit hotel runs its daemon on /run/pool-room/docker.sock and sets
    DOCKER_HOST, room-kit/install.sh), else the default socket. A DOCKER_HOST
    that is not unix:// has no socket to check through: fail closed.
    """
    explicit = os.environ.get("CATHEDRAL_DOCKER_SOCKET", "").strip()
    if explicit:
        return explicit
    host = os.environ.get("DOCKER_HOST", "").strip()
    if not host:
        return DOCKER_SOCKET_DEFAULT
    if host.startswith("unix://") and len(host) > len("unix://"):
        return host[len("unix://"):]
    raise SandboxOpError(
        "image_pull_failed", 502, f"registry check for {image} failed: DOCKER_HOST is not a unix socket"
    )


class _DockerSocketConnection(http.client.HTTPConnection):
    """HTTP to dockerd on its unix socket (the Engine API, no docker CLI)."""

    def __init__(self, path: str, timeout: float) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


class DockerClient:
    """Real docker CLI only — every call hits the local daemon."""

    def __init__(self, *, kata_runtime: str | None = None, extra_env: Mapping[str, str] | None = None) -> None:
        self.kata_runtime = kata_runtime or os.environ.get("CATHEDRAL_KATA_RUNTIME", "kata-runtime")
        # Optional OCI runtime for non-Kata guests (for example runsc). Empty means
        # the daemon default runtime.
        self.guest_runtime = os.environ.get("CATHEDRAL_DOCKER_RUNTIME", "").strip() or None
        self.extra_env: dict[str, str] | None = dict(extra_env) if extra_env is not None else None
        self.dind = DindConfig.from_env()
        self.pull_gate = PullGate.from_env()
        # Anonymous Hub tag -> the manifest digest registry-1.docker.io gave it at the last pull.
        self.hub_resolved: dict[str, str] = {}

    def default_runtime(self) -> str:
        """The daemon's default OCI runtime name, or "" when unknown."""
        try:
            result = self.run(["docker", "info", "--format", "{{.DefaultRuntime}}"], timeout=15.0)
        except SandboxOpError:
            return ""
        return result.stdout.strip() if result.returncode == 0 else ""

    def run(
        self,
        argv: list[str],
        *,
        timeout: float | None = 120.0,
        input_bytes: bytes | None = None,
        env: Mapping[str, str] | None = None,
        output_cap: int | None = None,
        on_stdout: Callable[[bytes], None] | None = None,
        on_stderr: Callable[[bytes], None] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run argv. Output is decoded with replacement: a room's bytes are
        not always UTF-8, and a decode error must not drop the request.
        With output_cap, at most cap + 1 bytes of each stream are kept (the
        extra byte shows the overflow) and the rest is drained and dropped.
        """
        if env is None and self.extra_env is None:
            merged = None
        else:
            merged = {**os.environ, **(self.extra_env or {}), **(dict(env) if env is not None else {})}
        try:
            if output_cap is None:
                raw = subprocess.run(argv, capture_output=True, timeout=timeout, input=input_bytes, check=False, env=merged)
            else:
                raw = _run_bounded(
                    argv, timeout=timeout, input_bytes=input_bytes, env=merged, cap=output_cap,
                    on_stdout=on_stdout, on_stderr=on_stderr,
                )
            return subprocess.CompletedProcess(
                raw.args, raw.returncode, raw.stdout.decode("utf-8", "replace"), raw.stderr.decode("utf-8", "replace")
            )
        except FileNotFoundError as exc:
            raise SandboxOpError(
                "runtime_unavailable",
                503,
                "docker CLI not found on PATH",
                retry_after=30,
            ) from exc
        except OSError as exc:
            raise SandboxOpError(
                "runtime_unavailable",
                503,
                f"docker could not be executed: {exc}",
                retry_after=30,
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise SandboxOpError(
                "docker_timeout", 504, f"docker timed out: {' '.join(argv[:4])}"
            ) from exc

    def runtimes(self) -> dict[str, Any]:
        """The daemon's registered OCI runtimes (``docker info``), {} when unreadable."""
        result = self.run(["docker", "info", "--format", "{{json .Runtimes}}"], timeout=15.0)
        if result.returncode != 0:
            return {}
        try:
            doc = json.loads(result.stdout or "{}")
        except ValueError:
            return {}
        return doc if isinstance(doc, dict) else {}

    def prime_image(self, image: str) -> bool:
        """Read the image's layers once, so a cold page cache does not slow the start (best effort)."""
        try:
            return self.run(["docker", "save", "--output", "/dev/null", image], timeout=300.0).returncode == 0
        except SandboxOpError:
            return False

    def info_ok(self) -> bool:
        try:
            result = self.run(
                ["docker", "info", "--format", "{{.ServerVersion}}"],
                timeout=15.0,
            )
        except SandboxOpError:
            return False
        return result.returncode == 0 and bool(result.stdout.strip())

    @contextlib.contextmanager
    def _registry_env(self, image: str, registry_auth: Mapping[str, str] | None):
        """Yield a docker env with a one-call client config, or None.

        The credentials go into a private temp dir that is deleted after the
        call. They never reach the daemon's own config or a log line.
        """
        if registry_auth is None:
            yield None
            return
        config_dir = Path(tempfile.mkdtemp(prefix="cathedral-docker-auth-"))
        try:
            config_dir.chmod(0o700)
            config_file = config_dir / "config.json"
            fd = os.open(config_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "auths": {
                            _registry_host(image): {
                                "username": registry_auth["username"],
                                "password": registry_auth["password"],
                            }
                        }
                    },
                    fh,
                )
            yield {"DOCKER_CONFIG": str(config_dir)}
        finally:
            shutil.rmtree(config_dir, ignore_errors=True)

    def pull(self, image: str, *, registry_auth: Mapping[str, str] | None = None, local_as: str | None = None) -> None:
        """docker pull *image*. *local_as*: the name the image is used under
        locally, when the pull goes by another name (a Hub-login pull goes to
        registry-1.docker.io); a local copy under either name is a refresh."""
        # A refresh of an image already here is counted but never refused:
        # refusing it would turn a cross-guest grant pull into a 403
        # image_not_owned. A moved tag downloads only its changed layers; the
        # reservation keeps new pulls from stacking on top of it (AB#861).
        local = self.image_exists(image) or (local_as is not None and local_as != image and self.image_exists(local_as))
        gate = self.pull_gate.admit(image, refuse=not local)
        with gate, self._registry_env(image, registry_auth) as env:
            result = self.run(["docker", "pull", image], timeout=600.0, env=env)
        if result.returncode != 0:
            raise SandboxOpError(
                "image_pull_failed",
                502,
                f"docker pull failed for {image}: {result.stderr.strip()[:300]}",
            )

    def push(self, source: str, target: str, *, registry_auth: Mapping[str, str] | None = None) -> str | None:
        """Tag local image *source* as *target* and push it. Return the repo digest, if known."""
        tagged = self.run(["docker", "tag", source, target], timeout=30.0)
        if tagged.returncode != 0:
            raise SandboxOpError(
                "snapshot_push_failed",
                502,
                f"docker tag failed: {(tagged.stderr or '').strip()[:300]}",
            )
        with self._registry_env(target, registry_auth) as env:
            result = self.run(["docker", "push", target], timeout=1800.0, env=env)
        if result.returncode != 0:
            raise SandboxOpError(
                "snapshot_push_failed",
                502,
                f"docker push failed for {target}: {(result.stderr or '').strip()[:300]}",
            )
        digests = self.image_inspect(target).get("RepoDigests") or []
        repo = target.rsplit("@", 1)[0]
        repo = repo.rsplit(":", 1)[0] if ":" in repo.rsplit("/", 1)[-1] else repo
        for entry in digests:
            if entry.startswith(repo + "@"):
                return entry
        return digests[0] if digests else None

    def image_size(self, image: str) -> int:
        """Total size in bytes of a local image, base layers included. 0 when unknown."""
        try:
            return max(0, int(self.image_inspect(image).get("Size") or 0))
        except (TypeError, ValueError):
            return 0

    def ensure_image(
        self,
        image: str,
        *,
        registry_auth: Mapping[str, str] | None = None,
        refresh: bool = False,
        mirror: str | None = None,
        cache: ImageCache | None = None,
    ) -> bool:
        """Make *image* present locally. Return True when a pull ran.

        Skip the pull when the image is already present, unless *refresh* is set.
        With *cache* set and no login, the image is pulled by digest from the host
        cache first (docs/REBOOT_PROOF_IMAGE_STORE.md); any cache failure goes on to
        the paths below. With *mirror* set, a Docker Hub image is pulled from the
        mirror first and tagged with its original name; on mirror failure the pull
        goes direct.
        """
        if not refresh and self.image_exists(image):
            return False
        # Any other pull may move the local name; only a digest pull below sets it again.
        self.hub_resolved.pop(image, None)
        if cache is not None:
            if registry_auth is not None:
                # Phase 1: a login never goes near the host cache; private images pull direct.
                cache.count("bypass_login")
            elif self._pull_via_cache(image, cache):
                return True
        direct = hub_direct_ref(image) if registry_auth is not None else None
        if direct is not None:
            # The guest's own Docker Hub login (AB#817): pull from Hub itself.
            # dockerd sends a login to every endpoint it tries, its
            # registry-mirrors (ROOM_REGISTRY_MIRRORS) first, and applies them
            # to docker.io only, so the registry-1.docker.io name skips them.
            # Digest refs use the same rewrite: a plain Hub digest would still
            # hit the mirror and hand the customer credential to Google.
            self.pull(direct, registry_auth=registry_auth, local_as=image)
            if "@" in image:
                # docker tag cannot target a digest reference; the pull already
                # made the content local under the registry-1.docker.io name.
                return True
            # The alias tag stays: removing it would race a parallel create of
            # the same image, and the per-owner grant covers it.
            tagged = self.run(["docker", "tag", direct, image], timeout=30.0)
            if tagged.returncode != 0:
                raise SandboxOpError(
                    "image_pull_failed",
                    502,
                    f"docker tag failed for {image}: {(tagged.stderr or '').strip()[:300]}",
                )
            return True
        if registry_auth is None and hub_tag_parts(image) is not None:
            return self._pull_hub_tag_by_digest(image, mirror=mirror)
        mirrored = mirror_ref(mirror, image) if mirror and registry_auth is None else None
        if mirrored is not None:
            try:
                self.pull(mirrored)
                tagged = self.run(["docker", "tag", mirrored, image], timeout=30.0)
                if tagged.returncode == 0:
                    return True
            except SandboxOpError:
                pass
        self.pull(image, registry_auth=registry_auth)
        return True

    def resolve_hub_tag(self, image: str) -> str:
        """The manifest digest registry-1.docker.io gives the Hub tag *image* (tests replace this)."""
        return resolve_hub_tag(image)

    def _pull_hub_tag_by_digest(self, image: str, *, mirror: str | None) -> bool:
        """Pull the anonymous Hub tag *image* by the digest Docker Hub itself gives it.

        dockerd's registry-mirrors (and *mirror*) may serve the bytes, but only
        for the digest, which dockerd checks; they never decide what the tag
        means. The tag is then pointed at that content locally. No fallback to
        a plain tag pull: an unreachable registry fails the pull (fail closed).
        """
        digest = self.resolve_hub_tag(image)
        if not _SHA256_DIGEST_RE.fullmatch(digest or ""):
            raise SandboxOpError("image_pull_failed", 502, f"could not resolve {image}: bad digest")
        name = hub_untagged_name(image)
        pinned = f"{name}@{digest}"
        sources = []
        mirrored = mirror_ref(mirror, name) if mirror else None
        if mirrored is not None:
            sources.append(f"{mirrored}@{digest}")
        sources.append(pinned)
        last: SandboxOpError | None = None
        for source in sources:
            try:
                self.pull(source, local_as=image)
            except SandboxOpError as exc:
                last = exc
                continue
            tagged = self.run(["docker", "tag", source, image], timeout=30.0)
            if tagged.returncode == 0:
                self.hub_resolved[image] = digest
                return True
            last = SandboxOpError(
                "image_pull_failed",
                502,
                f"docker tag failed for {image}: {(tagged.stderr or '').strip()[:300]}",
            )
        raise last  # type: ignore[misc]  # sources is never empty

    def resolve_digest(self, image: str, *, timeout: float = REGISTRY_CHECK_TIMEOUT_S) -> str | None:
        """The manifest digest *image* names at its real registry, or None.

        Shared tag -> digest step: a digest ref answers its own digest; a tag is asked
        of the upstream registry through dockerd (GET /distribution/<name>/json, no
        login). A Docker Hub tag is asked of registry-1.docker.io itself, never of
        dockerd's registry-mirrors, so no mirror (and no host cache) decides what a
        Hub tag means (spec 4.6). Any failure is None: the caller pulls as before.
        """
        ref = split_ref(image)
        if ref is None:
            return None
        if ref.digest is not None:
            return ref.digest
        name = hub_direct_ref(image) or image
        try:
            conn = _DockerSocketConnection(_docker_socket_path(image), timeout)
        except SandboxOpError:
            return None
        try:
            conn.request("GET", "/distribution/" + urllib.parse.quote(name, safe="/:@") + "/json")
            response = conn.getresponse()
            body = response.read(64 * 1024)
            if response.status != 200:
                return None
            digest = (json.loads(body.decode("utf-8", "replace")).get("Descriptor") or {}).get("digest")
        except (OSError, ValueError, AttributeError, http.client.HTTPException):
            return None
        finally:
            conn.close()
        return digest if isinstance(digest, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", digest) else None

    def pull_from_cache(self, source: str, *, local_as: str, cache: ImageCache) -> None:
        """docker pull *source* (a cache name, by digest) under the cache's own budgets.

        Same disk gate as pull(). No login is ever sent: the call runs with an empty
        DOCKER_CONFIG, so the hotel's own docker config cannot reach the host.
        """
        local = self.image_exists(local_as)
        gate = self.pull_gate.admit(local_as, refuse=not local)
        empty = Path(tempfile.mkdtemp(prefix="cathedral-docker-nocreds-"))
        try:
            with gate:
                try:
                    code, err = run_idle_bounded(
                        ["docker", "pull", source],
                        idle_timeout=cache.idle_timeout,
                        total_timeout=cache.total_timeout,
                        env={"DOCKER_CONFIG": str(empty)},
                    )
                except (TimeoutError, subprocess.TimeoutExpired) as exc:
                    raise SandboxOpError("image_pull_failed", 504, f"cache pull of {source}: {exc}") from None
                except OSError as exc:
                    raise SandboxOpError(
                        "image_pull_failed", 502, f"cache pull of {source}: {type(exc).__name__}"
                    ) from None
        finally:
            shutil.rmtree(empty, ignore_errors=True)
        if code != 0:
            raise SandboxOpError("image_pull_failed", 502, f"cache pull of {source} failed: {err.strip()[:300]}")

    def _pull_via_cache(self, image: str, cache: ImageCache) -> bool:
        """Make anonymous *image* local from the host cache, by digest. Never raises.

        True: the image is local under *image* (and under its real repo@digest name).
        False: anything went wrong; the caller runs the normal pull.
        """
        ref = split_ref(image)
        if ref is None or ref.registry not in cache.endpoints:
            cache.count("bypass_registry")
            return False
        # Tags resolve at the real registry, never at the cache (spec 4.1 step 2).
        digest = ref.digest or self.resolve_digest(image, timeout=cache.resolve_timeout)
        source = cache.cache_ref(ref, digest) if digest else None
        if digest is None or source is None:
            cache.count("unresolved")
            return False
        try:
            self.pull_from_cache(source, local_as=image, cache=cache)
        except SandboxOpError as exc:
            if _CACHE_MISMATCH.search(str(exc)):
                cache.mismatch(image, source, str(exc))
            else:
                cache.count("fallback", str(exc))
            return False
        try:
            # Record the image under its real name. dockerd fetches only the manifest
            # from the registry (and checks it against the digest): the config and
            # every layer are local from the cache pull, so no layer bytes move.
            # Rooms run by image Id (#457), the allowlist and receipts read the digest.
            named = f"{ref.name}@{digest}"
            self.pull(named, local_as=source)
            if named != image:
                tagged = self.run(["docker", "tag", source, image], timeout=30.0)
                if tagged.returncode != 0:
                    cache.count("fallback", f"docker tag failed for {image}")
                    return False
        except SandboxOpError as exc:
            cache.count("fallback", str(exc))
            return False
        cache.count("pulled")
        return True


    def registry_access(self, image: str, *, registry_auth: Mapping[str, str] | None = None) -> bool:
        """Ask the registry now whether *image* is served to exactly this login.

        A docker pull of a digest that is already here makes no registry call,
        so it proves nothing about the caller: on 4 Dec a create with no login,
        and one with a wrong login, both started a private image another
        create had pulled with its login. dockerd's GET /distribution/{name}/json
        always asks the registry, over dockerd's own network path (its mirrors
        first for an anonymous Hub ref). The login sent is the caller's or none,
        never the hotel's own docker config.

        True: the registry served the manifest. False: it refused this login.
        Anything else (dockerd unreachable, a registry 5xx) raises
        image_pull_failed: the caller fails closed.
        """
        name = image
        headers: dict[str, str] = {}
        if registry_auth is not None:
            direct = hub_direct_ref(image)
            if direct is not None:
                # A Hub login goes to Hub itself, never a mirror (AB#817).
                name = direct
            auth = {
                "username": registry_auth["username"],
                "password": registry_auth["password"],
                "serveraddress": _registry_host(name),
            }
            headers["X-Registry-Auth"] = base64.urlsafe_b64encode(json.dumps(auth).encode("utf-8")).decode("ascii")
        conn = _DockerSocketConnection(_docker_socket_path(image), REGISTRY_CHECK_TIMEOUT_S)
        try:
            conn.request("GET", "/distribution/" + urllib.parse.quote(name, safe="/:@") + "/json", headers=headers)
            response = conn.getresponse()
            status = response.status
            body = response.read(64 * 1024).decode("utf-8", "replace")
        except OSError as exc:
            raise SandboxOpError(
                "image_pull_failed", 502, f"registry check for {image} failed: {type(exc).__name__}"
            ) from None
        finally:
            conn.close()
        if status == 200:
            return True
        if status in (401, 403, 404) or _REGISTRY_REFUSED.search(body):
            return False
        raise SandboxOpError("image_pull_failed", 502, f"registry check for {image} failed: dockerd answered {status}")

    def image_inspect(self, image: str) -> dict[str, Any]:
        result = self.run(
            ["docker", "image", "inspect", "--format", "{{json .}}", image],
            timeout=30.0,
        )
        if result.returncode != 0 or not result.stdout.strip():
            return {}
        try:
            return json.loads(result.stdout.strip().splitlines()[-1])
        except json.JSONDecodeError:
            return {}

    def build(self, *, tag: str, context_dir: Path, dockerfile_name: str = "Dockerfile") -> None:
        # The classic builder, not BuildKit: BuildKit runs RUN steps in its
        # own runc worker and ignores the daemon's default runtime, so a
        # build's commands ran on the host kernel while rooms ran under gVisor.
        result = self.run(
            ["docker", "build", "-t", tag, "-f", str(context_dir / dockerfile_name), str(context_dir)],
            timeout=900.0,
            env={"DOCKER_BUILDKIT": "0"},
        )
        if result.returncode != 0:
            raise SandboxOpError(
                "image_build_failed",
                502,
                f"docker build failed: {result.stderr.strip()[:400]}",
            )

    def image_exists(self, tag: str) -> bool:
        result = self.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", tag],
            timeout=15.0,
        )
        return result.returncode == 0 and bool(result.stdout.strip())

    def create_and_start(
        self,
        *,
        image: str,
        name: str,
        work_dir: Path,
        vcpu: int,
        memory_gib: int,
        disk_gib: int,
        network_mode: str,
        env: Mapping[str, str],
        dind: bool,
        use_kata: bool,
        entrypoint: tuple[str, ...] | None,
        workdir: str | None,
        user: str | None,
        labels: Mapping[str, str] | None = None,
        network: str | None = None,
        resolv_conf: Path | None = None,
        attach: bool | None = None,
        mounts: Iterable[tuple[Path, str]] = (),
        runtime: str | None = None,
        run_args: Iterable[str] = (),
        default_runtime: str = "",
        secrets_dir: Path | None = None,
        image_default: bool = False,
        attest_dir: Path | None = None,
    ) -> str:
        """Start one room. ``default_runtime`` is the daemon's default OCI runtime,
        the room's runtime when no ``--runtime`` is passed."""
        work_dir.mkdir(parents=True, exist_ok=True)
        argv = [
            "docker",
            "run",
            "-d",
            "--name",
            name,
        ]
        for key, value in (labels or {}).items():
            argv.extend(["--label", f"{key}={value}"])
        argv += [
            "--cpus",
            str(vcpu),
            "--memory",
            f"{memory_gib}g",
            "-v",
            f"{work_dir.resolve()}:/work",
            "-w",
            workdir or "/work",
        ]
        # Workspaces (#305): one plain bind of the workspace data directory.
        # The source is a hotel path the API built, never a request value.
        for source, target in mounts:
            argv.extend(["--mount", f"type=bind,source={source.resolve()},target={target}"])
        if secrets_dir is not None:
            # Customer-sealed secrets (AB#417): the room's tmpfs directory, read-only
            # inside. The receipts front writes it; the room only reads.
            argv.extend(["--mount", f"type=bind,source={secrets_dir.resolve()},target={SECRETS_IN_ROOM},readonly"])
        if attest_dir is not None:
            # AB#1001: the room's own report socket directory, read-only. The front makes the
            # socket; runsc reaches it only with --host-uds=open (dedicated hotels).
            argv.extend(["--mount", f"type=bind,source={attest_dir.resolve()},target={ATTEST_IN_ROOM},readonly"])
        if user:
            argv.extend(["--user", user])
        chosen = None
        if use_kata:
            chosen = self.kata_runtime
        elif runtime:
            # Per-room tunables: a runsc variant the provider checked against the daemon.
            chosen = runtime
        elif dind and self.dind.runtime:
            chosen = self.dind.runtime
        elif self.guest_runtime:
            chosen = self.guest_runtime
        if chosen:
            argv.extend(["--runtime", chosen])
        if runtime_is_gvisor(chosen or default_runtime):
            argv.extend(ROOM_KERNEL_OOM_GUARD)
        if dind:
            if os.environ.get("CATHEDRAL_ALLOW_PRIVILEGED_DIND") != "1":
                raise SandboxOpError(
                    "privileged_dind_disabled",
                    403,
                    "DinD requires CATHEDRAL_ALLOW_PRIVILEGED_DIND=1 "
                    "(privileged guests are host-risk on plain Docker; prefer Kata)",
                )
            argv.append("--privileged")
            argv.extend(["-e", "DOCKER_TLS_CERTDIR="])
            for key, value in self.dind.env:
                argv.extend(["-e", f"{key}={value}"])
        # Prefer storage quota when the local driver accepts it (overlay2+xfs usually).
        storage_opt = ["--storage-opt", f"size={disk_gib}G"] if disk_gib > 0 and not use_kata else []
        argv.extend(storage_opt)
        argv.extend(run_args)
        # Without a hotel egress daemon, allowlist and deny_all fail closed to
        # network none. With one, the caller passes attach=True and the daemon
        # enforces the policy outside the guest.
        if attach is None:
            attach = canonical_network_mode(network_mode) == "internet"
        if not attach:
            argv.extend(["--network", "none"])
        elif network:
            argv.extend(["--network", network])
            if resolv_conf is not None:
                argv.extend(["-v", f"{resolv_conf.resolve()}:/etc/resolv.conf"])
        for key, value in env.items():
            argv.extend(["-e", f"{key}={value}"])
        if dind:
            argv.extend([image, "dockerd-entrypoint.sh", "dockerd", *self.dind.dockerd_args])
        elif image_default:
            argv.append(image)
        elif entrypoint:
            argv.append(image)
            argv.extend(list(entrypoint))
        else:
            argv.extend([image, "sleep", "infinity"])
        result = self._run_guest(argv, name)
        if result.returncode != 0 and storage_opt:
            # Driver may reject size=; retry without it (API disk still enforced on /work).
            # A failed docker run can leave a created container with this name.
            # Remove it first, or the retry fails on a name conflict.
            self.remove_confirmed(name, timeout=60.0)
            stripped = []
            skip_next = False
            for part in argv:
                if skip_next:
                    skip_next = False
                    continue
                if part == "--storage-opt":
                    skip_next = True
                    continue
                stripped.append(part)
            result = self._run_guest(stripped, name)
        if result.returncode != 0:
            self.remove_confirmed(name, timeout=60.0)
            if fault := _guest_start_fault(result.stderr):
                # The request is wrong, not the hotel: a 502 here rested the
                # hotel for every guest at the broker.
                raise SandboxOpError(fault, 400, f"the room could not start: {result.stderr.strip()[:400]}")
            raise SandboxOpError(
                "guest_start_failed",
                502,
                f"docker run failed: {result.stderr.strip()[:400]}",
            )
        container_id = result.stdout.strip().splitlines()[-1].strip()
        if not container_id:
            raise SandboxOpError("guest_start_failed", 502, "docker run returned empty container id")
        return container_id

    def _run_guest(self, argv: list[str], name: str) -> subprocess.CompletedProcess[str]:
        """docker run; on a CLI timeout, remove the container it may have left."""
        try:
            return self.run(argv, timeout=180.0)
        except SandboxOpError as exc:
            if exc.code == "docker_timeout":
                self.remove_confirmed(name, timeout=60.0)
            raise

    def set_network(self, container_id: str, mode: str, network: str = "bridge") -> None:
        """Apply egress mode on a live container. allowlist fails closed to none."""
        want_none = mode in {"none", "allowlist"}
        networks = self.run(
            ["docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}", container_id],
            timeout=15.0,
        )
        attached: list[str] = []
        if networks.returncode == 0 and networks.stdout.strip():
            try:
                attached = list(json.loads(networks.stdout.strip()).keys())
            except json.JSONDecodeError:
                attached = []
        if want_none:
            for net in attached:
                if net != "none":
                    self.run(["docker", "network", "disconnect", "-f", net, container_id], timeout=30.0)
            return
        # public: ensure the target network (default bridge or a room network)
        if network not in attached and "none" in attached:
            self.run(["docker", "network", "disconnect", "-f", "none", container_id], timeout=30.0)
        if network not in attached:
            connect = self.run(["docker", "network", "connect", network, container_id], timeout=30.0)
            if connect.returncode != 0:
                raise SandboxOpError(
                    "network_change_failed",
                    502,
                    f"failed to attach bridge: {connect.stderr.strip()[:300]}",
                )

    def exec(
        self,
        container_id: str,
        argv: list[str],
        *,
        cwd: str | None,
        env: Mapping[str, str],
        timeout_seconds: int,
        stdin: str | None,
        detach: bool = False,
        user: str | None = None,
        spill: StreamSpill | None = None,
    ) -> tuple[int, str, str, bool]:
        cmd = ["docker", "exec"]
        if detach:
            cmd.append("-d")
        else:
            cmd.append("-i")
        if user:
            cmd.extend(["-u", user])
        if cwd:
            cmd.extend(["-w", cwd])
        for key, value in env.items():
            cmd.extend(["-e", f"{key}={value}"])
        cmd.append(container_id)
        cmd.extend(argv)
        try:
            result = self.run(
                cmd,
                timeout=float(timeout_seconds),
                input_bytes=(stdin.encode() if stdin is not None else None),
                output_cap=EXEC_OUTPUT_CAP,
                on_stdout=None if spill is None else lambda data: spill.add("stdout", data),
                on_stderr=None if spill is None else lambda data: spill.add("stderr", data),
            )
        except SandboxOpError as exc:
            if exc.code == "docker_timeout":
                # Kill only the timed-out docker-exec client process (already dead via
                # subprocess timeout). Never docker-kill the whole sandbox — the
                # checklist requires the sandbox to stay alive after a timed-out exec (§3.2).
                return 137, "", "exec timed out", True
            raise
        return result.returncode, result.stdout, result.stderr, False

    def exit_code_if_stopped(self, container_id: str) -> int | None:
        """The exit code of a container that is no longer running, else None."""
        try:
            r = self.run(["docker", "inspect", "--format", "{{.State.Running}} {{.State.ExitCode}}", container_id], timeout=15.0)
        except SandboxOpError:
            return None
        parts = r.stdout.split()
        if r.returncode != 0 or len(parts) != 2 or parts[0] != "false":
            return None
        try:
            return int(parts[1])
        except ValueError:
            return None

    def container_state(self, container_id: str) -> tuple[bool, int, bool] | None:
        """(running, exit code, oom_killed) as docker reports them, None when unreadable."""
        try:
            r = self.run(
                ["docker", "inspect", "--format", "{{.State.Running}} {{.State.ExitCode}} {{.State.OOMKilled}}", container_id],
                timeout=15.0,
            )
        except SandboxOpError:
            return None
        parts = r.stdout.split()
        if r.returncode != 0 or len(parts) != 3 or parts[0] not in {"true", "false"}:
            return None
        try:
            return parts[0] == "true", int(parts[1]), parts[2] == "true"
        except ValueError:
            return None

    def container_death(self, container_id: str, *, settle_seconds: float = 0.0) -> tuple[bool, int] | None:
        """(oom_killed, exit code) of a container that is no longer running, else None.

        When runsc's sandbox is OOM-killed, docker exec returns at once but
        docker still reports the container running, with OOMKilled already
        true, for about a quarter second (AB#238). While docker says both,
        ask again for up to ``settle_seconds``. A room whose process alone was
        OOM-killed stays running and is answered None after the wait.
        """
        deadline = time.monotonic() + settle_seconds
        while True:
            state = self.container_state(container_id)
            if state is None:
                return None
            running, exit_code, oom_killed = state
            if not running:
                return oom_killed, exit_code
            if not oom_killed or time.monotonic() >= deadline:
                return None
            time.sleep(ROOM_DEATH_POLL_SECONDS)

    def entrypoint_logs(self, container_id: str, *, since_ns: int, cap: int) -> tuple[int, str, str, tuple[bool, bool]]:
        """(rc, stdout, stderr, (stdout cut, stderr cut)) of ``docker logs --timestamps``.

        Each stream keeps at most *cap* bytes; a cut stream says so. ``since_ns``
        0 reads from the start of what the daemon kept.
        """
        argv = ["docker", "logs", "--timestamps"]
        if since_ns > 0:
            argv += ["--since", f"{since_ns // 1_000_000_000}.{since_ns % 1_000_000_000:09d}"]
        argv.append(container_id)
        raw: dict[str, bytearray] = {"out": bytearray(), "err": bytearray()}
        result = self.run(
            argv, timeout=30.0, output_cap=cap,
            on_stdout=raw["out"].extend, on_stderr=raw["err"].extend,
        )
        # The hooks see at most cap bytes of each stream. A stream of exactly cap
        # bytes reads as cut too: its last line waits for the next read, none is lost.
        cut = (len(raw["out"]) >= cap, len(raw["err"]) >= cap)
        out = raw["out"].decode("utf-8", "replace")
        err = raw["err"].decode("utf-8", "replace")
        return result.returncode, out, err, cut

    def remove(self, container_id: str) -> None:
        """Best-effort removal. The result is not checked; use remove_confirmed for GC."""
        self.run(["docker", "rm", *ROOM_RM_FLAGS, container_id], timeout=60.0)

    def kill_confirmed(self, container_ref: str, *, timeout: float = 10.0) -> bool:
        """docker kill, then True only when docker inspect says the container is not running.

        A kill of a container that already ended fails but still counts, as
        the inspect decides. A timeout or an unreadable state returns False.
        """
        try:
            self.run(["docker", "kill", container_ref], timeout=timeout)
        except SandboxOpError:
            return False
        state = self.container_state(container_ref)
        return state is not None and not state[0]

    def remove_confirmed(self, container_ref: str, *, timeout: float = 60.0) -> bool:
        """Remove a container. Return True only when it is gone.

        A timeout or a daemon error returns False, so the caller can retry.
        "No such container" counts as gone.
        """
        try:
            result = self.run(["docker", "rm", *ROOM_RM_FLAGS, container_ref], timeout=timeout)
        except SandboxOpError:
            return False
        if result.returncode == 0:
            return True
        return "no such container" in (result.stderr or "").lower()

    def list_labeled(self, owner: str) -> list[tuple[str, str]]:
        """Return (container_id, sandbox_id) for all containers with our owner label.

        Raises SandboxOpError when the daemon cannot list. The caller must not
        treat a failed list as "no containers".
        """
        return [(cid, sid) for cid, _state, sid in self.list_labeled_states(owner)]

    def list_labeled_states(self, owner: str, *, timeout: float = 60.0) -> list[tuple[str, str, str]]:
        """(container_id, docker State, sandbox_id) for all containers with our owner label.

        State is docker's word (running, exited, paused, created, dead). Raises
        SandboxOpError when the daemon cannot list, as list_labeled does.
        """
        result = self.run(
            [
                "docker",
                "ps",
                "-a",
                "--no-trunc",
                "--filter",
                f"label={LABEL_OWNER}={owner}",
                "--format",
                "{{.ID}} {{.State}} {{.Label \"" + LABEL_SANDBOX_ID + "\"}}",
            ],
            timeout=timeout,
        )
        if result.returncode != 0:
            raise SandboxOpError(
                "docker_list_failed",
                502,
                f"docker ps failed: {(result.stderr or '').strip()[:200]}",
            )
        out: list[tuple[str, str, str]] = []
        for line in (result.stdout or "").splitlines():
            parts = line.strip().split(" ", 2)
            if parts and parts[0]:
                state = parts[1] if len(parts) > 1 else ""
                out.append((parts[0], state, parts[2].strip() if len(parts) > 2 else ""))
        return out

    def pause(self, container_id: str) -> None:
        result = self.run(["docker", "pause", container_id], timeout=30.0)
        if result.returncode != 0:
            raise SandboxOpError(
                "guest_pause_failed",
                502,
                f"docker pause failed: {(result.stderr or result.stdout or '')[:200]}",
            )

    def unpause(self, container_id: str) -> None:
        result = self.run(["docker", "unpause", container_id], timeout=30.0)
        if result.returncode != 0:
            raise SandboxOpError(
                "guest_unpause_failed",
                502,
                f"docker unpause failed: {(result.stderr or result.stdout or '')[:200]}",
            )

    def engine_status(self, container_id: str) -> str:
        """The container's engine status ("running", "paused", "exited", ...), or "gone" when it does not exist.
        Raises 502 when the engine cannot be read."""
        result = self.run(["docker", "inspect", "--format", "{{.State.Status}}", container_id], timeout=15.0)
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
        if "no such" in (result.stderr or "").lower():
            return "gone"
        raise SandboxOpError("docker_inspect_failed", 502, f"docker inspect failed: {(result.stderr or '')[:200]}")

    def commit(self, container_id: str, image_name: str, *, blank_env: Iterable[str] = ()) -> str:
        # `--change "ENV NAME="` leaves the name in the image with an empty value. It does not remove it.
        names = list(blank_env)
        if not all(_ENV_NAME_OK.fullmatch(n) for n in names):
            raise SandboxOpError("snapshot_env_name_unsupported", 422, "a variable name cannot be written into a --change")
        changes = [arg for name in names for arg in ("--change", f"ENV {name}=")]
        result = self.run(["docker", "commit", *changes, container_id, image_name], timeout=300.0)
        if result.returncode != 0:
            raise SandboxOpError(
                "snapshot_failed",
                502,
                f"docker commit failed: {result.stderr.strip()[:300]}",
            )
        inspect = self.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", image_name],
            timeout=30.0,
        )
        return (inspect.stdout.strip() if inspect.returncode == 0 else image_name) or image_name

    def wait_start_ready(self, container_id: str, argv: tuple[str, ...], *, timeout_seconds: float) -> None:
        """Run *argv* in the room every 100 ms until it exits 0 (spec 2a, AB#894).

        503 start_not_ready when it has not passed within *timeout_seconds*."""
        deadline = time.monotonic() + timeout_seconds
        last = ""
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            code, out, err, _ = self.exec(
                container_id, list(argv), cwd=None, env={},
                timeout_seconds=max(1, min(5, math.ceil(left))), stdin=None,
            )
            if code == 0:
                return
            last = (err or out or f"exit code {code}").strip()[:200]
            time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))
        raise SandboxOpError(
            "start_not_ready",
            503,
            f"the room's start did not become ready within {timeout_seconds:g} s: {last}",
            retry_after=30,
        )

    def wait_dind_ready(self, container_id: str, *, timeout_seconds: float = 90.0) -> None:
        deadline = time.monotonic() + timeout_seconds
        last_err = ""
        while time.monotonic() < deadline:
            code, out, err, _ = self.exec(
                container_id,
                ["docker", "info", "--format", "{{.ServerVersion}}"],
                cwd=None,
                env={},
                timeout_seconds=15,
                stdin=None,
            )
            if code == 0 and out.strip():
                return
            last_err = (err or out or "dockerd not ready").strip()[:200]
            time.sleep(1.0)
        raise SandboxOpError(
            "dind_not_ready",
            503,
            f"dockerd inside guest did not become ready: {last_err}",
            retry_after=30,
        )


def mirror_ref(mirror: str, image: str) -> str | None:
    """Return the mirror reference for a Docker Hub *image*, else None.

    "alpine:3.20" -> "<mirror>/library/alpine:3.20". Images on another
    registry and digest references are not mirrored.
    """
    mirror = mirror.strip().rstrip("/")
    if not mirror or "@" in image:
        return None
    name = image
    for prefix in ("docker.io/", "index.docker.io/", "registry-1.docker.io/"):
        if name.startswith(prefix):
            name = name[len(prefix):]
            break
    else:
        first = name.split("/", 1)[0]
        if "/" in name and ("." in first or ":" in first or first == "localhost"):
            return None
    if "/" not in name:
        name = "library/" + name
    return f"{mirror}/{name}"


HUB_REGISTRY_HOST = "registry-1.docker.io"


def hub_direct_ref(image: str) -> str | None:
    """Return the registry-1.docker.io name of a Docker Hub *image*, else None.

    "alpine:3.20" -> "registry-1.docker.io/library/alpine:3.20".
    "acme/private@sha256:…" -> "registry-1.docker.io/acme/private@sha256:…".
    Images on another registry are not Hub images. Digest refs are rewritten
    too: a plain Hub digest pull would still use dockerd's registry-mirrors
    and send the guest login there (AB#817 Fred HOLD).
    """
    name, digest = image, ""
    if "@" in image:
        name, digest_part = image.split("@", 1)
        if not digest_part.startswith("sha256:") or len(digest_part) != len("sha256:") + 64:
            return None
        digest = "@" + digest_part
    mirrored = mirror_ref(HUB_REGISTRY_HOST, name)
    if mirrored is None:
        return None
    return mirrored + digest


# Docker Hub tag resolution at the real registry. dockerd asks its
# registry-mirrors (ROOM_REGISTRY_MIRRORS: mirror.gcr.io, or our own mirror for
# const) what an anonymous Hub *tag* means and takes the answer. A mirror is an
# outside party, so the hotel asks registry-1.docker.io itself over TLS for the
# tag's manifest digest and pulls by that digest: dockerd checks every byte a
# mirror serves against it, so a mirror can still serve bytes but can no longer
# choose the image. Anonymous Hub rate limits count manifest GETs only; the
# token request and the HEAD here are not counted.
HUB_AUTH_URL = "https://auth.docker.io/token"
HUB_REGISTRY_URL = "https://" + HUB_REGISTRY_HOST
HUB_RESOLVE_TIMEOUT_S = 15.0
_HUB_MANIFEST_ACCEPT = ", ".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.docker.distribution.manifest.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
    )
)
_HUB_MANIFEST_MAX_BYTES = 4 * 1024 * 1024
_HUB_REPO_RE = re.compile(r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*")
_HUB_TAG_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_SHA256_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")


def hub_tag_parts(image: str) -> tuple[str, str] | None:
    """Return (repository, tag) for a Docker Hub *tag* reference, else None.

    "alpine" -> ("library/alpine", "latest"); "acme/x:1" -> ("acme/x", "1").
    Digest references and images on another registry give None.
    """
    if "@" in image:
        return None
    direct = hub_direct_ref(image)
    if direct is None:
        return None
    path = direct[len(HUB_REGISTRY_HOST) + 1:]
    repo, tag = path, "latest"
    if ":" in path.rsplit("/", 1)[-1]:
        repo, tag = path.rsplit(":", 1)
    return repo, tag


def hub_untagged_name(image: str) -> str:
    """*image* without its tag, as the caller wrote it: "alpine:3.20" -> "alpine"."""
    if ":" in image.rsplit("/", 1)[-1]:
        return image.rsplit(":", 1)[0]
    return image


def resolve_hub_tag(image: str, *, opener: urllib.request.OpenerDirector | None = None,
                    timeout: float = HUB_RESOLVE_TIMEOUT_S) -> str:
    """Return the manifest digest ("sha256:…") Docker Hub itself gives the tag *image*.

    Anonymous: a pull token from auth.docker.io, then HEAD of the manifest at
    registry-1.docker.io over verified TLS. Fails closed: any failure raises
    image_pull_failed, and the caller never falls back to a mirror's answer.
    """
    parts = hub_tag_parts(image)
    if parts is None:
        raise SandboxOpError("image_pull_failed", 502, f"{image} is not a Docker Hub tag")
    repo, tag = parts
    if not _HUB_REPO_RE.fullmatch(repo) or not _HUB_TAG_RE.fullmatch(tag):
        raise SandboxOpError("image_pull_failed", 502, f"{image} is not a valid Docker Hub reference")
    opener = opener or urllib.request.build_opener()
    where = f"could not resolve {image} at {HUB_REGISTRY_HOST}"

    def unavailable(reason: str) -> SandboxOpError:
        # Fail closed: a mirror's answer is never used for a tag (only for digests).
        return SandboxOpError("image_pull_failed", 502, f"{where}: {reason}", retry_after=30)

    token_url = HUB_AUTH_URL + "?" + urllib.parse.urlencode(
        {"service": "registry.docker.io", "scope": f"repository:{repo}:pull"}
    )
    try:
        with opener.open(urllib.request.Request(token_url, method="GET"), timeout=timeout) as resp:
            doc = json.loads(resp.read(64 * 1024).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise unavailable(f"token service answered {exc.code}") from None
    except (OSError, ValueError) as exc:
        raise unavailable(f"token service: {type(exc).__name__}") from None
    token = doc.get("token") or doc.get("access_token") if isinstance(doc, dict) else None
    if not isinstance(token, str) or not token:
        raise unavailable("token service gave no token")

    manifest_url = f"{HUB_REGISTRY_URL}/v2/{repo}/manifests/{urllib.parse.quote(tag, safe='')}"
    headers = {"Accept": _HUB_MANIFEST_ACCEPT, "Authorization": "Bearer " + token}
    for method in ("HEAD", "GET"):
        try:
            with opener.open(urllib.request.Request(manifest_url, method=method, headers=headers),
                             timeout=timeout) as resp:
                digest = (resp.headers.get("Docker-Content-Digest") or "").strip()
                if method == "GET":
                    # No digest header on HEAD: hash the manifest bytes ourselves.
                    body = resp.read(_HUB_MANIFEST_MAX_BYTES + 1)
                    if len(body) > _HUB_MANIFEST_MAX_BYTES:
                        raise unavailable("manifest too large")
                    computed = "sha256:" + hashlib.sha256(body).hexdigest()
                    if digest and digest != computed:
                        raise unavailable("manifest digest header does not match its bytes")
                    digest = computed
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403, 404):
                # Not public, or no such tag: what an anonymous docker pull says too.
                raise SandboxOpError(
                    "image_pull_failed", 502,
                    f"docker pull failed for {image}: pull access denied or manifest unknown ({exc.code})",
                ) from None
            raise unavailable(f"registry answered {exc.code}") from None
        except OSError as exc:
            raise unavailable(type(exc).__name__) from None
        if _SHA256_DIGEST_RE.fullmatch(digest):
            return digest
        if digest:
            raise unavailable("registry gave a digest that is not sha256")
    raise unavailable("registry gave no manifest digest")


def _registry_host(image: str) -> str:
    first = image.split("/", 1)[0]
    if "/" in image and first in ("docker.io", "index.docker.io"):
        # The docker CLI looks a Hub login up under the index key, never "docker.io".
        return "https://index.docker.io/v1/"
    if "." in first or ":" in first or first == "localhost":
        return first
    return "https://index.docker.io/v1/"


def _public_ip(raw: str) -> bool:
    import ipaddress

    try:
        ip = ipaddress.ip_address(raw.split("%", 1)[0])
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def _checked_opener() -> urllib.request.OpenerDirector:
    """An opener that refuses a connection whose peer is not a public address.

    A name check before the fetch is not enough: urlopen resolves the name
    again (DNS rebinding) and follows redirects to any host. The check runs on
    the socket each hop actually connected to.
    """
    import http.client

    def check(sock) -> None:
        peer = sock.getpeername()[0]
        if not _public_ip(peer):
            sock.close()
            raise SandboxOpError("build_context_forbidden", 400, "build context URL reaches a non-public address")

    class CheckedHTTP(http.client.HTTPConnection):
        def connect(self) -> None:
            super().connect()
            check(self.sock)

    class CheckedHTTPS(http.client.HTTPSConnection):
        def connect(self) -> None:
            super().connect()
            check(self.sock)

    class HTTP(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(CheckedHTTP, req)

    class HTTPS(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(CheckedHTTPS, req, context=self._context)

    return urllib.request.build_opener(HTTP, HTTPS)


def _fetch_context_tar(url: str) -> bytes:
    """Fetch a build context. Fail closed against file:// and link-local/private SSRF."""
    from urllib.parse import urlparse
    import socket

    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme == "file" or url.startswith("file:"):
        raise SandboxOpError(
            "build_context_forbidden",
            400,
            "file:// build contexts are not allowed",
        )
    if scheme not in ("http", "https"):
        raise SandboxOpError(
            "build_context_forbidden",
            400,
            f"unsupported build context scheme: {scheme or '<none>'}",
        )
    host = parsed.hostname or ""
    if not host:
        raise SandboxOpError("build_context_forbidden", 400, "build context URL missing host")
    try:
        addrs = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise SandboxOpError(
            "build_context_fetch_failed",
            502,
            f"failed to resolve build context host: {exc}",
        ) from exc
    # Early, clear refusal; the opener checks the real peer on every hop.
    if any(not _public_ip(info[4][0]) for info in addrs):
        raise SandboxOpError(
            "build_context_forbidden",
            400,
            "build context URL resolves to a non-public address",
        )
    try:
        with _checked_opener().open(url, timeout=120) as resp:  # noqa: S310 — peer checked per hop
            data = resp.read(BUILD_CONTEXT_CAP + 1)
    except (urllib.error.URLError, OSError) as exc:
        raise SandboxOpError(
            "build_context_fetch_failed",
            502,
            f"failed to fetch build context: {exc}",
        ) from exc
    if len(data) > BUILD_CONTEXT_CAP:
        raise SandboxOpError("build_context_too_large", 413, f"build context is over {BUILD_CONTEXT_CAP} bytes")
    return data


def _normalize_tar_relpath(raw_name: str, *, allow_root: bool = False) -> str:
    """Return a clean relative POSIX path inside the build context, or raise SandboxOpError.

    Matches tarfile's filter="data" rules: leading slashes are stripped, and a
    path is refused only when it is empty, holds a NUL or resolves outside the root.
    """
    if not raw_name or "\x00" in raw_name:
        raise SandboxOpError("invalid_build_context", 400, f"build context has unsafe path: {raw_name!r}")
    stripped = raw_name.lstrip("/")
    norm = posixpath.normpath(stripped) if stripped else "."
    if norm == ".." or norm.startswith("../"):
        raise SandboxOpError("invalid_build_context", 400, f"build context has unsafe path: {raw_name!r}")
    if norm == ".":
        if allow_root:
            return ""
        raise SandboxOpError("invalid_build_context", 400, f"build context has unsafe path: {raw_name!r}")
    return norm


def _build_context_expanded_cap() -> int:
    """Expanded-size cap for a build context, read live.

    CATHEDRAL_BUILD_CONTEXT_EXPANDED_CAP_BYTES overrides it; unset, empty or
    invalid keeps BUILD_CONTEXT_EXPANDED_CAP (1 GiB), the limit the multipart
    build route has always applied.
    """
    raw = os.environ.get("CATHEDRAL_BUILD_CONTEXT_EXPANDED_CAP_BYTES", "").strip()
    if raw:
        try:
            value = int(raw)
        except ValueError:
            value = 0
        if value > 0:
            return value
    return BUILD_CONTEXT_EXPANDED_CAP


def _expanded_cap_detail(cap: int) -> str:
    # The 1 GiB wording is what clients have always seen; keep it for the default.
    if cap == 1 << 30:
        return "build context expands past 1 GiB"
    return f"build context expands past {cap} bytes"


def _validate_build_tar_members(members: list[Any], cap: int) -> list[tuple[Any, str]]:
    """Validate every tar member before extraction so path traversal, escaping links,
    special nodes, and oversized expansions are refused regardless of Python version."""
    validated: list[tuple[Any, str]] = []
    total_bytes = 0
    for member in members:
        if member.size < 0:
            raise SandboxOpError("invalid_build_context", 400, f"build context has negative member size: {member.name!r}")
        total_bytes += member.size
        if total_bytes > cap:
            raise SandboxOpError("invalid_build_context", 400, _expanded_cap_detail(cap))
        if member.isdir():
            norm = _normalize_tar_relpath(member.name, allow_root=True)
            validated.append((member, norm))
            continue
        norm = _normalize_tar_relpath(member.name, allow_root=False)
        if member.isreg():
            validated.append((member, norm))
            continue
        if member.issym():
            linkname = member.linkname
            if not linkname or "\x00" in linkname or linkname.startswith("/"):
                raise SandboxOpError("invalid_build_context", 400, f"build context symlink escapes root: {member.name!r}")
            # The fallback extractor does not rewrite link targets the way
            # tarfile.data_filter does: refuse any symlink containing a '..'
            # component so chained links (e.g. a -> '.', Dockerfile -> 'a/../x')
            # cannot escape work_root when resolved by the kernel.
            if ".." in linkname.split("/"):
                raise SandboxOpError("invalid_build_context", 400, f"build context symlink escapes root: {member.name!r}")
            parent = posixpath.dirname(norm)
            resolved = posixpath.normpath(posixpath.join(parent, linkname))
            if resolved == ".." or resolved.startswith("../") or resolved.startswith("/"):
                raise SandboxOpError("invalid_build_context", 400, f"build context symlink escapes root: {member.name!r}")
            validated.append((member, norm))
            continue
        if member.islnk():
            if member.linkname.startswith("/"):
                raise SandboxOpError("invalid_build_context", 400, f"build context hardlink escapes root: {member.name!r}")
            link_norm = _normalize_tar_relpath(member.linkname, allow_root=False)
            if link_norm == ".." or link_norm.startswith("../") or link_norm.startswith("/"):
                raise SandboxOpError("invalid_build_context", 400, f"build context hardlink escapes root: {member.name!r}")
            validated.append((member, norm))
            continue
        raise SandboxOpError("invalid_build_context", 400, f"build context contains unsupported member type: {member.name!r}")
    return validated


def _ensure_no_symlink_parents(work_root: Path, rel: str) -> Path:
    """Resolve *work_root / rel* while refusing any symlink ancestor inside *work_root*."""
    cur = work_root
    parts = [p for p in rel.split("/") if p]
    for part in parts[:-1]:
        cur = cur / part
        if cur.is_symlink():
            raise SandboxOpError("invalid_build_context", 400, f"build context path traverses symlink: {rel!r}")
        if not cur.exists():
            cur.mkdir(mode=0o755)
    target = cur / parts[-1] if parts else work_root
    if target.is_symlink():
        target.unlink()
    return target


def _extract_members_safe(tf: Any, validated: list[tuple[Any, str]], work: Path, cap: int) -> None:
    """Version-independent safe extractor (used when tarfile.extractall lacks filter='data')."""
    work_root = work.resolve()
    written_bytes = 0
    for member, norm in validated:
        if member.isdir():
            if not norm:
                continue
            target = _ensure_no_symlink_parents(work_root, norm)
            target.mkdir(mode=0o755, exist_ok=True)
            mode = (member.mode & 0o777) | 0o700
            os.chmod(target, mode)
            continue
        target = _ensure_no_symlink_parents(work_root, norm)
        if member.isreg():
            src_fh = tf.extractfile(member)
            if src_fh is None:
                raise SandboxOpError("invalid_build_context", 400, f"build context member is unreadable: {member.name!r}")
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(target, flags, 0o600)
            try:
                with os.fdopen(fd, "wb") as out_fh:
                    while True:
                        chunk = src_fh.read(65536)
                        if not chunk:
                            break
                        written_bytes += len(chunk)
                        if written_bytes > cap:
                            raise SandboxOpError("invalid_build_context", 400, _expanded_cap_detail(cap))
                        out_fh.write(chunk)
            finally:
                src_fh.close()
            # Same mode rule as filter="data": owner may read and write, no
            # setuid/setgid/sticky, no group or other write.
            os.chmod(target, (member.mode & 0o755) | 0o600)
            continue
        if member.issym():
            os.symlink(member.linkname, target)
            if not Path(os.path.realpath(target)).is_relative_to(work_root):
                raise SandboxOpError("invalid_build_context", 400, f"build context symlink escapes root: {member.name!r}")
            continue
        if member.islnk():
            link_norm = _normalize_tar_relpath(member.linkname, allow_root=False)
            link_cur = work_root
            for part in [p for p in link_norm.split("/") if p]:
                link_cur = link_cur / part
                if link_cur.is_symlink():
                    raise SandboxOpError("invalid_build_context", 400, f"build context hardlink target invalid: {member.name!r}")
            link_target = work_root / link_norm
            if not link_target.exists():
                raise SandboxOpError("invalid_build_context", 400, f"build context hardlink target invalid: {member.name!r}")
            if not link_target.resolve().is_relative_to(work_root):
                raise SandboxOpError("invalid_build_context", 400, f"build context hardlink escapes root: {member.name!r}")
            os.link(link_target, target)


def _extract_build_context(raw: bytes, work: Path) -> None:
    """Safely extract a tenant build-context tar into *work* within the expanded cap.

    Where tarfile has filter="data" (Python 3.12, the hotel image) extraction is
    exactly what the multipart route has always done: size check, then
    extractall(filter="data"). Only a Python without the data filter takes the
    member-by-member extractor; it never falls back to an unfiltered extractall.
    """
    import io
    import tarfile

    cap = _build_context_expanded_cap()
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
            members = tf.getmembers()
            if hasattr(tarfile, "data_filter"):
                if sum(max(m.size, 0) for m in members) > cap:
                    raise SandboxOpError("invalid_build_context", 400, _expanded_cap_detail(cap))
                tf.extractall(work, filter="data")
            else:
                validated = _validate_build_tar_members(members, cap)
                _extract_members_safe(tf, validated, work, cap)
    except SandboxOpError:
        raise
    except (tarfile.TarError, OSError) as exc:
        raise SandboxOpError("invalid_build_context", 400, f"build context is not a valid tar: {exc}") from exc


def _in_work(path: str) -> str:
    """Refuse a file path outside /work, the only directory mounted into the room.

    The files API reads and writes the host side of the mount. Any other path
    lands on the host beside it: the room never sees the file and a snapshot
    leaves it out, so a 200 there would be a lie.
    """
    if not isinstance(path, str) or not (path == "/work" or path.startswith("/work/")):
        raise SandboxOpError("path_outside_work", 400, f"the files API reaches /work only: {path!r}")
    return path


def _read_room_log(path: Path) -> str:
    """The first EXEC_OUTPUT_CAP bytes of a process log in the room's /work."""
    return _read_room_log_page(path, 0, EXEC_OUTPUT_CAP)["logs"]


def _read_room_log_page(path: Path, offset: int, limit: int) -> dict[str, Any]:
    """One page of a process log from the room's /work, without following a symlink.

    The room can write /work, so it can swap its log for a link to a host file
    (the hotel API key). O_NOFOLLOW refuses that; a FIFO or device reads empty.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return read_log_page(None, 0, offset, limit)
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return read_log_page(None, 0, offset, limit)
        return read_log_page(fh, st.st_size, offset, limit)


# The room container's own log (AB#419): what its entrypoint writes to stdout and
# stderr, kept by the daemon (json-file on a room kit host). One read returns at
# most this many bytes of each stream; ``more`` says there is more to read.
ENTRYPOINT_LOG_PAGE = 4 * 1024 * 1024
_DOCKER_LOG_TS = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$")
_ENTRYPOINT_CURSOR = re.compile(r"^(\d{1,20}):(\d{1,9}):(\d{1,20}):(\d{1,9})$")


def parse_entrypoint_cursor(cursor: str | None) -> tuple[int, int, int, int]:
    """(stdout ns, stdout lines at it read, stderr ns, stderr lines at it read) of a cursor.

    Each stream keeps its own place, so one stream's unfinished line does not
    hold back the other. "" reads from the start of what the daemon kept.
    """
    if cursor is None or cursor == "":
        return 0, 0, 0, 0
    match = _ENTRYPOINT_CURSOR.match(cursor) if isinstance(cursor, str) else None
    if match is None:
        raise SandboxOpError("invalid_request", 400, "entrypoint_cursor must be empty or a next_cursor this API returned")
    return int(match.group(1)), int(match.group(2)), int(match.group(3)), int(match.group(4))


def _docker_log_ns(stamp: str) -> int | None:
    """Unix ns of a ``docker logs --timestamps`` prefix (RFC 3339 with up to 9 fraction digits)."""
    match = _DOCKER_LOG_TS.match(stamp)
    if match is None:
        return None
    base, frac, zone = match.groups()
    try:
        whole = int(datetime.strptime(base, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp())
    except ValueError:
        return None
    if zone != "Z":
        sign = 1 if zone[0] == "+" else -1
        whole -= sign * (int(zone[1:3]) * 3600 + int(zone[4:6]) * 60)
    return whole * 1_000_000_000 + int((frac or "").ljust(9, "0"))


def _join_partials(stamp: str, rest: str, *, cut: bool = False) -> str:
    """One logical line from docker's partial messages.

    The daemon keeps a line over 16 KiB as partial messages that all carry the
    first one's time (moby daemon/logger/copier.go, partialTS), and docker logs
    prints each with that stamp and no newline between them. So the line's own
    stamp inside its text is docker's, and is dropped. A cut line may end inside
    one of those stamps; that piece is dropped too.
    """
    marker = stamp + " "
    text = rest.replace(marker, "")
    if cut:
        for size in range(len(marker) - 1, 0, -1):
            if text.endswith(marker[:size]):
                return text[:-size]
    return text


def _docker_log_lines(
    text: str, cut: bool, hold_partial: bool
) -> tuple[list[tuple[int, str]], tuple[int, str] | None]:
    """(ns, line) of each whole line of one stream, and its held last line (ns, text).

    A stream cut at the read cap ends in a cut line, and a running room's last
    line may lack its newline yet (docker prints the rest later, with the same
    stamp). Such a last line is held: it is not returned as a line, so the next
    read starts at or before it. A line with no timestamp prefix (not something
    docker writes) belongs to the line before it.
    """
    parts = text.split("\n")
    tail = parts.pop()  # "" when the text ends in a newline
    lines: list[tuple[int, str]] = []
    for part in parts:
        stamp, sep, rest = part.partition(" ")
        ns = _docker_log_ns(stamp) if sep else None
        if ns is None:
            if lines:
                lines[-1] = (lines[-1][0], lines[-1][1] + part + "\n")
            continue
        lines.append((ns, _join_partials(stamp, rest) + "\n"))
    held = None
    if tail:
        stamp, sep, rest = tail.partition(" ")
        ns = _docker_log_ns(stamp) if sep else None
        if ns is not None and (cut or hold_partial):
            held = (ns, _join_partials(stamp, rest, cut=cut))
        elif ns is not None:
            lines.append((ns, _join_partials(stamp, rest)))
        elif lines and not (cut or hold_partial):
            lines[-1] = (lines[-1][0], lines[-1][1] + tail)
    return lines, held


def _entrypoint_stream_page(
    text: str, cut: bool, hold_partial: bool, since: int, seen: int, read_since: int
) -> tuple[str, tuple[int, int], bool, bool]:
    """(new text, next (ns, lines at ns), truncated, idle) of one stream after its cursor.

    Idle: the read holds all of this stream and nothing of it is new or held.
    """
    lines, held = _docker_log_lines(text, cut, hold_partial)
    skip = seen
    kept: list[tuple[int, str]] = []
    for ns, line in lines:
        if ns < since:
            continue
        if ns == since and skip > 0:
            skip -= 1
            continue
        kept.append((ns, line))
    next_place = (since, seen)
    if kept:
        last = kept[-1][0]
        next_place = (last, sum(1 for ns, _ in kept if ns == last) + (seen if last == since else 0))
    if held is not None and held[0] > next_place[0]:
        # Stamps only rise within a stream, so nothing of it lies between the
        # last line returned and the held one. The next read starts at the held
        # line and does not spend its cap on lines already returned.
        next_place = (held[0], 0)
    if kept:
        return "".join(line for _, line in kept), next_place, False, False
    if not cut:
        return "", next_place, False, held is None
    if read_since != since:
        # The other stream is behind and the read started at its place: the cap
        # went on lines already returned. Wait for a read from this stream's place.
        return "", next_place, False, False
    if held is not None and held[0] == since:
        # The read started at this line and still holds nothing but it, so it is
        # longer than a read. Its parts share one time and --since cannot start
        # inside it: return what was read and move past it.
        return held[1], (since + 1, 0), True, False
    if held is None:
        # The cap fell inside the next line's stamp or right after a line already
        # returned: that next line is later than the lines read, so step past them.
        return "", (since + 1, 0), False, False
    return "", next_place, False, False


def entrypoint_log_page(
    stdout: str,
    stderr: str,
    cut: tuple[bool, bool],
    cursor: tuple[int, int, int, int],
    *,
    running: bool = True,
) -> dict[str, Any]:
    """The lines after *cursor* from one ``docker logs --timestamps --since`` read.

    docker logs has no byte offset (json-file rotates its files), so the cursor
    is, per stream, a time and how many lines at that time the read before
    returned: ``--since`` is inclusive, so those come back and are dropped here.
    The read itself starts at the earlier of the two times.
    """
    read_since = min(cursor[0], cursor[2])
    out, out_next, out_cut, out_idle = _entrypoint_stream_page(
        stdout, cut[0], running, cursor[0], cursor[1], read_since
    )
    err, err_next, err_cut, err_idle = _entrypoint_stream_page(
        stderr, cut[1], running, cursor[2], cursor[3], read_since
    )
    # The read starts at the earlier stream's place. A stream with nothing new
    # moves up to the other one's, so a quiet stream does not make every read
    # start over from its last line.
    if out_idle and err_next[0] > out_next[0]:
        out_next = (err_next[0], 0)
    if err_idle and out_next[0] > err_next[0]:
        err_next = (out_next[0], 0)
    return {
        "stdout": out,
        "stderr": err,
        "next_cursor": f"{out_next[0]}:{out_next[1]}:{err_next[0]}:{err_next[1]}",
        # A stream hit the read cap: read again from next_cursor for the rest.
        "more": any(cut),
        # A line longer than a read came back cut; the rest of it is not readable.
        "truncated": out_cut or err_cut,
    }


def _before_ns(text: str, limit_ns: int) -> tuple[str, bool]:
    """The part of one ``docker logs --timestamps`` stream stamped before *limit_ns* (AB#791).

    Returns (text, True) when the stream reached the switch: nothing after the
    kept text is ever served. A line with no stamp belongs to the line before
    it and goes with it. The kept text ends at a line boundary whenever
    anything was dropped.

    docker stamps every partial of a line over 16 KiB with the first one's
    time (_join_partials), so such a line may have been finished after the
    install under an earlier stamp. Only a later line stamped before the limit
    proves it ended before the install; the last kept line, when it is one of
    those, is dropped and the stream ends there.
    """
    if limit_ns <= 0:
        return "", bool(text)
    pos, last, last_partial, hit = 0, 0, False, False
    while pos < len(text):
        end = text.find("\n", pos)
        stop = len(text) if end < 0 else end + 1
        stamp, sep, rest = text[pos:stop].partition(" ")
        ns = _docker_log_ns(stamp) if sep else None
        if ns is not None and ns >= limit_ns:
            hit = True
            break
        if ns is not None:
            last, last_partial = pos, (stamp + " ") in rest
        pos = stop
    if last_partial:
        return text[:last], True
    return text[:pos], hit


def _withheld_page(page: dict[str, Any], sealed_ns: int) -> dict[str, Any]:
    """The entrypoint answer of a room past its first sealed-secret install (AB#791).

    sealed_since_ns marks the switch point (0: a secret with no known install
    time, nothing is returned). The cursor stays: nothing more is ever served.
    """
    return {
        **page,
        "sealed_since_ns": sealed_ns,
        "error": "entrypoint_log_withheld: this room has customer-sealed secrets; "
                 "its entrypoint output from the first install on stays in the room",
    }


def _sweep_stale_bases(own: Path) -> None:
    """Remove work bases an earlier instance left (killed mid-stop by systemd).

    Each instance keeps its rooms' /work under one mkdtemp base in TMPDIR. A
    stop that ran out of its time budget left those on the data volume for
    good; nothing else ever looked at them. Bases older than a minute that
    are not ours go. Only the kit sets the switch (one API per host).
    """
    try:
        parent = own.parent
        for base in parent.glob("cathedral-sandbox-*"):
            if base == own or not base.is_dir():
                continue
            try:
                if time.time() - base.stat().st_mtime < 60:
                    continue
                shutil.rmtree(base, ignore_errors=True)
                print(f"cathedral-sandbox: removed stale work base {base}", file=sys.stderr, flush=True)
            except OSError:
                continue
    except OSError:
        return


def _runs_on_overlay(guest: GuestRecord) -> bool:
    """True when the room's tunables set a runsc overlay (root:self or all:self), whose root file
    system writes a snapshot does not see. A room without tunables runs the hotel's own default."""
    if guest.tunables is None:
        return False
    overlay = ((guest.tunables.get("values") or {}).get("runsc") or {}).get("overlay2")
    return overlay is not None and str(overlay) != "none"


_ENV_NAME_OK = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")


@dataclass(frozen=True)
class _ForkPin:
    """A snapshot resolved once for a fork: id, the stored entry it was admitted against, the verified image."""

    snap_id: str
    image_name: str
    image_id: str
    entry: tuple
    base_meta: tuple[str, int] | None = None


class DockerGuestProvider:
    """SandboxProvider that runs each sandbox as a real Linux Docker (or Kata) guest."""

    # The API passes the room owner to create (sandbox_server.create).
    takes_owner = True

    def __init__(
        self,
        *,
        use_kata: bool = False,
        default_image: str = "alpine:3.20",
        inner: InMemorySandboxProvider | None = None,
        client: DockerClient | None = None,
        snapshot_kek: bytes | None = None,
        snapshot_cluster_kek: bytes | None = None,
        snapshot_x25519_private: bytes | None = None,
        snapshot_hotel_name: str | None = None,
        snapshot_binding_sha256: str | None = None,
        snapshot_ipc_key: bytes | None = None,
        rclone_bin: str | None = None,
        snapshot_store: SnapshotIndexStore | None = None,
    ) -> None:
        self._client = client if client is not None else DockerClient()
        self._use_kata = use_kata
        self._default_image = default_image
        self._snapshot_kek = snapshot_kek
        self._snapshot_cluster_kek = snapshot_cluster_kek
        self._snapshot_x25519_private = snapshot_x25519_private
        self._snapshot_hotel_name = snapshot_hotel_name
        self._snapshot_binding_sha256 = snapshot_binding_sha256 or ""
        self._snapshot_ipc_key = snapshot_ipc_key
        self._rclone_bin = rclone_bin
        self._snapshot_offload: dict[str, dict[str, Any]] = {}  # snap_id -> offload metadata & K1-wrapped DEK
        self._snapshot_offload_inflight: set[str] = set()  # snap_ids with an offload currently running
        self._guests: dict[str, GuestRecord] = {}
        self._snapshot_images: dict[str, str] = {}
        # Reconcile state, all under self._inner._lock (see _converge): room id -> what the engine last said.
        self._reconcile_pending: dict[str, str | None] = {}
        self._reconcile_failures: dict[str, int] = {}
        self._reconciling: set[str] = set()
        # Rooms whose container a reconcile, a thaw or the liveness read (AB#920) found exited, dead or
        # gone, with why when known: GET, wait and list say "failed" from then on, never what the
        # customer last asked for.
        self._ended_rooms: dict[str, str | None] = {}
        self._lifecycle_locks: dict[str, threading.Lock] = {}
        self._fork_pins: dict[str, _ForkPin] = {}  # new room id -> the pin its fork starts from
        self._pending_image_rm: dict[str, int] = {}  # snapshot image -> failed removals, retried each sweep
        # Snapshot image -> committed id, from the record's drop until the image is gone (under the provider
        # lock). D7 keeps refusing a plain create from it: a room started from it would keep the image in use.
        self._doomed_image_ids: dict[str, str] = {}
        self._snapshot_meta: dict[str, dict[str, Any]] = {}  # snapshot id -> sizes and image
        self._snapshot_base_meta: dict[str, tuple[str, int]] = {}  # snapshot id -> (base_image_key, base_image_bytes)
        self._snapshot_owners: dict[str, str] = {}  # snapshot id -> owner_id (AB#650)
        self._built_images: dict[str, str] = {}  # content_hash -> tag
        self._build_locks: dict[str, threading.Lock] = {}  # tag -> lock; one build per tag
        self._build_locks_guard = threading.Lock()
        # Anonymous pulls run once per image at a time (AB#534). A waiter whose
        # generation moved while it waited reuses that pull instead of pulling.
        self._pull_locks: dict[str, threading.Lock] = {}
        self._pull_gen: dict[str, int] = {}
        self._pull_guard = threading.Lock()
        # Image names a pull or create is authorizing right now, and the lock that makes delete_image's
        # check-and-remove atomic against the start of one. Nothing else coordinated a grant with a
        # removal: the GC timer relies on Docker refusing a used image, a delete cannot (the grant that
        # decides it lands after the pull).
        # Held only for in-memory bookkeeping, never across a Docker call: a slow removal must not stall
        # the creates of other images or guests.
        self._image_state_lock = threading.Lock()
        self._image_state_changed = threading.Condition(self._image_state_lock)
        self._authorizing: dict[str, int] = {}
        self._deleting: set[str] = set()  # every name and the id of images delete_image is removing
        # GC state. A sandbox id in _doomed has a "deleting" record and a container
        # that is not yet confirmed gone. Only one drain runs at a time.
        self._owner = os.environ.get("CATHEDRAL_SANDBOX_OWNER", "").strip() or "default"
        self._doomed: dict[str, str] = {}  # sandbox_id -> container_id
        # Room networks (see RoomNetworkPool). A port is held from the start of
        # docker run until the container is confirmed gone.
        self._net_pool = RoomNetworkPool.from_env()
        # Hotel egress daemon (sandbox_egress.py). With it, internet, deny_all
        # and allowlist guests all get a bridge port, and the daemon enforces
        # the policy outside the guest. Without it, only internet guests get a
        # port and the other modes fail closed to network none.
        self._egress = EgressClient.from_env()
        # Persistent workspaces (#305). None: CATHEDRAL_WORKSPACE_ROOT is unset.
        self._workspaces = WorkspaceStore.from_env(self._client)
        # Byte quota on each room's directory, so /work cannot fill the data
        # volume (AB#396). The kit turns it on; the create fails without it.
        self._work_quota = (
            XfsProjectQuota() if os.environ.get("CATHEDRAL_SANDBOX_WORK_QUOTA", "").strip() == "1" else None
        )
        self._work_quota_ids: dict[str, tuple[int, Path]] = {}  # sandbox_id -> (project id, base dir)
        self._work_quota_lock = threading.Lock()
        # Per-guest image ownership (AB#650 Gate S.1). Fail closed when metadata
        # is missing: a local image with no grant cannot start.
        self._image_owners = ImageOwnerStore()
        # Durable per-boot snapshot index on scratch (Spec 070 v2 PR B; default OFF,
        # delete legacy in-memory fallback 14 days after last sealed hotel rolls or by 2027-02-28).
        self._snapshot_store: SnapshotIndexStore | None = (
            snapshot_store if snapshot_store is not None else SnapshotIndexStore.from_env()
        )
        # Images owners keep from the image GC (AB#860). None: no pins file set.
        pins_file = pins_path()
        self._image_pins = ImagePinStore(pins_file) if pins_file is not None else None
        # Customer-sealed secrets (AB#417). None: CATHEDRAL_SEALED_SECRETS_DIR is unset.
        secrets_root = os.environ.get("CATHEDRAL_SEALED_SECRETS_DIR", "").strip()
        self._secrets_root = Path(secrets_root) if secrets_root else None
        # In-room report call (AB#1001). None unless the hotel is dedicated and
        # CATHEDRAL_ROOM_ATTEST_DIR is set: shared hotels never mount a report socket.
        attest_root = os.environ.get("CATHEDRAL_ROOM_ATTEST_DIR", "").strip()
        dedicated = os.environ.get("CATHEDRAL_HOTEL_TENANCY", "").strip().lower() == "dedicated"
        self._attest_root = Path(attest_root) if attest_root and dedicated else None
        self._doomed_ws: dict[str, tuple[str, str, str, bool]] = {}  # sandbox_id -> workspace of a queued removal
        self._doomed_nets: dict[str, str | None] = {}  # sandbox_id -> network of a queued removal
        self._net_pending: dict[str, str] = {}  # sandbox_id -> network while docker run runs
        self._doomed_attempts: dict[str, int] = {}
        # sandbox_id -> pid -> start time of each runsc process a forced kill found for a leaving
        # room, so a later drain can prove them gone after the kill's own wait ran out.
        self._doomed_runsc: dict[str, dict[int, str]] = {}
        # Leaving rooms whose stuck-delete ALERT line is already logged (one line per room).
        self._doomed_alerted: set[str] = set()
        self._doomed_lock = threading.Lock()
        # Spec 2a: rooms in their ready wait, sandbox_id -> (the starting thread, set once its create
        # is settled). A retry of that create waits on it, so it never answers with a room the
        # first request may still delete.
        self._readying: dict[str, tuple[int, threading.Event]] = {}
        self._readying_lock = threading.Lock()
        self._drain_lock = threading.Lock()
        self._gc_parallelism = _env_int("CATHEDRAL_SANDBOX_GC_PARALLELISM", 8, minimum=1)
        self._rm_timeout = _env_float("CATHEDRAL_SANDBOX_RM_TIMEOUT", 60.0, minimum=0.1)
        # docker kill before docker rm (AB#863): a killed room leaves quota at once.
        self._kill_timeout = _env_float("CATHEDRAL_SANDBOX_KILL_TIMEOUT", 10.0, minimum=0.1)
        # AB#1162: a room still deleting this long after its delete, whose docker kill is not
        # confirmed, gets its runsc sandbox killed from the guest; that kill waits this long.
        self._force_kill_after = _env_float("CATHEDRAL_SANDBOX_FORCE_KILL_AFTER", 60.0)
        self._force_kill_timeout = _env_float("CATHEDRAL_SANDBOX_FORCE_KILL_TIMEOUT", 10.0, minimum=0.1)
        self._proc_root = Path("/proc")
        self._kill_process: Callable[[Path, int, str], None] = _sigkill_pinned
        self._reconcile_interval = _env_float("CATHEDRAL_SANDBOX_RECONCILE_SECONDS", 60.0)
        self._last_reconcile: float | None = None
        # AB#920: GET, wait and list read every room's engine state from one docker ps, at most once
        # per this many seconds; concurrent callers share the read in flight.
        self._liveness_max_age = _env_float("CATHEDRAL_SANDBOX_LIVENESS_SECONDS", 3.0)
        self._liveness_at: float | None = None
        self._liveness_lock = threading.Lock()
        # AB#864: docker State per room id from the last reconcile, and why a
        # stopped room's container ended (oom_killed / container_exited). A dead
        # room stays listed until TTL or idle; these only say why it is dead.
        self._container_states: dict[str, str] = {}
        self._container_ends: dict[str, str] = {}
        # Image pulls. "missing" (default) pulls only when the image is not local;
        # "always" restores the old pull-on-every-create behaviour.
        self._pull_policy = (os.environ.get("CATHEDRAL_SANDBOX_PULL_POLICY", "").strip().lower() or "missing")
        self._registry_mirror = os.environ.get("CATHEDRAL_SANDBOX_REGISTRY_MIRROR", "").strip() or None
        # Host pull-through image cache (docs/REBOOT_PROOF_IMAGE_STORE.md): anonymous pulls only, by digest.
        self._image_cache = ImageCache.from_env()
        # Images pulled with registry credentials. A create of one of these always
        # pulls, so the registry still checks the caller's credentials.
        self._auth_pulled: set[str] = _load_auth_pulled()
        try:
            self._start_commands = load_start_commands()
        except StartCommandsError as exc:
            raise SandboxOpError(
                "runtime_unavailable",
                503,
                f"the hotel's start-command allowlist is unusable: {exc}",
                retry_after=30,
            ) from exc
        if not self._client.info_ok():
            raise SandboxOpError(
                "runtime_unavailable",
                503,
                "docker daemon is not available; start Docker or use --runtime memory",
                retry_after=30,
            )
        if use_kata:
            probe = self._client.run(
                ["docker", "info", "--format", "{{json .Runtimes}}"],
                timeout=5.0,
            )
            runtime_name = self._client.kata_runtime
            if probe.returncode != 0 or runtime_name not in (probe.stdout or ""):
                if not shutil.which(runtime_name) and "kata" not in (probe.stdout or "").lower():
                    raise SandboxOpError(
                        "runtime_unavailable",
                        503,
                        f"kata runtime {runtime_name!r} is not registered with this Docker daemon",
                        retry_after=60,
                    )
        runtime_label = "kata" if use_kata else "docker"
        # The OCI runtime under each guest decides kernel isolation for /v1/status.
        self._oci_runtime = (
            self._client.kata_runtime
            if use_kata
            else (self._client.guest_runtime or self._client.default_runtime())
        )
        snapshot_tars_dir = self._snapshot_store.tars_dir if self._snapshot_store is not None else None
        if inner is not None:
            self._inner = inner
            if snapshot_tars_dir is not None and self._inner._snapshot_dir is None:  # noqa: SLF001
                self._inner._snapshot_dir = snapshot_tars_dir  # noqa: SLF001
                snapshot_tars_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        elif os.environ.get("CATHEDRAL_SANDBOX_KEYS", "").strip():
            self._inner = provider_from_environment(
                enforce_disk=True,
                runtime_label=runtime_label,
                snapshot_dir=snapshot_tars_dir,
            )
        else:
            self._inner = InMemorySandboxProvider(
                enforce_disk=True,
                runtime_label=runtime_label,
                snapshot_dir=snapshot_tars_dir,
            )
        if self._work_quota is not None:
            # AB#1204: in background disk mode a write checks the room's quota
            # number instead of walking its files.
            self._inner.disk_used_probe = self._room_disk_used
        self._capabilities_dind = False
        self._runtimes: dict[str, Any] | None = None  # daemon runtimes, read on the first tunables create
        self._load_persisted_snapshots()
        if os.environ.get("CATHEDRAL_SANDBOX_SWEEP_STALE_BASES", "") == "1":
            _sweep_stale_bases(self._inner._base)  # noqa: SLF001

    @property
    def workspace_store(self) -> WorkspaceStore | None:
        return self._workspaces

    @property
    def egress_client(self) -> EgressClient | None:
        return self._egress

    @property
    def applies_tunables(self) -> bool:
        """Per-room tunables are runsc variants, so a Kata hotel cannot apply them."""
        return not self._use_kata

    def _room_runtime(self, tunables) -> tuple[str, list[str]]:
        """The runsc variant for *tunables*, checked against the daemon's own runtimes."""
        from cathedral.room_tunables import RoomTunablesError, check_runtime, runtime_name

        name = runtime_name(tunables)
        for fresh in (False, True):
            if fresh or self._runtimes is None or name not in self._runtimes:
                self._runtimes = self._client.runtimes()
            try:
                return name, check_runtime(self._runtimes, self._oci_runtime, tunables)
            except RoomTunablesError as exc:
                if fresh:
                    raise SandboxOpError(exc.code, 409, str(exc)) from None
        raise AssertionError("unreachable")

    def _room_runtime_label(self, guest: GuestRecord) -> str:
        """The runtime this room runs under: kata, runsc (gVisor, any variant), else the OCI runtime's name (runc).

        Follows the runtime create_and_start chose for the room: a tunables variant, else the DinD
        runtime for a DinD room, else the hotel's guest runtime. "docker" names the engine, not the
        isolation, so it is never the label; the broker shows this as room_runtime and treats a "docker"
        label as an older guest's generic one."""
        if self._use_kata:
            return "kata"
        chosen = ""
        if guest.tunables is not None:
            chosen = str(guest.tunables.get("runtime") or "")
        if not chosen and guest.dind:
            chosen = self._client.dind.runtime or ""
        if not chosen:
            chosen = self._oci_runtime
        if runtime_is_gvisor(chosen):
            return "runsc"
        return chosen.strip() or "runc"

    def _owner_key(self, owner: str | None) -> str:
        return owner_hash(owner) if owner else ""

    def _image_id_of(self, ref: str) -> str | None:
        inspected = self._client.image_inspect(ref)
        return normalize_image_id(str(inspected.get("Id") or ""))

    def _require_snapshot_owner(self, snapshot_ref: str, owner: str) -> None:
        """Refuse a fork of another guest's snapshot on the same hotel key. *snapshot_ref* is a snapshot id,
        resolved once by the caller; it is looked up by id only."""
        snap_id = self._snapshot_by_id(snapshot_ref)
        if snap_id is None:
            # Inner visibility (per api_key) still answers snapshot_not_found.
            return
        recorded = self._snapshot_owners.get(snap_id)
        if recorded is None:
            # Legacy snapshot with no guest grant: fail closed for a new fork.
            raise SandboxOpError("snapshot_not_found", 404, f"no snapshot {snapshot_ref}")
        if recorded != owner:
            raise SandboxOpError("snapshot_not_found", 404, f"no snapshot {snapshot_ref}")

    def _looks_like_image_id(self, ref: str) -> bool:
        raw = ref.strip().lower()
        if normalize_image_id(raw):
            return True
        # Bare 64-hex or short docker ids have no registry fallback (AB#650).
        if len(raw) in (12, 64) and all(c in "0123456789abcdef" for c in raw):
            return True
        return False

    def _authorize_image(self, image: str, owner: str, *, registry_auth: Mapping[str, str] | None = None) -> str:
        """_authorize_image_unmarked, with *image* marked as in flight so delete_image leaves it alone."""
        # Keyed by the normalized name, so "alpine:3.20" and "docker.io/library/alpine:3.20" are one image.
        key = normalize_image_name(image)
        with self._image_state_changed:
            # Only this image waits, and only while its removal runs; a stuck rm must not wedge creates.
            self._image_state_changed.wait_for(lambda: key not in self._deleting, timeout=_IMAGE_DELETE_WAIT_SECONDS)
            self._authorizing[key] = self._authorizing.get(key, 0) + 1
        try:
            return self._authorize_image_unmarked(image, owner, registry_auth=registry_auth)
        finally:
            with self._image_state_changed:
                left = self._authorizing.get(key, 1) - 1
                if left > 0:
                    self._authorizing[key] = left
                else:
                    self._authorizing.pop(key, None)

    def _authorize_image_unmarked(
        self, image: str, owner: str, *, registry_auth: Mapping[str, str] | None = None
    ) -> str:
        """Ensure *owner* may start *image*; pull to earn a registry grant if needed.

        Returns the immutable image id that was authorized. Never falls back to
        a cached local image when registry authorization fails. Snapshot and
        build artifacts cannot be earned by renaming them and pulling.
        """
        local_id = self._image_id_of(image) if self._client.image_exists(image) else None
        if local_id and self._image_owners.owns(local_id, owner):
            # Preserve credential rechecks for private images and pull-policy always.
            if registry_auth is not None or image in self._auth_pulled or self._pull_policy == "always":
                self._ensure_image(image, registry_auth=registry_auth, refresh=True)
                if (registry_auth is not None or image in self._auth_pulled) and not self._client.registry_access(
                    image, registry_auth=registry_auth
                ):
                    # The pull of a digest already here asked no registry.
                    raise SandboxOpError(
                        "image_pull_failed", 502, f"the registry refused {image} to this create's login"
                    )
                # Refresh may land a newer Id under the same tag; grant that Id
                # so the post-authorize require() on the run Id can pass.
                refreshed = self._image_id_after_auth(image, registry_auth=registry_auth)
                if refreshed is None:
                    raise SandboxOpError(
                        "image_pull_failed", 502, f"image {image} has no docker id after pull"
                    )
                if refreshed != local_id:
                    if self._image_owners.provenance(refreshed) in ("snapshot", "build") and not self._image_owners.owns(
                        refreshed, owner
                    ):
                        raise SandboxOpError(
                            "image_not_owned",
                            403,
                            "this guest cannot use that image on this hotel",
                        )
                    self._image_owners.grant(refreshed, owner, provenance="registry", ref=image)
                    return refreshed
            if not self._looks_like_image_id(image):
                try:
                    # The owner's name for the image, for its image list (AB#860).
                    self._image_owners.note_ref(local_id, owner, image)
                except SandboxOpError:
                    pass  # the list misses a name; the create must not fail for it
            return local_id

        if self._looks_like_image_id(image):
            raise SandboxOpError(
                "image_not_owned",
                403,
                "this guest cannot use that image on this hotel",
            )
        if local_id is not None:
            prov = self._image_owners.provenance(local_id)
            if prov in ("snapshot", "build"):
                raise SandboxOpError(
                    "image_not_owned",
                    403,
                    "this guest cannot use that image on this hotel",
                )
        # Registry authorization: a successful pull under this caller's credentials
        # (or anonymous access). A cache hit alone is not enough.
        try:
            self._ensure_image(image, registry_auth=registry_auth, refresh=True)
        except SandboxOpError:
            if local_id is not None:
                raise SandboxOpError(
                    "image_not_owned",
                    403,
                    "this guest cannot use that image on this hotel",
                ) from None
            raise
        # The pull alone is no grant: of a digest already here it asked no
        # registry, and without a login it ran under the hotel's own config.
        if not self._client.registry_access(image, registry_auth=registry_auth):
            raise SandboxOpError(
                "image_not_owned",
                403,
                "this guest cannot use that image on this hotel",
            )
        image_id = self._image_id_after_auth(image, registry_auth=registry_auth)
        if image_id is None:
            raise SandboxOpError("image_pull_failed", 502, f"image {image} has no docker id after pull")
        # A pull that still resolves to a snapshot/build id did not authorize it.
        if self._image_owners.provenance(image_id) in ("snapshot", "build") and not self._image_owners.owns(
            image_id, owner
        ):
            raise SandboxOpError(
                "image_not_owned",
                403,
                "this guest cannot use that image on this hotel",
            )
        self._image_owners.grant(image_id, owner, provenance="registry", ref=image)
        return image_id

    def _image_id_after_auth(
        self, image: str, *, registry_auth: Mapping[str, str] | None = None
    ) -> str | None:
        """Immutable id of *image*, falling back to its Hub-direct digest pull."""
        image_id = self._image_id_of(image)
        if image_id is not None or registry_auth is None:
            return image_id
        direct = hub_direct_ref(image)
        if direct and direct != image:
            return self._image_id_of(direct)
        return None

    def _require_credentials_support(self, credentials) -> None:
        if credentials and self._egress is None:
            raise SandboxOpError(
                "credentials_unavailable", 501,
                "this hotel has no egress daemon, so it cannot attach credentials",
            )

    @property
    def capabilities_dind(self) -> bool:
        return self._capabilities_dind or any(g.dind for g in self._guests.values())

    def authorize(self, api_key: str | None) -> None:
        self._inner.authorize(api_key)

    def build_image(
        self, dockerfile: str, context: bytes | None = None, *, owner: str | None = None
    ) -> dict[str, Any]:
        """Build *dockerfile* with an optional gzip tar *context*. Cached by content.

        The tag is cathedral-build-<hash>:latest, where the hash covers the
        Dockerfile and the context bytes. A second build of the same content
        only checks that the image is present.

        On a shared sealed hotel (Option A / AB#650) this refuses before Docker
        runs: a Dockerfile can ``FROM`` or ``COPY --from`` a foreign local image.
        When builds are allowed, the resulting image id is granted to *owner*
        so a later create by the same guest does not re-pull.
        """
        refuse_shared_hotel_build()
        if not dockerfile.strip():
            raise SandboxContractError("invalid_build", "dockerfile must not be empty")
        digest = hashlib.sha256(dockerfile.encode("utf-8") + b"\0" + (context or b"")).hexdigest()
        tag = f"cathedral-build-{digest[:16]}:latest"
        with self._build_locks_guard:
            lock = self._build_locks.setdefault(tag, threading.Lock())
        with lock:
            cached = self._client.image_exists(tag)
            if not cached:
                work = Path(tempfile.mkdtemp(prefix="cathedral-build-"))
                try:
                    if context:
                        _extract_build_context(context, work)
                    (work / "Dockerfile").write_text(dockerfile, encoding="utf-8")
                    self._client.build(tag=tag, context_dir=work)
                finally:
                    shutil.rmtree(work, ignore_errors=True)
        effective_owner = owner if owner is not None else owner_id(None, None)
        image_id = self._image_id_of(tag)
        if image_id is not None:
            self._image_owners.grant(image_id, effective_owner, provenance="build", ref=tag)
        return {
            "image": tag,
            "content_hash": "sha256:" + digest,
            "cached": cached,
            "size_bytes": self._client.image_size(tag),
        }

    def _build_image(self, request: CreateSandboxRequest) -> str:
        assert request.build is not None
        refuse_shared_hotel_build()
        content_hash = request.build.content_hash
        cached = self._built_images.get(content_hash)
        if cached and self._client.image_exists(cached):
            return cached
        short = content_hash.split(":")[-1][:16]
        tag = f"cathedral-build-{short}:latest"
        if self._client.image_exists(tag):
            self._built_images[content_hash] = tag
            return tag
        work = Path(tempfile.mkdtemp(prefix="cathedral-build-"))
        try:
            if request.build.context_tar_url:
                raw = _fetch_context_tar(request.build.context_tar_url)
                _extract_build_context(raw, work)
            (work / "Dockerfile").write_text(request.build.dockerfile, encoding="utf-8")
            self._client.build(tag=tag, context_dir=work)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        self._built_images[content_hash] = tag
        return tag

    def _image_for(self, request: CreateSandboxRequest) -> str:
        if request.image is not None:
            return request.image.image
        if request.snapshot_id is not None:
            return self._snapshot_image(request.snapshot_id)
        if request.build is not None:
            return self._build_image(request)
        return self._default_image

    def _resolve_snapshot(self, ref: str) -> str | None:
        """Return the snapshot id for *ref* (an id or a name), or None when unknown or expired.

        An expired snapshot is not found, before anything else about it is looked at."""
        with self._inner._lock:  # noqa: SLF001
            snapshots = self._inner._snapshots  # noqa: SLF001
            visible = self._inner._snapshot_visible  # noqa: SLF001
            expired = self._inner._snapshot_expired  # noqa: SLF001
            if ref in snapshots and visible(ref) and not expired(snapshots[ref][1]):
                return ref
            if looks_like_snapshot_id(ref):
                # An id-shaped reference is an id only: a name equal to a gone or expired id is not followed.
                return None
            for sid, (_, rec) in snapshots.items():
                if rec.name == ref and visible(sid) and not expired(rec):
                    return sid
        return None

    def _snapshot_by_id(self, snap_id: str) -> str | None:
        """*snap_id* when it names a visible, unexpired snapshot by id; never matched against names, so a name
        can not redirect a lookup that already resolved to an id."""
        with self._inner._lock:  # noqa: SLF001
            snapshots = self._inner._snapshots  # noqa: SLF001
            if snap_id in snapshots and self._inner._snapshot_visible(snap_id) \
                    and not self._inner._snapshot_expired(snapshots[snap_id][1]):  # noqa: SLF001
                return snap_id
        return None

    def _pin_snapshot(self, ref: str) -> "_ForkPin":
        """Look up snapshot id *ref* (by id only; the caller resolved any name once) and verify its image.
        The pin carries the snapshot id, the stored entry and the verified image id; a fork starts from the
        pin, never from a name or a tag.

        Unknown or expired: 404 snapshot_not_found. A record whose committed image is gone from this host,
        or has another id than the record's committed_image_id: 409 snapshot_corrupt."""
        snap_id = self._snapshot_by_id(ref)
        if snap_id is None:
            raise SandboxOpError("snapshot_not_found", 404, f"no snapshot {ref} on this host")
        with self._inner._lock:  # noqa: SLF001
            entry = self._inner._snapshots.get(snap_id)  # noqa: SLF001
            image = self._snapshot_images.get(snap_id)
            expected = self._snapshot_meta.get(snap_id, {}).get("committed_image_id")
            base_meta = self._snapshot_base_meta.get(snap_id)
        if entry is None:
            raise SandboxOpError("snapshot_not_found", 404, f"no snapshot {ref} on this host")
        if not image or not expected or not self._client.image_exists(image):
            raise SandboxOpError("snapshot_corrupt", 409, f"snapshot {snap_id} has no committed image on this host")
        if self._image_id_of(image) != expected:
            raise SandboxOpError("snapshot_corrupt", 409, f"snapshot {snap_id}: its image is not the one that was captured")
        return _ForkPin(snap_id, image, expected, entry, base_meta)

    def _snapshot_changed_during_start(
        self, request: CreateSandboxRequest, pin: "_ForkPin | None", run_image: str
    ) -> SandboxOpError | None:
        """The refusal for a container that started from a snapshot whose standing changed meanwhile, or None."""
        if pin is not None:
            if not self._pin_still_holds(pin):
                return SandboxOpError("snapshot_corrupt", 409, f"snapshot {pin.snap_id} changed during the fork")
            return None
        if request.snapshot_id is None and run_image.removeprefix("sha256:") in self._snapshot_image_keys()[0]:
            return SandboxOpError("snapshot_image_fork_only", 400, "a snapshot's image starts only through a fork of that snapshot")
        return None

    def _pin_still_holds(self, pin: "_ForkPin") -> bool:
        with self._inner._lock:  # noqa: SLF001
            return (
                self._inner._snapshots.get(pin.snap_id) is pin.entry  # noqa: SLF001
                and self._snapshot_meta.get(pin.snap_id, {}).get("committed_image_id") == pin.image_id
            )

    def _snapshot_image(self, ref: str) -> str:
        """The committed image name of snapshot *ref*, verified (see _pin_snapshot)."""
        return self._pin_snapshot(ref).image_name

    # ---- D7: only the fork call may start a snapshot's image
    _HEX_ID = re.compile(r"(?:sha256:)?([0-9a-f]{64})")
    _NAME_ONLY = "name-only"  # a reserved snapshot image name whose id this provider does not hold

    def _snapshot_image_keys(self) -> tuple[set[str], dict[str, str]]:
        """(committed image ids as 64 hex, image name -> id) of every snapshot this provider holds."""
        with self._inner._lock:  # noqa: SLF001
            metas = list(self._snapshot_meta.values())
            metas += [{"image": image, "committed_image_id": iid} for image, iid in self._doomed_image_ids.items()]
        ids = {m["committed_image_id"].removeprefix("sha256:") for m in metas if m.get("committed_image_id")}
        names = {m["image"]: m.get("committed_image_id", "") for m in metas if m.get("image")}
        return ids, names

    def _names_snapshot_image(self, ref: str | None, digest: str | None = None) -> str | None:
        """The snapshot image *ref* (id, name, tag, name@digest, a template that resolves to one, or
        another tag on the same image) or *digest* names: its id, _NAME_ONLY for a name in the reserved
        cathedral-snap- space whose id is not known here, or None. Taken under the provider lock."""
        ids, names = self._snapshot_image_keys()
        seen: set[str] = set()
        candidates = [ref or "", digest or ""]
        if ref:
            with self._inner._lock:  # noqa: SLF001
                tmpl = self._inner._templates.get(ref)  # noqa: SLF001
            if tmpl is not None:
                candidates.append(tmpl.image_ref)
        for cand in candidates:
            if not cand or cand in seen:
                continue
            seen.add(cand)
            base = cand.split("@", 1)[0]
            for key in (cand, base):
                if key in names:
                    return names[key] or self._NAME_ONLY
            if base.startswith("cathedral-snap-"):
                return self._NAME_ONLY
            for part in (cand, cand.split("@", 1)[-1]):
                m = self._HEX_ID.fullmatch(part.strip().lower())
                if m and m.group(1) in ids:
                    return "sha256:" + m.group(1)
        # Another tag on the same image: the engine's own id decides (no snapshot, nothing to compare).
        if not ids:
            return None
        for cand in candidates[:1] + candidates[2:]:
            if cand and self._client.image_exists(cand):
                inspected = normalize_image_id(str(self._client.image_inspect(cand).get("Id") or ""))
                if inspected is not None and inspected.removeprefix("sha256:") in self._snapshot_image_keys()[0]:
                    return inspected
        return None

    def _owner_holds_image(self, image_id: str, owner: str) -> bool:
        try:
            self._image_owners.require(image_id, owner)
        except SandboxOpError:
            return False
        return True

    def create(
        self,
        request: CreateSandboxRequest,
        *,
        api_key: str | None,
        idempotency: str | None,
        body_digest: str,
        owner: str | None = None,
    ) -> dict[str, Any]:
        self._require_credentials_support(request.network.credentials)
        # Absence of guest identity is its own scope, never a wildcard (AB#650).
        if owner is None:
            owner = owner_id(api_key, None)
        if request.build is not None:
            refuse_shared_hotel_build()
        replay = self._replay_of_started_create(api_key, owner, idempotency, body_digest)
        if replay is not None:
            # A retry of a create that already started its rooms answers as it did, even if its snapshot
            # has since expired or gone: nothing new starts, so there is nothing to resolve.
            return replay
        pin: _ForkPin | None = None
        if request.snapshot_id is not None:
            # Fail before any record exists. A fork never starts another image. The snapshot is resolved
            # ONCE here; from now on the fork carries its id, not the name or a tag.
            snap_id = self._resolve_snapshot(request.snapshot_id)
            if snap_id is None:
                raise SandboxOpError("snapshot_not_found", 404, f"no snapshot {request.snapshot_id} on this host")
            self._require_snapshot_owner(snap_id, owner)
            pin = self._pin_snapshot(snap_id)
            request = replace(request, snapshot_id=snap_id)
        elif request.image is not None:
            match = self._names_snapshot_image(request.image.image, request.image.digest)
            # A caller who does not hold the image gets the ownership refusal as before; the owner gets this one.
            if match and (match == self._NAME_ONLY or self._owner_holds_image(match, owner)):
                raise SandboxOpError("snapshot_image_fork_only", 400, "a snapshot's image starts only through a fork of that snapshot")
        if request.workspace is not None:
            # Fail before any record exists: 404 for a workspace of another owner.
            if self._workspaces is None:
                raise SandboxOpError("workspaces_unavailable", 501, "this hotel has no workspaces")
            self._workspaces.check(owner, request.workspace.name)
        # Scope Idempotency-Key by owner so two guests on one hotel key cannot
        # replay each other's successful creates.
        scoped_idem = None
        if idempotency is not None:
            scoped_idem = f"{owner_hash(owner)}:{idempotency}"
        docs = self._inner.create(
            request, api_key=api_key, idempotency=scoped_idem, body_digest=body_digest
        )
        batch = docs["sandboxes"] if "sandboxes" in docs else [docs]
        started: list[dict[str, Any]] = []
        try:
            if pin is not None:
                for doc in batch:
                    self._fork_pins[doc["id"]] = pin
                if not self._pin_still_holds(pin):
                    # The record or its image changed while the files were unpacked: nothing starts.
                    raise SandboxOpError("snapshot_corrupt", 409, f"snapshot {pin.snap_id} changed during the fork")
            for doc in batch:
                self._await_ready_wait(doc["id"])
                existing = self._guests.get(doc["id"])
                if existing is not None:
                    started.append(self._enrich_doc(doc, existing))
                else:
                    started.append(self._start_guest(doc, request, owner))
        except Exception:
            # One failed guest fails the whole create. Release every record and
            # guest of this batch, so no ghost holds quota, and forget the
            # Idempotency-Key so a retry creates again.
            for doc in batch:
                self._fork_pins.pop(doc["id"], None)
                self.delete(doc["id"])
            if scoped_idem is not None:
                with self._inner._lock:  # noqa: SLF001
                    seen = self._inner._idempotency.get((api_key, scoped_idem))  # noqa: SLF001
                    if seen is not None and seen[1] is docs:
                        del self._inner._idempotency[(api_key, scoped_idem)]  # noqa: SLF001
            raise
        finally:
            # After the clean-up above: a retry that waited sees the room gone or ready, never between.
            self._settle_ready_waits(batch)
        if "sandboxes" in docs:
            return {"sandboxes": started, "count": len(started)}
        return started[0]

    def _replay_of_started_create(
        self, api_key: str | None, owner: str, idempotency: str | None, body_digest: str
    ) -> dict[str, Any] | None:
        """The stored answer of an Idempotency-Key create with the same body whose rooms all have a guest, or None.

        None sends the request down the full create path, which checks the snapshot and answers any conflict.
        """
        if idempotency is None:
            return None
        with self._inner._lock:  # noqa: SLF001
            seen = self._inner._idempotency.get((api_key, f"{owner_hash(owner)}:{idempotency}"))  # noqa: SLF001
        if seen is None or seen[0] != body_digest:
            return None
        docs = seen[1]
        batch = docs["sandboxes"] if "sandboxes" in docs else [docs]
        for doc in batch:
            self._await_ready_wait(doc["id"])
        guests = [self._guests.get(doc["id"]) for doc in batch]
        if any(guest is None for guest in guests):
            return None
        started = [self._enrich_doc(doc, guest) for doc, guest in zip(batch, guests)]
        if "sandboxes" in docs:
            return {"sandboxes": started, "count": len(started)}
        return started[0]

    def _enrich_doc(self, doc: dict[str, Any], guest: GuestRecord) -> dict[str, Any]:
        enriched = dict(doc)
        enriched["runtime"] = self._room_runtime_label(guest)
        fail_closed = not self._egress_manages(guest) and canonical_network_mode(guest.network_mode) in {"allowlist", "deny_all"}
        enriched["guest"] = {
            "container_id": guest.container_id,
            "image": guest.image,
            "dind": guest.dind,
            "network_mode": guest.network_mode,
            "network_name": guest.network,
            "network_enforced": True,
            "allowlist_fail_closed": fail_closed,
            "network_switchable": self._egress_manages(guest),
        }
        if guest.tunables is not None:
            enriched["tunables"] = dict(guest.tunables)
        if guest.workspace is not None:
            enriched["workspace"] = {"name": guest.workspace[1], "path": guest.workspace[2],
                                     "version_on_delete": guest.workspace[3]}
        if guest.start_command is not None:
            enriched["start_command"] = list(guest.start_command)
            enriched["start_command_sha256"] = start_command_sha256(guest.start_command)
        else:
            enriched["start_command"] = None
            enriched["start_command_sha256"] = None
        net = dict(enriched.get("network") or {"mode": guest.network_mode, "allow": []})
        net.update(self._policy_doc(guest))
        enriched["network"] = net
        return enriched

    def _egress_manages(self, guest: GuestRecord) -> bool:
        return self._egress is not None and guest.attached

    def _policy_doc(self, guest: GuestRecord) -> dict[str, Any]:
        """The canonical policy that holds for *guest* and its sha256.

        With the egress daemon this is the policy the daemon applied. Without
        it, a guest with no interface has the policy of what it can reach:
        deny_all.
        """
        if guest.policy is not None:
            policy = guest.policy
        elif guest.attached:
            policy = canonical_network_policy("internet")
        else:
            policy = canonical_network_policy("deny_all")
        return {
            "policy": policy,
            "policy_sha256": guest.policy_sha256 or network_policy_sha256(policy),
            "enforced_by": "hotel_egress" if self._egress_manages(guest) else ("bridge" if guest.attached else "no_interface"),
        }

    def _attach_for(self, mode: str) -> bool:
        """Give the guest a network interface for *mode*."""
        mode = canonical_network_mode(mode)
        if mode == "none":
            return False
        return mode == "internet" or self._egress is not None

    def _resolve_start(
        self,
        request: CreateSandboxRequest,
        *,
        dind: bool,
        inspected: Mapping[str, Any],
    ) -> tuple[tuple[str, ...] | None, bool, tuple[str, ...] | None]:
        """Return (docker entrypoint argv, image_default, receipt start_command)."""
        if dind:
            if request.start_image:
                raise SandboxOpError(
                    "start_unsupported_image",
                    400,
                    'start: "image" is not allowed for DinD images',
                )
            return None, False, None
        if request.start_image:
            argv = image_config_argv(dict(inspected))
            if argv is None:
                raise SandboxOpError(
                    "start_command_unavailable",
                    400,
                    "this image has no ENTRYPOINT or CMD in its config",
                )
            digest = image_digest_for_allowlist(dict(inspected))
            if digest is None or not self._start_commands.allows(digest, argv):
                raise SandboxOpError(
                    "start_command_not_allowed",
                    400,
                    "this image's start command is not on the hotel allowlist",
                )
            return None, True, argv
        return tuple(request.entrypoint), False, None

    def _ensure_image(
        self, image: str, *, registry_auth: Mapping[str, str] | None = None, refresh: bool = False
    ) -> dict[str, Any]:
        """Make *image* present and return its inspect document ({} when none)."""
        if registry_auth is not None or image in self._auth_pulled or self._pull_policy == "always":
            refresh = True
        # One inspect answers both "is it here" and "what is it" on a cache hit.
        inspected = {} if refresh else self._client.image_inspect(image)
        if not inspected.get("Id"):
            if registry_auth is not None:
                # Each caller's credentials must reach the registry: never shared.
                self._client.ensure_image(
                    image,
                    registry_auth=registry_auth,
                    refresh=refresh,
                    mirror=self._registry_mirror,
                    cache=getattr(self, "_image_cache", None),  # counted as a bypass, never used with a login
                )
            else:
                self._pull_anonymous_once(image, refresh=refresh)
            # Record the marker right after the pull and before any inspect, so a
            # failed inspect after a pull still leaves it set.
            if registry_auth is not None:
                self._auth_pulled.add(image)
                _save_auth_pulled(self._auth_pulled)
            inspected = self._inspect_pulled_image(image, registry_auth=registry_auth)
        return inspected

    def _pulled_digest(self, image: str, inspected: Mapping[str, Any]) -> str | None:
        """The image entry's digest: for an anonymous Hub tag, the one registry-1.docker.io gave it."""
        resolved = getattr(self._client, "hub_resolved", {}).get(image)
        if resolved:
            return f"{hub_untagged_name(image)}@{resolved}"
        return (inspected.get("RepoDigests") or [None])[0]

    def _inspect_pulled_image(
        self, image: str, *, registry_auth: Mapping[str, str] | None = None
    ) -> dict[str, Any]:
        """Inspect *image*, or its Hub-direct digest form after an auth pull.

        A Hub digest with registry_auth is pulled as registry-1.docker.io/…@…
        (ensure_image); the short digest name may not resolve until we look at
        that direct ref (AB#817 Fred HOLD).
        """
        inspected = self._client.image_inspect(image)
        if inspected.get("Id") or registry_auth is None:
            return inspected
        direct = hub_direct_ref(image)
        if direct and direct != image:
            return self._client.image_inspect(direct)
        return inspected

    def _pull_anonymous_once(self, image: str, *, refresh: bool) -> None:
        """Singleflight for anonymous pulls of *image* (AB#534).

        A burst of cold creates for one image runs one docker pull; the others
        wait and reuse it. An anonymous pull that succeeded proves anyone may
        fetch the image, so sharing it does not weaken the per-caller check in
        _authorize_image. A failed pull is not shared: the next waiter pulls.
        """
        with self._pull_guard:
            lock = self._pull_locks.setdefault(image, threading.Lock())
            before = self._pull_gen.get(image, 0)
        with lock:
            with self._pull_guard:
                if self._pull_gen.get(image, 0) != before:
                    return
            self._client.ensure_image(image, refresh=refresh, mirror=self._registry_mirror, cache=getattr(self, "_image_cache", None))
            with self._pull_guard:
                self._pull_gen[image] = before + 1

    def _start_guest(
        self, doc: dict[str, Any], request: CreateSandboxRequest, owner: str | None = None
    ) -> dict[str, Any]:
        """Start the guest for one record. The caller releases the record on failure."""
        workspace = None
        if request.workspace is not None and self._workspaces is not None and owner is not None:
            spec = request.workspace
            data = self._workspaces.mount(owner, spec.name, doc["id"])
            workspace = (owner, spec.name, spec.path, spec.version_on_delete, data)
        try:
            self._make_secrets_dir(doc["id"])
            self._make_attest_dir(doc["id"])
            return self._start_guest_mounted(doc, request, workspace, owner)
        except BaseException:
            self._drop_secrets_dir(doc["id"])
            self._drop_attest_dir(doc["id"])
            if workspace is not None:
                self._workspaces.unmount(workspace[0], workspace[1], doc["id"])
            raise

    def _secrets_dir(self, sandbox_id: str) -> Path | None:
        if self._secrets_root is None:
            return None
        return self._secrets_root / sandbox_id

    def _make_secrets_dir(self, sandbox_id: str) -> None:
        """A new, empty secrets directory for the room (AB#417). Nothing from an earlier room survives."""
        path = self._secrets_dir(sandbox_id)
        if path is None:
            return
        _fresh_room_dir(path, "sealed_secrets_unavailable",
                        "this hotel could not make the room's /run/secrets directory")

    def _drop_secrets_dir(self, sandbox_id: str) -> None:
        """Remove the room's secrets at once. Idempotent; the next boot starts with none (tmpfs).

        The receipts front may rename a file in while rmtree runs, and then the
        last rmdir fails (ENOTEMPTY, ignored). Try again a few times; reconcile
        drops whatever is still left, and a delete through the front removes it
        once its receipt is signed.
        """
        path = self._secrets_dir(sandbox_id)
        if path is None:
            return
        _remove_room_dir(path)

    def _sweep_secrets_dirs(self) -> int:
        """Drop the secrets directory of every room with no record (AB#417). Returns how many.

        A directory is made only after its record, and a retire drops it, so one
        with no record belongs to a room this API lost (a restart, an orphan).
        """
        return self._sweep_room_dirs(self._secrets_root, self._drop_secrets_dir)

    def _attest_dir(self, sandbox_id: str) -> Path | None:
        if self._attest_root is None:
            return None
        return self._attest_root / sandbox_id

    def _make_attest_dir(self, sandbox_id: str) -> None:
        """A new, empty report socket directory for the room (AB#1001); the front adds the socket."""
        path = self._attest_dir(sandbox_id)
        if path is None:
            return
        _fresh_room_dir(path, "room_attest_unavailable",
                        "this hotel could not make the room's /run/cathedral directory")

    def _drop_attest_dir(self, sandbox_id: str) -> None:
        """Remove the room's report socket directory. Idempotent; the front also closes its connections."""
        path = self._attest_dir(sandbox_id)
        if path is None:
            return
        _remove_room_dir(path)

    def _sweep_attest_dirs(self) -> int:
        """Drop the report socket directory of every room with no record (AB#1001). Returns how many."""
        return self._sweep_room_dirs(self._attest_root, self._drop_attest_dir)

    def _sweep_room_dirs(self, root: Path | None, drop: Callable[[str], None]) -> int:
        if root is None:
            return 0
        try:
            names = os.listdir(root)
        except OSError:
            return 0
        stale = [name for name in names if not self._inner.has_record(name)]
        for name in stale:
            drop(name)
        return len(stale)

    def _start_guest_mounted(
        self, doc: dict[str, Any], request: CreateSandboxRequest, workspace: tuple | None, owner: str | None = None
    ) -> dict[str, Any]:
        sandbox_id = doc["id"]
        with self._inner._lock:  # noqa: SLF001
            record = self._inner._sandboxes.get(sandbox_id)  # noqa: SLF001
            if record is None or record.state == "deleted" or record.state in _LEAVING:
                # An Idempotency-Key replay of a sandbox that is gone or going.
                raise SandboxOpError("sandbox_not_found", 404, f"no sandbox {sandbox_id}")
        effective_owner = owner if owner is not None else owner_id(None, None)
        pin: _ForkPin | None = None
        if request.snapshot_id is not None:
            # A fork starts from the pin made when the create began: the image ID that was verified, never a
            # name or a tag that may name something else now.
            pin = self._fork_pins.pop(sandbox_id, None)
            if pin is None or not self._pin_still_holds(pin):
                raise SandboxOpError("snapshot_corrupt", 409, f"snapshot {request.snapshot_id} changed during the fork")
            image = pin.image_name
            self._image_owners.require(pin.image_id, effective_owner)
        else:
            image = self._image_for(request)
        if pin is not None:
            pass
        elif request.image is not None:
            # Authorize pulls (or rechecks credentials) to earn the grant; one
            # inspect afterwards fills the create receipt. Do not call
            # _ensure_image again here — that double-pulled after AB#597/#426.
            self._authorize_image(image, effective_owner, registry_auth=request.image.registry_auth)
            inspected = self._inspect_pulled_image(image, registry_auth=request.image.registry_auth)
            self._inner._images[image] = {  # noqa: SLF001
                "ref": image,
                "cached": True,
                "size_bytes": int(inspected.get("Size") or 0),
                "digest": self._pulled_digest(image, inspected),
            }
        elif request.build is not None:
            # Option A refused earlier; when builds are allowed, grant the result.
            image_id = self._image_id_of(image)
            if image_id is not None:
                self._image_owners.grant(image_id, effective_owner, provenance="build", ref=image)
            self._inner._images[image] = {  # noqa: SLF001
                "ref": image,
                "cached": True,
                "size_bytes": 0,
                "digest": request.build.content_hash,
            }
        dind = is_dind_image(image)
        if pin is not None:
            inspected = self._client.image_inspect(pin.image_id)
            if normalize_image_id(str(inspected.get("Id") or "")) != pin.image_id:
                raise SandboxOpError("snapshot_corrupt", 409, f"snapshot {pin.snap_id}: its image is not the one that was captured")
        else:
            auth = request.image.registry_auth if request.image is not None else None
            inspected = self._inspect_pulled_image(image, registry_auth=auth)
        # Pin docker run to the inspected Id. Allowlist / start:image decisions
        # were made against this inspect; running the mutable tag would race a
        # retag between inspect and create (AB#709 HOLD).
        run_image = normalize_image_id(str(inspected.get("Id") or ""))
        if run_image is None:
            # Fail closed: falling back to the mutable tag would reopen the race.
            raise SandboxOpError(
                "image_id_unavailable",
                409,
                f"image {image} has no valid immutable Id on this host; nothing started",
            )
        if request.image is not None:
            # The grant above was made against an earlier inspect; the tag may
            # have moved to another owner's Id since. Re-check the Id that runs.
            self._image_owners.require(run_image, effective_owner)
        if request.snapshot_id is None and run_image.removeprefix("sha256:") in self._snapshot_image_keys()[0]:
            # D7 again, on the Id that will run, after every step that pulled, built or waited:
            # whatever name got here (image, template, build, default), a snapshot's image starts only by fork.
            raise SandboxOpError("snapshot_image_fork_only", 400, "a snapshot's image starts only through a fork of that snapshot")
        room_tunables = self._tunables_for(request, image, dind)
        work = Path(self._inner._sandboxes[sandbox_id].root) / "work"  # noqa: SLF001
        self._limit_work(sandbox_id, work.parent, request.resources.disk_gib)
        name = f"cathedral-{sandbox_id}"
        entrypoint, image_default, start_command = self._resolve_start(
            request, dind=dind, inspected=inspected,
        )
        ready = self._ready_probe_for(request, inspected, start_command)
        network = None
        attach = self._attach_for(request.network.mode)
        if self._net_pool is not None and attach:
            self._net_pool.ensure(self._client)
            network = self._net_pool.acquire()
            with self._doomed_lock:
                self._net_pending[sandbox_id] = network
        try:
            container_id = self._start_container(
                request, sandbox_id=sandbox_id, image=run_image, name=name, work=work, dind=dind,
                entrypoint=entrypoint, image_default=image_default, network=network, attach=attach,
                mounts=[(workspace[4], workspace[2])] if workspace is not None else (),
                tunables=room_tunables,
                secrets_dir=self._secrets_dir(sandbox_id),
                attest_dir=self._attest_dir(sandbox_id),
            )
        except BaseException:
            self._release_pending(sandbox_id)
            raise
        applied: dict[str, Any] | None = None
        if attach and self._egress is not None:
            # The daemon denies a new guest by default. Open it to its policy
            # now; on failure the guest goes, so no guest runs unmanaged.
            try:
                applied = self._egress.apply(container_id, sandbox_id, request.network.policy,
                                             self._owner_key(owner))
            except BaseException as exc:
                exited = self._client.exit_code_if_stopped(container_id)
                self._client.remove_confirmed(container_id, timeout=self._rm_timeout)
                self._egress.forget(container_id)
                self._release_pending(sandbox_id)
                if exited is not None:
                    # The daemon found no running container: the entrypoint
                    # ended at once. That is the request's fault, not ours.
                    which = f"start command {list(start_command)!r}" if start_command else "entrypoint"
                    raise SandboxOpError(
                        "entrypoint_exited", 400,
                        f"the room's {which} ended at once with exit code {exited}; "
                        "a room needs a long-running start process",
                    ) from exc
                raise
        if not self._inner.has_record(sandbox_id):
            # GC or DELETE removed the record while the guest started. Do not
            # register an orphan; the reconcile pass retries if this rm fails.
            self._client.remove_confirmed(container_id, timeout=self._rm_timeout)
            self._release_pending(sandbox_id)
            raise SandboxOpError("sandbox_not_found", 404, f"no sandbox {sandbox_id}")
        late = self._snapshot_changed_during_start(request, pin, run_image)
        if late is not None:
            # docker run ran outside the provider lock, so a check before it leaves a window: a snapshot deleted
            # or replaced (fork), or published for this image (ordinary create), while the container started.
            # Checked again now that it runs, before it is registered; cleaned up as an egress failure is.
            self._client.remove_confirmed(container_id, timeout=self._rm_timeout)
            if attach and self._egress is not None:
                self._egress.forget(container_id)
            self._release_pending(sandbox_id)
            raise late
        with self._doomed_lock:
            self._net_pending.pop(sandbox_id, None)
        if ready is not None:
            # Before the room is a guest: a retry that finds the guest also finds this.
            with self._readying_lock:
                self._readying[sandbox_id] = (threading.get_ident(), threading.Event())
        self._guests[sandbox_id] = GuestRecord(
            sandbox_id=sandbox_id,
            container_id=container_id,
            image=image,
            dind=dind,
            work_mount=work,
            network_mode=request.network.mode,
            network=network,
            attached=attach,
            policy=applied["policy"] if applied else None,
            policy_sha256=applied["policy_sha256"] if applied else None,
            workspace=workspace[:4] if workspace is not None else None,
            owner=owner,
            tunables=room_tunables[2] if room_tunables is not None else None,
            start_command=start_command,
            snapshot_base=pin.base_meta if pin is not None else None,
        )
        return self._after_start(doc, sandbox_id, container_id, dind, ready)

    def _await_ready_wait(self, sandbox_id: str) -> None:
        """Wait while another request's create of this room is in its ready wait (spec 2a)."""
        with self._readying_lock:
            held = self._readying.get(sandbox_id)
        if held is not None and held[0] != threading.get_ident():
            # The probe's longest timeout, and room for the create's clean-up.
            held[1].wait(READY_TIMEOUT_MAX_SECONDS + 60)

    def _settle_ready_waits(self, batch: list[dict[str, Any]]) -> None:
        """Release the retries waiting on this thread's ready waits for *batch*."""
        me = threading.get_ident()
        with self._readying_lock:
            for doc in batch:
                held = self._readying.get(doc["id"])
                if held is not None and held[0] == me:
                    del self._readying[doc["id"]]
                    held[1].set()

    def _ready_probe_for(
        self, request: CreateSandboxRequest, inspected: Mapping[str, Any], start_command: tuple[str, ...] | None,
    ) -> ReadyProbe | None:
        """The ready probe the create waits for (spec 2a, AB#894), before anything starts.

        Only a start: "image" create has one, from its allowlist entry. A pool create
        (label cathedral_pool) with a start must have one: a pool room is listed as
        ready the moment its create answers, so its start must be done by then."""
        if start_command is None:
            return None
        digest = image_digest_for_allowlist(dict(inspected))
        entry = self._start_commands.entry_for(digest, start_command) if digest is not None else None
        ready = entry.ready if entry is not None else None
        if ready is None and POOL_LABEL in request.labels:
            raise SandboxOpError(
                "start_ready_required",
                400,
                "a pool create with a start needs a ready probe in this image's allowlist entry",
            )
        return ready

    def _tunables_for(self, request: CreateSandboxRequest, image: str, dind: bool):
        """(runtime, docker run args, room view) for a create with tunables, else None.

        Everything here acts on this room only: its own runtime and log driver. The
        image prime reads the room's image before this room starts."""
        if request.tunables is None:
            return None
        from cathedral.room_tunables import docker_run_args, room_view

        if self._use_kata:
            raise SandboxOpError("tunables_unavailable", 409, "a Kata hotel does not apply per-room tunables")
        if dind:
            raise SandboxOpError("tunables_unsupported", 400, "a DinD room runs under the DinD runtime; tunables do not apply")
        runtime, args = self._room_runtime(request.tunables)
        prime = "none"
        if request.tunables.prime_page_cache:
            prime = "done" if self._client.prime_image(image) else "failed"
        view = room_view(request.tunables, runtime=runtime, runtime_args=args, image_prime=prime)
        return runtime, docker_run_args(request.tunables), view

    def _limit_work(self, sandbox_id: str, room_dir: Path, disk_gib: int) -> None:
        """Cap the room's directory (its /work and its resolv.conf) at disk_gib.

        Before the container starts, so no write escapes it. A room that writes
        past the cap gets ENOSPC. disk_gib 0 sets no cap, as for the overlay
        root. A cap that cannot be set fails the create: a room with no cap
        can fill the hotel's data volume.
        """
        if self._work_quota is None or disk_gib <= 0:
            return
        with self._work_quota_lock:
            in_use = {pid for pid, _ in self._work_quota_ids.values()}
            project = pick_id(ROOM_IDS, in_use, seed=sandbox_id.removeprefix("sbx_"))
            self._work_quota_ids[sandbox_id] = (project, room_dir.parent)
        try:
            self._work_quota.assign(room_dir, project, int(disk_gib) * GIB)
        except QuotaUnavailable as exc:
            with self._work_quota_lock:
                self._work_quota_ids.pop(sandbox_id, None)
            raise SandboxOpError(
                "work_quota_unavailable",
                503,
                f"the hotel could not cap this room's /work: {exc}; nothing started",
                retry_after=30,
            ) from None

    def _room_disk_used(self, sandbox_id: str) -> int | None:
        """Bytes the room's directory uses, from its xfs project quota; None without one (AB#1204)."""
        if self._work_quota is None:
            return None
        with self._work_quota_lock:
            held = self._work_quota_ids.get(sandbox_id)
        if held is None:
            return None
        project, base = held
        try:
            return self._work_quota.used_bytes(base, project)
        except QuotaUnavailable:
            return None

    def _finish_delete(self, sandbox_id: str) -> None:
        """Drop the record (and its directory), then the room's /work cap."""
        self._inner.finish_delete(sandbox_id)
        with self._work_quota_lock:
            held = self._work_quota_ids.pop(sandbox_id, None)
        if held is None or self._work_quota is None:
            return
        try:
            self._work_quota.clear(held[1], held[0])
        except QuotaUnavailable as exc:
            # The directory is gone, so the id charges nothing; only a stale
            # limit record stays.
            print(f"cathedral-sandbox quota: clear for {sandbox_id} failed: {exc}", file=sys.stderr, flush=True)

    def _release_pending(self, sandbox_id: str) -> None:
        with self._doomed_lock:
            network = self._net_pending.pop(sandbox_id, None)
        if self._net_pool is not None:
            self._net_pool.release(network)

    def _start_container(
        self,
        request: CreateSandboxRequest,
        *,
        sandbox_id: str,
        image: str,
        name: str,
        work: Path,
        dind: bool,
        entrypoint: tuple[str, ...] | None,
        image_default: bool = False,
        network: str | None = None,
        attach: bool | None = None,
        mounts: Iterable[tuple[Path, str]] = (),
        tunables: tuple[str, list[str], dict[str, Any]] | None = None,
        secrets_dir: Path | None = None,
        attest_dir: Path | None = None,
    ) -> str:
        resolv_conf = None
        if network and self._net_pool is not None and self._net_pool.dns:
            # The guest's own copy, beside (not inside) its /work mount.
            resolv_conf = work.parent / "resolv.conf"
            work.parent.mkdir(parents=True, exist_ok=True)
            resolv_conf.write_text("".join(f"nameserver {ns}\n" for ns in self._net_pool.dns))
        return self._client.create_and_start(
            image=image,
            name=name,
            work_dir=work,
            vcpu=request.resources.vcpu,
            memory_gib=request.resources.memory_gib,
            disk_gib=request.resources.disk_gib,
            network_mode=request.network.mode,
            env=request.env,
            dind=dind,
            use_kata=self._use_kata,
            entrypoint=entrypoint,
            image_default=image_default,
            workdir=request.workdir,
            user=request.user,
            labels={LABEL_OWNER: self._owner, LABEL_SANDBOX_ID: sandbox_id},
            network=network,
            resolv_conf=resolv_conf,
            attach=attach,
            mounts=mounts,
            runtime=tunables[0] if tunables is not None else None,
            run_args=self._run_args_for(request, tunables[1] if tunables is not None else ()),
            default_runtime=self._oci_runtime,
            secrets_dir=secrets_dir,
            attest_dir=attest_dir,
        )

    def _dedicated_room(self, request: CreateSandboxRequest) -> bool:
        """True when this hotel is dedicated (one customer). Hotel config only: a request label
        must never decide tenancy, since any customer can set its own labels."""
        return os.environ.get("CATHEDRAL_HOTEL_TENANCY", "").strip().lower() == "dedicated"

    def _run_args_for(self, request: CreateSandboxRequest, tunables_args: Iterable[str] = ()) -> tuple[str, ...]:
        """Docker run extras on a dedicated hotel only: TUN and in-room /dev/sev-guest.

        Tenancy comes from hotel env (``CATHEDRAL_HOTEL_TENANCY``), never a request label —
        shared-pool customers cannot self-elevate. Shared hotels stay unchanged: no TUN, no
        ``/dev/sev-guest``. Dedicated hotels bind-mount ``/dev/sev-guest`` when the device
        exists (opt out with ``ROOM_EXPOSE_SEV_GUEST=0``); the hotel's runsc flags must use
        ``--character-device-policy=prefer-emulated`` or opens fail with ENXIO under gVisor.
        Custom container images are unchanged — they are the create ``image``; this path does
        not replace the SNP guest VM image.
        """
        args = list(tunables_args)
        dedicated = self._dedicated_room(request)
        if request.network_capability == "tun":
            if not (dedicated and os.environ.get("ROOM_ALLOW_TUN") == "1"):
                raise SandboxOpError(
                    "tun_requires_dedicated",
                    403,
                    "network_capability=tun needs a dedicated hotel that allows TUN "
                    "(CATHEDRAL_HOTEL_TENANCY=dedicated and ROOM_ALLOW_TUN=1)",
                )
            if not Path("/dev/net/tun").exists():
                raise SandboxOpError(
                    "tun_device_missing",
                    503,
                    "/dev/net/tun is not present on this hotel",
                )
            args.extend(["--cap-add=NET_ADMIN", "--device=/dev/net/tun:/dev/net/tun"])
        # Dedicated Confidential Host only: in-room SNP reports with caller REPORT_DATA.
        # Shared rooms must not share /dev/sev-guest (sealing-key / boot-binding risk).
        #
        # Bind-mount, not ``--device``: under runsc, Docker ``--device`` lands a stub on
        # sentry ``/dev`` (devtmpfs). Opens then hit the sentry registry and return ENXIO
        # because gVisor does not emulate sev-guest. A bind puts the node on a gofer mount;
        # dedicated hotels set ``--character-device-policy=prefer-emulated`` in
        # ``ROOM_RUNSC_FLAGS`` so the gofer opens the host device (shared hotels stay
        # ``emulated-only``). Keep runsc — do not switch the customer runtime to runc.
        if dedicated and os.environ.get("ROOM_EXPOSE_SEV_GUEST", "1") != "0":
            sev = Path("/dev/sev-guest")
            if sev.exists():
                args.extend(["--mount", f"type=bind,source={sev},target=/dev/sev-guest"])
        return tuple(args)

    def _after_start(
        self, doc: dict[str, Any], sandbox_id: str, container_id: str, dind: bool, ready: ReadyProbe | None = None,
    ) -> dict[str, Any]:
        if dind:
            self._capabilities_dind = True
            self._client.wait_dind_ready(container_id)
        if ready is not None:
            # Spec 2a: the create answers once the start is ready. On timeout this
            # raises; create() then deletes the room, so its container goes.
            self._client.wait_start_ready(container_id, ready.argv, timeout_seconds=ready.timeout_seconds)
        # AB#732: learn the image's tools while the room is made, so its first
        # command does not wait for the probe. Best effort: on any failure the
        # first command probes, as before.
        try:
            self._probe_image(self._guests[sandbox_id])
        except SandboxOpError:
            pass
        # Guest start can take longer than a short idle_timeout; refresh activity
        # so idle GC does not reap a sandbox mid-create.
        with self._inner._lock:  # noqa: SLF001
            if sandbox_id in self._inner._sandboxes:  # noqa: SLF001
                self._inner._touch(self._inner._sandboxes[sandbox_id])  # noqa: SLF001
        return self._enrich_doc(doc, self._guests[sandbox_id])

    def _refuse_without_guest(self, sandbox_id: str) -> SandboxOpError:
        """The refusal for a command on a room that has no started container.

        The inner provider runs a command as a host process, so this provider never hands one to it: a room
        that is still being made (or has no container for any other reason) is 409, and the inner record's
        own state answer (404, deleting, frozen, stopped) comes first.
        """
        with self._inner._lock:  # noqa: SLF001
            sandbox = self._inner._require_running(sandbox_id)  # noqa: SLF001
        return SandboxOpError("sandbox_not_running", 409, f"sandbox {sandbox_id} is {sandbox.state}; it has no started room yet")

    def exec(self, sandbox_id: str, request: ExecRequest) -> ExecResult:
        guest = self._guests.get(sandbox_id)
        if guest is None:
            raise self._refuse_without_guest(sandbox_id)
        # Owner first, before anything reaches the engine: the check at the end of this call came after the
        # command had run (Bolt #3). The broker also checks ownership; this is the second wall.
        self._require_process_owner(sandbox_id)
        # A frozen room is refused before anything reaches the engine (#704). Without this the engine's
        # "is paused" error came back as a 200 with exit_code 1, which clients read as a command that ran.
        # Only frozen goes through the running fence (owner check, then 409 sandbox_frozen); every other
        # state keeps its old path.
        with self._inner._lock:  # noqa: SLF001
            record = self._inner._sandboxes.get(sandbox_id)  # noqa: SLF001
            if record is not None and record.state == "frozen":
                self._inner._require_running(sandbox_id)  # noqa: SLF001
        cwd = request.cwd or "/work"
        argv = list(request.argv)
        # Portable shell: ExecRequest maps string cmds to bash -c; many customer images
        # (alpine, slim) only ship sh. Fall back to sh only when the image has no bash.
        # An unconditional sh rewrite ran dash on ubuntu/debian, where sh is not bash.
        if argv and argv[0] == "bash" and not self._has_bash(guest):
            argv[0] = "sh"
        timeout_seconds = request.timeout_seconds or 60
        # Enforce timeout inside the guest so the container stays alive (§3.2).
        # The timeout form of the image is probed once with a no-op command.
        # The customer command runs exactly once: an exit code of 127 from it
        # is its own result, not a sign that the timeout binary is missing.
        form = self._timeout_form(guest)
        # GNU: TERM at the limit, KILL 5 s later for a command that ignores
        # TERM. BusyBox: KILL at the limit (its -k is not on every build).
        if form == "gnu":
            wrapped = ["timeout", "-k", "5", str(timeout_seconds), *argv]
        elif form == "busybox":
            wrapped = ["timeout", "-s", "KILL", "-t", str(timeout_seconds), *argv]
        else:
            # Without a timeout program only the docker exec client dies at the
            # limit and the command keeps running in the room. A caller that asked
            # for a limit gets a refusal before anything starts, not a limit that
            # is not kept. A call with no limit keeps the old default.
            if request.timeout_seconds is not None:
                raise SandboxOpError(
                    "exec_timeout_unsupported",
                    422,
                    "this image has no timeout program, so a command limit cannot be kept; "
                    "the command was not started. Add timeout (coreutils or busybox) to the image "
                    "or run the command without a limit.",
                )
            wrapped = argv
        token = request.spill_token
        run_argv = wrapped
        registered = False
        if token:
            # A start that carries a token can be cancelled (AB#406). The wrapper writes the
            # pid of the process that becomes the command; an image with no sh runs unwrapped
            # and its cancel answers `unsupported`.
            wrap = self._has_sh(guest)
            registered = exec_cancel.registry.begin(
                sandbox_id, token, request.launch_by, request.user, ("gnu" if form == "gnu" else "busybox") if wrap else None
            )
            if not registered:
                return ExecResult(
                    exit_code=143, stdout="", stderr="cancelled before it started\n", duration_ms=0, timed_out=False, cancelled=True
                )
            if wrap:
                run_argv = ["sh", "-c", exec_cancel.WRAP_SCRIPT, "sh", exec_cancel.pid_file(token), *wrapped]
        cancelled = False
        t0 = time.perf_counter()
        spill = open_spill(sandbox_id, request.spill_token, EXEC_OUTPUT_CAP) if request.spill_token else None
        try:
            code, out, err, timed_out = self._client.exec(
                guest.container_id,
                run_argv,
                cwd=cwd,
                env={**guest.env_overlay, **dict(request.env)},
                timeout_seconds=timeout_seconds + 15 if wrapped is not argv else timeout_seconds,
                stdin=request.stdin,
                user=request.user,
                spill=spill,
            )
        finally:
            if request.spill_token:
                close_spill(sandbox_id, request.spill_token)
            if registered:
                cancelled = exec_cancel.registry.finish(sandbox_id, token)
        # The command's own time, before any look at the container below.
        elapsed = time.perf_counter() - t0
        # A room that outgrows its memory limit can still be killed whole by
        # the host cgroup (a runc room, or memory no process owns): the sandbox
        # process dies, so `docker exec` cannot read the command's status and
        # returns 128 ("waiting on PID ... WaitPID failed: EOF" under runsc) or
        # 137. A dead container after a 128/137 is that kill.
        oom_killed = False
        room_alive = True
        if not timed_out and code in {128, 137}:
            death = self._client.container_death(guest.container_id, settle_seconds=ROOM_DEATH_SETTLE_SECONDS)
            if death is not None:
                room_alive = False
                oom_killed = death[0] or death[1] == 137
                self._container_states[sandbox_id] = "exited"
                self._container_ends[sandbox_id] = "oom_killed" if oom_killed else "container_exited"
                if oom_killed:
                    code = 137
                    err += "\nout of memory: the room exceeded its memory limit and was killed; the room is gone\n"
                else:
                    err += f"\nthe room's container exited during the command (exit code {death[1]}); the room is gone\n"
        # GNU timeout → 124; BusyBox/KILL → 137/143; client-side timeout flag.
        # A 137 that came before the limit is a SIGKILL from something else,
        # most often the host OOM killer ending the process (AB#238).
        killed_early = code == 137 and elapsed < timeout_seconds
        if not oom_killed and not killed_early and code in {124, 137, 143}:
            timed_out = True
        if cancelled:
            # Our own TERM or KILL ended it: a cancel, never a timeout.
            timed_out = False
        duration_ms = int(elapsed * 1000)
        with self._inner._lock:  # noqa: SLF001
            sandbox = self._inner._require_active(sandbox_id)  # noqa: SLF001
            if not request.sealed:
                # A sealed exec (AB#417) leaves its command and output to its client only:
                # GET .../logs serves this record to whoever holds the hotel key.
                sandbox.exec_history.append(
                    ExecRecord(
                        command=_render_cmd(request),
                        exit_code=code,
                        duration_ms=duration_ms,
                        at=_now(),
                    )
                )
                sandbox.container_stdout.extend(out.encode("utf-8", "replace"))
                sandbox.container_stderr.extend(err.encode("utf-8", "replace"))
            # The log record keeps the last EXEC_OUTPUT_CAP bytes: a room that
            # prints without end must not grow the API's memory without end.
            del sandbox.container_stdout[:-EXEC_OUTPUT_CAP]
            del sandbox.container_stderr[:-EXEC_OUTPUT_CAP]
            self._inner._touch(sandbox)  # noqa: SLF001
        cap = 16 * 1024 * 1024
        out_b = out.encode("utf-8", "replace") if isinstance(out, str) else out
        err_b = err.encode("utf-8", "replace") if isinstance(err, str) else err
        truncated = len(out_b) > cap or len(err_b) > cap
        return ExecResult(
            exit_code=code,
            stdout=out_b[:cap].decode("utf-8", "replace"),
            stderr=err_b[:cap].decode("utf-8", "replace"),
            duration_ms=duration_ms,
            timed_out=timed_out,
            truncated=truncated,
            oom_killed=oom_killed,
            room_alive=room_alive,
            cancelled=cancelled,
        )

    @staticmethod
    def _refuse_probe_on_paused(code: int, err: str) -> None:
        """A probe the engine refused because the room is paused or stopped says nothing about the image:
        it must not be cached as "no bash" or "no timeout tool". The caller retries when the room runs."""
        low = (err or "").lower()
        if code != 0 and ("is paused" in low or "is not running" in low):
            raise SandboxOpError("sandbox_paused", 409, "the room is paused or stopped; try again when it runs", retry_after=5)

    def cancel_exec(self, sandbox_id: str, token: str) -> str:
        """Stop the exec that started with ``token``. The answer is a word, see AB#406 spec 3.1."""
        with self._inner._lock:  # noqa: SLF001
            self._inner._require_active(sandbox_id)  # noqa: SLF001
        guest = self._guests.get(sandbox_id)
        registry = exec_cancel.registry
        # One lock hold decides running, ended or not seen yet, so a start cannot slip in between.
        kind, found = registry.cancel_lookup(sandbox_id, token)
        if kind == "result":
            return "already_stopped" if found == "cancelled" else "finished_before_cancel"
        if kind == "tombstoned":
            return "cancelled_before_start"
        entry = found
        if guest is None or entry.form is None:
            return "unsupported"
        deadline = time.monotonic() + exec_cancel.CANCEL_WINDOW_SECONDS
        # The first signal goes through the pid file guard and names the process group.
        rc, out = self._signal_exec_group(guest, entry, token, "TERM", None)
        # A cancel that wins the start by a few ms can come before the wrapper wrote the pid file. The
        # exec is registered as wrapped, so give the file a short chance before answering unsupported.
        pid_file_until = time.monotonic() + exec_cancel.PID_FILE_WAIT_SECONDS
        while rc == exec_cancel.NO_PID_FILE and time.monotonic() < pid_file_until and not entry.done.is_set():
            time.sleep(exec_cancel.POLL_SECONDS)
            rc, out = self._signal_exec_group(guest, entry, token, "TERM", None)
        if rc in (exec_cancel.NO_PID_FILE, exec_cancel.REFUSED) and entry.done.is_set():
            # The exec ended on its own while the first signal was being tried: say so, never unsupported or refused.
            held = registry.result(sandbox_id, token)
            if held is not None:
                return "already_stopped" if held == "cancelled" else "finished_before_cancel"
        if rc == exec_cancel.NO_PID_FILE:
            return "unsupported"
        # A guard refusal on the first signal means nothing was sent: not progress.
        if rc == exec_cancel.REFUSED:
            return "refused"
        pgid = exec_cancel.parse_pgid(out)
        if pgid is None:
            # The signal may have gone out but no group was named, so nothing can be confirmed empty.
            return "signalled"
        # The group id stays valid across the escalation: the leader may be gone and its children not.
        term_until = min(time.monotonic() + exec_cancel.TERM_WAIT_SECONDS, deadline)
        if self._wait_group_stopped(guest, entry, token, pgid, term_until):
            return "stopped"
        # TERM did not end the exec or its children: KILL the whole group. A KILL that fails is not
        # reported as sent, but the group is still watched until the window closes.
        self._signal_exec_group(guest, entry, token, "KILL", pgid)
        if self._wait_group_stopped(guest, entry, token, pgid, deadline):
            return "stopped"
        return "signalled"

    def _wait_group_stopped(self, guest: GuestRecord, entry: Any, token: str, pgid: str, until: float) -> bool:
        """True once the exec call returned and no process of its group is left, before ``until``."""
        while True:
            entry.done.wait(max(0.0, min(exec_cancel.POLL_SECONDS, until - time.monotonic())))
            if entry.done.is_set() and self._group_empty(guest, entry, token, pgid):
                return True
            if time.monotonic() >= until:
                return False

    def _group_empty(self, guest: GuestRecord, entry: Any, token: str, pgid: str) -> bool:
        rc, out = self._signal_exec_group(guest, entry, token, "PROBE", pgid, count=False)
        return rc == 0 and out.strip() == "empty"

    def _signal_exec_group(
        self, guest: GuestRecord, entry: Any, token: str, sig: str, pgid: str | None, *, count: bool = True
    ) -> tuple[int, str]:
        """Run KILL_SCRIPT in the room: (exit code, stdout). ``count``: a signal that went out marks the exec cancelled.

        The signal is registered before it is sent and settled after the guard answered, so a natural
        finish in between waits for the answer instead of guessing (ExecRegistry.finish).
        """
        registry = exec_cancel.registry
        if count:
            registry.signal_begin(entry)
        sent = False
        try:
            try:
                code, out, _, timed_out = self._client.exec(
                    guest.container_id,
                    ["sh", "-c", exec_cancel.KILL_SCRIPT, "sh", exec_cancel.pid_file(token), entry.form, sig, *([pgid] if pgid else [])],
                    cwd=None,
                    env={},
                    timeout_seconds=20,
                    stdin=None,
                    user=entry.user,
                )
            except SandboxOpError:
                return exec_cancel.SIGNAL_FAILED, ""
            if timed_out and code != 0:
                return exec_cancel.SIGNAL_FAILED, ""
            # The guard passed and kill returned 0: `sent` in group mode, a pgid line on the first call.
            sent = code == 0 and sig != "PROBE" and out.strip() != "empty"
            return code, out
        finally:
            if count:
                registry.signal_end(entry, sent)

    def _probe_image(self, guest: GuestRecord) -> None:
        """Learn sh, bash and the timeout form in one ``docker exec`` (AB#732).

        A room's first command used to wait for up to four probe execs in a row
        (bash, timeout GNU, timeout BusyBox, sh), about 55 ms each in a sealed
        room. This runs the same checks inside one ``sh``, once per room, at
        create (_after_start) or else before the first command that needs one. An
        answer it cannot read (no sh, odd output) leaves the fields unset and the
        single probes run as before; a paused room is refused and nothing is kept.
        """
        if guest.image_probed:
            return
        try:
            code, out, err, _ = self._client.exec(
                guest.container_id, ["sh", "-c", IMAGE_PROBE_SCRIPT], cwd=None, env={}, timeout_seconds=20, stdin=None
            )
        except SandboxOpError:
            return
        self._refuse_probe_on_paused(code, err)
        guest.image_probed = True
        found = parse_image_probe(code, out)
        if found is None:
            return
        has_bash, form = found
        guest.has_sh = True
        if guest.has_bash is None:
            guest.has_bash = has_bash
        if guest.timeout_form is None:
            guest.timeout_form = form

    def _has_sh(self, guest: GuestRecord) -> bool:
        """True when the guest image can run ``sh``. Probe once; the probe has no side effect."""
        if guest.has_sh is None:
            self._probe_image(guest)
        if guest.has_sh is None:
            code, _, _, _ = self._client.exec(
                guest.container_id, ["sh", "-c", ":"], cwd=None, env={}, timeout_seconds=20, stdin=None
            )
            guest.has_sh = code == 0
        return guest.has_sh

    def _has_bash(self, guest: GuestRecord) -> bool:
        """True when the guest image can run ``bash``. Probe once; the probe has no side effect."""
        if guest.has_bash is None:
            self._probe_image(guest)
        if guest.has_bash is None:
            code, _, err, _ = self._client.exec(
                guest.container_id, ["bash", "-c", ":"], cwd=None, env={}, timeout_seconds=20, stdin=None
            )
            self._refuse_probe_on_paused(code, err)
            guest.has_bash = code == 0
        return guest.has_bash

    def _timeout_form(self, guest: GuestRecord) -> str:
        """Return "gnu", "busybox" or "none" for the guest image. Probe once.

        The probe runs only "true", so a repeat has no side effect.
        """
        if guest.timeout_form is None:
            self._probe_image(guest)
        if guest.timeout_form is not None:
            return guest.timeout_form
        form = "none"
        for name, probe in (("gnu", ["timeout", "5", "true"]), ("busybox", ["timeout", "-t", "5", "true"])):
            code, _, err, _ = self._client.exec(
                guest.container_id, probe, cwd=None, env={}, timeout_seconds=20, stdin=None
            )
            self._refuse_probe_on_paused(code, err)
            if code == 0:
                form = name
                break
        guest.timeout_form = form
        return form

    def set_env_overlay(self, sandbox_id: str, env: Mapping[str, str]) -> list[str]:
        """Replace the room's env overlay (AB#414). Returns the names set, never a value.

        Only the receipts front calls this, with an overlay it opened from a sealed
        envelope, and only a hotel with sealed secrets has that front in place
        (CATHEDRAL_SEALED_SECRETS_DIR); elsewhere the route would carry values in
        the clear past the host, so it is refused. Each later exec and process
        start gets it under its own env; running processes keep what they had.
        """
        if self._secrets_root is None:
            raise SandboxOpError("env_overlay_not_supported", 501, "this hotel does not take a sealed env overlay")
        overlay = validated_env_overlay(env)
        with self._inner._lock:  # noqa: SLF001
            self._inner._require_active(sandbox_id)  # noqa: SLF001
            guest = self._guests.get(sandbox_id)
            if guest is None:
                raise SandboxOpError("sandbox_not_found", 404, f"sandbox {sandbox_id} not found")
            if overlay and guest.sealed_since_ns is None:
                # An exec under the overlay can write to the entrypoint's stdout (AB#791).
                guest.sealed_since_ns = time.time_ns()
            guest.env_overlay = overlay
        return sorted(overlay)

    def mark_sealed(self, sandbox_id: str) -> int:
        """Record the room's first sealed-secret install (AB#791). Returns the switch point, unix ns.

        Only the receipts front calls this, before it puts the room's first
        secret file in place, so every entrypoint line stamped at or after the
        returned time may have seen a secret. Later calls return the first time.
        """
        if self._secrets_root is None:
            raise SandboxOpError("sealed_mark_not_supported", 501, "this hotel does not take sealed secrets")
        with self._inner._lock:  # noqa: SLF001
            self._inner._require_active(sandbox_id)  # noqa: SLF001
            guest = self._guests.get(sandbox_id)
            if guest is None:
                raise SandboxOpError("sandbox_not_found", 404, f"sandbox {sandbox_id} not found")
            if guest.sealed_since_ns is None:
                # A secret file already there with no mark has withheld the whole log (0):
                # keep that, so a late mark cannot serve lines it withheld.
                since = self._sealed_since_ns(sandbox_id, guest)
                guest.sealed_since_ns = time.time_ns() if since is None else since
            return guest.sealed_since_ns

    def _sealed_since_ns(self, sandbox_id: str, guest: GuestRecord) -> int | None:
        """The room's switch point (AB#791), or None for a room that never had a sealed secret.

        A secret file with no mark (a front from before AB#791, or a mark lost)
        has no known switch point: the whole entrypoint log is withheld (0).
        """
        if guest.sealed_since_ns is not None:
            return guest.sealed_since_ns
        path = self._secrets_dir(sandbox_id)
        if path is None:
            return None
        try:
            with os.scandir(path) as entries:
                if any(not entry.name.startswith(".") for entry in entries):
                    return 0
        except OSError:
            return None
        return None

    def start_process(self, sandbox_id: str, request: ExecRequest) -> ProcessHandle:
        guest = self._guests.get(sandbox_id)
        if guest is None:
            raise self._refuse_without_guest(sandbox_id)
        self._require_process_owner(sandbox_id)  # before the process starts (Bolt #3)
        pid = "proc_" + uuid.uuid4().hex[:10]
        log_guest = f"/work/.process-{pid}.log"
        log_host = guest.work_mount / f".process-{pid}.log"
        # Background inside the guest so it outlives the HTTP call (§3.2).
        quoted = " ".join(shlex_quote(part) for part in request.argv)
        starter = ["sh", "-c", f"({quoted}) > {log_guest} 2>&1"]
        code, _, err, _ = self._client.exec(
            guest.container_id,
            starter,
            cwd=request.cwd or "/work",
            env={**guest.env_overlay, **dict(request.env)},
            timeout_seconds=30,
            stdin=None,
            detach=True,
            user=request.user,
        )
        if code != 0:
            raise SandboxOpError(
                "process_start_failed",
                502,
                f"failed to start background process: {err.strip()[:300]}",
            )
        guest.guest_processes[pid] = log_host
        with self._inner._lock:  # noqa: SLF001
            sandbox = self._inner._require_active(sandbox_id)  # noqa: SLF001
            sandbox.processes[pid] = (None, log_host)  # type: ignore[arg-type]
        return ProcessHandle(process_id=pid, argv=tuple(request.argv), running=True)

    def process_logs(self, sandbox_id: str, process_id: str) -> str:
        guest = self._guests.get(sandbox_id)
        if guest is None or process_id not in guest.guest_processes:
            return self._inner.process_logs(sandbox_id, process_id)
        self._require_process_owner(sandbox_id)
        return _read_room_log(guest.guest_processes[process_id])

    def _require_process_owner(self, sandbox_id: str) -> None:
        """The caller owns the room: the in-memory record's owner check (AB#419)."""
        with self._inner._lock:  # noqa: SLF001
            self._inner._require_active(sandbox_id)  # noqa: SLF001

    def _require_room_owner(self, sandbox_id: str) -> None:
        """The caller owns the room's record, in any state; no record is 404, as another owner's room is."""
        with self._inner._lock:  # noqa: SLF001
            record = self._inner._sandboxes.get(sandbox_id)  # noqa: SLF001
            if record is None:
                raise SandboxOpError("sandbox_not_found", 404, f"no sandbox {sandbox_id}")
            self._inner._assert_owner(record)  # noqa: SLF001

    def process_logs_page(
        self, sandbox_id: str, process_id: str, *, offset: int | None = None, limit: int | None = None
    ) -> dict[str, Any]:
        """One page of a background process's log from a byte offset (AB#419)."""
        guest = self._guests.get(sandbox_id)
        if guest is None or process_id not in guest.guest_processes:
            return self._inner.process_logs_page(sandbox_id, process_id, offset=offset, limit=limit)
        offset, limit = validated_log_page(offset, limit)
        self._require_process_owner(sandbox_id)
        return {"process_id": process_id, **_read_room_log_page(guest.guest_processes[process_id], offset, limit)}

    def logs(self, sandbox_id: str, *, entrypoint_cursor: str | None = None) -> dict[str, Any]:
        """§3.13 logs plus the room's entrypoint log from *entrypoint_cursor* (AB#419).

        The record and its owner check are the in-memory provider's. A room
        whose container is gone (deleted, tombstone) has no entrypoint read.
        """
        cursor = parse_entrypoint_cursor(entrypoint_cursor) if entrypoint_cursor is not None else None
        doc = self._inner.logs(sandbox_id)
        guest = self._guests.get(sandbox_id)
        if cursor is None or guest is None or doc.get("state") == "deleted":
            # Asked for only: docker logs reads the whole kept log on each call.
            return doc
        page: dict[str, Any] = {"cursor": entrypoint_cursor}
        sealed = self._sealed_since_ns(sandbox_id, guest)
        if sealed is not None and min(cursor[0], cursor[2]) >= sealed:
            return {**doc, "entrypoint": _withheld_page(page, sealed)}
        try:
            code, out, err, cut = self._client.entrypoint_logs(
                guest.container_id, since_ns=min(cursor[0], cursor[2]), cap=ENTRYPOINT_LOG_PAGE
            )
        except SandboxOpError as exc:
            code, err = -1, str(exc)
        if code != 0:
            # The exec record is still worth answering; say why there is no entrypoint
            # log (a room started with --log-driver none has none to read).
            page["error"] = (err.strip().splitlines() or ["docker logs failed"])[-1][:300]
            return {**doc, "entrypoint": page}
        # Read the mark again after the read: the front marks before a secret lands,
        # so a mark still absent now means no line read was written after an install.
        sealed = self._sealed_since_ns(sandbox_id, guest)
        if sealed is not None:
            # A room with customer-sealed secrets keeps its own output after the first
            # install from whoever holds the hotel key, as it keeps sealed exec output
            # (docs/SEALED_COMMANDS.md): the entrypoint can read /run/secrets. Lines
            # stamped before the install are the room's earlier output and are kept.
            (out, out_hit), (err, err_hit) = _before_ns(out, sealed), _before_ns(err, sealed)
            # Stamps rise within a stream: a stream that reached the switch has no more to read.
            cut = (cut[0] and not out_hit, cut[1] and not err_hit)
        running = True
        if (out and not out.endswith("\n")) or (err and not err.endswith("\n")):
            # A last line without its newline is whole only once the room has stopped.
            state = self._client.container_state(guest.container_id)
            running = state is None or state[0]
        entry = entrypoint_log_page(out, err, cut, cursor, running=running)
        if sealed is not None:
            if not (entry["stdout"] or entry["stderr"] or entry["more"]):
                # Nothing before the switch is left to read.
                return {**doc, "entrypoint": _withheld_page(page, sealed)}
            entry["sealed_since_ns"] = sealed
        page.update(entry)
        return {**doc, "entrypoint": page}

    def stop_process(self, sandbox_id: str, process_id: str) -> None:
        guest = self._guests.get(sandbox_id)
        if guest is None or process_id not in guest.guest_processes:
            return self._inner.stop_process(sandbox_id, process_id)
        self._require_process_owner(sandbox_id)  # another owner's process is never signalled (Bolt #3)
        # Best-effort: kill matching process tree by log redirect is hard; use pkill on argv marker.
        self._client.exec(
            guest.container_id,
            ["sh", "-c", f"pkill -f '.process-{process_id}.log' || true"],
            cwd=None,
            env={},
            timeout_seconds=15,
            stdin=None,
        )

    def write_file(self, sandbox_id: str, path: str, data: bytes, mode: int | None) -> None:
        self._inner.write_file(sandbox_id, _in_work(path), data, mode)

    def read_file(self, sandbox_id: str, spec: FileGet) -> tuple[bytes, int]:
        parts = spill_path_parts(spec.path)
        if parts is not None:
            # A running exec's output is its owner's only (Bolt #3). Owner only, not state: a follow read
            # still answers while its exec runs, whatever the room's state.
            self._require_room_owner(sandbox_id)
            data = read_spill(sandbox_id, parts[0], parts[1])
            if data is None:
                raise SandboxOpError("file_not_found", 404, f"no file {spec.path}")
            total = len(data)
            if spec.max_bytes is not None and total > spec.max_bytes:
                raise SandboxOpError(
                    "file_too_large", 413, f"{spec.path} is {total} bytes, over max_bytes {spec.max_bytes}",
                )
            if spec.range_start is not None:
                if spec.range_start >= total:
                    return b"", total
                end = spec.range_end if spec.range_end is not None else total - 1
                return data[spec.range_start:min(end, total - 1) + 1], total
            return data, total
        _in_work(spec.path)
        return self._inner.read_file(sandbox_id, spec)

    def write_tar(self, sandbox_id: str, path: str, tarball: bytes) -> None:
        self._inner.write_tar(sandbox_id, _in_work(path), tarball)

    def list_directory(self, sandbox_id: str, path: str) -> list[dict[str, str]]:
        return self._inner.list_directory(sandbox_id, _in_work(path))

    def make_directory(self, sandbox_id: str, path: str) -> bool:
        return self._inner.make_directory(sandbox_id, _in_work(path))

    def remove_entry(self, sandbox_id: str, path: str) -> bool:
        return self._inner.remove_entry(sandbox_id, _in_work(path))

    def read_tar(self, sandbox_id: str, spec: TarGet) -> bytes:
        _in_work(spec.path)
        return self._inner.read_tar(sandbox_id, spec)

    def stat(self, sandbox_id: str, path: str) -> StatResult:
        return self._inner.stat(sandbox_id, _in_work(path))

    def _snapshot_base_info(self, base_image: str) -> tuple[str | None, int]:
        """Resolve the pinned base image identity and size for snapshot cap accounting.

        If *base_image* is itself a snapshot image whose parent snapshot is still known,
        inherit the parent's root base key and size so snapshot chains deduplicate to
        their shared base image rather than double-counting.
        """
        if base_image.startswith("cathedral-snap-") and base_image.endswith(":latest"):
            parent_sid = base_image[len("cathedral-snap-") : -len(":latest")]
            with self._inner._lock:  # noqa: SLF001
                parent_base = self._snapshot_base_meta.get(parent_sid)
            if parent_base is not None and parent_base[0] and parent_base[1] > 0:
                return parent_base
        img_id = self._image_id_of(base_image)
        key = img_id or base_image
        size = self._client.image_size(base_image)
        return (key if key else None), max(0, size)

    def snapshot(
        self,
        sandbox_id: str,
        *,
        ttl_seconds: int | None = None,
        name: str | None = None,
        labels: dict[str, str] | None = None,
    ) -> str:
        """Capture one moment of a room (AB#604): pause, tar /work, commit, unpause.

        Lock order: only self._inner._lock, taken for short steps inside the inner provider's
        begin / finish / abort calls; docker, the tar and the hash run with no lock held.
        A running room is paused for the tar and the commit only and runs again on every exit path;
        a room that was already paused stays paused. Nothing is recorded until the capture is whole.
        """
        guest = self._guests.get(sandbox_id)
        if guest is not None and _runs_on_overlay(guest):
            raise SandboxOpError(
                "snapshot_overlay_unsupported", 422,
                "this room runs with a runsc overlay, which keeps root file system writes out of a snapshot",
            )
        base_image_key: str | None = None
        base_image_bytes = 0
        if guest is not None and self._inner.count_base_bytes:
            if guest.snapshot_base is not None and guest.snapshot_base[0] and guest.snapshot_base[1] > 0:
                base_image_key, base_image_bytes = guest.snapshot_base
            else:
                base_image_key, base_image_bytes = self._snapshot_base_info(guest.image)
        done, capture = self._inner.begin_snapshot(
            sandbox_id,
            ttl_seconds=ttl_seconds,
            name=name,
            labels=labels,
            base_image_key=base_image_key,
            base_image_bytes=base_image_bytes,
        )
        if capture is None:
            return done  # type: ignore[return-value]  # a repeat from the same room: the stored record
        snap_id = capture.snapshot_id
        image_name = f"cathedral-snap-{snap_id}:latest"
        commit_attempted = False  # once a commit was attempted an image may exist, whatever the call answered
        granted: tuple[str, str] | None = None
        try:
            unsafe = [n for n in capture.env_names if not _ENV_NAME_OK.fullmatch(n)]
            if unsafe:
                # A name that is not plain cannot go into `docker commit --change` (Docker reads it as Dockerfile
                # text). Blanking cannot be skipped, so the snapshot is refused, before anything is paused.
                raise SandboxOpError(
                    "snapshot_env_name_unsupported", 422,
                    f"{len(unsafe)} create-time variable name(s) of this room cannot be blanked safely; "
                    "names must match [A-Za-z_][A-Za-z0-9_]{0,127}",
                )
            if guest is None:
                # No guest, no image: a tar alone is not a snapshot a fork could start.
                raise SandboxOpError("snapshot_image_missing", 409, f"sandbox {sandbox_id} has no guest to commit")
            self._inner.wait_for_api_writes(capture)  # also waits for freezes, thaws and reconciles in flight
            # Nothing else can touch the room's run state now. A marked room is reconciled first, inside
            # this capture's admission (the other choice, refusing, would leave a marked room uncapturable
            # until a sweep came by); if it cannot be, the capture is refused, retryable.
            if sandbox_id in self.pending_reconciles():
                try:
                    self._converge(sandbox_id, guest)
                except SandboxOpError as exc:
                    raise SandboxOpError(
                        "snapshot_reconcile_failed", 503, f"room {sandbox_id} could not be brought to its run state: {exc}",
                        retry_after=5,
                    ) from exc
            engine_state = self._read_state(guest)  # the engine decides whether to pause, not the record
            if engine_state not in ("running", "paused"):
                raise SandboxOpError(
                    "snapshot_room_state_unknown", 503, f"room {sandbox_id} is {engine_state or 'unreadable'}; try again", retry_after=5
                )
            was_frozen = engine_state == "paused"
            pause_attempted = False
            try:
                if not was_frozen:
                    pause_attempted = True  # from here the unpause is always attempted, even if the pause timed out
                    self._client.pause(guest.container_id)
                size = self._inner.write_snapshot_archive(capture)
                commit_attempted = True
                self._client.commit(
                    guest.container_id, image_name, **({"blank_env": capture.env_names} if capture.env_names else {})
                )
                image_id = self._image_id_of(image_name)
                if image_id is None:
                    raise SandboxOpError("snapshot_image_missing", 409, f"snapshot {snap_id} has no docker id after commit")
            except BaseException:
                if pause_attempted:
                    self._unpause_after_capture(guest, sandbox_id, strict=False)
                raise
            if pause_attempted:
                self._unpause_after_capture(guest, sandbox_id, strict=True)
            sha = self._inner.hash_snapshot_archive(capture)
            # Ownership comes from the source room, not the snapshot request labels.
            snap_owner = guest.owner if guest.owner is not None else owner_id(None, None)
            self._image_owners.grant(image_id, snap_owner, provenance="snapshot", ref=image_name)
            granted = (image_id, snap_owner)
            meta = {**self._snapshot_sizes(snap_id, image_name, guest.image, size), "committed_image_id": image_id,
                    "work_archive_sha256": sha}
            if base_image_key is None and self._inner.count_base_bytes:
                if guest.snapshot_base is not None and guest.snapshot_base[0] and guest.snapshot_base[1] > 0:
                    base_image_key, base_image_bytes = guest.snapshot_base
                else:
                    base_image_key, base_image_bytes = self._snapshot_base_info(guest.image)
            if base_image_key is not None and base_image_bytes <= 0:
                base_image_bytes = max(0, int(meta.get("image_size_bytes", 0)) - int(meta.get("layer_size_bytes", 0)))
            extra = {k: v for k, v in meta.items() if k not in ("size_bytes", "work_archive_bytes", "work_archive_sha256")}

            def publish() -> None:
                # Runs under the provider lock, in the same hold that inserts the record.
                # Commit-after rule (Spec 070 v2 Finding 13): only persist after docker commit
                # completes and committed_image_id is verified.
                self._snapshot_images[snap_id] = image_name
                self._snapshot_owners[snap_id] = snap_owner
                self._snapshot_meta[snap_id] = meta
                if base_image_key is not None and base_image_bytes > 0:
                    self._snapshot_base_meta[snap_id] = (base_image_key, base_image_bytes)
                self._persist_snapshot_entry_locked(snap_id)

            return self._inner.finish_snapshot(
                capture, size_bytes=meta["size_bytes"], work_archive_bytes=size, work_archive_sha256=sha, extra=extra,
                publish=publish, base_image_key=base_image_key, base_image_bytes=base_image_bytes,
            )
        except BaseException:
            with self._inner._lock:  # noqa: SLF001
                self._snapshot_images.pop(snap_id, None)
                self._snapshot_owners.pop(snap_id, None)
                self._snapshot_meta.pop(snap_id, None)
                self._snapshot_base_meta.pop(snap_id, None)
            if granted is not None:
                try:
                    self._image_owners.drop_owner(*granted)
                except Exception:  # noqa: BLE001  cleanup must not hide the first error
                    pass
            if commit_attempted:
                self._remove_snapshot_image(image_name)
            raise
        finally:
            self._inner.abort_snapshot(capture)

    # ---- reconcile: read the engine, converge to what the customer asked for (AB#604)
    # The customer's freeze and thaw set the desired run state (the record's "frozen" or "running").
    # A capture never changes it. After an engine pause or unpause whose result is not certain, the room
    # is marked "reconcile needed" (_reconcile_pending, room id -> the engine status last read, None
    # unread). Nothing is assumed. A reconcile reads the container, then pauses or
    # unpauses to match the desired state. It is a lifecycle operation: it takes the same per-room admission
    # as freeze, thaw and writes (never during a capture; a capture waits for it) and the per-room lifecycle
    # lock (never crossing a customer freeze or thaw). All of this state is read and written under the
    # provider lock; no engine call is made under it.
    _BENIGN_UNPAUSE = ("is not paused", "is not running", "no such container")
    _BENIGN_PAUSE = ("is already paused",)

    def _lifecycle_lock(self, sandbox_id: str) -> threading.Lock:
        with self._inner._lock:  # noqa: SLF001
            return self._lifecycle_locks.setdefault(sandbox_id, threading.Lock())

    def _read_state(self, guest: GuestRecord) -> str | None:
        """The container's engine status ("running", "paused", "exited", "gone"), None when unreadable."""
        try:
            return self._client.engine_status(guest.container_id)
        except SandboxOpError:
            return None

    def _set_mark(self, sandbox_id: str, engine_state: str | None) -> int:
        with self._inner._lock:  # noqa: SLF001
            self._reconcile_pending[sandbox_id] = engine_state
            self._reconcile_failures[sandbox_id] = self._reconcile_failures.get(sandbox_id, 0) + 1
            return self._reconcile_failures[sandbox_id]

    _ENDED = ("gone", "exited", "dead")

    def _note_ended(self, sandbox_id: str, reason: str | None = None) -> None:
        """The engine says the room's container is not there to run: no reconcile is owed, and GET says failed."""
        with self._inner._lock:  # noqa: SLF001
            self._reconcile_pending.pop(sandbox_id, None)
            self._reconcile_failures.pop(sandbox_id, None)
            if reason is not None or sandbox_id not in self._ended_rooms:
                self._ended_rooms[sandbox_id] = reason

    def _clear_mark(self, sandbox_id: str) -> None:
        with self._inner._lock:  # noqa: SLF001
            self._reconcile_pending.pop(sandbox_id, None)
            self._reconcile_failures.pop(sandbox_id, None)

    def _note_uncertain(self, sandbox_id: str, guest: GuestRecord, action: str, exc: Exception) -> None:
        """An engine pause or unpause whose result is not certain: mark the room, read what the engine says."""
        state = self._read_state(guest)
        count = self._set_mark(sandbox_id, state)
        print(
            f"cathedral-sandbox: {action} of room {sandbox_id} failed ({count}, reconcile needed, engine says "
            f"{state or 'unreadable'}): {exc}",
            file=sys.stderr, flush=True,
        )

    def _converge(self, sandbox_id: str, guest: GuestRecord) -> None:
        """Read the container and make it match the desired run state. The caller holds the room's
        admission (so no capture or customer call runs) and its lifecycle lock."""
        state = self._read_state(guest)
        if state is None:
            raise SandboxOpError("reconcile_unreadable", 503, f"cannot read the state of room {sandbox_id}", retry_after=5)
        if state in self._ENDED:
            self._note_ended(sandbox_id)  # nothing left to pause or unpause
            return
        paused = state == "paused"
        desired_frozen = self._inner.is_frozen(sandbox_id)
        try:
            if paused and not desired_frozen:
                self._client.unpause(guest.container_id)
            elif not paused and desired_frozen:
                self._client.pause(guest.container_id)
        except SandboxOpError as exc:
            action = "unpause" if paused else "pause"
            benign = self._BENIGN_UNPAUSE if paused else self._BENIGN_PAUSE
            if not any(m in str(exc).lower() for m in benign):
                self._note_uncertain(sandbox_id, guest, action, exc)
                raise
            # Docker says "is not paused" for a container that stopped since the read: read it again.
            after = self._read_state(guest)
            if after is None:
                self._note_uncertain(sandbox_id, guest, action, exc)
                raise
            if after in self._ENDED:
                self._note_ended(sandbox_id)
                return
        self._clear_mark(sandbox_id)

    def _reconcile_room(self, sandbox_id: str) -> bool:
        """Reconcile one room if it is marked. True when it converged. A room in a capture, or already
        being reconciled, is left for the next sweep."""
        with self._inner._lock:  # noqa: SLF001
            if sandbox_id not in self._reconcile_pending or sandbox_id in self._reconciling:
                return False
            self._reconciling.add(sandbox_id)
        try:
            guest = self._guests.get(sandbox_id)
            if guest is None:
                self._clear_mark(sandbox_id)  # the room is gone: nothing to reconcile
                return False
            try:
                with self._inner.room_op(sandbox_id):
                    with self._lifecycle_lock(sandbox_id):
                        self._converge(sandbox_id, guest)
            except SandboxOpError as exc:
                if exc.code in ("sandbox_not_found", "sandbox_deleting"):
                    self._clear_mark(sandbox_id)
                return False
            return True
        finally:
            with self._inner._lock:  # noqa: SLF001
                self._reconciling.discard(sandbox_id)

    def pending_reconciles(self) -> dict[str, str | None]:
        """Room id -> the engine status last read (None unread), for marked rooms."""
        with self._inner._lock:  # noqa: SLF001
            return dict(self._reconcile_pending)

    def _reconcile_pending_rooms(self) -> None:
        for sandbox_id in list(self.pending_reconciles()):
            self._reconcile_room(sandbox_id)

    def _remove_snapshot_image(self, image: str) -> bool:
        """Remove a snapshot's image. A removal that fails while the image is still there (a fork
        still runs from it) is kept in _pending_image_rm and retried by every sweep until it is gone."""
        try:
            result = self._client.run(["docker", "image", "rm", image], timeout=60.0)
            failed = result.returncode != 0 and self._client.image_exists(image)
        except SandboxOpError:  # a timeout: the image may still be there, so it is queued like any failure
            failed = True
        if failed:
            self._pending_image_rm[image] = self._pending_image_rm.get(image, 0) + 1
            return False
        self._pending_image_rm.pop(image, None)
        with self._inner._lock:  # noqa: SLF001
            self._doomed_image_ids.pop(image, None)
        return True

    def _doom_image_locked(self, snap_id: str) -> None:
        """Provider lock held, before the snapshot's meta goes: keep its image id refused until it is removed."""
        meta = self._snapshot_meta.get(snap_id) or {}
        if meta.get("image") and meta.get("committed_image_id"):
            self._doomed_image_ids[meta["image"]] = meta["committed_image_id"]

    def pending_image_removals(self) -> dict[str, int]:
        """Image name -> failed removal attempts, for images a sweep still has to remove."""
        return dict(self._pending_image_rm)

    def _retry_image_removals(self) -> None:
        for image in list(self._pending_image_rm):
            self._remove_snapshot_image(image)

    def _unpause_after_capture(self, guest: GuestRecord, sandbox_id: str, *, strict: bool) -> None:
        """Run the room again after the capture's pause. An unpause of a container that is not paused, not
        running or gone has nothing left to do. Any other failure leaves the result unknown: the room is
        marked for reconcile (and the error goes out when the capture has no other error to report)."""
        try:
            self._client.unpause(guest.container_id)
        except SandboxOpError as exc:
            if self._guests.get(sandbox_id) is None:
                return
            if any(m in str(exc).lower() for m in self._BENIGN_UNPAUSE):
                # Nothing left to unpause, but the room may have stopped during the capture: say so.
                state = self._read_state(guest)
                if state in self._ENDED:
                    self._note_ended(sandbox_id)
                    return
                if state is not None:
                    return
            self._note_uncertain(sandbox_id, guest, "unpause", exc)
            if strict:
                raise

    def _snapshot_sizes(self, snap_id: str, image_name: str, base_image: str, work_archive_bytes: int) -> dict[str, Any]:
        """Sizes of one snapshot, in bytes.

        image_size_bytes: the whole committed image, base layers included.
        layer_size_bytes: the layer that docker commit added (image minus base).
        work_archive_bytes: the compressed archive of /work (a bind mount, so
        not in the image).
        size_bytes: what this snapshot stores on the host (layer + archive).
        """
        image_size = self._client.image_size(image_name)
        base_size = self._client.image_size(base_image)
        layer_size = max(0, image_size - base_size) if base_size else image_size
        return {
            "size_bytes": layer_size + work_archive_bytes,
            "layer_size_bytes": layer_size,
            "image_size_bytes": image_size,
            "work_archive_bytes": work_archive_bytes,
            "image": image_name,
        }

    def list_snapshots(self, labels: Iterable[str] = (), *, owner: str | None = None) -> list[dict[str, Any]]:
        out = self._inner.list_snapshots(labels)
        filtered = []
        for doc in out:
            snap_id = doc["snapshot_id"]
            if owner is not None:
                recorded = self._snapshot_owners.get(snap_id)
                if recorded is not None and recorded != owner:
                    continue
                if recorded is None:
                    # Legacy: hide from guest-scoped callers (fail closed).
                    continue
            doc = dict(doc)
            doc.update(self._snapshot_meta.get(snap_id, {}))
            filtered.append(doc)
        return filtered

    def delete_snapshot(self, snapshot_id: str, *, owner: str | None = None) -> bool:
        return self.delete_snapshot_ex(snapshot_id, owner=owner)[0]

    def delete_snapshot_ex(self, snapshot_id: str, *, owner: str | None = None) -> tuple[bool, bool]:
        """(deleted, image_removal_pending). The record goes at once; an image that could not be
        removed is retried by the sweep and reported here."""
        snap_id = self._resolve_snapshot(snapshot_id) or snapshot_id
        if owner is not None:
            recorded = self._snapshot_owners.get(snap_id)
            if recorded is None or recorded != owner:
                return False, False
        existed = self._inner.delete_snapshot(snapshot_id)
        if not existed:
            # Unknown to the caller, or another key's: the image stays with
            # its record. One whose record expired meanwhile loses its image
            # in the next sweep.
            return False, False
        with self._inner._lock:  # noqa: SLF001
            self._doom_image_locked(snap_id)
        self._snapshot_meta.pop(snap_id, None)
        self._snapshot_base_meta.pop(snap_id, None)
        self._snapshot_owners.pop(snap_id, None)
        self._snapshot_offload.pop(snap_id, None)
        image = self._snapshot_images.pop(snap_id, None)
        if self._snapshot_store is not None:
            try:
                self._snapshot_store.delete(snap_id)
            except OSError as exc:
                print(
                    f"ALERT cathedral-sandbox: snapshot store delete failed for {snap_id} "
                    f"({exc.__class__.__name__}: {exc}); snapshot was already removed",
                    file=sys.stderr,
                    flush=True,
                )
        removed = True
        if image:
            image_id = self._image_id_of(image)
            if image_id is not None and owner is not None:
                self._image_owners.drop_owner(image_id, owner)
            removed = self._remove_snapshot_image(image)
        return True, not removed

    def push_snapshot(
        self,
        snapshot_id: str,
        *,
        image: str,
        registry_auth: Mapping[str, str] | None = None,
        owner: str | None = None,
    ) -> dict[str, Any]:
        """Push the committed image of a snapshot to a registry as *image*.

        Any host can then start rooms from *image*. The image holds the root
        file system only. /work is a bind mount and is not in the image.
        """
        # Resolved once (an id or a name); every later lookup is by that id.
        snap_id = self._resolve_snapshot(snapshot_id)
        if snap_id is None:
            raise SandboxOpError("snapshot_not_found", 404, f"no snapshot {snapshot_id} on this host")
        if owner is not None:
            self._require_snapshot_owner(snap_id, owner)
        local = self._snapshot_image(snap_id)
        digest = self._client.push(local, image, registry_auth=registry_auth)
        if image != local:
            # Untag: a local copy under the registry name would start for any
            # key on this hotel with no pull and no credentials.
            self._client.run(["docker", "image", "rm", image], timeout=60.0)
        return {"snapshot_id": snap_id, "image": image, "digest": digest, "includes_work": False}

    # ------------------------------------------------------------------ Hippius snapshot offload / reseal / import (AB#1187, AB#897)
    def _require_snapshot_offload_enabled(self) -> tuple[Any, Any]:
        """Lazy-load snapshot_seal and snapshot_offload only when ROOM_SNAPSHOT_OFFLOAD=1."""
        if os.environ.get("ROOM_SNAPSHOT_OFFLOAD", "0").strip() != "1":
            raise SandboxOpError("snapshot_offload_disabled", 404, "snapshot offload is disabled on this hotel")
        from cathedral import snapshot_offload as so
        from cathedral import snapshot_seal as ss

        return ss, so

    def _snapshot_hotel_id(self) -> str:
        if self._snapshot_hotel_name:
            return self._snapshot_hotel_name
        return os.environ.get("ROOM_HOTEL_NAME", "").strip()

    def offload_snapshot(
        self,
        snapshot_id: str,
        payload: Mapping[str, Any],
        *,
        owner: str | None = None,
        snapshot_receipt: str | None = None,
    ) -> dict[str, Any]:
        """Seal and upload a local snapshot to Hippius using the broker's scoped sub-token (AB#1187 Step 2)."""
        ss, so = self._require_snapshot_offload_enabled()
        snap_id = self._snapshot_by_id(snapshot_id)
        if snap_id is None:
            raise SandboxOpError("snapshot_not_found", 404, f"no snapshot {snapshot_id} on this host")
        if owner is not None:
            self._require_snapshot_owner(snap_id, owner)

        kek, cluster_kek = so.resolve_keks(
            explicit_kek=self._snapshot_kek,
            explicit_cluster_kek=self._snapshot_cluster_kek,
        )
        if kek is None:
            raise SandboxOpError("snapshot_offload_nokey", 503, "snapshot encryption key is not available on this hotel", retry_after=30)

        hotel_hint = self._snapshot_hotel_id() or None
        try:
            target = so.validate_s3_target(payload, expected_snapshot_id=snap_id, expected_hotel=hotel_hint)
            rclone_bin = so.resolve_rclone_bin(self._rclone_bin)
        except so.SnapshotOffloadError as exc:
            raise SandboxOpError(exc.code, exc.http_status, exc.message, retry_after=exc.retry_after) from None

        with self._inner._lock:  # noqa: SLF001
            if snap_id in self._snapshot_offload_inflight:
                raise SandboxOpError(
                    "snapshot_offload_in_progress",
                    409,
                    f"snapshot {snap_id} offload is already in progress",
                    retry_after=30,
                )
            self._snapshot_offload_inflight.add(snap_id)

        try:
            pin = self._pin_snapshot(snap_id)
            info = self._inner.snapshot_archive_info(snap_id)
            if info is None:
                raise SandboxOpError("snapshot_not_found", 404, f"no snapshot {snap_id} on this host")
            tar_path, rec, raw_api_key, cap = info
            with self._inner._lock:  # noqa: SLF001
                snap_owner = self._snapshot_owners.get(snap_id) or owner_id(raw_api_key, None)
                meta = dict(self._snapshot_meta.get(snap_id) or {})
            work_sha = meta.get("work_archive_sha256") or (cap.get("result") or {}).get("work_archive_sha256")
            if not work_sha or not tar_path.is_file():
                raise SandboxOpError("snapshot_corrupt", 409, f"snapshot {snap_id} archive is missing")

            dek = ss.new_dek()
            api_key_sha = hashlib.sha256((raw_api_key or "").encode("utf-8")).hexdigest()
            created_iso = rec.created_at.isoformat() if rec.created_at else datetime.now(timezone.utc).isoformat()
            try:
                work_info = so.seal_file_to_rclone(
                    tar_path,
                    rclone_bin=rclone_bin,
                    target=target,
                    object_name="work.tar.gz.sealed",
                    dek=dek,
                    snapshot_id=snap_id,
                )
                if work_info["plain_sha256"] != work_sha:
                    raise SandboxOpError("snapshot_corrupt", 409, f"snapshot {snap_id} archive hash mismatch during offload")

                if not self._pin_still_holds(pin):
                    raise SandboxOpError("snapshot_not_found", 404, f"snapshot {snap_id} was removed during offload")

                image_info = so.docker_save_sealed_to_rclone(
                    pin.image_name,
                    docker_env=self._client.extra_env,
                    rclone_bin=rclone_bin,
                    target=target,
                    dek=dek,
                    snapshot_id=snap_id,
                )
                manifest_raw = ss.build_manifest(
                    hotel=target.hotel,
                    snapshot_id=snap_id,
                    name=rec.name,
                    labels=dict(rec.labels or {}),
                    created_at=created_iso,
                    ttl_seconds=rec.ttl_seconds,
                    size_bytes=rec.size_bytes,
                    owner_id=snap_owner,
                    api_key_sha256=api_key_sha,
                    committed_image_id=pin.image_id,
                    work_archive_sha256=work_sha,
                    work=work_info,
                    image=image_info,
                    snapshot_receipt=snapshot_receipt,
                )
                manifest_info = so.seal_bytes_to_rclone(
                    manifest_raw,
                    rclone_bin=rclone_bin,
                    target=target,
                    object_name="manifest.sealed",
                    dek=dek,
                    snapshot_id=snap_id,
                )

                # Spec 3.3: read back every object in full and verify sealed length + sha256
                # (plus open and parse manifest.sealed) before reporting stored.
                so.rclone_cat_verify(
                    rclone_bin,
                    target,
                    "work.tar.gz.sealed",
                    expected_bytes=work_info["sealed_bytes"],
                    expected_sha256=work_info["sealed_sha256"],
                )
                so.rclone_cat_verify(
                    rclone_bin,
                    target,
                    "image.tar.sealed",
                    expected_bytes=image_info["sealed_bytes"],
                    expected_sha256=image_info["sealed_sha256"],
                )
                readback_manifest_sealed = so.rclone_cat_verify(
                    rclone_bin,
                    target,
                    "manifest.sealed",
                    expected_bytes=manifest_info["sealed_bytes"],
                    expected_sha256=manifest_info["sealed_sha256"],
                    collect_max=manifest_info["sealed_bytes"] + 16,
                )
                opened_buf = io.BytesIO()
                ss.open_stream(
                    io.BytesIO(readback_manifest_sealed),
                    opened_buf,
                    dek=dek,
                    snapshot_id=snap_id,
                    name="manifest.sealed",
                    max_plain_bytes=len(manifest_raw),
                )
                ss.parse_manifest(opened_buf.getvalue(), hotel=target.hotel, snapshot_id=snap_id)
            except so.SnapshotOffloadError as exc:
                raise SandboxOpError(exc.code, exc.http_status, exc.message, retry_after=exc.retry_after) from None
            except ss.SnapshotSealError as exc:
                raise SandboxOpError("snapshot_offload_verify_failed", 502, f"manifest verify failed ({exc.code})") from None

            manifest_sha = hashlib.sha256(manifest_raw).hexdigest()
            sealed_bytes = work_info["sealed_bytes"] + image_info["sealed_bytes"] + manifest_info["sealed_bytes"]
            k1_wrap = ss.wrap_dek(dek, kek, hotel=target.hotel, snapshot_id=snap_id)
            key_wraps: list[dict[str, str]] = [k1_wrap]
            if cluster_kek is not None:
                key_wraps.append(ss.wrap_dek(dek, cluster_kek, hotel=target.hotel, snapshot_id=snap_id))

            with self._inner._lock:  # noqa: SLF001
                if not self._pin_still_holds(pin):
                    raise SandboxOpError("snapshot_not_found", 404, f"snapshot {snap_id} was removed during offload")
                self._snapshot_offload[snap_id] = {
                    "hotel": target.hotel,
                    "state": "stored",
                    "k1_wrap": k1_wrap,
                    "manifest_sha256": manifest_sha,
                    "sealed_bytes": sealed_bytes,
                }
                if self._snapshot_store is not None:
                    self._snapshot_store.update_offload(snap_id, self._snapshot_offload[snap_id])

            return {
                "snapshot_id": snap_id,
                "state": "stored",
                "sealed_bytes": sealed_bytes,
                "manifest_sha256": manifest_sha,
                "key_wraps": key_wraps,
            }
        finally:
            with self._inner._lock:  # noqa: SLF001
                self._snapshot_offload_inflight.discard(snap_id)

    def reseal_snapshot(
        self,
        snapshot_id: str,
        payload: Mapping[str, Any],
        *,
        owner: str | None = None,
        verified_target: tuple[str | None, str | None, str | None] | None = None,
    ) -> dict[str, Any]:
        """Re-wrap an offloaded snapshot's DEK to an attested target hotel without exposing plaintext DEK."""
        ss, so = self._require_snapshot_offload_enabled()
        snap_id = self._snapshot_by_id(snapshot_id)
        if snap_id is None:
            raise SandboxOpError("snapshot_not_found", 404, f"no snapshot {snapshot_id} on this host")
        if owner is not None:
            self._require_snapshot_owner(snap_id, owner)
        if not isinstance(payload, Mapping):
            raise SandboxOpError("invalid_reseal_request", 400, "request body must be a JSON object")

        target_hotel = payload.get("target_hotel")
        if not isinstance(target_hotel, str) or not ss.HOTEL_RE.fullmatch(target_hotel):
            raise SandboxOpError("invalid_reseal_request", 400, "invalid target_hotel")
        target_binding = payload.get("target_binding_sha256") or ""
        if not isinstance(target_binding, str) or (target_binding and not ss.SHA256_RE.fullmatch(target_binding)):
            raise SandboxOpError("invalid_reseal_request", 400, "invalid target_binding_sha256")
        if payload.get("target_x25519_public_b64") is not None:
            raise SandboxOpError(
                "snapshot_reseal_x25519_unverified",
                422,
                "caller-supplied target_x25519_public_b64 is refused; target attestation must be verified in the TEE",
            )

        verified_pub: str | None = None
        verified_binding = ""
        if verified_target is not None:
            if not ss.attested_reseal_enabled(os.environ):
                raise SandboxOpError(
                    "snapshot_attested_reseal_disabled",
                    404,
                    "attested cross-hotel snapshot reseal is disabled on this hotel",
                )
            ver_x25519, ver_binding, ver_mac = verified_target
            ipc_key = so.resolve_ipc_key(explicit_ipc_key=self._snapshot_ipc_key)
            if (
                not isinstance(ver_x25519, str)
                or not ver_x25519
                or not isinstance(ver_binding, str)
                or not ss.SHA256_RE.fullmatch(ver_binding)
                or ver_binding != target_binding
                or not so.verify_reseal_ipc_mac(
                    ipc_key,
                    snapshot_id=snap_id,
                    target_hotel=target_hotel,
                    target_binding_sha256=ver_binding,
                    target_x25519_public_b64=ver_x25519,
                    mac_hex=ver_mac,
                )
            ):
                raise SandboxOpError(
                    "snapshot_reseal_ipc_unverified",
                    403,
                    "verified target reseal directive failed loopback authentication",
                )
            verified_pub = ver_x25519
            verified_binding = ver_binding

        kek, cluster_kek = so.resolve_keks(
            explicit_kek=self._snapshot_kek,
            explicit_cluster_kek=self._snapshot_cluster_kek,
        )
        if kek is None:
            raise SandboxOpError("snapshot_offload_nokey", 503, "snapshot encryption key is not available on this hotel", retry_after=30)

        with self._inner._lock:  # noqa: SLF001
            offload = dict(self._snapshot_offload.get(snap_id) or {})
        k1_wrap = offload.get("k1_wrap")
        source_hotel = offload.get("hotel") or self._snapshot_hotel_id()
        if not k1_wrap or not source_hotel:
            raise SandboxOpError("snapshot_not_offloaded", 404, f"snapshot {snap_id} has not been offloaded on this hotel")

        try:
            dek = ss.unwrap_dek(k1_wrap, kek, hotel=source_hotel, snapshot_id=snap_id)
        except ss.SnapshotSealError:
            raise SandboxOpError("snapshot_wrap_unopenable", 500, "failed to open local snapshot DEK wrap") from None

        try:
            if verified_pub is not None:
                new_wrap = ss.seal_dek_x25519(
                    dek,
                    verified_pub,
                    source_hotel=source_hotel,
                    target_hotel=target_hotel,
                    snapshot_id=snap_id,
                    target_binding_sha256=verified_binding,
                )
            elif target_hotel == source_hotel:
                new_wrap = ss.wrap_dek(dek, kek, hotel=target_hotel, snapshot_id=snap_id)
            elif cluster_kek is not None:
                new_wrap = ss.wrap_dek(dek, cluster_kek, hotel=target_hotel, snapshot_id=snap_id)
            else:
                raise SandboxOpError(
                    "snapshot_reseal_target_key_required",
                    422,
                    "cross-hotel reseal requires a configured shared snapshot KEK or attested target verification",
                )
        except ss.SnapshotSealError as exc:
            raise SandboxOpError(exc.code, 400, f"reseal failed ({exc.code})") from None

        return {"snapshot_id": snap_id, "target_hotel": target_hotel, "key_wrap": new_wrap}

    def import_snapshot(
        self,
        payload: Mapping[str, Any],
        *,
        owner: str | None = None,
        api_key: str | None = None,
    ) -> dict[str, Any]:
        """Fetch, verify, decrypt and register a snapshot from Hippius (AB#1187 Step 4, AB#897)."""
        ss, so = self._require_snapshot_offload_enabled()
        if not isinstance(payload, Mapping):
            raise SandboxOpError("invalid_import_request", 400, "request body must be a JSON object")
        snap_id = payload.get("snapshot_id")
        if not isinstance(snap_id, str) or not ss.SNAPSHOT_ID_RE.fullmatch(snap_id):
            raise SandboxOpError("invalid_snapshot_id", 400, "invalid snapshot_id")
        source_hotel = payload.get("source_hotel")
        if not isinstance(source_hotel, str) or not ss.HOTEL_RE.fullmatch(source_hotel):
            raise SandboxOpError("invalid_import_request", 400, "invalid source_hotel")

        kek, cluster_kek = so.resolve_keks(
            explicit_kek=self._snapshot_kek,
            explicit_cluster_kek=self._snapshot_cluster_kek,
        )
        keks = [k for k in (kek, cluster_kek) if k is not None]
        x25519_private, target_binding = so.resolve_x25519_identity(
            explicit_private=self._snapshot_x25519_private,
            explicit_binding=self._snapshot_binding_sha256,
        )
        target_hotel = self._snapshot_hotel_id() or source_hotel
        if not keks and x25519_private is None:
            raise SandboxOpError("snapshot_offload_nokey", 503, "snapshot encryption key is not available on this hotel", retry_after=30)

        try:
            target = so.validate_s3_target(payload, expected_snapshot_id=snap_id, expected_hotel=source_hotel)
            rclone_bin = so.resolve_rclone_bin(self._rclone_bin)
            dek = so.unwrap_dek_candidates(
                key_wrap=payload.get("key_wrap"),
                key_wraps=payload.get("key_wraps"),
                keks=keks,
                x25519_private=x25519_private,
                source_hotel=source_hotel,
                target_hotel=target_hotel,
                snapshot_id=snap_id,
                target_binding_sha256=target_binding,
            )
            manifest, manifest_raw = so.fetch_and_parse_manifest(
                rclone_bin=rclone_bin,
                target=target,
                dek=dek,
                expected_manifest_sha256=payload.get("manifest_sha256") if isinstance(payload.get("manifest_sha256"), str) else None,
            )
        except so.SnapshotOffloadError as exc:
            raise SandboxOpError(exc.code, exc.http_status, exc.message, retry_after=exc.retry_after) from None

        # Verify tenant ownership: guest suffix must match across hotels (and full owner when unbrokered).
        effective_owner = owner if owner is not None else owner_id(api_key, None)
        manifest_owner = str(manifest["owner_id"])
        manifest_guest = manifest_owner.split(":", 1)[1] if ":" in manifest_owner else ""
        caller_guest = effective_owner.split(":", 1)[1] if ":" in effective_owner else ""
        if manifest_guest or caller_guest:
            if manifest_guest != caller_guest:
                raise SandboxOpError("snapshot_owner_mismatch", 403, "snapshot belongs to another guest")
        elif manifest_owner != effective_owner:
            raise SandboxOpError("snapshot_owner_mismatch", 403, "snapshot belongs to another owner")

        try:
            created_at = datetime.fromisoformat(manifest["created_at"])
            if created_at.tzinfo is None:
                created_at = created_at.replace(tzinfo=timezone.utc)
        except ValueError:
            raise SandboxOpError("snapshot_corrupt", 409, "invalid created_at in snapshot manifest") from None
        ttl_seconds = int(manifest["ttl_seconds"])
        if datetime.now(timezone.utc) - created_at >= timedelta(seconds=ttl_seconds):
            raise SandboxOpError("snapshot_expired", 410, f"snapshot {snap_id} has expired")

        committed_image_id = manifest["committed_image_id"]
        work_sha = manifest["work_archive_sha256"]
        work_spec = manifest["objects"]["work.tar.gz.sealed"]
        image_spec = manifest["objects"]["image.tar.sealed"]
        image_name = f"cathedral-snap-{snap_id}:latest"

        # Parse embedded source snapshot receipt bundle (if present in manifest).
        source_receipt_doc: dict[str, Any] | None = None
        source_binding_doc: dict[str, Any] | None = None
        source_sandbox_id = "imported"
        raw_receipt_field = manifest.get("snapshot_receipt")
        if isinstance(raw_receipt_field, str) and raw_receipt_field:
            try:
                bundle = json.loads(raw_receipt_field)
                if isinstance(bundle, dict):
                    if isinstance(bundle.get("receipt"), dict):
                        source_receipt_doc = bundle["receipt"]
                        st = source_receipt_doc.get("statement")
                        if isinstance(st, dict):
                            src_room = st.get("sandbox_id") or st.get("snapshot_source_sandbox_id")
                            if isinstance(src_room, str) and src_room:
                                source_sandbox_id = src_room
                    if isinstance(bundle.get("binding"), dict):
                        source_binding_doc = bundle["binding"]
            except ValueError:
                pass

        # Idempotent check: if this snapshot is already imported with identical content and owner, return 200.
        existing_id = self._snapshot_by_id(snap_id)
        if existing_id is not None:
            with self._inner._lock:  # noqa: SLF001
                existing_owner = self._snapshot_owners.get(snap_id)
                existing_meta = dict(self._snapshot_meta.get(snap_id) or {})
            if (
                existing_owner == effective_owner
                and existing_meta.get("committed_image_id") == committed_image_id
                and existing_meta.get("work_archive_sha256") == work_sha
                and self._image_id_of(image_name) == committed_image_id
            ):
                return {
                    "imported": True,
                    "snapshot_id": snap_id,
                    "source_hotel": source_hotel,
                    "size_bytes": int(manifest["size_bytes"]),
                    "committed_image_id": committed_image_id,
                    "work_archive_sha256": work_sha,
                    "source_sandbox_id": source_sandbox_id,
                    **({"source_snapshot_receipt": source_receipt_doc} if source_receipt_doc is not None else {}),
                    **({"source_binding": source_binding_doc} if source_binding_doc is not None else {}),
                }
            raise SandboxOpError("snapshot_conflict", 409, f"snapshot {snap_id} already exists with different content")

        # Pre-flight quota and TTL check BEFORE downloading work/image archives or running docker load.
        size_bytes = int(manifest["size_bytes"])
        work_plain_bytes = int(work_spec["plain_bytes"])
        est_layer_bytes = max(0, size_bytes - work_plain_bytes)
        est_base_bytes = max(0, int(image_spec["plain_bytes"]) - est_layer_bytes) if self._inner.count_base_bytes else 0
        self._inner.begin_import(
            snap_id,
            size_bytes=size_bytes,
            ttl_seconds=ttl_seconds,
            base_image_key=committed_image_id if est_base_bytes > 0 else None,
            base_image_bytes=est_base_bytes,
        )

        work_tmp = self._inner._base / f".import-{snap_id}-{uuid.uuid4().hex[:8]}.tar.gz"  # noqa: SLF001
        img_tmp = self._inner._base / f".import-{snap_id}-{uuid.uuid4().hex[:8]}.image.tar"  # noqa: SLF001
        loaded_image = False
        granted: tuple[str, str] | None = None
        try:
            with work_tmp.open("wb") as wfh:
                work_opened = so.rclone_cat_open(
                    rclone_bin,
                    target,
                    "work.tar.gz.sealed",
                    wfh,
                    dek=dek,
                    snapshot_id=snap_id,
                    max_plain_bytes=work_spec["plain_bytes"],
                )
            if (
                work_opened["plain_bytes"] != work_spec["plain_bytes"]
                or work_opened["plain_sha256"] != work_spec["plain_sha256"]
                or work_opened["plain_sha256"] != work_sha
                or work_opened["sealed_bytes"] != work_spec["sealed_bytes"]
                or work_opened["sealed_sha256"] != work_spec["sealed_sha256"]
            ):
                raise SandboxOpError("snapshot_corrupt", 409, f"snapshot {snap_id} work archive failed manifest check")

            with img_tmp.open("wb") as ifh:
                image_opened = so.rclone_cat_open(
                    rclone_bin,
                    target,
                    "image.tar.sealed",
                    ifh,
                    dek=dek,
                    snapshot_id=snap_id,
                    max_plain_bytes=image_spec["plain_bytes"],
                )
            if (
                image_opened["plain_bytes"] != image_spec["plain_bytes"]
                or image_opened["plain_sha256"] != image_spec["plain_sha256"]
                or image_opened["sealed_bytes"] != image_spec["sealed_bytes"]
                or image_opened["sealed_sha256"] != image_spec["sealed_sha256"]
            ):
                raise SandboxOpError("snapshot_corrupt", 409, f"snapshot {snap_id} image archive failed manifest check")

            so.docker_load_from_file(img_tmp, docker_env=self._client.extra_env)
            loaded_image = True
            actual_image_id = self._image_id_of(image_name)
            if actual_image_id != committed_image_id:
                raise SandboxOpError("snapshot_corrupt", 409, f"snapshot {snap_id} loaded image id mismatch")

            self._image_owners.grant(committed_image_id, effective_owner, provenance="snapshot", ref=image_name)
            granted = (committed_image_id, effective_owner)

            import_name = payload.get("name") if isinstance(payload.get("name"), str) and payload.get("name") else manifest.get("name")
            size_bytes = int(manifest["size_bytes"])
            work_bytes = int(work_spec["plain_bytes"])
            image_size = self._client.image_size(image_name)
            layer_size = max(0, size_bytes - work_bytes)
            effective_image_size = image_size or image_spec["plain_bytes"]
            import_base_bytes = max(0, effective_image_size - layer_size) if self._inner.count_base_bytes else 0
            meta = {
                "size_bytes": size_bytes,
                "layer_size_bytes": layer_size,
                "image_size_bytes": effective_image_size,
                "work_archive_bytes": work_bytes,
                "image": image_name,
                "committed_image_id": committed_image_id,
                "work_archive_sha256": work_sha,
            }
            extra = {k: v for k, v in meta.items() if k not in ("size_bytes", "work_archive_bytes", "work_archive_sha256")}
            local_k1_wrap = ss.wrap_dek(dek, kek, hotel=target_hotel, snapshot_id=snap_id) if kek is not None else None
            manifest_sha = hashlib.sha256(manifest_raw).hexdigest()

            def publish() -> None:
                self._snapshot_images[snap_id] = image_name
                self._snapshot_owners[snap_id] = effective_owner
                self._snapshot_meta[snap_id] = meta
                if import_base_bytes > 0 and self._inner.count_base_bytes:
                    self._snapshot_base_meta[snap_id] = (committed_image_id, import_base_bytes)
                if local_k1_wrap is not None:
                    self._snapshot_offload[snap_id] = {
                        "hotel": target_hotel,
                        "state": "stored",
                        "k1_wrap": local_k1_wrap,
                        "manifest_sha256": manifest_sha,
                        "sealed_bytes": work_spec["sealed_bytes"] + image_spec["sealed_bytes"],
                    }
                self._persist_snapshot_entry_locked(snap_id)

            self._inner.import_snapshot(
                snapshot_id=snap_id,
                temp_tar_path=work_tmp,
                size_bytes=size_bytes,
                ttl_seconds=ttl_seconds,
                created_at=created_at,
                name=import_name,
                labels=dict(manifest.get("labels") or {}),
                api_key=api_key,
                work_archive_bytes=work_bytes,
                work_archive_sha256=work_sha,
                source_sandbox_id=source_sandbox_id,
                extra=extra,
                publish=publish,
                base_image_key=committed_image_id if import_base_bytes > 0 else None,
                base_image_bytes=import_base_bytes,
            )
        except so.SnapshotOffloadError as exc:
            if granted is not None:
                try:
                    self._image_owners.drop_owner(*granted)
                except Exception:  # noqa: BLE001
                    pass
            if loaded_image:
                self._remove_snapshot_image(image_name)
            raise SandboxOpError(exc.code, exc.http_status, exc.message, retry_after=exc.retry_after) from None
        except BaseException:
            if granted is not None:
                try:
                    self._image_owners.drop_owner(*granted)
                except Exception:  # noqa: BLE001
                    pass
            if loaded_image:
                self._remove_snapshot_image(image_name)
            raise
        finally:
            self._inner.end_import(snap_id)
            work_tmp.unlink(missing_ok=True)
            img_tmp.unlink(missing_ok=True)

        return {
            "imported": True,
            "snapshot_id": snap_id,
            "source_hotel": source_hotel,
            "size_bytes": size_bytes,
            "committed_image_id": committed_image_id,
            "work_archive_sha256": work_sha,
            "source_sandbox_id": source_sandbox_id,
            **({"name": import_name} if import_name else {}),
            **({"source_snapshot_receipt": source_receipt_doc} if source_receipt_doc is not None else {}),
            **({"source_binding": source_binding_doc} if source_binding_doc is not None else {}),
        }

    def expose(self, sandbox_id: str, request: Any) -> dict[str, Any]:
        # The inherited in-memory expose builds a URL from the hotel's own
        # loopback base URL, and nothing serves it. Refuse until the token-gated
        # port URL (AB#605, ports/{port}/http) is the supported way in.
        raise SandboxOpError(
            "expose_not_supported", 501, "this hotel does not serve exposed port URLs"
        )

    def set_network(self, sandbox_id: str, patch: NetworkPatch) -> dict[str, Any]:
        self._require_credentials_support(patch.credentials)
        guest = self._guests.get(sandbox_id)
        if guest is not None and self._egress is not None:
            return self._switch_policy(sandbox_id, guest, patch)
        doc = self._inner.set_network(sandbox_id, patch)
        if guest is not None and self._net_pool is not None:
            if not self._attach_for(patch.mode):
                self._client.set_network(guest.container_id, "none")
                self._net_pool.release(guest.network)
                guest.network = None
                guest.attached = False
            elif guest.network is None:
                self._net_pool.ensure(self._client)
                network = self._net_pool.acquire()
                try:
                    self._client.set_network(guest.container_id, "public", network)
                except BaseException:
                    self._net_pool.release(network)
                    raise
                guest.network = network
                guest.attached = True
            guest.network_mode = patch.mode
        elif guest is not None:
            attach = self._attach_for(patch.mode)
            self._client.set_network(guest.container_id, "public" if attach else "none")
            guest.network_mode = patch.mode
            guest.attached = attach
            doc["network"]["enforced"] = True
            doc["network"]["allowlist_fail_closed"] = canonical_network_mode(patch.mode) in {"allowlist", "deny_all"}
        if guest is not None:
            doc["network"].update(self._policy_doc(guest))
        return doc

    def _switch_policy(self, sandbox_id: str, guest: GuestRecord, patch: NetworkPatch) -> dict[str, Any]:
        """Live switch through the egress daemon. The guest keeps its interface;
        only the rules outside it change. "none" on a live guest means deny_all."""
        if not guest.attached:
            raise SandboxOpError(
                "network_not_switchable",
                409,
                f"sandbox {sandbox_id} was created with network none and has no interface; "
                "create it with deny_all to switch its policy later",
            )
        mode = "deny_all" if patch.mode == "none" else patch.mode
        policy = canonical_network_policy(mode, patch.allow, patch.credentials)
        with self._inner._lock:  # noqa: SLF001
            self._inner._require_running(sandbox_id)  # noqa: SLF001  a frozen room is 409 before the daemon moves
        applied = self._egress.apply(guest.container_id, sandbox_id, policy, self._owner_key(guest.owner))
        guest.policy, guest.policy_sha256 = applied["policy"], applied["policy_sha256"]
        guest.network_mode = mode
        doc = self._inner.set_network(sandbox_id, NetworkPatch(mode=mode, allow=tuple(patch.allow)))
        doc["network"].update(self._policy_doc(guest))
        if applied.get("applied_at"):
            doc["network"]["applied_at"] = applied["applied_at"]
        return doc

    def freeze(self, sandbox_id: str) -> dict[str, Any]:
        # Counted as in flight for the length of the call: a capture waits for it, and a new one is
        # refused while a capture runs. The lifecycle lock keeps it from crossing a reconcile.
        with self._inner.room_op(sandbox_id), self._lifecycle_lock(sandbox_id):
            guest = self._guests.get(sandbox_id)
            if guest is not None:
                try:
                    self._client.pause(guest.container_id)
                except SandboxOpError as exc:
                    if not any(m in str(exc).lower() for m in self._BENIGN_PAUSE):  # already paused is the wish
                        self._note_uncertain(sandbox_id, guest, "pause", exc)
                        raise
            doc = self._inner.freeze(sandbox_id, admitted=True)
            self._clear_mark(sandbox_id)  # the container is paused and the customer wants it so
            return doc

    def thaw(self, sandbox_id: str) -> dict[str, Any]:
        with self._inner.room_op(sandbox_id), self._lifecycle_lock(sandbox_id):
            guest = self._guests.get(sandbox_id)
            if guest is not None:
                try:
                    self._client.unpause(guest.container_id)
                except SandboxOpError as exc:
                    if not any(m in str(exc).lower() for m in self._BENIGN_UNPAUSE):
                        # Not certain, so the record keeps saying what the customer last asked for.
                        self._note_uncertain(sandbox_id, guest, "unpause", exc)
                        raise
                    # Docker says "is not paused" for a stopped container too: read the engine before
                    # calling the room running.
                    state = self._read_state(guest)
                    if state is None:
                        self._note_uncertain(sandbox_id, guest, "unpause", exc)
                        raise
                    if state in self._ENDED:
                        self._note_ended(sandbox_id)
                        raise SandboxOpError(
                            "sandbox_not_running", 409, f"sandbox {sandbox_id} has stopped and cannot be thawed"
                        ) from exc
            doc = self._inner.thaw(sandbox_id, admitted=True)
            self._clear_mark(sandbox_id)
            return doc

    def delete(self, sandbox_id: str) -> None:
        """DELETE is idempotent (204). The record only goes when the container is gone.

        The container is killed first: once docker says it stopped, the
        record is "stopped_deleting" and out of quota (AB#863). When the
        removal fails, the record stays: GET answers 409 sandbox_deleting (not
        404), and a room whose kill failed is still counted. The next sweep
        retries it. Never drop the API record via the in-memory
        provider alone when a labeled container may still be running.
        """
        guest = self._guests.get(sandbox_id)
        with self._inner._lock:  # noqa: SLF001
            self._ended_rooms.pop(sandbox_id, None)
        if guest is not None:
            for process_id in list(guest.guest_processes):
                try:
                    self.stop_process(sandbox_id, process_id)
                except SandboxOpError:
                    pass
        if self._retire(sandbox_id, "deleted"):
            self._remove_queued([sandbox_id])
            return
        # Already deleting, or no record: still try once for a labeled orphan
        # (API restart / guest-map desync left the container behind).
        with self._doomed_lock:
            queued = sandbox_id in self._doomed
        if queued:
            self._remove_queued([sandbox_id])
            return
        cid = self._find_labeled_container(sandbox_id)
        if cid is not None:
            with self._doomed_lock:
                self._doomed.setdefault(sandbox_id, cid)
            self._remove_queued([sandbox_id])

    def bulk_delete(self, labels: Iterable[str]) -> int:
        # Must use this.delete so containers are removed (inner.bulk_delete would leak).
        want = _parse_label_filters(labels)
        if not want:
            raise SandboxContractError("invalid_label", "bulk delete requires at least one label filter")
        caller = self._inner._caller_key()  # noqa: SLF001
        with self._inner._lock:  # noqa: SLF001
            targets = [
                sid
                for sid, s in self._inner._sandboxes.items()  # noqa: SLF001
                if s.state not in _LEAVING
                and all(s.labels.get(k) == v for k, v in want.items())
                and (caller is None or s.api_key is None or s.api_key == caller)
            ]
        retired = [sid for sid in targets if self._retire(sid, "deleted")]
        self._remove_queued(retired)
        return len(targets)

    # ------------------------------------------------------------------ GC
    def _find_labeled_container(self, sandbox_id: str) -> str | None:
        """Container id for *sandbox_id* under our owner label, or None.

        Used when the in-memory guest map lost the entry but docker still has
        the room (restart / desync). A list failure returns None so delete
        stays idempotent; the next reconcile retries.
        """
        try:
            labeled = self._client.list_labeled(self._owner)
        except SandboxOpError:
            return None
        for cid, sid in labeled:
            if sid == sandbox_id:
                return cid
        return None

    def _retire(self, sandbox_id: str, reason: str) -> bool:
        """Move a sandbox to "deleting" and queue its container for removal.

        Return False when another caller already retired it. A record with no
        guest-map entry still hunts a labeled container before the record is
        dropped — never finish_delete while docker may still hold the room.
        *reason* is the room's end reason (AB#864).
        """
        if not self._inner.begin_delete(sandbox_id, reason):
            return False
        # A room on its way out keeps no secrets, even while its container lingers.
        self._drop_secrets_dir(sandbox_id)
        # Nor its report socket: a lingering container must not reach the chip (AB#1001).
        self._drop_attest_dir(sandbox_id)
        guest = self._guests.pop(sandbox_id, None)
        if guest is None:
            cid = self._find_labeled_container(sandbox_id)
            if cid is None:
                self._finish_delete(sandbox_id)
                return True
            with self._doomed_lock:
                self._doomed[sandbox_id] = cid
            return True
        if self._egress is not None and guest.attached:
            # Deny the leaving guest at once, so its address carries no policy
            # to the next guest that gets it.
            self._egress.forget(guest.container_id)
        with self._doomed_lock:
            self._doomed[sandbox_id] = guest.container_id
            self._doomed_nets[sandbox_id] = guest.network
            if guest.workspace is not None:
                self._doomed_ws[sandbox_id] = guest.workspace
        return True

    def _confirm_removed(self, sandbox_id: str) -> None:
        with self._doomed_lock:
            self._doomed.pop(sandbox_id, None)
            self._doomed_attempts.pop(sandbox_id, None)
            self._doomed_runsc.pop(sandbox_id, None)
            self._doomed_alerted.discard(sandbox_id)
            network = self._doomed_nets.pop(sandbox_id, None)
            workspace = self._doomed_ws.pop(sandbox_id, None)
        if self._net_pool is not None:
            self._net_pool.release(network)
        if workspace is not None:
            self._release_workspace(sandbox_id, workspace)
        self._finish_delete(sandbox_id)

    def _release_workspace(self, sandbox_id: str, workspace: tuple[str, str, str, bool]) -> None:
        """The room container is gone: free the workspace, then version it if asked.

        A room delete never deletes the workspace. The version runs after the
        container is gone, so no room writes during the copy.
        """
        owner, name, _path, version_on_delete = workspace
        if self._workspaces is None:
            return
        self._workspaces.unmount(owner, name, sandbox_id)
        if not version_on_delete:
            return
        try:
            self._workspaces.version(owner, name, reason="room_delete")
        except SandboxOpError as exc:
            # The code only: a message could name files of the workspace.
            print(f"cathedral-sandbox workspace: version on delete of {sandbox_id} failed: {exc.code}",
                  file=sys.stderr, flush=True)

    def _remove_queued(self, sandbox_ids: list[str]) -> None:
        """Try once, in parallel, to remove the queued containers of *sandbox_ids*.

        Failures stay queued for the next sweep.
        """
        with self._doomed_lock:
            batch = [(sid, self._doomed[sid]) for sid in sandbox_ids if sid in self._doomed]

        def done(index: int, gone: bool) -> None:
            if gone:
                self._confirm_removed(batch[index][0])

        self._remove_many([cid for _, cid in batch], on_done=done, sandbox_ids=[sid for sid, _ in batch])

    def mark_expired(self) -> int:
        """Move every collectable sandbox to "deleting". Fast; runs no docker command."""
        marked = 0
        for sid, reason in self._inner.collectable_reasons().items():
            if self._retire(sid, reason):
                marked += 1
        return marked

    def _kill_then_remove(self, sandbox_id: str, container_ref: str) -> bool:
        """Kill a leaving room's container, then remove it. True when it is gone.

        After a confirmed kill the record moves to "stopped_deleting" and
        leaves quota (AB#863); it is dropped only when docker rm confirms. A
        failed kill keeps it "deleting" and counted; the next drain retries,
        and once the room is old enough, kills its runsc sandbox (AB#1162).
        """
        if self._inner.state_of(sandbox_id) == "deleting":
            if self._client.kill_confirmed(container_ref, timeout=self._kill_timeout) or self._force_kill(
                sandbox_id, container_ref
            ):
                self._inner.mark_stopped(sandbox_id)
        return self._client.remove_confirmed(container_ref, timeout=self._rm_timeout)

    def _force_kill(self, sandbox_id: str, container_ref: str) -> bool:
        """Kill a leaving room's runsc sandbox from the guest when docker kill did not confirm (AB#1162).

        Only once the room has been deleting for CATHEDRAL_SANDBOX_FORCE_KILL_AFTER: a DELETE
        never waits on it, and a docker that is only slow gets a drain of its own first. True
        when the room's runsc processes were found and are gone, so its CPU and memory are
        free as after a confirmed docker kill. One try per drain, bounded by
        CATHEDRAL_SANDBOX_FORCE_KILL_TIMEOUT; a miss stays "deleting" and counted.

        The runsc processes found are kept per room, so a sentry that ended only after the
        wait ran out is proven gone on a later drain ("gone"), and a mark_stopped refused by
        its cap is tried again then. A room whose processes were never seen stays counted.
        """
        age = self._inner.deleting_seconds(sandbox_id)
        if age is None or age < self._force_kill_after:
            return False
        with self._doomed_lock:
            seen = dict(self._doomed_runsc.get(sandbox_id, {}))
        outcome = kill_runsc_room(
            container_ref,
            timeout=self._force_kill_timeout,
            proc=self._proc_root,
            kill=self._kill_process,
            seen=seen,
        )
        with self._doomed_lock:
            if seen and sandbox_id in self._doomed:
                self._doomed_runsc.setdefault(sandbox_id, {}).update(seen)
        print(
            f"cathedral-sandbox gc: docker kill of {sandbox_id} not confirmed {age:.0f} s after its delete; "
            f"forced kill of its runsc sandbox: {outcome}",
            file=sys.stderr,
            flush=True,
        )
        return outcome in ("killed", "gone")

    def _alert_if_stuck(self, sandbox_id: str) -> None:
        """One ALERT line per room still "deleting" (counted, holding a slot) past DELETING_STUCK_AFTER.

        /v1/quota counts the same rooms (deleting_stuck_sandboxes); this line names the room in the
        hotel log. A stopped_deleting room holds no slot and is not reported.
        """
        age = self._inner.deleting_seconds(sandbox_id)
        if age is None or age <= DELETING_STUCK_AFTER.total_seconds():
            return
        with self._doomed_lock:
            if sandbox_id in self._doomed_alerted or sandbox_id not in self._doomed:
                return
            self._doomed_alerted.add(sandbox_id)
            seen = bool(self._doomed_runsc.get(sandbox_id))
        print(
            f"cathedral-sandbox gc: ALERT room {sandbox_id} still deleting {age:.0f} s after its delete; "
            f"its slot stays held until its kill is proven (runsc processes {'seen' if seen else 'never seen'}); "
            f"a guest restart is the last resort",
            file=sys.stderr,
            flush=True,
        )

    def _remove_many(self, refs: list[str], *, on_done=None, sandbox_ids: list[str] | None = None) -> list[bool]:
        """Remove containers with bounded parallelism. Return one result per ref.

        *on_done(index, gone)* runs as soon as each removal ends, not after the
        whole list. So each sandbox leaves "deleting" and quota when its own
        container is confirmed gone. With *sandbox_ids* (one per ref) each
        container is killed first, so its room leaves quota at the kill.
        """
        if not refs:
            return []
        results = [False] * len(refs)
        workers = min(self._gc_parallelism, len(refs))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="cathedral-gc") as pool:
            if sandbox_ids is None:
                futures = {
                    pool.submit(self._client.remove_confirmed, ref, timeout=self._rm_timeout): i
                    for i, ref in enumerate(refs)
                }
            else:
                futures = {
                    pool.submit(self._kill_then_remove, sandbox_ids[i], ref): i
                    for i, ref in enumerate(refs)
                }
            for future in as_completed(futures):
                index = futures[future]
                try:
                    results[index] = bool(future.result())
                except Exception:  # noqa: BLE001 - a failed removal stays queued for retry
                    results[index] = False
                if on_done is not None:
                    on_done(index, results[index])
        return results

    def _drain_locked(self) -> int:
        """Try once to remove each queued container. Caller holds _drain_lock."""
        attempted: set[str] = set()
        confirmed = 0
        while True:
            with self._doomed_lock:
                batch = [(sid, cid) for sid, cid in self._doomed.items() if sid not in attempted]
            if not batch:
                return confirmed
            attempted.update(sid for sid, _ in batch)

            def done(index: int, gone: bool, batch=batch) -> None:
                nonlocal confirmed
                sid, cid = batch[index]
                if gone:
                    self._confirm_removed(sid)
                    confirmed += 1
                else:
                    with self._doomed_lock:
                        attempts = self._doomed_attempts.get(sid, 0) + 1
                        self._doomed_attempts[sid] = attempts
                    print(
                        f"cathedral-sandbox gc: container {cid[:12]} of {sid} not removed "
                        f"(attempt {attempts}); will retry",
                        file=sys.stderr,
                        flush=True,
                    )
                    self._alert_if_stuck(sid)

            self._remove_many([cid for _, cid in batch], on_done=done, sandbox_ids=[sid for sid, _ in batch])

    def _reconcile_locked(self) -> int:
        """Remove containers with our owner label that have no sandbox record.

        Caller holds _drain_lock. A record is created before its container, so
        a container whose sandbox id has no record is an orphan.
        """
        read_at = time.monotonic()
        live = self._live_rooms()
        try:
            labeled = self._client.list_labeled_states(self._owner)
        except SandboxOpError as exc:
            print(f"cathedral-sandbox gc: reconcile skipped: {exc}", file=sys.stderr, flush=True)
            return 0
        with self._doomed_lock:
            queued = set(self._doomed)
        orphans = [
            cid
            for cid, _state, sid in labeled
            if sid not in queued and not (sid and self._inner.has_record(sid))
        ]
        with self._liveness_lock:
            self._note_container_states(labeled, queued, live=live)
            self._liveness_at = read_at
        removed = sum(1 for gone in self._remove_many(orphans) if gone)
        self._sweep_secrets_dirs()
        self._sweep_attest_dirs()
        self._reconcile_snapshot_images()
        if self._net_pool is not None:
            # Drift guard: count ports from what this API holds now.
            with self._doomed_lock:
                held = [g.network for g in list(self._guests.values())]
                held += list(self._doomed_nets.values()) + list(self._net_pending.values())
            self._net_pool.recount(held)
        return removed

    def _note_container_states(
        self, labeled: list[tuple[str, str, str]], queued: set[str], *, live: Mapping[str, str] | None = None
    ) -> None:
        """Keep each room's docker State from the reconcile or liveness list (AB#864, AB#920).

        A room whose container stopped gets one inspect, once, for OOM vs exit
        (the same reading as an exec that saw the room die). No events stream.
        *live* is room id -> container id of the rooms that were running or
        frozen before the list was read: of those, one whose container is
        exited, dead or not listed at all has ended (GET, wait and list say
        failed). A room created while the list was read is not in *live*, so it
        is never taken for gone.
        """
        live = live or {}
        states: dict[str, str] = {}
        ends: dict[str, str] = {}
        listed: set[str] = set()
        for cid, state, sid in labeled:
            listed.add(cid)
            if not sid or sid in queued or not self._inner.has_record(sid):
                continue
            states[sid] = state
            if state not in ("exited", "dead"):
                continue
            reason = self._container_ends.get(sid)
            if reason is None:
                death = self._client.container_death(cid)
                if death is None:
                    if live.get(sid) == cid:
                        self._note_ended(sid, None)  # it has ended; only the reason is unread, asked again next time
                    continue
                reason = "oom_killed" if death[0] or death[1] == 137 else "container_exited"
            ends[sid] = reason
            if live.get(sid) == cid:
                self._note_ended(sid, reason)
        for sid, cid in live.items():
            if cid in listed or sid in queued or self._ended_rooms.get(sid) is not None:
                continue  # an ended room keeps its first known reason (oom_killed is not overwritten)
            guest = self._guests.get(sid)
            if guest is not None and guest.container_id == cid and self._inner.state_of(sid) in ("running", "frozen"):
                ends[sid] = "container_exited"  # removed behind our back: it cannot run again
                self._note_ended(sid, "container_exited")
        with self._inner._lock:  # noqa: SLF001
            for sid in [s for s in self._ended_rooms if not self._inner.has_record(s)]:
                del self._ended_rooms[sid]
        self._container_states = states
        self._container_ends = ends

    def _live_rooms(self) -> dict[str, str]:
        """Room id -> container id of every room whose record is running or frozen."""
        out: dict[str, str] = {}
        for sid, guest in list(self._guests.items()):
            if guest.container_id and self._inner.state_of(sid) in ("running", "frozen"):
                out[sid] = guest.container_id
        return out

    def _liveness_fresh(self) -> bool:
        at = self._liveness_at
        return at is not None and time.monotonic() - at < self._liveness_max_age

    def _refresh_liveness(self) -> None:
        """Read every room's engine state in one docker ps, at most once per
        CATHEDRAL_SANDBOX_LIVENESS_SECONDS (AB#920). A caller that finds a read
        in flight answers from the last known states. An unreadable engine keeps the last known
        states and is asked again only after the same window."""
        if self._liveness_fresh():
            return
        # A read already in flight: answer from the last known states instead of queueing behind a
        # slow engine (GET, wait and the broker's 10 s sync list must not block on docker ps).
        if not self._liveness_lock.acquire(blocking=False):
            return
        try:
            if self._liveness_fresh():
                return
            live = self._live_rooms()
            try:
                labeled = self._client.list_labeled_states(self._owner, timeout=LIVENESS_PS_TIMEOUT_SECONDS)
            except SandboxOpError as exc:
                print(f"cathedral-sandbox: liveness read skipped: {exc}", file=sys.stderr, flush=True)
                self._liveness_at = time.monotonic()  # back off a full window after a slow or failed read
                return
            with self._doomed_lock:
                queued = set(self._doomed)
            self._note_container_states(labeled, queued, live=live)
            self._liveness_at = time.monotonic()  # when the read finished: a slow read is not re-run at once
        finally:
            self._liveness_lock.release()

    def heartbeat(self, sandbox_id: str, ttl_seconds: int | None) -> dict[str, Any]:
        """Extend a room's lifetime; a pool room whose container ended is refused (spec 2a, AB#894).

        A claim's one upstream call is this one (room_receipts.py handle_claim). Until a list shows
        the end, the broker may still hand such a room out: 409 room_ended makes the front sign a
        failed claim, and the broker deletes the room and tries the next hotel. Liveness is at most
        a few seconds old. Rooms without the pool label are extended as before."""
        with self._inner._lock:  # noqa: SLF001
            record = self._inner._sandboxes.get(sandbox_id)  # noqa: SLF001
            pool = record is not None and POOL_LABEL in (record.labels or {})
        if pool:
            self._refresh_liveness()
            ended, reason = self._ended_reason(sandbox_id)
            if ended:
                raise SandboxOpError(
                    "room_ended", 409,
                    f"sandbox {sandbox_id}'s container ended ({reason or 'container_exited'}); it cannot be claimed",
                )
        return self._inner.heartbeat(sandbox_id, ttl_seconds)

    def _ended_reason(self, sandbox_id: str) -> tuple[bool, str | None]:
        with self._inner._lock:  # noqa: SLF001
            if sandbox_id not in self._ended_rooms:
                return False, None
            return True, self._ended_rooms[sandbox_id]

    def _with_liveness(self, doc: dict[str, Any]) -> dict[str, Any]:
        """*doc* with its docker State; a running or frozen room whose container ended says failed and why."""
        doc = self._with_container(doc)
        sid = doc.get("id") if isinstance(doc, dict) else None
        if not sid or doc.get("state") not in ("running", "frozen", "failed"):
            return doc
        ended, reason = self._ended_reason(sid)
        if not ended:
            return doc
        return {**doc, "state": "failed", "end_reason": reason or doc.get("end_reason") or "container_exited"}

    def _with_container(self, doc: dict[str, Any]) -> dict[str, Any]:
        """A room's docker State, and why its container ended when it is not running."""
        sid = doc.get("id") if isinstance(doc, dict) else None
        state = self._container_states.get(sid) if sid else None
        if state is None:
            return doc
        doc = {**doc, "container_state": state}
        reason = self._container_ends.get(sid)
        if reason is not None:
            doc["end_reason"] = reason
        return doc

    def list(self, *, labels: Iterable[str], state: str | None) -> list[dict[str, Any]]:
        self._refresh_liveness()
        # No record is "failed" in the inner provider: an ended room is running or frozen there.
        inner_state = None if state == "failed" else state
        docs = [self._with_liveness(d) for d in self._inner.list(labels=labels, state=inner_state)]
        return [d for d in docs if d.get("state") == state] if state else docs

    def room_networks(self) -> dict[str, Any] | None:
        """Port use per room network, or None when the pool is off."""
        return None if self._net_pool is None else self._net_pool.document()

    def quota(self) -> dict[str, Any]:
        doc = self._inner.quota()
        if self._net_pool is not None:
            doc["room_networks"] = self._net_pool.document()
        cache = getattr(self, "_image_cache", None)
        if cache is not None:
            doc["image_cache"] = cache.document()
        return doc

    def sweep(self) -> int:
        """GC expired guests. Return the number of sandboxes collected by this call.

        1. Mark expired records "deleting" (hidden from the API, still in quota).
        2. Remove queued containers in parallel batches. Drop each record only
           after its container is confirmed gone. Failures stay queued.
        3. At most every CATHEDRAL_SANDBOX_RECONCILE_SECONDS, remove labeled
           containers that have no record.
        Only one call runs steps 2 and 3 at a time. A concurrent call returns
        after step 1.
        """
        marked = self.mark_expired()
        if self._drain_lock.acquire(blocking=False):
            try:
                self._drain_locked()
                now = time.monotonic()
                if self._last_reconcile is None or now - self._last_reconcile >= self._reconcile_interval:
                    self._last_reconcile = now
                    self._reconcile_locked()
            finally:
                self._drain_lock.release()
        # Drops expired log tombstones only. A record that became collectable
        # during the drain goes through the two-phase delete on the next
        # sweep; collecting it here left its container and policy behind.
        self._inner.sweep_tombstones()
        self._gc_snapshot_images()
        self._reconcile_pending_rooms()
        self._retry_image_removals()
        return marked

    def _gc_snapshot_images(self) -> None:
        """Remove the committed image of a snapshot whose record expired, prune expired
        unloaded index entries, retry any deferred index flush, and sweep orphan tars."""
        with self._inner._lock:  # noqa: SLF001
            self._inner._sweep_snapshots_locked()  # noqa: SLF001
            live = set(self._inner._snapshots)  # noqa: SLF001
            # Chosen under the same hold as `live`: a snapshot published a moment later is not in the list.
            doomed = [(sid, image) for sid, image in self._snapshot_images.items() if sid not in live]
            for sid, _ in doomed:
                self._doom_image_locked(sid)
        for sid, image in doomed:
            self._remove_snapshot_image(image)  # a failure stays in _pending_image_rm
            with self._inner._lock:  # noqa: SLF001
                if sid not in self._inner._snapshots:  # noqa: SLF001
                    self._snapshot_images.pop(sid, None)
                    self._snapshot_meta.pop(sid, None)
                    self._snapshot_base_meta.pop(sid, None)
                    self._snapshot_owners.pop(sid, None)
                    self._snapshot_offload.pop(sid, None)
                    if self._snapshot_store is not None:
                        try:
                            self._snapshot_store.delete(sid)
                        except OSError as exc:
                            print(
                                f"ALERT cathedral-sandbox: GC snapshot store delete failed for {sid} "
                                f"({exc.__class__.__name__}: {exc}); continuing sweep",
                                file=sys.stderr,
                                flush=True,
                            )
        if self._snapshot_store is not None and not self._snapshot_store.corrupt:
            with self._inner._lock:  # noqa: SLF001
                active_ids = set(self._inner._snapshots) | set(self._snapshot_images)  # noqa: SLF001
            expired_unloaded = self._snapshot_store.expired_entries(
                exclude_ids=active_ids,
                now=datetime.now(timezone.utc),
            )
            for sid, entry in expired_unloaded:
                try:
                    self._snapshot_store.delete(sid)
                except OSError as exc:
                    print(
                        f"ALERT cathedral-sandbox: GC failed to prune expired unloaded snapshot {sid} "
                        f"({exc.__class__.__name__}: {exc}); continuing sweep",
                        file=sys.stderr,
                        flush=True,
                    )
                image_name = entry.get("image_name")
                if isinstance(image_name, str) and image_name == f"cathedral-snap-{sid}:latest":
                    self._remove_snapshot_image(image_name)
            try:
                self._snapshot_store.flush_if_dirty()
            except OSError as exc:
                print(
                    f"ALERT cathedral-sandbox: GC snapshot index flush failed ({exc.__class__.__name__}: {exc})",
                    file=sys.stderr,
                    flush=True,
                )
            self._sweep_orphan_tars(startup=False)

    def _persist_snapshot_entry_locked(self, snap_id: str) -> None:
        """Write a committed snapshot's non-secret metadata to the scratch index."""
        if self._snapshot_store is None:
            return
        api_key = self._inner._snapshot_owner.get(snap_id)  # noqa: SLF001
        if not isinstance(api_key, str) or not api_key:
            return
        pair = self._inner._snapshots.get(snap_id)  # noqa: SLF001
        cap = self._inner._snapshot_capture.get(snap_id)  # noqa: SLF001
        meta = self._snapshot_meta.get(snap_id)
        image_name = self._snapshot_images.get(snap_id)
        snap_owner = self._snapshot_owners.get(snap_id)
        if pair is None or cap is None or meta is None or not image_name or not snap_owner:
            return
        _, rec = pair
        committed_image_id = meta.get("committed_image_id")
        if not is_valid_committed_image_id(committed_image_id):
            return
        created_at = rec.created_at or datetime.now(timezone.utc)
        entry: dict[str, Any] = {
            "snapshot_id": snap_id,
            "name": rec.name,
            "labels": dict(rec.labels or {}),
            "created_at": created_at.isoformat(),
            "ttl_seconds": rec.ttl_seconds,
            "source_sandbox_id": str(cap.get("source_sandbox_id") or ""),
            "api_key_sha256": api_key_sha256(api_key),
            "owner_id": snap_owner,
            "image_name": image_name,
            "committed_image_id": committed_image_id,
            "work_archive_relpath": safe_tar_relpath(snap_id),
            "work_archive_sha256": meta.get("work_archive_sha256"),
            "work_archive_bytes": meta.get("work_archive_bytes", 0),
            "layer_size_bytes": meta.get("layer_size_bytes", 0),
            "image_size_bytes": meta.get("image_size_bytes", 0),
            "size_bytes": meta.get("size_bytes", rec.size_bytes),
            "disk_cap_bytes": cap.get("disk_cap_bytes", rec.size_bytes),
        }
        base_info = self._snapshot_base_meta.get(snap_id)
        if base_info is not None and base_info[0] and base_info[1] > 0:
            entry["base_image_key"] = base_info[0]
            entry["base_image_bytes"] = base_info[1]
        offload = self._snapshot_offload.get(snap_id)
        if offload:
            entry["offload"] = offload
        self._snapshot_store.put(snap_id, entry)

    def _load_persisted_snapshots(self) -> None:
        """Reload committed snapshots from scratch index at startup (Spec 070 v2 Section 1.3)."""
        if self._snapshot_store is None:
            return
        entries = self._snapshot_store.load()
        if self._snapshot_store.corrupt:
            return
        listed = self._client.run(
            [
                "docker",
                "images",
                "--filter",
                "reference=cathedral-snap-*",
                "--no-trunc",
                "--format",
                "{{.Repository}}:{{.Tag}} {{.ID}}",
            ],
            timeout=60.0,
        )
        if listed.returncode != 0:
            print(
                f"cathedral-sandbox: could not list snapshot images on startup (rc={listed.returncode}); "
                "leaving persisted snapshot index untouched",
                file=sys.stderr,
                flush=True,
            )
            return
        local_images: dict[str, str] = {}
        for line in (listed.stdout or "").splitlines():
            parts = line.split()
            if len(parts) >= 2:
                local_images[parts[0]] = parts[1].strip().lower()

        now = datetime.now(timezone.utc)
        kept: dict[str, dict[str, Any]] = {}
        dirty = False
        for snap_id, entry in entries.items():
            if not is_valid_snapshot_id(snap_id) or not isinstance(entry, dict):
                dirty = True
                continue
            committed_image_id = entry.get("committed_image_id")
            image_name = entry.get("image_name")
            if not is_valid_committed_image_id(committed_image_id) or image_name != f"cathedral-snap-{snap_id}:latest":
                dirty = True
                continue

            key_digest = entry.get("api_key_sha256")
            snap_owner = entry.get("owner_id")
            if not is_valid_sha256_hex(key_digest) or not isinstance(snap_owner, str) or not snap_owner.startswith(f"{key_digest[:16]}:"):
                print(
                    f"ALERT cathedral-sandbox: refusing to restore snapshot {snap_id} with invalid owner metadata",
                    file=sys.stderr,
                    flush=True,
                )
                dirty = True
                continue

            try:
                created_at = datetime.fromisoformat(str(entry["created_at"]))
                if created_at.tzinfo is None:
                    created_at = created_at.replace(tzinfo=timezone.utc)
                ttl_seconds = int(entry["ttl_seconds"])
                if ttl_seconds < 1:
                    raise ValueError("ttl_seconds must be >= 1")
            except (KeyError, TypeError, ValueError):
                dirty = True
                continue

            tar_path = resolve_safe_tar_path(self._snapshot_store.root, entry.get("work_archive_relpath"))
            if now >= created_at + timedelta(seconds=ttl_seconds):
                if tar_path is not None and stat_regular_nofollow(tar_path) is not None:
                    try:
                        tar_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                if image_name in local_images:
                    self._remove_snapshot_image(image_name)
                dirty = True
                continue

            api_key = self._inner.resolve_api_key_by_sha256(key_digest)
            if api_key is None:
                # Fail closed (Finding 4): never restore with api_key=None or owner=None.
                # Non-expired unmatched-key entries stay unloaded until TTL expires.
                print(
                    f"ALERT cathedral-sandbox: snapshot {snap_id} api_key_sha256 matches no configured key; leaving unloaded",
                    file=sys.stderr,
                    flush=True,
                )
                kept[snap_id] = entry
                continue

            if tar_path is None:
                print(
                    f"ALERT cathedral-sandbox: snapshot {snap_id} has unsafe work_archive_relpath; dropping entry",
                    file=sys.stderr,
                    flush=True,
                )
                dirty = True
                continue

            st = stat_regular_nofollow(tar_path)
            work_sha = entry.get("work_archive_sha256")
            work_bytes = entry.get("work_archive_bytes")
            if (
                st is None
                or not is_valid_sha256_hex(work_sha)
                or not isinstance(work_bytes, int)
                or isinstance(work_bytes, bool)
                or st.st_size != work_bytes
            ):
                if st is not None:
                    tar_path.unlink(missing_ok=True)
                dirty = True
                continue

            if local_images.get(image_name) != committed_image_id:
                tar_path.unlink(missing_ok=True)
                dirty = True
                continue

            if not self._image_owners.owns(committed_image_id, snap_owner):
                self._image_owners.grant(committed_image_id, snap_owner, provenance="snapshot", ref=image_name)

            size_bytes = int(entry.get("size_bytes", work_bytes))
            layer_size_bytes = int(entry.get("layer_size_bytes", max(0, size_bytes - work_bytes)))
            image_size_bytes = int(entry.get("image_size_bytes", 0))
            disk_cap_bytes = int(entry.get("disk_cap_bytes", size_bytes))
            source_sandbox_id = str(entry.get("source_sandbox_id") or "")
            name = entry.get("name") if isinstance(entry.get("name"), str) and entry.get("name") else None
            labels_raw = entry.get("labels")
            labels = {str(k): str(v) for k, v in labels_raw.items()} if isinstance(labels_raw, Mapping) else {}
            record = SnapshotRecord(
                snapshot_id=snap_id,
                size_bytes=size_bytes,
                ttl_seconds=ttl_seconds,
                created_at=created_at,
                name=name,
                labels=labels,
            )
            base_image_key = entry.get("base_image_key") if isinstance(entry.get("base_image_key"), str) and entry.get("base_image_key") else f"snap:{snap_id}"
            raw_base_bytes = entry.get("base_image_bytes")
            base_image_bytes = (
                int(raw_base_bytes)
                if isinstance(raw_base_bytes, int) and not isinstance(raw_base_bytes, bool) and raw_base_bytes > 0
                else max(0, image_size_bytes - layer_size_bytes)
            )
            meta = {
                "size_bytes": size_bytes,
                "layer_size_bytes": layer_size_bytes,
                "image_size_bytes": image_size_bytes,
                "work_archive_bytes": work_bytes,
                "image": image_name,
                "committed_image_id": committed_image_id,
                "work_archive_sha256": work_sha,
            }
            result = {
                "snapshot_id": snap_id,
                "size_bytes": size_bytes,
                "work_archive_bytes": work_bytes,
                "work_archive_sha256": work_sha,
                "source_sandbox_id": source_sandbox_id,
                **({"name": name} if name else {}),
                "layer_size_bytes": layer_size_bytes,
                "image_size_bytes": image_size_bytes,
                "image": image_name,
                "committed_image_id": committed_image_id,
            }
            self._inner.restore_snapshot_record(
                snapshot_id=snap_id,
                tar_path=tar_path,
                record=record,
                api_key=api_key,
                source_sandbox_id=source_sandbox_id,
                result=result,
                disk_cap_bytes=disk_cap_bytes,
                base_image_key=base_image_key if base_image_bytes > 0 else None,
                base_image_bytes=base_image_bytes,
            )
            with self._inner._lock:  # noqa: SLF001
                self._snapshot_images[snap_id] = image_name
                self._snapshot_owners[snap_id] = snap_owner
                self._snapshot_meta[snap_id] = meta
                if base_image_bytes > 0:
                    self._snapshot_base_meta[snap_id] = (base_image_key, base_image_bytes)
                offload = entry.get("offload")
                if isinstance(offload, dict) and offload:
                    self._snapshot_offload[snap_id] = dict(offload)
            kept[snap_id] = entry

        if dirty:
            try:
                self._snapshot_store.replace_all(kept)
            except OSError as exc:
                print(
                    f"ALERT cathedral-sandbox: startup snapshot index prune failed ({exc.__class__.__name__}: {exc})",
                    file=sys.stderr,
                    flush=True,
                )

        referenced_tars = {
            Path(e["work_archive_relpath"]).name
            for e in kept.values()
            if isinstance(e.get("work_archive_relpath"), str)
        }
        self._sweep_orphan_tars(startup=True, referenced=referenced_tars)
        try:
            self._snapshot_store.flush_if_dirty()
        except OSError:
            pass

    def _sweep_orphan_tars(self, *, startup: bool = False, referenced: set[str] | None = None) -> int:
        """Remove unindexed ``.tar.gz`` files and leftover ``.tmp`` files in ``tars_dir``.

        At startup, no capture from a prior process can still be writing, so any leftover
        ``.tmp`` or unindexed ``.tar.gz`` is swept immediately regardless of age. On periodic
        ticks, active in-process captures/imports (tracked under ``_inner._lock``) and indexed
        tars are read *after* listing ``tars_dir`` so an in-flight capture's temp or final tar
        is never removed. Symlinks and non-regular files are refused via ``O_NOFOLLOW``.
        """
        if self._snapshot_store is None or self._snapshot_store.corrupt:
            return 0
        tars_dir = self._snapshot_store.tars_dir
        try:
            if self._snapshot_store.root.is_symlink() or tars_dir.is_symlink():
                return 0
            candidates = list(tars_dir.iterdir())
        except OSError:
            return 0

        # Read known/active filenames *after* listing tars_dir so a capture that started
        # or finished during iterdir() is always present in `known`.
        known: set[str] = (
            set(referenced) if referenced is not None else self._snapshot_store.referenced_tar_names()
        )
        if not startup:
            known |= self._inner.active_snapshot_tar_names()

        removed = 0
        for candidate in candidates:
            name = candidate.name
            if not (name.endswith(".tar.gz") or name.endswith(".tmp")):
                continue
            if name in known:
                continue
            st = stat_regular_nofollow(candidate)
            if st is None:
                continue
            try:
                candidate.unlink(missing_ok=True)
                removed += 1
            except OSError:
                continue
        return removed

    def _reconcile_snapshot_images(self) -> None:
        """Remove cathedral-snap-* images no snapshot record names (left by a restart).

        An image of a capture in flight is not left over: it is committed, not yet recorded.
        When the persisted snapshot index is corrupt or has an unknown schema version, fail
        safe and skip reconciliation for this process lifetime (Spec 070 v2 Findings 14-15)."""
        if self._snapshot_store is not None and self._snapshot_store.corrupt:
            return
        listed = self._client.run(
            ["docker", "images", "--filter", "reference=cathedral-snap-*", "--format", "{{.Repository}}:{{.Tag}}"],
            timeout=60.0,
        )
        if listed.returncode != 0:
            return
        # Read after the listing, so a capture that finished meanwhile is in `known`.
        with self._inner._lock:  # noqa: SLF001
            known = set(self._snapshot_images.values())
            known |= {f"cathedral-snap-{sid}:latest" for sid in self._inner.capture_snapshot_ids()}
        if self._snapshot_store is not None:
            known |= self._snapshot_store.named_images()
        for image in listed.stdout.split():
            if image not in known:
                self._client.run(["docker", "image", "rm", image], timeout=60.0)

    def pending_removals(self) -> dict[str, str]:
        """Sandbox id -> container id for containers not yet confirmed gone."""
        with self._doomed_lock:
            return dict(self._doomed)

    def status(self) -> StatusReport:
        report = self._inner.status()
        return StatusReport(
            status=report.status,
            create_latency_p50_ms=report.create_latency_p50_ms,
            error_rate=report.error_rate,
            region=report.region,
            runtime="kata" if self._use_kata else "docker",
            kernel_isolation=self._use_kata or runtime_has_kernel_isolation(self._oci_runtime),
            dind=self.capabilities_dind,
            disk_enforced=True,
            network_allowlist_enforced=self._egress is not None,
        )

    def prefetch(self, request: PrefetchRequest, *, owner: str | None = None) -> str:
        pulled: list[dict[str, Any]] = []
        # Prefetch grants only the calling guest (or the empty-guest scope).
        effective_owner = owner if owner is not None else owner_id(None, None)
        for image in request.images:
            # Prefetch is the explicit refresh path: it always pulls, then grants.
            # _authorize_image refreshes; a single inspect fills the operation result.
            self._authorize_image(image, effective_owner, registry_auth=request.registry_auth)
            inspected = self._client.image_inspect(image)
            entry = {
                "ref": image,
                "cached": True,
                "size_bytes": int(inspected.get("Size") or 0),
                "digest": self._pulled_digest(image, inspected),
            }
            self._inner._images[image] = entry  # noqa: SLF001
            pulled.append(dict(entry))
        op_id = self._inner.prefetch(PrefetchRequest(images=request.images))
        with self._inner._lock:  # noqa: SLF001
            self._inner._operations[op_id]["result"]["images"] = pulled  # noqa: SLF001
        return op_id

    def image_status(self, ref: str) -> dict[str, Any]:
        entry = self._inner.image_status(ref)
        if entry.get("cached") and "ref" not in entry:
            entry = {"ref": ref, **entry}
        if not entry.get("cached") and self._client.image_exists(ref):
            inspected = self._client.image_inspect(ref)
            entry = {
                "ref": ref,
                "cached": True,
                "size_bytes": int(inspected.get("Size") or 0),
                "digest": (inspected.get("RepoDigests") or [None])[0],
            }
            self._inner._images[ref] = entry  # noqa: SLF001
        return entry

    def list_images(self, owner: str) -> list[dict[str, Any]]:
        """The images *owner* pulled or was granted that Docker still holds (AB#860).

        One entry per image id. Size and digest come from Docker; a grant
        whose image is gone, or whose name now points at another image, is
        not listed. last_used_at comes from the image GC state when readable.
        """
        last_used = _gc_last_used()
        pins = self._image_pins.pinned_by(owner) if self._image_pins is not None else []
        pinned = {p["ref"] for p in pins} | {p.get("image_id") for p in pins}
        out: dict[str, dict[str, Any]] = {}
        for nid, refs in self._image_owners.owned_refs(owner).items():
            for ref in refs:
                inspected = self._client.image_inspect(ref)
                if normalize_image_id(str(inspected.get("Id") or "")) != nid:
                    continue
                entry = out.get(nid)
                if entry is None:
                    entry = out[nid] = {
                        "ref": ref,
                        "refs": [],
                        "image_id": nid,
                        "digest": (inspected.get("RepoDigests") or [None])[0],
                        "size_bytes": int(inspected.get("Size") or 0),
                        "last_used_at": last_used.get(nid),
                        "pinned": nid in pinned,
                    }
                entry["refs"].append(ref)
                entry["pinned"] = entry["pinned"] or ref in pinned
        return sorted(out.values(), key=lambda e: e["ref"])

    def pin_images(self, refs: tuple[str, ...], owner: str, owner_cap: int | None) -> list[str] | None:
        """Pin the just-prefetched *refs* for *owner*. None: this hotel has no pins."""
        if self._image_pins is None:
            return None
        images = []
        for ref in refs:
            inspected = self._client.image_inspect(ref)
            nid = normalize_image_id(str(inspected.get("Id") or ""))
            if nid is None or not self._image_owners.owns(nid, owner):
                raise SandboxOpError("image_not_owned", 403, "this guest cannot use that image on this hotel")
            images.append({
                "ref": ref,
                "image_id": nid,
                "digest": (inspected.get("RepoDigests") or [None])[0],
                "size_bytes": int(inspected.get("Size") or 0),
            })
        return self._image_pins.pin(owner, images, owner_cap=owner_cap, ceiling=hotel_ceiling_bytes())

    def unpin_image(self, owner: str, ref: str) -> None:
        if self._image_pins is None:
            raise SandboxOpError("pins_unavailable", 501, "this hotel has no image pins")
        if not self._image_pins.unpin(owner, ref):
            raise SandboxOpError("pin_not_found", 404, f"no pin of {ref} for this key")

    def _check_image_removable_locked(self, owner: str, nid: str, ref: str, refs: list[str], names: set[str]) -> None:
        """delete_image's in-memory refusals, with _image_state_lock held (no Docker call here)."""
        if not self._image_owners.owns(nid, owner):
            raise SandboxOpError("image_not_found", 404, f"no image {ref} held by this key on this hotel")
        if self._image_owners.provenance(nid) != "registry":
            raise SandboxOpError(
                "image_not_removable", 409,
                "this image was committed or built on this hotel; delete the snapshot that holds it instead",
            )
        if self._image_owners.held_by_others(nid, owner):
            raise SandboxOpError("image_held_by_other_guest", 409, "another guest on this hotel uses this image")
        if self._image_pins is not None and self._image_pins.pinned_by_others(owner, nid, [ref, *refs]):
            raise SandboxOpError("image_pinned_by_other_guest", 409, "another guest on this hotel pinned this image")
        # *names* are normalized; so are the keys _authorize_image and delete_image store.
        if any(normalize_image_name(name) in names for name in self._authorizing):
            raise SandboxOpError("image_in_use", 409, "a pull or create of this image is in progress on this hotel")
        if names & {normalize_image_name(name) for name in self._deleting}:
            raise SandboxOpError("image_in_use", 409, "this image is being removed on this hotel")

    def _refuse_kept_image(self, nid: str, inspected: Mapping[str, Any]) -> None:
        """409 image_not_removable for an image the image GC keeps (room_image_gc.py): the health probe's
        image, a snapshot image (owner label), an image with no registry digest. Pins are checked apart."""
        probe = os.environ.get("ROOM_PROBE_IMAGE", "").strip() or _PROBE_IMAGE_DEFAULT
        if self._image_id_of(probe) == nid:
            raise SandboxOpError("image_not_removable", 409, "this hotel's health check runs this image; it stays")
        labels = (inspected.get("Config") or {}).get("Labels") or {}
        if _SNAPSHOT_OWNER_LABEL in labels or not inspected.get("RepoDigests"):
            raise SandboxOpError(
                "image_not_removable", 409,
                "this image was committed or built on this hotel; delete the snapshot that holds it instead",
            )

    def delete_image(self, owner: str, ref: str) -> dict[str, Any]:
        """Remove *owner*'s image from this hotel's store, when nobody else needs it.

        404 image_not_found when Docker has no such image or *owner* holds no
        grant on it (one answer, so a guest cannot probe another's images).
        409 when another guest holds or pinned it, a room runs from it, or it
        is a snapshot or build image. Never forced: Docker refuses an image a
        container uses, and that refusal is a 409 too.
        """
        if not ref or ref.startswith("-"):
            raise SandboxOpError("image_not_found", 404, f"no image {ref} held by this key on this hotel")
        # image_inspect answers {} for a missing image, which is 404 below.
        inspected = self._client.image_inspect(ref)
        nid = normalize_image_id(str(inspected.get("Id") or ""))
        if nid is None or not self._image_owners.owns(nid, owner):
            raise SandboxOpError("image_not_found", 404, f"no image {ref} held by this key on this hotel")
        deadline = time.monotonic() + _IMAGE_DELETE_BUDGET_SECONDS
        refs = [*(inspected.get("RepoTags") or []), *(inspected.get("RepoDigests") or [])]
        names = {normalize_image_name(n) for n in (ref, nid, *refs)}
        self._refuse_kept_image(nid, inspected)
        with self._inner._lock:  # noqa: SLF001
            running = [g.image for g in self._guests.values()]
        for image in running:
            if time.monotonic() > deadline:
                raise SandboxOpError("image_remove_failed", 502, "this hotel could not check the image in time; try again")
            if self._image_id_of(image) == nid:
                raise SandboxOpError("image_in_use", 409, "a room on this hotel runs from this image")
        # The Docker calls above ran with no hotel-wide lock. Now the same checks again where a grant cannot
        # slip in: a pull or create of any name of this image that is in flight makes this a 409; one that
        # starts after the mark below waits in _authorize_image until the removal is over.
        with self._image_state_changed:
            self._check_image_removable_locked(owner, nid, ref, refs, names)
            self._deleting |= names
        try:
            # Any container, running or stopped, the hotel record does not know: refuse before a tag goes, so
            # a refusal leaves every name in place.
            used = self._client.run(
                ["docker", "ps", "-a", "--filter", f"ancestor={nid}", "--format", "{{.ID}}"],
                timeout=max(_IMAGE_RM_MIN_SECONDS, deadline - time.monotonic()),
            )
            if used.returncode != 0:
                raise SandboxOpError("image_remove_failed", 502, "this hotel could not remove the image")
            if used.stdout.strip():
                raise SandboxOpError("image_in_use", 409, "a container on this hotel uses this image")
            # Every reference, so the image itself goes (as room_image_gc.py does). No lock held.
            for name in dict.fromkeys([*refs, ref]):
                result = self._client.run(
                    ["docker", "image", "rm", name], timeout=max(_IMAGE_RM_MIN_SECONDS, deadline - time.monotonic())
                )
                if result.returncode != 0 and "No such image" not in (result.stderr or ""):
                    if "conflict" in (result.stderr or "") or "being used" in (result.stderr or ""):
                        raise SandboxOpError("image_in_use", 409, "a room on this hotel runs from this image")
                    raise SandboxOpError("image_remove_failed", 502, "this hotel could not remove the image")
        finally:
            with self._image_state_changed:
                self._deleting -= names
                self._image_state_changed.notify_all()
        if self._image_pins is not None:
            self._image_pins.drop_image(owner, nid, [ref, *refs])
        self._image_owners.drop_owner(nid, owner)
        # "names": every name that went with the image, so the broker forgets each (a delete by id or by one
        # of two tags must not leave the other names in its replay and pin lists).
        return {
            "ref": ref,
            "image_id": nid,
            "names": list(dict.fromkeys([*refs, ref])),
            "removed": True,
            "freed_bytes": int(inspected.get("Size") or 0),
        }

    def terminal_write(self, sandbox_id: str, terminal_id: str, data: str | bytes) -> dict[str, Any]:
        # The inner provider keeps the terminal's buffers; each complete line
        # runs through this provider's exec, in the room's container (B154).
        # A PTY terminal writes raw bytes to its docker exec -it instead.
        return self._inner.terminal_write(sandbox_id, terminal_id, data, executor=self.exec)

    def create_terminal(
        self,
        sandbox_id: str,
        *,
        cols: int | None = None,
        rows: int | None = None,
        mode: str | None = None,
    ) -> dict[str, Any]:
        if mode != "pty":
            return self._inner.create_terminal(sandbox_id, cols=cols, rows=rows, mode=mode)
        guest = self._guests.get(sandbox_id)
        if guest is None:
            # No container (yet, or any more): the inner provider answers
            # with its own state error, or refuses PTY for want of a room.
            return self._inner.create_terminal(sandbox_id, cols=cols, rows=rows, mode=mode)
        # Probe the shell now, not at connect: connect holds the provider
        # lock and the probe is a docker exec.
        argv, overlay = self._terminal_command(guest)

        def spawn(c: int, r: int, on_output, on_exit) -> PtyProcess:
            return _spawn_room_terminal(argv, overlay, cols=c, rows=r, on_output=on_output, on_exit=on_exit)

        return self._inner.create_terminal(sandbox_id, cols=cols, rows=rows, mode=mode, spawn=spawn)

    def _terminal_command(self, guest: GuestRecord) -> tuple[list[str], dict[str, str]]:
        """docker exec -it argv for an interactive login shell in the room, and the overlay it gets.

        The overlay is the customer's, so it must never reach the hotel's own
        docker client (DOCKER_HOST, DOCKER_CONFIG, HTTPS_PROXY would steer it).
        _spawn_room_terminal hands it to the container through --env-file,
        which keeps its values off both the client env and the process list.
        """
        overlay = {k: v for k, v in guest.env_overlay.items() if k != "TERM"}
        for key, value in overlay.items():
            # An env file is one KEY=VALUE per line, and docker drops a trailing CR.
            if "\n" in value or "\r" in value:
                raise SandboxOpError(
                    "terminal_env_unsupported",
                    422,
                    f"the value of {key} holds a line break, which a PTY terminal cannot pass; use mode line",
                )
        shell = "bash" if self._has_bash(guest) else "sh"
        argv = ["docker", "exec", "-it", "-w", "/work", "-e", "TERM=xterm-256color", guest.container_id, shell, "-l"]
        return argv, overlay

    def get(self, sandbox_id: str) -> dict[str, Any]:
        doc = self._with_tunables(self._inner.get(sandbox_id))
        self._refresh_liveness()
        doc = self._with_liveness(doc)
        with self._inner._lock:  # noqa: SLF001
            marked = sandbox_id in self._reconcile_pending
        if doc.get("state") == "failed":
            return doc
        if marked:
            # A room marked for reconcile reports what the engine says now, not what was asked for and
            # not a status read earlier. Unreadable is an error, never a guess; a container that is not
            # running or paused (exited, dead, gone) is reported failed, never running.
            guest = self._guests.get(sandbox_id)
            state = "gone" if guest is None else self._read_state(guest)
            if state is None:
                raise SandboxOpError(
                    "reconcile_unreadable", 503, f"cannot read the run state of room {sandbox_id}", retry_after=5
                )
            doc = {**doc, "state": {"paused": "frozen", "running": "running"}.get(state, "failed")}
        return doc

    def wait(self, sandbox_id: str, timeout_seconds: int) -> dict[str, Any]:
        doc = self._with_tunables(self._inner.wait(sandbox_id, timeout_seconds))
        self._refresh_liveness()
        return self._with_liveness(doc)

    def guest_port_http(
        self,
        sandbox_id: str,
        port: int,
        *,
        method: str,
        path: str,
        query: str = "",
        headers: Mapping[str, str] | None = None,
        body: bytes = b"",
        timeout_seconds: float = 30.0,
    ):
        """AB#605: dial 127.0.0.1:<port> inside the room's network namespace."""
        from cathedral.guest_port_http import dial_container_loopback

        guest = self._guests.get(sandbox_id)
        if guest is None:
            raise SandboxOpError("sandbox_not_found", 404, f"no sandbox {sandbox_id}")
        self._inner._require_running(sandbox_id)  # noqa: SLF001 — same running fence as other mutators
        return dial_container_loopback(
            guest.container_id,
            port,
            method=method,
            path=path,
            query=query,
            headers=headers,
            body=body,
            timeout_seconds=timeout_seconds,
        )

    def guest_port_ws(
        self,
        sandbox_id: str,
        port: int,
        *,
        path: str,
        query: str = "",
        headers: Mapping[str, str] | None = None,
        sec_websocket_key: str,
        timeout_seconds: float = 30.0,
    ):
        """WebSocket dial to 127.0.0.1:<port> inside the room's network namespace."""
        from cathedral.guest_port_ws import dial_container_loopback_ws

        guest = self._guests.get(sandbox_id)
        if guest is None:
            raise SandboxOpError("sandbox_not_found", 404, f"no sandbox {sandbox_id}")
        self._inner._require_running(sandbox_id)  # noqa: SLF001 — same running fence as other mutators
        return dial_container_loopback_ws(
            guest.container_id,
            port,
            path=path,
            query=query,
            headers=headers,
            sec_websocket_key=sec_websocket_key,
            timeout_seconds=timeout_seconds,
        )

    def _with_tunables(self, doc: dict[str, Any]) -> dict[str, Any]:
        """The room's own tunables on a read, so a caller can check what the room runs."""
        guest = self._guests.get(doc.get("id")) if isinstance(doc, dict) else None
        if guest is not None and guest.tunables is not None:
            doc = {**doc, "tunables": dict(guest.tunables)}
        return doc

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def close(self) -> None:
        refs = [g.container_id for g in self._guests.values()]
        with self._doomed_lock:
            refs.extend(self._doomed.values())
            self._doomed.clear()
        self._remove_many(refs)
        self._guests.clear()
        self._inner.close()


def _spawn_room_terminal(
    argv: list[str],
    overlay: Mapping[str, str],
    *,
    cols: int,
    rows: int,
    on_output: Callable[[bytes], None],
    on_exit: Callable[[int], None],
) -> PtyProcess:
    """Start a room terminal's docker exec -it with the hotel's own env only.

    The overlay goes in a 0600 env file in a private temp dir, named on the argv
    by path. The docker client reads it before it calls the daemon, so the file
    goes at the first output or at exit, whichever comes first.
    """
    if not overlay:
        return PtyProcess(argv, cols=cols, rows=rows, on_output=on_output, on_exit=on_exit)
    env_dir = tempfile.mkdtemp(prefix="cathedral-pty-env-")
    removed = False

    def remove_env_file() -> None:
        nonlocal removed
        if not removed:
            removed = True
            shutil.rmtree(env_dir, ignore_errors=True)

    def output(chunk: bytes) -> None:
        remove_env_file()
        on_output(chunk)

    def exited(code: int) -> None:
        remove_env_file()
        on_exit(code)

    try:
        env_file = os.path.join(env_dir, "env")
        fd = os.open(env_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.writelines(f"{key}={value}\n" for key, value in overlay.items())
        full = [*argv[:3], "--env-file", env_file, *argv[3:]]
        return PtyProcess(full, cols=cols, rows=rows, on_output=output, on_exit=exited)
    except BaseException:
        remove_env_file()
        raise


def shlex_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


__all__ = [
    "DIND_DOCKERD_ARGS_DEFAULT",
    "DindConfig",
    "DockerClient",
    "DockerGuestProvider",
    "GuestRecord",
    "docker_cli_available",
    "docker_daemon_ready",
    "is_dind_image",
]
