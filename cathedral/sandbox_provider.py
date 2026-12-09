"""Cathedral compute sandbox reference provider.

This turns the request contracts in :mod:`cathedral.sandbox_api` into a *runnable*
control-plane implementation so the sandbox API (§§3.1-3.14 of the requirements) is
actually dispatchable and testable, not just a validated grammar.

It is a reference provider, not the confidential-compute runtime: sandboxes execute
real commands via ``subprocess`` inside a private per-sandbox filesystem root (the
hosted ``cathedral.computer`` runtime is what provides kernel isolation and DinD
attestation, and that is closed source). The point here is to implement the *documented
semantics* — exec timeouts that kill the process group and keep the sandbox alive,
file/tar/stat transfer, filesystem snapshots and copy-on-write forks, TTL + heartbeat
+ auto-GC, quota accounting that yields a synchronous 429 + Retry-After, idempotency,
async operations, and label-grouped usage metering — so ``cathedral/sandbox_server.py``
has something real to route to.

Path model: the files/tar/stat APIs take sandbox-absolute paths and map them under the
sandbox root (``/work/x`` -> ``<root>/work/x``). ``exec`` runs with its working directory
at ``<root>/work`` but does not chroot (that needs the runtime's kernel isolation), so a
shell command should address its own files with paths relative to that cwd; passing an
absolute host path through a shell string is deliberately out of scope for this
reference and is not treated as an isolation boundary.
"""

from __future__ import annotations

import base64
import concurrent.futures
import contextlib
import hashlib
import hmac
import errno
import io
import os
import posixpath
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import uuid
import zlib

try:  # resource is POSIX-only (Linux/macOS); metrics degrade to 0 elsewhere.
    import resource
except ImportError:  # pragma: no cover - non-POSIX platforms
    resource = None  # type: ignore[assignment]
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Any, Iterable, Iterator, Mapping, Protocol

from cathedral import sandbox_api as api
from cathedral import agent_interactive as agent_ux
from cathedral.sandbox_snapshot_store import fsync_dir
from cathedral.sandbox_api import (
    ApiKey,
    CreateSandboxRequest,
    ExecRecord,
    ExecRequest,
    ExecResult,
    ExposeRequest,
    FileGet,
    Metrics,
    NetworkPatch,
    PrefetchRequest,
    Pricing,
    ProcessHandle,
    QuotaLimits,
    QuotaUsage,
    SandboxContractError,
    SnapshotRecord,
    StatResult,
    StatusReport,
    TarGet,
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


# One page of a process log (AB#419). The API holds a page in memory, so a page
# is capped like exec output.
LOG_PAGE_CAP = 16 * 1024 * 1024


def utf8_page_end(chunk: bytes) -> int:
    """Length of *chunk* cut back to a UTF-8 character boundary.

    A page that ended inside a character would decode to a replacement mark on
    both sides of the cut. When the tail is not the start of a valid character
    (invalid bytes, or no lead byte within reach), keep the whole chunk so a read
    always makes progress.
    """
    n = len(chunk)
    for back in range(1, min(4, n) + 1):
        b = chunk[n - back]
        if b < 0x80:
            return n
        if b >= 0xC0:
            need = 2 if b < 0xE0 else 3 if b < 0xF0 else 4
            if back >= need:
                return n
            return n - back if n - back > 0 else n
    return n


def validated_log_page(offset: Any, limit: Any) -> tuple[int, int]:
    """(offset, limit) of a process log read; offset 0 and the cap by default."""
    if offset is None:
        offset = 0
    if limit is None:
        limit = LOG_PAGE_CAP
    if type(offset) is not int or offset < 0:
        raise SandboxContractError("invalid_request", "offset must be a whole number of bytes, 0 or more")
    if type(limit) is not int or not 1 <= limit <= LOG_PAGE_CAP:
        raise SandboxContractError("invalid_request", f"limit must be from 1 to {LOG_PAGE_CAP} bytes")
    return offset, limit


def read_log_page(fh: Any, size: int, offset: int, limit: int) -> dict[str, Any]:
    """Read one page of an open log file: bytes [offset, offset + limit) cut to a character.

    ``next_offset`` is the byte offset to pass back for the bytes after this page,
    so a second read returns only what the first did not.
    """
    if offset >= size:
        chunk = b""
    else:
        fh.seek(offset)
        chunk = fh.read(min(limit, size - offset))
        # Also at the end of the file: a writer may be mid character, and the
        # next read returns that character whole.
        chunk = chunk[: utf8_page_end(chunk)]
    next_offset = offset + len(chunk)
    return {
        "logs": chunk.decode("utf-8", "replace"),
        "offset": offset,
        "next_offset": next_offset,
        "size": size,
        "more": next_offset < size,
    }


class SandboxOpError(Exception):
    """A provider refusal with an HTTP status the server can map directly."""

    def __init__(
        self,
        code: str,
        http_status: int,
        message: str,
        retry_after: int | None = None,
        detail: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.http_status = http_status
        self.retry_after = retry_after
        # Extra fields for the error object (AB#864 end_reason); old clients ignore them.
        self.detail = dict(detail or {})


# AB#604: per-machine cap on stored snapshot bytes (/work archives plus committed layers).
# The operator sets it with CATHEDRAL_SANDBOX_SNAPSHOT_MAX_BYTES; this is the default.
DEFAULT_MAX_SNAPSHOT_BYTES = 100 << 30
# Task 104b: opt-in switch to also count deduplicated pinned base-image bytes
# against CATHEDRAL_SANDBOX_SNAPSHOT_MAX_BYTES. Default OFF ("0"/unset).
SNAPSHOT_COUNT_BASE_BYTES_ENV = "CATHEDRAL_SANDBOX_SNAPSHOT_COUNT_BASE_BYTES"
# The shape of a snapshot id (this provider mints "snap_" + 12 hex; the receipts front signs ids of this shape).
# A fork whose reference has this shape is looked up by id only, never by name: a snapshot whose NAME equals an
# id that expired or went must not be started under that id (AB#604).
SNAPSHOT_ID_SHAPE = re.compile(r"snap_[0-9A-Za-z]{1,64}")


def looks_like_snapshot_id(ref: str) -> bool:
    return bool(SNAPSHOT_ID_SHAPE.fullmatch(ref))
# AB#604: how long a capture waits for API writes already in flight before it gives up.
SNAPSHOT_WRITE_WAIT_SECONDS = 30.0
# AB#604: how long the /work tar may run before the capture fails and the room runs again.
SNAPSHOT_TAR_TIMEOUT_SECONDS = 900.0


class _CappedWriter:
    """A file wrapper that refuses a write past a byte cap or a deadline, before the bytes are written."""

    def __init__(self, fh, max_bytes: int | None, deadline: float | None) -> None:
        self._fh = fh
        self._max = max_bytes
        self._deadline = deadline
        self.written = 0
        self.dead = False  # after a refusal, later writes (the archive's closing bytes) are dropped

    def check_deadline(self) -> None:
        if self._deadline is not None and time.monotonic() > self._deadline:
            raise SandboxOpError("snapshot_timeout", 503, "archiving /work took longer than its deadline", retry_after=30)

    def write(self, data) -> int:
        if self.dead:
            return len(data)
        try:
            self.check_deadline()
            if self._max is not None and self.written + len(data) > self._max:
                raise SandboxOpError("snapshot_too_large", 413, f"the /work archive is over its cap ({self._max} bytes)")
        except SandboxOpError:
            self.dead = True
            raise
        self._fh.write(data)
        self.written += len(data)
        return len(data)

    def flush(self) -> None:
        if not self.dead:
            self._fh.flush()


def _write_work_archive(src: Path, dest: Path, *, max_bytes: int | None = None, deadline: float | None = None) -> None:
    """Write the gzip tar of a room's /work to *dest*. A seam: tests replace it.

    Stops as soon as the archive would pass *max_bytes* (nothing past the cap is written) or
    *deadline* (a time.monotonic() value) has passed.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(dest, flags, 0o600)
    with os.fdopen(fd, "wb") as raw:
        out = _CappedWriter(raw, max_bytes, deadline)
        tf = tarfile.open(fileobj=out, mode="w:gz")
        try:
            def check(info: tarfile.TarInfo) -> tarfile.TarInfo:
                out.check_deadline()
                return info

            try:
                tf.add(src, arcname=".", filter=check)
            except SandboxOpError:
                out.dead = True
                raise
        finally:
            tf.close()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _open_snapshot_archive(path: Path):
    """Open a stored snapshot tar for reading. A seam: tests replace it. A fork opens it once."""
    return open(path, "rb")


class _HashingReader:
    """Pass bytes through, hash every byte read, and refuse to read more than *limit* bytes."""

    def __init__(self, fh, limit: int | None = None) -> None:
        self._fh = fh
        self._digest = hashlib.sha256()
        self._limit = limit
        self._count = 0

    def read(self, n: int = -1) -> bytes:
        data = self._fh.read(n)
        self._count += len(data)
        if self._limit is not None and self._count > self._limit:
            raise SandboxOpError("snapshot_corrupt", 409, "the stored snapshot is longer than its record says")
        self._digest.update(data)
        return data

    def drain(self) -> None:
        while self.read(1 << 20):
            pass

    def hexdigest(self) -> str:
        return self._digest.hexdigest()


@dataclass
class _DeferredFork:
    """A fork whose rooms are registered as "creating" while their files are unpacked outside the lock."""

    sandboxes: list
    entry: tuple  # the stored (tar path, record) the fork was admitted against
    digest: str | None
    expected_bytes: int | None
    disk_cap: int | None
    now: datetime


@dataclass
class SnapshotCapture:
    """One capture in progress: the reserved id, the room, and where its tar goes (AB#604)."""

    snapshot_id: str
    sandbox_id: str
    path: Path
    work: Path
    ttl_seconds: int
    name: str | None
    labels: dict[str, str]
    api_key: str | None
    name_key: tuple[str | None, str] | None
    max_bytes: int  # one snapshot at most the room's disk_gib
    was_frozen: bool
    store_limited: bool = False  # max_bytes came from the store's remaining room, not the room's disk
    disk_cap: int = 0  # the room's disk_gib in bytes: what a fork may unpack
    env_names: tuple[str, ...] = ()  # create-time variables of the room, blanked in the commit
    done: bool = False
    tmp_path: Path | None = None  # in-flight same-dir temp file when durable snapshot dir is enabled
    base_image_key: str | None = None  # pinned base image identity for store cap accounting (Task 104b)
    base_image_bytes: int = 0  # pinned base image bytes for store cap accounting (Task 104b)


@contextlib.contextmanager
def _disk_full_is_413(sandbox: "_Sandbox"):
    """A write that hits the room's xfs cap (AB#396) or a full volume is a 413, not a 500.

    The pre-check sums file sizes; the cap counts allocated blocks, so a write
    that passed it can still run out.
    """
    try:
        yield
    except OSError as exc:
        if exc.errno in (errno.ENOSPC, errno.EDQUOT):
            raise SandboxOpError(
                "disk_quota_exceeded", 413, f"write would exceed disk_gib={sandbox.resources.disk_gib}"
            ) from None
        raise


# AB#534: how stale a room's disk_bytes may be in a list answer.
_DISK_LIST_MAX_AGE = 10.0
# AB#1204: background disk sizes. Off unless CATHEDRAL_SANDBOX_DISK_BACKGROUND=1
# (the room kit sets it). Then a list or GET never walks a room itself: it
# returns the last known size and asks a small worker pool to measure stale
# rooms, one walk per room at a time, each with a time limit.
DISK_BACKGROUND_ENV = "CATHEDRAL_SANDBOX_DISK_BACKGROUND"
DISK_MAX_AGE_ENV = "CATHEDRAL_SANDBOX_DISK_MAX_AGE"
DISK_WALK_SECONDS_ENV = "CATHEDRAL_SANDBOX_DISK_WALK_SECONDS"
_DISK_BG_MAX_AGE = 90.0  # a list re-measures a room at most this often
_DISK_BG_GET_MAX_AGE = 2.0  # a GET re-measures a room at most this often
_DISK_BG_WALK_SECONDS = 20.0  # one walk stops after this; the old size stays
_DISK_BG_LIST_WAIT = 0.25  # a list waits at most this long, in total, for walks it started
_DISK_BG_GET_WAIT = 1.0  # a GET waits at most this long for its room's walk
_DISK_BG_WORKERS = 2  # walks that run at once, whatever the number of list calls


class _DiskWalkTimeout(Exception):
    """A disk walk passed its time limit (AB#1204)."""


def _env_seconds(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    try:
        value = float(raw) if raw else default
    except ValueError:
        return default
    return value if value > 0 else default


def _walk_size(root: Path, deadline: float | None) -> int:
    """Sum of the sizes of the regular files under *root* (AB#1204).

    No symlink is followed, and a file or folder that goes away mid-walk is
    skipped. Raises _DiskWalkTimeout past *deadline* (time.monotonic()) and
    OSError when *root* itself cannot be read.

    The walk holds an open fd for each folder on its way down and opens each
    child with O_NOFOLLOW beneath it: the room writes /work while the walk
    runs, and a folder it swaps for a link to a hotel folder between the
    listing and the descent is then skipped, not walked.
    """
    total = 0
    seen = 0
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)

    def list_dir(fd: int) -> Iterator[str]:
        nonlocal total, seen
        names: list[str] = []
        with os.scandir(fd) as it:
            for entry in it:
                seen += 1
                if deadline is not None and seen % 256 == 0 and time.monotonic() > deadline:
                    raise _DiskWalkTimeout(os.fspath(root))
                try:
                    if entry.is_dir(follow_symlinks=False):
                        names.append(entry.name)
                    elif entry.is_file(follow_symlinks=False):
                        total += entry.stat(follow_symlinks=False).st_size
                except OSError:
                    continue
        return iter(names)

    root_fd = os.open(root, dir_flags)
    stack: list[tuple[int, Iterator[str]]] = []
    try:
        stack.append((root_fd, list_dir(root_fd)))
    except BaseException:
        os.close(root_fd)
        raise
    try:
        while stack:
            fd, names = stack[-1]
            name = next(names, None)
            if name is None:
                stack.pop()
                os.close(fd)
                continue
            try:
                child = os.open(name, dir_flags | os.O_NOFOLLOW, dir_fd=fd)
            except OSError:
                continue
            try:
                stack.append((child, list_dir(child)))
            except OSError:
                os.close(child)
                continue
            except BaseException:
                os.close(child)
                raise
    finally:
        for fd, _ in stack:
            os.close(fd)
    return total
# States of a record on its way out (AB#863). "deleting": the container may
# still run. "stopped_deleting": killed, docker rm not yet confirmed. Both are
# hidden from the API and keep the record (AB#815 leak guard).
_LEAVING = ("deleting", "stopped_deleting")
# The disk every hotel slot assumes (the default resources.disk_gib); the
# broker counts only the disk above it against a hotel budget (broker/disk.go).
_BASE_ROOM_DISK_GIB = api.Resources().disk_gib

# AB#864: how long a room that left is named, with why, in list "ended" and a GET 404.
ENDED_RETENTION = timedelta(minutes=10)

# AB#1162: a "deleting" room holds its slot until its kill is confirmed. One whose sentry hung
# stayed so for 48 h on 4 Dec, hidden from the list. Past this age quota counts it as stuck,
# for a watcher to alert on.
DELETING_STUCK_AFTER = timedelta(minutes=10)


@dataclass
class _Sandbox:
    id: str
    root: Path
    state: str
    created_at: datetime
    expires_at: datetime
    ttl_seconds: int
    resources: api.Resources
    network_mode: str
    network_allow: tuple[str, ...]
    labels: dict[str, str]
    env: dict[str, str]
    api_key: str | None
    image_id: str | None = None
    snapshot_id: str | None = None
    deleted_at: datetime | None = None
    started_at: datetime | None = None
    cpu_seconds: float = 0.0
    network_bytes: int = 0
    memory_peak_bytes: int = 0
    # §3.10/§3.11: idle reclamation for the verifier runtime (0/None => TTL only).
    idle_timeout_seconds: int | None = None
    last_activity_at: datetime | None = None
    processes: dict[str, tuple[subprocess.Popen, Path]] = field(default_factory=dict)
    exec_history: list[ExecRecord] = field(default_factory=list)
    container_stdout: bytearray = field(default_factory=bytearray)
    container_stderr: bytearray = field(default_factory=bytearray)
    exposed: dict[int, str] = field(default_factory=dict)
    # Last measured size of root (AB#534). Reads use this; the walk itself runs
    # outside the provider lock so a big /work never stalls other calls.
    disk_bytes: int = 0
    disk_bytes_at: float | None = None  # time.monotonic() when that walk started
    # AB#1204 background mode: when the last walk started (also one that timed
    # out or failed, so a slow room is not walked again at once), and the wall
    # time of the size shown.
    disk_tried_at: float | None = None
    disk_measured_at: datetime | None = None
    # A fork room whose files are being unpacked outside the lock (AB#604): nothing may run in it or
    # write to its folder until the unpack is published.
    unpacking: bool = False
    # AB#864: why and when the room left (deleted, ttl_expired, idle_timeout, key_revoked).
    end_reason: str | None = None
    ended_at: datetime | None = None


class SandboxProvider(Protocol):
    """The dispatch surface :mod:`cathedral.sandbox_server` calls into."""

    def authorize(self, api_key: str | None) -> None: ...
    def create(self, request: CreateSandboxRequest, *, api_key: str | None, idempotency: str | None, body_digest: str) -> dict[str, Any]: ...
    def get(self, sandbox_id: str) -> dict[str, Any]: ...
    def wait(self, sandbox_id: str, timeout_seconds: int) -> dict[str, Any]: ...
    def exec(self, sandbox_id: str, request: ExecRequest) -> ExecResult: ...
    def write_file(self, sandbox_id: str, path: str, data: bytes, mode: int | None) -> None: ...
    def read_file(self, sandbox_id: str, spec: FileGet) -> tuple[bytes, int]: ...
    def list_directory(self, sandbox_id: str, path: str) -> list[dict[str, str]]: ...
    def make_directory(self, sandbox_id: str, path: str) -> bool: ...
    def remove_entry(self, sandbox_id: str, path: str) -> bool: ...
    def write_tar(self, sandbox_id: str, path: str, tarball: bytes) -> None: ...
    def read_tar(self, sandbox_id: str, spec: TarGet) -> bytes: ...
    def stat(self, sandbox_id: str, path: str) -> StatResult: ...
    def start_process(self, sandbox_id: str, request: ExecRequest) -> ProcessHandle: ...
    def process_logs(self, sandbox_id: str, process_id: str) -> str: ...
    def process_logs_page(
        self, sandbox_id: str, process_id: str, *, offset: int | None = None, limit: int | None = None
    ) -> dict[str, Any]: ...
    def stop_process(self, sandbox_id: str, process_id: str) -> None: ...
    def snapshot(self, sandbox_id: str, *, ttl_seconds: int | None = None, name: str | None = None, labels: dict[str, str] | None = None) -> str: ...
    def list_snapshots(self, labels: Iterable[str] = (), *, owner: str | None = None) -> list[dict[str, Any]]: ...
    def delete_snapshot(self, snapshot_id: str, *, owner: str | None = None) -> bool: ...
    def heartbeat(self, sandbox_id: str, ttl_seconds: int | None) -> dict[str, Any]: ...
    def delete(self, sandbox_id: str) -> None: ...
    def list(self, *, labels: Iterable[str], state: str | None) -> list[dict[str, Any]]: ...
    def bulk_delete(self, labels: Iterable[str]) -> int: ...
    def set_network(self, sandbox_id: str, patch: NetworkPatch) -> dict[str, Any]: ...
    def expose(self, sandbox_id: str, request: ExposeRequest) -> dict[str, Any]: ...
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
    ) -> Any: ...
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
    ) -> Any: ...
    def prefetch(self, request: PrefetchRequest, *, owner: str | None = None) -> str: ...
    def image_status(self, ref: str) -> dict[str, Any]: ...
    def quota(self) -> dict[str, Any]: ...
    def usage(self, *, group_by: str | None, labels: Iterable[str]) -> dict[str, Any]: ...
    def status(self) -> dict[str, Any]: ...
    def logs(self, sandbox_id: str, *, entrypoint_cursor: str | None = None) -> dict[str, Any]: ...
    def get_operation(self, operation_id: str) -> dict[str, Any]: ...
    def sweep(self) -> int: ...
    def freeze(self, sandbox_id: str) -> dict[str, Any]: ...
    def thaw(self, sandbox_id: str) -> dict[str, Any]: ...
    def mint_access_ticket(self, sandbox_id: str, *, ttl_sec: int | None = None) -> dict[str, Any]: ...
    def consume_access_ticket(self, sandbox_id: str, ticket: str) -> None: ...
    def create_terminal(
        self, sandbox_id: str, *, cols: int | None = None, rows: int | None = None, mode: str | None = None
    ) -> dict[str, Any]: ...
    def list_terminals(self, sandbox_id: str) -> list[dict[str, Any]]: ...
    def delete_terminal(self, sandbox_id: str, terminal_id: str) -> None: ...
    def connect_terminal(self, sandbox_id: str, terminal_id: str, *, ticket: str) -> dict[str, Any]: ...
    def terminal_write(self, sandbox_id: str, terminal_id: str, data: str | bytes) -> dict[str, Any]: ...
    def terminal_read(self, sandbox_id: str, terminal_id: str) -> dict[str, Any]: ...
    def terminal_read_wait(self, sandbox_id: str, terminal_id: str, timeout: float) -> dict[str, Any]: ...
    def terminal_resize(
        self, sandbox_id: str, terminal_id: str, cols: int | None, rows: int | None
    ) -> dict[str, Any]: ...
    def publish_template(
        self,
        sandbox_id: str,
        *,
        name: str,
        display_name: str | None = None,
        description: str = "",
    ) -> dict[str, Any]: ...
    def list_templates(self, *, kind: str | None = None, status: str | None = None) -> list[dict[str, Any]]: ...
    def get_template(self, template_uid: str) -> dict[str, Any]: ...
    def desktop(self, sandbox_id: str) -> dict[str, Any]: ...


class InMemorySandboxProvider:
    """A thread-safe, filesystem-backed reference implementation of the contract."""

    def __init__(
        self,
        *,
        limits: QuotaLimits | None = None,
        keys: Iterable[ApiKey] = (),
        base_url: str | None = None,
        pricing: Pricing | None = None,
        require_known_keys: bool = False,
        max_snapshots: int = api.MIN_SNAPSHOTS,
        max_snapshot_bytes: int | None = None,
        count_base_bytes: bool | None = None,
        creates_per_minute: int = api.MIN_CREATES_PER_MINUTE,
        region: str | None = None,
        enforce_disk: bool = False,
        runtime_label: str = "memory",
        disk_background: bool | None = None,
        snapshot_dir: Path | None = None,
    ) -> None:
        self._lock = threading.RLock()
        # AB#1204: never block a list or GET on a disk walk. Default: today's
        # behaviour unless CATHEDRAL_SANDBOX_DISK_BACKGROUND=1.
        if disk_background is None:
            disk_background = os.environ.get(DISK_BACKGROUND_ENV, "").strip() == "1"
        self._disk_background = disk_background
        self._disk_max_age = _env_seconds(DISK_MAX_AGE_ENV, _DISK_BG_MAX_AGE)
        self._disk_walk_seconds = _env_seconds(DISK_WALK_SECONDS_ENV, _DISK_BG_WALK_SECONDS)
        self._disk_list_wait = _DISK_BG_LIST_WAIT
        self._disk_get_wait = _DISK_BG_GET_WAIT
        self._disk_pool: concurrent.futures.ThreadPoolExecutor | None = None  # made on the first walk
        self._disk_walks: dict[str, concurrent.futures.Future] = {}  # sandbox id -> its one running walk
        self._disk_walks_started = 0
        self._disk_walk_timeouts = 0
        # AB#1204: the hotel's own per-room usage number (the xfs project quota
        # of the room's directory), set by the guest provider when it caps /work.
        # Returns bytes, or None when it has no number for that room.
        self.disk_used_probe: Callable[[str], int | None] | None = None
        self._base = Path(tempfile.mkdtemp(prefix="cathedral-sandbox-"))
        self._snapshot_dir: Path | None = Path(snapshot_dir) if snapshot_dir is not None else None
        if self._snapshot_dir is not None:
            self._snapshot_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._sandboxes: dict[str, _Sandbox] = {}
        self._snapshots: dict[str, tuple[Path, SnapshotRecord]] = {}  # id -> (tar path, record)
        self._snapshot_owner: dict[str, str | None] = {}  # id -> the key that made it
        self._operations: dict[str, dict[str, Any]] = {}
        self._images: dict[str, dict[str, Any]] = {}
        # (api key, Idempotency-Key) -> (body digest, answer). Keyed per key:
        # two keys can pick the same key string for the same body.
        self._idempotency: dict[tuple[str | None, str], tuple[str, Any]] = {}
        # §3.13/§3.18: logs kept 24 h after delete (stdout, stderr, exec history).
        self._log_tombstones: dict[str, dict[str, Any]] = {}
        # AB#864: rooms that left in the last ENDED_RETENTION, oldest first:
        # id -> {api_key, end_reason, ended_at}.
        self._ended: dict[str, dict[str, Any]] = {}
        # Fixed per process, so a caller can tell this API restarted (and forgot its rooms).
        self._api_started_at = _now()
        self._limits = limits or QuotaLimits(
            running_sandboxes=api.MIN_RUNNING_SANDBOXES, vcpu=api.MIN_VCPU, memory_gib=api.MIN_MEMORY_GIB
        )
        self._keys: dict[str, ApiKey] = {k.key: k for k in keys}
        self._require_known_keys = require_known_keys
        # §3.5: the store guarantees at least MIN_SNAPSHOTS (1,000) retained images.
        self._max_snapshots = max_snapshots
        if max_snapshot_bytes is None:
            raw = os.environ.get("CATHEDRAL_SANDBOX_SNAPSHOT_MAX_BYTES", "").strip()
            try:
                max_snapshot_bytes = int(raw) if raw else DEFAULT_MAX_SNAPSHOT_BYTES
            except ValueError:
                raise api.SandboxContractError(
                    "invalid_snapshot_cap", f"CATHEDRAL_SANDBOX_SNAPSHOT_MAX_BYTES {raw!r} is not an integer"
                ) from None
        self._max_snapshot_bytes = max_snapshot_bytes
        if count_base_bytes is None:
            raw_count_base = os.environ.get(SNAPSHOT_COUNT_BASE_BYTES_ENV, "").strip().lower()
            count_base_bytes = raw_count_base in ("1", "true", "yes")
        self._count_base_bytes = bool(count_base_bytes)
        # AB#604 capture state, all under self._lock (no second lock). A room with an entry in
        # _captures takes no API writes and no second capture; _reserved_names holds the names of
        # captures that run; _snapshot_capture holds the finished record's source room and answer.
        self._captures: dict[str, SnapshotCapture] = {}
        self._imports_in_flight: dict[str, int] = {}  # snap_id -> reserved manifest size_bytes during Hippius import
        self._imports_base: dict[str, tuple[str, int]] = {}  # snap_id -> (base_image_key, base_image_bytes)
        self._snapshot_base: dict[str, tuple[str, int]] = {}  # snap_id -> (base_image_key, base_image_bytes)
        self._reserved_names: dict[tuple[str | None, str], str] = {}
        self._snapshot_capture: dict[str, dict[str, Any]] = {}
        self._writes_in_flight: dict[str, int] = {}
        self._writes_done = threading.Condition(self._lock)
        self._snapshot_write_wait = SNAPSHOT_WRITE_WAIT_SECONDS
        self._snapshot_tar_timeout = SNAPSHOT_TAR_TIMEOUT_SECONDS
        # Idempotency keys of forks whose files are still being unpacked (outside the lock).
        self._idem_inflight: set[tuple[str | None, str]] = set()
        self._base_url = (base_url or api.CATHEDRAL_API_URL).rstrip("/")
        self._pricing = pricing or Pricing()
        # §3.10/§3.11 create pacing: trailing 60-second window of created sandboxes.
        self._creates_per_minute = creates_per_minute
        self._create_times: list[datetime] = []
        self._create_latencies_ms: list[float] = []
        self._create_errors = 0
        self._closed = False
        # §3.18: the operator-declared data region (US or EU), surfaced at GET /v1/status.
        # Read live from CATHEDRAL_SANDBOX_REGION so a keyed boot can declare it; None
        # when undeclared -- we never assert a region the operator has not configured.
        self._region = region if region is not None else (os.environ.get("CATHEDRAL_SANDBOX_REGION") or None)
        # Customer checklist §3.6: when enabled, file/tar writes that would exceed resources.disk_gib fail.
        self._enforce_disk = enforce_disk
        self._runtime_label = runtime_label
        # Agent IDE interactive (G4–G6): tickets, terminals, published templates.
        self._tickets: dict[str, agent_ux.AccessTicket] = {}
        self._terminals: dict[str, dict[str, agent_ux.TerminalSession]] = {}
        # Wakes terminal_read_wait when PTY output lands or a terminal ends.
        self._terminal_output = threading.Condition(self._lock)
        self._templates: dict[str, agent_ux.SandboxTemplate] = {}
        # Per-request tenant context (thread-local) — set by authorize().
        self._ctx = threading.local()
        # Per-key create pacing buckets (noisy-neighbor isolation).
        self._create_times_by_key: dict[str, list[datetime]] = {}

    # ------------------------------------------------------------------ helpers
    def _caller_key(self) -> str | None:
        return getattr(self._ctx, "api_key", None)

    def _host(self, sandbox: _Sandbox, path: str) -> Path:
        api._validated_abs_path(path)
        try:
            # Python 3.12 resolve() raises RuntimeError on a symlink loop.
            host = (sandbox.root / path.lstrip("/")).resolve()
            root = sandbox.root.resolve()
            host.relative_to(root)
        except (ValueError, RuntimeError) as exc:
            raise SandboxOpError(
                "path_escape",
                400,
                f"path escapes sandbox root: {path}",
            ) from exc
        return host

    def _assert_owner(self, sandbox: _Sandbox) -> None:
        """BOLA guard: authenticated callers may only touch their own sandboxes."""
        caller = self._caller_key()
        if caller is None:
            return
        if sandbox.api_key is not None and sandbox.api_key != caller:
            raise SandboxOpError(
                "sandbox_not_found",
                404,
                f"no sandbox {sandbox.id}",
            )

    def _snapshot_visible(self, snapshot_id: str) -> bool:
        """A snapshot belongs to the key that made it; another key cannot see or use it."""
        caller = self._caller_key()
        owner = self._snapshot_owner.get(snapshot_id)
        return caller is None or owner is None or owner == caller

    def _require_active(self, sandbox_id: str) -> _Sandbox:
        sandbox = self._sandboxes.get(sandbox_id)
        # A "deleting" record waits for its guest to be confirmed gone. Quota
        # still counts it. Answer 409 (not 404) so callers that treat GET 404 as
        # "container gone" (broker cleanup_state, Polaris stop) keep waiting
        # while docker rm may still be running — Spock soak 2026-10-26 c46 ghost.
        if sandbox is not None and sandbox.state in _LEAVING:
            raise SandboxOpError(
                "sandbox_deleting",
                409,
                f"sandbox {sandbox_id} is deleting; the guest is not confirmed gone",
            )
        if sandbox is None or sandbox.state == "deleted":
            raise SandboxOpError("sandbox_not_found", 404, f"no sandbox {sandbox_id}")
        self._assert_owner(sandbox)
        return sandbox

    def _require_running(self, sandbox_id: str) -> _Sandbox:
        """Agent IDE: exec/mutate paths need running; frozen is 409."""
        sandbox = self._require_active(sandbox_id)
        if sandbox.state == "frozen":
            raise SandboxOpError(
                "sandbox_frozen",
                409,
                f"sandbox {sandbox_id} is frozen; thaw before this operation",
            )
        if sandbox.state not in ("running", "creating"):
            raise SandboxOpError(
                "sandbox_not_running",
                409,
                f"sandbox {sandbox_id} is {sandbox.state}",
            )
        if sandbox.unpacking:
            raise SandboxOpError(
                "sandbox_not_running",
                409,
                f"sandbox {sandbox_id} is creating; its snapshot files are still being unpacked",
            )
        return sandbox

    def authorize(self, api_key: str | None) -> None:
        """Public auth gate: validate a bearer key for any request (§3.14)."""
        self._auth(api_key)
        self._ctx.api_key = api_key

    def _auth(self, api_key: str | None) -> None:
        """§3.14: revoke blocks new calls but deletes nothing; unknown keys are rejected.

        In strict mode (a key store configured by the operator) a bearer token that
        is not a known, un-revoked project key is refused with 401.  The default
        permissive mode is the test/reference provider, where the caller supplies
        its own bearer and only explicitly-revoked keys are refused.
        """
        if api_key is None:
            raise SandboxOpError("unauthorized", 401, "missing API key")
        record = self._keys.get(api_key)
        if record is not None and record.revoked:
            raise SandboxOpError("key_revoked", 403, "API key is revoked")
        if self._require_known_keys and record is None:
            raise SandboxOpError("unauthorized", 401, "unknown API key")

    def _disk_bytes(self, sandbox: _Sandbox) -> int:
        # The same no-follow walk as the background measure: a link the room
        # points at a hotel file counts as nothing, not as that file's size.
        try:
            return _walk_size(sandbox.root, None)
        except FileNotFoundError:
            return 0  # no room folder yet: nothing written, as before

    def _refresh_disk(self, sandboxes: Iterable[_Sandbox], max_age: float) -> None:
        """Re-measure rooms whose cached size is older than *max_age* seconds.

        Call WITHOUT ``self._lock`` (AB#534): the walk covers the room's /work,
        which can hold many files. A room deleted mid-walk is skipped, and a
        walk never overwrites a result from a walk that started later.
        """
        for sandbox in sandboxes:
            started = time.monotonic()
            seen = sandbox.disk_bytes_at
            if seen is not None and started - seen < max_age:
                continue
            try:
                size = self._disk_bytes(sandbox)
            except OSError:
                continue
            with self._lock:
                if self._sandboxes.get(sandbox.id) is not sandbox:
                    continue
                if sandbox.disk_bytes_at is None or sandbox.disk_bytes_at < started:
                    sandbox.disk_bytes = size
                    sandbox.disk_bytes_at = started

    def _measure_disk(self, sandbox: _Sandbox, deadline: float | None) -> int:
        """One background walk of the room (AB#1204). Tests replace it to fake a slow room."""
        return _walk_size(sandbox.root, deadline)

    def _start_disk_walks(
        self, sandboxes: Iterable[_Sandbox], max_age: float
    ) -> list[concurrent.futures.Future]:
        """Queue a walk for each room last tried more than *max_age* seconds ago.

        At most one walk per room: a room whose walk still runs gets that walk
        back, not a second one. Never walks in the calling thread.
        """
        now = time.monotonic()
        futures: list[concurrent.futures.Future] = []
        with self._lock:
            if self._closed:
                return futures
            for sandbox in sandboxes:
                running = self._disk_walks.get(sandbox.id)
                if running is not None:
                    futures.append(running)
                    continue
                if self._sandboxes.get(sandbox.id) is not sandbox:
                    continue
                tried = sandbox.disk_tried_at
                if tried is not None and now - tried < max_age:
                    continue
                if self._disk_pool is None:
                    self._disk_pool = concurrent.futures.ThreadPoolExecutor(
                        max_workers=_DISK_BG_WORKERS, thread_name_prefix="cathedral-disk-walk"
                    )
                sandbox.disk_tried_at = now
                # Registered under the same lock hold as the submit, so the job
                # (which takes the lock to finish) always finds its own entry.
                future = self._disk_pool.submit(self._disk_walk_job, sandbox)
                self._disk_walks[sandbox.id] = future
                self._disk_walks_started += 1
                futures.append(future)
        return futures

    def _disk_walk_job(self, sandbox: _Sandbox) -> None:
        started = time.monotonic()
        size: int | None = None
        timed_out = False
        try:
            size = self._measure_disk(sandbox, started + self._disk_walk_seconds)
        except _DiskWalkTimeout:
            timed_out = True
        except Exception:  # noqa: BLE001 - a walk error keeps the old size
            size = None
        with self._lock:
            self._disk_walks.pop(sandbox.id, None)
            if timed_out:
                self._disk_walk_timeouts += 1
            if size is None or self._sandboxes.get(sandbox.id) is not sandbox:
                return
            if sandbox.disk_bytes_at is None or sandbox.disk_bytes_at < started:
                sandbox.disk_bytes = size
                sandbox.disk_bytes_at = started
                sandbox.disk_measured_at = _now()

    def _disk_for_read(self, sandboxes: list[_Sandbox], *, max_age: float, wait: float) -> None:
        """Fresh-enough sizes for a list or GET. Call WITHOUT ``self._lock``.

        Background mode (AB#1204): start walks, wait at most *wait* seconds in
        total, then go on with whatever size is known. Otherwise today's walk.
        """
        if not self._disk_background:
            self._refresh_disk(sandboxes, max_age=max_age)
            return
        futures = self._start_disk_walks(sandboxes, max_age)
        if futures and wait > 0:
            concurrent.futures.wait(futures, timeout=wait)

    def disk_walk_stats(self) -> dict[str, Any]:
        """Background disk walk counters (AB#1204); for tests and operators."""
        with self._lock:
            return {
                "background": self._disk_background,
                "running": len(self._disk_walks),
                "started": self._disk_walks_started,
                "timed_out": self._disk_walk_timeouts,
                "max_age_seconds": self._disk_max_age,
                "walk_seconds": self._disk_walk_seconds,
            }

    def _disk_used_for_write(self, sandbox: _Sandbox) -> tuple[int, bool]:
        """Background mode (AB#1204): the room's usage for a write check, with no walk.

        The hotel's per-room quota number when it has one, else the last
        measured size. Either way a fresh walk is queued in the background.
        Returns (bytes, True when the number is live usage from the quota).
        Call WITHOUT ``self._lock``.
        """
        self._start_disk_walks([sandbox], _DISK_BG_GET_MAX_AGE)
        probe = self.disk_used_probe
        if probe is not None:
            try:
                used = probe(sandbox.id)
            except Exception:  # noqa: BLE001 - no number: fall back to the cached size
                used = None
            if used is not None and used >= 0:
                return int(used), True
        return sandbox.disk_bytes, False

    def _check_disk_room(
        self, sandbox: _Sandbox, *, extra_bytes: int, replacing: str | None, added_bytes: int = 0
    ) -> None:
        """The write path's disk check. Call WITHOUT ``self._lock``.

        Background mode (AB#1204) never walks the room: it uses the quota
        number or the cached size plus *added_bytes* (bytes this call already
        wrote that a cached size cannot hold yet). The xfs cap on /work still
        stops a write that this check lets through (_disk_full_is_413).
        Otherwise today's walk under the lock.
        """
        if not self._enforce_disk:
            return
        if not self._disk_background:
            with self._lock:
                self._assert_disk_room(sandbox, extra_bytes=extra_bytes, replacing=replacing)
            return
        used, live = self._disk_used_for_write(sandbox)
        if not live:
            used += max(added_bytes, 0)
        self._assert_disk_room(sandbox, extra_bytes=extra_bytes, replacing=replacing, used=used)

    def _assert_disk_room(
        self, sandbox: _Sandbox, *, extra_bytes: int, replacing: str | None, used: int | None = None
    ) -> None:
        """Customer checklist §3.6: refuse writes that would exceed the sandbox's disk_gib.

        Callers must already hold ``self._lock``, unless they pass *used* (AB#1204:
        then nothing here walks the room).  When *replacing* is a path that
        already exists, its current size is subtracted so overwrites are fair.
        """
        if not self._enforce_disk:
            return
        if used is None:
            used = self._disk_bytes(sandbox)
        if replacing is not None:
            existing = self._host(sandbox, replacing)
            if existing.is_file():
                used -= existing.stat().st_size
        limit = sandbox.resources.disk_gib * (1024**3)
        if used + max(extra_bytes, 0) > limit:
            raise SandboxOpError(
                "disk_quota_exceeded",
                413,
                f"write would exceed disk_gib={sandbox.resources.disk_gib} "
                f"({used + max(extra_bytes, 0)} > {limit} bytes)",
            )

    def _touch(self, sandbox: _Sandbox) -> None:
        """§3.10/§3.11: mark the sandbox active so its idle window restarts.

        Callers must already hold ``self._lock``.  Only meaningful when the sandbox
        opted into ``idle_timeout_seconds``; we stamp unconditionally for simplicity.
        """
        sandbox.last_activity_at = _now()

    # ------------------------------------------------------------------ §3.1 create / §3.5 fork
    def create(self, request: CreateSandboxRequest, *, api_key: str | None, idempotency: str | None, body_digest: str) -> dict[str, Any]:
        with self._lock:
            self._auth(api_key)
            self._ctx.api_key = api_key
            if idempotency is not None:
                api.validate_idempotency_key(idempotency)
                seen = self._idempotency.get((api_key, idempotency))
                if seen is not None:
                    if seen[0] != body_digest:
                        raise SandboxOpError("idempotency_conflict", 409, "Idempotency-Key reused with a different body")
                    return seen[1]
                if (api_key, idempotency) in self._idem_inflight:
                    raise SandboxOpError("idempotency_in_progress", 409, "a create with this Idempotency-Key is still running", retry_after=1)

            started = time.perf_counter()
            try:
                docs = self._create_locked(request, api_key)
            except SandboxOpError:
                self._create_errors += 1
                raise
            finally:
                self._create_latencies_ms.append((time.perf_counter() - started) * 1000)
            if not isinstance(docs, _DeferredFork):
                if idempotency is not None:
                    self._idempotency[(api_key, idempotency)] = (body_digest, docs)
                return docs
            deferred = docs
            if idempotency is not None:
                self._idem_inflight.add((api_key, idempotency))
        # The fork's rooms are reserved ("creating", counted in quota). Unpack and hash with no lock held,
        # then publish under the lock after checking the snapshot and the rooms are still as admitted.
        try:
            for sandbox in deferred.sandboxes:
                self._unpack_snapshot(
                    deferred.entry[0], sandbox.root, deferred.digest, deferred.expected_bytes, deferred.disk_cap
                )
            with self._lock:
                docs = self._publish_deferred(deferred)
                if idempotency is not None:
                    self._idempotency[(api_key, idempotency)] = (body_digest, docs)
            return docs
        except BaseException:
            with self._lock:
                for sandbox in deferred.sandboxes:
                    if self._sandboxes.get(sandbox.id) is sandbox and sandbox.state == "creating":
                        del self._sandboxes[sandbox.id]
            for sandbox in deferred.sandboxes:
                shutil.rmtree(sandbox.root, ignore_errors=True)
            raise
        finally:
            if idempotency is not None:
                with self._lock:
                    self._idem_inflight.discard((api_key, idempotency))

    def _publish_deferred(self, d: _DeferredFork) -> dict[str, Any]:
        """Self._lock held. The fork's files are in place: check the snapshot and the rooms, then run them."""
        if self._snapshots.get(d.entry[1].snapshot_id) is not d.entry:
            raise SandboxOpError("snapshot_corrupt", 409, "the snapshot changed while it was unpacked")
        for sandbox in d.sandboxes:
            if self._sandboxes.get(sandbox.id) is not sandbox or sandbox.state != "creating":
                raise SandboxOpError("sandbox_deleting", 409, f"sandbox {sandbox.id} was removed while it was created")
        for sandbox in d.sandboxes:
            sandbox.state = "running"
            sandbox.unpacking = False
            sandbox.started_at = d.now
            self._touch(sandbox)  # the unpack may have outlasted a short idle window
        if len(d.sandboxes) == 1:
            return self._get_doc(d.sandboxes[0])
        return {"sandboxes": [self._get_doc(s) for s in d.sandboxes], "count": len(d.sandboxes)}

    def _create_locked(self, request: CreateSandboxRequest, api_key: str | None) -> Any:
        # §3.10/§3.11 pacing: at most ``creates_per_minute`` sandbox-creates in any
        # trailing 60-second window (a fork of N counts as N creates), per API key.
        now = _now()
        window_start = now - timedelta(seconds=60)
        rate_key = api_key or ""
        times = [t for t in self._create_times_by_key.get(rate_key, []) if t > window_start]
        if len(times) + request.count > self._creates_per_minute:
            raise SandboxOpError(
                "create_rate_exceeded",
                429,
                f"create pacing exceeded ({self._creates_per_minute}/min)",
                retry_after=1,
            )
        self._create_times_by_key[rate_key] = times
        # Keep legacy global list for status metrics (sum of buckets).
        self._create_times = [t for bucket in self._create_times_by_key.values() for t in bucket if t > window_start]
        key_record = self._keys.get(api_key) if api_key else None
        decision = api.evaluate_quota(
            request,
            limits=self._limits,
            usage=self._usage_now(),
            api_key=api_key,
            key_max_running=key_record.max_running if key_record is not None else None,
            key_usage=self._usage_now(api_key=api_key) if api_key else None,
        )
        if not decision.admitted:
            raise SandboxOpError(
                "quota_exhausted" if decision.reason != "key_subquota_exhausted" else "key_subquota_exhausted",
                429,
                "quota is full; retry later",
                retry_after=decision.retry_after_seconds or 1,
            )

        if request.snapshot_id is not None:
            snap = self._snapshots.get(request.snapshot_id)
            if snap is not None and not self._snapshot_visible(request.snapshot_id):
                snap = None  # another key's snapshot: as good as absent
            if snap is None and not looks_like_snapshot_id(request.snapshot_id):
                # §3.5: a fork may name the snapshot instead of its id
                # (Harbor CreateSandboxFromSnapshotParams(snapshot=name)). Never for an id-shaped reference.
                snap = next(((sid, r) for sid, (_, r) in self._snapshots.items()
                             if r.name == request.snapshot_id and self._snapshot_visible(sid)), None)
                if snap is not None:
                    snap = self._snapshots[snap[0]]
            if snap is None or self._snapshot_expired(snap[1]):
                # An expired snapshot is refused here, not left for the sweep: 404 like an unknown one.
                raise SandboxOpError("snapshot_not_found", 404, f"no snapshot {request.snapshot_id}")
        else:
            snap = None

        image_id = self._image_id_for(request)
        allow = os.environ.get("CATHEDRAL_SANDBOX_IMAGE_ALLOWLIST", "").strip()
        if allow and request.image is not None:
            allowed = {x.strip() for x in allow.split(",") if x.strip()}
            ref = request.image.image
            if ref not in allowed:
                raise SandboxOpError(
                    "image_not_allowed",
                    403,
                    f"image {ref!r} is not in CATHEDRAL_SANDBOX_IMAGE_ALLOWLIST",
                )
        created: list[_Sandbox] = []
        try:
            for _ in range(request.count):
                sandbox = self._materialize(request, now, api_key, image_id, snap, defer=snap is not None)
                created.append(sandbox)
        except BaseException:
            # One failed fork fails the batch: no record and no folder of it is left.
            for sandbox in created:
                self._sandboxes.pop(sandbox.id, None)
                shutil.rmtree(sandbox.root, ignore_errors=True)
            raise
        self._create_times_by_key.setdefault(rate_key, []).extend(now for _ in created)
        self._create_times.extend(now for _ in created)
        if snap is not None:
            stored = self._snapshot_capture.get(snap[1].snapshot_id) or {}
            result = stored.get("result") or {}
            return _DeferredFork(
                created, snap, result.get("work_archive_sha256"), result.get("work_archive_bytes"),
                stored.get("disk_cap_bytes"), now,
            )
        if len(created) == 1:
            return self._get_doc(created[0])
        return {"sandboxes": [self._get_doc(s) for s in created], "count": len(created)}

    @staticmethod
    def _snapshot_expired(rec: SnapshotRecord) -> bool:
        return rec.created_at is not None and _now() - rec.created_at >= timedelta(seconds=rec.ttl_seconds)

    def _image_id_for(self, request: CreateSandboxRequest) -> str | None:
        if request.build is not None:
            # §3.9: built images are cached by content hash; a rebuild is a no-op.
            return "img_" + request.build.content_hash.split(":")[1][:16]
        if request.image is not None:
            ref = request.image.image
            tmpl = self._templates.get(ref)
            if tmpl is not None:
                caller = self._caller_key()
                if (
                    caller is not None
                    and tmpl.owner_api_key is not None
                    and tmpl.owner_api_key != caller
                ):
                    raise SandboxOpError(
                        "template_not_found",
                        404,
                        f"no template {ref}",
                    )
                if tmpl.status != "READY":
                    raise SandboxOpError(
                        "template_not_ready",
                        409,
                        f"template {ref} is {tmpl.status}",
                    )
                self._images.setdefault(
                    tmpl.image_ref,
                    {"cached": True, "size_bytes": 0, "digest": None},
                )
                return tmpl.image_ref
            self._images.setdefault(
                ref, {"cached": True, "size_bytes": 0, "digest": request.image.digest}
            )
            return "img_" + uuid.uuid4().hex[:12]
        return None

    def _materialize(
        self, request: CreateSandboxRequest, now: datetime, api_key: str | None, image_id: str | None, snap,
        defer: bool = False,
    ) -> _Sandbox:
        sid = "sbx_" + uuid.uuid4().hex[:12]
        root = self._base / sid
        root.mkdir(parents=True, exist_ok=True)
        (root / "work").mkdir(exist_ok=True)
        sandbox = _Sandbox(
            id=sid,
            root=root,
            state="creating" if defer else "running",
            unpacking=defer,
            created_at=now,
            expires_at=now + timedelta(seconds=request.ttl_seconds),
            ttl_seconds=request.ttl_seconds,
            resources=request.resources,
            network_mode=request.network.mode,
            network_allow=tuple(request.network.allow),
            labels=dict(request.labels),
            env=dict(request.env),
            api_key=api_key,
            image_id=image_id,
            snapshot_id=request.snapshot_id,
            started_at=now,
            idle_timeout_seconds=request.idle_timeout_seconds,
            last_activity_at=now,
        )
        self._sandboxes[sid] = sandbox
        return sandbox

    # ------------------------------------------------------------------ §3.1 read / wait
    def get(self, sandbox_id: str) -> dict[str, Any]:
        with self._lock:
            try:
                sandbox = self._require_active(sandbox_id)
            except SandboxOpError as exc:
                ended = self._ended_visible_locked(sandbox_id) if exc.code == "sandbox_not_found" else None
                if ended is None:
                    raise
                raise SandboxOpError(exc.code, exc.http_status, str(exc), detail=ended) from None
        if self._disk_background:
            self._disk_for_read([sandbox], max_age=_DISK_BG_GET_MAX_AGE, wait=self._disk_get_wait)
        else:
            self._refresh_disk([sandbox], max_age=0.0)
        with self._lock:
            return self._get_doc(self._require_active(sandbox_id))

    def wait(self, sandbox_id: str, timeout_seconds: int) -> dict[str, Any]:
        with self._lock:
            sandbox = self._require_active(sandbox_id)
            if sandbox.state != "creating":
                return self._get_doc(sandbox)
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            with self._lock:
                sandbox = self._require_active(sandbox_id)
                if sandbox.state in ("running", "failed"):
                    return self._get_doc(sandbox)
            time.sleep(0.05)
        raise SandboxOpError("wait_timeout", 408, f"sandbox {sandbox_id} not ready in {timeout_seconds}s")

    def _get_doc(self, sandbox: _Sandbox) -> dict[str, Any]:
        metrics = Metrics(
            cpu_seconds=round(sandbox.cpu_seconds, 3),
            memory_peak_bytes=sandbox.memory_peak_bytes,
            disk_bytes=sandbox.disk_bytes,
            network_bytes=sandbox.network_bytes,
            started_at=sandbox.started_at,
            deleted_at=sandbox.deleted_at,
        )
        doc = {
            "id": sandbox.id,
            "state": sandbox.state,
            "image_id": sandbox.image_id,
            "snapshot_id": sandbox.snapshot_id,
            "created_at": sandbox.created_at.isoformat(),
            "expires_at": sandbox.expires_at.isoformat(),
            "ttl_seconds": sandbox.ttl_seconds,
            "idle_timeout_seconds": sandbox.idle_timeout_seconds,
            "resources": {
                "vcpu": sandbox.resources.vcpu,
                "memory_gib": sandbox.resources.memory_gib,
                "disk_gib": sandbox.resources.disk_gib,
            },
            "network": {"mode": sandbox.network_mode, "allow": list(sandbox.network_allow)},
            "labels": dict(sandbox.labels),
            "env_keys": sorted(sandbox.env),  # §3.17: names only, never values
            "metrics": metrics.to_document(),
        }
        if self._disk_background:
            # AB#1204: disk_bytes may be up to CATHEDRAL_SANDBOX_DISK_MAX_AGE
            # seconds old (longer for a room whose walk passes its time limit);
            # this says when it was measured. None: not measured yet (disk_bytes 0).
            doc["metrics"] = {
                **doc["metrics"],
                "disk_bytes_measured_at": sandbox.disk_measured_at.isoformat() if sandbox.disk_measured_at else None,
            }
        if sandbox.exposed:
            doc["exposed"] = {str(p): u for p, u in sandbox.exposed.items()}
        return doc

    # ------------------------------------------------------------------ §3.2 exec / processes
    @staticmethod
    def _guest_env(sandbox: _Sandbox, request_env: Mapping[str, str] | None = None) -> dict[str, str]:
        """Build guest env without inheriting host secrets (CATHEDRAL_*, cloud keys, etc.)."""
        env: dict[str, str] = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin"),
            "HOME": str(sandbox.root),
            "LANG": os.environ.get("LANG", "C.UTF-8"),
            "TERM": os.environ.get("TERM", "xterm"),
        }
        env.update(sandbox.env)
        if request_env:
            env.update(dict(request_env))
        return env

    def _run(self, sandbox: _Sandbox, request: ExecRequest) -> tuple[int, bytes, bytes, bool, float]:
        argv = list(request.argv)
        cwd = str(self._host(sandbox, request.cwd)) if request.cwd else str(sandbox.root / "work")
        os.makedirs(cwd, exist_ok=True)
        env = self._guest_env(sandbox, request.env)
        stdin = request.stdin.encode() if request.stdin is not None else None
        proc = subprocess.Popen(
            argv, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, start_new_session=True,
        )
        timed_out = False
        t0 = time.perf_counter()
        try:
            out, err = proc.communicate(input=stdin, timeout=request.timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
            out, err = proc.communicate()
        duration = (time.perf_counter() - t0) * 1000
        return proc.returncode, out or b"", err or b"", timed_out, duration

    def exec(self, sandbox_id: str, request: ExecRequest) -> ExecResult:
        with self._lock:
            sandbox = self._require_running(sandbox_id)
        code, out, err, timed_out, duration = self._run(sandbox, request)
        sandbox_api_cap = api.STDOUT_CAP_BYTES
        truncated = len(out) > sandbox_api_cap or len(err) > sandbox_api_cap
        out = out[:sandbox_api_cap]
        err = err[:sandbox_api_cap]
        peak_rss = _child_peak_rss_bytes()
        with self._lock:
            sandbox.cpu_seconds += duration / 1000
            sandbox.network_bytes += len(out) + len(err)
            sandbox.memory_peak_bytes = max(sandbox.memory_peak_bytes, peak_rss)
            self._touch(sandbox)
            if not request.sealed:
                # A sealed exec's command and output reach only its client (sealed answer).
                sandbox.exec_history.append(
                    ExecRecord(command=_render_cmd(request), exit_code=code, duration_ms=int(duration), at=_now())
                )
                sandbox.container_stdout.extend(out)
                sandbox.container_stderr.extend(err)
        return ExecResult(
            exit_code=code,
            stdout=out.decode("utf-8", "replace"),
            stderr=err.decode("utf-8", "replace"),
            duration_ms=int(duration),
            timed_out=timed_out,
            truncated=truncated,
        )

    def start_process(self, sandbox_id: str, request: ExecRequest) -> ProcessHandle:
        with self._lock:
            sandbox = self._require_running(sandbox_id)
            pid = "proc_" + uuid.uuid4().hex[:10]
            logpath = sandbox.root / f".process-{pid}.log"
            cwd = str(self._host(sandbox, request.cwd)) if request.cwd else str(sandbox.root / "work")
            os.makedirs(cwd, exist_ok=True)
            # A background process must outlive the call that started it (§3.2).
            handle = subprocess.Popen(
                list(request.argv), cwd=cwd, env=self._guest_env(sandbox, request.env),
                stdout=open(logpath, "wb"), stderr=subprocess.STDOUT, start_new_session=True,
            )
            sandbox.processes[pid] = (handle, logpath)
            return ProcessHandle(process_id=pid, argv=tuple(request.argv), running=handle.poll() is None)

    def process_logs(self, sandbox_id: str, process_id: str) -> str:
        with self._lock:
            sandbox = self._require_active(sandbox_id)
            entry = sandbox.processes.get(process_id)
            if entry is None:
                raise SandboxOpError("process_not_found", 404, f"no process {process_id}")
            return entry[1].read_bytes().decode("utf-8", "replace") if entry[1].exists() else ""

    def process_logs_page(
        self, sandbox_id: str, process_id: str, *, offset: int | None = None, limit: int | None = None
    ) -> dict[str, Any]:
        """One page of a background process's log from a byte offset (AB#419)."""
        offset, limit = validated_log_page(offset, limit)
        with self._lock:
            sandbox = self._require_active(sandbox_id)
            entry = sandbox.processes.get(process_id)
            if entry is None:
                raise SandboxOpError("process_not_found", 404, f"no process {process_id}")
            path = entry[1]
        try:
            with open(path, "rb") as fh:
                page = read_log_page(fh, os.fstat(fh.fileno()).st_size, offset, limit)
        except FileNotFoundError:
            page = read_log_page(None, 0, offset, limit)
        return {"process_id": process_id, **page}

    def stop_process(self, sandbox_id: str, process_id: str) -> None:
        with self._lock:
            sandbox = self._require_active(sandbox_id)
            entry = sandbox.processes.get(process_id)
            if entry is None:
                raise SandboxOpError("process_not_found", 404, f"no process {process_id}")
            handle = entry[0]
            if handle.poll() is None:
                try:
                    os.killpg(os.getpgid(handle.pid), signal.SIGTERM)
                except (ProcessLookupError, PermissionError):
                    handle.terminate()

    # ------------------------------------------------------------------ §3.3 files / tar / stat
    def _begin_api_write(self, sandbox_id: str) -> _Sandbox:
        """Admit one write from outside the room, or refuse it while the room is being captured (AB#604).

        Call with self._lock held. The caller must call _end_api_write when the write is over.
        """
        sandbox = self._require_running(sandbox_id)
        self._begin_room_op(sandbox_id)
        return sandbox

    def _begin_room_op(self, sandbox_id: str) -> None:
        """Count one operation that changes the room from outside (a write, a freeze, a thaw), or refuse
        it while the room is being captured. self._lock held: admission and the capture's wait share it,
        so there is no window between "none in flight" and "refused"."""
        if sandbox_id in self._captures:
            raise SandboxOpError(
                "snapshot_in_progress", 409, f"sandbox {sandbox_id} is being snapshotted; changes resume when it ends"
            )
        self._writes_in_flight[sandbox_id] = self._writes_in_flight.get(sandbox_id, 0) + 1

    @contextlib.contextmanager
    def room_op(self, sandbox_id: str):
        """Hold a room against a capture for the length of one engine call (freeze or thaw)."""
        with self._lock:
            self._require_active(sandbox_id)
            self._begin_room_op(sandbox_id)
        try:
            yield
        finally:
            self._end_api_write(sandbox_id)

    def is_frozen(self, sandbox_id: str) -> bool:
        with self._lock:
            sandbox = self._sandboxes.get(sandbox_id)
            return sandbox is not None and sandbox.state == "frozen"

    def _end_api_write(self, sandbox_id: str) -> None:
        with self._lock:
            left = self._writes_in_flight.get(sandbox_id, 0) - 1
            if left > 0:
                self._writes_in_flight[sandbox_id] = left
            else:
                self._writes_in_flight.pop(sandbox_id, None)
            self._writes_done.notify_all()

    def write_file(self, sandbox_id: str, path: str, data: bytes, mode: int | None) -> None:
        with self._lock:
            sandbox = self._begin_api_write(sandbox_id)
        try:
            with self._lock:
                self._touch(sandbox)
            self._check_disk_room(sandbox, extra_bytes=len(data), replacing=path)
            self._host(sandbox, path)
            with _disk_full_is_413(sandbox):
                # O_NONBLOCK: a FIFO the room planted at *path* must not hold this
                # thread until a reader appears. With no reader the open fails with
                # ENXIO; with one it opens and the S_ISREG check below refuses it.
                try:
                    fd = _open_beneath(
                        sandbox.root, path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NONBLOCK, make_dirs=True
                    )
                except SandboxOpError as exc:
                    cause = exc.__cause__
                    if isinstance(cause, OSError) and cause.errno == errno.ENXIO:
                        raise SandboxOpError("not_a_file", 400, f"{path} is not a regular file") from None
                    raise
                with os.fdopen(fd, "wb") as fh:
                    if not stat.S_ISREG(os.fstat(fd).st_mode):
                        raise SandboxOpError("not_a_file", 400, f"{path} is not a regular file")
                    fh.write(data)
                    if mode is not None:
                        os.fchmod(fd, mode)
        finally:
            self._end_api_write(sandbox_id)

    def read_file(self, sandbox_id: str, spec: FileGet) -> tuple[bytes, int]:
        with self._lock:
            sandbox = self._require_active(sandbox_id)
            self._touch(sandbox)
        self._host(sandbox, spec.path)
        try:
            fd = _open_beneath(sandbox.root, spec.path, os.O_RDONLY | os.O_NONBLOCK)
        except FileNotFoundError:
            raise SandboxOpError("file_not_found", 404, f"no file {spec.path}") from None
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise SandboxOpError("file_not_found", 404, f"no file {spec.path}")
            total = st.st_size
            # §3.3: ?max_bytes= past the cap is a 413 (the whole file is too big to return).
            if spec.max_bytes is not None and total > spec.max_bytes:
                raise SandboxOpError("file_too_large", 413, f"{spec.path} is {total} bytes, over max_bytes {spec.max_bytes}")
            if spec.range_start is not None:
                fh.seek(spec.range_start)
                length = (spec.range_end - spec.range_start + 1) if spec.range_end is not None else None
                return fh.read(length), total
            return fh.read(), total

    def list_directory(self, sandbox_id: str, path: str) -> list[dict[str, str]]:
        """List plain entries through a directory fd, without following room links."""
        with self._lock:
            sandbox = self._require_active(sandbox_id)
            self._touch(sandbox)
        self._host(sandbox, path)
        try:
            fd = _open_beneath(sandbox.root, path, os.O_RDONLY | os.O_DIRECTORY)
        except FileNotFoundError:
            raise SandboxOpError("directory_not_found", 404, f"no directory {path}") from None
        entries: list[dict[str, str]] = []
        try:
            with os.scandir(fd) as scan:
                scanned = 0
                for entry in scan:
                    scanned += 1
                    if scanned > 1000:
                        raise SandboxOpError(
                            "directory_too_large", 413, "directory has more than 1000 entries"
                        )
                    # Links and special files are not navigable through this API.
                    if entry.is_dir(follow_symlinks=False):
                        kind = "directory"
                    elif entry.is_file(follow_symlinks=False):
                        kind = "file"
                    else:
                        continue
                    entries.append({"name": entry.name, "kind": kind})
        finally:
            os.close(fd)
        return sorted(entries, key=lambda entry: entry["name"])

    def make_directory(self, sandbox_id: str, path: str) -> bool:
        """Create one directory beneath /work, without following room links."""
        parent, name = _work_entry_parent(path)
        # A capture refuses and waits for every write from outside the room (AB#604).
        with self._lock:
            sandbox = self._begin_api_write(sandbox_id)
            self._touch(sandbox)
        try:
            return self._make_directory_admitted(sandbox, path, parent, name)
        finally:
            self._end_api_write(sandbox_id)

    def _make_directory_admitted(self, sandbox: _Sandbox, path: str, parent: str, name: str) -> bool:
        try:
            parent_fd = _open_beneath(sandbox.root, parent, os.O_RDONLY | os.O_DIRECTORY)
        except FileNotFoundError:
            raise SandboxOpError("directory_not_found", 404, f"no directory {parent}") from None
        try:
            try:
                os.mkdir(name, 0o755, dir_fd=parent_fd)
            except FileExistsError:
                try:
                    entry = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                except FileNotFoundError:
                    raise SandboxOpError("entry_changed", 409, f"entry {path} changed during create") from None
                if stat.S_ISDIR(entry.st_mode):
                    return False
                raise SandboxOpError("entry_exists", 409, f"{path} is not a plain directory") from None
        finally:
            os.close(parent_fd)
        return True

    def remove_entry(self, sandbox_id: str, path: str) -> bool:
        """Remove one plain file or empty directory by path; never recurse."""
        parent, name = _work_entry_parent(path)
        # A capture refuses and waits for every write from outside the room (AB#604).
        with self._lock:
            sandbox = self._begin_api_write(sandbox_id)
            self._touch(sandbox)
        try:
            return self._remove_entry_admitted(sandbox, path, parent, name)
        finally:
            self._end_api_write(sandbox_id)

    def _remove_entry_admitted(self, sandbox: _Sandbox, path: str, parent: str, name: str) -> bool:
        try:
            parent_fd = _open_beneath(sandbox.root, parent, os.O_RDONLY | os.O_DIRECTORY)
        except FileNotFoundError:
            raise SandboxOpError("directory_not_found", 404, f"no directory {parent}") from None
        try:
            try:
                entry = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                return False
            if stat.S_ISDIR(entry.st_mode):
                try:
                    os.rmdir(name, dir_fd=parent_fd)
                except OSError as exc:
                    if exc.errno == errno.ENOENT:
                        return False
                    if exc.errno in (errno.ENOTEMPTY, errno.EEXIST):
                        raise SandboxOpError("directory_not_empty", 409, f"directory {path} is not empty") from exc
                    raise SandboxOpError("entry_changed", 409, f"entry {path} changed during delete") from exc
            elif stat.S_ISREG(entry.st_mode):
                try:
                    os.unlink(name, dir_fd=parent_fd)
                except FileNotFoundError:
                    return False
                except OSError as exc:
                    raise SandboxOpError("entry_changed", 409, f"entry {path} changed during delete") from exc
            else:
                raise SandboxOpError("entry_not_plain", 409, f"{path} is not a plain file or directory")
        finally:
            os.close(parent_fd)
        return True

    def write_tar(self, sandbox_id: str, path: str, tarball: bytes) -> None:
        with self._lock:
            sandbox = self._begin_api_write(sandbox_id)
        try:
            with self._lock:
                self._touch(sandbox)
            # Bound by compressed size as a conservative pre-check; post-extract
            # recheck catches expansion past disk_gib.
            self._check_disk_room(sandbox, extra_bytes=len(tarball), replacing=None)
            self._host(sandbox, path)

            added = 0
            base_fd = _ensure_dir_beneath(sandbox.root, path, create=True)
            try:
                with _disk_full_is_413(sandbox), tarfile.open(fileobj=io.BytesIO(tarball), mode="r:gz") as tf:
                    if self._disk_background:
                        # AB#1204: a cached size does not hold what this call unpacks; count it.
                        added = sum(m.size for m in tf.getmembers() if m.isreg())
                    _extract_tar_to_dirfd(tf, base_fd)
            finally:
                os.close(base_fd)
            with self._lock:
                sandbox = self._require_active(sandbox_id)
            self._check_disk_room(sandbox, extra_bytes=0, replacing=None, added_bytes=added)
        finally:
            self._end_api_write(sandbox_id)

    def read_tar(self, sandbox_id: str, spec: TarGet) -> bytes:
        with self._lock:
            sandbox = self._require_active(sandbox_id)
        self._host(sandbox, spec.path)
        try:
            source_fd = _ensure_dir_beneath(sandbox.root, spec.path, create=False)
        except FileNotFoundError:
            raise SandboxOpError("dir_not_found", 404, f"no directory {spec.path}") from None

        buf = io.BytesIO()
        excludes = set(spec.exclude)
        includes = set(spec.include)
        try:
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                _archive_dirfd_to_tar(tf, source_fd, "", excludes=excludes, includes=includes)
        finally:
            os.close(source_fd)
        return buf.getvalue()

    def stat(self, sandbox_id: str, path: str) -> StatResult:
        with self._lock:
            sandbox = self._require_active(sandbox_id)
        self._host(sandbox, path)
        try:
            fd = _open_beneath(sandbox.root, path, os.O_RDONLY | os.O_NONBLOCK)
        except FileNotFoundError:
            raise SandboxOpError("path_not_found", 404, f"no path {path}") from None
        try:
            st = os.fstat(fd)
        finally:
            os.close(fd)
        return StatResult(is_dir=stat.S_ISDIR(st.st_mode), is_file=stat.S_ISREG(st.st_mode),
                          size=st.st_size, mode=st.st_mode & 0o7777)

    # ------------------------------------------------------------------ §3.5 snapshot / fork primitives
    def snapshot(self, sandbox_id: str, *, ttl_seconds: int | None = None, name: str | None = None, labels: dict[str, str] | None = None) -> str:
        """Capture /work to a tar (no image: the in-memory runtime has none). DockerGuestProvider drives
        the same begin / write / finish steps around its pause and commit."""
        done, capture = self.begin_snapshot(sandbox_id, ttl_seconds=ttl_seconds, name=name, labels=labels)
        if capture is None:
            return done  # type: ignore[return-value]
        try:
            self.wait_for_api_writes(capture)
            size = self.write_snapshot_archive(capture)
            return self.finish_snapshot(
                capture, size_bytes=size, work_archive_bytes=size, work_archive_sha256=self.hash_snapshot_archive(capture)
            )
        finally:
            self.abort_snapshot(capture)

    @property
    def count_base_bytes(self) -> bool:
        """Whether deduplicated pinned base-image bytes count against the snapshot byte cap."""
        return self._count_base_bytes

    def begin_snapshot(
        self,
        sandbox_id: str,
        *,
        ttl_seconds: int | None = None,
        name: str | None = None,
        labels: dict[str, str] | None = None,
        base_image_key: str | None = None,
        base_image_bytes: int = 0,
    ) -> tuple[str | None, SnapshotCapture | None]:
        """Start a capture: check, reserve the id and the name, and close the room to API writes.

        Returns (operation id, None) for a repeat of a finished capture from the same room, else
        (None, capture). Nothing is recorded as a snapshot until finish_snapshot.
        """
        if ttl_seconds is None:
            ttl_seconds = api.SNAPSHOT_TTL_DEFAULT_SECONDS
        if not (1 <= ttl_seconds <= api.SNAPSHOT_TTL_MAX_SECONDS):
            raise SandboxContractError(
                "invalid_ttl", f"snapshot ttl_seconds must be between 1 and {api.SNAPSHOT_TTL_MAX_SECONDS}"
            )
        with self._lock:
            self._sweep_snapshots_locked()
            name_key = (self._caller_key(), name) if name else None
            if name_key is not None:
                if name_key in self._reserved_names:
                    raise SandboxOpError("snapshot_in_progress", 409, f"a snapshot named {name!r} is being captured")
                # §3.5: named snapshots are get-or-create -- the same room asking again gets the stored
                # record. Another room asking for the name is refused, never given the first room's record.
                for sid, (_, rec) in self._snapshots.items():
                    if rec.name == name and self._snapshot_visible(sid):
                        stored = self._snapshot_capture[sid]
                        if stored["source_sandbox_id"] != sandbox_id:
                            raise SandboxOpError(
                                "snapshot_name_taken", 409, f"a snapshot named {name!r} already exists from another room"
                            )
                        op_id = api.operation_id()
                        self._operations[op_id] = {"status": "done", "result": dict(stored["result"])}
                        return op_id, None
            sandbox = self._require_active(sandbox_id)
            if sandbox_id in self._captures:
                raise SandboxOpError("snapshot_in_progress", 409, f"sandbox {sandbox_id} is already being snapshotted")
            # The store's room before the tar starts: stored bytes plus what captures in flight may still
            # write (plus in-flight imports and deduplicated pinned base-image bytes only when
            # count_base_bytes is enabled, keeping switch-OFF cap math identical to main).
            # This capture may write up to the smaller of its room's disk and what is left.
            base_bytes = max(0, int(base_image_bytes))
            extra_base = (base_image_key, base_bytes) if base_image_key and base_bytes > 0 else None
            left = self._max_snapshot_bytes - self._used_snapshot_bytes_locked(
                extra_base=extra_base, include_captures=True, include_imports=self._count_base_bytes
            )
            each = sandbox.resources.disk_gib << 30
            # A capture that starts while another runs must fit its whole cap; a lone one is cut at what is left.
            if len(self._snapshots) + len(self._captures) >= self._max_snapshots or left <= 0 or (self._captures and left < each):
                raise SandboxOpError(
                    "snapshot_store_sold_out", 429, "the snapshot store is sold out; try again later", retry_after=30
                )
            snap_id = "snap_" + uuid.uuid4().hex[:12]
            capture = SnapshotCapture(
                snapshot_id=snap_id, sandbox_id=sandbox_id, path=self._snapshot_tar_path(snap_id), work=sandbox.root / "work",
                ttl_seconds=ttl_seconds, name=name or None, labels=dict(labels or {}), api_key=sandbox.api_key,
                name_key=name_key, max_bytes=min(each, left), store_limited=left < each, disk_cap=each, was_frozen=sandbox.state == "frozen",
                env_names=tuple(sorted(sandbox.env)),
                base_image_key=base_image_key if extra_base is not None else None,
                base_image_bytes=base_bytes if extra_base is not None else 0,
            )
            self._captures[sandbox_id] = capture  # from here new API writes to the room answer 409
            if name_key is not None:
                self._reserved_names[name_key] = snap_id
            return None, capture

    def _stored_bytes_locked(self) -> int:
        return sum(rec.size_bytes for _, rec in self._snapshots.values())

    def _pinned_base_bytes_locked(
        self,
        *,
        extra_base: tuple[str, int] | None = None,
        include_captures: bool = False,
        include_imports: bool = False,
    ) -> int:
        """Deduplicated sum of pinned base-image bytes across live snapshots (and optionally in-flight captures/imports)."""
        bases: dict[str, int] = {}
        for sid in self._snapshots:
            info = self._snapshot_base.get(sid)
            if info is not None and info[0] and info[1] > 0:
                bases[info[0]] = max(bases.get(info[0], 0), info[1])
        if include_captures:
            for cap in self._captures.values():
                if cap.base_image_key and cap.base_image_bytes > 0:
                    bases[cap.base_image_key] = max(bases.get(cap.base_image_key, 0), cap.base_image_bytes)
        if include_imports:
            for key, size in self._imports_base.values():
                if key and size > 0:
                    bases[key] = max(bases.get(key, 0), size)
        if extra_base is not None and extra_base[0] and extra_base[1] > 0:
            bases[extra_base[0]] = max(bases.get(extra_base[0], 0), extra_base[1])
        return sum(bases.values())

    def _used_snapshot_bytes_locked(
        self,
        *,
        extra_size: int = 0,
        extra_base: tuple[str, int] | None = None,
        include_captures: bool = False,
        include_imports: bool = False,
    ) -> int:
        """Total bytes counted against _max_snapshot_bytes under self._lock."""
        used = self._stored_bytes_locked() + extra_size
        if include_captures:
            used += sum(c.max_bytes for c in self._captures.values())
        if include_imports:
            used += sum(self._imports_in_flight.values())
        if self._count_base_bytes:
            used += self._pinned_base_bytes_locked(
                extra_base=extra_base, include_captures=include_captures, include_imports=include_imports
            )
        return used

    def wait_for_api_writes(self, capture: SnapshotCapture) -> None:
        """Wait, bounded, for API writes that were in flight when the capture started."""
        deadline = time.monotonic() + self._snapshot_write_wait
        with self._lock:
            while self._writes_in_flight.get(capture.sandbox_id, 0) > 0:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise SandboxOpError(
                        "snapshot_writes_pending", 503, f"writes to sandbox {capture.sandbox_id} did not finish in time", retry_after=5
                    )
                self._writes_done.wait(left)

    def write_snapshot_archive(self, capture: SnapshotCapture) -> int:
        """Tar /work to the capture's path. Runs outside the provider lock, stops at the byte cap and at
        the tar deadline. Returns the archive size.

        When durable snapshot storage is enabled (``self._snapshot_dir`` is set), writes to a
        same-directory 0600 temp file (``O_NOFOLLOW``) and atomically renames into place so a
        crash mid-capture never leaves a partial ``<id>.tar.gz`` behind.
        """
        too_large = (
            SandboxOpError("snapshot_store_sold_out", 429, "the snapshot store is sold out; try again later", retry_after=30)
            if capture.store_limited
            else SandboxOpError("snapshot_too_large", 413, f"the /work archive is over the room's disk ({capture.max_bytes} bytes)")
        )
        if self._snapshot_dir is None:
            try:
                _write_work_archive(
                    capture.work, capture.path, max_bytes=capture.max_bytes,
                    deadline=time.monotonic() + self._snapshot_tar_timeout,
                )
                size = capture.path.stat().st_size
            except SandboxOpError as exc:
                raise too_large if exc.code == "snapshot_too_large" else exc
            except (OSError, tarfile.TarError) as exc:
                raise SandboxOpError("snapshot_failed", 502, f"could not archive /work: {exc}"[:300]) from exc
            if size > capture.max_bytes:  # a writer that ignored the cap
                raise too_large
            return size

        parent = capture.path.parent
        tmp_path = parent / f".{capture.path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        renamed = False
        with self._lock:
            capture.tmp_path = tmp_path
        try:
            if self._snapshot_dir.is_symlink() or parent.is_symlink():
                raise OSError(f"refusing symlink snapshot directory: {parent}")
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            pre_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            pre_fd = os.open(tmp_path, pre_flags, 0o600)
            try:
                try:
                    os.fchmod(pre_fd, 0o600)
                except (AttributeError, OSError):
                    pass
            finally:
                os.close(pre_fd)

            _write_work_archive(
                capture.work, tmp_path, max_bytes=capture.max_bytes,
                deadline=time.monotonic() + self._snapshot_tar_timeout,
            )

            verify_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            vfd = os.open(tmp_path, verify_flags)
            try:
                st = os.fstat(vfd)
                if not stat.S_ISREG(st.st_mode):
                    raise OSError(f"snapshot temp archive is not a regular file: {tmp_path}")
                try:
                    os.fchmod(vfd, 0o600)
                except (AttributeError, OSError):
                    pass
                try:
                    os.fsync(vfd)
                except OSError:
                    pass
                size = st.st_size
            finally:
                os.close(vfd)

            if size > capture.max_bytes:  # a writer that ignored the cap
                raise too_large
            if capture.path.is_symlink():
                raise OSError(f"refusing symlink snapshot destination: {capture.path}")
            os.replace(tmp_path, capture.path)
            renamed = True
            fsync_dir(parent)
            return size
        except SandboxOpError as exc:
            raise too_large if exc.code == "snapshot_too_large" else exc
        except (OSError, tarfile.TarError) as exc:
            raise SandboxOpError("snapshot_failed", 502, f"could not archive /work: {exc}"[:300]) from exc
        finally:
            if not renamed:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            with self._lock:
                if capture.tmp_path == tmp_path:
                    capture.tmp_path = None

    def hash_snapshot_archive(self, capture: SnapshotCapture) -> str:
        return _sha256_file(capture.path)

    def snapshot_is_capturing(self, sandbox_id: str) -> bool:
        with self._lock:
            return sandbox_id in self._captures

    def finish_snapshot(
        self, capture: SnapshotCapture, *, size_bytes: int, work_archive_bytes: int, work_archive_sha256: str,
        extra: Mapping[str, Any] | None = None, publish: Callable[[], None] | None = None,
        base_image_key: str | None = None, base_image_bytes: int | None = None,
    ) -> str:
        """Write the record in one step. It is complete here and never changed after.

        *publish* runs under the same lock hold, so whatever else must become visible with the record
        (the guest's image map) does so at the same moment. Nothing that can fail runs after the insert
        except *publish*, and a failure there rolls the insert back.
        """
        with self._lock:
            sandbox = self._require_active(capture.sandbox_id)  # a room deleted meanwhile: 409/404, no record
            if self._count_base_bytes:
                if capture.disk_cap and size_bytes > capture.disk_cap:
                    raise SandboxOpError("snapshot_too_large", 413, f"the snapshot is {size_bytes} bytes, over the room's disk ({capture.disk_cap})")
                if size_bytes > capture.max_bytes:
                    if capture.store_limited:
                        raise SandboxOpError(
                            "snapshot_store_sold_out", 429, "the snapshot store is sold out; try again later", retry_after=30
                        )
                    raise SandboxOpError("snapshot_too_large", 413, f"the snapshot is {size_bytes} bytes, over the room's disk ({capture.max_bytes})")
            elif size_bytes > capture.max_bytes:
                raise SandboxOpError("snapshot_too_large", 413, f"the snapshot is {size_bytes} bytes, over the room's disk ({capture.max_bytes})")
            eff_base_key = base_image_key if base_image_key is not None else capture.base_image_key
            eff_base_bytes = max(0, int(base_image_bytes if base_image_bytes is not None else capture.base_image_bytes))
            extra_base = (eff_base_key, eff_base_bytes) if eff_base_key and eff_base_bytes > 0 else None
            if len(self._snapshots) >= self._max_snapshots or self._used_snapshot_bytes_locked(
                extra_size=size_bytes, extra_base=extra_base
            ) > self._max_snapshot_bytes:
                raise SandboxOpError(
                    "snapshot_store_sold_out", 429, "the snapshot store is sold out; try again later", retry_after=30
                )
            record = SnapshotRecord(
                snapshot_id=capture.snapshot_id, size_bytes=size_bytes, ttl_seconds=capture.ttl_seconds, created_at=_now(),
                name=capture.name, labels=dict(capture.labels),
            )
            result = {
                "snapshot_id": capture.snapshot_id, "size_bytes": size_bytes, "work_archive_bytes": work_archive_bytes,
                "work_archive_sha256": work_archive_sha256, "source_sandbox_id": capture.sandbox_id,
                **({"name": capture.name} if capture.name else {}), **dict(extra or {}),
            }
            op_id = api.operation_id()  # before the insert: the last thing that can fail
            sid = capture.snapshot_id
            self._snapshots[sid] = (capture.path, record)
            self._snapshot_owner[sid] = sandbox.api_key
            self._snapshot_capture[sid] = {
                "source_sandbox_id": capture.sandbox_id, "result": result, "disk_cap_bytes": capture.disk_cap,
            }
            if extra_base is not None:
                self._snapshot_base[sid] = extra_base
            self._operations[op_id] = {"status": "done", "result": dict(result)}
            try:
                if publish is not None:
                    publish()
            except BaseException:
                self._snapshots.pop(sid, None)
                self._snapshot_owner.pop(sid, None)
                self._snapshot_capture.pop(sid, None)
                self._snapshot_base.pop(sid, None)
                self._operations.pop(op_id, None)
                raise
            capture.done = True
            self._end_capture_locked(capture)
            return op_id

    def capture_snapshot_ids(self) -> set[str]:
        """Ids of captures in flight: their images are not a reaper's to remove."""
        with self._lock:
            return {c.snapshot_id for c in self._captures.values()}

    def active_snapshot_tar_names(self) -> set[str]:
        """Tar and temp filenames currently owned by live snapshots, active captures, or imports."""
        with self._lock:
            names: set[str] = set()
            for cap in self._captures.values():
                names.add(cap.path.name)
                if cap.tmp_path is not None:
                    names.add(cap.tmp_path.name)
            for sid in self._imports_in_flight:
                names.add(f"{sid}.tar.gz")
            for path, _ in self._snapshots.values():
                names.add(Path(path).name)
            return names

    def abort_snapshot(self, capture: SnapshotCapture) -> None:
        """End a capture that did not finish; after a finished one it releases nothing. Idempotent.
        The tar is removed after the lock is released."""
        with self._lock:
            self._end_capture_locked(capture)
            remove = not capture.done
            tmp_path = capture.tmp_path
            capture.tmp_path = None
        if remove:
            capture.path.unlink(missing_ok=True)
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def _end_capture_locked(self, capture: SnapshotCapture) -> None:
        if self._captures.get(capture.sandbox_id) is capture:
            del self._captures[capture.sandbox_id]
        if capture.name_key is not None and self._reserved_names.get(capture.name_key) == capture.snapshot_id:
            del self._reserved_names[capture.name_key]

    def _sweep_snapshots_locked(self) -> None:
        """§3.5: drop snapshots whose retention TTL has elapsed (deletes the tar)."""
        now = _now()
        expired = [
            sid
            for sid, (_, rec) in self._snapshots.items()
            if rec.created_at is not None and now - rec.created_at >= timedelta(seconds=rec.ttl_seconds)
        ]
        for sid in expired:
            path, _ = self._snapshots.pop(sid)
            self._snapshot_owner.pop(sid, None)
            self._snapshot_capture.pop(sid, None)
            self._snapshot_base.pop(sid, None)
            try:
                Path(path).unlink(missing_ok=True)
            except OSError:
                pass

    def list_snapshots(self, labels: Iterable[str] = (), *, owner: str | None = None) -> list[dict[str, Any]]:
        want = _parse_label_filters(labels)
        with self._lock:
            self._sweep_snapshots_locked()
            out = []
            for sid, (_, rec) in self._snapshots.items():
                if not self._snapshot_visible(sid):
                    continue
                if want and not all((rec.labels or {}).get(k) == v for k, v in want.items()):
                    continue
                out.append(
                    {
                        "snapshot_id": sid,
                        "size_bytes": rec.size_bytes,
                        "ttl_seconds": rec.ttl_seconds,
                        "created_at": rec.created_at.isoformat() if rec.created_at else None,
                        "name": rec.name,
                        "labels": dict(rec.labels or {}),
                    }
                )
            return out

    def delete_snapshot(self, snapshot_id: str, *, owner: str | None = None) -> bool:
        with self._lock:
            if snapshot_id not in self._snapshots or not self._snapshot_visible(snapshot_id):
                return False
            meta = self._snapshots.pop(snapshot_id)
            self._snapshot_owner.pop(snapshot_id, None)
            self._snapshot_capture.pop(snapshot_id, None)
            self._snapshot_base.pop(snapshot_id, None)
            Path(meta[0]).unlink(missing_ok=True)
            return True

    def _snapshot_digest(self, snapshot_id: str) -> str | None:
        stored = self._snapshot_capture.get(snapshot_id)
        return stored["result"].get("work_archive_sha256") if stored else None

    def snapshot_archive_info(self, snapshot_id: str) -> tuple[Path, SnapshotRecord, str | None, dict[str, Any]] | None:
        """Thread-safe read of a stored snapshot's tar path, record, API key and capture metadata."""
        with self._lock:
            self._sweep_snapshots_locked()
            entry = self._snapshots.get(snapshot_id)
            if entry is None or not self._snapshot_visible(snapshot_id):
                return None
            tar_path, rec = entry
            cap = dict(self._snapshot_capture.get(snapshot_id) or {})
            return tar_path, rec, self._snapshot_owner.get(snapshot_id), cap

    def begin_import(
        self,
        snapshot_id: str,
        *,
        size_bytes: int,
        ttl_seconds: int,
        base_image_key: str | None = None,
        base_image_bytes: int = 0,
    ) -> None:
        """Reserve snapshot store quota before downloading an imported snapshot from Hippius.

        Prevents a nearly full hotel from downloading multi-GiB archives and running
        `docker load` only to fail the store quota check at registration time.
        """
        if not (1 <= ttl_seconds <= api.SNAPSHOT_TTL_MAX_SECONDS):
            raise SandboxContractError(
                "invalid_ttl", f"snapshot ttl_seconds must be between 1 and {api.SNAPSHOT_TTL_MAX_SECONDS}"
            )
        if size_bytes < 0:
            raise SandboxOpError("snapshot_corrupt", 409, "invalid size_bytes in snapshot manifest")
        base_bytes = max(0, int(base_image_bytes))
        extra_base = (base_image_key, base_bytes) if base_image_key and base_bytes > 0 else None
        with self._lock:
            self._sweep_snapshots_locked()
            if snapshot_id in self._imports_in_flight:
                raise SandboxOpError(
                    "snapshot_import_in_progress",
                    409,
                    f"snapshot {snapshot_id} import is already in progress",
                    retry_after=15,
                )
            used_count = len(self._snapshots) + len(self._captures) + len(self._imports_in_flight)
            used_bytes = self._used_snapshot_bytes_locked(
                extra_size=size_bytes, extra_base=extra_base, include_captures=True, include_imports=True
            )
            if used_count >= self._max_snapshots or used_bytes > self._max_snapshot_bytes:
                raise SandboxOpError(
                    "snapshot_store_sold_out", 429, "the snapshot store is sold out; try again later", retry_after=30
                )
            self._imports_in_flight[snapshot_id] = size_bytes
            if extra_base is not None:
                self._imports_base[snapshot_id] = extra_base

    def end_import(self, snapshot_id: str) -> None:
        """Release any in-flight import reservation for *snapshot_id*."""
        with self._lock:
            self._imports_in_flight.pop(snapshot_id, None)
            self._imports_base.pop(snapshot_id, None)

    def import_snapshot(
        self,
        *,
        snapshot_id: str,
        temp_tar_path: Path,
        size_bytes: int,
        ttl_seconds: int,
        created_at: datetime,
        name: str | None,
        labels: Mapping[str, str],
        api_key: str | None,
        work_archive_bytes: int,
        work_archive_sha256: str,
        source_sandbox_id: str,
        extra: Mapping[str, Any] | None = None,
        publish: Callable[[], None] | None = None,
        base_image_key: str | None = None,
        base_image_bytes: int = 0,
    ) -> dict[str, Any]:
        """Atomically register an imported snapshot (AB#1187 Step 4 / AB#897).

        *temp_tar_path* is moved into the provider's snapshot directory under the same
        lock hold that inserts the record and runs *publish*. Any failure rolls back
        the record without removing an existing snapshot.
        """
        if not (1 <= ttl_seconds <= api.SNAPSHOT_TTL_MAX_SECONDS):
            raise SandboxContractError(
                "invalid_ttl", f"snapshot ttl_seconds must be between 1 and {api.SNAPSHOT_TTL_MAX_SECONDS}"
            )
        dest_path = self._snapshot_tar_path(snapshot_id)
        with self._lock:
            self._sweep_snapshots_locked()
            if snapshot_id in self._snapshots:
                existing_cap = self._snapshot_capture.get(snapshot_id) or {}
                existing_res = existing_cap.get("result") or {}
                if (
                    existing_res.get("work_archive_sha256") == work_archive_sha256
                    and existing_res.get("committed_image_id") == (extra or {}).get("committed_image_id")
                    and self._snapshot_owner.get(snapshot_id) == api_key
                ):
                    temp_tar_path.unlink(missing_ok=True)
                    return dict(existing_res)
                raise SandboxOpError("snapshot_conflict", 409, f"snapshot {snapshot_id} already exists with different content")
            base_bytes = max(0, int(base_image_bytes))
            extra_base = (base_image_key, base_bytes) if base_image_key and base_bytes > 0 else None
            if len(self._snapshots) >= self._max_snapshots or self._used_snapshot_bytes_locked(
                extra_size=size_bytes, extra_base=extra_base
            ) > self._max_snapshot_bytes:
                raise SandboxOpError(
                    "snapshot_store_sold_out", 429, "the snapshot store is sold out; try again later", retry_after=30
                )
            record = SnapshotRecord(
                snapshot_id=snapshot_id,
                size_bytes=size_bytes,
                ttl_seconds=ttl_seconds,
                created_at=created_at,
                name=name or None,
                labels=dict(labels or {}),
            )
            result = {
                "snapshot_id": snapshot_id,
                "size_bytes": size_bytes,
                "work_archive_bytes": work_archive_bytes,
                "work_archive_sha256": work_archive_sha256,
                "source_sandbox_id": source_sandbox_id,
                **({"name": name} if name else {}),
                **dict(extra or {}),
            }
            disk_cap = max(size_bytes, api.DISK_GIB_MAX << 30)
            try:
                os.replace(temp_tar_path, dest_path)
            except OSError as exc:
                if exc.errno != errno.EXDEV:
                    raise
                staging = dest_path.with_name(f".{dest_path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
                try:
                    sflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                    sfd = os.open(staging, sflags, 0o600)
                    fd_owned = True
                    try:
                        try:
                            os.fchmod(sfd, 0o600)
                        except (AttributeError, OSError):
                            pass
                        dst_fh = os.fdopen(sfd, "wb")
                        fd_owned = False
                        with dst_fh, open(temp_tar_path, "rb") as src_fh:
                            shutil.copyfileobj(src_fh, dst_fh)
                            dst_fh.flush()
                            try:
                                os.fsync(dst_fh.fileno())
                            except OSError:
                                pass
                    finally:
                        if fd_owned:
                            try:
                                os.close(sfd)
                            except OSError:
                                pass
                    os.replace(staging, dest_path)
                    fsync_dir(dest_path.parent)
                finally:
                    staging.unlink(missing_ok=True)
                temp_tar_path.unlink(missing_ok=True)
            if self._snapshot_dir is not None:
                try:
                    os.chmod(dest_path, 0o600)
                except OSError:
                    pass
            self._snapshots[snapshot_id] = (dest_path, record)
            self._snapshot_owner[snapshot_id] = api_key
            self._snapshot_capture[snapshot_id] = {
                "source_sandbox_id": source_sandbox_id,
                "result": result,
                "disk_cap_bytes": disk_cap,
            }
            if extra_base is not None:
                self._snapshot_base[snapshot_id] = extra_base
            self._imports_in_flight.pop(snapshot_id, None)
            self._imports_base.pop(snapshot_id, None)
            try:
                if publish is not None:
                    publish()
            except BaseException:
                self._snapshots.pop(snapshot_id, None)
                self._snapshot_owner.pop(snapshot_id, None)
                self._snapshot_capture.pop(snapshot_id, None)
                self._snapshot_base.pop(snapshot_id, None)
                dest_path.unlink(missing_ok=True)
                raise
            return dict(result)

    def _snapshot_tar_path(self, snapshot_id: str) -> Path:
        if self._snapshot_dir is not None:
            self._snapshot_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            return self._snapshot_dir / f"{snapshot_id}.tar.gz"
        return self._base / f"{snapshot_id}.tar.gz"

    def resolve_api_key_by_sha256(self, digest: str) -> str | None:
        """Resolve a SHA-256 hex digest to a configured API key, or None (fail-closed)."""
        if not isinstance(digest, str) or len(digest) != 64:
            return None
        with self._lock:
            keys = list(self._keys.keys())
        for key in keys:
            if hmac.compare_digest(hashlib.sha256(key.encode("utf-8")).hexdigest(), digest):
                return key
        return None

    def restore_snapshot_record(
        self,
        *,
        snapshot_id: str,
        tar_path: Path,
        record: SnapshotRecord,
        api_key: str,
        source_sandbox_id: str,
        result: Mapping[str, Any],
        disk_cap_bytes: int,
        base_image_key: str | None = None,
        base_image_bytes: int = 0,
    ) -> None:
        """Restore a persisted snapshot record at startup (fail-closed on owner key)."""
        if not isinstance(api_key, str) or not api_key:
            raise ValueError("cannot restore snapshot without a non-empty api_key")
        with self._lock:
            if api_key not in self._keys:
                raise ValueError("cannot restore snapshot for an unconfigured api_key")
            self._snapshots[snapshot_id] = (Path(tar_path), record)
            self._snapshot_owner[snapshot_id] = api_key
            self._snapshot_capture[snapshot_id] = {
                "source_sandbox_id": source_sandbox_id,
                "result": dict(result),
                "disk_cap_bytes": int(disk_cap_bytes),
            }
            base_bytes = max(0, int(base_image_bytes))
            if base_image_key and base_bytes > 0:
                self._snapshot_base[snapshot_id] = (base_image_key, base_bytes)

    def _unpack_snapshot(
        self, tar_path: Path, root: Path, expected_sha256: str | None, expected_bytes: int | None = None,
        disk_cap: int | None = None,
    ) -> None:
        """Unpack a stored tar into root/work in one pass over one open file (AB#604).

        The bytes that are unpacked are the bytes that are hashed. The files land in a staging
        folder inside root; it becomes /work only when the digest at the end equals the record's.
        Any read error or mismatch is 409 snapshot_corrupt, and the caller removes the whole root.
        """
        corrupt = SandboxOpError("snapshot_corrupt", 409, "the stored snapshot does not match its digest")
        if not expected_sha256:
            raise corrupt
        staging = root / ".incoming"
        staging.mkdir()
        try:
            try:
                archive = _open_snapshot_archive(tar_path)
            except OSError as exc:  # deleted or swept after the fork was admitted
                raise corrupt from exc
            reader = _HashingReader(archive, limit=expected_bytes)
            members_total = 0
            try:
                with tarfile.open(fileobj=reader, mode="r|gz") as tf:
                    for member in tf:
                        _check_member(member)
                        if member.isreg():
                            members_total += member.size
                            if disk_cap is not None and members_total > disk_cap:
                                # A tiny archive can claim a huge member: stop before it is extracted.
                                raise corrupt
                        try:
                            tf.extract(member, path=staging, filter="data")
                        except TypeError:  # Python < 3.12 without filter=: links were refused above
                            if member.issym() or member.islnk():
                                raise SandboxOpError("unsafe_tar", 400, "symlink/hardlink members require Python 3.12+ filter=data") from None
                            tf.extract(member, path=staging)
                reader.drain()  # the rest of the file, so the digest covers every byte
            except SandboxOpError as exc:
                if exc.code != "unsafe_tar":
                    raise
                # An unsafe member is the caller's fault only when the bytes are the captured ones.
                try:
                    reader.drain()
                except OSError:
                    pass
                if reader.hexdigest() != expected_sha256:
                    raise corrupt from exc
                raise
            except (tarfile.TarError, EOFError, zlib.error, OSError, ValueError) as exc:
                raise corrupt from exc
            finally:
                getattr(reader._fh, "close", lambda: None)()  # noqa: SLF001
            if reader.hexdigest() != expected_sha256:
                raise corrupt
            work = root / "work"
            work.rmdir()
            os.replace(staging, work)
        finally:
            shutil.rmtree(staging, ignore_errors=True)

    # ------------------------------------------------------------------ §3.4 lifecycle / GC
    def heartbeat(self, sandbox_id: str, ttl_seconds: int | None) -> dict[str, Any]:
        with self._lock:
            sandbox = self._require_active(sandbox_id)
            if ttl_seconds is None:
                ttl_seconds = sandbox.ttl_seconds
            if not (1 <= ttl_seconds <= api.TTL_MAX_SECONDS):
                raise SandboxContractError("invalid_ttl", f"ttl_seconds must be between 1 and {api.TTL_MAX_SECONDS}")
            sandbox.ttl_seconds = ttl_seconds
            sandbox.expires_at = _now() + timedelta(seconds=ttl_seconds)
            self._touch(sandbox)
            return self._get_doc(sandbox)

    def delete(self, sandbox_id: str) -> None:
        """§3.4: idempotent — deleting a gone sandbox is still a success (server => 204).

        Everything in the sandbox is destroyed at DELETE (§3.18); only the §3.13 log
        record (container stdout/stderr + exec history) is retained for 24 h.
        """
        with self._lock:
            sandbox = self._sandboxes.get(sandbox_id)
            if sandbox is None or sandbox.state == "deleted" or sandbox.state in _LEAVING:
                return
            for handle, _ in sandbox.processes.values():
                if handle is None:
                    continue
                if handle.poll() is None:
                    handle.terminate()
            sandbox.state = "deleted"
            sandbox.deleted_at = _now()
            self._record_end_locked(sandbox, "deleted", sandbox.deleted_at)
            self._retain_logs(sandbox)
            root = sandbox.root
            del self._sandboxes[sandbox_id]
            terms = self._pop_terminals_locked(sandbox_id)
        self._close_ptys(terms)
        shutil.rmtree(root, ignore_errors=True)

    def _retain_logs(self, sandbox: _Sandbox) -> None:
        """§3.13/§3.18: snapshot the log record so it survives the deleted sandbox for 24 h."""
        if sandbox.deleted_at is None:
            sandbox.deleted_at = _now()
        self._log_tombstones[sandbox.id] = {
            "sandbox_id": sandbox.id,
            "api_key": sandbox.api_key,
            "state": "deleted",
            "stdout": bytes(sandbox.container_stdout),
            "stderr": bytes(sandbox.container_stderr),
            "exec_history": list(sandbox.exec_history),
            "metrics": Metrics(
                cpu_seconds=round(sandbox.cpu_seconds, 3),
                memory_peak_bytes=sandbox.memory_peak_bytes,
                disk_bytes=0,
                network_bytes=sandbox.network_bytes,
                started_at=sandbox.started_at,
                deleted_at=sandbox.deleted_at,
            ).to_document(),
            # §3.16 metering survives the delete so usage can bill running->deleted.
            "labels": dict(sandbox.labels),
            "resources": sandbox.resources,
            "created_at": sandbox.created_at,
            "deleted_at": sandbox.deleted_at,
            "retained_until": sandbox.deleted_at + timedelta(hours=api.PROCESS_LOG_RETENTION_HOURS),
        }

    def logs(self, sandbox_id: str, *, entrypoint_cursor: str | None = None) -> dict[str, Any]:
        """§3.13: container stdout/stderr + exec history, retained 24 h after delete.

        ``entrypoint_cursor`` is for a guest provider's entrypoint log (AB#419); a
        sandbox here has no container, so it is not read.
        """
        with self._lock:
            sandbox = self._sandboxes.get(sandbox_id)
            if sandbox is not None and sandbox.state != "deleted":
                self._assert_owner(sandbox)
                return {
                    "sandbox_id": sandbox.id,
                    "state": sandbox.state,
                    "stdout": bytes(sandbox.container_stdout).decode("utf-8", "replace"),
                    "stderr": bytes(sandbox.container_stderr).decode("utf-8", "replace"),
                    "exec_history": [r.to_document() for r in sandbox.exec_history],
                }
            tomb = self._log_tombstones.get(sandbox_id)
            if tomb is None or _now() > tomb["retained_until"]:
                raise SandboxOpError("sandbox_not_found", 404, f"no logs for sandbox {sandbox_id}")
            tomb_key = tomb.get("api_key")
            caller = self._caller_key()
            if caller is not None and tomb_key is not None and tomb_key != caller:
                raise SandboxOpError("sandbox_not_found", 404, f"no logs for sandbox {sandbox_id}")
            return {
                "sandbox_id": sandbox_id,
                "state": "deleted",
                "stdout": tomb["stdout"].decode("utf-8", "replace"),
                "stderr": tomb["stderr"].decode("utf-8", "replace"),
                "exec_history": [r.to_document() for r in tomb["exec_history"]],
                "retained_until": tomb["retained_until"].isoformat(),
            }

    def sweep(self) -> int:
        """Auto-GC anything past TTL or its idle window (§3.4, §3.10/§3.11).

        A TTL-expired sandbox is collectable within the 5 min grace.  A sandbox that
        opts into ``idle_timeout_seconds`` (§3.10/§3.11, the verifier runtime's
        reclamation knob) is collected once it has been idle longer than that window,
        even though its TTL has not elapsed.  A swept sandbox keeps its §3.13 log
        record for 24 h; tombstones past that window are dropped here (§3.18).
        """
        now = _now()
        removed = 0
        roots: list[Path] = []
        with self._lock:
            for sid, sandbox in list(self._sandboxes.items()):
                reason = self._collect_reason_locked(sandbox, now)
                if reason is not None:
                    sandbox.state = "deleted"
                    sandbox.deleted_at = now
                    self._record_end_locked(sandbox, reason, now)
                    self._retain_logs(sandbox)
                    roots.append(sandbox.root)
                    del self._sandboxes[sid]
                    removed += 1
            for sid, tomb in list(self._log_tombstones.items()):
                if now > tomb["retained_until"]:
                    del self._log_tombstones[sid]
        for root in roots:
            shutil.rmtree(root, ignore_errors=True)
        return removed

    def sweep_tombstones(self) -> None:
        """Drop log tombstones past their retention. Collects no sandbox."""
        now = _now()
        with self._lock:
            for sid, tomb in list(self._log_tombstones.items()):
                if now > tomb["retained_until"]:
                    del self._log_tombstones[sid]

    def _is_collectable_locked(self, sandbox: _Sandbox, now: datetime) -> bool:
        """True when GC must collect *sandbox* (TTL, idle window or revoked key)."""
        return self._collect_reason_locked(sandbox, now) is not None

    def _collect_reason_locked(self, sandbox: _Sandbox, now: datetime) -> str | None:
        """Why GC must collect *sandbox* (ttl_expired, idle_timeout, key_revoked), else None.

        Callers must already hold ``self._lock``. A record that is already
        "deleting" is not collectable again; its owner finishes the removal.
        """
        if sandbox.state == "deleted" or sandbox.state in _LEAVING:
            return None
        if api.is_collectable(now, deadline_at=api.gc_deadline(sandbox.expires_at), last_heartbeat_at=None):
            return "ttl_expired"
        # A room still "creating" (a fork unpacking with no lock held) is not idle; its idle window
        # starts when it runs.
        if (
            sandbox.state != "creating"
            and sandbox.idle_timeout_seconds is not None
            and sandbox.last_activity_at is not None
            and (now - sandbox.last_activity_at) >= timedelta(seconds=sandbox.idle_timeout_seconds)
        ):
            return "idle_timeout"
        # §3.4: a sandbox whose owning project key has been revoked is collected too.
        key = self._keys.get(sandbox.api_key) if sandbox.api_key is not None else None
        if key is not None and key.revoked:
            return "key_revoked"
        return None

    # ------------------------------------------------------------------ AB#864 end records
    def _record_end_locked(self, sandbox: _Sandbox, reason: str, at: datetime) -> None:
        """Remember why *sandbox* left, for ENDED_RETENTION. Caller holds ``self._lock``."""
        sandbox.end_reason = reason
        sandbox.ended_at = at
        self._prune_ended_locked(at)
        self._ended.pop(sandbox.id, None)
        self._ended[sandbox.id] = {"api_key": sandbox.api_key, "end_reason": reason, "ended_at": at}

    def _prune_ended_locked(self, now: datetime) -> None:
        # Oldest first, so stop at the first record still inside the window.
        for sid, rec in list(self._ended.items()):
            if now - rec["ended_at"] < ENDED_RETENTION:
                break
            del self._ended[sid]

    def _ended_visible(self, rec: Mapping[str, Any], caller: str | None) -> bool:
        # The same scope as list(): a keyed caller sees its own and keyless rooms.
        return caller is None or rec["api_key"] is None or rec["api_key"] == caller

    def _ended_visible_locked(self, sandbox_id: str) -> dict[str, Any] | None:
        """{end_reason, ended_at} of a recently ended room the caller may see, else None."""
        self._prune_ended_locked(_now())
        rec = self._ended.get(sandbox_id)
        if rec is None or not self._ended_visible(rec, self._caller_key()):
            return None
        return {"end_reason": rec["end_reason"], "ended_at": rec["ended_at"].isoformat()}

    def ended(self) -> list[dict[str, Any]]:
        """Rooms that left in the last ENDED_RETENTION, scoped to the caller key like list()."""
        caller = self._caller_key()
        with self._lock:
            self._prune_ended_locked(_now())
            return [
                {"id": sid, "end_reason": rec["end_reason"], "ended_at": rec["ended_at"].isoformat()}
                for sid, rec in self._ended.items()
                if self._ended_visible(rec, caller)
            ]

    def api_started_at(self) -> str:
        return self._api_started_at.isoformat()

    # ------------------------------------------------------------------ two-phase delete
    # A provider that owns an outside guest (a Docker container) must not drop the
    # record before the guest is gone. Otherwise the guest keeps running and no
    # longer counts against quota. These methods let that provider hold the record
    # in a "deleting" state: hidden from the API, still counted in quota.
    def collectable_ids(self) -> list[str]:
        """Ids that GC must collect now. Does not change any state."""
        return list(self.collectable_reasons())

    def collectable_reasons(self) -> dict[str, str]:
        """Id -> GC reason for each record GC must collect now. Does not change any state."""
        now = _now()
        with self._lock:
            reasons = {sid: self._collect_reason_locked(s, now) for sid, s in self._sandboxes.items()}
        return {sid: r for sid, r in reasons.items() if r is not None}

    def begin_delete(self, sandbox_id: str, reason: str = "deleted") -> bool:
        """Mark a record "deleting". Return False when it is already gone or deleting.

        The room leaves the API here, so this is when its end *reason* is recorded.
        """
        with self._lock:
            sandbox = self._sandboxes.get(sandbox_id)
            # A stopped_deleting record is still leaving: a second retire with
            # no guest would finish_delete while its container exists (AB#815).
            if sandbox is None or sandbox.state == "deleted" or sandbox.state in _LEAVING:
                return False
            for handle, _ in sandbox.processes.values():
                if handle is not None and handle.poll() is None:
                    handle.terminate()
            sandbox.state = "deleting"
            sandbox.deleted_at = _now()
            self._record_end_locked(sandbox, reason, sandbox.deleted_at)
            self._retain_logs(sandbox)
            terms = self._pop_terminals_locked(sandbox_id)
        self._close_ptys(terms)
        return True

    def mark_stopped(self, sandbox_id: str) -> bool:
        """Move a "deleting" record whose container is confirmed killed to "stopped_deleting".

        It then leaves resident quota: its CPU and memory are free, only docker
        rm (disk) is left. At most limits.running_sandboxes (the slots) records
        stop counting, so a docker rm that never ends cannot grow usage without
        bound; past that the record stays "deleting" and counted.
        """
        with self._lock:
            sandbox = self._sandboxes.get(sandbox_id)
            if sandbox is None or sandbox.state != "deleting":
                return False
            stopped = sum(1 for s in self._sandboxes.values() if s.state == "stopped_deleting")
            if stopped >= self._limits.running_sandboxes:
                return False
            sandbox.state = "stopped_deleting"
            return True

    def finish_delete(self, sandbox_id: str) -> None:
        """Drop a record after its guest is confirmed gone. Idempotent."""
        with self._lock:
            sandbox = self._sandboxes.pop(sandbox_id, None)
            if sandbox is None:
                return
            if sandbox.state not in _LEAVING:
                self._retain_logs(sandbox)
            sandbox.state = "deleted"
            root = sandbox.root
        # AB#1204: never hold self._lock across recursive directory removal.
        shutil.rmtree(root, ignore_errors=True)

    def deleting_seconds(self, sandbox_id: str) -> float | None:
        """Seconds since a "deleting" record's delete began; None in any other state (AB#1162)."""
        with self._lock:
            sandbox = self._sandboxes.get(sandbox_id)
            if sandbox is None or sandbox.state != "deleting" or sandbox.deleted_at is None:
                return None
            return (_now() - sandbox.deleted_at).total_seconds()

    def state_of(self, sandbox_id: str) -> str | None:
        """The state of a record, None when there is none."""
        with self._lock:
            sandbox = self._sandboxes.get(sandbox_id)
            return None if sandbox is None else sandbox.state

    def has_record(self, sandbox_id: str) -> bool:
        """True while any record (live or leaving) exists for *sandbox_id*."""
        with self._lock:
            return sandbox_id in self._sandboxes

    # ------------------------------------------------------------------ §3.4 list / bulk delete
    def list(self, *, labels: Iterable[str], state: str | None) -> list[dict[str, Any]]:
        want = _parse_label_filters(labels)
        caller = self._caller_key()

        def matches(sandbox: _Sandbox) -> bool:
            if caller is not None and sandbox.api_key is not None and sandbox.api_key != caller:
                return False
            if sandbox.state in _LEAVING:
                return False
            if state and sandbox.state != state:
                return False
            return all(sandbox.labels.get(k) == v for k, v in want.items())

        with self._lock:
            picked = [s for s in self._sandboxes.values() if matches(s)]
        # Sizes are re-measured outside the lock, at most every
        # _DISK_LIST_MAX_AGE seconds per room (the broker lists every 2 s).
        # AB#1204 background mode: never waits on a walk past _DISK_BG_LIST_WAIT.
        self._disk_for_read(
            picked,
            max_age=self._disk_max_age if self._disk_background else _DISK_LIST_MAX_AGE,
            wait=self._disk_list_wait,
        )
        with self._lock:
            # Re-check: a room may be gone or changed while the lock was free.
            return [
                self._get_doc(s)
                for s in picked
                if self._sandboxes.get(s.id) is s and matches(s)
            ]

    def bulk_delete(self, labels: Iterable[str]) -> int:
        want = _parse_label_filters(labels)
        if not want:
            # §3.4: bulk delete is label-scoped; an unfiltered bulk delete is refused.
            raise SandboxContractError("invalid_label", "bulk delete requires at least one label filter")
        caller = self._caller_key()
        with self._lock:
            targets = [
                sid
                for sid, s in self._sandboxes.items()
                if s.state not in _LEAVING
                and all(s.labels.get(k) == v for k, v in want.items())
                and (caller is None or s.api_key is None or s.api_key == caller)
            ]
        for sid in targets:
            self.delete(sid)
        return len(targets)

    # ------------------------------------------------------------------ §3.7 network / expose
    def set_network(self, sandbox_id: str, patch: NetworkPatch) -> dict[str, Any]:
        with self._lock:
            sandbox = self._require_running(sandbox_id)
            sandbox.network_mode = patch.mode
            sandbox.network_allow = tuple(patch.allow)
            return {"sandbox_id": sandbox_id, "network": {"mode": sandbox.network_mode, "allow": list(sandbox.network_allow)}}

    def expose(self, sandbox_id: str, request: ExposeRequest) -> dict[str, Any]:
        with self._lock:
            sandbox = self._require_running(sandbox_id)
            url = f"https://{sandbox_id}-{request.port}.{_host_of(self._base_url)}"
            sandbox.exposed[request.port] = url
            return {"port": request.port, "url": url, "status": "exposed"}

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
        """AB#605: dial 127.0.0.1:<port> on the hotel host (in-memory rooms share it)."""
        from cathedral.guest_port_http import dial_loopback

        with self._lock:
            self._require_running(sandbox_id)
        return dial_loopback(
            port,
            method=method,
            path=path,
            query=query,
            headers=headers,
            body=body,
            timeout_seconds=timeout_seconds,
        )

    def room_serves_port_ws(self, sandbox_id: str) -> bool:
        """Whether a live port socket on this room may stay open.

        False once the room is gone, deleting, stopped, frozen or past its
        expiry: the same running fence the HTTP port route applies at request time.
        """
        with self._lock:
            try:
                sandbox = self._require_running(sandbox_id)
            except SandboxOpError:
                return False
            return _now() < sandbox.expires_at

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
        """Dial 127.0.0.1:<port> WebSocket on the hotel host (in-memory rooms share it)."""
        from cathedral.guest_port_ws import dial_loopback_ws

        with self._lock:
            self._require_running(sandbox_id)
        return dial_loopback_ws(
            port,
            path=path,
            query=query,
            headers=headers,
            sec_websocket_key=sec_websocket_key,
            timeout_seconds=timeout_seconds,
        )

    # ------------------------------------------------------------------ Agent IDE freeze / thaw (G2)
    def freeze(self, sandbox_id: str, *, admitted: bool = False) -> dict[str, Any]:
        """Pause a running sandbox without deleting it (Agent IDE).

        Frozen sandboxes still occupy resident quota (honest host capacity).
        Mutate/exec paths refuse with sandbox_frozen until thaw.
        """
        with self._lock:
            sandbox = self._require_active(sandbox_id)
            if sandbox_id in self._captures and not admitted:
                raise SandboxOpError("snapshot_in_progress", 409, f"sandbox {sandbox_id} is being snapshotted")
            if sandbox.state == "frozen":
                return self._get_doc(sandbox)
            if sandbox.state != "running":
                raise SandboxOpError(
                    "sandbox_not_running",
                    409,
                    f"cannot freeze sandbox in state {sandbox.state}",
                )
            # Best-effort pause of background processes (memory runtime).
            for handle, _log in list(sandbox.processes.values()):
                if handle.poll() is None:
                    try:
                        os.killpg(os.getpgid(handle.pid), signal.SIGSTOP)
                    except (ProcessLookupError, PermissionError, AttributeError):
                        try:
                            handle.send_signal(signal.SIGSTOP)
                        except (ProcessLookupError, PermissionError, AttributeError):
                            pass
            sandbox.state = "frozen"
            return self._get_doc(sandbox)

    def thaw(self, sandbox_id: str, *, admitted: bool = False) -> dict[str, Any]:
        """Restore a frozen sandbox to running."""
        with self._lock:
            sandbox = self._require_active(sandbox_id)
            if sandbox_id in self._captures and not admitted:
                raise SandboxOpError("snapshot_in_progress", 409, f"sandbox {sandbox_id} is being snapshotted")
            if sandbox.state == "running":
                return self._get_doc(sandbox)
            if sandbox.state != "frozen":
                raise SandboxOpError(
                    "sandbox_not_frozen",
                    409,
                    f"cannot thaw sandbox in state {sandbox.state}",
                )
            for handle, _log in list(sandbox.processes.values()):
                if handle.poll() is None:
                    try:
                        os.killpg(os.getpgid(handle.pid), signal.SIGCONT)
                    except (ProcessLookupError, PermissionError, AttributeError):
                        try:
                            handle.send_signal(signal.SIGCONT)
                        except (ProcessLookupError, PermissionError, AttributeError):
                            pass
            sandbox.state = "running"
            self._touch(sandbox)
            return self._get_doc(sandbox)

    # ------------------------------------------------------------------ Agent IDE interactive (G4–G6)
    def mint_access_ticket(self, sandbox_id: str, *, ttl_sec: int | None = None) -> dict[str, Any]:
        with self._lock:
            self._require_running(sandbox_id)
            try:
                ttl = agent_ux.validate_ticket_ttl(ttl_sec)
            except ValueError as exc:
                raise SandboxOpError("invalid_access_ticket_ttl", 400, str(exc)) from exc
            ticket = agent_ux.AccessTicket(
                ticket=agent_ux.new_ticket_id(),
                sandbox_id=sandbox_id,
                expires_at=time.time() + ttl,
            )
            self._tickets[ticket.ticket] = ticket
            return ticket.to_document()

    def consume_access_ticket(self, sandbox_id: str, ticket: str) -> None:
        """Public single-use ticket consume (desktop WS / external bridges)."""
        with self._lock:
            self._require_running(sandbox_id)
            self._consume_ticket(sandbox_id, ticket)

    def _consume_ticket(self, sandbox_id: str, ticket: str) -> None:
        rec = self._tickets.get(ticket)
        if rec is None or rec.sandbox_id != sandbox_id or not rec.alive():
            raise SandboxOpError("access_ticket_invalid", 401, "missing, expired, or consumed access ticket")
        rec.consumed = True

    def create_terminal(
        self,
        sandbox_id: str,
        *,
        cols: int | None = None,
        rows: int | None = None,
        mode: str | None = None,
        spawn: Callable[..., Any] | None = None,
    ) -> dict[str, Any]:
        mode = mode or "line"
        if mode not in agent_ux.TERMINAL_MODES:
            raise SandboxOpError("invalid_terminal_mode", 400, f"mode must be one of {', '.join(agent_ux.TERMINAL_MODES)}")
        if mode == "pty" and spawn is None:
            # This reference provider runs commands on the hotel itself; a
            # shell here would not be in the room (B154). Only a runtime that
            # keeps rooms in containers passes a spawn.
            raise SandboxOpError("terminal_mode_unsupported", 422, "this runtime has no PTY terminals; use mode line")
        with self._lock:
            self._require_running(sandbox_id)
            try:
                c, r = agent_ux.validate_terminal_size(cols, rows)
            except ValueError as exc:
                raise SandboxOpError("invalid_terminal_size", 400, str(exc)) from exc
            term = agent_ux.TerminalSession(
                id=agent_ux.new_terminal_id(),
                sandbox_id=sandbox_id,
                cols=c,
                rows=r,
                started_at=agent_ux.utc_now(),
                mode=mode,
                spawn=spawn if mode == "pty" else None,
            )
            self._terminals.setdefault(sandbox_id, {})[term.id] = term
            return term.to_document()

    def list_terminals(self, sandbox_id: str) -> list[dict[str, Any]]:
        with self._lock:
            self._require_active(sandbox_id)
            return [t.to_document() for t in self._terminals.get(sandbox_id, {}).values()]

    def _close_ptys(self, terms: Iterable[agent_ux.TerminalSession]) -> None:
        """Hang up PTY processes. Call without the provider lock held."""
        for term in terms:
            if term.pty is not None:
                term.pty.close()

    def _pop_terminals_locked(self, sandbox_id: str) -> list[agent_ux.TerminalSession]:
        bag = self._terminals.pop(sandbox_id, {})
        for term in bag.values():
            term.exited = True
            if term.exit_code is None:
                term.exit_code = 0
        self._terminal_output.notify_all()
        return list(bag.values())

    def delete_terminal(self, sandbox_id: str, terminal_id: str) -> None:
        with self._lock:
            self._require_active(sandbox_id)
            bag = self._terminals.get(sandbox_id, {})
            term = bag.get(terminal_id)
            if term is None:
                raise SandboxOpError("terminal_not_found", 404, f"no terminal {terminal_id}")
            term.exited = True
            term.exit_code = 0
            del bag[terminal_id]
            self._terminal_output.notify_all()
        self._close_ptys([term])

    def connect_terminal(self, sandbox_id: str, terminal_id: str, *, ticket: str) -> dict[str, Any]:
        """Consume a single-use access ticket and mark the terminal connected (G4).

        A line terminal runs each typed line as an exec. A PTY terminal starts
        its shell in the room here, once, after the ticket is spent.
        """
        with self._lock:
            self._require_running(sandbox_id)
            self._consume_ticket(sandbox_id, ticket)
            term = self._terminals.get(sandbox_id, {}).get(terminal_id)
            if term is None or term.exited:
                raise SandboxOpError("terminal_not_found", 404, f"no terminal {terminal_id}")
            term.connected = True
            ws_path = f"/v1/sandboxes/{sandbox_id}/terminals/{terminal_id}/ws"
            if term.mode != "pty":
                term.output.extend(b"[cathedral] terminal connected\n")
                return {
                    "terminal_id": terminal_id,
                    "connected": True,
                    "transport": "websocket+rest",
                    "ws_path": ws_path,
                    "note": "Prefer WebSocket /ws with X-Cathedral-Access-Ticket (query tickets disabled); REST write/read remain for tests.",
                }
            start = term.pty is None and not term.spawning
            if start:
                term.spawning = True
            cols, rows, spawn = term.cols, term.rows, term.spawn
        doc = {
            "terminal_id": terminal_id,
            "connected": True,
            "mode": "pty",
            "transport": "websocket+rest",
            "ws_path": ws_path,
            "note": "WebSocket: binary frames are raw bytes both ways; text frames carry JSON control "
            '{"type":"resize","cols":N,"rows":N} or {"type":"input","data":"..."}.',
        }
        if not start:
            return doc
        # Spawn outside the lock: the process start must not hold up the hotel,
        # and the reader thread takes the lock for every chunk.
        try:
            handle = spawn(
                cols,
                rows,
                lambda chunk: self._terminal_output_arrived(sandbox_id, terminal_id, chunk),
                lambda code: self._terminal_exited(sandbox_id, terminal_id, code),
            )
        except Exception as exc:
            with self._lock:
                term.spawning = False
                term.exited = True
                term.exit_code = -1
                self._terminal_output.notify_all()
            raise SandboxOpError("terminal_spawn_failed", 502, f"could not start the terminal shell: {exc}") from exc
        with self._lock:
            term.pty = handle
            term.spawning = False
            gone = self._terminals.get(sandbox_id, {}).get(terminal_id) is not term
        if gone:
            # Deleted while it was starting.
            handle.close()
        return doc

    def _terminal_output_arrived(self, sandbox_id: str, terminal_id: str, chunk: bytes) -> None:
        with self._lock:
            term = self._terminals.get(sandbox_id, {}).get(terminal_id)
            if term is None:
                return
            term.output.extend(chunk)
            over = len(term.output) - agent_ux.TERMINAL_OUTPUT_CAP
            if over > 0:
                del term.output[:over]
                term.output_dropped += over
            self._terminal_output.notify_all()

    def _terminal_exited(self, sandbox_id: str, terminal_id: str, code: int) -> None:
        with self._lock:
            term = self._terminals.get(sandbox_id, {}).get(terminal_id)
            if term is None:
                return
            term.exited = True
            term.exit_code = code
            self._terminal_output.notify_all()

    def terminal_resize(self, sandbox_id: str, terminal_id: str, cols: int | None, rows: int | None) -> dict[str, Any]:
        with self._lock:
            self._require_running(sandbox_id)
            term = self._terminals.get(sandbox_id, {}).get(terminal_id)
            if term is None or term.exited:
                raise SandboxOpError("terminal_not_found", 404, f"no terminal {terminal_id}")
            try:
                c, r = agent_ux.validate_terminal_size(cols, rows)
            except ValueError as exc:
                raise SandboxOpError("invalid_terminal_size", 400, str(exc)) from exc
            term.cols, term.rows = c, r
            handle = term.pty
        if handle is not None:
            handle.resize(c, r)
        return {"terminal_id": terminal_id, "cols": c, "rows": r}

    def terminal_write(
        self,
        sandbox_id: str,
        terminal_id: str,
        data: str | bytes,
        *,
        executor: Callable[[str, ExecRequest], ExecResult] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._require_running(sandbox_id)
            term = self._terminals.get(sandbox_id, {}).get(terminal_id)
            if term is None or term.exited:
                raise SandboxOpError("terminal_not_found", 404, f"no terminal {terminal_id}")
            if not term.connected:
                raise SandboxOpError("terminal_not_connected", 409, "connect with an access ticket first")
            pty_handle = term.pty if term.mode == "pty" else None
            is_pty = term.mode == "pty"
        if is_pty:
            raw = data if isinstance(data, bytes) else data.encode("utf-8", errors="replace")
            if len(raw) > agent_ux.TERMINAL_INPUT_MAX:
                raise SandboxOpError(
                    "terminal_input_too_large", 413, f"at most {agent_ux.TERMINAL_INPUT_MAX} bytes per write"
                )
            if pty_handle is None:
                raise SandboxOpError("terminal_not_connected", 409, "the terminal shell is still starting")
            # Raw bytes, no newline added: keys, ctrl-C and escape sequences go
            # to the shell as typed. Written outside the lock: a full PTY
            # buffer must not stall the hotel.
            try:
                pty_handle.write(raw)
            except (BrokenPipeError, OSError) as exc:
                raise SandboxOpError("terminal_exited", 409, "the terminal shell has exited") from exc
            return {"written": len(raw), "pending": False}
        if isinstance(data, bytes):
            data = data.decode("utf-8", errors="replace")
        return self._terminal_write_line(sandbox_id, terminal_id, data, executor=executor)

    def _terminal_write_line(
        self,
        sandbox_id: str,
        terminal_id: str,
        data: str,
        *,
        executor: Callable[[str, ExecRequest], ExecResult] | None = None,
    ) -> dict[str, Any]:
        # A runtime that keeps rooms elsewhere (a container, a VM) passes its
        # own exec: this provider's exec runs commands on this machine (B154).
        run = executor or self.exec
        with self._lock:
            self._require_running(sandbox_id)
            term = self._terminals.get(sandbox_id, {}).get(terminal_id)
            if term is None or term.exited:
                raise SandboxOpError("terminal_not_found", 404, f"no terminal {terminal_id}")
            if not term.connected:
                raise SandboxOpError("terminal_not_connected", 409, "connect with an access ticket first")
            term.input_buf.extend(data.encode("utf-8", errors="replace"))
            # Execute complete lines through the sandbox exec path (interactive shell lines).
            text = term.input_buf.decode("utf-8", errors="replace")
            if "\n" not in text and "\r" not in text:
                return {"written": len(data), "pending": True}
            lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
            term.input_buf = bytearray(lines[-1].encode("utf-8"))
            for line in lines[:-1]:
                cmd = line.strip()
                if not cmd:
                    continue
                term.output.extend(f"$ {cmd}\n".encode())
        # Run outside the lock (exec takes its own lock).
        for line in lines[:-1]:
            cmd = line.strip()
            if not cmd:
                continue
            try:
                result = run(sandbox_id, ExecRequest(cmd=cmd, timeout_seconds=30))
                chunk = (result.stdout or "") + (result.stderr or "")
                with self._lock:
                    term = self._terminals.get(sandbox_id, {}).get(terminal_id)
                    if term is not None:
                        term.output.extend(chunk.encode("utf-8", errors="replace"))
                        if not chunk.endswith("\n"):
                            term.output.extend(b"\n")
            except SandboxOpError as exc:
                with self._lock:
                    term = self._terminals.get(sandbox_id, {}).get(terminal_id)
                    if term is not None:
                        term.output.extend(f"[error] {exc}\n".encode())
        return {"written": len(data), "pending": False}

    def terminal_read(self, sandbox_id: str, terminal_id: str) -> dict[str, Any]:
        with self._lock:
            self._require_active(sandbox_id)
            term = self._terminals.get(sandbox_id, {}).get(terminal_id)
            if term is None:
                raise SandboxOpError("terminal_not_found", 404, f"no terminal {terminal_id}")
            return self._drain_terminal_locked(term)

    def _drain_terminal_locked(self, term: agent_ux.TerminalSession) -> dict[str, Any]:
        data = bytes(term.output)
        term.output.clear()
        doc: dict[str, Any] = {
            "terminal_id": term.id,
            "data": data.decode("utf-8", errors="replace"),
            "exited": term.exited,
        }
        if term.mode == "pty":
            # PTY output is bytes: a chunk can split a utf-8 character or
            # carry binary. data_b64 is exact; data is a readable view.
            doc["data_b64"] = base64.b64encode(data).decode("ascii")
            doc["output_dropped"] = term.output_dropped
            if term.exited:
                doc["exit_code"] = term.exit_code
        return doc

    def terminal_read_wait(self, sandbox_id: str, terminal_id: str, timeout: float) -> dict[str, Any]:
        """Like terminal_read, but wait up to *timeout* seconds for output or exit."""
        deadline = time.monotonic() + max(0.0, timeout)
        with self._lock:
            while True:
                self._require_active(sandbox_id)
                term = self._terminals.get(sandbox_id, {}).get(terminal_id)
                if term is None:
                    raise SandboxOpError("terminal_not_found", 404, f"no terminal {terminal_id}")
                left = deadline - time.monotonic()
                if term.output or term.exited or left <= 0:
                    return self._drain_terminal_locked(term)
                self._terminal_output.wait(left)

    def publish_template(
        self,
        sandbox_id: str,
        *,
        name: str,
        display_name: str | None = None,
        description: str = "",
    ) -> dict[str, Any]:
        with self._lock:
            sandbox = self._require_running(sandbox_id)
            try:
                name = agent_ux.validate_template_name(name)
            except ValueError as exc:
                raise SandboxOpError("invalid_template_name", 400, str(exc)) from exc
        # AB#1204: walk room disk outside self._lock (and once, not twice).
        size_bytes = self._disk_bytes(sandbox)
        with self._lock:
            sandbox = self._require_running(sandbox_id)
            uid = agent_ux.new_template_uid(name)
            image_ref = sandbox.image_id or f"cathedral-template-{uid}"
            tmpl = agent_ux.SandboxTemplate(
                uid=uid,
                name=name,
                display_name=display_name or name,
                description=description or "",
                kind="USER",
                status="PENDING",
                source_sandbox_id=sandbox_id,
                image_ref=image_ref,
                owner_api_key=sandbox.api_key,
            )
            self._templates[uid] = tmpl
            # Reference provider: snapshot FS into a named image entry and mark READY.
            self._images[uid] = {"cached": True, "size_bytes": size_bytes, "digest": None}
            self._images[image_ref] = {"cached": True, "size_bytes": size_bytes, "digest": None}
            tmpl.status = "READY"
            tmpl.updated_at = agent_ux.utc_now()
            return tmpl.to_document()

    def list_templates(self, *, kind: str | None = None, status: str | None = None) -> list[dict[str, Any]]:
        caller = self._caller_key()
        with self._lock:
            out = []
            for tmpl in self._templates.values():
                if caller is not None and tmpl.owner_api_key is not None and tmpl.owner_api_key != caller:
                    continue
                if kind and tmpl.kind != kind:
                    continue
                if status and tmpl.status != status:
                    continue
                out.append(tmpl.to_document())
            return out

    def get_template(self, template_uid: str) -> dict[str, Any]:
        with self._lock:
            tmpl = self._templates.get(template_uid)
            if tmpl is None:
                raise SandboxOpError("template_not_found", 404, f"no template {template_uid}")
            caller = self._caller_key()
            if caller is not None and tmpl.owner_api_key is not None and tmpl.owner_api_key != caller:
                raise SandboxOpError("template_not_found", 404, f"no template {template_uid}")
            return tmpl.to_document()

    def desktop(self, sandbox_id: str) -> dict[str, Any]:
        """G5: desktop only when CATHEDRAL_AGENT_DESKTOP=1; RFB WS is listening when enabled."""
        with self._lock:
            self._require_active(sandbox_id)
        enabled = os.environ.get("CATHEDRAL_AGENT_DESKTOP", "0") == "1"
        if not enabled:
            return {"available": False}
        return {
            "available": True,
            "port": 5901,
            "listening": True,
            "ws_url": f"{self._base_url}/v1/sandboxes/{sandbox_id}/desktop/ws",
            "note": "Reference runtime serves a minimal RFB stream over WebSocket after access ticket.",
        }

    # ------------------------------------------------------------------ §3.9 images
    def prefetch(self, request: PrefetchRequest, *, owner: str | None = None) -> str:
        with self._lock:
            for ref in request.images:
                self._images.setdefault(ref, {"cached": True, "size_bytes": 0, "digest": None})
            op_id = api.operation_id()
            self._operations[op_id] = {"status": "done", "result": {"prefetched": list(request.images)}}
            return op_id

    def image_status(self, ref: str) -> dict[str, Any]:
        with self._lock:
            entry = self._images.get(ref)
        if entry is None:
            return ImageStatusLike(ref, cached=False, size_bytes=0, digest=None).to_document()
        doc = dict(entry)
        doc.setdefault("ref", ref)
        return doc

    # ------------------------------------------------------------------ §3.8 quota / usage / status
    def _usage_now(self, *, api_key: str | None = None) -> QuotaUsage:
        """Resident capacity: running + creating + frozen + deleting.

        Freeze does not free host slots. A "deleting" record still holds its guest
        until it is killed, so it still counts. A "stopped_deleting" record
        (killed, docker rm pending) does not (AB#863, capped in mark_stopped).
        """
        resident = [
            s
            for s in self._sandboxes.values()
            if s.state in ("running", "creating", "frozen", "deleting")
            and (api_key is None or s.api_key == api_key)
        ]
        return QuotaUsage(
            running_sandboxes=len(resident),
            vcpu=sum(s.resources.vcpu for s in resident),
            memory_gib=sum(s.resources.memory_gib for s in resident),
        )

    def quota(self) -> dict[str, Any]:
        usage = self._usage_now()
        running = [s for s in self._sandboxes.values() if s.state in ("running", "creating")]
        frozen = [s for s in self._sandboxes.values() if s.state == "frozen"]
        deleting = [s for s in self._sandboxes.values() if s.state == "deleting"]
        removing = [s for s in self._sandboxes.values() if s.state == "stopped_deleting"]
        now = _now()
        deleting_ages = [(now - s.deleted_at).total_seconds() for s in deleting if s.deleted_at is not None]
        stuck_after = DELETING_STUCK_AFTER.total_seconds()
        return {
            "limits": {
                "running_sandboxes": self._limits.running_sandboxes,
                "vcpu": self._limits.vcpu,
                "memory_gib": self._limits.memory_gib,
            },
            "usage": {
                "running_sandboxes": len(running),
                "frozen_sandboxes": len(frozen),
                "deleting_sandboxes": len(deleting),
                # AB#1162: deleting rooms past DELETING_STUCK_AFTER, and the age of the oldest
                # (0 when none). Both always present, so a watcher alerts on stuck > 0.
                "deleting_stuck_sandboxes": sum(1 for age in deleting_ages if age > stuck_after),
                "oldest_deleting_seconds": int(max(deleting_ages, default=0)),
                # Killed rooms whose docker rm is pending (AB#863): out of resident
                # quota, but their disk is still in use. removing_disk_gib is the
                # disk above the default each slot already assumes, the part a
                # broker disk budget counts.
                "removing_sandboxes": len(removing),
                "removing_disk_gib": sum(
                    max(s.resources.disk_gib - _BASE_ROOM_DISK_GIB, 0) for s in removing
                ),
                "resident_sandboxes": usage.running_sandboxes,
                "vcpu": usage.vcpu,
                "memory_gib": usage.memory_gib,
            },
            # §3.5 / §3.10-§3.11: guaranteed snapshot store and create pacing.
            "snapshot_store": self._max_snapshots,
            "creates_per_minute": self._creates_per_minute,
            "note": "Frozen sandboxes count toward resident quota; freeze does not free create slots",
        }

    def usage(self, *, group_by: str | None, labels: Iterable[str]) -> dict[str, Any]:
        """§3.13/§3.16: sandbox/vCPU/GiB hours, snapshot GiB-months and a dollar cost,
        grouped by label.  Metered by the second from running to deleted, including
        sandboxes that have already been collected (their log tombstone keeps the
        metering line)."""
        want = _parse_label_filters(labels)
        key = (group_by or "label.job").split("label.", 1)[-1]
        groups: dict[str, dict[str, float]] = {}
        now = _now()

        def record(labels_of: dict[str, str], vcpu: int, gib: int, seconds: float) -> str:
            group = labels_of.get(key, "unlabelled")
            hours = max(seconds, 0.0) / 3600
            entry = groups.setdefault(
                group, {"sandbox_hours": 0.0, "vcpu_hours": 0.0, "gib_hours": 0.0, "cost_usd": 0.0}
            )
            entry["sandbox_hours"] += hours
            entry["vcpu_hours"] += hours * vcpu
            entry["gib_hours"] += hours * gib
            entry["cost_usd"] += self._pricing.cost_usd(vcpu_hours=hours * vcpu, gib_hours=hours * gib)
            return group

        caller = self._caller_key()

        def mine(owner: str | None) -> bool:
            return caller is None or owner is None or owner == caller

        with self._lock:
            # A "deleting" record already has a tombstone; do not bill it twice.
            # Each key sees its own sandboxes, tombstones and snapshots only.
            actives = [s for s in self._sandboxes.values() if s.state not in _LEAVING and mine(s.api_key)]
            tombs = [t for t in self._log_tombstones.values()
                     if t.get("resources") is not None and mine(t.get("api_key"))]

        for sandbox in actives:
            if want and not all(sandbox.labels.get(k) == v for k, v in want.items()):
                continue
            seconds = (now - sandbox.created_at).total_seconds()
            record(sandbox.labels, sandbox.resources.vcpu, sandbox.resources.memory_gib, seconds)

        for tomb in tombs:
            if want and not all(tomb["labels"].get(k) == v for k, v in want.items()):
                continue
            seconds = (tomb["deleted_at"] - tomb["created_at"]).total_seconds()
            record(tomb["labels"], tomb["resources"].vcpu, tomb["resources"].memory_gib, seconds)

        # §3.16: snapshots are billed per GiB-month over their own retention TTL.
        snap_months = 0.0
        with self._lock:
            self._sweep_snapshots_locked()
            snap_records = [rec for sid, (_, rec) in self._snapshots.items() if self._snapshot_visible(sid)]
        for rec in snap_records:
            snap_months += api.snapshot_gib_months(rec.size_bytes, rec.ttl_seconds)
        snapshot_cost = self._pricing.cost_usd(snapshot_gib_months=snap_months)

        for entry in groups.values():
            entry["cost_usd"] = round(entry["cost_usd"], 6)
        total_cost = round(sum(e["cost_usd"] for e in groups.values()) + snapshot_cost, 6)
        return {
            "group_by": group_by or "label.job",
            "currency": "USD",
            "groups": groups,
            "snapshot_gib_months": round(snap_months, 6),
            "snapshot_cost_usd": round(snapshot_cost, 6),
            "total_cost_usd": total_cost,
        }

    def status(self) -> StatusReport:
        latencies = sorted(self._create_latencies_ms)
        p50 = int(latencies[len(latencies) // 2]) if latencies else 0
        attempts = len(self._create_latencies_ms)
        error_rate = (self._create_errors / attempts) if attempts else 0.0
        return StatusReport(
            status="operational",
            create_latency_p50_ms=p50,
            error_rate=round(error_rate, 4),
            region=self._region,
            runtime=self._runtime_label,
            kernel_isolation=False,
            dind=False,
            disk_enforced=self._enforce_disk,
        )

    def get_operation(self, operation_id: str) -> dict[str, Any]:
        with self._lock:
            op = self._operations.get(operation_id)
        if op is None:
            raise SandboxOpError("operation_not_found", 404, f"no operation {operation_id}")
        return {"operation_id": operation_id, **op}

    # ------------------------------------------------------------------ teardown
    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            pool, self._disk_pool = self._disk_pool, None
            if pool is not None:
                pool.shutdown(wait=False, cancel_futures=True)
            for sandbox in self._sandboxes.values():
                shutil.rmtree(sandbox.root, ignore_errors=True)
            shutil.rmtree(self._base, ignore_errors=True)
            self._sandboxes.clear()
            self._log_tombstones.clear()
            self._create_times.clear()

    def pricing(self) -> dict[str, Any]:
        """§3.16: expose the rate card and its Daytona/Modal reference comparison."""
        return {
            "vcpu_hour_usd": self._pricing.vcpu_hour_usd,
            "gib_hour_usd": self._pricing.gib_hour_usd,
            "snapshot_gib_month_usd": self._pricing.snapshot_gib_month_usd,
            "reference": self._pricing.reference_comparisons(),
        }


def _work_entry_parent(path: str) -> tuple[str, str]:
    if (
        not isinstance(path, str)
        or len(path) > 2048
        or "\x00" in path
        or not path.startswith("/work/")
        or posixpath.normpath(path) != path
    ):
        raise SandboxOpError("invalid_path", 400, "entry path must be normalized and beneath /work")
    parent, name = posixpath.split(path)
    if not name or name in (".", ".."):
        raise SandboxOpError("invalid_path", 400, "entry name is invalid")
    return parent, name


def _open_beneath(root: Path, path: str, flags: int, *, make_dirs: bool = False) -> int:
    """Open root/path one component at a time and never follow a symlink.

    The room writes the same directories through its bind mount. A check that
    resolves the path and a later open() that walks it again leave a gap: the
    room swaps a directory for a link to a host file (the hotel API key) in
    between. Opening each component with O_NOFOLLOW below an open directory
    closes that gap. A link anywhere in the path is a path_escape.
    """
    parts = [part for part in path.strip("/").split("/") if part not in ("", ".")]
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW
    dirfd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        for name in parts[:-1]:
            try:
                next_fd = os.open(name, dir_flags, dir_fd=dirfd)
            except FileNotFoundError:
                if not make_dirs:
                    raise
                os.mkdir(name, 0o755, dir_fd=dirfd)
                next_fd = os.open(name, dir_flags, dir_fd=dirfd)
            except OSError as exc:
                raise SandboxOpError("path_escape", 400, f"path is not a plain directory chain: {path}") from exc
            os.close(dirfd)
            dirfd = next_fd
        try:
            return os.open(parts[-1] if parts else ".", flags | os.O_NOFOLLOW, 0o644, dir_fd=dirfd)
        except FileNotFoundError:
            raise
        except OSError as exc:  # ELOOP: the last component is a link
            raise SandboxOpError("path_escape", 400, f"path ends in a link or cannot be opened: {path}") from exc
    finally:
        os.close(dirfd)


def _ensure_dir_beneath(root: Path, path: str, *, create: bool) -> int:
    """Open root/path as a directory fd one component at a time with O_NOFOLLOW."""
    parts = [part for part in path.strip("/").split("/") if part not in ("", ".")]
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW
    dirfd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        for name in parts:
            try:
                next_fd = os.open(name, dir_flags, dir_fd=dirfd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(name, 0o755, dir_fd=dirfd)
                except FileExistsError:
                    pass
                try:
                    next_fd = os.open(name, dir_flags, dir_fd=dirfd)
                except OSError as exc:
                    raise SandboxOpError("path_escape", 400, f"path is not a plain directory chain: {path}") from exc
            except OSError as exc:
                if not create and exc.errno == errno.ENOTDIR:
                    try:
                        is_link = stat.S_ISLNK(os.lstat(name, dir_fd=dirfd).st_mode)
                    except OSError:
                        is_link = True
                    if not is_link:
                        # A plain file, not a link: the directory is not there (404, as before F-16).
                        raise FileNotFoundError(errno.ENOENT, f"no directory {path}") from None
                raise SandboxOpError("path_escape", 400, f"path is not a plain directory chain: {path}") from exc
            os.close(dirfd)
            dirfd = next_fd
        result = dirfd
        dirfd = -1
        return result
    finally:
        if dirfd >= 0:
            os.close(dirfd)


def _walk_dirfd_chain(base_fd: int, parts: list[str], *, create: bool) -> int:
    """Walk relative directory parts from base_fd without following any symlink.
    Caller must close the returned fd (always a distinct fd from base_fd)."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW
    cur = os.dup(base_fd)
    try:
        for name in parts:
            try:
                nxt = os.open(name, dir_flags, dir_fd=cur)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(name, 0o755, dir_fd=cur)
                except FileExistsError:
                    pass
                try:
                    nxt = os.open(name, dir_flags, dir_fd=cur)
                except OSError as exc:
                    raise SandboxOpError("path_escape", 400, f"tar parent is not a plain directory: {name}") from exc
            except OSError as exc:
                raise SandboxOpError("path_escape", 400, f"tar parent is a symlink or invalid: {name}") from exc
            os.close(cur)
            cur = nxt
        out = cur
        cur = -1
        return out
    finally:
        if cur >= 0:
            os.close(cur)


def _tar_member_parts(name: str) -> list[str]:
    """The path parts of a tar member name; refuses absolute names and '..'."""
    if name.startswith("/") or ".." in Path(name).parts:
        raise SandboxOpError("unsafe_tar", 400, f"tar member escapes target: {name}")
    return [p for p in Path(name).parts if p not in ("", ".")]


def _tar_file_mode(mode: int) -> int:
    """The mode tarfile's filter="data" gives a regular file (what write_tar kept before F-16)."""
    mode &= 0o755  # no setuid/setgid/sticky, no group/other write
    if not mode & 0o100:
        mode &= ~0o111
    return mode | 0o600


def _extract_tar_to_dirfd(tf: tarfile.TarFile, base_fd: int) -> None:
    """Extract tar members below an open dirfd and never follow a symlink on the host.

    Every directory hop is opened with O_DIRECTORY | O_NOFOLLOW, so a symlink in
    a member's parent chain (one the room made, or one earlier in this tar) is a
    path_escape. Symlink members are created as symlinks, whatever they point
    at: the host never follows them, the room resolves them inside its own root
    (docs/CONFORMANCE.md files.tar: tar in and out keeps modes and symlinks).
    A symlink already at a member's own name is replaced, never written through.
    """
    members = tf.getmembers()
    for member in members:
        _tar_member_parts(member.name)
        if member.islnk():
            _tar_member_parts(member.linkname or "")
        elif not (member.isfile() or member.isdir() or member.issym()):
            raise SandboxOpError("unsafe_tar", 400, f"tar member type unsupported: {member.name}")

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW
    for member in members:
        parts = _tar_member_parts(member.name)
        if not parts:
            continue
        parent_fd = _walk_dirfd_chain(base_fd, parts[:-1], create=True)
        leaf = parts[-1]
        try:
            if member.isdir():
                try:
                    os.mkdir(leaf, 0o755, dir_fd=parent_fd)
                except FileExistsError:
                    if stat.S_ISLNK(os.lstat(leaf, dir_fd=parent_fd).st_mode):
                        os.unlink(leaf, dir_fd=parent_fd)
                        os.mkdir(leaf, 0o755, dir_fd=parent_fd)
                try:
                    os.close(os.open(leaf, dir_flags, dir_fd=parent_fd))
                except OSError as exc:
                    raise SandboxOpError(
                        "path_escape", 400, f"tar directory target is not a plain directory: {member.name}"
                    ) from exc
            elif member.isfile():
                _extract_tar_file(tf, member, parent_fd, leaf)
            elif member.issym():
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(leaf, dir_fd=parent_fd)
                os.symlink(member.linkname, leaf, dir_fd=parent_fd)
            elif member.islnk():
                src_parts = _tar_member_parts(member.linkname)
                if not src_parts:
                    raise SandboxOpError("unsafe_tar", 400, f"tar hard link has no target: {member.name}")
                try:
                    src_fd = _walk_dirfd_chain(base_fd, src_parts[:-1], create=False)
                except FileNotFoundError as exc:
                    raise SandboxOpError(
                        "unsafe_tar", 400, f"tar hard link target missing: {member.name} -> {member.linkname}"
                    ) from exc
                try:
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(leaf, dir_fd=parent_fd)
                    # follow_symlinks=False: a link to a symlink links the symlink itself.
                    os.link(src_parts[-1], leaf, src_dir_fd=src_fd, dst_dir_fd=parent_fd, follow_symlinks=False)
                except FileNotFoundError as exc:
                    raise SandboxOpError(
                        "unsafe_tar", 400, f"tar hard link target missing: {member.name} -> {member.linkname}"
                    ) from exc
                finally:
                    os.close(src_fd)
        finally:
            os.close(parent_fd)


def _extract_tar_file(tf: tarfile.TarFile, member: tarfile.TarInfo, parent_fd: int, leaf: str) -> None:
    mode = _tar_file_mode(member.mode)
    # O_NONBLOCK: a pipe the room left at this name refuses (ENXIO) instead of hanging the hotel.
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(leaf, flags, mode, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno not in (errno.ELOOP, errno.EMLINK):
            raise SandboxOpError("path_escape", 400, f"tar file target cannot be written: {member.name}") from exc
        # A symlink sits at this name: replace it, never write through it. O_EXCL:
        # if the room puts a new link here in between, refuse.
        os.unlink(leaf, dir_fd=parent_fd)
        try:
            fd = os.open(leaf, flags | os.O_EXCL, mode, dir_fd=parent_fd)
        except OSError as exc2:
            raise SandboxOpError(
                "path_escape", 400, f"tar file target changed during write_tar: {member.name}"
            ) from exc2
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise SandboxOpError("path_escape", 400, f"tar file target is not a plain file: {member.name}")
        os.fchmod(fd, mode)
        src = tf.extractfile(member)
        with os.fdopen(fd, "wb", closefd=False) as dst:
            if src is not None:
                shutil.copyfileobj(src, dst, 65536)
        os.utime(fd, (member.mtime, member.mtime))
    finally:
        os.close(fd)


def _archive_dirfd_to_tar(
    tf: tarfile.TarFile,
    dir_fd: int,
    prefix: str,
    *,
    excludes: set[str],
    includes: set[str],
) -> None:
    """Recursively archive a directory fd into tf without ever following a symlink.

    Symlinks go in as symlinks with their target text, absolute or not (a
    Python venv's bin/python -> /usr/bin/python3); only readlink touches them.
    Sockets, pipes and devices are left out.
    """
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW
    for name in sorted(os.listdir(dir_fd)):
        if not prefix:
            if name in excludes:
                continue
            if includes and name not in includes:
                continue
        arcname = f"{prefix}/{name}" if prefix else name
        try:
            st = os.lstat(name, dir_fd=dir_fd)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            try:
                link = os.readlink(name, dir_fd=dir_fd)
            except (FileNotFoundError, OSError):
                continue
            info = tarfile.TarInfo(name=arcname)
            info.type = tarfile.SYMTYPE
            info.linkname = link
            info.mode = 0o777
            info.mtime = int(st.st_mtime)
            tf.addfile(info)
        elif stat.S_ISDIR(st.st_mode):
            try:
                child_fd = os.open(name, dir_flags, dir_fd=dir_fd)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise SandboxOpError("path_escape", 400, f"directory swapped with symlink during read_tar: {arcname}") from exc
            try:
                fst = os.fstat(child_fd)
                info = tarfile.TarInfo(name=arcname)
                info.type = tarfile.DIRTYPE
                info.mode = fst.st_mode & 0o7777
                info.mtime = int(fst.st_mtime)
                tf.addfile(info)
                _archive_dirfd_to_tar(tf, child_fd, arcname, excludes=set(), includes=set())
            finally:
                os.close(child_fd)
        elif stat.S_ISREG(st.st_mode):
            try:
                file_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0), dir_fd=dir_fd)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise SandboxOpError("path_escape", 400, f"file swapped with symlink during read_tar: {arcname}") from exc
            try:
                fst = os.fstat(file_fd)
                if not stat.S_ISREG(fst.st_mode):
                    continue  # swapped for a pipe or device in between: left out, like one found as such
                info = tarfile.TarInfo(name=arcname)
                info.size = fst.st_size
                info.mode = fst.st_mode & 0o7777
                info.mtime = int(fst.st_mtime)
                with os.fdopen(file_fd, "rb", closefd=False) as fobj:
                    tf.addfile(info, fileobj=fobj)
            finally:
                os.close(file_fd)


def _render_cmd(request: ExecRequest) -> str:
    return request.cmd if isinstance(request.cmd, str) else " ".join(request.cmd)


def _parse_label_filters(labels: Iterable[str]) -> dict[str, str]:
    want: dict[str, str] = {}
    for item in labels:
        if "=" in item:
            k, _, v = item.partition("=")
            want[k] = v
        else:
            want[item] = ""
    return want


def _host_of(url: str) -> str:
    return url.split("://", 1)[-1].split("/", 1)[0] or "cathedral.computer"


def _child_peak_rss_bytes() -> int:
    """Peak resident set size of reaped children, normalised to bytes (§3.13 metrics).

    ``RUSAGE_CHILDREN.ru_maxrss`` is updated when a child is waited for, so it is read
    right after ``communicate()``.  macOS reports the value in bytes, Linux in kilobytes.
    """
    if resource is None:
        return 0
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    return int(peak) if sys.platform == "darwin" else int(peak) * 1024


def parse_sandbox_keys(raw: str) -> list[ApiKey]:
    """Parse ``CATHEDRAL_SANDBOX_KEYS`` into project keys.

    Format: comma-separated ``key:project[:max_running]`` entries.  A key listed in
    ``CATHEDRAL_SANDBOX_REVOKED_KEYS`` (comma-separated) is marked revoked.  §3.14:
    several keys per project, each with an individual ``max_running``; revocation
    blocks new calls but deletes nothing.
    """
    revoked = {
        part.strip()
        for part in os.environ.get("CATHEDRAL_SANDBOX_REVOKED_KEYS", "").split(",")
        if part.strip()
    }
    keys: list[ApiKey] = []
    for entry in filter(None, (part.strip() for part in raw.split(","))):
        # A malformed entry is refused, never skipped: skipping an empty
        # project left a hotel with zero keys (401 for everyone, including
        # the broker), and a stray comma minted a second key.
        fields = entry.split(":")
        if len(fields) < 2 or len(fields) > 3:
            raise api.SandboxContractError("invalid_key_store", f"key store entry {entry[:8]!r}...: want key:project[:max_running]")
        key, project = fields[0].strip(), fields[1].strip()
        if not key or not project:
            raise api.SandboxContractError("invalid_key_store", "key store entry with an empty key or project")
        max_running: int | None = None
        if len(fields) == 3 and fields[2].strip():
            try:
                max_running = int(fields[2].strip())
            except ValueError:
                raise api.SandboxContractError("invalid_key_store", f"max_running {fields[2].strip()!r} is not an integer") from None
        keys.append(ApiKey(key=key, project=project, max_running=max_running, revoked=key in revoked))
    return keys


def provider_from_environment(
    *,
    base_url: str | None = None,
    enforce_disk: bool = True,
    runtime_label: str = "memory",
    snapshot_dir: Path | None = None,
) -> InMemorySandboxProvider:
    """Build a strict provider from the Cathedral operator environment.

    Reads ``CATHEDRAL_SANDBOX_KEYS`` / ``CATHEDRAL_SANDBOX_REVOKED_KEYS`` for §3.14
    project-key auth, and ``CATHEDRAL_SANDBOX_QUOTA`` (``running:vcpu:memory_gib``)
    for the §3.8 project limits.  Unknown bearer keys are refused (require_known_keys).
    Per-key ``max_running`` sub-quotas are enforced via ``CATHEDRAL_KEY_QUOTAS`` in
    :func:`cathedral.sandbox_api.evaluate_quota`.

    ``enforce_disk`` defaults on for customer-shaped boots so ``disk_gib`` is a real
    ceiling (customer checklist §3.6), not only a recorded number.
    """
    limits: QuotaLimits | None = None
    raw_quota = os.environ.get("CATHEDRAL_SANDBOX_QUOTA", "").strip()
    if raw_quota:
        # The kit writes this from size.py. A malformed value used to fall
        # back to 500/1,000/3,000 with no log; it is refused instead.
        parts = [p.strip() for p in raw_quota.split(":")]
        try:
            if len(parts) != 3:
                raise ValueError("want running:vcpu:memory_gib")
            limits = QuotaLimits(running_sandboxes=int(parts[0]), vcpu=int(parts[1]), memory_gib=int(parts[2]))
        except ValueError as exc:
            raise api.SandboxContractError("invalid_quota", f"CATHEDRAL_SANDBOX_QUOTA {raw_quota!r}: {exc}") from None
    keys = parse_sandbox_keys(os.environ.get("CATHEDRAL_SANDBOX_KEYS", ""))
    return InMemorySandboxProvider(
        limits=limits,
        keys=keys,
        base_url=base_url,
        require_known_keys=True,
        enforce_disk=enforce_disk,
        runtime_label=runtime_label,
        snapshot_dir=snapshot_dir,
    )


def _check_member(member: tarfile.TarInfo) -> None:
    """The same path and link refusals as _safe_extract, for one member of a streamed tar."""
    name = member.name
    if name.startswith("/") or ".." in Path(name).parts:
        raise SandboxOpError("unsafe_tar", 400, f"tar member escapes target: {name}")
    if member.isdev():
        raise SandboxOpError("unsafe_tar", 400, f"tar member is a device node: {name}")
    if member.issym() or member.islnk():
        link = member.linkname or ""
        if link.startswith("/") or ".." in Path(link).parts:
            raise SandboxOpError("unsafe_tar", 400, f"tar link escapes target: {name} -> {link}")


def _safe_extract(tf: tarfile.TarFile, target: Path) -> None:
    """Extract tar members without path/symlink escape (fail closed)."""
    base = target.resolve()
    for member in tf.getmembers():
        name = member.name
        if name.startswith("/") or ".." in Path(name).parts:
            raise SandboxOpError("unsafe_tar", 400, f"tar member escapes target: {name}")
        if member.issym() or member.islnk():
            link = member.linkname or ""
            if link.startswith("/") or ".." in Path(link).parts:
                raise SandboxOpError(
                    "unsafe_tar",
                    400,
                    f"tar link escapes target: {name} -> {link}",
                )
        dest = (base / name).resolve()
        try:
            dest.relative_to(base)
        except ValueError as exc:
            raise SandboxOpError("unsafe_tar", 400, f"tar member escapes target: {name}") from exc
    # Prefer filter="data"; never fall back to unfiltered extractall.
    try:
        tf.extractall(base, filter="data")
    except TypeError:
        # Python < 3.12: extract members one-by-one after the checks above.
        for member in tf.getmembers():
            if member.isfile() or member.isdir():
                tf.extract(member, path=base)
            # Skip links/devices on old Python — refuse rather than invent host links.
            elif member.issym() or member.islnk():
                raise SandboxOpError(
                    "unsafe_tar",
                    400,
                    "symlink/hardlink members require Python 3.12+ filter=data",
                )


# Kept small: an ImageStatus document when a ref is unknown to the cache.
class ImageStatusLike:
    def __init__(self, ref: str, cached: bool, size_bytes: int, digest: str | None) -> None:
        self._doc = api.ImageStatus(ref=ref, cached=cached, size_bytes=size_bytes, digest=digest).to_document()

    def to_document(self) -> Mapping[str, object]:
        return self._doc


__all__ = [
    "InMemorySandboxProvider",
    "SandboxOpError",
    "SandboxProvider",
    "parse_sandbox_keys",
    "provider_from_environment",
]
