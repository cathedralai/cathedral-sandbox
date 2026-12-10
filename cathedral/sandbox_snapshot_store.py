"""Durable per-boot snapshot index on hotel scratch (Spec 070 v2 PR B).

Keeps snapshot metadata (`index.json`) and `/work` archives (`tars/<id>.tar.gz`)
outside the ephemeral `mkdtemp` room-work base so an API process crash/restart
on the same boot does not wipe committed snapshots or trigger mass removal of
`cathedral-snap-*` images.

Storage rules:
  - Lives strictly on per-boot random-key scratch (`$ROOM_DATA_DIR/snapshots`),
    never on the long-lived LUKS2 data volume (`/srv/sealed-data`).
  - Stores strictly non-secret metadata: `api_key_sha256` (never raw `api_key`),
    `owner_id`, sizes, digests, and optional `offload` ciphertext `k1_wrap`
    (never plaintext DEKs or S3 sub-tokens).
  - Enabled only when `CATHEDRAL_SNAPSHOT_STORE_DIR` is set (default OFF;
    delete legacy in-memory fallback 14 days after the last sealed hotel runs
    this build, calendar backstop 2027-02-28).
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import stat
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

SCHEMA_VERSION = 1
SNAPSHOT_STORE_DIR_ENV = "CATHEDRAL_SNAPSHOT_STORE_DIR"
TARS_SUBDIR = "tars"
INDEX_FILENAME = "index.json"

IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
SNAP_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
TAR_BASENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.tar\.gz$")

_OFFLOAD_ALLOWED_KEYS = frozenset(
    {"hotel", "state", "s3_prefix", "manifest_sha256", "k1_wrap", "sealed_bytes"}
)


def snapshot_store_dir() -> Path | None:
    """Return configured snapshot store directory, or None when disabled (default OFF)."""
    raw = os.environ.get(SNAPSHOT_STORE_DIR_ENV, "").strip()
    if not raw:
        return None
    return Path(raw)


def api_key_sha256(api_key: str) -> str:
    """Return SHA-256 hex digest of an API key (never persist raw keys)."""
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def is_valid_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA256_HEX_RE.fullmatch(value))


def is_valid_committed_image_id(value: Any) -> bool:
    return isinstance(value, str) and bool(IMAGE_ID_RE.fullmatch(value))


def is_valid_snapshot_id(value: Any) -> bool:
    return (
        isinstance(value, str)
        and ".." not in value
        and "/" not in value
        and "\\" not in value
        and bool(SNAP_ID_RE.fullmatch(value))
    )


def safe_tar_relpath(snapshot_id: str) -> str:
    if not is_valid_snapshot_id(snapshot_id):
        raise ValueError(f"invalid snapshot id: {snapshot_id!r}")
    return f"{TARS_SUBDIR}/{snapshot_id}.tar.gz"


def resolve_safe_tar_path(root: Path, relpath: Any) -> Path | None:
    """Resolve `tars/<name>.tar.gz` strictly under *root*/tars with no traversal or symlinks."""
    if not isinstance(relpath, str) or "\x00" in relpath or "\\" in relpath:
        return None
    parts = relpath.split("/")
    if len(parts) != 2 or parts[0] != TARS_SUBDIR:
        return None
    basename = parts[1]
    if ".." in basename or not TAR_BASENAME_RE.fullmatch(basename):
        return None
    tars_dir = root / TARS_SUBDIR
    try:
        if root.is_symlink() or tars_dir.is_symlink():
            return None
        candidate = tars_dir / basename
        if candidate.is_symlink():
            return None
        resolved_tars = tars_dir.resolve()
        resolved_candidate = candidate.resolve()
        if resolved_candidate.parent != resolved_tars:
            return None
    except OSError:
        return None
    return candidate


def stat_regular_nofollow(path: Path) -> os.stat_result | None:
    """Open *path* with O_NOFOLLOW and return fstat if it is a regular file, else None."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
    except OSError:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    if not stat.S_ISREG(st.st_mode):
        return None
    return st


def _sanitize_offload(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, Mapping):
        return None
    out: dict[str, Any] = {}
    for key in _OFFLOAD_ALLOWED_KEYS:
        if key not in raw or raw[key] is None:
            continue
        val = raw[key]
        if key == "k1_wrap":
            if isinstance(val, Mapping):
                # Ciphertext wrap structure only (never plaintext DEK).
                out[key] = copy.deepcopy(dict(val))
        elif key == "sealed_bytes":
            if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
                out[key] = val
        elif isinstance(val, str):
            out[key] = val
    return out or None


def _sanitize_entry(snap_id: str, entry: Mapping[str, Any]) -> dict[str, Any]:
    if not is_valid_snapshot_id(snap_id):
        raise ValueError(f"invalid snapshot_id {snap_id!r}")
    committed_image_id = entry.get("committed_image_id")
    if not is_valid_committed_image_id(committed_image_id):
        raise ValueError(f"snapshot {snap_id} missing valid committed_image_id")
    key_digest = entry.get("api_key_sha256")
    if not is_valid_sha256_hex(key_digest):
        raise ValueError(f"snapshot {snap_id} missing valid api_key_sha256")
    owner = entry.get("owner_id")
    if not isinstance(owner, str) or not owner.startswith(f"{key_digest[:16]}:"):
        raise ValueError(f"snapshot {snap_id} owner_id does not match api_key_sha256")
    work_sha = entry.get("work_archive_sha256")
    if not is_valid_sha256_hex(work_sha):
        raise ValueError(f"snapshot {snap_id} missing valid work_archive_sha256")
    relpath = entry.get("work_archive_relpath") or safe_tar_relpath(snap_id)
    if relpath != safe_tar_relpath(snap_id):
        raise ValueError(f"snapshot {snap_id} unexpected work_archive_relpath {relpath!r}")
    image_name = entry.get("image_name") or f"cathedral-snap-{snap_id}:latest"
    if image_name != f"cathedral-snap-{snap_id}:latest":
        raise ValueError(f"snapshot {snap_id} unexpected image_name {image_name!r}")

    labels_raw = entry.get("labels")
    labels = (
        {str(k): str(v) for k, v in labels_raw.items()}
        if isinstance(labels_raw, Mapping)
        else {}
    )
    out: dict[str, Any] = {
        "snapshot_id": snap_id,
        "name": entry.get("name") if isinstance(entry.get("name"), str) and entry.get("name") else None,
        "labels": labels,
        "created_at": str(entry["created_at"]),
        "ttl_seconds": int(entry["ttl_seconds"]),
        "source_sandbox_id": str(entry.get("source_sandbox_id") or ""),
        "api_key_sha256": key_digest,
        "owner_id": owner,
        "image_name": image_name,
        "committed_image_id": committed_image_id,
        "work_archive_relpath": relpath,
        "work_archive_sha256": work_sha,
        "work_archive_bytes": int(entry["work_archive_bytes"]),
        "layer_size_bytes": int(entry.get("layer_size_bytes", 0)),
        "image_size_bytes": int(entry.get("image_size_bytes", 0)),
        "size_bytes": int(entry["size_bytes"]),
        "disk_cap_bytes": int(entry.get("disk_cap_bytes", entry["size_bytes"])),
    }
    raw_base_key = entry.get("base_image_key")
    if isinstance(raw_base_key, str) and raw_base_key and len(raw_base_key) <= 256:
        out["base_image_key"] = raw_base_key
    raw_base_bytes = entry.get("base_image_bytes")
    if isinstance(raw_base_bytes, int) and not isinstance(raw_base_bytes, bool) and raw_base_bytes > 0:
        out["base_image_bytes"] = raw_base_bytes
    offload = _sanitize_offload(entry.get("offload"))
    if offload is not None:
        out["offload"] = offload
    return out


def fsync_dir(directory: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        fd = os.open(directory, flags)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


_fsync_dir = fsync_dir


class SnapshotIndexStore:
    """Atomic per-boot JSON index for committed snapshots (`$ROOM_DATA_DIR/snapshots`)."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.tars_dir = self.root / TARS_SUBDIR
        self.index_path = self.root / INDEX_FILENAME
        self._lock = threading.Lock()
        self._entries: dict[str, dict[str, Any]] = {}
        self._dirty: bool = False
        self.corrupt: bool = False
        self.unknown_schema: bool = False
        self.corrupt_reason: str | None = None
        self._check_writable()

    @classmethod
    def from_env(cls) -> SnapshotIndexStore | None:
        directory = snapshot_store_dir()
        if directory is None:
            return None
        return cls(directory)

    def _check_writable(self) -> None:
        """Fail closed at startup if the snapshot store directory is not writable."""
        probe = self.root / f"{INDEX_FILENAME}.probe-{os.getpid()}-{threading.get_ident()}"
        try:
            self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
            self.tars_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                os.chmod(self.root, 0o700)
                os.chmod(self.tars_dir, 0o700)
            except OSError:
                pass
            fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.close(fd)
            probe.unlink()
        except OSError as exc:
            raise RuntimeError(
                f"snapshot store is not writable: cannot create a file in {self.root} "
                f"for {SNAPSHOT_STORE_DIR_ENV}={self.root} ({exc.__class__.__name__}: {exc.strerror or exc}); "
                "the directory must exist and belong to the user the hotel API runs as"
            ) from exc

    def tar_path_for(self, snapshot_id: str) -> Path:
        if not is_valid_snapshot_id(snapshot_id):
            raise ValueError(f"invalid snapshot id: {snapshot_id!r}")
        return self.tars_dir / f"{snapshot_id}.tar.gz"

    def _mark_corrupt(self, reason: str, *, preserve_file: bool, unknown_schema: bool = False) -> None:
        self.corrupt = True
        self.unknown_schema = unknown_schema
        self.corrupt_reason = reason
        self._entries = {}
        preserved_note = ""
        if preserve_file:
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            backup = self.root / f"{INDEX_FILENAME}.corrupt.{ts}"
            try:
                os.replace(self.index_path, backup)
                preserved_note = f"; preserved as {backup}"
            except OSError:
                preserved_note = "; could not rename corrupt file"
        print(
            f"ALERT cathedral-sandbox: snapshot index {self.index_path} is unusable ({reason})"
            f"{preserved_note}; skipping snapshot image reconciliation for this process lifetime",
            file=sys.stderr,
            flush=True,
        )

    def load(self) -> dict[str, dict[str, Any]]:
        """Load and validate `index.json`. Corrupt or unknown schema fails safe."""
        with self._lock:
            self.corrupt = False
            self.unknown_schema = False
            self.corrupt_reason = None
            self._dirty = False
            try:
                raw = self.index_path.read_text(encoding="utf-8")
            except FileNotFoundError:
                self._entries = {}
                return {}
            except OSError as exc:
                self._mark_corrupt(f"read error: {exc}", preserve_file=True)
                return {}

            try:
                data = json.loads(raw)
            except ValueError as exc:
                self._mark_corrupt(f"invalid JSON: {exc}", preserve_file=True)
                return {}

            if not isinstance(data, dict):
                self._mark_corrupt("top-level JSON value is not an object", preserve_file=True)
                return {}

            version = data.get("schema_version")
            if version != SCHEMA_VERSION:
                # Unknown schema version (e.g. rollback from a newer build): leave index.json untouched.
                self._mark_corrupt(
                    f"unsupported schema_version {version!r} (expected {SCHEMA_VERSION})",
                    preserve_file=False,
                    unknown_schema=True,
                )
                return {}

            snapshots = data.get("snapshots")
            if not isinstance(snapshots, dict):
                self._mark_corrupt("snapshots field is not an object", preserve_file=True)
                return {}

            loaded: dict[str, dict[str, Any]] = {}
            for snap_id, entry in snapshots.items():
                if isinstance(snap_id, str) and isinstance(entry, dict):
                    loaded[snap_id] = copy.deepcopy(entry)
            self._entries = loaded
            return copy.deepcopy(loaded)

    def _write_locked(self, entries: dict[str, dict[str, Any]]) -> None:
        if self.unknown_schema:
            # Never clobber an unknown-schema index file on disk.
            self._entries = entries
            return
        payload = {"schema_version": SCHEMA_VERSION, "snapshots": entries}
        encoded = (json.dumps(payload, sort_keys=True, indent=2) + "\n").encode("utf-8")
        tmp = self.root / f".{INDEX_FILENAME}.{os.getpid()}.{threading.get_ident()}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        try:
            self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd = os.open(tmp, flags, 0o600)
            try:
                try:
                    os.fchmod(fd, 0o600)
                except (AttributeError, OSError):
                    pass
                view = memoryview(encoded)
                written = 0
                while written < len(view):
                    written += os.write(fd, view[written:])
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, self.index_path)
            _fsync_dir(self.root)
        except OSError:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        self._entries = entries
        self._dirty = False

    def put(self, snapshot_id: str, entry: Mapping[str, Any]) -> None:
        """Atomically persist one committed snapshot entry."""
        clean = _sanitize_entry(snapshot_id, entry)
        with self._lock:
            updated = copy.deepcopy(self._entries)
            updated[snapshot_id] = clean
            self._write_locked(updated)

    def update_offload(self, snapshot_id: str, offload: Mapping[str, Any]) -> None:
        """Atomically update non-secret offload metadata on an existing persisted entry."""
        clean_offload = _sanitize_offload(offload)
        if clean_offload is None:
            return
        with self._lock:
            if snapshot_id not in self._entries:
                return
            updated = copy.deepcopy(self._entries)
            updated[snapshot_id]["offload"] = clean_offload
            self._write_locked(updated)

    def delete(self, snapshot_id: str) -> bool:
        """Remove *snapshot_id*'s tar (if still on disk) and remove it from the index.

        Unlinks the tar file first to free scratch space before rewriting ``index.json``.
        If persisting ``index.json`` fails with ``OSError`` (e.g. ENOSPC), keeps in-memory
        state consistent, marks the index dirty for later flush, logs an alert, and returns
        ``False`` rather than raising.
        """
        with self._lock:
            entry = self._entries.get(snapshot_id)
            if entry is None:
                return True
            tar_path = resolve_safe_tar_path(self.root, entry.get("work_archive_relpath"))
            if tar_path is not None and stat_regular_nofollow(tar_path) is not None:
                try:
                    tar_path.unlink(missing_ok=True)
                except OSError as exc:
                    print(
                        f"ALERT cathedral-sandbox: failed to unlink tar for deleted snapshot {snapshot_id} "
                        f"({exc.__class__.__name__}: {exc})",
                        file=sys.stderr,
                        flush=True,
                    )
            updated = copy.deepcopy(self._entries)
            updated.pop(snapshot_id, None)
            try:
                self._write_locked(updated)
                return True
            except OSError as exc:
                self._entries = updated
                self._dirty = True
                print(
                    f"ALERT cathedral-sandbox: failed to persist snapshot index after deleting {snapshot_id} "
                    f"({exc.__class__.__name__}: {exc}); in-memory state updated and flush deferred",
                    file=sys.stderr,
                    flush=True,
                )
                return False

    def replace_all(self, entries: Mapping[str, Mapping[str, Any]]) -> bool:
        """Atomically replace the persisted index (used after startup pruning)."""
        with self._lock:
            cleaned: dict[str, dict[str, Any]] = {
                str(sid): copy.deepcopy(dict(val)) for sid, val in entries.items()
            }
            try:
                self._write_locked(cleaned)
                return True
            except OSError as exc:
                self._entries = cleaned
                self._dirty = True
                print(
                    f"ALERT cathedral-sandbox: failed to persist pruned snapshot index "
                    f"({exc.__class__.__name__}: {exc}); in-memory state updated and flush deferred",
                    file=sys.stderr,
                    flush=True,
                )
                return False

    def flush_if_dirty(self) -> bool:
        """Retry persisting the in-memory index after an earlier disk-full failure."""
        with self._lock:
            if not self._dirty or self.corrupt:
                return True
            try:
                self._write_locked(copy.deepcopy(self._entries))
                return True
            except OSError as exc:
                print(
                    f"ALERT cathedral-sandbox: deferred snapshot index flush failed "
                    f"({exc.__class__.__name__}: {exc}); will retry on next sweep",
                    file=sys.stderr,
                    flush=True,
                )
                return False

    def referenced_tar_names(self) -> set[str]:
        """Tar basenames currently referenced by entries in the index."""
        with self._lock:
            return {
                Path(entry["work_archive_relpath"]).name
                for entry in self._entries.values()
                if isinstance(entry.get("work_archive_relpath"), str)
            }

    def expired_entries(
        self,
        *,
        exclude_ids: set[str] | frozenset[str] = frozenset(),
        now: datetime | None = None,
    ) -> list[tuple[str, dict[str, Any]]]:
        """Return persisted entries not in *exclude_ids* whose TTL has elapsed."""
        current = now if now is not None else datetime.now(timezone.utc)
        out: list[tuple[str, dict[str, Any]]] = []
        with self._lock:
            if self.corrupt:
                return out
            for snap_id, entry in self._entries.items():
                if snap_id in exclude_ids:
                    continue
                try:
                    created_at = datetime.fromisoformat(str(entry["created_at"]))
                    if created_at.tzinfo is None:
                        created_at = created_at.replace(tzinfo=timezone.utc)
                    ttl_seconds = int(entry["ttl_seconds"])
                    if ttl_seconds < 1:
                        continue
                except (KeyError, TypeError, ValueError):
                    continue
                if current >= created_at + timedelta(seconds=ttl_seconds):
                    out.append((snap_id, copy.deepcopy(entry)))
        return out

    def named_images(self) -> set[str]:
        """Snapshot image tags currently recorded in the index."""
        with self._lock:
            return {
                entry["image_name"]
                for entry in self._entries.values()
                if isinstance(entry.get("image_name"), str) and entry["image_name"]
            }


__all__ = [
    "INDEX_FILENAME",
    "SCHEMA_VERSION",
    "SNAPSHOT_STORE_DIR_ENV",
    "SnapshotIndexStore",
    "TARS_SUBDIR",
    "api_key_sha256",
    "fsync_dir",
    "is_valid_committed_image_id",
    "is_valid_sha256_hex",
    "is_valid_snapshot_id",
    "resolve_safe_tar_path",
    "safe_tar_relpath",
    "snapshot_store_dir",
    "stat_regular_nofollow",
]
