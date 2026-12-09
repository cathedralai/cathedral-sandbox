"""Guest-side Hippius snapshot offload, re-seal, and import (AB#1187 Steps 2 & 4, AB#897).

Lazy-imported by DockerGuestProvider only when ROOM_SNAPSHOT_OFFLOAD=1 and an
offload, reseal, or import route is called. Normal snapshot saves and same-hotel
forks never import or execute this module.

Security invariants:
- Plaintext snapshot bytes and DEKs never leave the sealed guest.
- Hippius sub-token credentials are passed only via child-process environment
  variables (RCLONE_CONFIG_HIPPIUS_* with RCLONE_CONFIG=/dev/null), never in
  argv, never in files on disk, and never in error messages or logs.
- Every uploaded object is read back in full (rclone cat) and verified against
  its sealed length and sha256 before reporting "stored" (spec 3.3).
- Imported objects are decrypted to temporary paths, verified against manifest
  plaintext and sealed hashes/sizes, and discarded on any error.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import os
import re
import shutil
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, TypeVar
from urllib.parse import urlparse

from cathedral import snapshot_seal as ss

_T = TypeVar("_T")

_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_REGION_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_PREFIX_RE = re.compile(r"^snap/(?P<hotel>[A-Za-z0-9][A-Za-z0-9_-]{0,63})/(?P<sid>snap_[0-9A-Za-z]{1,64})/$")
_S3_HOST_ENV = "ROOM_SNAPSHOT_S3_HOST"
_ALLOW_HTTP_ENV = "ROOM_SNAPSHOT_ALLOW_HTTP"
_RCLONE_BIN_ENV = "ROOM_SNAPSHOT_RCLONE_BIN"
_KEK_FILE_ENV = "ROOM_SNAPSHOT_KEK_FILE"
_CLUSTER_KEK_FILE_ENV = "ROOM_SNAPSHOT_CLUSTER_KEK_FILE"
_X25519_FILE_ENV = "ROOM_SNAPSHOT_X25519_FILE"
_BINDING_FILE_ENV = "ROOM_SNAPSHOT_BINDING_FILE"
_IPC_KEY_FILE_ENV = "ROOM_SNAPSHOT_IPC_KEY_FILE"
DEFAULT_X25519_FILE = "/run/sealed-snapshot-x25519"
DEFAULT_BINDING_FILE = "/run/sealed-snapshot-binding"
DEFAULT_IPC_KEY_FILE = "/run/sealed-snapshot-ipc-key"
_RESEAL_IPC_DOMAIN = b"reseal-v1\x00"
_MANIFEST_MAX_BYTES = 1 << 20  # 1 MiB cap on decrypted manifest JSON
_READ_CHUNK = 1 << 20


class SnapshotOffloadError(Exception):
    """Structured error mapped to HTTP responses by DockerGuestProvider.

    Never carries secret values, access keys, or plaintext snapshot bytes.
    """

    def __init__(self, code: str, http_status: int, message: str, *, retry_after: int | None = None):
        super().__init__(message)
        self.code = code
        self.http_status = http_status
        self.message = message
        self.retry_after = retry_after


@dataclass(frozen=True)
class S3Target:
    endpoint: str
    region: str
    bucket: str
    prefix: str
    hotel: str
    snapshot_id: str
    access_key_id: str
    secret_access_key: str

    def __repr__(self) -> str:
        return (
            f"S3Target(endpoint={self.endpoint!r}, region={self.region!r}, "
            f"bucket={self.bucket!r}, prefix={self.prefix!r}, credentials='[redacted]')"
        )


def _clean_secret(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value or any(c in value for c in ("\x00", "\r", "\n")):
        raise SnapshotOffloadError("invalid_storage_request", 400, f"missing or invalid {field}")
    return value


def validate_s3_target(
    payload: Mapping[str, Any],
    *,
    expected_snapshot_id: str,
    expected_hotel: str | None = None,
    env: Mapping[str, str] | None = None,
) -> S3Target:
    """Validate the broker-provided S3 target and scoped prefix."""
    e = os.environ if env is None else env
    if not isinstance(payload, Mapping):
        raise SnapshotOffloadError("invalid_storage_request", 400, "request body must be a JSON object")
    if not ss.SNAPSHOT_ID_RE.fullmatch(expected_snapshot_id):
        raise SnapshotOffloadError("invalid_snapshot_id", 400, "invalid snapshot_id")

    endpoint = payload.get("endpoint")
    if not isinstance(endpoint, str) or not endpoint.strip():
        raise SnapshotOffloadError("invalid_storage_request", 400, "missing endpoint")
    endpoint = endpoint.strip().rstrip("/")
    parsed = urlparse(endpoint)
    allow_http = e.get(_ALLOW_HTTP_ENV, "").strip() == "1"
    allowed_schemes = ("https", "http") if allow_http else ("https",)
    if parsed.scheme not in allowed_schemes or not parsed.hostname:
        raise SnapshotOffloadError("invalid_storage_endpoint", 400, "endpoint must be an https origin")
    if parsed.username or parsed.password or parsed.path or parsed.params or parsed.query or parsed.fragment:
        raise SnapshotOffloadError("invalid_storage_endpoint", 400, "endpoint must be a bare origin without credentials or path")
    allowed_host = e.get(_S3_HOST_ENV, "").strip()
    if allowed_host and parsed.netloc.lower() != allowed_host.lower():
        raise SnapshotOffloadError("storage_endpoint_refused", 403, "endpoint host is not allowed by measured configuration")

    region = payload.get("region")
    if not isinstance(region, str) or not _REGION_RE.fullmatch(region):
        raise SnapshotOffloadError("invalid_storage_request", 400, "invalid region")

    bucket = payload.get("bucket")
    if not isinstance(bucket, str) or not _BUCKET_RE.fullmatch(bucket) or ".." in bucket:
        raise SnapshotOffloadError("invalid_storage_request", 400, "invalid bucket")

    prefix = payload.get("prefix")
    if not isinstance(prefix, str):
        raise SnapshotOffloadError("invalid_storage_request", 400, "missing prefix")
    m = _PREFIX_RE.fullmatch(prefix)
    if not m:
        raise SnapshotOffloadError("invalid_storage_prefix", 400, "prefix must be snap/<hotel>/<snapshot_id>/")
    prefix_hotel, prefix_sid = m.group("hotel"), m.group("sid")
    if prefix_sid != expected_snapshot_id:
        raise SnapshotOffloadError("invalid_storage_prefix", 400, "prefix snapshot id does not match snapshot_id")
    if expected_hotel and prefix_hotel != expected_hotel:
        raise SnapshotOffloadError("invalid_storage_prefix", 400, "prefix hotel does not match expected hotel")

    akid = _clean_secret(payload.get("access_key_id"), "access_key_id")
    secret = _clean_secret(payload.get("secret_access_key"), "secret_access_key")

    return S3Target(
        endpoint=endpoint,
        region=region,
        bucket=bucket,
        prefix=prefix,
        hotel=prefix_hotel,
        snapshot_id=prefix_sid,
        access_key_id=akid,
        secret_access_key=secret,
    )


def resolve_rclone_bin(explicit: str | None = None, env: Mapping[str, str] | None = None) -> str:
    e = os.environ if env is None else env
    candidates = [
        explicit,
        e.get(_RCLONE_BIN_ENV, "").strip() or None,
        "/opt/pool-room/bin/rclone",
        shutil.which("rclone", path=e.get("PATH")),
        "/usr/local/bin/rclone",
    ]
    for cand in candidates:
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    raise SnapshotOffloadError("snapshot_rclone_missing", 503, "rclone binary is not installed on this hotel", retry_after=30)


def load_kek_file(path: str | None) -> bytes | None:
    """Read a 32-byte KEK (raw 32 bytes or 64-char hex) from a tmpfs key file."""
    if not path:
        return None
    p = Path(path)
    if not p.is_file():
        return None
    try:
        raw = p.read_bytes()
    except OSError:
        return None
    if len(raw) == ss.KEY_BYTES:
        return raw
    text = raw.strip()
    if len(text) == ss.KEY_BYTES * 2:
        try:
            decoded = bytes.fromhex(text.decode("ascii"))
            if len(decoded) == ss.KEY_BYTES:
                return decoded
        except (ValueError, UnicodeDecodeError):
            return None
    return None


def resolve_keks(
    *,
    explicit_kek: bytes | None = None,
    explicit_cluster_kek: bytes | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[bytes | None, bytes | None]:
    e = os.environ if env is None else env
    kek = explicit_kek if explicit_kek is not None else load_kek_file(e.get(_KEK_FILE_ENV, "").strip() or None)
    cluster = (
        explicit_cluster_kek
        if explicit_cluster_kek is not None
        else load_kek_file(e.get(_CLUSTER_KEK_FILE_ENV, "").strip() or None)
    )
    return kek, cluster


def load_binding_file(path: str | None) -> str:
    """Read a 64-lowercase-hex binding_sha256 from a tmpfs runtime file, or empty string."""
    if not path:
        return ""
    p = Path(path)
    if not p.is_file():
        return ""
    try:
        text = p.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        return ""
    return text if ss.SHA256_RE.fullmatch(text) else ""


def resolve_x25519_identity(
    *,
    explicit_private: bytes | None = None,
    explicit_binding: str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[bytes | None, str]:
    """Dynamically resolve this boot's X25519 private key and binding_sha256 from /run (or explicit args)."""
    e = os.environ if env is None else env
    priv = explicit_private
    binding = explicit_binding or ""
    if priv is None and ss.attested_reseal_enabled(e):
        priv = load_kek_file(e.get(_X25519_FILE_ENV, "").strip() or DEFAULT_X25519_FILE)
    if not binding and ss.attested_reseal_enabled(e):
        binding = load_binding_file(e.get(_BINDING_FILE_ENV, "").strip() or DEFAULT_BINDING_FILE)
    return priv, binding


def resolve_ipc_key(
    *,
    explicit_ipc_key: bytes | None = None,
    env: Mapping[str, str] | None = None,
) -> bytes | None:
    """Read the 32-byte loopback IPC HMAC key written by room_receipts.py."""
    if explicit_ipc_key is not None:
        return explicit_ipc_key if isinstance(explicit_ipc_key, bytes) and len(explicit_ipc_key) == ss.KEY_BYTES else None
    e = os.environ if env is None else env
    return load_kek_file(e.get(_IPC_KEY_FILE_ENV, "").strip() or DEFAULT_IPC_KEY_FILE)


def compute_reseal_ipc_mac(
    ipc_key: bytes,
    *,
    snapshot_id: str,
    target_hotel: str,
    target_binding_sha256: str,
    target_x25519_public_b64: str,
) -> str:
    """Compute loopback HMAC-SHA256 authenticating a TEE-verified reseal target from room_receipts.py."""
    msg = (
        _RESEAL_IPC_DOMAIN
        + snapshot_id.encode("utf-8")
        + b"\x00"
        + target_hotel.encode("utf-8")
        + b"\x00"
        + target_binding_sha256.encode("utf-8")
        + b"\x00"
        + target_x25519_public_b64.encode("utf-8")
    )
    return hmac.new(ipc_key, msg, hashlib.sha256).hexdigest()


def verify_reseal_ipc_mac(
    ipc_key: bytes | None,
    *,
    snapshot_id: str,
    target_hotel: str,
    target_binding_sha256: str,
    target_x25519_public_b64: str,
    mac_hex: str | None,
) -> bool:
    if not isinstance(ipc_key, bytes) or len(ipc_key) != ss.KEY_BYTES:
        return False
    if not isinstance(mac_hex, str) or not ss.SHA256_RE.fullmatch(mac_hex):
        return False
    expected = compute_reseal_ipc_mac(
        ipc_key,
        snapshot_id=snapshot_id,
        target_hotel=target_hotel,
        target_binding_sha256=target_binding_sha256,
        target_x25519_public_b64=target_x25519_public_b64,
    )
    return hmac.compare_digest(expected, mac_hex)


def rclone_env(target: S3Target, base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Minimal child environment for rclone. Credentials never appear in argv or files."""
    src = os.environ if base_env is None else base_env
    out: dict[str, str] = {
        "PATH": src.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": src.get("HOME", "/tmp"),
        "RCLONE_CONFIG": "/dev/null",
        "RCLONE_CONFIG_HIPPIUS_TYPE": "s3",
        "RCLONE_CONFIG_HIPPIUS_PROVIDER": "Other",
        "RCLONE_CONFIG_HIPPIUS_ACCESS_KEY_ID": target.access_key_id,
        "RCLONE_CONFIG_HIPPIUS_SECRET_ACCESS_KEY": target.secret_access_key,
        "RCLONE_CONFIG_HIPPIUS_ENDPOINT": target.endpoint,
        "RCLONE_CONFIG_HIPPIUS_REGION": target.region,
        "RCLONE_CONFIG_HIPPIUS_FORCE_PATH_STYLE": "true",
        "RCLONE_CONFIG_HIPPIUS_NO_CHECK_BUCKET": "true",
        "RCLONE_CONFIG_HIPPIUS_LIST_VERSION": "2",
    }
    # Preserve fake-rclone test state pointers when present (never any secret).
    for key in ("FAKE_RCLONE_STATE", "FAKE_RCLONE_DIR", "TMPDIR"):
        if key in src:
            out[key] = src[key]
    return out


def _remote_path(target: S3Target, object_name: str) -> str:
    if object_name not in ss.OBJECT_NAMES:
        raise SnapshotOffloadError("invalid_object_name", 400, f"unexpected object {object_name}")
    return f"hippius:{target.bucket}/{target.prefix}{object_name}"


def _terminate_quiet(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=5.0)
        except (OSError, subprocess.TimeoutExpired):
            pass


def rclone_rcat_stream(
    rclone_bin: str,
    target: S3Target,
    object_name: str,
    writer_fn: Callable[[BinaryIO], _T],
    *,
    timeout: float = 600.0,
) -> _T:
    """Stream ciphertext into `rclone rcat` stdin and verify exit 0."""
    remote = _remote_path(target, object_name)
    try:
        proc = subprocess.Popen(
            [rclone_bin, "rcat", remote],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=rclone_env(target),
        )
    except OSError as exc:
        raise SnapshotOffloadError("snapshot_rclone_failed", 503, f"failed to start rclone: {exc.strerror}", retry_after=30) from None

    assert proc.stdin is not None
    try:
        result = writer_fn(proc.stdin)
        try:
            proc.stdin.close()
        except OSError:
            pass
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _terminate_quiet(proc)
            raise SnapshotOffloadError("snapshot_upload_timeout", 504, f"rclone upload timed out for {object_name}") from None
        if rc != 0:
            raise SnapshotOffloadError(
                "snapshot_upload_failed",
                503,
                f"rclone upload failed for {object_name} (exit {rc})",
                retry_after=30,
            )
        return result
    except SnapshotOffloadError:
        _terminate_quiet(proc)
        raise
    except Exception:
        _terminate_quiet(proc)
        raise


def rclone_cat_verify(
    rclone_bin: str,
    target: S3Target,
    object_name: str,
    *,
    expected_bytes: int,
    expected_sha256: str,
    collect_max: int = 0,
    timeout: float = 600.0,
) -> bytes:
    """Read back an uploaded object in full via `rclone cat` and verify length & sha256 (spec 3.3)."""
    remote = _remote_path(target, object_name)
    try:
        proc = subprocess.Popen(
            [rclone_bin, "cat", remote],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=rclone_env(target),
        )
    except OSError as exc:
        raise SnapshotOffloadError("snapshot_rclone_failed", 503, f"failed to start rclone: {exc.strerror}", retry_after=30) from None

    assert proc.stdout is not None
    digest = hashlib.sha256()
    total = 0
    buf = bytearray()
    try:
        while True:
            chunk = proc.stdout.read(_READ_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
            if collect_max > 0:
                if total > collect_max:
                    raise SnapshotOffloadError("snapshot_offload_verify_failed", 502, f"{object_name} exceeded expected size")
                buf.extend(chunk)
        proc.stdout.close()
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _terminate_quiet(proc)
            raise SnapshotOffloadError("snapshot_verify_timeout", 504, f"rclone verify timed out for {object_name}") from None
        if proc.returncode != 0:
            raise SnapshotOffloadError(
                "snapshot_offload_verify_failed",
                502,
                f"rclone read-back failed for {object_name} (exit {proc.returncode})",
            )
    except SnapshotOffloadError:
        _terminate_quiet(proc)
        raise
    except Exception:
        _terminate_quiet(proc)
        raise

    if total != expected_bytes or digest.hexdigest() != expected_sha256:
        raise SnapshotOffloadError(
            "snapshot_offload_verify_failed",
            502,
            f"read-back digest mismatch for {object_name}",
        )
    return bytes(buf)


def rclone_cat_open(
    rclone_bin: str,
    target: S3Target,
    object_name: str,
    dst: BinaryIO,
    *,
    dek: bytes,
    snapshot_id: str,
    max_plain_bytes: int | None = None,
    timeout: float = 600.0,
) -> dict[str, Any]:
    """Fetch a sealed object with `rclone cat` and decrypt it via `snapshot_seal.open_stream`."""
    remote = _remote_path(target, object_name)
    try:
        proc = subprocess.Popen(
            [rclone_bin, "cat", remote],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=rclone_env(target),
        )
    except OSError as exc:
        raise SnapshotOffloadError("snapshot_fetch_unavailable", 503, f"failed to start rclone: {exc.strerror}", retry_after=30) from None

    assert proc.stdout is not None
    try:
        try:
            info = ss.open_stream(
                proc.stdout,
                dst,
                dek=dek,
                snapshot_id=snapshot_id,
                name=object_name,
                max_plain_bytes=max_plain_bytes,
            )
        except ss.SnapshotSealError as exc:
            # Check if rclone itself failed (e.g. Hippius unreachable / 403 / 503) before calling corrupt.
            proc.stdout.close()
            try:
                rc = proc.wait(timeout=10.0)
            except subprocess.TimeoutExpired:
                _terminate_quiet(proc)
                rc = -1
            if rc != 0:
                raise SnapshotOffloadError(
                    "snapshot_fetch_unavailable",
                    503,
                    f"rclone fetch failed for {object_name} (exit {rc})",
                    retry_after=30,
                ) from None
            status = 413 if exc.code == "snapshot_too_large" else 409
            raise SnapshotOffloadError(exc.code, status, f"sealed object {object_name} failed verification ({exc.code})") from None
        proc.stdout.close()
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _terminate_quiet(proc)
            raise SnapshotOffloadError("snapshot_fetch_unavailable", 503, f"rclone fetch timed out for {object_name}", retry_after=30) from None
        if proc.returncode != 0:
            raise SnapshotOffloadError(
                "snapshot_fetch_unavailable",
                503,
                f"rclone fetch failed for {object_name} (exit {proc.returncode})",
                retry_after=30,
            )
        return info
    except SnapshotOffloadError:
        _terminate_quiet(proc)
        raise
    except Exception:
        _terminate_quiet(proc)
        raise


def seal_file_to_rclone(
    src_path: Path,
    *,
    rclone_bin: str,
    target: S3Target,
    object_name: str,
    dek: bytes,
    snapshot_id: str,
    timeout: float = 600.0,
) -> dict[str, Any]:
    """Seal a local file and stream it directly into `rclone rcat`."""
    def _write(dst: BinaryIO) -> dict[str, Any]:
        with src_path.open("rb") as fh:
            return ss.seal_stream(fh, dst, dek=dek, snapshot_id=snapshot_id, name=object_name)

    return rclone_rcat_stream(rclone_bin, target, object_name, _write, timeout=timeout)


def seal_bytes_to_rclone(
    raw: bytes,
    *,
    rclone_bin: str,
    target: S3Target,
    object_name: str,
    dek: bytes,
    snapshot_id: str,
    timeout: float = 600.0,
) -> dict[str, Any]:
    """Seal in-memory bytes and stream them into `rclone rcat`."""
    def _write(dst: BinaryIO) -> dict[str, Any]:
        return ss.seal_stream(io.BytesIO(raw), dst, dek=dek, snapshot_id=snapshot_id, name=object_name)

    return rclone_rcat_stream(rclone_bin, target, object_name, _write, timeout=timeout)


def docker_save_sealed_to_rclone(
    image_name: str,
    *,
    docker_env: Mapping[str, str] | None,
    rclone_bin: str,
    target: S3Target,
    dek: bytes,
    snapshot_id: str,
    timeout: float = 600.0,
) -> dict[str, Any]:
    """Pipe `docker save <image_name>` through `seal_stream` directly into `rclone rcat`."""
    merged_docker_env = None if docker_env is None else {**os.environ, **dict(docker_env)}
    try:
        docker_proc = subprocess.Popen(
            ["docker", "save", image_name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=merged_docker_env,
        )
    except OSError as exc:
        raise SnapshotOffloadError("runtime_unavailable", 503, f"failed to start docker save: {exc.strerror}", retry_after=30) from None

    assert docker_proc.stdout is not None
    try:
        def _write(dst: BinaryIO) -> dict[str, Any]:
            assert docker_proc.stdout is not None
            return ss.seal_stream(docker_proc.stdout, dst, dek=dek, snapshot_id=snapshot_id, name="image.tar.sealed")

        info = rclone_rcat_stream(rclone_bin, target, "image.tar.sealed", _write, timeout=timeout)
        docker_proc.stdout.close()
        try:
            docker_proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _terminate_quiet(docker_proc)
            raise SnapshotOffloadError("docker_timeout", 504, "docker save timed out") from None
        if docker_proc.returncode != 0:
            raise SnapshotOffloadError("snapshot_image_save_failed", 500, f"docker save failed (exit {docker_proc.returncode})")
        return info
    except Exception:
        _terminate_quiet(docker_proc)
        raise


def docker_load_from_file(
    tar_path: Path,
    *,
    docker_env: Mapping[str, str] | None,
    timeout: float = 600.0,
) -> None:
    """Load an image tar archive into the room Docker daemon via `docker load`."""
    merged_docker_env = None if docker_env is None else {**os.environ, **dict(docker_env)}
    try:
        with tar_path.open("rb") as fh:
            proc = subprocess.run(
                ["docker", "load"],
                stdin=fh,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                check=False,
                env=merged_docker_env,
            )
    except subprocess.TimeoutExpired:
        raise SnapshotOffloadError("docker_timeout", 504, "docker load timed out") from None
    except OSError as exc:
        raise SnapshotOffloadError("runtime_unavailable", 503, f"failed to start docker load: {exc.strerror}", retry_after=30) from None
    if proc.returncode != 0:
        raise SnapshotOffloadError("snapshot_corrupt", 409, f"docker load failed (exit {proc.returncode})")


def unwrap_dek_candidates(
    *,
    key_wrap: Any,
    key_wraps: Any,
    keks: Sequence[bytes],
    x25519_private: bytes | None,
    source_hotel: str,
    target_hotel: str,
    snapshot_id: str,
    target_binding_sha256: str = "",
) -> bytes:
    """Try `key_wrap` then `key_wraps` against this hotel's X25519 private key and symmetric KEKs."""
    candidates: list[Mapping[str, Any]] = []
    if isinstance(key_wrap, Mapping):
        candidates.append(key_wrap)
    if isinstance(key_wraps, list):
        for item in key_wraps:
            if isinstance(item, Mapping):
                candidates.append(item)
    if not candidates:
        raise SnapshotOffloadError("snapshot_wrap_missing", 400, "import requires key_wrap or key_wraps")

    hotel_bindings = [target_hotel]
    if source_hotel != target_hotel:
        hotel_bindings.append(source_hotel)

    for wrap in candidates:
        schema = wrap.get("schema")
        if schema == ss.X25519_WRAP_SCHEMA and x25519_private is not None:
            try:
                return ss.open_dek_x25519(
                    wrap,
                    x25519_private,
                    source_hotel=source_hotel,
                    target_hotel=target_hotel,
                    snapshot_id=snapshot_id,
                    target_binding_sha256=target_binding_sha256,
                )
            except ss.SnapshotSealError:
                continue
        elif schema == ss.WRAP_SCHEMA:
            for kek in keks:
                for bound_hotel in hotel_bindings:
                    try:
                        return ss.unwrap_dek(wrap, kek, hotel=bound_hotel, snapshot_id=snapshot_id)
                    except ss.SnapshotSealError:
                        continue

    raise SnapshotOffloadError(
        "snapshot_wrap_unopenable",
        403,
        "no provided key wrap opens on this hotel",
    )


def fetch_and_parse_manifest(
    *,
    rclone_bin: str,
    target: S3Target,
    dek: bytes,
    expected_manifest_sha256: str | None = None,
    timeout: float = 600.0,
) -> tuple[dict[str, Any], bytes]:
    """Fetch, decrypt, verify, and parse `manifest.sealed`."""
    buf = io.BytesIO()
    rclone_cat_open(
        rclone_bin,
        target,
        "manifest.sealed",
        buf,
        dek=dek,
        snapshot_id=target.snapshot_id,
        max_plain_bytes=_MANIFEST_MAX_BYTES,
        timeout=timeout,
    )
    raw = buf.getvalue()
    if expected_manifest_sha256:
        if not ss.SHA256_RE.fullmatch(expected_manifest_sha256):
            raise SnapshotOffloadError("invalid_storage_request", 400, "invalid manifest_sha256")
        if hashlib.sha256(raw).hexdigest() != expected_manifest_sha256:
            raise SnapshotOffloadError("snapshot_corrupt", 409, "manifest_sha256 does not match decrypted manifest")
    try:
        doc = ss.parse_manifest(raw, hotel=target.hotel, snapshot_id=target.snapshot_id)
    except ss.SnapshotSealError as exc:
        raise SnapshotOffloadError("snapshot_corrupt", 409, f"manifest verification failed ({exc.code})") from None
    return doc, raw
