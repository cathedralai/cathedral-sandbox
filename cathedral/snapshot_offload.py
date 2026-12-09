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

import base64
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, BinaryIO, TypeVar
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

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
ATTESTED_RESEAL_ENABLED_ENV = "ROOM_SNAPSHOT_ATTESTED_RESEAL_ENABLED"
ATTESTATION_TRUST_KEYS_ENV = "ROOM_SNAPSHOT_ATTESTATION_TRUST_KEYS"
ATTESTATION_TRUST_KEYS_FILE_ENV = "ROOM_SNAPSHOT_ATTESTATION_TRUST_KEYS_FILE"
APPROVED_MEASUREMENTS_ENV = "ROOM_SNAPSHOT_APPROVED_MEASUREMENTS"
APPROVED_MEASUREMENTS_FILE_ENV = "ROOM_SNAPSHOT_APPROVED_MEASUREMENTS_FILE"
TARGET_ATTESTATION_SCHEMA = "cathedral.snapshot.target-attestation/v1"
TARGET_ATTESTATION_MAX_CLOCK_SKEW_SECONDS = 60
TARGET_ATTESTATION_MAX_TTL_SECONDS = 24 * 3600
_ATTESTATION_CONFIG_MAX_BYTES = 64 * 1024
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
MEASUREMENT_RE = re.compile(r"^(?:[0-9a-f]{96}|[0-9a-f]{64}|tdx-image-sha256:[0-9a-f]{64})$")
_MEASUREMENT_RE = MEASUREMENT_RE
_TARGET_ATTESTATION_STATEMENT_FIELDS = frozenset({
    "schema",
    "key_id",
    "target_hotel",
    "binding_sha256",
    "measurement",
    "x25519_public_b64",
    "issued_at",
    "expires_at",
})
_TARGET_ATTESTATION_FIELDS = _TARGET_ATTESTATION_STATEMENT_FIELDS | frozenset({"signature_b64"})
_X25519_PROBE_SCALAR = X25519PrivateKey.from_private_bytes(b"\x09" + b"\x00" * 31)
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


# ------------------------------------------------------------------ attested target X25519 reseal (Phase 5)


@dataclass(frozen=True)
class VerifiedTargetAttestation:
    """Verified target-hotel binding bundle returned by `verify_target_attestation`."""

    key_id: str
    target_hotel: str
    binding_sha256: str
    measurement: str
    x25519_public_b64: str
    issued_at: datetime
    expires_at: datetime


def attested_reseal_enabled(env: Mapping[str, str] | None = None) -> bool:
    """True only when ROOM_SNAPSHOT_ATTESTED_RESEAL_ENABLED=1. Default off."""
    e = os.environ if env is None else env
    return e.get(ATTESTED_RESEAL_ENABLED_ENV, "0").strip() == "1"


def _read_config_source(
    *,
    env: Mapping[str, str],
    value_env: str,
    file_env: str,
    label: str,
) -> str:
    file_spec = env.get(file_env, "").strip()
    inline_spec = env.get(value_env, "").strip()
    path_str: str | None = None
    if file_spec:
        path_str = file_spec
    elif inline_spec:
        if inline_spec.startswith("@"):
            path_str = inline_spec[1:].strip()
        elif inline_spec.startswith(("/", "./", "../")):
            path_str = inline_spec
        else:
            return inline_spec
    else:
        raise SnapshotOffloadError(
            "snapshot_attestation_unconfigured",
            503,
            f"{label} is not configured on this hotel",
            retry_after=30,
        )

    if not path_str:
        raise SnapshotOffloadError(
            "snapshot_attestation_config_invalid",
            503,
            f"{label} file path is empty",
            retry_after=30,
        )
    p = Path(path_str)
    try:
        if not p.is_file():
            raise SnapshotOffloadError(
                "snapshot_attestation_unconfigured",
                503,
                f"{label} file is not available on this hotel",
                retry_after=30,
            )
        raw = p.read_bytes()
    except OSError:
        raise SnapshotOffloadError(
            "snapshot_attestation_unconfigured",
            503,
            f"failed to read {label} file",
            retry_after=30,
        ) from None
    if len(raw) > _ATTESTATION_CONFIG_MAX_BYTES:
        raise SnapshotOffloadError(
            "snapshot_attestation_config_invalid",
            503,
            f"{label} file exceeds size limit",
            retry_after=30,
        )
    try:
        text = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise SnapshotOffloadError(
            "snapshot_attestation_config_invalid",
            503,
            f"{label} file is not valid UTF-8",
            retry_after=30,
        ) from None
    if not text:
        raise SnapshotOffloadError(
            "snapshot_attestation_unconfigured",
            503,
            f"{label} is empty",
            retry_after=30,
        )
    return text


def _decode_ed25519_public_bytes(raw_key: Any) -> bytes:
    if not isinstance(raw_key, str):
        raise SnapshotOffloadError(
            "snapshot_attestation_config_invalid",
            503,
            "attestation trust key must be a hex or base64 string",
            retry_after=30,
        )
    text = raw_key.strip()
    decoded: bytes | None = None
    if len(text) == 64 and re.fullmatch(r"[0-9a-fA-F]{64}", text):
        decoded = bytes.fromhex(text)
    else:
        try:
            cand = base64.b64decode(text, validate=True)
            if len(cand) == 32:
                decoded = cand
        except ValueError:
            decoded = None
    if decoded is None or len(decoded) != 32:
        raise SnapshotOffloadError(
            "snapshot_attestation_config_invalid",
            503,
            "attestation trust key must be a 32-byte Ed25519 public key",
            retry_after=30,
        )
    try:
        Ed25519PublicKey.from_public_bytes(decoded)
    except ValueError:
        raise SnapshotOffloadError(
            "snapshot_attestation_config_invalid",
            503,
            "attestation trust key is not a valid Ed25519 public key",
            retry_after=30,
        ) from None
    return decoded


def load_attestation_trust_keys(env: Mapping[str, str] | None = None) -> dict[str, bytes]:
    """Load trusted Ed25519 authority public keys from env or file. Fail closed if missing or malformed."""
    e = os.environ if env is None else env
    text = _read_config_source(
        env=e,
        value_env=ATTESTATION_TRUST_KEYS_ENV,
        file_env=ATTESTATION_TRUST_KEYS_FILE_ENV,
        label="attestation trust keys",
    )

    entries: list[tuple[str, Any]] = []
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
        except ValueError:
            raise SnapshotOffloadError(
                "snapshot_attestation_config_invalid",
                503,
                "attestation trust keys JSON is malformed",
                retry_after=30,
            ) from None
        if not isinstance(parsed, dict) or not parsed:
            raise SnapshotOffloadError(
                "snapshot_attestation_config_invalid",
                503,
                "attestation trust keys JSON must be a non-empty object",
                retry_after=30,
            )
        raw_map = parsed.get("keys") if isinstance(parsed.get("keys"), dict) and set(parsed) <= {"schema", "keys"} else parsed
        if not isinstance(raw_map, dict) or not raw_map:
            raise SnapshotOffloadError(
                "snapshot_attestation_config_invalid",
                503,
                "attestation trust keys map must be non-empty",
                retry_after=30,
            )
        for key_id, item in raw_map.items():
            if isinstance(item, dict):
                raw_val = item.get("public_key_hex") or item.get("public_key_b64") or item.get("public_key")
                entries.append((key_id, raw_val))
            else:
                entries.append((key_id, item))
    else:
        tokens = [t.strip() for t in re.split(r"[\s,]+", text) if t.strip()]
        if not tokens:
            raise SnapshotOffloadError(
                "snapshot_attestation_unconfigured",
                503,
                "attestation trust keys list is empty",
                retry_after=30,
            )
        for token in tokens:
            if ":" in token:
                key_id, _, raw_val = token.partition(":")
            elif "=" in token:
                key_id, _, raw_val = token.partition("=")
            else:
                raise SnapshotOffloadError(
                    "snapshot_attestation_config_invalid",
                    503,
                    "attestation trust key entries must use key_id:key format",
                    retry_after=30,
                )
            entries.append((key_id.strip(), raw_val.strip()))

    keys: dict[str, bytes] = {}
    for key_id, raw_val in entries:
        if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
            raise SnapshotOffloadError(
                "snapshot_attestation_config_invalid",
                503,
                "attestation trust key_id is malformed",
                retry_after=30,
            )
        if key_id in keys:
            raise SnapshotOffloadError(
                "snapshot_attestation_config_invalid",
                503,
                f"duplicate attestation trust key_id {key_id}",
                retry_after=30,
            )
        keys[key_id] = _decode_ed25519_public_bytes(raw_val)

    if not keys:
        raise SnapshotOffloadError(
            "snapshot_attestation_unconfigured",
            503,
            "no attestation trust keys configured",
            retry_after=30,
        )
    return keys


def load_approved_measurements(env: Mapping[str, str] | None = None) -> frozenset[str]:
    """Load approved target-hotel measurement allowlist from env or file. Fail closed if missing or malformed."""
    e = os.environ if env is None else env
    text = _read_config_source(
        env=e,
        value_env=APPROVED_MEASUREMENTS_ENV,
        file_env=APPROVED_MEASUREMENTS_FILE_ENV,
        label="approved measurements",
    )

    items: list[Any]
    if text.startswith("[") or text.startswith("{"):
        try:
            parsed = json.loads(text)
        except ValueError:
            raise SnapshotOffloadError(
                "snapshot_attestation_config_invalid",
                503,
                "approved measurements JSON is malformed",
                retry_after=30,
            ) from None
        if isinstance(parsed, list):
            items = parsed
        elif isinstance(parsed, dict) and isinstance(parsed.get("measurements"), list) and set(parsed) <= {"schema", "measurements"}:
            items = parsed["measurements"]
        else:
            raise SnapshotOffloadError(
                "snapshot_attestation_config_invalid",
                503,
                "approved measurements JSON must be a list of measurement strings",
                retry_after=30,
            )
    else:
        items = [t.strip() for t in re.split(r"[\s,]+", text) if t.strip()]

    if not items:
        raise SnapshotOffloadError(
            "snapshot_attestation_unconfigured",
            503,
            "approved measurements allowlist is empty",
            retry_after=30,
        )

    approved: set[str] = set()
    for item in items:
        if not isinstance(item, str) or not _MEASUREMENT_RE.fullmatch(item):
            raise SnapshotOffloadError(
                "snapshot_attestation_config_invalid",
                503,
                "approved measurement entry is malformed",
                retry_after=30,
            )
        approved.add(item)
    return frozenset(approved)


def _parse_iso_utc(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise SnapshotOffloadError("snapshot_attestation_invalid", 422, f"missing or invalid {field}")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        raise SnapshotOffloadError("snapshot_attestation_invalid", 422, f"invalid ISO-8601 timestamp for {field}") from None
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise SnapshotOffloadError("snapshot_attestation_invalid", 422, f"{field} must include timezone")
    return dt.astimezone(timezone.utc)


def _validate_x25519_public_b64(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise SnapshotOffloadError("snapshot_attestation_invalid", 422, "missing or invalid x25519_public_b64")
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        raise SnapshotOffloadError("snapshot_attestation_invalid", 422, "x25519_public_b64 is not valid base64") from None
    if len(raw) != ss.KEY_BYTES or base64.b64encode(raw).decode("ascii") != value:
        raise SnapshotOffloadError("snapshot_attestation_invalid", 422, "x25519_public_b64 must be canonical base64 of 32 bytes")
    try:
        pub = X25519PublicKey.from_public_bytes(raw)
        shared = _X25519_PROBE_SCALAR.exchange(pub)
    except ValueError:
        raise SnapshotOffloadError("snapshot_attestation_invalid", 422, "x25519_public_b64 is not a valid contributory X25519 key") from None
    if shared == bytes(ss.KEY_BYTES):
        raise SnapshotOffloadError("snapshot_attestation_invalid", 422, "x25519_public_b64 is a low-order X25519 key")
    return value


def _format_iso_utc(value: str | datetime) -> str:
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware")
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return value


def sign_target_attestation(
    *,
    private_key: Ed25519PrivateKey | bytes,
    key_id: str,
    target_hotel: str,
    binding_sha256: str,
    measurement: str,
    x25519_public_b64: str,
    issued_at: str | datetime,
    expires_at: str | datetime,
) -> dict[str, str]:
    """Build and Ed25519-sign a canonical target-hotel attestation bundle."""
    signer = Ed25519PrivateKey.from_private_bytes(private_key) if isinstance(private_key, bytes) else private_key
    statement = {
        "schema": TARGET_ATTESTATION_SCHEMA,
        "key_id": key_id,
        "target_hotel": target_hotel,
        "binding_sha256": binding_sha256,
        "measurement": measurement,
        "x25519_public_b64": x25519_public_b64,
        "issued_at": _format_iso_utc(issued_at),
        "expires_at": _format_iso_utc(expires_at),
    }
    sig = signer.sign(ss.canonical(statement))
    return {
        **statement,
        "signature_b64": base64.b64encode(sig).decode("ascii"),
    }


def verify_target_attestation(
    bundle: Any,
    *,
    expected_target_hotel: str,
    expected_binding_sha256: str = "",
    expected_measurement: str = "",
    env: Mapping[str, str] | None = None,
    trust_keys: Mapping[str, bytes] | None = None,
    approved_measurements: frozenset[str] | set[str] | None = None,
    now: datetime | None = None,
    max_clock_skew_seconds: int = TARGET_ATTESTATION_MAX_CLOCK_SKEW_SECONDS,
    max_ttl_seconds: int = TARGET_ATTESTATION_MAX_TTL_SECONDS,
) -> VerifiedTargetAttestation:
    """Verify a signed target-hotel attestation bundle for cross-hotel X25519 DEK reseal.

    Fails closed when ROOM_SNAPSHOT_ATTESTED_RESEAL_ENABLED is not "1", when trust roots
    or approved measurements are missing/malformed, or on any field, signature, freshness,
    hotel/binding, measurement, or X25519 key validation failure.
    """
    e = os.environ if env is None else env
    if not attested_reseal_enabled(e):
        raise SnapshotOffloadError(
            "snapshot_reseal_x25519_unverified",
            422,
            "attested target x25519 reseal is disabled on this hotel",
        )

    resolved_keys = dict(trust_keys) if trust_keys is not None else load_attestation_trust_keys(e)
    if not resolved_keys:
        raise SnapshotOffloadError(
            "snapshot_attestation_unconfigured",
            503,
            "no attestation trust keys configured",
            retry_after=30,
        )
    resolved_measurements = (
        frozenset(approved_measurements) if approved_measurements is not None else load_approved_measurements(e)
    )
    if not resolved_measurements:
        raise SnapshotOffloadError(
            "snapshot_attestation_unconfigured",
            503,
            "approved measurements allowlist is empty",
            retry_after=30,
        )

    if not isinstance(bundle, Mapping):
        raise SnapshotOffloadError("snapshot_attestation_invalid", 422, "target_attestation must be a JSON object")
    if set(bundle) != _TARGET_ATTESTATION_FIELDS:
        raise SnapshotOffloadError(
            "snapshot_attestation_invalid",
            422,
            "target_attestation has missing or unexpected fields",
        )

    schema = bundle["schema"]
    if schema != TARGET_ATTESTATION_SCHEMA:
        raise SnapshotOffloadError("snapshot_attestation_invalid", 422, "unsupported target_attestation schema")

    key_id = bundle["key_id"]
    if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
        raise SnapshotOffloadError("snapshot_attestation_invalid", 422, "invalid target_attestation key_id")

    target_hotel = bundle["target_hotel"]
    if not isinstance(target_hotel, str) or not ss.HOTEL_RE.fullmatch(target_hotel):
        raise SnapshotOffloadError("snapshot_attestation_invalid", 422, "invalid target_attestation target_hotel")

    binding_sha256 = bundle["binding_sha256"]
    if not isinstance(binding_sha256, str) or not ss.SHA256_RE.fullmatch(binding_sha256):
        raise SnapshotOffloadError("snapshot_attestation_invalid", 422, "invalid target_attestation binding_sha256")

    measurement = bundle["measurement"]
    if not isinstance(measurement, str) or not _MEASUREMENT_RE.fullmatch(measurement):
        raise SnapshotOffloadError("snapshot_attestation_invalid", 422, "invalid target_attestation measurement")

    x25519_pub = _validate_x25519_public_b64(bundle["x25519_public_b64"])
    issued_dt = _parse_iso_utc(bundle["issued_at"], "issued_at")
    expires_dt = _parse_iso_utc(bundle["expires_at"], "expires_at")
    if not issued_dt < expires_dt:
        raise SnapshotOffloadError("snapshot_attestation_invalid", 422, "target_attestation expires_at must be after issued_at")
    if expires_dt - issued_dt > timedelta(seconds=max_ttl_seconds):
        raise SnapshotOffloadError("snapshot_attestation_invalid", 422, "target_attestation validity window exceeds maximum")

    sig_b64 = bundle["signature_b64"]
    if not isinstance(sig_b64, str) or not sig_b64:
        raise SnapshotOffloadError("snapshot_attestation_invalid", 422, "missing target_attestation signature_b64")
    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except ValueError:
        raise SnapshotOffloadError("snapshot_attestation_invalid", 422, "invalid base64 in target_attestation signature_b64") from None
    if len(sig_bytes) != 64:
        raise SnapshotOffloadError("snapshot_attestation_invalid", 422, "target_attestation signature must be 64 bytes")

    trust_pub_bytes = resolved_keys.get(key_id)
    if trust_pub_bytes is None:
        raise SnapshotOffloadError(
            "snapshot_attestation_untrusted_key",
            422,
            f"untrusted attestation authority key {key_id}",
        )

    statement = {k: bundle[k] for k in _TARGET_ATTESTATION_STATEMENT_FIELDS}
    try:
        Ed25519PublicKey.from_public_bytes(trust_pub_bytes).verify(sig_bytes, ss.canonical(statement))
    except (InvalidSignature, ValueError):
        raise SnapshotOffloadError(
            "snapshot_attestation_bad_signature",
            422,
            "target_attestation signature verification failed",
        ) from None

    current_time = datetime.now(timezone.utc) if now is None else now.astimezone(timezone.utc)
    if current_time >= expires_dt:
        raise SnapshotOffloadError("snapshot_attestation_expired", 422, "target_attestation has expired")
    if issued_dt > current_time + timedelta(seconds=max_clock_skew_seconds):
        raise SnapshotOffloadError(
            "snapshot_attestation_not_yet_valid",
            422,
            "target_attestation issued_at is in the future",
        )

    if target_hotel != expected_target_hotel:
        raise SnapshotOffloadError(
            "snapshot_attestation_hotel_mismatch",
            422,
            "target_attestation target_hotel does not match request",
        )
    if expected_binding_sha256 and not hmac.compare_digest(
        binding_sha256.encode("utf-8"), expected_binding_sha256.encode("utf-8")
    ):
        raise SnapshotOffloadError(
            "snapshot_attestation_binding_mismatch",
            422,
            "target_attestation binding_sha256 does not match request",
        )
    if expected_measurement and not hmac.compare_digest(
        measurement.encode("utf-8"), expected_measurement.encode("utf-8")
    ):
        raise SnapshotOffloadError(
            "snapshot_attestation_measurement_mismatch",
            422,
            "target_attestation measurement does not match request",
        )
    if measurement not in resolved_measurements:
        raise SnapshotOffloadError(
            "snapshot_attestation_measurement_unapproved",
            422,
            "target_attestation measurement is not approved",
        )

    return VerifiedTargetAttestation(
        key_id=key_id,
        target_hotel=target_hotel,
        binding_sha256=binding_sha256,
        measurement=measurement,
        x25519_public_b64=x25519_pub,
        issued_at=issued_dt,
        expires_at=expires_dt,
    )
