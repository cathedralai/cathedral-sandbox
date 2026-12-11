"""Sealed snapshot objects for Hippius (AB#1187, step 1 of docs/specs/snapshots-hippius.md).

Not wired: nothing in the hotel API imports this module yet, and the switch that will turn the upload
worker on (ROOM_SNAPSHOT_OFFLOAD in the measured room.env) defaults off (offload_enabled).

What it does, all inside the sealed guest:

- seal_stream / open_stream: one snapshot object (the /work tar, the docker save of the image, the
  manifest) as AES-256-GCM over fixed chunks. Each object of each snapshot has its own key,
  HKDF-SHA256(dek, salt, info = label + snapshot id + object name). The nonce is the chunk index; the AAD
  is the header, the index and a last-chunk flag. A changed, swapped, reordered, dropped, truncated or
  extended chunk, an object moved to another name or another snapshot, and a missing last chunk all fail
  to open (SnapshotSealError "snapshot_corrupt").
- wrap_dek / unwrap_dek: the per-snapshot data key under a key-encryption key (spec 3.2: K1, the build key,
  or K2, the carried key). The wrap is bound to the hotel and the snapshot id.
- build_manifest / parse_manifest: the canonical JSON that names the two data objects, their sizes and
  sha256, and the record the hotel rebuilds after an import.
- object_key: snap/<hotel>/<snapshot id>/<name>, the only keys the hotel writes.

open_stream writes plaintext to its destination before the whole stream is checked (a snapshot is too large
for memory). The caller must treat that destination as untrusted until open_stream returns, and discard it
on any exception.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import struct
from collections.abc import Mapping
from typing import Any, BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

MAGIC = b"CSNAP1"
SALT_BYTES = 8
HEADER = struct.Struct(">6sI8s")  # magic, chunk size, salt
TAG_BYTES = 16
DEFAULT_CHUNK = 1 << 20
MIN_CHUNK = 4096
MAX_CHUNK = 16 << 20
KEY_BYTES = 32

OBJECT_INFO = b"cathedral.snapshot.object.v1"
KEK_INFO = b"cathedral.snapshot-kek.v1"
KEK_ID_LABEL = b"cathedral.snapshot-kek-id.v1"
WRAP_SCHEMA = "cathedral.snapshot.dek-wrap/v1"
X25519_WRAP_SCHEMA = "cathedral.snapshot.dek-wrap-x25519/v1"
X25519_WRAP_INFO = b"cathedral.snapshot.dek-wrap-x25519.v1"
MANIFEST_SCHEMA = "cathedral.snapshot.manifest/v1"

OBJECT_NAMES = ("manifest.sealed", "work.tar.gz.sealed", "image.tar.sealed")
SNAPSHOT_ID_RE = re.compile(r"snap_[0-9A-Za-z]{1,64}")
HOTEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")  # a broker hotel id (room_storage.go roomStorageIDRe)
SHA256_RE = re.compile(r"[0-9a-f]{64}")
IMAGE_ID_RE = re.compile(r"sha256:[0-9a-f]{64}")

# Switch and marks (spec 2.3, 5). The marks are bounded in code, so a measured room.env cannot set a mark
# that frees nothing or one that frees too early.
OFFLOAD_SWITCH = "ROOM_SNAPSHOT_OFFLOAD"
ATTESTED_RESEAL_SWITCH = "ROOM_SNAPSHOT_ATTESTED_RESEAL"
OFFLOAD_PCT = "ROOM_SNAPSHOT_OFFLOAD_PCT"
COLD_AFTER = "ROOM_SNAPSHOT_COLD_AFTER_SECONDS"
OFFLOAD_PCT_DEFAULT, OFFLOAD_PCT_MIN, OFFLOAD_PCT_MAX = 75, 60, 90
COLD_AFTER_DEFAULT, COLD_AFTER_MIN, COLD_AFTER_MAX = 24 * 3600, 3600, 30 * 24 * 3600


class SnapshotSealError(Exception):
    """A refusal. The message is a short code and never carries key or plaintext bytes."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


# ---------------------------------------------------------------------------------------------- switch


def offload_enabled(env: Mapping[str, str]) -> bool:
    """True only for ROOM_SNAPSHOT_OFFLOAD=1. Missing, "0" or any other value: off (today's behaviour)."""
    return env.get(OFFLOAD_SWITCH, "0").strip() == "1"


def attested_reseal_enabled(env: Mapping[str, str]) -> bool:
    """True only when both ROOM_SNAPSHOT_OFFLOAD=1 and ROOM_SNAPSHOT_ATTESTED_RESEAL=1 (default off)."""
    return offload_enabled(env) and env.get(ATTESTED_RESEAL_SWITCH, "0").strip() == "1"


def _bounded_int(env: Mapping[str, str], name: str, default: int, low: int, high: int) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    if not re.fullmatch(r"[0-9]{1,9}", raw):
        raise SnapshotSealError(f"bad_{name.lower()}")
    value = int(raw)
    if not low <= value <= high:
        raise SnapshotSealError(f"bad_{name.lower()}")
    return value


def offload_marks(env: Mapping[str, str]) -> tuple[int, int]:
    """(disk percent at which stored snapshots go cold regardless of age, seconds unused before a stored
    snapshot goes cold). Out of bounds or not a number: SnapshotSealError, and the caller keeps the switch off."""
    pct = _bounded_int(env, OFFLOAD_PCT, OFFLOAD_PCT_DEFAULT, OFFLOAD_PCT_MIN, OFFLOAD_PCT_MAX)
    cold = _bounded_int(env, COLD_AFTER, COLD_AFTER_DEFAULT, COLD_AFTER_MIN, COLD_AFTER_MAX)
    return pct, cold


# ---------------------------------------------------------------------------------------------- names


def object_key(hotel: str, snapshot_id: str, name: str) -> str:
    """snap/<hotel>/<snapshot id>/<name>: the only keys a hotel writes (its token is scoped to snap/<hotel>/)."""
    if not HOTEL_RE.fullmatch(hotel):
        raise SnapshotSealError("bad_hotel")
    if not SNAPSHOT_ID_RE.fullmatch(snapshot_id):
        raise SnapshotSealError("bad_snapshot_id")
    if name not in OBJECT_NAMES:
        raise SnapshotSealError("bad_object_name")
    return f"snap/{hotel}/{snapshot_id}/{name}"


def _check_ids(snapshot_id: str, name: str) -> None:
    if not SNAPSHOT_ID_RE.fullmatch(snapshot_id):
        raise SnapshotSealError("bad_snapshot_id")
    if name not in OBJECT_NAMES:
        raise SnapshotSealError("bad_object_name")


# ---------------------------------------------------------------------------------------------- stream


def new_dek() -> bytes:
    return os.urandom(KEY_BYTES)


def _object_key(dek: bytes, salt: bytes, snapshot_id: str, name: str) -> bytes:
    if not isinstance(dek, bytes) or len(dek) != KEY_BYTES:
        raise SnapshotSealError("bad_key")
    info = OBJECT_INFO + b"\0" + snapshot_id.encode() + b"\0" + name.encode()
    return HKDF(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=salt, info=info).derive(dek)


def _nonce(index: int) -> bytes:
    return b"\0\0\0\0" + struct.pack(">Q", index)


def _aad(header: bytes, index: int, last: bool) -> bytes:
    return header + struct.pack(">QB", index, 1 if last else 0)


def _read_full(src: BinaryIO, n: int) -> bytes:
    """Read up to n bytes, looping over short reads (pipes); fewer only at the end of the stream."""
    parts = []
    left = n
    while left > 0:
        part = src.read(left)
        if not part:
            break
        parts.append(part)
        left -= len(part)
    return b"".join(parts)


def seal_stream(
    src: BinaryIO, dst: BinaryIO, *, dek: bytes, snapshot_id: str, name: str, chunk_size: int = DEFAULT_CHUNK
) -> dict[str, Any]:
    """Seal *src* to *dst*. Returns plain and sealed sizes and sha256 (the sealed sha256 is what the
    read-back check compares, spec 3.3)."""
    _check_ids(snapshot_id, name)
    if not MIN_CHUNK <= chunk_size <= MAX_CHUNK:
        raise SnapshotSealError("bad_chunk_size")
    salt = os.urandom(SALT_BYTES)
    header = HEADER.pack(MAGIC, chunk_size, salt)
    aead = AESGCM(_object_key(dek, salt, snapshot_id, name))
    plain_hash, sealed_hash = hashlib.sha256(), hashlib.sha256()
    plain_bytes = 0
    dst.write(header)
    sealed_hash.update(header)
    sealed_bytes = len(header)
    index = 0
    chunk = _read_full(src, chunk_size)
    while True:
        following = _read_full(src, chunk_size) if len(chunk) == chunk_size else b""
        last = not following
        out = aead.encrypt(_nonce(index), chunk, _aad(header, index, last))
        dst.write(out)
        plain_hash.update(chunk)
        sealed_hash.update(out)
        plain_bytes += len(chunk)
        sealed_bytes += len(out)
        if last:
            break
        chunk = following
        index += 1
    return {
        "plain_bytes": plain_bytes,
        "plain_sha256": plain_hash.hexdigest(),
        "sealed_bytes": sealed_bytes,
        "sealed_sha256": sealed_hash.hexdigest(),
    }


def open_stream(
    src: BinaryIO, dst: BinaryIO, *, dek: bytes, snapshot_id: str, name: str, max_plain_bytes: int | None = None
) -> dict[str, Any]:
    """Open a sealed object from *src* into *dst*. Any change to the stream raises SnapshotSealError
    ("snapshot_corrupt"); *dst* then holds bytes the caller must discard."""
    _check_ids(snapshot_id, name)
    header = _read_full(src, HEADER.size)
    if len(header) != HEADER.size:
        raise SnapshotSealError("snapshot_corrupt")
    magic, chunk_size, salt = HEADER.unpack(header)
    if magic != MAGIC or not MIN_CHUNK <= chunk_size <= MAX_CHUNK:
        raise SnapshotSealError("snapshot_corrupt")
    aead = AESGCM(_object_key(dek, salt, snapshot_id, name))
    block = chunk_size + TAG_BYTES
    plain_hash, sealed_hash = hashlib.sha256(), hashlib.sha256()
    sealed_hash.update(header)
    plain_bytes = 0
    sealed_bytes = len(header)
    index = 0
    current = _read_full(src, block)
    while True:
        following = _read_full(src, block) if len(current) == block else b""
        last = not following
        if len(current) < TAG_BYTES or (not last and len(current) != block):
            raise SnapshotSealError("snapshot_corrupt")
        try:
            chunk = aead.decrypt(_nonce(index), current, _aad(header, index, last))
        except InvalidTag:
            raise SnapshotSealError("snapshot_corrupt") from None
        plain_bytes += len(chunk)
        if max_plain_bytes is not None and plain_bytes > max_plain_bytes:
            raise SnapshotSealError("snapshot_too_large")
        dst.write(chunk)
        plain_hash.update(chunk)
        sealed_hash.update(current)
        sealed_bytes += len(current)
        if last:
            break
        current = following
        index += 1
    return {
        "plain_bytes": plain_bytes,
        "plain_sha256": plain_hash.hexdigest(),
        "sealed_bytes": sealed_bytes,
        "sealed_sha256": sealed_hash.hexdigest(),
    }


# ---------------------------------------------------------------------------------------------- key wrap


def kek_from_root(root: bytes) -> bytes:
    """K1 (spec 3.2): the snapshot key-encryption key from the guest's SNP-derived root, under its own label,
    so it is never the data volume key itself."""
    if not isinstance(root, bytes) or len(root) < KEY_BYTES:
        raise SnapshotSealError("bad_key")
    return HKDF(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=None, info=KEK_INFO).derive(root)


def kek_id(kek: bytes) -> str:
    """A label of the key, never the key: tells a guest whether a wrap is one it can try."""
    if not isinstance(kek, bytes) or len(kek) != KEY_BYTES:
        raise SnapshotSealError("bad_key")
    return hmac.new(kek, KEK_ID_LABEL, hashlib.sha256).hexdigest()[:32]


def _wrap_aad(hotel: str, snapshot_id: str, key_label: str) -> bytes:
    return canonical({"schema": WRAP_SCHEMA, "hotel": hotel, "snapshot_id": snapshot_id, "kek_id": key_label})


def wrap_dek(dek: bytes, kek: bytes, *, hotel: str, snapshot_id: str) -> dict[str, str]:
    if not isinstance(dek, bytes) or len(dek) != KEY_BYTES:
        raise SnapshotSealError("bad_key")
    if not HOTEL_RE.fullmatch(hotel):
        raise SnapshotSealError("bad_hotel")
    if not SNAPSHOT_ID_RE.fullmatch(snapshot_id):
        raise SnapshotSealError("bad_snapshot_id")
    label = kek_id(kek)
    nonce = os.urandom(12)
    sealed = AESGCM(kek).encrypt(nonce, dek, _wrap_aad(hotel, snapshot_id, label))
    return {"schema": WRAP_SCHEMA, "kek_id": label, "nonce": nonce.hex(), "ciphertext": sealed.hex()}


def unwrap_dek(wrap: Mapping[str, Any], kek: bytes, *, hotel: str, snapshot_id: str) -> bytes:
    """The data key, or SnapshotSealError: "wrong_kek" when the wrap names another key (try another),
    "wrap_does_not_open" for anything else."""
    if not isinstance(wrap, Mapping) or wrap.get("schema") != WRAP_SCHEMA:
        raise SnapshotSealError("wrap_does_not_open")
    label = kek_id(kek)
    if wrap.get("kek_id") != label:
        raise SnapshotSealError("wrong_kek")
    try:
        nonce = bytes.fromhex(str(wrap["nonce"]))
        sealed = bytes.fromhex(str(wrap["ciphertext"]))
        if len(nonce) != 12 or len(sealed) != KEY_BYTES + TAG_BYTES:
            raise ValueError
        return AESGCM(kek).decrypt(nonce, sealed, _wrap_aad(hotel, snapshot_id, label))
    except (KeyError, ValueError, InvalidTag):
        raise SnapshotSealError("wrap_does_not_open") from None


def generate_x25519_keypair() -> tuple[bytes, str]:
    """Generate a 32-byte X25519 keypair: (raw_private_32, raw_public_base64)."""
    priv = X25519PrivateKey.generate()
    priv_raw = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return priv_raw, base64.b64encode(pub_raw).decode("ascii")


def x25519_public_b64(private_raw: bytes) -> str:
    if not isinstance(private_raw, bytes) or len(private_raw) != KEY_BYTES:
        raise SnapshotSealError("bad_key")
    pub = X25519PrivateKey.from_private_bytes(private_raw).public_key()
    return base64.b64encode(pub.public_bytes(Encoding.Raw, PublicFormat.Raw)).decode("ascii")


def _x25519_wrap_aad(
    *,
    source_hotel: str,
    target_hotel: str,
    target_binding_sha256: str,
    snapshot_id: str,
    ephemeral_public_b64: str,
    purpose: str | None = None,
) -> bytes:
    doc = {
        "schema": X25519_WRAP_SCHEMA,
        "source_hotel": source_hotel,
        "target_hotel": target_hotel,
        "target_binding_sha256": target_binding_sha256,
        "snapshot_id": snapshot_id,
        "ephemeral_public_b64": ephemeral_public_b64,
    }
    if purpose is not None:
        # Only a purposed wrap carries the label; absent keeps the historic AAD bytes for every snapshot caller.
        doc["purpose"] = purpose
    return canonical(doc)


def _decode_x25519_pub(public_b64: str) -> X25519PublicKey:
    if not isinstance(public_b64, str) or not public_b64:
        raise SnapshotSealError("bad_target_key")
    try:
        raw = base64.b64decode(public_b64, validate=True)
        if len(raw) != KEY_BYTES:
            raise ValueError
        return X25519PublicKey.from_public_bytes(raw)
    except ValueError:
        raise SnapshotSealError("bad_target_key") from None


def seal_dek_x25519(
    dek: bytes,
    recipient_public_b64: str,
    *,
    source_hotel: str,
    target_hotel: str,
    snapshot_id: str,
    target_binding_sha256: str = "",
    purpose: str | None = None,
) -> dict[str, str]:
    """Seal *dek* to a target hotel's attested X25519 public key (AB#897 cross-hotel re-seal).

    *purpose* (optional) is bound into the AAD: the wrap only opens when the opener passes the same label.
    None keeps the original AAD and wrap bytes.
    """
    if not isinstance(dek, bytes) or len(dek) != KEY_BYTES:
        raise SnapshotSealError("bad_key")
    if not HOTEL_RE.fullmatch(source_hotel) or not HOTEL_RE.fullmatch(target_hotel):
        raise SnapshotSealError("bad_hotel")
    if not SNAPSHOT_ID_RE.fullmatch(snapshot_id):
        raise SnapshotSealError("bad_snapshot_id")
    if not isinstance(target_binding_sha256, str) or not SHA256_RE.fullmatch(target_binding_sha256):
        raise SnapshotSealError("bad_binding")
    if purpose is not None and (not isinstance(purpose, str) or not purpose):
        raise SnapshotSealError("bad_purpose")
    recipient = _decode_x25519_pub(recipient_public_b64)
    eph = X25519PrivateKey.generate()
    try:
        shared = eph.exchange(recipient)
    except ValueError:
        raise SnapshotSealError("bad_target_key") from None
    if shared == bytes(KEY_BYTES):
        raise SnapshotSealError("bad_target_key")
    eph_pub_b64 = base64.b64encode(eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode("ascii")
    aad = _x25519_wrap_aad(
        source_hotel=source_hotel,
        target_hotel=target_hotel,
        target_binding_sha256=target_binding_sha256,
        snapshot_id=snapshot_id,
        ephemeral_public_b64=eph_pub_b64,
        purpose=purpose,
    )
    info = X25519_WRAP_INFO + b"\0" + hashlib.sha256(aad).digest()
    wk = HKDF(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=None, info=info).derive(shared)
    nonce = os.urandom(12)
    sealed = AESGCM(wk).encrypt(nonce, dek, aad)
    return {
        "schema": X25519_WRAP_SCHEMA,
        "source_hotel": source_hotel,
        "target_hotel": target_hotel,
        "target_binding_sha256": target_binding_sha256,
        "ephemeral_public_b64": eph_pub_b64,
        "nonce": nonce.hex(),
        "ciphertext": sealed.hex(),
    }


def open_dek_x25519(
    wrap: Mapping[str, Any],
    private_raw: bytes,
    *,
    source_hotel: str,
    target_hotel: str,
    snapshot_id: str,
    target_binding_sha256: str = "",
    purpose: str | None = None,
) -> bytes:
    """Open a cross-hotel X25519 DEK wrap, verifying hotel, snapshot and binding AAD.

    *purpose* must equal the label the wrap was sealed with (None for an unlabelled wrap), else it fails.
    """
    if not isinstance(wrap, Mapping) or wrap.get("schema") != X25519_WRAP_SCHEMA:
        raise SnapshotSealError("wrap_does_not_open")
    if not isinstance(private_raw, bytes) or len(private_raw) != KEY_BYTES:
        raise SnapshotSealError("bad_key")
    if wrap.get("source_hotel") != source_hotel or wrap.get("target_hotel") != target_hotel:
        raise SnapshotSealError("wrap_does_not_open")
    if not isinstance(target_binding_sha256, str) or not SHA256_RE.fullmatch(target_binding_sha256):
        raise SnapshotSealError("wrap_does_not_open")
    wrap_binding = wrap.get("target_binding_sha256")
    if not isinstance(wrap_binding, str) or not SHA256_RE.fullmatch(wrap_binding):
        raise SnapshotSealError("wrap_does_not_open")
    if not hmac.compare_digest(wrap_binding, target_binding_sha256):
        raise SnapshotSealError("wrap_does_not_open")
    try:
        eph_pub_b64 = str(wrap["ephemeral_public_b64"])
        eph_pub = _decode_x25519_pub(eph_pub_b64)
        priv = X25519PrivateKey.from_private_bytes(private_raw)
        shared = priv.exchange(eph_pub)
        if shared == bytes(KEY_BYTES):
            raise ValueError
        nonce = bytes.fromhex(str(wrap["nonce"]))
        sealed = bytes.fromhex(str(wrap["ciphertext"]))
        if len(nonce) != 12 or len(sealed) != KEY_BYTES + TAG_BYTES:
            raise ValueError
        aad = _x25519_wrap_aad(
            source_hotel=source_hotel,
            target_hotel=target_hotel,
            target_binding_sha256=wrap_binding,
            snapshot_id=snapshot_id,
            ephemeral_public_b64=eph_pub_b64,
            purpose=purpose,
        )
        info = X25519_WRAP_INFO + b"\0" + hashlib.sha256(aad).digest()
        wk = HKDF(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=None, info=info).derive(shared)
        return AESGCM(wk).decrypt(nonce, sealed, aad)
    except (KeyError, ValueError, InvalidTag, SnapshotSealError):
        raise SnapshotSealError("wrap_does_not_open") from None


# ---------------------------------------------------------------------------------------------- manifest


def canonical(doc: Mapping[str, Any]) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


_OBJECT_FIELDS = ("plain_bytes", "plain_sha256", "sealed_bytes", "sealed_sha256")
_MANIFEST_FIELDS = frozenset({
    "schema", "hotel", "snapshot_id", "name", "labels", "created_at", "ttl_seconds", "size_bytes",
    "owner_id", "api_key_sha256", "committed_image_id", "work_archive_sha256", "objects", "snapshot_receipt",
})


def build_manifest(
    *,
    hotel: str,
    snapshot_id: str,
    name: str | None,
    labels: Mapping[str, str],
    created_at: str,
    ttl_seconds: int,
    size_bytes: int,
    owner_id: str,
    api_key_sha256: str,
    committed_image_id: str,
    work_archive_sha256: str,
    work: Mapping[str, Any],
    image: Mapping[str, Any],
    snapshot_receipt: str | None = None,
) -> bytes:
    """Canonical JSON of one snapshot's manifest. Checked by parse_manifest before it is returned."""
    doc = {
        "schema": MANIFEST_SCHEMA, "hotel": hotel, "snapshot_id": snapshot_id, "name": name,
        "labels": dict(labels), "created_at": created_at, "ttl_seconds": ttl_seconds, "size_bytes": size_bytes,
        "owner_id": owner_id, "api_key_sha256": api_key_sha256, "committed_image_id": committed_image_id,
        "work_archive_sha256": work_archive_sha256,
        "objects": {
            "work.tar.gz.sealed": {k: work[k] for k in _OBJECT_FIELDS},
            "image.tar.sealed": {k: image[k] for k in _OBJECT_FIELDS},
        },
        "snapshot_receipt": snapshot_receipt,
    }
    raw = canonical(doc)
    parse_manifest(raw, hotel=hotel, snapshot_id=snapshot_id)
    return raw


def _is_int(value: Any, low: int = 0) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= low


def parse_manifest(raw: bytes, *, hotel: str, snapshot_id: str) -> dict[str, Any]:
    """The manifest, checked: canonical bytes, exactly the known fields, this hotel and snapshot, and well
    formed sizes and hashes. Anything else: SnapshotSealError("bad_manifest")."""
    try:
        doc = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise SnapshotSealError("bad_manifest") from None
    if not isinstance(doc, dict) or canonical(doc) != raw or set(doc) != _MANIFEST_FIELDS:
        raise SnapshotSealError("bad_manifest")
    ok = (
        doc["schema"] == MANIFEST_SCHEMA
        and doc["hotel"] == hotel and HOTEL_RE.fullmatch(hotel) is not None
        and doc["snapshot_id"] == snapshot_id and SNAPSHOT_ID_RE.fullmatch(snapshot_id) is not None
        and (doc["name"] is None or isinstance(doc["name"], str))
        and isinstance(doc["labels"], dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in doc["labels"].items())
        and isinstance(doc["created_at"], str)
        and _is_int(doc["ttl_seconds"], 1) and _is_int(doc["size_bytes"])
        and isinstance(doc["owner_id"], str) and bool(doc["owner_id"])
        and isinstance(doc["api_key_sha256"], str) and SHA256_RE.fullmatch(doc["api_key_sha256"]) is not None
        and isinstance(doc["committed_image_id"], str) and IMAGE_ID_RE.fullmatch(doc["committed_image_id"]) is not None
        and isinstance(doc["work_archive_sha256"], str) and SHA256_RE.fullmatch(doc["work_archive_sha256"]) is not None
        and (doc["snapshot_receipt"] is None or isinstance(doc["snapshot_receipt"], str))
        and isinstance(doc["objects"], dict) and set(doc["objects"]) == {"work.tar.gz.sealed", "image.tar.sealed"}
    )
    if ok:
        for entry in doc["objects"].values():
            ok = ok and isinstance(entry, dict) and set(entry) == set(_OBJECT_FIELDS) \
                and _is_int(entry["plain_bytes"]) and _is_int(entry["sealed_bytes"], HEADER.size + TAG_BYTES) \
                and isinstance(entry["plain_sha256"], str) and SHA256_RE.fullmatch(entry["plain_sha256"]) is not None \
                and isinstance(entry["sealed_sha256"], str) and SHA256_RE.fullmatch(entry["sealed_sha256"]) is not None
        ok = ok and doc["objects"]["work.tar.gz.sealed"]["plain_sha256"] == doc["work_archive_sha256"]
    if not ok:
        raise SnapshotSealError("bad_manifest")
    return doc
