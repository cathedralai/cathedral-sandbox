#!/usr/bin/python3
"""Key of the sealed data volume, made inside the SNP guest.

Runs INSIDE the sealed guest, before the room kit is installed, with the
system python3 and the standard library only.

The AMD secure processor derives a key for this guest (MSG_KEY_REQ through
the SNP_GET_DERIVED_KEY ioctl on /dev/sev-guest). The chip mixes in:

- its own chip-unique root key (VCEK root): another machine cannot make it;
- GUEST_POLICY and MEASUREMENT (GUEST_FIELD_SELECT bits 0 and 3): another
  build, or this build with a debug policy, cannot make it.

FAMILY_ID and IMAGE_ID are not mixed in: they come from an ID block that the
host signs with a key of its own choosing, so a host could launch its own
image with the same IDs and get the same key. TCB_VERSION is not mixed in, so
a host firmware update does not change the key (see docs/SEALED_DATA_VOLUME.md).

This script then mixes in HOST_DATA from the guest's own attestation report
(HKDF-SHA256). The chip has no field select bit for HOST_DATA; the guest reads
it from a report the chip signs, so the host cannot change it after launch.
On a dedicated machine HOST_DATA names the owner, so a relaunch that names
another owner gets another key.

Usage:
  sealed_data_key.py key    32 raw key bytes on stdout, for cryptsetup --key-file -
  sealed_data_key.py info   JSON on stdout: field select, measurement, policy,
                            HOST_DATA and key_id (an HKDF label of the key, not the key)
  sealed_data_key.py blob-seal <hotel>   32 secret bytes on stdin, base64 blob on stdout
  sealed_data_key.py blob-open <hotel>   base64 blob on stdin, the same 32 raw bytes on stdout
      (key handover, see blob_seal below). Failure: one code word on stderr,
      non-zero exit, empty stdout. The secret is never in argv, env, a file or an error text.

Nothing else is printed, and the key never goes to a log. sealed-data.sh keeps
it in a 0600 file on /run (tmpfs, so guest memory) for the seconds cryptsetup
needs it, then removes it.
"""

from __future__ import annotations

import ctypes
import fcntl
import hashlib
import hmac
import json
import base64
import os
import re
import sys
import uuid

SEV_GUEST = "/dev/sev-guest"
TSM = "/sys/kernel/config/tsm/report"

# GUEST_FIELD_SELECT (SEV-SNP firmware ABI, MSG_KEY_REQ).
FIELD_POLICY = 1 << 0
FIELD_IMAGE_ID = 1 << 1
FIELD_FAMILY_ID = 1 << 2
FIELD_MEASUREMENT = 1 << 3
FIELD_GUEST_SVN = 1 << 4
FIELD_TCB_VERSION = 1 << 5
FIELD_SELECT = FIELD_POLICY | FIELD_MEASUREMENT
ROOT_KEY_VCEK = 0
VMPL = 0

SALT = b"cathedral-sealed-data-v1"


# linux/sev-guest.h
class _GuestRequest(ctypes.Structure):
    _fields_ = [
        ("msg_version", ctypes.c_uint8),
        ("req_data", ctypes.c_uint64),
        ("resp_data", ctypes.c_uint64),
        ("exitinfo2", ctypes.c_uint64),
    ]


class _DerivedKeyRequest(ctypes.Structure):
    _fields_ = [
        ("root_key_select", ctypes.c_uint32),
        ("rsvd", ctypes.c_uint32),
        ("guest_field_select", ctypes.c_uint64),
        ("vmpl", ctypes.c_uint32),
        ("guest_svn", ctypes.c_uint32),
        ("tcb_version", ctypes.c_uint64),
    ]


def _iowr(nr: int, size: int) -> int:
    # _IOWR('S', nr, size): direction read|write (3) << 30, size << 16, type << 8, nr
    return (3 << 30) | (size << 16) | (ord("S") << 8) | nr


SNP_GET_DERIVED_KEY = _iowr(0x1, ctypes.sizeof(_GuestRequest))
DERIVED_KEY_RESPONSE_BYTES = 64  # struct snp_derived_key_resp: MSG_KEY_RSP

# Attestation report offsets (SEV-SNP firmware ABI, ATTESTATION_REPORT).
REPORT_POLICY = slice(0x08, 0x10)
REPORT_MEASUREMENT = slice(0x90, 0xC0)
REPORT_HOST_DATA = slice(0xC0, 0xE0)
REPORT_BYTES = 0x4A0


class SealedKeyError(RuntimeError):
    """The secure processor did not give a key or a report."""


def derived_key(path: str = SEV_GUEST, ioctl=fcntl.ioctl, field_select: int = FIELD_SELECT) -> bytes:
    """32 bytes from MSG_KEY_REQ: VCEK root, GUEST_FIELD_SELECT, VMPL 0."""
    req = _DerivedKeyRequest(root_key_select=ROOT_KEY_VCEK, guest_field_select=field_select, vmpl=VMPL)
    resp = ctypes.create_string_buffer(DERIVED_KEY_RESPONSE_BYTES)
    guest = _GuestRequest(msg_version=1, req_data=ctypes.addressof(req), resp_data=ctypes.addressof(resp))
    try:
        fd = os.open(path, os.O_RDWR)
    except OSError as exc:
        raise SealedKeyError(f"cannot open {path}: {exc.strerror}") from None
    try:
        ioctl(fd, SNP_GET_DERIVED_KEY, guest, True)
    except OSError as exc:
        raise SealedKeyError(
            f"SNP_GET_DERIVED_KEY failed: {exc.strerror}; firmware error {guest.exitinfo2 & 0xFFFFFFFF:#x}, "
            f"VMM error {guest.exitinfo2 >> 32:#x}"
        ) from None
    finally:
        os.close(fd)
    raw = resp.raw
    status = int.from_bytes(raw[0:4], "little")
    if status != 0:
        raise SealedKeyError(f"MSG_KEY_RSP status {status:#x}")
    key = raw[32:64]
    ctypes.memset(resp, 0, len(resp))
    if key == bytes(32):
        raise SealedKeyError("MSG_KEY_RSP gave an all-zero key")
    return key


def tsm_report(report_data: bytes = bytes(64), root: str = TSM) -> bytes:
    """One attestation report through configfs-tsm (as room_receipts.py reads it)."""
    entry = os.path.join(root, "sealed-data-" + uuid.uuid4().hex[:12])
    try:
        os.mkdir(entry)
    except OSError as exc:
        raise SealedKeyError(f"cannot make a report entry in {root}: {exc.strerror}") from None
    try:
        with open(os.path.join(entry, "inblob"), "wb") as f:
            f.write(report_data)
        with open(os.path.join(entry, "outblob"), "rb") as f:
            report = f.read()
    finally:
        os.rmdir(entry)
    if len(report) < REPORT_BYTES:
        raise SealedKeyError(f"report has {len(report)} bytes, want {REPORT_BYTES}")
    return report


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """HKDF-SHA256 (RFC 5869)."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def _context(field_select: int, host_data: bytes) -> bytes:
    return field_select.to_bytes(8, "little") + host_data


def volume_key(chip_key: bytes, field_select: int, host_data: bytes) -> bytes:
    """The LUKS2 passphrase: 32 bytes."""
    return hkdf(chip_key, SALT, b"luks2-passphrase\0" + _context(field_select, host_data), 32)


def key_id(chip_key: bytes, field_select: int, host_data: bytes) -> str:
    """A public label of the key: equal labels mean equal keys, and it reveals nothing of the key."""
    return hkdf(chip_key, SALT, b"key-id\0" + _context(field_select, host_data), 8).hex()


def material(path: str = SEV_GUEST, tsm_root: str = TSM, ioctl=fcntl.ioctl) -> tuple[bytes, dict]:
    report = tsm_report(root=tsm_root)
    chip_key = derived_key(path, ioctl, FIELD_SELECT)
    host_data = report[REPORT_HOST_DATA]
    info = {
        "schema": "cathedral_sealed_data_key_v1",
        "root_key": "vcek",
        "guest_field_select": FIELD_SELECT,
        "vmpl": VMPL,
        "policy": f"{int.from_bytes(report[REPORT_POLICY], 'little'):#x}",
        "measurement": report[REPORT_MEASUREMENT].hex(),
        "host_data": host_data.hex(),
        "key_id": key_id(chip_key, FIELD_SELECT, host_data),
    }
    key = volume_key(chip_key, FIELD_SELECT, host_data)
    return key, info


# ---------------------------------------------------------------- key handover blob
# A 32-byte secret (the raw `key` output of the old guest) sealed under this guest's own
# derived key, so a host can keep it and only a guest with the same chip, policy, measurement
# and HOST_DATA can open it. Standard library only: one block, so XOR with a fresh key per salt
# plus HMAC-SHA256 (encrypt-then-MAC). blob = version + salt + ct + tag.
BLOB_VERSION = b"\x01"
BLOB_PURPOSE = b"cathedral-key-handover-v1"
BLOB_ENC_INFO = b"cathedral.handover-blob.v1.enc"
BLOB_MAC_INFO = b"cathedral.handover-blob.v1.mac"
BLOB_SECRET_BYTES = 32
BLOB_BYTES = 1 + 32 + BLOB_SECRET_BYTES + 32
HOTEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


class BlobError(Exception):
    """Carries one code word only (never a secret)."""


def _blob_keys(root: bytes, salt: bytes, context: bytes) -> tuple[bytes, bytes]:
    return hkdf(root, salt, BLOB_ENC_INFO + context, 32), hkdf(root, salt, BLOB_MAC_INFO + context, 32)


def _blob_context(hotel: str) -> bytes:
    if not isinstance(hotel, str) or not HOTEL_RE.fullmatch(hotel):
        raise BlobError("bad_hotel")
    return hotel.encode("ascii") + BLOB_PURPOSE


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def blob_seal(root: bytes, hotel: str, secret: bytes, salt: bytes | None = None) -> bytes:
    """Raw blob bytes. *root* is the guest's own volume_key (binds chip, policy, measurement, HOST_DATA)."""
    context = _blob_context(hotel)
    if not isinstance(secret, bytes) or len(secret) != BLOB_SECRET_BYTES:
        raise BlobError("bad_secret")
    salt = os.urandom(32) if salt is None else salt
    k_enc, k_mac = _blob_keys(root, salt, context)
    ct = _xor(secret, k_enc)
    tag = hmac.new(k_mac, BLOB_VERSION + salt + ct + context, hashlib.sha256).digest()
    return BLOB_VERSION + salt + ct + tag


def blob_open(root: bytes, hotel: str, blob: bytes) -> bytes:
    context = _blob_context(hotel)
    if not isinstance(blob, bytes) or len(blob) != BLOB_BYTES or blob[:1] != BLOB_VERSION:
        raise BlobError("bad_blob")
    salt, ct, tag = blob[1:33], blob[33:65], blob[65:]
    k_enc, k_mac = _blob_keys(root, salt, context)
    want = hmac.new(k_mac, BLOB_VERSION + salt + ct + context, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, want):
        raise BlobError("bad_blob")
    return _xor(ct, k_enc)


def _blob_main(argv: list[str]) -> int:
    """Secret on stdin or stdout only. One code word on stderr on any failure, stdout empty."""
    try:
        if len(argv) != 3:
            raise BlobError("bad_usage")
        data = sys.stdin.buffer.read(4096)
        try:
            root, _ = material()
        except SealedKeyError:
            raise BlobError("key_unavailable") from None
        if argv[1] == "blob-seal":
            out = base64.b64encode(blob_seal(root, argv[2], data)) + b"\n"
        else:
            try:
                raw = base64.b64decode(data.strip(), validate=True)
            except ValueError:
                raise BlobError("bad_blob") from None
            out = blob_open(root, argv[2], raw)
    except BlobError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except Exception:  # noqa: BLE001 - never let a message carry a secret
        print("blob_failed", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(out)
    sys.stdout.buffer.flush()
    return 0


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[1] in ("blob-seal", "blob-open"):
        return _blob_main(argv)
    if len(argv) != 2 or argv[1] not in ("key", "info"):
        print("usage: sealed_data_key.py key|info", file=sys.stderr)
        return 2
    try:
        key, info = material()
    except SealedKeyError as exc:
        print(f"sealed_data_key: {exc}", file=sys.stderr)
        return 1
    if argv[1] == "key":
        sys.stdout.buffer.write(key)
        sys.stdout.buffer.flush()
    else:
        print(json.dumps(info, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
