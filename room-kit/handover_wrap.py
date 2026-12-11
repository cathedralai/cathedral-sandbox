"""Key handover: derive the data key and wrap it to the successor. Nothing is written anywhere.

Errors carry ONE code word (key_tool_failed, wrap_failed) and never text from a child or another exception.
"""

from __future__ import annotations

import base64
import hashlib
import subprocess

from cathedral import snapshot_seal

PURPOSE = "cathedral-key-handover-v1"
KEY_LEN = 32


class WrapError(Exception):
    """Carries one code word only."""


def derive_key(tool: str = "/usr/local/sbin/sealed_data_key.py", timeout_s: int = 20) -> bytearray:
    """Run `tool key`; the key comes back on stdout only (never argv, env or a file)."""
    try:
        proc = subprocess.run(
            [tool, "key"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            timeout=timeout_s,
            shell=False,
            check=False,
        )
    except (subprocess.SubprocessError, OSError, ValueError):
        raise WrapError("key_tool_failed") from None
    out = proc.stdout
    if (
        proc.returncode != 0
        or not isinstance(out, bytes)
        or len(out) != KEY_LEN
        or out == bytes(KEY_LEN)
    ):
        raise WrapError("key_tool_failed")
    return bytearray(out)


def build_wrap(key: bytearray, details: dict, successor_pubkey: bytes, nonce: bytes) -> dict:
    """Seal *key* to the successor's X25519 key, bound to hotel, nonce, key hash and purpose."""
    if not isinstance(key, bytearray) or len(key) != KEY_LEN:
        raise WrapError("wrap_failed")
    for v in (successor_pubkey, nonce):
        if not isinstance(v, bytes) or len(v) != KEY_LEN:
            raise WrapError("wrap_failed")
    try:
        hotel = details["hotel"]
        return snapshot_seal.seal_dek_x25519(
            bytes(key),
            base64.b64encode(successor_pubkey).decode("ascii"),
            source_hotel=hotel,
            target_hotel=hotel,
            snapshot_id="snap_" + nonce.hex(),
            target_binding_sha256=hashlib.sha256(successor_pubkey).hexdigest(),
            purpose=PURPOSE,
        )
    except Exception:  # noqa: BLE001 - any failure becomes one code word
        raise WrapError("wrap_failed") from None


def wipe(buf: bytearray) -> None:
    """Overwrite every byte with 0. Best effort only: Python may hold other copies
    (the bytes() passed to the seal call, the pipe buffer)."""
    for i in range(len(buf)):
        buf[i] = 0
