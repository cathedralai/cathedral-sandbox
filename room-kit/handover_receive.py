"""Key-handover successor, receive step (piece 2). Pure logic: no HTTP, no disk, no logging, no wall clock.

receive() takes the pending private key once (handover_prepare.PrepareStore.take_private), opens the wrap the
old guest sealed with handover_wrap.build_wrap, and returns the volume key as a bytearray. The caller seals
it and wipes it.

- Every failure is one error type, ReceiveError, with one code word. Its text never holds a key, wrap, nonce
  or exception text. Codes: wrap_unopenable, key_unavailable, package_too_old.
  key_unavailable = no pending key (expired, taken, replaced or wrong nonce); every other failure is wrap_unopenable.
- The private key is wiped on every path (success, failure). Best effort, same rule as handover_wrap.wipe:
  Python may hold other copies (the bytes() passed to the open call, the cryptography object).
- package_too_old is raised BEFORE the key is taken, so the pending key stays for a retry.
"""

from __future__ import annotations

import hashlib
import inspect
import time

import handover_prepare
from cathedral import snapshot_seal
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

PURPOSE = "cathedral-key-handover-v1"
KEY_LEN = 32
NONCE_LEN = 32


class ReceiveError(Exception):
    """Only a code word."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code

    def __repr__(self) -> str:
        return f"ReceiveError({self.code!r})"


def _wipe(buf) -> None:
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0


def package_missing() -> list:
    """[] when the installed cathedral package can open a labelled wrap; else what is missing. Never raises."""
    try:
        ok = "purpose" in inspect.signature(snapshot_seal.open_dek_x25519).parameters
    except Exception:  # noqa: BLE001
        ok = False
    return [] if ok else ["open_dek_x25519(purpose)"]


def receive(wrap, nonce, hotel, pending, clock=time.monotonic) -> bytearray:
    """Open *wrap* with the pending private key for *nonce*. Returns the volume key (bytearray, caller wipes)."""
    if package_missing():
        raise ReceiveError("package_too_old")
    priv = None
    try:
        priv = pending.take_private(nonce, clock)  # one use; gone after this call
        if not isinstance(priv, bytearray) or len(priv) != KEY_LEN:
            raise ValueError
        raw = bytes(priv)
        pub = (
            X25519PrivateKey.from_private_bytes(raw)
            .public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        )
        nonce_b = bytes(nonce)
        key = snapshot_seal.open_dek_x25519(
            wrap,
            raw,
            source_hotel=hotel,
            target_hotel=hotel,
            snapshot_id="snap_" + nonce_b.hex(),
            target_binding_sha256=hashlib.sha256(pub).hexdigest(),
            purpose=PURPOSE,
        )
        if not isinstance(key, bytes) or len(key) != KEY_LEN:
            raise ValueError
        return bytearray(key)
    except handover_prepare.PrepareError as e:
        raise ReceiveError("key_unavailable" if e.code == "key_unavailable" else "wrap_unopenable") from None
    except Exception:  # noqa: BLE001 - any failure becomes one code word, no detail
        raise ReceiveError("wrap_unopenable") from None
    finally:
        _wipe(priv)
