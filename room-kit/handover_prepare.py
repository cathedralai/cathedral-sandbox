"""Key-handover successor, prepare step (piece 1). Pure logic: no HTTP, no disk, no logging, no wall clock.

Holds ONE pending X25519 private key in memory for LIFE (300 s). prepare() makes it (through
handover_successor.make_statement, the only place the receipt key signs) and returns the public parts
only. take_private() hands the private key over once, for the matching nonce, then forgets it.

- A second prepare replaces the first (the old key is wiped).
- An expired, replaced or taken key is gone. The wipe is best effort, same rule as handover_wrap.wipe:
  Python may hold other copies (the cryptography object made inside make_statement is dropped, not zeroed).
- The private key is kept as raw bytes in a bytearray, never as a repr-able object, and is never returned
  by prepare(), never logged and never in an error text.
- Errors are one type, PrepareError, whose text is only a code word.
"""

from __future__ import annotations

import hmac
import threading
import time

import handover_approval
import handover_challenge
import handover_successor
from cryptography.hazmat.primitives import serialization

NONCE_LEN = 32
# The key must still be there when the old guest's 200 arrives. Worst case from prepare to receive:
#   nonce life 60 s (handover_challenge) + old guest budget 120 s (handover_hook make_hook budget_seconds)
#   + close 60 s (handover_hook._CLOSE_S, never cut short) + carry 30 s = 270 s. 300 s covers it.
# Too short means: old guest closed, wrap nobody can open. A test fails if LIFE < that sum.
LIFE = 300.0


class PrepareError(Exception):
    """Only a code word: bad_nonce, bad_hotel, hotel_mismatch, prepare_failed, key_unavailable, handover_busy."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code

    def __repr__(self) -> str:
        return f"PrepareError({self.code!r})"


class Prepared:
    """Public parts of one prepare(). Nothing secret."""

    __slots__ = ("expires_at", "report_data", "signature", "x25519_pub")

    def __init__(self, x25519_pub: bytes, signature: bytes, report_data: bytes, expires_at: float):
        self.x25519_pub = x25519_pub
        self.signature = signature
        self.report_data = report_data
        self.expires_at = expires_at

    def __repr__(self) -> str:
        return "Prepared()"

    def __reduce__(self):
        raise TypeError("not serializable")


def _wipe(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0


class PrepareStore:
    def __init__(self, life: float = LIFE):
        self._life = life
        self._lock = threading.Lock()
        self._nonce: bytes | None = None
        self._priv: bytearray | None = None
        self._exp = 0.0

    def __repr__(self) -> str:
        return "PrepareStore()"

    def __reduce__(self):
        raise TypeError("not serializable")

    def _drop(self) -> None:
        if self._priv is not None:
            _wipe(self._priv)
        self._priv = None
        self._nonce = None
        self._exp = 0.0

    def prepare(self, nonce, hotel, receipt_key, binding, clock=time.monotonic) -> Prepared:
        if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != NONCE_LEN:
            raise PrepareError("bad_nonce")
        if not isinstance(hotel, str) or not handover_approval.HOTEL_RE.fullmatch(hotel):
            raise PrepareError("bad_hotel")
        if not isinstance(binding, dict) or binding.get("hotel") != hotel:
            raise PrepareError("hotel_mismatch")
        nonce = bytes(nonce)
        try:
            st = handover_successor.make_statement(receipt_key, binding, nonce)
            raw = bytearray(
                st.private_key().private_bytes(
                    serialization.Encoding.Raw,
                    serialization.PrivateFormat.Raw,
                    serialization.NoEncryption(),
                )
            )
            pub, sig = st.x25519_pub, st.signature
            rd = handover_challenge.report_data(hotel, pub, nonce)
        except Exception:  # noqa: BLE001 - one code word, no detail
            raise PrepareError("prepare_failed") from None
        with self._lock:
            now = clock()
            if self._priv is not None and now >= self._exp:
                self._drop()
            if self._priv is not None:
                _wipe(raw)  # first wins: a pending, unexpired key is never replaced (a copy of an approval cannot swap it)
                raise PrepareError("handover_busy")
            self._nonce, self._priv, self._exp = nonce, raw, now + self._life
            return Prepared(pub, sig, rd, self._exp)

    def discard(self, nonce) -> None:
        """Drops the pending key when the nonce matches (a prepare whose answer could not be built). Never raises."""
        with self._lock:
            if self._priv is not None and isinstance(nonce, (bytes, bytearray)) and self._nonce is not None \
                    and hmac.compare_digest(self._nonce, bytes(nonce)):
                self._drop()

    def take_private(self, nonce, clock=time.monotonic) -> bytearray:
        """The 32 raw private key bytes, once, for the matching nonce. The caller wipes the bytearray."""
        with self._lock:
            now = clock()
            if self._priv is not None and now >= self._exp:
                self._drop()
            if (
                self._priv is None
                or not isinstance(nonce, (bytes, bytearray))
                or len(nonce) != NONCE_LEN
                or not hmac.compare_digest(self._nonce, bytes(nonce))
            ):
                raise PrepareError("key_unavailable")  # wrong nonce leaves the pending key as it is
            out = self._priv
            self._priv, self._nonce, self._exp = None, None, 0.0
            return out
