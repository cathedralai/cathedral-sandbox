"""Key-handover challenge (build step 2A, branch feature/key-handover-challenge).

The old guest asks the successor to prove it is live: it issues a one-time
nonce, and the successor's SNP report must carry report_data() over that nonce.
This module is pure logic. No HTTP, no file writes, no logging, no wall clock.

ChallengeStore keeps a few open nonces in memory. consume() returns "ok" once
per nonce, else "nonce_unknown" or "nonce_expired". Any consume call removes
the nonce it matched, pass or fail. It never raises on bad input.

report_data() is SHA-512 over a fixed domain string, then each field with a
4-byte big-endian length prefix. It is not a 068 reseal domain.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import threading
import time

DOMAIN = b"cathedral.keyhandover.challenge/v1"
NONCE_LEN = 32


class ChallengeStore:
    def __init__(self, clock=time.monotonic, rand=os.urandom, ttl=60.0, max_open=4):
        self._clock = clock
        self._rand = rand
        self._ttl = ttl
        self._max_open = max(1, int(max_open))
        self._open: list[tuple[bytes, float]] = []  # (nonce, expires_at), oldest first
        self._lock = threading.Lock()  # issue and consume run on several request threads

    @property
    def ttl(self) -> float:
        return self._ttl

    def _purge(self, now: float) -> None:
        self._open = [(n, exp) for n, exp in self._open if now < exp]

    def issue(self, strict: bool = False):
        """Issue a nonce. Full store: drop the oldest, or with strict=True return None (caller answers 429)."""
        with self._lock:
            return self._issue(strict)

    def _issue(self, strict: bool):
        now = self._clock()
        self._purge(now)
        if strict and len(self._open) >= self._max_open:
            return None
        while len(self._open) >= self._max_open:
            self._open.pop(0)
        nonce = bytes(self._rand(NONCE_LEN))
        if len(nonce) != NONCE_LEN:
            raise RuntimeError("rand returned a wrong length")
        self._open.append((nonce, now + self._ttl))
        return nonce

    def consume(self, nonce) -> str:
        with self._lock:
            return self._consume(nonce)

    def _consume(self, nonce) -> str:
        if not isinstance(nonce, bytes) or len(nonce) != NONCE_LEN:
            return "nonce_unknown"
        now = self._clock()
        hit = None
        for i, (n, _exp) in enumerate(self._open):  # no early exit: scan all entries
            if hmac.compare_digest(n, nonce) and hit is None:
                hit = i
        if hit is None:
            return "nonce_unknown"
        _n, exp = self._open.pop(hit)
        return "ok" if now < exp else "nonce_expired"


def _field(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def report_data(hotel: str, successor_binding: bytes, nonce: bytes) -> bytes:
    """64-byte REPORT_DATA the successor's report must carry for this challenge."""
    return hashlib.sha512(
        DOMAIN + _field(hotel.encode("utf-8")) + _field(successor_binding) + _field(nonce)
    ).digest()
