#!/usr/bin/env python3
"""Key-handover, successor side (HOLD point 1, part 2a, branch feature/key-handover-challenge).

make_statement() is the only place the receipt key signs a handover statement. It is NOT a general
signing call and no route may expose one:
  - the hotel comes from the successor's OWN binding, never from the caller
  - the nonce must be exactly 32 bytes
  - the X25519 key pair is made here; the private key is returned to the in-process caller only,
    is never serialized and never logged
  - the signed bytes are always handover_decide.statement_bytes(hotel, nonce, x25519_pub); the caller
    chooses nothing else, so the receipt key never signs caller-chosen bytes

Receipts are signed canonical JSON, which starts with "{". refuse_reserved() is the guard for any
future signing helper: bytes that start with the statement domain are refused.
"""

from __future__ import annotations

import handover_decide
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

NONCE_LEN = 32


class StatementRefused(Exception):
    """Refused without detail: no nonce, key or signature in the message."""


def refuse_reserved(data: bytes) -> None:
    """Raise if data begins with the handover statement domain (only make_statement may sign that)."""
    if bytes(data[: len(handover_decide.STATEMENT_DOMAIN)]) == handover_decide.STATEMENT_DOMAIN:
        raise StatementRefused("reserved signing domain")


class Statement:
    """Result of make_statement. The private key stays in this object, in this process."""

    __slots__ = ("_x25519_priv", "hotel", "signature", "x25519_pub")

    def __init__(self, hotel: str, x25519_pub: bytes, signature: bytes, priv: X25519PrivateKey):
        self.hotel = hotel
        self.x25519_pub = x25519_pub
        self.signature = signature
        self._x25519_priv = priv

    def private_key(self) -> X25519PrivateKey:
        return self._x25519_priv

    def __repr__(self) -> str:  # never shows key material
        return f"Statement(hotel={self.hotel!r})"

    def __reduce__(self):
        raise TypeError("a handover statement is not serializable")


def make_statement(receipt_key, binding: dict, nonce: bytes) -> Statement:
    """Build and sign statement_bytes(hotel, nonce, x25519 pub) with the receipt key.

    receipt_key: this boot's ed25519 receipt private key. binding: this boot's own binding dict.
    """
    hotel = binding.get("hotel") if isinstance(binding, dict) else None
    if not isinstance(hotel, str) or not hotel:
        raise StatementRefused("no hotel in the binding")
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != NONCE_LEN:
        raise StatementRefused("nonce must be 32 bytes")
    priv = X25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    data = handover_decide.statement_bytes(hotel, bytes(nonce), pub)
    return Statement(hotel, pub, receipt_key.sign(data), priv)
