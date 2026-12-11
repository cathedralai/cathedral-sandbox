"""Pins the X25519 DEK wrap bytes and the optional ``purpose`` label bound into its AAD.

The vectors in ``test_default_wrap_bytes_are_pinned`` were captured from the code BEFORE the ``purpose``
argument existed. They must never change: every snapshot caller omits ``purpose`` and its output must stay
byte-identical.
"""
from __future__ import annotations

import types

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from cathedral import snapshot_seal as ss

EPH_PRIV = bytes(range(1, 33))
RECIPIENT_PRIV = bytes(range(101, 133))
DEK = bytes(range(201, 233))
NONCE = bytes(range(50, 62))
BINDING = "ab" * 32
KW = {"source_hotel": "hotel-a", "target_hotel": "hotel-b", "snapshot_id": "snap_abc", "target_binding_sha256": BINDING}
PURPOSE = "cathedral-key-handover-v1"

PINNED = {
    "schema": "cathedral.snapshot.dek-wrap-x25519/v1",
    "source_hotel": "hotel-a",
    "target_hotel": "hotel-b",
    "target_binding_sha256": BINDING,
    "ephemeral_public_b64": "B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9/AsrhtHHw=",
    "nonce": "32333435363738393a3b3c3d",
    "ciphertext": "9932fc1093ebe63c21afecd3c232c20f0ea82009f11b7bc9c0c628d2cdcbbb7f16d50441f78ad48a681152a3071d08f4",
}


@pytest.fixture()
def fixed(monkeypatch: pytest.MonkeyPatch) -> str:
    """Return the recipient public key; make the ephemeral key and the nonce deterministic."""
    recipient_pub = ss.x25519_public_b64(RECIPIENT_PRIV)

    class _FixedEph:
        @staticmethod
        def generate() -> X25519PrivateKey:
            return X25519PrivateKey.from_private_bytes(EPH_PRIV)

        from_private_bytes = staticmethod(X25519PrivateKey.from_private_bytes)

    monkeypatch.setattr(ss, "X25519PrivateKey", _FixedEph)
    monkeypatch.setattr(ss, "os", types.SimpleNamespace(urandom=lambda n: NONCE[:n]))
    return recipient_pub


def test_default_wrap_bytes_are_pinned(fixed: str) -> None:
    assert ss.seal_dek_x25519(DEK, fixed, **KW) == PINNED


def test_default_wrap_opens_without_purpose(fixed: str) -> None:
    assert ss.open_dek_x25519(PINNED, RECIPIENT_PRIV, **KW) == DEK


def test_purpose_round_trip(fixed: str) -> None:
    wrap = ss.seal_dek_x25519(DEK, fixed, purpose=PURPOSE, **KW)
    assert set(wrap) == set(PINNED)  # same layout, no extra field
    assert wrap["ciphertext"] != PINNED["ciphertext"]
    assert ss.open_dek_x25519(wrap, RECIPIENT_PRIV, purpose=PURPOSE, **KW) == DEK


@pytest.mark.parametrize("wrong", ["cathedral-key-handover-v2", "other", None])
def test_wrong_or_missing_purpose_fails(fixed: str, wrong: str | None) -> None:
    wrap = ss.seal_dek_x25519(DEK, fixed, purpose=PURPOSE, **KW)
    with pytest.raises(ss.SnapshotSealError) as exc:
        ss.open_dek_x25519(wrap, RECIPIENT_PRIV, purpose=wrong, **KW)
    assert exc.value.code == "wrap_does_not_open"


def test_purposed_open_of_old_wrap_fails(fixed: str) -> None:
    with pytest.raises(ss.SnapshotSealError) as exc:
        ss.open_dek_x25519(PINNED, RECIPIENT_PRIV, purpose=PURPOSE, **KW)
    assert exc.value.code == "wrap_does_not_open"


def test_empty_purpose_refused_on_seal(fixed: str) -> None:
    with pytest.raises(ss.SnapshotSealError) as exc:
        ss.seal_dek_x25519(DEK, fixed, purpose="", **KW)
    assert exc.value.code == "bad_purpose"
