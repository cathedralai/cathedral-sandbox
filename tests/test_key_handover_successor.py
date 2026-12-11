"""Key-handover successor side: make_statement() signs only the handover statement. No network, no disk."""

from __future__ import annotations

import pickle
import re
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / "room-kit"
sys.path.insert(0, str(KIT))

import handover_decide as hd
import handover_successor as hs

KEY = Ed25519PrivateKey.from_private_bytes(b"\x05" * 32)
NONCE = b"\x07" * 32
BINDING = {"hotel": "fra-1", "schema": hd.BINDING_SCHEMA}


def test_statement_verifies_over_statement_bytes_with_the_own_hotel():
    st = hs.make_statement(KEY, BINDING, NONCE)
    assert st.hotel == "fra-1" and len(st.x25519_pub) == 32 and len(st.signature) == 64
    KEY.public_key().verify(st.signature, hd.statement_bytes("fra-1", NONCE, st.x25519_pub))


def test_a_new_key_pair_each_call_and_the_private_half_matches():
    a, b = hs.make_statement(KEY, BINDING, NONCE), hs.make_statement(KEY, BINDING, NONCE)
    assert a.x25519_pub != b.x25519_pub
    got = a.private_key().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    assert got == a.x25519_pub


def test_hotel_comes_only_from_the_binding():
    st = hs.make_statement(KEY, {**BINDING, "hotel": "nyc-2"}, NONCE)
    assert st.hotel == "nyc-2"
    with pytest.raises(Exception):  # noqa: B017 the statement is not valid for another hotel
        KEY.public_key().verify(st.signature, hd.statement_bytes("fra-1", NONCE, st.x25519_pub))
    with pytest.raises(TypeError):
        hs.make_statement(KEY, BINDING, NONCE, hotel="x")  # no caller hotel parameter


@pytest.mark.parametrize("binding", [{}, {"hotel": ""}, {"hotel": 5}, None, "fra-1"])
def test_binding_without_a_hotel_is_refused(binding):
    with pytest.raises(hs.StatementRefused):
        hs.make_statement(KEY, binding, NONCE)


@pytest.mark.parametrize("nonce", [b"", b"\x07" * 31, b"\x07" * 33, "07" * 32, None])
def test_nonce_must_be_exactly_32_bytes(nonce):
    with pytest.raises(hs.StatementRefused):
        hs.make_statement(KEY, BINDING, nonce)


def test_private_key_is_not_in_repr_str_or_pickle():
    st = hs.make_statement(KEY, BINDING, NONCE)
    raw = st.private_key().private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                         serialization.NoEncryption())
    assert raw.hex() not in repr(st) + str(st)
    with pytest.raises(TypeError):
        pickle.dumps(st)


def test_reserved_domain_is_refused():
    with pytest.raises(hs.StatementRefused):
        hs.refuse_reserved(hd.STATEMENT_DOMAIN + b"anything")
    hs.refuse_reserved(b'{"schema":"x"}')
    hs.refuse_reserved(b"")


def test_no_route_signs_caller_bytes_with_the_receipt_key():
    """Every receipt-key sign in room_receipts.py signs canonical JSON (starts with "{"), or the VM
    assignment message with a one-shot slot key. /room/attest signs nothing: the SNP report is made
    by the chip, and the boot-binding shape is refused for it."""
    src = (KIT / "room_receipts.py").read_text()
    calls = re.findall(r"\b(?:self\.)?(?:ledger\.|self\.ledger\.)?key\.sign\(([^)]*\)?)\)", src)
    assert calls, "expected receipt-key sign calls"
    for arg in calls:
        assert arg.startswith(("canonical(", "self.vm.canonical(", "signed", "mailbox.assignment_message(")) or \
            arg.strip() == "signed", arg
    # canonical() is json: it cannot begin with the statement domain.
    import room_receipts as rr
    assert not rr.canonical({"a": 1}).startswith(hd.STATEMENT_DOMAIN)
    assert rr.canonical({"a": 1}).startswith(b"{")
    # the attest handler never reaches a signer
    body = src[src.index("    def handle_attest("):]
    body = body[: body.index("\n    def ", 10)]
    assert ".sign(" not in body and "key.sign" not in body
