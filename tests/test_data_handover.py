"""Option A sealed-data key handover helpers (switched off by default)."""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "room-kit" / "sealed"))

import data_handover as dh  # noqa: E402


def test_handover_off_by_default():
    assert dh.handover_enabled({}) is False
    assert dh.handover_enabled({"SEALED_DATA_HANDOVER": "0"}) is False
    assert dh.handover_enabled({"SEALED_DATA_HANDOVER": " 1"}) is False
    assert dh.handover_enabled({"SEALED_DATA_HANDOVER": "1"}) is True


def test_approval_message_canonical():
    a = dh.approval_message(hotel="nc-sealed-3", from_measurement="ab" * 48, to_measurement="cd" * 48)
    b = dh.approval_message(hotel="nc-sealed-3", from_measurement="AB" * 48, to_measurement="CD" * 48)
    assert a == b
    doc = json.loads(a)
    assert doc["schema"] == dh.APPROVAL_SCHEMA
    assert doc["from"] == "ab" * 48


def test_offer_report_data_stable():
    offer = {"x25519_public_b64": "AAAA", "hotel": "h1"}
    rd = dh.offer_report_data(offer)
    assert len(rd) == 32
    assert rd == hashlib.sha256(json.dumps(offer, separators=(",", ":"), sort_keys=True).encode()).digest()


def test_verify_successor_happy_path():
    from_m = "11" * 48
    to_m = "22" * 48
    hotel = "nc-sealed-3"
    offer = {"x25519_public_b64": base64.b64encode(b"x" * 32).decode()}
    approval = {"schema": dh.APPROVAL_SCHEMA, "hotel": hotel, "from": from_m, "to": to_m}
    pub = b"p" * 32
    sig = b"s" * 64

    def verify_ed25519(p, msg, s):
        assert p == pub and s == sig
        assert msg == dh.approval_message(hotel=hotel, from_measurement=from_m, to_measurement=to_m)
        return True

    def verify_amd_report(report_b64, expected_rd):
        assert expected_rd == dh.offer_report_data(offer)
        return {"measurement": to_m, "chip_id": "chip1", "policy": 0x30000}

    body = {
        "approval": approval,
        "approval_sig_b64": base64.b64encode(sig).decode(),
        "approval_signer_b64": base64.b64encode(pub).decode(),
        "offer": offer,
        "report_b64": base64.b64encode(b"report").decode(),
    }
    out = dh.verify_successor_request(
        body=body,
        self_measurement=from_m,
        self_chip_id="chip1",
        self_policy=0x30000,
        pinned_signers={pub},
        verify_ed25519=verify_ed25519,
        verify_amd_report=verify_amd_report,
    )
    assert out["to"] == to_m and out["x25519_public_b64"] == offer["x25519_public_b64"]


def test_verify_refuses_wrong_chip():
    from_m = "11" * 48
    to_m = "22" * 48
    pub = b"p" * 32
    offer = {"x25519_public_b64": base64.b64encode(b"x" * 32).decode()}
    body = {
        "approval": {"schema": dh.APPROVAL_SCHEMA, "hotel": "h", "from": from_m, "to": to_m},
        "approval_sig_b64": base64.b64encode(b"s" * 64).decode(),
        "approval_signer_b64": base64.b64encode(pub).decode(),
        "offer": offer,
        "report_b64": base64.b64encode(b"r").decode(),
    }
    with pytest.raises(ValueError, match="CHIP_ID"):
        dh.verify_successor_request(
            body=body,
            self_measurement=from_m,
            self_chip_id="chip-a",
            self_policy=0x30000,
            pinned_signers={pub},
            verify_ed25519=lambda *a: True,
            verify_amd_report=lambda *a: {"measurement": to_m, "chip_id": "chip-b", "policy": 0x30000},
        )


def test_seal_volume_key_envelope():
    key = b"k" * 32

    def seal_fn(pub_b64, plaintext):
        assert plaintext == key
        return {"ciphertext_b64": "xx", "ephemeral_public_b64": "yy"}

    env = dh.seal_volume_key_to_successor(
        volume_key=key,
        successor_x25519_public_b64="pub",
        seal_fn=seal_fn,
    )
    assert env["purpose"] == dh.HANDOVER_PURPOSE


def test_refusal_when_off():
    status, code, _ = dh.refusal_when_off()
    assert status == 501 and code == "handover_off"
