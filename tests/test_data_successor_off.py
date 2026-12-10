"""Option A key handover: off by default; verify+seal when on."""
from __future__ import annotations

import base64
import importlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cathedral import data_successor  # noqa: E402


def test_default_env_is_off(monkeypatch):
    monkeypatch.delenv("SEALED_DATA_HANDOVER", raising=False)
    assert data_successor.handover_on({}) is False
    assert data_successor.handover_on({"SEALED_DATA_HANDOVER": "0"}) is False
    assert data_successor.handover_on({"SEALED_DATA_HANDOVER": " 1"}) is False
    assert data_successor.handover_on({"SEALED_DATA_HANDOVER": "1"}) is True


def test_route_answers_handover_off_when_disabled():
    agent = data_successor.DataSuccessor(enabled=False)
    status, body = agent.handle("/room/data/successor", "POST", b"{}", True)
    assert status == 501
    assert body["error"]["code"] == "handover_off"


def test_enabled_default_fails_closed_without_real_verifier():
    called = False

    def boom():
        nonlocal called
        called = True
        return b"k" * 32

    agent = data_successor.DataSuccessor(
        enabled=True,
        self_measurement="11" * 48,
        self_chip_id="chip1",
        self_policy=0x30000,
        pinned_signers={b"p" * 32},
        volume_key_provider=boom,
    )
    status, body = agent.handle("/room/data/successor", "POST", b"{}", True)
    assert status == 501
    assert body["error"]["code"] == "handover_not_ready"
    assert called is False


def test_enabled_verify_and_seal():
    from_m = "11" * 48
    to_m = "22" * 48
    hotel = "nc-sealed-3"
    pub = b"p" * 32
    sig = b"s" * 64
    offer = {"x25519_public_b64": base64.b64encode(b"x" * 32).decode()}
    approval = {
        "schema": "cathedral_sealed_data_successor_v1",
        "hotel": hotel,
        "from": from_m,
        "to": to_m,
    }
    body = {
        "approval": approval,
        "approval_sig_b64": base64.b64encode(sig).decode(),
        "approval_signer_b64": base64.b64encode(pub).decode(),
        "offer": offer,
        "report_b64": base64.b64encode(b"report").decode(),
    }
    volume_key = b"k" * 32

    def verify_ed25519(p, msg, s):
        return p == pub and s == sig

    def verify_amd_report(report_b64, expected_rd):
        return {"measurement": to_m, "chip_id": "chip1", "policy": 0x30000}

    def seal_fn(pub_b64, plaintext):
        assert plaintext == volume_key
        return {"ciphertext_b64": "xx", "ephemeral_public_b64": "yy"}

    agent = data_successor.DataSuccessor(
        enabled=True,
        self_measurement=from_m,
        self_chip_id="chip1",
        self_policy=0x30000,
        pinned_signers={pub},
        volume_key_provider=lambda: volume_key,
        verify_ed25519=verify_ed25519,
        verify_amd_report=verify_amd_report,
        seal_fn=seal_fn,
    )
    status, out = agent.handle("/room/data/successor", "POST", json.dumps(body).encode(), True)
    assert status == 200
    assert out["schema"] == "cathedral_data_successor_envelope_v1"
    assert out["envelope"]["purpose"] == "sealed-data-successor"


def test_enabled_refuses_bad_chip():
    from_m = "11" * 48
    to_m = "22" * 48
    pub = b"p" * 32
    offer = {"x25519_public_b64": base64.b64encode(b"x" * 32).decode()}
    body = {
        "approval": {
            "schema": "cathedral_sealed_data_successor_v1",
            "hotel": "h",
            "from": from_m,
            "to": to_m,
        },
        "approval_sig_b64": base64.b64encode(b"s" * 64).decode(),
        "approval_signer_b64": base64.b64encode(pub).decode(),
        "offer": offer,
        "report_b64": base64.b64encode(b"r").decode(),
    }
    agent = data_successor.DataSuccessor(
        enabled=True,
        self_measurement=from_m,
        self_chip_id="chip-a",
        self_policy=0x30000,
        pinned_signers={pub},
        volume_key_provider=lambda: b"k" * 32,
        verify_ed25519=lambda *a: True,
        verify_amd_report=lambda *a: {"measurement": to_m, "chip_id": "chip-b", "policy": 0x30000},
        seal_fn=lambda p, k: {"ciphertext_b64": "x"},
    )
    status, out = agent.handle("/room/data/successor", "POST", json.dumps(body).encode(), True)
    assert status == 400
    assert out["error"]["code"] == "successor_refused"
    assert "CHIP_ID" in out["error"]["message"]


def test_decision_doc_locks_option_a():
    text = (ROOT / "docs/decisions/2026-12-09-auto-slots-and-key-handover.md").read_text()
    assert "Option A" in text and "factor = 2" in text
    assert "SEALED_DATA_HANDOVER" in text


def test_room_receipts_wires_successor_paths():
    text = (ROOT / "room-kit/room_receipts.py").read_text()
    assert "start_data_successor" in text
    assert "data_successor" in text
    assert "/room/data/successor" in importlib.import_module("cathedral.data_successor").SUCCESSOR_ROUTE


def test_mailbox_helpers(tmp_path):
    sys.path.insert(0, str(ROOT / "room-kit" / "sealed"))
    import data_handover_mailbox as mb  # noqa: E402

    mb.write_offer(tmp_path, hotel="h1", x25519_public_b64="AAAA")
    mb.write_report_b64(tmp_path, "cmVwb3J0")
    bundle = mb.read_offer_bundle(tmp_path)
    assert bundle["offer"]["hotel"] == "h1"
    mb.write_wrap(tmp_path, {"ciphertext_b64": "xx"})
    assert mb.read_wrap(tmp_path)["ciphertext_b64"] == "xx"
    assert mb.rekey_mode_on({}) is False
    assert mb.rekey_mode_on({"SEALED_REKEY_MODE": "1"}) is True
