"""verify_receipts.sealed_policy_problem: the one debug and migration rule for the verifier and the front's
VM signer self-check (premade VMs piece 5, AB 1033). verify_attestation keeps its messages."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("verify_receipts_policy_rule", ROOT / "room-kit" / "verify_receipts.py")
vr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vr)

CLEAN = "rdinit=/init cathedral.debug=0"


def _canonical(doc: dict) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _attestation(policy: int, cmdline: str) -> dict:
    binding = {"schema": "cathedral_sealed_hotel_binding_v1", "hotel": "room-a", "receipt_key_ed25519_b64": "AA==",
               "measurement": "ab" * 48, "chip_id": "ef" * 64, "reported_tcb": "01" * 8,
               "host_data": "cd" * 32, "policy": hex(policy), "kernel_cmdline": cmdline}
    bsha = hashlib.sha256(_canonical(binding)).hexdigest()
    report = bytearray(0x4A0)
    report[0:4] = (3).to_bytes(4, "little")
    report[0x08:0x10] = policy.to_bytes(8, "little")
    report[0x50:0x90] = bytes.fromhex(bsha) + bytes(32)
    report[0x90:0xC0] = bytes.fromhex("ab" * 48)
    report[0xC0:0xE0] = bytes.fromhex("cd" * 32)
    report[0x180:0x188] = bytes.fromhex("01" * 8)
    report[0x1A0:0x1E0] = bytes.fromhex("ef" * 64)
    return {"binding": binding, "binding_sha256": bsha, "report_b64": base64.b64encode(bytes(report)).decode()}


CASES = [
    (0x30000 | (1 << 19), CLEAN, "guest policy allows debug"),
    (0x30000 | (1 << 18), CLEAN, "guest policy allows a migration agent (bit 18)"),
    (0x30000 | (1 << 19) | (1 << 18), CLEAN, "guest policy allows debug"),
    (0x30000, "rdinit=/init cathedral.debug=1", "debug build: the host can log in to this guest"),
]


@pytest.mark.parametrize("policy,cmdline,message", CASES)
def test_the_rule_names_each_refusal(policy, cmdline, message):
    assert vr.sealed_policy_problem(policy, cmdline) == message


@pytest.mark.parametrize("policy,cmdline,message", CASES)
def test_verify_attestation_refuses_with_the_same_message(policy, cmdline, message, tmp_path):
    with pytest.raises(vr.Fail) as exc:
        vr.verify_attestation(_attestation(policy, cmdline), None, None, str(tmp_path), None, True)
    assert str(exc.value) == message


@pytest.mark.parametrize("cmdline", [CLEAN, "", "rdinit=/init", "xcathedral.debug=1", "cathedral.debug=10"])
def test_a_clean_launch_passes(cmdline, tmp_path):
    assert vr.sealed_policy_problem(0x30000, cmdline) is None
    assert vr.verify_attestation(_attestation(0x30000, cmdline), None, None, str(tmp_path), None, True)["policy"] == "0x30000"


def test_verify_attestation_calls_the_shared_rule(monkeypatch, tmp_path):
    monkeypatch.setattr(vr, "sealed_policy_problem", lambda policy, cmdline: "refused by the shared rule")
    with pytest.raises(vr.Fail, match="refused by the shared rule"):
        vr.verify_attestation(_attestation(0x30000, CLEAN), None, None, str(tmp_path), None, True)
