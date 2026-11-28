#!/usr/bin/env python3
"""Reference for the premade sealed VM slot proof (AB 1033): the two statements the front's receipt key
signs and the proof that carries them. Nothing at runtime uses it yet."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("make_vm_identity_v2_vectors", _HERE / "make_vm_identity_v2_vectors.py")
gen = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("make_vm_identity_v2_vectors", gen)
_spec.loader.exec_module(gen)
vm = gen.vm

SLOT_KEY_SCHEMA = "cathedral.vm.slot-key/v1"
SLOT_KEY_PURPOSE = "cathedral vm slot key v1"
SLOT_KEY_FIELDS = frozenset({
    "assignment_public_key", "binding_sha256", "hotel", "purpose", "schema", "slot_id",
})
ASSIGNMENT_STATEMENT_SCHEMA = "cathedral.vm.assignment-statement/v1"
ASSIGNMENT_STATEMENT_PURPOSE = "cathedral vm assignment v1"
ASSIGNMENT_STATEMENT_FIELDS = frozenset({
    "assignment_sha256", "binding_sha256", "hotel", "identity_sha256", "purpose", "schema", "slot_id",
})
SLOT_PROOF_SCHEMA = "cathedral.vm.slot-proof/v1"
SLOT_PROOF_FIELDS = frozenset({
    "assignment_b64", "assignment_signature_b64", "assignment_statement",
    "attestation", "schema", "slot_key_statement",
})
ATTESTATION_FIELDS = frozenset({"binding", "binding_sha256", "report_b64"})
SLOT_PROOF_MAX = 32768
# Objects nest at most this deep, counting the proof itself as 1, and every integer fits a signed 64-bit value.
# The Go reference parses with the same depth and reads integers as int64.
SLOT_PROOF_DEPTH = 6
_INT64_MIN, _INT64_MAX = -(1 << 63), (1 << 63) - 1
SLOT_ID = re.compile(r"slot-[0-9a-f]{12}")


def slot_key_statement(hotel: str, binding_sha256_hex: str, slot_id: str, assignment_public_key_hex: str) -> dict:
    return {
        "assignment_public_key": assignment_public_key_hex,
        "binding_sha256": binding_sha256_hex,
        "hotel": hotel,
        "purpose": SLOT_KEY_PURPOSE,
        "schema": SLOT_KEY_SCHEMA,
        "slot_id": slot_id,
    }


def assignment_statement(hotel: str, binding_sha256_hex: str, slot_id: str, assignment_sha256_hex: str, identity_sha256_hex: str) -> dict:
    return {
        "assignment_sha256": assignment_sha256_hex,
        "binding_sha256": binding_sha256_hex,
        "hotel": hotel,
        "identity_sha256": identity_sha256_hex,
        "purpose": ASSIGNMENT_STATEMENT_PURPOSE,
        "schema": ASSIGNMENT_STATEMENT_SCHEMA,
        "slot_id": slot_id,
    }


def statement_message(fields: dict) -> bytes:
    return vm.canonical(fields)


def signed_statement(fields: dict, signature: bytes) -> dict:
    if len(signature) != gen.SIGNATURE_BYTES:
        raise ValueError("signature must be 64 bytes")
    out = dict(fields)
    out["signature_b64"] = gen._b64(signature)
    return out


def binding_sha256(binding: dict) -> str:
    return hashlib.sha256(vm.canonical(binding)).hexdigest()


def slot_proof_document(assignment_raw: bytes, assignment_signature: bytes, signed_assignment_statement: dict, binding: dict, report: bytes, signed_slot_key_statement: dict) -> bytes:
    proof = {
        "assignment_b64": gen._b64(assignment_raw),
        "assignment_signature_b64": gen._b64(assignment_signature),
        "assignment_statement": signed_assignment_statement,
        "attestation": {
            "binding": binding,
            "binding_sha256": binding_sha256(binding),
            "report_b64": gen._b64(report),
        },
        "schema": SLOT_PROOF_SCHEMA,
        "slot_key_statement": signed_slot_key_statement,
    }
    return vm.canonical(proof)


def _check_statement(signed: object, fields: frozenset, schema: str, purpose: str, receipt_public: bytes, binding_hex: str, hotel: str) -> dict:
    if not isinstance(signed, dict):
        raise ValueError("statement must be a JSON object")
    if set(signed) != set(fields) | {"signature_b64"}:
        raise ValueError("statement field set mismatch")
    if signed["schema"] != schema:
        raise ValueError("statement schema mismatch")
    if signed["purpose"] != purpose:
        raise ValueError("statement purpose mismatch")
    if signed["binding_sha256"] != binding_hex:
        raise ValueError("statement binding_sha256 mismatch")
    if signed["hotel"] != hotel:
        raise ValueError("statement hotel mismatch")
    if not isinstance(signed["slot_id"], str) or not SLOT_ID.fullmatch(signed["slot_id"]):
        raise ValueError("statement slot_id malformed")
    message_fields = {k: v for k, v in signed.items() if k != "signature_b64"}
    signature = gen._b64_exact(signed["signature_b64"], "statement signature_b64")
    try:
        Ed25519PublicKey.from_public_bytes(receipt_public).verify(signature, statement_message(message_fields))
    except InvalidSignature:
        raise ValueError("statement signature invalid")
    return message_fields


def _check_shape(value: object, depth: int) -> None:
    """The grammar both references accept: objects of strings, 64-bit integers and objects, bounded in depth."""
    if isinstance(value, dict):
        if depth < 1:
            raise ValueError("slot proof nests too deep")
        for item in value.values():
            _check_shape(item, depth - 1)
    elif isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError("slot proof holds a value that is not a string, integer or object")
    elif isinstance(value, int) and not _INT64_MIN <= value <= _INT64_MAX:
        raise ValueError("slot proof integer out of range")


def verify_slot_proof(proof_raw: bytes, identity_raw: bytes) -> dict:
    if len(proof_raw) > SLOT_PROOF_MAX:
        raise ValueError("slot proof too large")
    try:
        obj = json.loads(proof_raw)
    except json.JSONDecodeError as exc:
        raise ValueError("slot proof is not valid JSON") from exc
    if not isinstance(obj, dict):
        raise ValueError("slot proof is not an object")
    _check_shape(obj, SLOT_PROOF_DEPTH)
    if vm.canonical(obj) != proof_raw:
        raise ValueError("slot proof is not canonical")
    if not isinstance(obj, dict) or set(obj) != set(SLOT_PROOF_FIELDS):
        raise ValueError("slot proof field set mismatch")
    if obj["schema"] != SLOT_PROOF_SCHEMA:
        raise ValueError("slot proof schema mismatch")
    attestation = obj["attestation"]
    if not isinstance(attestation, dict) or set(attestation) != set(ATTESTATION_FIELDS):
        raise ValueError("attestation field set mismatch")
    binding = attestation["binding"]
    if not isinstance(binding, dict) or not isinstance(binding.get("hotel"), str):
        raise ValueError("binding must name a hotel")
    receipt_b64 = binding.get("receipt_key_ed25519_b64")
    if not isinstance(receipt_b64, str):
        raise ValueError("binding must carry receipt_key_ed25519_b64")
    receipt_public = gen._b64_exact(receipt_b64, "receipt_key_ed25519_b64")
    if len(receipt_public) != 32:
        raise ValueError("receipt key must be 32 bytes")
    digest_hex = binding_sha256(binding)
    if attestation["binding_sha256"] != digest_hex:
        raise ValueError("attestation binding_sha256 mismatch")
    report = gen._b64_exact(attestation["report_b64"], "report_b64")
    if len(report) != gen.REPORT_BYTES:
        raise ValueError("report length wrong")
    digest = bytes.fromhex(digest_hex)
    if report[gen.REPORT_DATA_OFFSET:gen.REPORT_DATA_OFFSET + 64] != digest + b"\x00" * 32:
        raise ValueError("report REPORT_DATA mismatch")
    identity = gen.parse_identity_v2(identity_raw)
    slot_fields = _check_statement(
        obj["slot_key_statement"], SLOT_KEY_FIELDS, SLOT_KEY_SCHEMA, SLOT_KEY_PURPOSE,
        receipt_public, digest_hex, binding["hotel"],
    )
    assignment_fields = _check_statement(
        obj["assignment_statement"], ASSIGNMENT_STATEMENT_FIELDS, ASSIGNMENT_STATEMENT_SCHEMA,
        ASSIGNMENT_STATEMENT_PURPOSE, receipt_public, digest_hex, binding["hotel"],
    )
    if slot_fields["slot_id"] != assignment_fields["slot_id"]:
        raise ValueError("slot_id mismatch between statements")
    slot_public = gen._hex64(slot_fields["assignment_public_key"], "assignment_public_key")
    if slot_public != gen._hex64(identity["assignment_public_key"], "identity assignment_public_key"):
        raise ValueError("assignment_public_key mismatch with identity")
    if slot_public == receipt_public:
        raise ValueError("receipt key and slot key must differ")
    assignment_raw = gen._b64_exact(obj["assignment_b64"], "assignment_b64")
    assignment_signature = gen._b64_exact(obj["assignment_signature_b64"], "assignment_signature_b64")
    assignment = gen.verify_assignment(identity_raw, assignment_raw, assignment_signature)
    if assignment_fields["assignment_sha256"] != gen.assignment_sha256(assignment_raw):
        raise ValueError("assignment_sha256 mismatch")
    if assignment_fields["identity_sha256"] != hashlib.sha256(identity_raw).hexdigest():
        raise ValueError("identity_sha256 mismatch")
    return {
        "slot_id": slot_fields["slot_id"],
        "hotel": binding["hotel"],
        "binding_sha256": digest_hex,
        "assignment_sha256": assignment_fields["assignment_sha256"],
        "authorized_keys_b64": assignment["authorized_keys_b64"],
    }


FIXTURE = _HERE.parent / "tests" / "fixtures" / "vm_slot_proof_v1.json"
RECEIPT_KEYS = ("receipt-1", "receipt-2")


def _binding(hotel: str, receipt: str) -> dict:
    return {
        "schema": "cathedral_sealed_hotel_binding_v1",
        "hotel": hotel,
        "receipt_key_ed25519_b64": gen._b64(gen.key_public(receipt)),
        "boot_id": "00000000-0000-4000-8000-000000000001",
        "created_at": 1790000000,
    }


def _build(base: dict, **change) -> bytes:
    receipt = change.get("receipt", "receipt-1")
    signer = change.get("signer", receipt)
    slot2 = change.get("slot2", "slot-000000000001")
    purpose = change.get("purpose")
    apk = change.get("apk")
    asha = change.get("asha")
    zero_tail = change.get("zero_tail", True)
    bsha = change.get("bsha")
    hotel = change.get("hotel", "test-hotel-1")
    slot = change.get("slot", "slot-000000000001")
    binding = {**_binding(hotel, receipt), **change.get("binding_extra", {})}
    bh = binding_sha256(binding)
    sk = slot_key_statement(hotel, bh, slot, apk or base["assignment_public_key"])
    if purpose:
        sk["purpose"] = purpose
    if "sk_hotel" in change:
        sk["hotel"] = change["sk_hotel"]
    st = assignment_statement(hotel, bh, slot2, asha or base["assignment_sha256"], base["identity_sha256"])
    if "st_hotel" in change:
        st["hotel"] = change["st_hotel"]
    ssk = signed_statement(sk, gen.key_sign(signer, statement_message(sk)))
    sst = signed_statement(st, gen.key_sign(signer, statement_message(st)))
    rd = bytes.fromhex(bsha or bh) + (bytes(32) if zero_tail else b"\x01" * 32)
    return slot_proof_document(base["assignment_utf8"].encode(), bytes.fromhex(base["signature_hex"]), sst, binding, gen.synthetic_report(rd), ssk)


def vectors() -> dict:
    V = json.loads(gen.FIXTURE.read_text())
    identities = V["identities"]
    assignments = V["assignments"]
    ida = identities["a"]
    asg = assignments["a-one-key"]
    base_a = {
        "assignment_public_key": ida["assignment_public_key"],
        "assignment_sha256": asg["assignment_sha256"],
        "identity_sha256": ida["identity_sha256"],
        "assignment_utf8": asg["assignment_utf8"],
        "signature_hex": asg["signature_hex"],
    }
    proofs = {}
    raw_a = _build(base_a)
    proof_a = json.loads(raw_a)
    expect_a = verify_slot_proof(raw_a, ida["identity_utf8"].encode())
    proofs["a-one-key"] = {
        "identity": "a",
        "assignment": "a-one-key",
        "hotel": "test-hotel-1",
        "slot_id": "slot-000000000001",
        "binding": proof_a["attestation"]["binding"],
        "binding_sha256": proof_a["attestation"]["binding_sha256"],
        "report_b64": proof_a["attestation"]["report_b64"],
        "slot_key_statement": proof_a["slot_key_statement"],
        "assignment_statement": proof_a["assignment_statement"],
        "proof_b64": gen._b64(raw_a),
        "proof_sha256": hashlib.sha256(raw_a).hexdigest(),
        "expect": expect_a,
    }
    second = next((name for name, a in assignments.items() if a["identity"] != "a"), None)
    if second is not None:
        asg2 = assignments[second]
        id2 = identities[asg2["identity"]]
        base_b = {
            "assignment_public_key": id2["assignment_public_key"],
            "assignment_sha256": asg2["assignment_sha256"],
            "identity_sha256": id2["identity_sha256"],
            "assignment_utf8": asg2["assignment_utf8"],
            "signature_hex": asg2["signature_hex"],
        }
        raw_b = _build(base_b, receipt="receipt-2", signer="receipt-2", hotel="test-hotel-2", slot="slot-000000000002", slot2="slot-000000000002",
                       binding_extra={"software": {"kit": {"name": "test-kit", "version": 1}}})
        proof_b = json.loads(raw_b)
        expect_b = verify_slot_proof(raw_b, id2["identity_utf8"].encode())
        proofs[second] = {
            "identity": asg2["identity"],
            "assignment": second,
            "hotel": "test-hotel-2",
            "slot_id": "slot-000000000002",
            "binding": proof_b["attestation"]["binding"],
            "binding_sha256": proof_b["attestation"]["binding_sha256"],
            "report_b64": proof_b["attestation"]["report_b64"],
            "slot_key_statement": proof_b["slot_key_statement"],
            "assignment_statement": proof_b["assignment_statement"],
            "proof_b64": gen._b64(raw_b),
            "proof_sha256": hashlib.sha256(raw_b).hexdigest(),
            "expect": expect_b,
        }
    refused = []
    bad = {
        "wrong receipt signer": _build(base_a, signer="host-2"),
        "slot mismatch": _build(base_a, slot2="slot-000000000002"),
        "wrong purpose": _build(base_a, purpose="x"),
        "wrong apk": _build(base_a, apk="ab" * 32),
        "wrong asha": _build(base_a, asha="cd" * 32),
        "nonzero tail": _build(base_a, zero_tail=False),
        "report data mismatch": _build(base_a, bsha="ef" * 32),
        "receipt equals slot key": _build(base_a, receipt=ida["assignment_key"], signer=ida["assignment_key"]),
        "slot key statement hotel not a string": _build(base_a, hotel="", sk_hotel=0),
        "assignment statement hotel not a string": _build(base_a, hotel="", st_hotel=0),
        "integer beyond int64": _build(base_a, binding_extra={"created_at": 1 << 63}),
        "nested too deep": _build(base_a, binding_extra={"software": {"a": {"b": {"c": {"d": "x"}}}}}),
        "non canonical": raw_a.replace(b'{"assignment_b64"', b'{ "assignment_b64"', 1),
    }
    o = json.loads(raw_a)
    o["extra"] = 1
    bad["extra field"] = vm.canonical(o)
    o = json.loads(raw_a)
    del o["schema"]
    bad["missing field"] = vm.canonical(o)
    o = json.loads(raw_a)
    o["assignment_signature_b64"] = asg["signature_hex"]
    bad["hex signature"] = vm.canonical(o)
    o = json.loads(raw_a)
    o["attestation"]["binding_sha256"] = "00" * 32
    bad["binding sha lie"] = vm.canonical(o)
    for name, raw in bad.items():
        refused.append({"name": name, "identity": "a", "proof_b64": gen._b64(raw)})
    return {
        "constants": {
            "schema": SLOT_PROOF_SCHEMA,
            "max_bytes": SLOT_PROOF_MAX, "max_depth": SLOT_PROOF_DEPTH,
            "slot_key_schema": SLOT_KEY_SCHEMA,
            "slot_key_purpose": SLOT_KEY_PURPOSE,
            "assignment_statement_schema": ASSIGNMENT_STATEMENT_SCHEMA,
            "assignment_statement_purpose": ASSIGNMENT_STATEMENT_PURPOSE,
            "receipt_test_keys": {name: gen.key_public(name).hex() for name in RECEIPT_KEYS},
        },
        "proofs": proofs,
        "refused": refused,
    }


def render(doc: dict) -> str:
    return json.dumps(doc, indent=1, sort_keys=True) + "\n"


def main(argv) -> int:
    doc = vectors()
    text = render(doc)
    if "--write" in argv:
        FIXTURE.parent.mkdir(parents=True, exist_ok=True)
        FIXTURE.write_text(text)
        return 0
    if "--check" in argv:
        if not FIXTURE.exists() or FIXTURE.read_text() != text:
            print("vm_slot_proof_v1.json differs from reference", file=sys.stderr)
            return 1
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
