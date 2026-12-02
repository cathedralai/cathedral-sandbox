"""POST /room/vm-slot-key and POST /room/vm-assign (premade VMs piece 5, AB 1033): the receipts front's VM slot signer.

Real HTTP through the receipts front with synthetic SNP evidence. The bytes are held against the shared vectors
(tests/fixtures/vm_identity_v2.json, tests/fixtures/vm_slot_proof_v1.json) and every proof is checked with the
offline reference verifier (scripts/vm_slot_proof_ref.py). Slot keys come from a factory the test injects: a plain
Python spy around a real key, because cryptography's key takes no weak reference.
"""
from __future__ import annotations

import base64
import gc
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import threading
import time
import weakref
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from room_front_support import Front, Hold, finish, in_thread, rr
from test_room_kit_sealed_secrets import _fake_report

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / "room-kit"
_spec = importlib.util.spec_from_file_location("vm_slot_proof_ref_signer", ROOT / "scripts" / "vm_slot_proof_ref.py")
ref = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ref)
gen, vm = ref.gen, ref.vm
V = json.loads(gen.FIXTURE.read_text())
P = json.loads(ref.FIXTURE.read_text())

SLOT_KEY, ASSIGN = "/room/vm-slot-key", "/room/vm-assign"
SLOT = "slot-000000000001"
ASG_A = V["assignments"]["a-one-key"]
ID_A = V["identities"]["a"]["identity_utf8"].encode()
KEYS_A = ASG_A["authorized_keys_utf8"].encode()
ASG_B = V["assignments"]["b-three-keys"]
ID_B = V["identities"][ASG_B["identity"]]["identity_utf8"].encode()
BASH = shutil.which("bash")


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def key_line(name: str) -> str:
    return gen.ssh_ed25519_line(hashlib.sha256(name.encode()).digest())


def key_file(*names: str) -> bytes:
    return "".join(line + "\n" for line in sorted(key_line(n) for n in names)).encode()


class SpyKey:
    """The slot key as the signer sees it: records each message, can hold or fail a sign."""

    def __init__(self, inner: Ed25519PrivateKey, keys: "Keys"):
        self._inner, self._keys = inner, keys

    def public_key(self):
        return self._inner.public_key()

    def sign(self, message: bytes) -> bytes:
        self._keys.signed.append(message)
        if self._keys.hold is not None:
            self._keys.hold.entered.set()
            assert self._keys.hold.release.wait(10)
        if self._keys.fail:
            raise RuntimeError("the slot key failed to sign")
        return self._inner.sign(message)


class Keys:
    """The signer's key factory. Keys come from the vectors' public test labels, then fresh ones.
    The test keeps only weak references, so a live one means the signer still holds it."""

    def __init__(self, *labels: str):
        self.labels = list(labels)
        self.made: list[weakref.ref] = []
        self.signed: list[bytes] = []
        self.hold: Hold | None = None
        self.fail = False

    def __call__(self) -> SpyKey:
        label = self.labels.pop(0) if self.labels else None
        inner = Ed25519PrivateKey.from_private_bytes(gen.key_seed(label)) if label else Ed25519PrivateKey.generate()
        spy = SpyKey(inner, self)
        self.made.append(weakref.ref(spy))
        return spy


def _policy_report(policy: int):
    def report(report_data: bytes) -> bytes:
        out = bytearray(_fake_report(report_data))
        out[0x08:0x10] = policy.to_bytes(8, "little")
        return bytes(out)
    return report


def sealed_ledger(tmp_path, monkeypatch, name: str = "sealed", hotel: str = "room-a", report=_fake_report, **kw):
    monkeypatch.setattr(rr, "tsm_provider", lambda: "sev_guest")
    monkeypatch.setattr(rr, "snp_report", report)
    return rr.Ledger(hotel, str(tmp_path / name), **kw)


@pytest.fixture
def front(tmp_path, monkeypatch):
    f = Front(tmp_path / "initial", monkeypatch)
    f.ledger.close()
    f.ledger = sealed_ledger(tmp_path, monkeypatch)
    f.server.ledger = f.ledger
    yield f
    f.close()


def turn_on(front, *labels: str) -> Keys:
    keys = Keys(*labels)
    front.ledger.vm_signer = rr.VmSigner(front.ledger, new_key=keys)
    assert front.ledger.vm_signer.refused is None, front.ledger.vm_signer.refused.document()
    return keys


def slot_key(front, slot: str = SLOT, **kw):
    return front.call("POST", SLOT_KEY, {"slot_id": slot}, **kw)


def assign_body(slot: str = SLOT, identity: bytes = ID_A, assignment_id: str = ASG_A["assignment_id"],
                keys: bytes = KEYS_A) -> dict:
    return {"slot_id": slot, "identity_b64": b64(identity), "assignment_id": assignment_id,
            "authorized_keys_b64": b64(keys)}


def assign(front, **kw):
    return front.call("POST", ASSIGN, assign_body(**kw))


def ok(answer) -> bytes:
    status, _headers, out = answer
    assert status == 200, out
    return out


def code(answer) -> tuple[int, str]:
    status, _headers, out = answer
    error = json.loads(out)["error"]
    return status, error["code"] if isinstance(error, dict) else error


def proof_of(answer) -> bytes:
    doc = json.loads(ok(answer))
    assert set(doc) == {"proof_b64", "proof_sha256"}
    proof = base64.b64decode(doc["proof_b64"], validate=True)
    assert hashlib.sha256(proof).hexdigest() == doc["proof_sha256"]
    return proof


def receipt_public(ledger) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(ledger.binding["receipt_key_ed25519_b64"]))


# ---------------------------------------------------------------- the two routes

def test_slot_key_answers_a_key_and_a_statement_the_receipt_key_signed(front):
    keys = turn_on(front, "assignment-a")
    doc = json.loads(ok(slot_key(front)))
    assert set(doc) == {"public_key", "slot_key_statement"}
    assert doc["public_key"] == V["test_keys"]["assignment-a"]["public_key_hex"]
    statement = doc["slot_key_statement"]
    assert set(statement) == ref.SLOT_KEY_FIELDS | {"signature_b64"}
    fields = {k: v for k, v in statement.items() if k != "signature_b64"}
    assert fields == ref.slot_key_statement("room-a", front.ledger.binding_sha256, SLOT, doc["public_key"])
    receipt_public(front.ledger).verify(base64.b64decode(statement["signature_b64"]), vm.canonical(fields))
    assert len(keys.made) == 1 and keys.signed == []


def test_a_repeated_slot_key_gets_the_same_bytes_and_makes_no_key(front):
    keys = turn_on(front, "assignment-a")
    first = ok(slot_key(front))
    assert ok(slot_key(front)) == first
    assert len(keys.made) == 1


def test_one_assignment_one_signature_and_identical_replays(front):
    keys = turn_on(front, "assignment-a")
    key_answer = ok(slot_key(front))
    first = ok(assign(front))
    for _ in range(3):
        assert ok(assign(front)) == first
    for _ in range(2):
        assert ok(slot_key(front)) == key_answer
    # The slot key signed exactly once: the domain and the assignment the guest checks.
    assert keys.signed == [bytes.fromhex(ASG_A["signed_message_hex"])]
    proof = proof_of(assign(front))
    doc = json.loads(proof)
    assert base64.b64decode(doc["assignment_b64"]) == ASG_A["assignment_utf8"].encode()
    assert base64.b64decode(doc["assignment_signature_b64"]).hex() == ASG_A["signature_hex"]
    assert doc["slot_key_statement"] == json.loads(key_answer)["slot_key_statement"]


def test_the_proof_verifies_offline(front):
    turn_on(front, "assignment-a")
    ok(slot_key(front))
    proof = proof_of(assign(front))
    expect = ref.verify_slot_proof(proof, ID_A)
    assert expect == {"slot_id": SLOT, "hotel": "room-a", "binding_sha256": front.ledger.binding_sha256,
                      "assignment_sha256": ASG_A["assignment_sha256"], "authorized_keys_b64": b64(KEYS_A)}
    assert json.loads(proof)["attestation"] == front.ledger.attestation()


def test_other_inputs_after_the_assign_get_409_and_no_signature(front):
    keys = turn_on(front, "assignment-a")
    ok(slot_key(front))
    ok(assign(front))
    for change in ({"assignment_id": "ff" * 16}, {"keys": key_file("customer-2")}, {"identity": ID_B}):
        assert code(assign(front, **change)) == (409, "already_assigned"), change
    assert code(assign(front, slot="slot-000000000002")) == (404, "slot_unknown")
    assert len(keys.signed) == 1


def test_an_unknown_slot_is_404_and_makes_no_key(front):
    keys = turn_on(front)
    assert code(assign(front)) == (404, "slot_unknown")
    assert keys.made == []


def test_a_restart_has_no_slots_and_an_old_proof_still_verifies(front, tmp_path, monkeypatch):
    turn_on(front, "assignment-a")
    ok(slot_key(front))
    old_proof = proof_of(assign(front))
    old_binding = front.ledger.binding_sha256
    front.ledger.close()
    front.ledger = sealed_ledger(tmp_path, monkeypatch, name="sealed-2")
    front.server.ledger = front.ledger
    turn_on(front, "assignment-a")
    assert code(assign(front)) == (404, "slot_unknown")
    statement = json.loads(ok(slot_key(front)))["slot_key_statement"]
    assert statement["binding_sha256"] == front.ledger.binding_sha256 != old_binding
    assert ref.verify_slot_proof(old_proof, ID_A)["binding_sha256"] == old_binding


# ---------------------------------------------------------------- off, level 1, and the self-check

def test_setting_off_both_routes_answer_403_and_nothing_signs(front):
    assert front.ledger.vm_signer is None
    assert code(slot_key(front)) == (403, "vm_signer_disabled")
    assert code(assign(front)) == (403, "vm_signer_disabled")


@pytest.mark.parametrize("value,on", [(None, False), ("0", False), ("yes", False), ("true", False), ("1", True)])
def test_the_setting_is_on_only_at_1(value, on, monkeypatch):
    if value is None:
        monkeypatch.delenv("ROOM_VM_SIGNER", raising=False)
    else:
        monkeypatch.setenv("ROOM_VM_SIGNER", value)
    assert rr.vm_signer_wanted() is on


def test_level_1_never_signs(tmp_path, monkeypatch):
    f = Front(tmp_path, monkeypatch)
    try:
        assert not f.ledger.sealed
        assert code(slot_key(f)) == (403, "vm_signer_disabled")
        keys = Keys()
        signer = rr.VmSigner(f.ledger, new_key=keys)
        assert signer.refused.reason == "not_sealed" and keys.made == []
    finally:
        f.close()


def _refused(front, keys: Keys, reason: str) -> None:
    signer = front.ledger.vm_signer
    assert signer.refused is not None and signer.refused.reason == reason
    for answer in (slot_key(front), assign(front)):
        status, _headers, out = answer
        assert status == 403
        assert json.loads(out)["error"]["code"] == "vm_signer_refused"
        assert json.loads(out)["error"]["reason"] == reason
    assert keys.made == [] and keys.signed == []
    # The hotel still serves.
    assert front.call("GET", "/room/attestation")[0] == 200


@pytest.mark.parametrize("policy,reason", [(0x30000 | (1 << 19), "debug_policy"),
                                           (0x30000 | (1 << 18), "migration_agent")])
def test_the_self_check_refuses_a_debug_or_migration_policy(policy, reason, front, tmp_path, monkeypatch):
    front.ledger.close()
    front.ledger = sealed_ledger(tmp_path, monkeypatch, name="bad-policy", report=_policy_report(policy))
    front.server.ledger = front.ledger
    keys = Keys()
    front.ledger.vm_signer = rr.VmSigner(front.ledger, new_key=keys)
    _refused(front, keys, reason)


def test_the_self_check_refuses_a_debug_build(front):
    front.ledger.binding["kernel_cmdline"] = "rdinit=/init cathedral.debug=1"
    keys = Keys()
    front.ledger.vm_signer = rr.VmSigner(front.ledger, new_key=keys)
    _refused(front, keys, "debug_build")


def test_a_clean_launch_passes_the_self_check(front):
    front.ledger.binding["kernel_cmdline"] = "rdinit=/init cathedral.debug=0"
    assert rr.VmSigner(front.ledger, new_key=Keys()).refused is None


def test_the_self_check_is_the_verifiers_rule(front, monkeypatch):
    rule = rr._kit_module("verify_receipts")
    monkeypatch.setattr(rule, "sealed_policy_problem", lambda policy, cmdline: "refused by the shared rule")
    keys = Keys()
    front.ledger.vm_signer = rr.VmSigner(front.ledger, new_key=keys)
    assert front.ledger.vm_signer.refused.message == "refused by the shared rule"
    _refused(front, keys, "launch_policy")


def test_a_miner_hotel_is_refused_by_name(tmp_path, monkeypatch):
    control = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    ledger = sealed_ledger(tmp_path, monkeypatch, name="miner", miner=rr.MinerHotel("room-a", [control]))
    try:
        keys = Keys()
        signer = rr.VmSigner(ledger, new_key=keys)
        assert signer.refused.reason == "miner_hotel" and signer.refused.status == 403
        assert keys.made == []
    finally:
        ledger.close()


def test_a_dedicated_hotel_is_refused_by_name(front, tmp_path, monkeypatch):
    monkeypatch.setenv("CATHEDRAL_HOTEL_TENANCY", "dedicated")
    monkeypatch.setenv("CATHEDRAL_OWNER_GATE", "open")
    front.ledger.close()
    front.ledger = sealed_ledger(tmp_path, monkeypatch, name="dedicated")
    front.server.ledger = front.ledger
    assert front.ledger.binding["tenancy"] == "dedicated"
    keys = Keys()
    front.ledger.vm_signer = rr.VmSigner(front.ledger, new_key=keys)
    _refused(front, keys, "tenancy")


def test_a_binding_outside_the_proof_grammar_is_refused(front, tmp_path, monkeypatch):
    # A hotel name the proof's printable ASCII cannot carry: every proof would fail the verifier.
    front.ledger.close()
    front.ledger = sealed_ledger(tmp_path, monkeypatch, name="utf8", hotel="hötel")
    front.server.ledger = front.ledger
    keys = Keys()
    front.ledger.vm_signer = rr.VmSigner(front.ledger, new_key=keys)
    _refused(front, keys, "binding_shape")


@pytest.mark.parametrize("extra", [{"list": ["a"]}, {"big": 1 << 63}, {"bool": True},
                                   {"software": {"a": {"b": {"c": {"d": "x"}}}}}])
def test_each_grammar_rule_is_checked_on_the_binding(extra, front):
    front.ledger.binding.update(extra)
    assert rr.VmSigner(front.ledger, new_key=Keys()).refused.reason == "binding_shape"


def test_the_signer_refuses_when_its_kit_modules_are_missing(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    shutil.copy(KIT / "room_receipts.py", bin_dir / "room_receipts.py")
    for name in ("verify_receipts", "vm_measure", "vm_mailbox"):
        monkeypatch.setitem(sys.modules, name, sys.modules.get(name))
        del sys.modules[name]
    flat = _load_front(bin_dir / "room_receipts.py")
    monkeypatch.setattr(flat, "tsm_provider", lambda: "sev_guest")
    monkeypatch.setattr(flat, "snp_report", _fake_report)
    ledger = flat.Ledger("room-a", str(tmp_path / "store"))
    try:
        assert flat.VmSigner(ledger, new_key=Keys()).refused.reason == "kit_modules_missing"
    finally:
        ledger.close()


# ---------------------------------------------------------------- what an assign refuses, and the slot stays open

def test_a_v1_identity_is_refused_and_the_slot_stays_open(front):
    turn_on(front, "assignment-a")
    ok(slot_key(front))
    v1 = next(c for c in V["refused"]["identities"] if c["name"] == "a v1 document")
    assert code(assign(front, identity=v1["identity_utf8"].encode())) == (400, "vm_assign_identity_invalid")
    ref.verify_slot_proof(proof_of(assign(front)), ID_A)


def test_every_refused_identity_vector_is_400_and_the_slot_stays_open(front):
    keys = turn_on(front, "assignment-a")
    ok(slot_key(front))
    cases = V["refused"]["identities"]
    assert len(cases) == 17
    for case in cases:
        status, error = code(assign(front, identity=case["identity_utf8"].encode()))
        assert (status, error) == (400, "vm_assign_identity_invalid"), case["name"]
    assert keys.signed == []
    ok(assign(front))


def test_an_identity_naming_another_slots_key_is_refused(front):
    keys = turn_on(front, "assignment-a")
    ok(slot_key(front))
    assert code(assign(front, identity=ID_B, assignment_id=ASG_B["assignment_id"],
                       keys=ASG_B["authorized_keys_utf8"].encode())) == (400, "vm_assign_identity_other_slot")
    assert keys.signed == []
    ok(assign(front))


KEY_FILE_REFUSALS = ("the assignment key as an authorized key", "keys not sorted", "a key twice",
                     "a key with a comment", "a key with an option", "no final newline", "CRLF line end",
                     "a blank line", "unknown key type")


def test_every_key_file_the_guest_refuses_is_refused_before_the_slot_key_signs(front):
    keys = turn_on(front, "assignment-a")
    ok(slot_key(front))
    for name in KEY_FILE_REFUSALS:
        case = next(c for c in V["refused"]["assignments"] if c["name"] == name)
        file = base64.b64decode(json.loads(case["assignment_utf8"])["authorized_keys_b64"])
        assert code(assign(front, keys=file)) == (400, "vm_assign_keys_invalid"), name
    # No keys at all is an empty base64 string: the framing refuses it.
    assert code(assign(front, keys=b"")) == (400, "vm_assign_request_invalid")
    assert keys.signed == []
    ok(assign(front))


@pytest.mark.parametrize("assignment_id", ["00112233445566778899AABBCCDDEEFF", "00" * 15, "00" * 17, "zz" * 16])
def test_an_assignment_id_not_32_lower_hex_is_refused(assignment_id, front):
    turn_on(front, "assignment-a")
    ok(slot_key(front))
    assert code(assign(front, assignment_id=assignment_id)) == (400, "vm_assign_request_invalid")


def _raw(front, path: str, body: bytes):
    return front.call("POST", path, body)


def test_request_framing_is_strict_and_the_slot_stays_open(front):
    keys = turn_on(front, "assignment-a")
    good = assign_body()
    for bad in ({k: v for k, v in good.items() if k != "assignment_id"}, {**good, "extra": "x"},
                {**good, "identity_b64": good["identity_b64"].rstrip("=")},
                {**good, "authorized_keys_b64": good["authorized_keys_b64"] + "\n"},
                {**good, "slot_id": 1}, [good]):
        ok(slot_key(front))
        assert code(_raw(front, ASSIGN, json.dumps(bad).encode())) == (400, "vm_assign_request_invalid"), bad
    duplicate = json.dumps(good)[:-1] + ', "slot_id": "slot-000000000002"}'
    assert code(_raw(front, ASSIGN, duplicate.encode())) == (400, "vm_assign_request_invalid")
    for bad in (b"", b"{}", b'{"slot_id":"slot-00000000000A"}', b'{"slot_id":"slot-0000000000001"}',
                b'{"slot_id":"slot-000000000001","x":1}', b'{"slot_id":"slot-000000000001","slot_id":"slot-000000000002"}',
                b'{"slot_id":["slot-000000000001"]}', b"not json"):
        assert code(_raw(front, SLOT_KEY, bad)) == (400, "vm_slot_key_request_invalid"), bad
    assert len(keys.made) == 1 and keys.signed == []
    ok(assign(front))


def test_the_largest_key_file_fits_the_proof_and_the_mailbox(front):
    turn_on(front, "assignment-a")
    ok(slot_key(front))
    names = [f"customer-{i}" for i in range(200)]
    while len(key_file(*names)) > vm.DOC_MAX // 2:  # 8192, vm_mailbox.AUTHORIZED_KEYS_MAX
        names.pop()
    big = key_file(*names)
    assert 8192 - 81 < len(big) <= 8192
    proof = proof_of(assign(front, keys=big))
    assert len(proof) <= rr.VM_SLOT_PROOF_MAX
    ref.verify_slot_proof(proof, ID_A)
    # What the broker writes to the guest's mailbox from it (kind 4) is under that record's bound too.
    mailbox = rr._kit_module("vm_mailbox")
    doc = json.loads(proof)
    body = vm.canonical({"assignment_b64": doc["assignment_b64"], "schema": mailbox.ASSIGN_SCHEMA,
                         "signature_b64": doc["assignment_signature_b64"]})
    assignment, _signature, parsed = mailbox.parse_assign_body(body)
    assert parsed["authorized_keys"] == big


def test_the_request_bound_holds_the_largest_identity_and_key_file():
    largest = json.dumps({"slot_id": SLOT, "identity_b64": "A" * (4 * -(-vm.DOC_MAX // 3)),
                          "assignment_id": "0" * 32, "authorized_keys_b64": "A" * (4 * -(-8192 // 3))})
    assert len(largest) < rr.VM_SIGNER_MAX_BYTES[ASSIGN]


def test_a_proof_over_the_bound_is_refused_before_anything_signs(front, monkeypatch):
    keys = turn_on(front, "assignment-a")
    ok(slot_key(front))
    monkeypatch.setattr(rr, "VM_SLOT_PROOF_MAX", 1000)
    assert code(assign(front)) == (400, "vm_assign_too_large")
    assert keys.signed == []
    monkeypatch.undo()
    ok(assign(front))


# ---------------------------------------------------------------- the key: memory only, dropped after its one sign

def test_the_slot_drops_its_key_after_the_assign(front):
    keys = turn_on(front, "assignment-a")
    key_answer = ok(slot_key(front))
    gc.collect()
    assert keys.made[0]() is not None  # the signer holds it until the assign
    ok(assign(front))
    slot = front.ledger.vm_signer.slots[SLOT]
    assert slot.key is None and slot.state == "assigned"
    gc.collect()
    # No Python reference to the key remains. That is all this shows: CPython does not zero memory.
    assert keys.made[0]() is None
    assert ok(slot_key(front)) == key_answer


def _files(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def test_the_key_is_never_written(front, tmp_path):
    before = set(_files(tmp_path))
    turn_on(front, "assignment-a")
    ok(slot_key(front))
    ok(assign(front))
    after = _files(tmp_path)
    assert set(after) == before
    seed = gen.key_seed("assignment-a")
    for forms in (seed, seed.hex().encode(), b64(seed).encode()):
        assert not any(forms in data for data in after.values())
    text = (KIT / "room_receipts.py").read_text()
    source = text[text.index("class VmSlot:"):text.index("class Ledger:")]  # VmSlot and VmSigner
    assert "class VmSigner:" in source
    assert "private_bytes" not in source and "from_private_bytes" not in source


def test_repr_names_no_key(front):
    turn_on(front, "assignment-a")
    ok(slot_key(front))
    text = repr(front.ledger.vm_signer)
    assert text == "VmSigner(slots=1, open=1, refused=None)"
    assert V["test_keys"]["assignment-a"]["public_key_hex"] not in text


# ---------------------------------------------------------------- the bytes are the vectors'

@pytest.mark.parametrize("name", sorted(P["proofs"]))
def test_the_builders_give_the_vector_proof_byte_for_byte(name):
    case = P["proofs"][name]
    asg = V["assignments"][case["assignment"]]
    identity = V["identities"][case["identity"]]
    receipt = next(label for label, public in P["constants"]["receipt_test_keys"].items()
                   if b64(bytes.fromhex(public)) == case["binding"]["receipt_key_ed25519_b64"])
    mailbox = rr._kit_module("vm_mailbox")
    assignment = mailbox.assignment_document(identity["identity_utf8"].encode(), asg["assignment_id"],
                                             asg["authorized_keys_utf8"].encode())
    assert assignment == asg["assignment_utf8"].encode()
    signature = gen.key_sign(identity["assignment_key"], mailbox.assignment_message(assignment))
    assert signature.hex() == asg["signature_hex"]
    sk = rr.vm_slot_key_statement(case["hotel"], case["binding_sha256"], case["slot_id"],
                                  identity["assignment_public_key"])
    st = rr.vm_assignment_statement(case["hotel"], case["binding_sha256"], case["slot_id"],
                                    asg["assignment_sha256"], identity["identity_sha256"])
    signed = [{**s, "signature_b64": b64(gen.key_sign(receipt, vm.canonical(s)))} for s in (sk, st)]
    assert signed == [case["slot_key_statement"], case["assignment_statement"]]
    attestation = {k: case[k] for k in ("binding", "binding_sha256", "report_b64")}
    proof = rr.vm_slot_proof_bytes(vm, assignment, signature, signed[1], attestation, signed[0])
    assert proof == base64.b64decode(case["proof_b64"])
    assert hashlib.sha256(proof).hexdigest() == case["proof_sha256"]


def test_the_front_names_the_vector_constants():
    c = P["constants"]
    assert (rr.VM_SLOT_PROOF_SCHEMA, rr.VM_SLOT_PROOF_MAX, rr.VM_SLOT_PROOF_DEPTH) == (c["schema"], c["max_bytes"], c["max_depth"])
    assert (rr.VM_SLOT_KEY_SCHEMA, rr.VM_SLOT_KEY_PURPOSE) == (c["slot_key_schema"], c["slot_key_purpose"])
    assert (rr.VM_ASSIGNMENT_STATEMENT_SCHEMA, rr.VM_ASSIGNMENT_STATEMENT_PURPOSE) == (
        c["assignment_statement_schema"], c["assignment_statement_purpose"])
    assert rr.VM_SLOT_ID_RE.pattern == ref.SLOT_ID.pattern


# ---------------------------------------------------------------- races: the slot key signs once

def _hold_the_sign(keys: Keys) -> Hold:
    keys.hold = Hold()
    return keys.hold


def test_race_other_inputs_one_wins_one_409(front):
    keys = turn_on(front, "assignment-a")
    ok(slot_key(front))
    hold = _hold_the_sign(keys)
    t1, box1 = in_thread(assign, front)
    hold.wait_entered()
    t2, box2 = in_thread(assign, front, keys=key_file("customer-2"))
    time.sleep(0.2)
    hold.release.set()
    assert ok(finish(t1, box1))
    assert code(finish(t2, box2)) == (409, "already_assigned")
    assert len(keys.signed) == 1


def test_race_same_inputs_both_get_the_same_bytes(front):
    keys = turn_on(front, "assignment-a")
    ok(slot_key(front))
    hold = _hold_the_sign(keys)
    t1, box1 = in_thread(assign, front)
    hold.wait_entered()
    t2, box2 = in_thread(assign, front)
    time.sleep(0.2)
    hold.release.set()
    assert ok(finish(t1, box1)) == ok(finish(t2, box2))
    assert len(keys.signed) == 1


def test_race_many_exactly_one_200(front):
    keys = turn_on(front, "assignment-a")
    ok(slot_key(front))
    start = threading.Barrier(16)

    def one(i: int):
        start.wait(10)
        return assign(front, keys=key_file(f"customer-{i}"))

    runs = [in_thread(one, i) for i in range(16)]
    statuses = sorted(finish(t, box)[0] for t, box in runs)
    assert statuses == [200] + [409] * 15
    assert len(keys.signed) == 1


def test_race_a_slot_key_replay_during_the_assign_is_unchanged(front):
    keys = turn_on(front, "assignment-a")
    key_answer = ok(slot_key(front))
    hold = _hold_the_sign(keys)
    t1, box1 = in_thread(assign, front)
    hold.wait_entered()
    t2, box2 = in_thread(slot_key, front)
    time.sleep(0.2)
    hold.release.set()
    ok(finish(t1, box1))
    assert ok(finish(t2, box2)) == key_answer


# ---------------------------------------------------------------- caps, auth, limits, method, sign failures

def test_the_open_and_total_caps_answer_503(front, monkeypatch):
    monkeypatch.setattr(rr, "VM_SLOTS_OPEN_MAX", 2)
    monkeypatch.setattr(rr, "VM_SLOTS_MAX", 3)
    keys = turn_on(front, "assignment-a")
    first = ok(slot_key(front, "slot-000000000001"))
    ok(slot_key(front, "slot-000000000002"))
    assert code(slot_key(front, "slot-000000000003")) == (503, "vm_slot_table_full")
    assert ok(slot_key(front, "slot-000000000001")) == first  # existing slots still answer
    ok(assign(front))  # one slot leaves the open count
    ok(slot_key(front, "slot-000000000003"))
    assert code(slot_key(front, "slot-000000000004")) == (503, "vm_slot_table_full")  # the total cap
    assert len(keys.made) == 3


def test_an_unauthenticated_call_makes_no_key(front):
    keys = turn_on(front, "assignment-a")
    for headers in ({}, {"Authorization": "Bearer wrong"}, {"Authorization": "Basic " + "k" * 32}):
        assert code(front.call("POST", SLOT_KEY, {"slot_id": SLOT}, headers, auth=False)) == (401, "unauthorized")
        assert code(front.call("POST", ASSIGN, assign_body(), headers, auth=False)) == (401, "unauthorized")
    assert keys.made == [] and front.ledger.vm_signer.slots == {}


def test_lengths_are_checked_before_the_body_is_read(front):
    keys = turn_on(front)
    assert code(front.call("POST", SLOT_KEY, b'{"slot_id":"slot-000000000001"}',
                           {"Transfer-Encoding": "chunked"})) == (411, "length_required")
    assert code(front.call("POST", SLOT_KEY, b"x" * 1025)) == (413, "vm_signer_request_too_large")
    assert code(front.call("POST", ASSIGN, b"x" * 40961)) == (413, "vm_signer_request_too_large")
    assert keys.made == []


def test_get_is_405(front):
    turn_on(front)
    for path in (SLOT_KEY, ASSIGN):
        status, headers, _out = front.call("GET", path)
        assert status == 405 and headers.get("Allow") == "POST"


class _FailingStatementKey:
    """The receipt key, failing only on the assignment statement."""

    def __init__(self, key):
        self.key = key

    def sign(self, message: bytes) -> bytes:
        if json.loads(message).get("schema") == rr.VM_ASSIGNMENT_STATEMENT_SCHEMA:
            raise RuntimeError("the receipt key failed to sign")
        return self.key.sign(message)

    def public_key(self):
        return self.key.public_key()


def test_a_receipt_key_failure_leaves_the_slot_open(front):
    keys = turn_on(front, "assignment-a")
    ok(slot_key(front))
    real = front.ledger.key
    front.ledger.key = _FailingStatementKey(real)
    try:
        assert code(assign(front)) == (500, "vm_sign_failed")
    finally:
        front.ledger.key = real
    assert keys.signed == [] and front.ledger.vm_signer.slots[SLOT].state == "open"
    ref.verify_slot_proof(proof_of(assign(front)), ID_A)


def test_a_slot_key_failure_spends_the_slot(front):
    keys = turn_on(front, "assignment-a")
    key_answer = ok(slot_key(front))
    keys.fail = True
    assert code(assign(front)) == (500, "vm_sign_failed")
    keys.fail = False
    assert code(assign(front)) == (409, "already_assigned")
    slot = front.ledger.vm_signer.slots[SLOT]
    assert slot.state == "spent" and slot.key is None and front.ledger.vm_signer.open == 0
    gc.collect()
    assert keys.made[0]() is None
    assert ok(slot_key(front)) == key_answer
    assert len(keys.signed) == 1


# ---------------------------------------------------------------- the setting: kit files and the measured room.env

def _load_front(path: Path):
    spec = importlib.util.spec_from_file_location(f"room_receipts_at_{abs(hash(str(path)))}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _fresh_kit_modules(monkeypatch) -> None:
    monkeypatch.setattr(sys, "path", list(sys.path))  # vm_mailbox puts its own directory on sys.path
    for name in ("verify_receipts", "vm_measure", "vm_mailbox"):
        monkeypatch.setitem(sys.modules, name, sys.modules.get(name))
        del sys.modules[name]


def test_the_signer_loads_its_modules_from_the_flat_bin_layout(tmp_path, monkeypatch):
    # install.sh puts the front and the three modules side by side in $ROOM_OPT/bin.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for source in ("room_receipts.py", "verify_receipts.py", "vm/vm_measure.py", "vm/vm_mailbox.py"):
        shutil.copy(KIT / source, bin_dir / Path(source).name)
    _fresh_kit_modules(monkeypatch)
    flat = _load_front(bin_dir / "room_receipts.py")
    monkeypatch.setattr(flat, "tsm_provider", lambda: "sev_guest")
    monkeypatch.setattr(flat, "snp_report", _fake_report)
    ledger = flat.Ledger("room-a", str(tmp_path / "store"))
    try:
        signer = flat.VmSigner(ledger, new_key=Keys())
        assert signer.refused is None
        for module in (signer.vm, signer.mailbox):
            assert Path(module.__file__).parent == bin_dir
        assert signer.mailbox.vm_measure is signer.vm
    finally:
        ledger.close()


def test_the_signer_loads_its_modules_from_the_kit_layout(front, monkeypatch):
    _fresh_kit_modules(monkeypatch)
    signer = rr.VmSigner(front.ledger, new_key=Keys())
    assert signer.refused is None
    assert Path(signer.vm.__file__) == KIT / "vm" / "vm_measure.py"
    assert Path(signer.mailbox.__file__) == KIT / "vm" / "vm_mailbox.py"
    assert signer.mailbox.vm_measure is signer.vm


BUILD = (KIT / "sealed" / "build-guest.sh").read_text()
INSTALL = (KIT / "install.sh").read_text()


def _between(text: str, start: str, end: str) -> str:
    i = text.index(start)
    return text[i:text.index(end, i) + len(end)]


def _bash(script: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run([BASH, "-c", "set -euo pipefail\n" + script], capture_output=True, text=True, timeout=30,
                          env={"PATH": "/usr/bin:/bin", **env})


@pytest.mark.skipif(BASH is None, reason="needs bash")
def test_build_guest_takes_0_or_1_on_a_shared_non_miner_hotel_only():
    check = _between(BUILD, "VM_SIGNER=${SEALED_ROOM_VM_SIGNER:-0}", "needs a shared, non-miner hotel\" >&2; exit 1\nfi")
    script = check + '\nprintf %s "$VM_SIGNER"'
    shared = {"TENANCY": "shared", "MINER": "0"}
    assert _bash(script, shared).stdout == "0"
    assert _bash(script, {**shared, "SEALED_ROOM_VM_SIGNER": "0"}).stdout == "0"
    assert _bash(script, {**shared, "SEALED_ROOM_VM_SIGNER": ""}).stdout == "0"  # as every flag here: empty is off
    assert _bash(script, {**shared, "SEALED_ROOM_VM_SIGNER": "1"}).stdout == "1"
    for bad in ({**shared, "SEALED_ROOM_VM_SIGNER": "yes"}, {**shared, "SEALED_ROOM_VM_SIGNER": "2"},
                {"TENANCY": "dedicated", "MINER": "0", "SEALED_ROOM_VM_SIGNER": "1"},
                {"TENANCY": "shared", "MINER": "1", "SEALED_ROOM_VM_SIGNER": "1"}):
        assert _bash(script, bad).returncode != 0, bad
    # Off, the other kinds of hotel build as before.
    assert _bash(script, {"TENANCY": "dedicated", "MINER": "1"}).returncode == 0


@pytest.mark.skipif(BASH is None, reason="needs bash")
def test_the_measured_room_env_is_byte_identical_with_the_signer_off(tmp_path):
    heredoc = _between(BUILD, 'cat > "$R/opt/room-kit/room.env" <<EOF', "\nEOF\n")
    assert "VM_SIGNER" not in heredoc
    writes = [line for line in BUILD.splitlines() if 'echo "ROOM_VM_SIGNER=1"' in line]
    assert len(writes) == 1 and "room.env" in writes[0]  # the one guarded append
    # The build steps that write the guest config, in order, as test_ab432_hotel_name_off_the_measurement runs them.
    top = BUILD[BUILD.index('log() { echo "[sealed-build] $*"; }'):BUILD.index("B=$SEALED_DIR/build")]
    config = BUILD[BUILD.index("ln -sfn usr/lib/systemd"):BUILD.index('cat > "$R/etc/modules-load.d/sealed.conf"')]
    guard = BUILD[BUILD.index("DEBUG=0; [ -n"):BUILD.index('cat > "$R/etc/systemd/system/sealed-guard.service"')]
    env = BUILD[BUILD.index('cat > "$R/opt/room-kit/room.env" <<EOF'):BUILD.index("# Units: no logins")]
    script = top + f'source "{KIT / "sealed" / "guest-constants.sh"}"\n' + config + guard + env

    def room_env(name: str, **overrides: str) -> bytes:
        root = tmp_path / name
        for d in ("opt/room-kit", "etc/systemd/network"):
            (root / d).mkdir(parents=True)
        proc = _bash(script, {"R": str(root), "SEALED_NAME": "hotel-a", "SEALED_ROOM_MAX_SLOTS": "1000",
                              "SEALED_ROOM_NETS": "10.214.0.0/22", "SEALED_DEBUG_SSH_PUBKEY": "", "LC_ALL": "C",
                              **overrides})
        assert proc.returncode == 0, proc.stderr
        return (root / "opt" / "room-kit" / "room.env").read_bytes()

    unset = room_env("unset")
    assert b"VM_SIGNER" not in unset
    assert room_env("off", SEALED_ROOM_VM_SIGNER="0") == unset
    assert room_env("on", SEALED_ROOM_VM_SIGNER="1") == unset + b"ROOM_VM_SIGNER=1\n"


@pytest.mark.skipif(BASH is None, reason="needs bash")
def test_install_adds_the_unit_line_and_the_modules_only_when_on(tmp_path):
    unit_block = _between(INSTALL, 'if [ "${ROOM_VM_SIGNER:-0}" = 1 ]; then\n# Premade VM slot signer', "EOF\nfi")
    bin_block = _between(INSTALL, 'if [ "${ROOM_VM_SIGNER:-0}" = 1 ]; then\n  # Premade VM slot signer', "\nfi")
    for value in (None, "0", "yes", "1"):
        root = tmp_path / str(value)
        (root / "units").mkdir(parents=True)
        (root / "bin").mkdir()
        unit = root / "units" / "room-a-receipts.service"
        unit.write_text("[Service]\n")
        env = {"UNIT_DIR": str(root / "units"), "ROOM_ID": "room-a", "KIT": str(KIT), "ROOM_OPT": str(root)}
        if value is not None:
            env["ROOM_VM_SIGNER"] = value
        proc = _bash(unit_block + "\n" + bin_block, env)
        assert proc.returncode == 0, proc.stderr
        installed = sorted(p.name for p in (root / "bin").iterdir())
        if value == "1":
            assert unit.read_text() == "[Service]\nEnvironment=ROOM_VM_SIGNER=1\n"
            assert installed == ["verify_receipts.py", "vm_mailbox.py", "vm_measure.py"]
        else:
            assert unit.read_text() == "[Service]\n", value
            assert installed == [], value
    # Not in ROOM_KEYS: the runtime room.env every hotel writes stays as it is.
    assert "ROOM_VM_SIGNER" not in _between(INSTALL, 'ROOM_KEYS="', '"\n')
