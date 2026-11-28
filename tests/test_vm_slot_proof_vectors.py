import base64
import hashlib
import importlib.util
import json
import re
from pathlib import Path

import pytest

_REF_PATH = Path(__file__).resolve().parent.parent / "scripts" / "vm_slot_proof_ref.py"
_spec = importlib.util.spec_from_file_location("vm_slot_proof_ref", _REF_PATH)
ref = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ref)

FIXTURE = json.loads(ref.FIXTURE.read_text())
MAIN = json.loads(ref.gen.FIXTURE.read_text())


def test_fixture_matches_reference():
    assert ref.FIXTURE.read_text() == ref.render(ref.vectors())


def test_proofs_verify():
    for name, case in FIXTURE["proofs"].items():
        identity_raw = MAIN["identities"][case["identity"]]["identity_utf8"].encode()
        proof_raw = ref.gen._b64_exact(case["proof_b64"], "proof_b64")
        assert ref.verify_slot_proof(proof_raw, identity_raw) == case["expect"]
        assert hashlib.sha256(proof_raw).hexdigest() == case["proof_sha256"]


def test_proofs_rederive():
    for name, case in FIXTURE["proofs"].items():
        asg = MAIN["assignments"][case["assignment"]]
        identity_raw = MAIN["identities"][case["identity"]]["identity_utf8"].encode()
        proof_raw = ref.gen._b64_exact(case["proof_b64"], "proof_b64")
        rebuilt = ref.slot_proof_document(
            asg["assignment_utf8"].encode(),
            bytes.fromhex(asg["signature_hex"]),
            case["assignment_statement"],
            case["binding"],
            ref.gen._b64_exact(case["report_b64"], "report_b64"),
            case["slot_key_statement"],
        )
        assert rebuilt == proof_raw


@pytest.mark.parametrize("entry", FIXTURE["refused"], ids=[e["name"] for e in FIXTURE["refused"]])
def test_refused(entry):
    identity_raw = MAIN["identities"][entry["identity"]]["identity_utf8"].encode()
    proof_raw = ref.gen._b64_exact(entry["proof_b64"], "proof_b64")
    with pytest.raises(ValueError):
        ref.verify_slot_proof(proof_raw, identity_raw)


def test_refused_unique_and_count():
    names = [e["name"] for e in FIXTURE["refused"]]
    assert len(names) == len(set(names))
    assert len(names) >= 13


def test_constants():
    c = FIXTURE["constants"]
    assert c["schema"] == ref.SLOT_PROOF_SCHEMA
    assert c["max_bytes"] == ref.SLOT_PROOF_MAX
    assert c["max_depth"] == ref.SLOT_PROOF_DEPTH
    assert c["slot_key_schema"] == ref.SLOT_KEY_SCHEMA
    assert c["slot_key_purpose"] == ref.SLOT_KEY_PURPOSE
    assert c["assignment_statement_schema"] == ref.ASSIGNMENT_STATEMENT_SCHEMA
    assert c["assignment_statement_purpose"] == ref.ASSIGNMENT_STATEMENT_PURPOSE
    assert c["receipt_test_keys"] == {name: ref.gen.key_public(name).hex() for name in ref.RECEIPT_KEYS}


def test_schemas_and_purposes_distinct():
    c = FIXTURE["constants"]
    values = [c["schema"], c["slot_key_schema"], c["slot_key_purpose"], c["assignment_statement_schema"], c["assignment_statement_purpose"]]
    assert len(values) == len(set(values))


def test_no_ipv4():
    ipv4 = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")
    text = json.dumps(FIXTURE)
    assert not ipv4.search(text)


def test_a_proof_over_the_size_limit_is_refused():
    case = FIXTURE["proofs"]["a-one-key"]
    raw = base64.b64decode(case["proof_b64"])
    identity = MAIN["identities"][case["identity"]]["identity_utf8"].encode()
    assert len(raw) <= ref.SLOT_PROOF_MAX
    with pytest.raises(ValueError):
        ref.verify_slot_proof(raw + b" " * (ref.SLOT_PROOF_MAX - len(raw) + 1), identity)
