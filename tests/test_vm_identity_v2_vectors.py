"""The premade sealed VM vectors (AB 1033): identity v2, the signed assignment and its ack.

- tests/fixtures/vm_identity_v2.json is what scripts/make_vm_identity_v2_vectors.py makes, byte
  for byte;
- each digest and REPORT_DATA is recomputed here with hashlib alone, from the layout in words;
- every refused vector is refused, and where its signature checks a rule other than the
  signature refuses it;
- nothing at runtime uses v2 yet: the v1 functions of vm_measure.py and vm_mailbox.py still accept
  only what they accepted before, and the v1 vectors still parse.

The Go side (room-kit/custom-guest/internal/vmassign) reads the same fixture.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "make_vm_identity_v2_vectors.py"
FIXTURE = ROOT / "tests" / "fixtures" / "vm_identity_v2.json"
KIT = ROOT / "room-kit" / "vm"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gen = _load("make_vm_identity_v2_vectors", SCRIPT)
vm = gen.vm
mailbox = _load("vm_mailbox_for_v2_vectors", KIT / "vm_mailbox.py")
VEC = json.loads(FIXTURE.read_text())
V1 = json.loads((ROOT / "tests" / "fixtures" / "vm_measure_v1.json").read_text())
IDS, ASSIGNMENTS, ACKS, REFUSED = VEC["identities"], VEC["assignments"], VEC["acks"], VEC["refused"]


def raw(text: str) -> bytes:
    return text.encode("ascii")


def named(cases: list[dict]):
    return [pytest.param(case, id=case["name"]) for case in cases]


def test_fixture_is_what_the_script_makes() -> None:
    assert FIXTURE.read_text() == gen.render(gen.vectors())
    done = subprocess.run([sys.executable, str(SCRIPT), "--check"], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def test_test_keys_come_from_their_public_labels() -> None:
    for name, key in VEC["test_keys"].items():
        assert "TEST" in key["seed_label"] and key["seed_label"].endswith(name)
        assert key["seed_hex"] == hashlib.sha256(key["seed_label"].encode()).hexdigest()
        assert key["public_key_hex"] == gen.key_public(name).hex()


# ---- identity v2 ----------------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(IDS))
def test_identity_v2_layout(name: str) -> None:
    want = IDS[name]
    doc = gen.parse_identity_v2(raw(want["identity_utf8"]))
    assert sorted(doc) == ["assignment_public_key", "base_root_data_bytes", "base_root_verity", "salt_hex",
                           "schema", "version", "vm_id"]
    assert (doc["schema"], doc["version"]) == ("cathedral.vm.identity/v2", 2)
    assert doc["assignment_public_key"] == VEC["test_keys"][want["assignment_key"]]["public_key_hex"]
    assert raw(want["identity_utf8"]) == gen.identity_document_v2(
        want["vm_id"], want["assignment_public_key"], doc["base_root_verity"], doc["base_root_data_bytes"],
        want["salt_hex"])
    digest = hashlib.sha256(raw(want["identity_utf8"])).digest()
    assert digest.hex() == want["identity_sha256"]
    assert hashlib.sha256(b"cathedral-vm-v2\0" + digest).hexdigest() == want["host_data_hex"]
    assert gen.host_data_v2(raw(want["identity_utf8"])).hex() == want["host_data_hex"]
    # The v1 domain over the same identity gives another HOST_DATA.
    assert hashlib.sha256(vm.HOST_DATA_DOMAIN + digest).hexdigest() != want["host_data_hex"]
    # The cmdline template is v1's, masks and all: only the identity it names differs.
    assert VEC["constants"]["cmdline_template"] == vm.CMDLINE_TEMPLATE_V1 == V1["cmdline_template"]
    assert want["cmdline"] == vm.cmdline(vm.CMDLINE_TEMPLATE_V1, want["identity_sha256"])
    assert vm.identity_from_cmdline(want["cmdline"]) == want["identity_sha256"]


@pytest.mark.parametrize("case", named(REFUSED["identities"]))
def test_refused_identity(case: dict) -> None:
    with pytest.raises(gen.Refusal):
        gen.parse_identity_v2(raw(case["identity_utf8"]))
    with pytest.raises(gen.Refusal):
        gen.host_data_v2(raw(case["identity_utf8"]))


def test_v1_parsers_still_refuse_v2_and_v1_is_unchanged() -> None:
    """vm_measure.py now has v2 functions of its own (tests/test_vm_identity_v2_parser.py), but the v1
    ones, which launch, verify_vm and the host's create call, still take v1 only. Callers are taught
    v2 one PR at a time, and until then they refuse it."""
    assert vm.IDENTITY_SCHEMA == "cathedral.vm.identity/v1" and vm.HOST_DATA_DOMAIN == b"cathedral-vm-v1\0"
    assert "assignment_public_key" not in vm.IDENTITY_FIELDS
    for want in IDS.values():
        for refuse in (vm.parse_identity, vm.identity_sha256, vm.host_data):
            with pytest.raises(vm.Refusal):
                refuse(raw(want["identity_utf8"]))
    for want in V1["identities"].values():
        assert vm.host_data(raw(want["identity_utf8"])).hex() == want["host_data_hex"]
        with pytest.raises(gen.Refusal):
            gen.parse_identity_v2(raw(want["identity_utf8"]))


# ---- assignment -----------------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(ASSIGNMENTS))
def test_assignment_bytes_and_signature(name: str) -> None:
    want = ASSIGNMENTS[name]
    identity = IDS[want["identity"]]
    identity_raw, assignment_raw = raw(identity["identity_utf8"]), raw(want["assignment_utf8"])
    keys = raw(want["authorized_keys_utf8"])
    lines = gen.check_authorized_keys(keys)
    assert lines == sorted(set(lines)) and all(" " in line and line.count(" ") == 1 for line in lines)
    assert gen.authorized_keys(list(reversed(lines)) + [lines[0] + " a comment"]) == keys
    assert assignment_raw == gen.assignment_document(identity_raw, want["assignment_id"], keys)
    doc = json.loads(assignment_raw)
    assert doc == {"assignment_id": want["assignment_id"], "authorized_keys_b64": base64.b64encode(keys).decode(),
                   "identity_sha256": identity["identity_sha256"], "schema": "cathedral.vm.assignment/v1",
                   "vm_id": identity["vm_id"]}
    assert hashlib.sha256(assignment_raw).hexdigest() == want["assignment_sha256"]
    message = b"cathedral.vm.assignment/v1\0" + assignment_raw
    assert message.hex() == want["signed_message_hex"]
    # Ed25519 is deterministic: the same seed and message give these exact 64 bytes.
    signature = bytes.fromhex(want["signature_hex"])
    assert gen.key_sign(identity["assignment_key"], message) == signature
    assert gen.verify_assignment(identity_raw, assignment_raw, signature)["authorized_keys"] == keys


def test_an_assignment_is_good_for_one_identity_only() -> None:
    a, b = ASSIGNMENTS["a-one-key"], ASSIGNMENTS["b-three-keys"]
    for assignment, other in ((a, b), (b, a)):
        with pytest.raises(gen.Refusal):
            gen.verify_assignment(raw(IDS[other["identity"]]["identity_utf8"]), raw(assignment["assignment_utf8"]),
                                  bytes.fromhex(assignment["signature_hex"]))


@pytest.mark.parametrize("case", named(REFUSED["assignments"]))
def test_refused_assignment(case: dict) -> None:
    args = (raw(case["identity_utf8"]), raw(case["assignment_utf8"]), bytes.fromhex(case["signature_hex"]))
    with pytest.raises(gen.Refusal):
        gen.verify_assignment(*args)
    assert gen._signature_checks(case) is case["signature_valid"]


def test_refused_assignments_cover_the_named_attacks() -> None:
    by_name = {case["name"]: case for case in REFUSED["assignments"]}
    # A wrong signer, altered keys and a v1 identity fail on the signature or before it.
    for name in ("signed by another slot's assignment key", "signed by the customer's SSH key",
                 "key list altered after signing: operator key added", "a v1 identity"):
        assert by_name[name]["signature_valid"] is False
    # These carry a good signature by the right key, so only their own rule stands in the way.
    for name in ("names another identity's sha256", "names another VM",
                 "the assignment key as an authorized key", "keys not sorted", "a key with a comment"):
        assert by_name[name]["signature_valid"] is True


def test_every_changed_byte_of_a_signed_assignment_is_refused() -> None:
    want = ASSIGNMENTS["a-one-key"]
    identity_raw = raw(IDS["a"]["identity_utf8"])
    good, signature = raw(want["assignment_utf8"]), bytes.fromhex(want["signature_hex"])
    for i in range(len(good)):
        changed = good[:i] + bytes([good[i] ^ 1]) + good[i + 1:]
        with pytest.raises(gen.Refusal):
            gen.verify_assignment(identity_raw, changed, signature)


def test_authorized_keys_bound() -> None:
    line = gen.ssh_ed25519_line(gen.key_public("customer-1"))
    with pytest.raises(gen.Refusal):
        gen.check_authorized_keys((line + "\n").encode() * 200)  # over 8192 bytes (and not unique)
    # The largest key file still fits the assign record's body bound.
    doc = json.loads(ASSIGNMENTS["a-one-key"]["assignment_utf8"])
    biggest = vm.canonical({**doc, "authorized_keys_b64": base64.b64encode(bytes(gen.AUTHORIZED_KEYS_MAX)).decode()})
    body = vm.canonical({"assignment_b64": base64.b64encode(biggest).decode(), "schema": gen.ASSIGN_SCHEMA,
                         "signature_b64": base64.b64encode(bytes(64)).decode()})
    assert len(body) <= gen.ASSIGN_BODY_MAX == vm.DOC_MAX


# ---- mailbox records ------------------------------------------------------------------------

def test_mailbox_frame_and_slots() -> None:
    c = VEC["constants"]
    assert bytes.fromhex(c["mailbox_magic_hex"]) == mailbox.MAGIC == gen.MAILBOX_MAGIC
    assert gen.MAILBOX_HEADER.format == mailbox.HEADER.format and mailbox.HEADER.size == 45
    assert (c["assign"]["offset"], c["assign"]["kind"], c["assign"]["body_max"]) == (192 << 10, 4, 16384)
    assert (c["ack"]["offset"], c["ack"]["kind"], c["ack"]["body_max"]) == (256 << 10, 5, 4096)
    for slot in (c["assign"], c["ack"]):
        assert slot["offset"] % mailbox.SLOT_BYTES == 0 and slot["offset"] + mailbox.SLOT_BYTES <= mailbox.MAILBOX_BYTES
        assert slot["body_max"] <= mailbox.SLOT_BYTES - mailbox.HEADER.size
        # No runtime effect: today's mailbox knows neither slot nor kind.
        assert slot["offset"] not in mailbox.SLOT_KIND and slot["kind"] not in mailbox.BODY_MAX


@pytest.mark.parametrize("name", sorted(ASSIGNMENTS))
def test_assign_record(name: str) -> None:
    want = ASSIGNMENTS[name]
    body = raw(want["assign_body_utf8"])
    assert json.loads(body) == {"assignment_b64": base64.b64encode(raw(want["assignment_utf8"])).decode(),
                                "schema": "cathedral.vm.assign/v1",
                                "signature_b64": base64.b64encode(bytes.fromhex(want["signature_hex"])).decode()}
    assert gen.assign_body(raw(want["assignment_utf8"]), bytes.fromhex(want["signature_hex"])) == body
    assert gen.parse_assign_body(body) == (raw(want["assignment_utf8"]), bytes.fromhex(want["signature_hex"]))
    header = struct.pack(">8sBI32s", b"CVMMBX1\0", 4, len(body), hashlib.sha256(body).digest())
    assert header.hex() == want["assign_record_header_hex"] == gen.record_header(gen.KIND_ASSIGN, body).hex()


@pytest.mark.parametrize("case", named(REFUSED["assign_bodies"]))
def test_refused_assign_body(case: dict) -> None:
    with pytest.raises(gen.Refusal):
        gen.parse_assign_body(raw(case["assign_body_utf8"]))


def test_assign_body_over_its_bound_is_refused() -> None:
    with pytest.raises(gen.Refusal):
        gen.parse_assign_body(raw(ASSIGNMENTS["a-one-key"]["assign_body_utf8"]) + b" " * gen.ASSIGN_BODY_MAX)


# ---- ack and live attest --------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(ACKS))
def test_ack_commits_to_its_state(name: str) -> None:
    want = ACKS[name]
    blob = bytes.fromhex(want["host_key_blob_hex"])
    assert blob == gen.ssh_ed25519_blob(gen.key_public(want["host_key"]))
    assert hashlib.sha256(blob).hexdigest() == want["host_key_sha256"]
    assert want["state_byte"] == {"installed": 1, "refused": 2}[want["state"]]
    data = hashlib.sha512(b"cathedral-vm-assign-ack/v1\0" + bytes([want["state_byte"]])
                          + bytes.fromhex(want["assignment_sha256"]) + hashlib.sha256(blob).digest()).digest()
    assert data.hex() == want["report_data_hex"]
    body = raw(want["ack_body_utf8"])
    doc = gen.parse_ack_body(body)
    assert sorted(json.loads(body)) == ["assignment_sha256", "host_key_sha256", "report", "schema", "state"]
    assert doc["schema"] == "cathedral.vm.assign-ack/v1" and doc["state"] == want["state"]
    assert len(doc["report_bytes"]) == 1184 and doc["report_bytes"][0x50:0x90] == data
    assert gen.ack_body(want["state"], want["assignment_sha256"], want["host_key_sha256"], doc["report_bytes"]) == body
    header = struct.pack(">8sBI32s", b"CVMMBX1\0", 5, len(body), hashlib.sha256(body).digest())
    assert header.hex() == want["ack_record_header_hex"]
    if want["assignment"] is None:
        assert want["assignment_sha256"] == "0" * 64 and want["state"] == "refused"
    else:
        assert want["assignment_sha256"] == ASSIGNMENTS[want["assignment"]]["assignment_sha256"]


def test_only_the_installed_ack_passes_the_check() -> None:
    want = ACKS["installed"]
    blob = bytes.fromhex(want["host_key_blob_hex"])
    assert gen.check_ack_installed(raw(want["ack_body_utf8"]), want["assignment_sha256"], blob)["state"] == "installed"
    # The state is one byte of the commitment: the two states of one assignment never share a report.
    assert ACKS["installed"]["report_data_hex"] != ACKS["refused"]["report_data_hex"]


@pytest.mark.parametrize("case", named(REFUSED["acks"]))
def test_refused_ack(case: dict) -> None:
    with pytest.raises(gen.Refusal):
        gen.parse_ack_body(raw(case["ack_body_utf8"]))


@pytest.mark.parametrize("case", named(REFUSED["ack_checks"]))
def test_refused_ack_check(case: dict) -> None:
    body = raw(case["ack_body_utf8"])
    gen.parse_ack_body(body)  # well formed, so the refusal below is the check's own
    with pytest.raises(gen.Refusal):
        gen.check_ack_installed(body, case["assignment_sha256"], bytes.fromhex(case["host_key_blob_hex"]))


def test_live_attest_v2_report_data() -> None:
    assert len(VEC["live_attest"]) >= 2
    seen = set()
    for want in VEC["live_attest"]:
        blob = bytes.fromhex(want["host_key_blob_hex"])
        data = hashlib.sha512(b"cathedral-vm-report/v2\0" + bytes.fromhex(want["challenge_hex"])
                              + hashlib.sha256(blob).digest() + bytes.fromhex(want["assignment_sha256"])).digest()
        assert data.hex() == want["report_data_hex"]
        assert gen.live_report_data_v2(bytes.fromhex(want["challenge_hex"]), blob, want["assignment_sha256"]) == data
        # Not the v1 value for the same challenge and host key.
        v1 = hashlib.sha512(b"cathedral-vm-report/v1\0" + bytes.fromhex(want["challenge_hex"])
                            + hashlib.sha256(blob).digest()).digest()
        assert data != v1
        seen.add(want["report_data_hex"])
    assert len(seen) == len(VEC["live_attest"])


def test_the_domains_are_distinct() -> None:
    c = VEC["constants"]
    domains = [bytes.fromhex(c["host_data_domain_hex"]), bytes.fromhex(c["assignment_domain_hex"]),
               bytes.fromhex(c["ack"]["domain_hex"]), bytes.fromhex(c["live_report_domain_hex"]),
               vm.HOST_DATA_DOMAIN, b"cathedral-vm-report/v1\0"]
    assert len(set(domains)) == len(domains) and all(d.endswith(b"\0") and d.count(b"\0") == 1 for d in domains)
