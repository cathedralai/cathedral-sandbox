#!/usr/bin/env python3
"""Vectors for the premade sealed VM: identity v2, the signed assignment and its ack (AB 1033).

This is the Python reference for the layouts below and the one writer of
tests/fixtures/vm_identity_v2.json. NOTHING AT RUNTIME USES IT YET: vm_measure.py, vm_mailbox.py
and the guest still accept v1 only, and tests pin that. Later changes move each layout into the
module that owns it and must keep these vectors byte for byte. The Go reference is
room-kit/custom-guest/internal/vmassign, which no binary imports yet.

The rule the layouts carry. A VM's disk key comes from the chip key for (policy, measurement)
mixed with HOST_DATA in software, so root in any guest of one measurement can derive every disk
key of that measurement. A v2 identity is inside the measurement (the measured cmdline names its
sha256) and it names one Ed25519 public key in one role: verifying the assignment. A guest of that
measurement installs login keys only from an assignment that this key signed. The key is not an
SSH key and must never appear in authorized_keys.

Layouts (canonical JSON is vm_measure.canonical: sorted keys, no spaces, printable ASCII):

  identity v2     {"assignment_public_key":<64 hex>,"base_root_data_bytes":<int>,
                   "base_root_verity":<64 hex>,"salt_hex":<32 hex>,
                   "schema":"cathedral.vm.identity/v2","version":2,"vm_id":"vm-<12 hex>"}
  HOST_DATA v2    sha256("cathedral-vm-v2\\0" || sha256(identity))
  cmdline         the v1 template, unchanged, naming sha256(identity)
  authorized_keys 1 to 8192 bytes: lines "type base64\\n" (no comment), each a key
                  vm_measure.ssh_public_key accepts, strictly increasing by byte order
  assignment      {"assignment_id":<32 hex>,"authorized_keys_b64":<base64 of the file bytes>,
                   "identity_sha256":<64 hex>,"schema":"cathedral.vm.assignment/v1","vm_id":<id>}
  signature       Ed25519 by the identity's key over "cathedral.vm.assignment/v1\\0" || assignment
  assignment sha  sha256(assignment), no domain
  assign record   mailbox slot at 192 KiB, kind 4, body at most 16384 bytes:
                  {"assignment_b64","schema":"cathedral.vm.assign/v1","signature_b64"}
  ack record      mailbox slot at 256 KiB, kind 5, body at most 4096 bytes:
                  {"assignment_sha256","host_key_sha256","report","schema":"cathedral.vm.assign-ack/v1",
                   "state"}; state is "installed" (byte 0x01) or "refused" (byte 0x02)
  ack REPORT_DATA sha512("cathedral-vm-assign-ack/v1\\0" || state byte || assignment sha (32 raw)
                   || sha256(host key blob) (32 raw)); the body's report carries it at 0x50
  live attest v2  sha512("cathedral-vm-report/v2\\0" || challenge (32) || sha256(host key blob)
                   || assignment sha (32 raw))

Every key here is a TEST KEY made from a public label. Never use one for anything real. The
SNP reports are synthetic: zero bytes with only REPORT_DATA set.

  make_vm_identity_v2_vectors.py           print the vectors
  make_vm_identity_v2_vectors.py --write   write tests/fixtures/vm_identity_v2.json
  make_vm_identity_v2_vectors.py --check   exit 1 unless the fixture equals the vectors

Needs cryptography (already a dependency of this repository) for Ed25519.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import importlib.util
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VM_MEASURE = ROOT / "room-kit" / "vm" / "vm_measure.py"
MEASURE_VECTORS = ROOT / "tests" / "fixtures" / "vm_measure_v1.json"
FIXTURE = ROOT / "tests" / "fixtures" / "vm_identity_v2.json"


def _load_vm_measure():
    # Read only. vm_measure.py is not edited here: v1 must parse and measure as it does today.
    spec = importlib.util.spec_from_file_location("vm_measure_for_v2_vectors", VM_MEASURE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


vm = _load_vm_measure()
Refusal = vm.Refusal
need = vm.need

# ---- constants ------------------------------------------------------------------------------

IDENTITY_SCHEMA_V2 = "cathedral.vm.identity/v2"
IDENTITY_FIELDS_V2 = frozenset({"version", "schema", "vm_id", "salt_hex", "assignment_public_key",
                                "base_root_verity", "base_root_data_bytes"})
HOST_DATA_DOMAIN_V2 = b"cathedral-vm-v2\0"

ASSIGNMENT_SCHEMA = "cathedral.vm.assignment/v1"
ASSIGNMENT_FIELDS = frozenset({"assignment_id", "authorized_keys_b64", "identity_sha256", "schema", "vm_id"})
ASSIGNMENT_DOMAIN = b"cathedral.vm.assignment/v1\0"
AUTHORIZED_KEYS_MAX = 8192
SIGNATURE_BYTES = 64

# The mailbox frame of vm_mailbox.py (magic, kind, body length, sha256(body)); a test holds
# these equal to that module.
MAILBOX_MAGIC = b"CVMMBX1\0"
MAILBOX_HEADER = struct.Struct(">8sBI32s")
ASSIGN_OFFSET, ACK_OFFSET = 192 << 10, 256 << 10
KIND_ASSIGN, KIND_ACK = 4, 5
ASSIGN_SCHEMA = "cathedral.vm.assign/v1"
ASSIGN_FIELDS = frozenset({"assignment_b64", "schema", "signature_b64"})
ASSIGN_BODY_MAX = 16384
ACK_SCHEMA = "cathedral.vm.assign-ack/v1"
ACK_FIELDS = frozenset({"assignment_sha256", "host_key_sha256", "report", "schema", "state"})
ACK_BODY_MAX = 4096
ACK_DOMAIN = b"cathedral-vm-assign-ack/v1\0"
STATE_BYTE = {"installed": 0x01, "refused": 0x02}
# What a refused ack carries when the guest holds no valid assignment to name.
NO_ASSIGNMENT_SHA256 = "0" * 64

REPORT_DOMAIN_V2 = b"cathedral-vm-report/v2\0"
REPORT_BYTES = 1184
REPORT_DATA_OFFSET = 0x50
ED25519_BLOB_PREFIX = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"


# ---- small checks ---------------------------------------------------------------------------

def _b64_exact(value: object, label: str) -> bytes:
    """Padded standard base64 in its one canonical spelling."""
    need(type(value) is str, f"{label}: must be a string")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise Refusal(f"{label}: not base64") from exc
    need(base64.b64encode(raw).decode("ascii") == value, f"{label}: noncanonical base64")
    return raw


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _hex64(value: object, label: str) -> bytes:
    return bytes.fromhex(vm._match(vm.HEX64_RE, value, label))


# ---- identity v2 ----------------------------------------------------------------------------

def identity_document_v2(vm_id: str, assignment_public_key: str, base_root_verity: str,
                         base_root_data_bytes: int, salt_hex: str) -> bytes:
    raw = vm.canonical({"version": 2, "schema": IDENTITY_SCHEMA_V2, "vm_id": vm_id, "salt_hex": salt_hex,
                        "assignment_public_key": assignment_public_key,
                        "base_root_verity": base_root_verity, "base_root_data_bytes": base_root_data_bytes})
    parse_identity_v2(raw)
    return raw


def parse_identity_v2(raw: bytes) -> dict:
    """Exactly a v2 identity. A v1 document, or v1 and v2 fields mixed, is refused."""
    doc = vm.parse_document(raw, "identity")
    vm._fields(doc, IDENTITY_FIELDS_V2, "identity")
    need(type(doc["version"]) is int and doc["version"] == 2 and doc["schema"] == IDENTITY_SCHEMA_V2,
         "identity: unsupported version or schema")
    vm._match(vm.VM_ID_RE, doc["vm_id"], "identity vm_id")
    vm._match(vm.HEX32_RE, doc["salt_hex"], "identity salt_hex")
    # 32 raw bytes as lowercase hex: not an OpenSSH key line, so it cannot be read as a login key.
    vm._match(vm.HEX64_RE, doc["assignment_public_key"], "identity assignment_public_key")
    vm._verity_fields(doc, "identity")
    return doc


def host_data_v2(identity_raw: bytes) -> bytes:
    parse_identity_v2(identity_raw)
    return hashlib.sha256(HOST_DATA_DOMAIN_V2 + hashlib.sha256(identity_raw).digest()).digest()


# ---- authorized_keys ------------------------------------------------------------------------

def authorized_keys(lines: list[str]) -> bytes:
    """The one canonical file for a key set: comments dropped, unique, sorted by bytes."""
    keys = sorted({vm.ssh_public_key(line) for line in lines})
    raw = "".join(key + "\n" for key in keys).encode("ascii")
    check_authorized_keys(raw)
    return raw


def check_authorized_keys(raw: bytes) -> list[str]:
    need(type(raw) is bytes and 0 < len(raw) <= AUTHORIZED_KEYS_MAX,
         f"authorized_keys: must be 1 to {AUTHORIZED_KEYS_MAX} bytes")
    try:
        text = raw.decode("ascii")
    except UnicodeError as exc:
        raise Refusal("authorized_keys: not ASCII") from exc
    need(text.endswith("\n"), "authorized_keys: every line ends in a newline")
    lines = text[:-1].split("\n")
    previous = ""
    for line in lines:
        # Equality with the normal form refuses comments, options, tabs, CR and blank lines.
        need(line != "" and vm.ssh_public_key(line) == line, "authorized_keys: a line is not 'type base64'")
        need(line > previous, "authorized_keys: lines must be sorted and unique")
        previous = line
    return lines


# ---- assignment -----------------------------------------------------------------------------

def assignment_document(identity_raw: bytes, assignment_id: str, keys_raw: bytes) -> bytes:
    identity = parse_identity_v2(identity_raw)
    raw = vm.canonical({"assignment_id": assignment_id, "authorized_keys_b64": _b64(keys_raw),
                        "identity_sha256": hashlib.sha256(identity_raw).hexdigest(),
                        "schema": ASSIGNMENT_SCHEMA, "vm_id": identity["vm_id"]})
    parse_assignment(raw)
    return raw


def parse_assignment(raw: bytes) -> dict:
    """The parsed assignment plus "authorized_keys", the decoded file bytes."""
    doc = vm.parse_document(raw, "assignment")
    vm._fields(doc, ASSIGNMENT_FIELDS, "assignment")
    need(doc["schema"] == ASSIGNMENT_SCHEMA, "assignment: unsupported schema")
    vm._match(vm.HEX32_RE, doc["assignment_id"], "assignment assignment_id")
    vm._match(vm.HEX64_RE, doc["identity_sha256"], "assignment identity_sha256")
    vm._match(vm.VM_ID_RE, doc["vm_id"], "assignment vm_id")
    keys = _b64_exact(doc["authorized_keys_b64"], "assignment authorized_keys_b64")
    check_authorized_keys(keys)
    return {**doc, "authorized_keys": keys}


def assignment_sha256(assignment_raw: bytes) -> str:
    return hashlib.sha256(assignment_raw).hexdigest()


def assignment_message(assignment_raw: bytes) -> bytes:
    """The bytes the assignment key signs."""
    return ASSIGNMENT_DOMAIN + assignment_raw


def verify_assignment(identity_raw: bytes, assignment_raw: bytes, signature: bytes) -> dict:
    """The guest's rule: these keys may log in to this identity. Every check must pass.

    The identity bytes must be the ones the measured cmdline names; that check is the caller's
    (vmidentity.Check today)."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    identity = parse_identity_v2(identity_raw)
    assignment = parse_assignment(assignment_raw)
    need(assignment["vm_id"] == identity["vm_id"], "assignment: names another VM")
    need(assignment["identity_sha256"] == hashlib.sha256(identity_raw).hexdigest(),
         "assignment: names another identity")
    public = bytes.fromhex(identity["assignment_public_key"])
    for line in assignment["authorized_keys"].decode("ascii").splitlines():
        # One key, one role: the assignment key never logs in, as any key type.
        need(public not in base64.b64decode(line.split(" ")[1]),
             "assignment: the assignment key is in authorized_keys")
    need(type(signature) is bytes and len(signature) == SIGNATURE_BYTES, "assignment: signature must be 64 bytes")
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, assignment_message(assignment_raw))
    except (InvalidSignature, ValueError) as exc:
        raise Refusal("assignment: the identity's assignment key did not sign it") from exc
    return assignment


# ---- mailbox bodies -------------------------------------------------------------------------

def record_header(kind: int, body: bytes) -> bytes:
    """The 45 bytes in front of a body in its mailbox slot (vm_mailbox.HEADER)."""
    return MAILBOX_HEADER.pack(MAILBOX_MAGIC, kind, len(body), hashlib.sha256(body).digest())


def assign_body(assignment_raw: bytes, signature: bytes) -> bytes:
    body = vm.canonical({"assignment_b64": _b64(assignment_raw), "schema": ASSIGN_SCHEMA,
                         "signature_b64": _b64(signature)})
    parse_assign_body(body)
    return body


def parse_assign_body(body: bytes) -> tuple[bytes, bytes]:
    """(assignment bytes, signature). Shape only: verify_assignment decides whether to trust it."""
    need(type(body) is bytes and len(body) <= ASSIGN_BODY_MAX, "assign: body over its bound")
    doc = vm.parse_document(body, "assign")
    vm._fields(doc, ASSIGN_FIELDS, "assign")
    need(doc["schema"] == ASSIGN_SCHEMA, "assign: unsupported schema")
    assignment = _b64_exact(doc["assignment_b64"], "assign assignment_b64")
    signature = _b64_exact(doc["signature_b64"], "assign signature_b64")
    need(len(signature) == SIGNATURE_BYTES, "assign signature_b64: must be 64 bytes")
    parse_assignment(assignment)
    return assignment, signature


def host_key_sha256(host_key_blob: bytes) -> str:
    need(type(host_key_blob) is bytes and len(host_key_blob) == len(ED25519_BLOB_PREFIX) + 32
         and host_key_blob.startswith(ED25519_BLOB_PREFIX), "host key must be a wire-format Ed25519 blob")
    return hashlib.sha256(host_key_blob).hexdigest()


def ack_report_data(state: str, assignment_sha256_hex: str, host_key_sha256_hex: str) -> bytes:
    need(type(state) is str and state in STATE_BYTE, "ack state: installed or refused")
    return hashlib.sha512(ACK_DOMAIN + bytes([STATE_BYTE[state]])
                          + _hex64(assignment_sha256_hex, "ack assignment_sha256")
                          + _hex64(host_key_sha256_hex, "ack host_key_sha256")).digest()


def live_report_data_v2(challenge: bytes, host_key_blob: bytes, assignment_sha256_hex: str) -> bytes:
    need(type(challenge) is bytes and len(challenge) == 32, "challenge must be 32 bytes")
    return hashlib.sha512(REPORT_DOMAIN_V2 + challenge + bytes.fromhex(host_key_sha256(host_key_blob))
                          + _hex64(assignment_sha256_hex, "assignment sha256")).digest()


def ack_body(state: str, assignment_sha256_hex: str, host_key_sha256_hex: str, report: bytes) -> bytes:
    body = vm.canonical({"assignment_sha256": assignment_sha256_hex, "host_key_sha256": host_key_sha256_hex,
                         "report": _b64(report), "schema": ACK_SCHEMA, "state": state})
    parse_ack_body(body)
    return body


def parse_ack_body(body: bytes) -> dict:
    """An ack whose report commits to its own state, assignment and host key.

    This is the layout check only. It does not verify the report's AMD signature, its
    measurement, HOST_DATA or REPORT_ID; the verifier does (spec 3.9 item 7)."""
    need(type(body) is bytes and len(body) <= ACK_BODY_MAX, "ack: body over its bound")
    doc = vm.parse_document(body, "ack")
    vm._fields(doc, ACK_FIELDS, "ack")
    need(doc["schema"] == ACK_SCHEMA, "ack: unsupported schema")
    report = _b64_exact(doc["report"], "ack report")
    need(len(report) == REPORT_BYTES, "ack report: must be an SNP report")
    want = ack_report_data(doc["state"], doc["assignment_sha256"], doc["host_key_sha256"])
    need(report[REPORT_DATA_OFFSET:REPORT_DATA_OFFSET + 64] == want,
         "ack: the report does not commit to this state, assignment and host key")
    need(doc["state"] != "installed" or doc["assignment_sha256"] != NO_ASSIGNMENT_SHA256,
         "ack: installed must name an assignment")
    return {**doc, "report_bytes": report}


def check_ack_installed(body: bytes, assignment_sha256_hex: str, host_key_blob: bytes) -> dict:
    """The ack says installed, for this assignment, on this host key."""
    doc = parse_ack_body(body)
    need(doc["state"] == "installed", "ack: not installed")
    need(doc["assignment_sha256"] == assignment_sha256_hex, "ack: names another assignment")
    need(doc["host_key_sha256"] == host_key_sha256(host_key_blob), "ack: names another host key")
    return doc


# ---- test keys and synthetic inputs (vectors only) ------------------------------------------

TEST_KEY_LABEL = "cathedral vm identity v2 TEST VECTOR key, public, never use: "
TEST_KEYS = ("assignment-a", "assignment-b", "customer-1", "customer-2", "operator", "host-1", "host-2")


def key_seed(name: str) -> bytes:
    return hashlib.sha256((TEST_KEY_LABEL + name).encode("ascii")).digest()


def key_public(name: str) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return Ed25519PrivateKey.from_private_bytes(key_seed(name)).public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw)


def key_sign(name: str, message: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(key_seed(name)).sign(message)


def ssh_ed25519_blob(public: bytes) -> bytes:
    return ED25519_BLOB_PREFIX + public


def ssh_ed25519_line(public: bytes) -> str:
    return "ssh-ed25519 " + _b64(ssh_ed25519_blob(public))


def synthetic_ecdsa_line() -> str:
    """A nistp256 key line with the right framing and a filler point: a shape, not a key."""
    def string(data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + data
    point = b"\x04" + hashlib.sha512(b"cathedral vm identity v2 TEST VECTOR filler point").digest()
    return "ecdsa-sha2-nistp256 " + _b64(string(b"ecdsa-sha2-nistp256") + string(b"nistp256") + string(point))


def synthetic_report(report_data: bytes) -> bytes:
    assert len(report_data) == 64
    return bytes(REPORT_DATA_OFFSET) + report_data + bytes(REPORT_BYTES - REPORT_DATA_OFFSET - 64)


# ---- the vectors ----------------------------------------------------------------------------

VERITY = "1" * 64
DATA_BYTES = 8192


def _identity_case(vm_id: str, salt_hex: str, key_name: str) -> dict:
    raw = identity_document_v2(vm_id, key_public(key_name).hex(), VERITY, DATA_BYTES, salt_hex)
    sha = hashlib.sha256(raw).hexdigest()
    return {"vm_id": vm_id, "salt_hex": salt_hex, "assignment_key": key_name,
            "assignment_public_key": key_public(key_name).hex(),
            "identity_utf8": raw.decode("ascii"), "identity_sha256": sha,
            "host_data_hex": host_data_v2(raw).hex(),
            "cmdline": vm.cmdline(vm.CMDLINE_TEMPLATE_V1, sha)}


def _assignment_case(identity_name: str, identity: dict, assignment_id: str, key_lines: list[str]) -> dict:
    identity_raw = identity["identity_utf8"].encode("ascii")
    keys = authorized_keys(key_lines)
    raw = assignment_document(identity_raw, assignment_id, keys)
    signature = key_sign(identity["assignment_key"], assignment_message(raw))
    verify_assignment(identity_raw, raw, signature)
    body = assign_body(raw, signature)
    return {"identity": identity_name, "assignment_id": assignment_id,
            "authorized_keys_utf8": keys.decode("ascii"),
            "assignment_utf8": raw.decode("ascii"), "assignment_sha256": assignment_sha256(raw),
            "signed_message_hex": assignment_message(raw).hex(),
            "signature_hex": signature.hex(),
            "assign_body_utf8": body.decode("ascii"),
            "assign_record_header_hex": record_header(KIND_ASSIGN, body).hex()}


def _ack_case(state: str, sha: str, host: str, assignment: str | None) -> dict:
    blob = ssh_ed25519_blob(key_public(host))
    data = ack_report_data(state, sha, host_key_sha256(blob))
    body = ack_body(state, sha, host_key_sha256(blob), synthetic_report(data))
    return {"assignment": assignment, "state": state, "state_byte": STATE_BYTE[state],
            "assignment_sha256": sha, "host_key": host, "host_key_blob_hex": blob.hex(),
            "host_key_sha256": host_key_sha256(blob), "report_data_hex": data.hex(),
            "ack_body_utf8": body.decode("ascii"),
            "ack_record_header_hex": record_header(KIND_ACK, body).hex()}


def _refused_identities(a: dict, v1: dict) -> list[dict]:
    good = a["identity_utf8"]
    key = a["assignment_public_key"]
    v1_raw = v1["identity_utf8"]
    v1_key = json.loads(v1_raw)["ssh_public_key"]

    def swap(text: str, old: str, new: str) -> str:
        assert old in text, old
        return text.replace(old, new, 1)

    cases = {
        "a v1 document": v1_raw,
        "v1 fields under the v2 schema and version":
            swap(swap(v1_raw, "identity/v1", "identity/v2"), '"version":1', '"version":2'),
        "v2 fields under the v1 schema and version":
            swap(swap(good, "identity/v2", "identity/v1"), '"version":2', '"version":1'),
        "v2 schema with version 1": swap(good, '"version":2', '"version":1'),
        "v1 schema with version 2": swap(good, "identity/v2", "identity/v1"),
        "an ssh_public_key beside the assignment key":
            swap(good, '"version":2', f'"ssh_public_key":"{v1_key}","version":2'),
        "an SSH key line as the assignment key": swap(good, key, ssh_ed25519_line(bytes.fromhex(key))),
        "base64 assignment key": swap(good, key, _b64(bytes.fromhex(key))),
        "uppercase assignment key": swap(good, key, key.upper()),
        "short assignment key": swap(good, key, key[:-2]),
        "long assignment key": swap(good, key, key + "00"),
        "no assignment key": swap(good, f'"assignment_public_key":"{key}",', ""),
        "version as a string": swap(good, '"version":2', '"version":"2"'),
        "version 3": swap(good, '"version":2', '"version":3'),
        "space after a colon": swap(good, '"version":2', '"version": 2'),
        "trailing newline": good + "\n",
        "unknown field": swap(good, '{"assignment_public_key"', '{"a":1,"assignment_public_key"'),
    }
    for name, text in cases.items():
        assert text != good, name
    return [{"name": name, "identity_utf8": text} for name, text in cases.items()]


def _signed(identity: dict, key_name: str, doc: dict | bytes, domain: bytes = ASSIGNMENT_DOMAIN) -> dict:
    """A refused case: a document (canonical unless given as bytes) signed by key_name."""
    raw = doc if isinstance(doc, bytes) else vm.canonical(doc)
    return {"identity_utf8": identity["identity_utf8"], "assignment_utf8": raw.decode("ascii"),
            "signature_hex": key_sign(key_name, domain + raw).hex()}


def _refused_assignments(ids: dict, good: dict, v1: dict) -> list[dict]:
    a, b = ids["a"], ids["b"]
    key = a["assignment_key"]
    doc = json.loads(good["assignment_utf8"])
    raw = good["assignment_utf8"].encode("ascii")
    customer = ssh_ed25519_line(key_public("customer-1"))
    operator = ssh_ed25519_line(key_public("operator"))

    def with_keys(file_bytes: bytes) -> dict:
        return {**doc, "authorized_keys_b64": _b64(file_bytes)}

    flipped = bytearray.fromhex(good["signature_hex"])
    flipped[0] ^= 1
    v1_raw = v1["identity_utf8"].encode("ascii")
    v1_doc = {**doc, "identity_sha256": hashlib.sha256(v1_raw).hexdigest(), "vm_id": v1["vm_id"]}
    cases = {
        # The signer is not the key this identity names.
        "signed by another slot's assignment key": _signed(a, "assignment-b", raw),
        "signed by the customer's SSH key": _signed(a, "customer-1", raw),
        "signed by the VM host key": _signed(a, "host-1", raw),
        # The right key signed other bytes.
        "signature without the domain": _signed(a, key, raw, domain=b""),
        "signature under the ack domain": _signed(a, key, raw, domain=ACK_DOMAIN),
        "one signature bit flipped": {**_signed(a, key, raw), "signature_hex": bytes(flipped).hex()},
        "signature of 63 bytes": {**_signed(a, key, raw), "signature_hex": good["signature_hex"][:-2]},
        "key list altered after signing: operator key added": {
            **_signed(a, key, raw),
            "assignment_utf8": vm.canonical(with_keys(authorized_keys([customer, operator]))).decode("ascii")},
        "key list altered after signing: key replaced": {
            **_signed(a, key, raw),
            "assignment_utf8": vm.canonical(with_keys(authorized_keys([operator]))).decode("ascii")},
        # Correctly signed by the right key, and still refused.
        "names another identity's sha256": _signed(a, key, {**doc, "identity_sha256": b["identity_sha256"]}),
        "names another VM": _signed(a, key, {**doc, "vm_id": b["vm_id"]}),
        "another slot's assignment, signed by that slot's key":
            {**_signed(b, "assignment-b", {**doc, "identity_sha256": b["identity_sha256"], "vm_id": b["vm_id"]}),
             "identity_utf8": a["identity_utf8"]},
        "a v1 identity": {**_signed(a, key, v1_doc), "identity_utf8": v1["identity_utf8"]},
        "the assignment key as an authorized key":
            _signed(a, key, with_keys(authorized_keys([customer, ssh_ed25519_line(key_public(key))]))),
        "keys not sorted": _signed(a, key, with_keys("".join(
            line + "\n" for line in sorted([customer, operator], reverse=True)).encode("ascii"))),
        "a key twice": _signed(a, key, with_keys((customer + "\n" + customer + "\n").encode("ascii"))),
        "a key with a comment": _signed(a, key, with_keys((customer + " user@example\n").encode("ascii"))),
        "a key with an option": _signed(a, key, with_keys(('no-pty ' + customer + "\n").encode("ascii"))),
        "no final newline": _signed(a, key, with_keys(customer.encode("ascii"))),
        "CRLF line end": _signed(a, key, with_keys((customer + "\r\n").encode("ascii"))),
        "a blank line": _signed(a, key, with_keys((customer + "\n\n").encode("ascii"))),
        "no keys": _signed(a, key, with_keys(b"")),
        "unknown key type": _signed(a, key, with_keys(b"ssh-dss AAAAB3NzaC1kc3MAAAAB\n")),
        "another assignment schema": _signed(a, key, {**doc, "schema": "cathedral.vm.assignment/v2"}),
        "an unknown field": _signed(a, key, {**doc, "note": "x"}),
        "a missing field": _signed(a, key, {k: v for k, v in doc.items() if k != "assignment_id"}),
        "uppercase assignment_id": _signed(a, key, {**doc, "assignment_id": doc["assignment_id"].upper()}),
        "not canonical: a space": _signed(a, key, raw.replace(b'"schema":', b'"schema": ', 1)),
        "not canonical: a trailing newline": _signed(a, key, raw + b"\n"),
    }
    # signature_valid says whether the bytes alone check under the key the identity names. Where
    # it is true, a rule other than the signature must refuse the case.
    return [{"name": name, **case, "signature_valid": _signature_checks(case)} for name, case in cases.items()]


def _signature_checks(case: dict) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        public = bytes.fromhex(parse_identity_v2(case["identity_utf8"].encode("ascii"))["assignment_public_key"])
        Ed25519PublicKey.from_public_bytes(public).verify(
            bytes.fromhex(case["signature_hex"]), assignment_message(case["assignment_utf8"].encode("ascii")))
    except (Refusal, InvalidSignature, ValueError):
        return False
    return True


def _refused_assign_bodies(good: dict) -> list[dict]:
    doc = json.loads(good["assign_body_utf8"])
    text = good["assign_body_utf8"]
    signature = bytes.fromhex(good["signature_hex"])
    cases = {
        "signature of 63 bytes": vm.canonical({**doc, "signature_b64": _b64(signature[:-1])}).decode("ascii"),
        "signature of 65 bytes": vm.canonical({**doc, "signature_b64": _b64(signature + b"\0")}).decode("ascii"),
        "unpadded signature base64": vm.canonical({**doc, "signature_b64": doc["signature_b64"].rstrip("=")}).decode("ascii"),
        "another schema": vm.canonical({**doc, "schema": "cathedral.vm.assign/v2"}).decode("ascii"),
        "an unknown field": vm.canonical({**doc, "state": "installed"}).decode("ascii"),
        "no signature": vm.canonical({k: v for k, v in doc.items() if k != "signature_b64"}).decode("ascii"),
        "the assignment is not base64": vm.canonical({**doc, "assignment_b64": "@@@@"}).decode("ascii"),
        "the assignment is not an assignment": vm.canonical({**doc, "assignment_b64": _b64(b'{"schema":"cathedral.vm.assignment/v1"}')}).decode("ascii"),
        "a space after a colon": text.replace('"schema":', '"schema": ', 1),
        "a trailing newline": text + "\n",
    }
    for name, value in cases.items():
        assert value != text, name
    return [{"name": name, "assign_body_utf8": value} for name, value in cases.items()]


def _refused_acks(acks: dict, assignments: dict) -> list[dict]:
    installed, refused = acks["installed"], acks["refused"]
    doc = json.loads(installed["ack_body_utf8"])
    refused_doc = json.loads(refused["ack_body_utf8"])
    other_sha = assignments["b-three-keys"]["assignment_sha256"]
    other_host = host_key_sha256(ssh_ed25519_blob(key_public("host-2")))
    host_blob = bytes.fromhex(installed["host_key_blob_hex"])
    live = live_report_data_v2(bytes(range(32)), host_blob, installed["assignment_sha256"])
    zero = ack_report_data("installed", NO_ASSIGNMENT_SHA256, installed["host_key_sha256"])
    report = base64.b64decode(doc["report"])
    cases = {
        "state changed from refused to installed": {**refused_doc, "state": "installed"},
        "state changed from installed to refused": {**doc, "state": "refused"},
        "assignment sha changed": {**doc, "assignment_sha256": other_sha},
        "host key sha changed": {**doc, "host_key_sha256": other_host},
        "an unknown state": {**doc, "state": "pending"},
        "state as its byte": {**doc, "state": "1"},
        "a live attest v2 report in place of the ack report": {**doc, "report": _b64(synthetic_report(live))},
        "a zero REPORT_DATA": {**doc, "report": _b64(bytes(REPORT_BYTES))},
        "a short report": {**doc, "report": _b64(report[:-1])},
        "installed with no assignment":
            {**doc, "assignment_sha256": NO_ASSIGNMENT_SHA256, "report": _b64(synthetic_report(zero))},
        "another schema": {**doc, "schema": "cathedral.vm.assign-ack/v2"},
        "an unknown field": {**doc, "note": "x"},
    }
    return [{"name": name, "ack_body_utf8": vm.canonical(case).decode("ascii")} for name, case in cases.items()]


def _refused_ack_checks(acks: dict, assignments: dict) -> list[dict]:
    """Well-formed acks that are not "installed, for this assignment, on this host key"."""
    installed = acks["installed"]
    want = {"assignment_sha256": installed["assignment_sha256"], "host_key_blob_hex": installed["host_key_blob_hex"]}
    other_host = ssh_ed25519_blob(key_public("host-2")).hex()
    return [
        {"name": "a refused ack", "ack_body_utf8": acks["refused"]["ack_body_utf8"], **want},
        {"name": "a refused ack with no assignment", "ack_body_utf8": acks["refused-no-assignment"]["ack_body_utf8"], **want},
        {"name": "installed for another assignment", "ack_body_utf8": installed["ack_body_utf8"],
         **{**want, "assignment_sha256": assignments["b-three-keys"]["assignment_sha256"]}},
        {"name": "installed on another host key", "ack_body_utf8": installed["ack_body_utf8"],
         **{**want, "host_key_blob_hex": other_host}},
    ]


def vectors() -> dict:
    v1 = json.loads(MEASURE_VECTORS.read_text())["identities"]["a"]
    customer_1 = ssh_ed25519_line(key_public("customer-1"))
    customer_2 = ssh_ed25519_line(key_public("customer-2"))
    identities = {
        "a": _identity_case("vm-0123456789ab", "000102030405060708090a0b0c0d0e0f", "assignment-a"),
        "b": _identity_case("vm-ba9876543210", "f0e0d0c0b0a090807060504030201000", "assignment-b"),
    }
    assignments = {
        # Phase 1: the customer's one create key. A comment on the input line is dropped.
        "a-one-key": _assignment_case("a", identities["a"], "00112233445566778899aabbccddeeff",
                                      [customer_1 + " customer@example"]),
        "b-three-keys": _assignment_case("b", identities["b"], "ffeeddccbbaa99887766554433221100",
                                         [customer_2, synthetic_ecdsa_line(), customer_1]),
    }
    sha = assignments["a-one-key"]["assignment_sha256"]
    acks = {
        "installed": _ack_case("installed", sha, "host-1", "a-one-key"),
        "refused": _ack_case("refused", sha, "host-1", "a-one-key"),
        "refused-no-assignment": _ack_case("refused", NO_ASSIGNMENT_SHA256, "host-1", None),
    }
    host_blob = ssh_ed25519_blob(key_public("host-1"))
    live = []
    for challenge in (bytes(range(32)), hashlib.sha256(b"cathedral vm identity v2 TEST VECTOR challenge").digest()):
        live.append({"challenge_hex": challenge.hex(), "host_key_blob_hex": host_blob.hex(),
                     "assignment_sha256": sha,
                     "report_data_hex": live_report_data_v2(challenge, host_blob, sha).hex()})
    return {
        "schema": "cathedral.vm.identity-v2-vectors/v1",
        "about": "Shared vectors for the premade sealed VM (AB 1033): identity v2, HOST_DATA v2, the canonical "
                 "assignment and its Ed25519 signature, the mailbox assign and assign-ack bodies, and the ack "
                 "and live attest v2 REPORT_DATA. Made by scripts/make_vm_identity_v2_vectors.py; the layouts "
                 "are in its docstring. Nothing at runtime uses v2 yet. Every key is a TEST KEY made from a "
                 "public label and must never be used; every report is synthetic (zero but for REPORT_DATA).",
        "test_keys": {name: {"about": "TEST KEY from a public label. Never use.",
                             "seed_label": TEST_KEY_LABEL + name, "seed_hex": key_seed(name).hex(),
                             "public_key_hex": key_public(name).hex()} for name in TEST_KEYS},
        "constants": {
            "identity_schema": IDENTITY_SCHEMA_V2,
            "host_data_domain_hex": HOST_DATA_DOMAIN_V2.hex(),
            "cmdline_template": vm.CMDLINE_TEMPLATE_V1,
            "assignment_schema": ASSIGNMENT_SCHEMA,
            "assignment_domain_hex": ASSIGNMENT_DOMAIN.hex(),
            "authorized_keys_max": AUTHORIZED_KEYS_MAX,
            "mailbox_magic_hex": MAILBOX_MAGIC.hex(),
            "assign": {"offset": ASSIGN_OFFSET, "kind": KIND_ASSIGN, "schema": ASSIGN_SCHEMA, "body_max": ASSIGN_BODY_MAX},
            "ack": {"offset": ACK_OFFSET, "kind": KIND_ACK, "schema": ACK_SCHEMA, "body_max": ACK_BODY_MAX,
                    "domain_hex": ACK_DOMAIN.hex(), "state_bytes": STATE_BYTE,
                    "no_assignment_sha256": NO_ASSIGNMENT_SHA256},
            "live_report_domain_hex": REPORT_DOMAIN_V2.hex(),
            "report_bytes": REPORT_BYTES,
            "report_data_offset": REPORT_DATA_OFFSET,
        },
        "identities": identities,
        "assignments": assignments,
        "acks": acks,
        "live_attest": live,
        "refused": {
            "identities": _refused_identities(identities["a"], v1),
            "assignments": _refused_assignments(identities, assignments["a-one-key"], v1),
            "assign_bodies": _refused_assign_bodies(assignments["a-one-key"]),
            "acks": _refused_acks(acks, assignments),
            "ack_checks": _refused_ack_checks(acks, assignments),
        },
    }


def render(doc: dict) -> str:
    return json.dumps(doc, indent=1, sort_keys=True) + "\n"


def main(argv: list[str]) -> int:
    text = render(vectors())
    if argv[1:] == ["--write"]:
        FIXTURE.write_text(text)
        return 0
    if argv[1:] == ["--check"]:
        if not FIXTURE.is_file() or FIXTURE.read_text() != text:
            print(f"{FIXTURE.relative_to(ROOT)} differs from the vectors; run --write", file=sys.stderr)
            return 1
        return 0
    if argv[1:]:
        print(__doc__, file=sys.stderr)
        return 2
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
