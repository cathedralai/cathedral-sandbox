#!/usr/bin/env python3
"""The sealed VM mailbox (AB#999 VM6, VM runtime spec r3 7.5): the 1 MiB raw disk the host and
the guest init share. This file is the one source of the layout and the record and body shapes;
the init's port must agree with tests/fixtures/vm_mailbox_v1.json.

Slots (offsets in bytes; the rest of the file is zero and unused):
  [0, 64 KiB)         status  written by the guest init on every boot (7.2 step 5)
  [64 KiB, 128 KiB)   offer   written by the guest init when its root disk is locked
  [128 KiB, 192 KiB)  answer  written by the host (vm-ctl.sh rewrap), only there
  [192 KiB, 256 KiB)  assign  premade VMs: written by the host, read by the guest
  [256 KiB, 320 KiB)  assign-ack  premade VMs: written by the guest once it installs the assignment
  (kinds 4 and 5: the section at the end of this file)
A slot is empty (its header all zero) or holds one record, written in one write at the slot's
offset: magic b"CVMMBX1\\0" (8) | kind (1) | body length (4, big-endian) | sha256(body) (32) | body.
The body is canonical JSON (vm_measure.canonical, D 8.1), at most 64 KiB minus the 45-byte
header for status and offer, 4096 bytes for the answer.

Everything the guest writes is untrusted. A reader checks the magic, the kind, the length bound
and the sha256 (a mismatch is a torn read: the writer may be mid-write; rewrap reads again); then
a bounded pre-scan refuses any nesting before the parser runs; then the keys must be exactly the
schema's, each with its type and length. Any failure of any kind, after any retries, is an empty
slot (read_slot catches every exception): it never fails status, list or another VM.

Guest rules: the init zeroes the offer slot on every boot that is not waiting for an answer, and
ignores an answer whose offer_sha256 is not its current offer's."""
from __future__ import annotations

import base64
import binascii
import datetime
import hashlib
import json
import os
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vm_measure  # noqa: E402

MAILBOX_BYTES = 1 << 20
SLOT_BYTES = 64 << 10
STATUS_OFFSET, OFFER_OFFSET, ANSWER_OFFSET = 0, 64 << 10, 128 << 10
MAGIC = b"CVMMBX1\0"
HEADER = struct.Struct(">8sBI32s")  # magic, kind, body length, sha256(body): 45 bytes
KIND_STATUS, KIND_OFFER, KIND_ANSWER = 1, 2, 3
SLOT_KIND = {STATUS_OFFSET: KIND_STATUS, OFFER_OFFSET: KIND_OFFER, ANSWER_OFFSET: KIND_ANSWER}
ANSWER_MAX = 4096  # what vm-ctl.sh rewrap takes on stdin; the broker refuses a longer answer too
BODY_MAX = {KIND_STATUS: SLOT_BYTES - HEADER.size, KIND_OFFER: SLOT_BYTES - HEADER.size, KIND_ANSWER: ANSWER_MAX}
SNP_REPORT_BYTES = 1184  # an SEV-SNP attestation report

STATUS_SCHEMA = "cathedral.vm.status/v1"
OFFER_SCHEMA = "cathedral.vm.rewrap-offer/v1"
ANSWER_SCHEMA = "cathedral.vm.rewrap-answer/v1"
HEX64_RE = re.compile(r"[0-9a-f]{64}")
STATE_RE = re.compile(r"[a-z]{1,16}")  # the init's disk state: new, open, locked, tampered, broken
KEY_ID_RE = re.compile(r"[A-Za-z0-9._:-]{1,128}")


def b64(size: int):
    return ("b64", size)


# Each schema's fields: a fixed string, a regex, or ("b64", decoded byte length).
SCHEMAS = {
    KIND_STATUS: {"schema": STATUS_SCHEMA, "state": STATE_RE, "key_id": KEY_ID_RE, "report": b64(SNP_REPORT_BYTES)},
    KIND_OFFER: {"schema": OFFER_SCHEMA, "vm_id": vm_measure.VM_ID_RE, "pubkey": b64(32), "nonce": b64(32),
                 "report": b64(SNP_REPORT_BYTES)},
    KIND_ANSWER: {"schema": ANSWER_SCHEMA, "offer_sha256": HEX64_RE, "epk": b64(32), "nonce": b64(12),
                  "ct": b64(48)},
}


class Refusal(ValueError):
    """A record or a body that is not exactly one of the shapes here."""


class StaleSeq(Refusal):
    """Slot 6 holds a record whose seq is not below the new one."""


class Torn(Refusal):
    """A header or sha256 that does not check: the writer may be mid-write; read again."""


def need(condition: object, message: str, error: type = Refusal) -> None:
    if not condition:
        raise error(message)


# ---- records -------------------------------------------------------------------------------

def encode_slot(kind: int, body: bytes) -> bytes:
    """The whole slot holding one record (zero after the body): what a writer writes in one call."""
    need(kind in BODY_MAX, "unknown record kind")
    need(0 < len(body) <= BODY_MAX[kind], "the body is over its slot's bound")
    return HEADER.pack(MAGIC, kind, len(body), hashlib.sha256(body).digest()) + body + \
        bytes(SLOT_BYTES - HEADER.size - len(body))


def decode_slot(slot: bytes, kind: int) -> bytes | None:
    """The body of the slot's record; None for an empty slot (header all zero). Raises Torn for a
    wrong magic, kind, length or sha256."""
    need(type(slot) is bytes and len(slot) == SLOT_BYTES, "a slot is 64 KiB")
    head = slot[:HEADER.size]
    if not any(head):
        return None
    magic, got_kind, length, digest = HEADER.unpack(head)
    need(magic == MAGIC, "bad magic", Torn)
    need(got_kind == kind, "another record kind", Torn)
    need(0 < length <= BODY_MAX[kind], "a length over the bound", Torn)
    body = slot[HEADER.size:HEADER.size + length]
    need(hashlib.sha256(body).digest() == digest, "the body does not match its sha256", Torn)
    return body


# ---- bodies --------------------------------------------------------------------------------

def prescan(body: bytes, limit: int) -> None:
    """One bounded pass before any parser: a flat object. Strings are printable ASCII (escapes
    tracked), and outside strings there is no '[' or '{' after the opening brace and nothing after
    the closing one. So the parser never sees nesting, whatever the body's size."""
    need(type(body) is bytes and 0 < len(body) <= limit, f"a body is 1 to {limit} bytes")
    need(body[0] == 0x7B, "a body is one JSON object")
    in_string = escaped = False
    end = len(body) - 1
    for i in range(1, len(body)):
        c = body[i]
        if in_string:
            need(0x20 <= c <= 0x7E, "strings are printable ASCII")
            if escaped:
                escaped = False
            elif c == 0x5C:
                escaped = True
            elif c == 0x22:
                in_string = False
        elif c == 0x22:
            in_string = True
        elif c in (0x5B, 0x7B):
            raise Refusal("a body has no nested array or object")
        elif c == 0x7D:
            need(i == end, "nothing follows the closing brace")
    need(not in_string and body[end] == 0x7D, "a body is one closed JSON object")


def _no_duplicates(pairs: list) -> dict:
    doc = {}
    for key, value in pairs:
        need(key not in doc, "a key appears twice")
        doc[key] = value
    return doc


def parse_body(body: bytes, kind: int) -> dict:
    """A canonical body of kind: pre-scanned, parsed, then exactly its schema's keys and values."""
    prescan(body, BODY_MAX[kind])
    try:
        doc = json.loads(body.decode("ascii"), object_pairs_hook=_no_duplicates)
        need(type(doc) is dict and vm_measure.canonical(doc) == body, "not canonical JSON")
    except Refusal:
        raise
    except Exception as exc:  # vm_measure.Refusal, ValueError, RecursionError: all one refusal
        raise Refusal(f"not one canonical JSON object ({type(exc).__name__})") from None
    schema = SCHEMAS[kind]
    need(set(doc) == set(schema), f"fields must be exactly {', '.join(sorted(schema))}")
    for key, rule in schema.items():
        value = doc[key]
        need(type(value) is str, f"{key} is a string")
        if isinstance(rule, str):
            need(value == rule, f"{key} must be {rule}")
        elif isinstance(rule, tuple):
            try:
                raw = base64.b64decode(value, validate=True)
            except (binascii.Error, ValueError):
                raise Refusal(f"{key} is not base64") from None
            need(len(raw) == rule[1] and base64.b64encode(raw).decode("ascii") == value,
                 f"{key} must be the padded base64 of {rule[1]} bytes")
        else:
            need(rule.fullmatch(value), f"{key} does not match {rule.pattern}")
    return doc


def parse_answer(raw: bytes) -> dict:
    """What rewrap takes on stdin: the answer envelope, canonical, at most ANSWER_MAX bytes. These
    exact bytes become the answer record's body."""
    return parse_body(raw, KIND_ANSWER)


def body_sha256(body: bytes) -> str:
    """An offer's name: the sha256 of its body, which holds the report (spec 7.5 step 3, the AAD),
    as in the offer record's header."""
    return hashlib.sha256(body).hexdigest()


# ---- assign and assign-ack, kinds 4 and 5 (premade VMs, AB 1033) -----------------------------
# Its own section and frame code because #822 rewrites the lines above: fold into SLOT_KIND,
# BODY_MAX and SCHEMAS after #822 lands. Layouts and the shared vectors:
# scripts/make_vm_identity_v2_vectors.py and tests/fixtures/vm_identity_v2.json; the guest side is
# internal/vmassign. vm_ctl.py assign writes slot 4 and reads slot 5 through it.

ASSIGN_OFFSET, ACK_OFFSET = 192 << 10, 256 << 10
KIND_ASSIGN, KIND_ACK = 4, 5
# Slot 6 (storage, AB 1145): the host writes it, the guest reads it (internal/vmstorage).
STORAGE_OFFSET = 320 << 10
KIND_STORAGE = 6
RECORD_MAX = {KIND_ASSIGN: 16384, KIND_ACK: 4096, KIND_STORAGE: 4096}
STORAGE_SCHEMA = "cathedral.vm.storage/v1"
ASSIGN_SCHEMA = "cathedral.vm.assign/v1"
ACK_SCHEMA = "cathedral.vm.assign-ack/v1"
ASSIGNMENT_SCHEMA = "cathedral.vm.assignment/v1"
AUTHORIZED_KEYS_MAX = 8192
ACK_DOMAIN = b"cathedral-vm-assign-ack/v1\0"
ACK_STATE_BYTE = {"installed": 0x01, "refused": 0x02}
NO_ASSIGNMENT_SHA256 = "0" * 64  # what a refused ack names when the guest holds no assignment
REPORT_DATA_OFFSET = 0x50
ED25519_BLOB_PREFIX = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"


def encode_record(kind: int, body: bytes) -> bytes:
    """encode_slot for kinds 4 and 5. It refuses a body its parser refuses, so a writer never
    frames a record the reader drops."""
    need(kind in RECORD_MAX, "not an assign, assign-ack or storage record")
    {KIND_ASSIGN: parse_assign_body, KIND_ACK: parse_ack_body, KIND_STORAGE: parse_storage_body}[kind](body)
    return HEADER.pack(MAGIC, kind, len(body), hashlib.sha256(body).digest()) + body + \
        bytes(SLOT_BYTES - HEADER.size - len(body))


def decode_record(slot: bytes, kind: int) -> bytes | None:
    """decode_slot for kinds 4, 5 and 6: None for an empty slot (header all zero), Torn otherwise."""
    need(kind in RECORD_MAX and type(slot) is bytes and len(slot) == SLOT_BYTES, "a slot is 64 KiB")
    head = slot[:HEADER.size]
    if not any(head):
        return None
    magic, got_kind, length, digest = HEADER.unpack(head)
    need(magic == MAGIC and got_kind == kind, "bad magic or another record kind", Torn)
    need(0 < length <= RECORD_MAX[kind], "a length over the bound", Torn)
    body = slot[HEADER.size:HEADER.size + length]
    need(hashlib.sha256(body).digest() == digest, "the body does not match its sha256", Torn)
    return body


def _match(pattern: re.Pattern, value: object, label: str) -> str:
    need(type(value) is str and pattern.fullmatch(value) is not None, f"{label} is invalid")
    return value


def _b64_exact(value: object, label: str) -> bytes:
    """Padded standard base64 in its one canonical spelling."""
    need(type(value) is str, f"{label} is a string")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise Refusal(f"{label} is not base64") from None
    need(base64.b64encode(raw).decode("ascii") == value, f"{label} is not canonical base64")
    return raw


def _document(raw: bytes, label: str, fields: set, schema: str) -> dict:
    """A canonical document (vm_measure.parse_document) with exactly these fields and schema."""
    try:
        doc = vm_measure.parse_document(raw, label)
    except vm_measure.Refusal as exc:
        raise Refusal(str(exc)) from None
    need(set(doc) == fields, f"{label}: fields must be exactly {', '.join(sorted(fields))}")
    need(doc["schema"] == schema, f"{label}: schema must be {schema}")
    return doc


def check_authorized_keys(raw: bytes) -> list[str]:
    """The one canonical key file (vmassign.CheckAuthorizedKeys): 1 to 8192 bytes, each line
    exactly 'type base64' as vm_measure.ssh_public_key gives it, sorted, unique, newline ended."""
    need(type(raw) is bytes and 0 < len(raw) <= AUTHORIZED_KEYS_MAX and raw.endswith(b"\n"),
         "authorized_keys: 1 to 8192 bytes, every line ending in a newline")
    try:
        lines = raw.decode("ascii")[:-1].split("\n")
        # Equality with the normal form refuses comments, options, tabs, CR and blank lines.
        normal = [vm_measure.ssh_public_key(line) if line else None for line in lines]
    except (UnicodeError, vm_measure.Refusal):
        raise Refusal("authorized_keys: a line is not one public key") from None
    need(normal == lines, "authorized_keys: a line is not 'type base64'")
    need(lines == sorted(set(lines)), "authorized_keys: lines must be sorted and unique")
    return lines


def parse_assignment(raw: bytes) -> dict:
    """A canonical assignment (vmassign.ParseAssignment) plus "authorized_keys", the file bytes."""
    fields = {"assignment_id", "authorized_keys_b64", "identity_sha256", "schema", "vm_id"}
    doc = _document(raw, "assignment", fields, ASSIGNMENT_SCHEMA)
    _match(vm_measure.HEX32_RE, doc["assignment_id"], "assignment_id")
    _match(HEX64_RE, doc["identity_sha256"], "identity_sha256")
    _match(vm_measure.VM_ID_RE, doc["vm_id"], "vm_id")
    keys = _b64_exact(doc["authorized_keys_b64"], "authorized_keys_b64")
    check_authorized_keys(keys)
    return {**doc, "authorized_keys": keys}


ASSIGNMENT_DOMAIN = b"cathedral.vm.assignment/v1\0"  # vmassign.AssignmentDomain


def assignment_document(identity_raw: bytes, assignment_id: str, keys_raw: bytes) -> bytes:
    """The canonical assignment of these login keys to this v2 identity (vmassign.AssignmentDocument).

    It refuses what the guest's vmassign.VerifyAssignment would refuse for a good signature: an
    identity that is not v2, a key file that is not canonical, and a key line that holds the
    identity's assignment key (one key, one role). The front signs once per slot key, so an
    assignment the guest refuses would spend the slot for nothing."""
    try:
        identity = vm_measure.parse_identity_v2(identity_raw)
    except vm_measure.Refusal as exc:
        raise Refusal(str(exc)) from None
    _match(vm_measure.HEX32_RE, assignment_id, "assignment_id")
    lines = check_authorized_keys(keys_raw)
    public = bytes.fromhex(identity["assignment_public_key"])
    for line in lines:
        need(public not in base64.b64decode(line.split(" ")[1]), "assignment: the assignment key is in authorized_keys")
    raw = vm_measure.canonical({"assignment_id": assignment_id,
                                "authorized_keys_b64": base64.b64encode(keys_raw).decode("ascii"),
                                "identity_sha256": hashlib.sha256(identity_raw).hexdigest(),
                                "schema": ASSIGNMENT_SCHEMA, "vm_id": identity["vm_id"]})
    parse_assignment(raw)
    return raw


def assignment_message(assignment_raw: bytes) -> bytes:
    """The bytes the identity's assignment key signs (vmassign.AssignmentMessage)."""
    return ASSIGNMENT_DOMAIN + assignment_raw


def parse_assign_body(body: bytes) -> tuple[bytes, bytes, dict]:
    """(assignment bytes, signature, parsed assignment) of an assign body. Shape only: the guest
    checks the signature with its identity's assignment key."""
    need(type(body) is bytes and 0 < len(body) <= RECORD_MAX[KIND_ASSIGN],
         "assign: 1 to 16384 bytes")
    doc = _document(body, "assign", {"assignment_b64", "schema", "signature_b64"}, ASSIGN_SCHEMA)
    assignment = _b64_exact(doc["assignment_b64"], "assignment_b64")
    signature = _b64_exact(doc["signature_b64"], "signature_b64")
    need(len(signature) == 64, "signature_b64 must be 64 bytes")
    return assignment, signature, parse_assignment(assignment)


def host_key_sha256(host_key_blob: bytes) -> str:
    """sha256 of the VM's ssh-ed25519 host key wire blob, as hex."""
    need(type(host_key_blob) is bytes and len(host_key_blob) == len(ED25519_BLOB_PREFIX) + 32
         and host_key_blob.startswith(ED25519_BLOB_PREFIX),
         "host key must be a wire-format Ed25519 blob")
    return hashlib.sha256(host_key_blob).hexdigest()


def ack_report_data(state: object, assignment_sha256: object, host_key_sha256_hex: object) -> bytes:
    """sha512("cathedral-vm-assign-ack/v1\\0" || state byte || assignment sha || host key sha)."""
    need(type(state) is str and state in ACK_STATE_BYTE, "ack state: installed or refused")
    pair = (assignment_sha256, host_key_sha256_hex)
    digests = [bytes.fromhex(_match(HEX64_RE, h, "ack digest")) for h in pair]
    return hashlib.sha512(ACK_DOMAIN + bytes([ACK_STATE_BYTE[state]]) + b"".join(digests)).digest()


def parse_ack_body(body: bytes) -> dict:
    """An ack whose report commits to its own state, assignment and host key. The layout check
    only: the verifier checks the report's AMD signature, measurement, HOST_DATA and REPORT_ID."""
    need(type(body) is bytes and 0 < len(body) <= RECORD_MAX[KIND_ACK], "ack: 1 to 4096 bytes")
    fields = {"assignment_sha256", "host_key_sha256", "report", "schema", "state"}
    doc = _document(body, "ack", fields, ACK_SCHEMA)
    report = _b64_exact(doc["report"], "report")
    need(len(report) == SNP_REPORT_BYTES, "report must be an SNP report")
    want = ack_report_data(doc["state"], doc["assignment_sha256"], doc["host_key_sha256"])
    need(report[REPORT_DATA_OFFSET:REPORT_DATA_OFFSET + 64] == want,
         "ack: the report does not commit to this state, assignment and host key")
    need(doc["state"] != "installed" or doc["assignment_sha256"] != NO_ASSIGNMENT_SHA256,
         "ack: installed must name an assignment")
    return {**doc, "report_bytes": report}


def check_ack_installed(body: bytes, assignment_sha256: str, host_key_blob: bytes) -> dict:
    """The ack says installed, for this assignment, on this host key."""
    doc = parse_ack_body(body)
    need(doc["state"] == "installed" and doc["assignment_sha256"] == assignment_sha256
         and doc["host_key_sha256"] == host_key_sha256(host_key_blob),
         "ack: not installed for this assignment on this host key")
    return doc


def write_assign_record(fd: int, body: bytes) -> bool:
    """Write the assign record into slot 4 of an open mailbox (spec r6 R2). True when written; False
    when slot 4 already holds this record, so a replay writes nothing. Any other well-framed record
    is refused, even one whose body this parser refuses, since a guest parser may differ. An empty
    slot, or one whose frame is torn, is written body first: the body and its zero padding, fsync,
    then the 45-byte header, fsync. Read between the two, by a guest or after a crash, the slot
    still has its old header: an empty one reads empty, and a torn one reads torn (or as this
    record, if that header was already this record's). The guest ignores empty and torn alike and
    keeps polling. It assumes one writer per mailbox: vm-ctl assign writes under the VM's lock."""
    slot = encode_record(KIND_ASSIGN, body)
    try:
        present = decode_record(os.pread(fd, SLOT_BYTES, ASSIGN_OFFSET), KIND_ASSIGN)
    except Torn:  # a frame no guest takes (R2), so it may be written over
        present = None
    if present == body:
        return False
    need(present is None, "slot 4 already holds another assignment")
    body_part, header_part = slot[HEADER.size:], slot[:HEADER.size]
    for offset, part in ((ASSIGN_OFFSET + HEADER.size, body_part), (ASSIGN_OFFSET, header_part)):
        view = memoryview(part)
        while view:
            written = os.pwrite(fd, view, offset + len(part) - len(view))
            need(written > 0, "slot 4: a write made no progress", OSError)
            view = view[written:]
        os.fsync(fd)
    return True


# ---- storage, kind 6 (VM Hippius storage, AB 1145) -------------------------------------------
# The shapes are the guest's, copied from internal/vmstorage/record.go; the shared vector is
# tests/fixtures/vm_storage_record_v1.json.

STORAGE_FIELDS = {"access_key_id", "bucket", "endpoint", "expires_at", "prefix", "region", "schema",
                  "secret_access_key", "seq", "vm_id"}
STORAGE_PATTERNS = {
    "vm_id": re.compile(r"vm-[0-9a-f]{12}"),
    "endpoint": re.compile(r"https://[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+(:[0-9]{1,5})?"),
    "region": re.compile(r"[a-z0-9][a-z0-9-]{0,31}"),
    "bucket": re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]"),
    "access_key_id": re.compile(r"[A-Za-z0-9_-]{8,128}"),
    "secret_access_key": re.compile(r"[A-Za-z0-9/+=_.~-]{16,256}"),  # it goes into an rclone.conf line
    "expires_at": re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"),
}


SEQ_MAX = 2**63 - 1


def parse_storage_body(body: bytes) -> dict:
    """A storage body as vmstorage.ParseRecord takes it. Refusals name a field, never its value:
    the body holds a secret key."""
    need(type(body) is bytes and 0 < len(body) <= RECORD_MAX[KIND_STORAGE], "storage: 1 to 4096 bytes")
    need(all(0x20 <= b <= 0x7E for b in body), "storage: printable ASCII only")
    doc = _document(body, "storage", STORAGE_FIELDS, STORAGE_SCHEMA)
    for field, pattern in STORAGE_PATTERNS.items():
        _match(pattern, doc[field], field)
    # The guest reads seq as an int64: a larger number would be written here and refused there.
    need(type(doc["seq"]) is int and 1 <= doc["seq"] <= SEQ_MAX, "seq must be 1 to 2**63-1")
    need(doc["prefix"] == f"vm/{doc['vm_id']}/", "prefix must be vm/<vm_id>/")
    try:
        datetime.datetime.strptime(doc["expires_at"], "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise Refusal("expires_at is not a real UTC time") from None
    return doc


def write_storage_record(fd: int, body: bytes) -> bool:
    """Write the storage record into slot 6. True when written; False when slot 6 already holds
    these bytes. A valid record with a seq at or above this one and other bytes is refused (a
    replayed older body must not roll the guest back). An empty or torn slot, or a well-framed one
    this parser refuses (the guest drops it too), is written over. Body and padding first, fsync,
    then the header, fsync: a reader between the two sees the old header, never a wrong record.
    One writer per mailbox: vm-ctl storage runs under the VM's lock."""
    slot = encode_record(KIND_STORAGE, body)
    seq = parse_storage_body(body)["seq"]
    try:
        present = decode_record(os.pread(fd, SLOT_BYTES, STORAGE_OFFSET), KIND_STORAGE)
    except Torn:
        present = None
    if present == body:
        return False
    if present is not None:
        try:
            held = parse_storage_body(present)["seq"]
        except Refusal:
            held = 0
        need(held < seq, "storage: slot 6 holds a record with a seq at or above this one", StaleSeq)
    body_part, header_part = slot[HEADER.size:], slot[:HEADER.size]
    for offset, part in ((STORAGE_OFFSET + HEADER.size, body_part), (STORAGE_OFFSET, header_part)):
        view = memoryview(part)
        while view:
            written = os.pwrite(fd, view, offset + len(part) - len(view))
            need(written > 0, "slot 6: a write made no progress", OSError)
            view = view[written:]
        os.fsync(fd)
    return True
