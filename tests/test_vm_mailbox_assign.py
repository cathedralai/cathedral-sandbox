"""Mailbox kinds 4 and 5 on the host (room-kit/vm/vm_mailbox.py, premade VMs, AB 1033), on the
shared vectors that internal/vmassign reads too (tests/fixtures/vm_identity_v2.json)."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
KIT = ROOT / "room-kit" / "vm"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


M = _load("vm_mailbox_assign_test", KIT / "vm_mailbox.py")
V = json.loads((ROOT / "tests" / "fixtures" / "vm_identity_v2.json").read_text())
GOOD = V["assignments"]["a-one-key"]
GOOD_BODY = GOOD["assign_body_utf8"].encode("ascii")


def vector_slot(header_hex: str, body: str) -> bytes:
    """The fixture's header, its body, zero to the end: the same bytes vectorSlot builds in
    internal/vmassign/record_test.go. Holding each side's writer to them crosses the languages."""
    raw = bytes.fromhex(header_hex) + body.encode("utf-8")
    return raw + bytes(M.SLOT_BYTES - len(raw))


GOOD_SLOT = vector_slot(GOOD["assign_record_header_hex"], GOOD["assign_body_utf8"])
OTHER = V["assignments"]["b-three-keys"]
OTHER_SLOT = vector_slot(OTHER["assign_record_header_hex"], OTHER["assign_body_utf8"])


def flipped(slot: bytes, i: int) -> bytes:
    changed = bytearray(slot)
    changed[i] ^= 1
    return bytes(changed)


def test_constants_equal_the_vectors():
    c = V["constants"]
    assign, ack = c["assign"], c["ack"]
    assert (M.ASSIGN_OFFSET, M.KIND_ASSIGN, M.ASSIGN_SCHEMA, M.RECORD_MAX[M.KIND_ASSIGN]) == \
        (assign["offset"], assign["kind"], assign["schema"], assign["body_max"])
    assert (M.ACK_OFFSET, M.KIND_ACK, M.ACK_SCHEMA, M.RECORD_MAX[M.KIND_ACK]) == \
        (ack["offset"], ack["kind"], ack["schema"], ack["body_max"])
    assert M.ACK_DOMAIN.hex() == ack["domain_hex"] and M.ACK_STATE_BYTE == ack["state_bytes"]
    assert M.NO_ASSIGNMENT_SHA256 == ack["no_assignment_sha256"]
    assert M.MAGIC.hex() == c["mailbox_magic_hex"] and M.ASSIGNMENT_SCHEMA == c["assignment_schema"]
    assert M.AUTHORIZED_KEYS_MAX == c["authorized_keys_max"]
    assert (M.REPORT_DATA_OFFSET, M.SNP_REPORT_BYTES) == (c["report_data_offset"], c["report_bytes"])


@pytest.mark.parametrize("name", sorted(V["assignments"]))
def test_assign_record_written_here_is_the_vector_the_guest_decodes(name):
    want = V["assignments"][name]
    body = want["assign_body_utf8"].encode("ascii")
    slot = vector_slot(want["assign_record_header_hex"], want["assign_body_utf8"])
    assert M.encode_record(M.KIND_ASSIGN, body) == slot
    assert M.decode_record(slot, M.KIND_ASSIGN) == body
    assignment, signature, doc = M.parse_assign_body(body)
    assert assignment.decode("ascii") == want["assignment_utf8"]
    assert signature.hex() == want["signature_hex"]
    identity = V["identities"][want["identity"]]
    assert (doc["vm_id"], doc["identity_sha256"]) == (identity["vm_id"], identity["identity_sha256"])
    assert doc["authorized_keys"].decode("ascii") == want["authorized_keys_utf8"]
    with pytest.raises(M.Torn):
        M.decode_record(slot, M.KIND_ACK)


@pytest.mark.parametrize("name", sorted(V["acks"]))
def test_ack_record_the_guest_writes_decodes_here(name):
    want = V["acks"][name]
    body = want["ack_body_utf8"].encode("ascii")
    slot = vector_slot(want["ack_record_header_hex"], want["ack_body_utf8"])
    assert M.decode_record(slot, M.KIND_ACK) == body
    assert M.encode_record(M.KIND_ACK, body) == slot
    doc = M.parse_ack_body(body)
    assert (doc["state"], doc["assignment_sha256"]) == (want["state"], want["assignment_sha256"])
    blob = bytes.fromhex(want["host_key_blob_hex"])
    assert M.host_key_sha256(blob) == want["host_key_sha256"]
    data = M.ack_report_data(want["state"], want["assignment_sha256"], want["host_key_sha256"])
    assert data.hex() == want["report_data_hex"]
    if want["state"] == "installed":
        M.check_ack_installed(body, want["assignment_sha256"], blob)
    else:
        with pytest.raises(M.Refusal):
            M.check_ack_installed(body, want["assignment_sha256"], blob)


@pytest.mark.parametrize("case", V["refused"]["assign_bodies"], ids=lambda c: c["name"])
def test_refused_assign_bodies(case):
    body = case["assign_body_utf8"].encode("utf-8")
    with pytest.raises(M.Refusal):
        M.parse_assign_body(body)
    with pytest.raises(M.Refusal):
        M.encode_record(M.KIND_ASSIGN, body)


@pytest.mark.parametrize("case", V["refused"]["acks"], ids=lambda c: c["name"])
def test_refused_acks(case):
    with pytest.raises(M.Refusal):
        M.parse_ack_body(case["ack_body_utf8"].encode("utf-8"))


@pytest.mark.parametrize("case", V["refused"]["ack_checks"], ids=lambda c: c["name"])
def test_refused_ack_checks(case):
    body = case["ack_body_utf8"].encode("ascii")
    M.parse_ack_body(body)
    with pytest.raises(M.Refusal):
        M.check_ack_installed(body, case["assignment_sha256"], bytes.fromhex(case["host_key_blob_hex"]))


def test_torn_and_oversize_records():
    for i in range(M.HEADER.size + len(GOOD_BODY)):
        with pytest.raises(M.Torn):
            M.decode_record(flipped(GOOD_SLOT, i), M.KIND_ASSIGN)
    # A header cut short by a crash mid-write: its first n bytes, the rest still zero.
    for n in range(1, M.HEADER.size):
        partial = GOOD_SLOT[:n] + bytes(M.HEADER.size - n) + GOOD_SLOT[M.HEADER.size:]
        if partial != GOOD_SLOT:
            with pytest.raises(M.Torn):
                M.decode_record(partial, M.KIND_ASSIGN)
    over = bytearray(GOOD_SLOT)
    over[9:13] = (M.RECORD_MAX[M.KIND_ASSIGN] + 1).to_bytes(4, "big")
    with pytest.raises(M.Torn):
        M.decode_record(bytes(over), M.KIND_ASSIGN)
    for slot, kind in ((GOOD_SLOT[:-1], M.KIND_ASSIGN), (GOOD_SLOT, M.KIND_ANSWER)):
        with pytest.raises(M.Refusal):
            M.decode_record(slot, kind)
    with pytest.raises(M.Refusal):
        M.encode_record(M.KIND_ASSIGN, GOOD_BODY + b" " * M.RECORD_MAX[M.KIND_ASSIGN])
    assert M.decode_record(bytes(M.SLOT_BYTES), M.KIND_ASSIGN) is None


def test_authorized_keys_is_one_canonical_file():
    three = V["assignments"]["b-three-keys"]["authorized_keys_utf8"]
    assert len(M.check_authorized_keys(three.encode("ascii"))) == 3
    lines = three.splitlines(keepends=True)
    for bad in ("".join(reversed(lines)), lines[0] * 2, lines[0][:-1] + " comment\n",
                lines[0][:-1] + "\r\n", "\n" + lines[0], three[:-1], lines[0] * 200):
        with pytest.raises(M.Refusal):
            M.check_authorized_keys(bad.encode("ascii"))


def _mailbox(tmp_path: Path) -> int:
    path = tmp_path / "mailbox.raw"
    path.write_bytes(bytes(M.MAILBOX_BYTES))
    return os.open(path, os.O_RDWR)


def _slot4(fd: int) -> bytes:
    return os.pread(fd, M.SLOT_BYTES, M.ASSIGN_OFFSET)


def test_write_assign_record_body_first_header_last(tmp_path, monkeypatch):
    fd = _mailbox(tmp_path)
    calls = []
    pwrite, fsync = os.pwrite, os.fsync
    monkeypatch.setattr(M.os, "pwrite", lambda f, data, off: calls.append(off) or pwrite(f, data, off))
    monkeypatch.setattr(M.os, "fsync", lambda f: calls.append("fsync") or fsync(f))
    assert M.write_assign_record(fd, GOOD_BODY) is True
    assert calls == [M.ASSIGN_OFFSET + M.HEADER.size, "fsync", M.ASSIGN_OFFSET, "fsync"]
    whole = os.pread(fd, M.MAILBOX_BYTES, 0)
    end = M.ASSIGN_OFFSET + M.SLOT_BYTES
    assert whole[M.ASSIGN_OFFSET:end] == GOOD_SLOT
    assert whole[:M.ASSIGN_OFFSET] == bytes(M.ASSIGN_OFFSET) and whole[end:] == bytes(M.MAILBOX_BYTES - end)
    # A replay writes nothing; another valid assignment is refused and changes nothing.
    calls.clear()
    assert M.write_assign_record(fd, GOOD_BODY) is False and calls == []
    with pytest.raises(M.Refusal, match="another assignment"):
        M.write_assign_record(fd, OTHER["assign_body_utf8"].encode("ascii"))
    assert _slot4(fd) == GOOD_SLOT


@pytest.mark.parametrize("case", V["refused"]["assign_bodies"], ids=lambda c: c["name"])
def test_a_well_framed_record_this_parser_refuses_is_never_written_over(case, tmp_path):
    raw = case["assign_body_utf8"].encode("utf-8")
    framed = M.HEADER.pack(M.MAGIC, M.KIND_ASSIGN, len(raw), hashlib.sha256(raw).digest()) + raw
    framed += bytes(M.SLOT_BYTES - len(framed))
    assert M.decode_record(framed, M.KIND_ASSIGN) == raw
    fd = _mailbox(tmp_path)
    os.pwrite(fd, framed, M.ASSIGN_OFFSET)
    with pytest.raises(M.Refusal, match="another assignment"):
        M.write_assign_record(fd, GOOD_BODY)
    assert _slot4(fd) == framed


def _write_crashing_before_the_header(fd: int, monkeypatch) -> bytes:
    """write_assign_record(GOOD_BODY) with the host dying after the body fsync: slot 4 as left."""
    pwrite = os.pwrite

    def crash_before_the_header(f, data, off):
        if off == M.ASSIGN_OFFSET:
            raise OSError("the host died after the body fsync")
        return pwrite(f, data, off)

    with monkeypatch.context() as patch:
        patch.setattr(M.os, "pwrite", crash_before_the_header)
        with pytest.raises(OSError):
            M.write_assign_record(fd, GOOD_BODY)
    return _slot4(fd)


def test_a_crash_between_the_fsyncs_leaves_an_empty_slot_then_resumes(tmp_path, monkeypatch):
    fd = _mailbox(tmp_path)
    left = _write_crashing_before_the_header(fd, monkeypatch)
    # Exactly what TestRecordBodyWithoutHeaderIsEmptyNotTorn decodes as empty, not torn.
    assert left == bytes(M.HEADER.size) + GOOD_SLOT[M.HEADER.size:]
    assert M.decode_record(left, M.KIND_ASSIGN) is None
    assert M.write_assign_record(fd, GOOD_BODY) is True and _slot4(fd) == GOOD_SLOT


TORN = {  # slot 4 before the write, and what a guest reads after the body write, before the header
    "a cut header": (GOOD_SLOT[:20] + bytes(M.SLOT_BYTES - 20), M.Torn),
    "another record, a body byte flipped": (flipped(OTHER_SLOT, M.HEADER.size), M.Torn),
    "this record, a body byte flipped": (flipped(GOOD_SLOT, M.HEADER.size), GOOD_BODY),
}


@pytest.mark.parametrize("name", sorted(TORN))
def test_a_torn_frame_is_written_over_and_never_reads_as_another_record(name, tmp_path,
                                                                        monkeypatch):
    before, after_body = TORN[name]
    with pytest.raises(M.Torn):
        M.decode_record(before, M.KIND_ASSIGN)
    fd = _mailbox(tmp_path)
    os.pwrite(fd, before, M.ASSIGN_OFFSET)
    left = _write_crashing_before_the_header(fd, monkeypatch)
    if after_body is M.Torn:
        with pytest.raises(M.Torn):
            M.decode_record(left, M.KIND_ASSIGN)
    else:
        assert M.decode_record(left, M.KIND_ASSIGN) == after_body
    assert M.write_assign_record(fd, GOOD_BODY) is (after_body is M.Torn)
    assert _slot4(fd) == GOOD_SLOT


def test_a_write_that_makes_no_progress_raises(tmp_path, monkeypatch):
    fd = _mailbox(tmp_path)
    calls = []

    def stuck(f, data, off):
        calls.append(off)
        assert len(calls) < 3, "write_assign_record spun on a zero-byte pwrite"
        return 0

    monkeypatch.setattr(M.os, "pwrite", stuck)
    with pytest.raises(OSError, match="no progress"):
        M.write_assign_record(fd, GOOD_BODY)
    assert calls == [M.ASSIGN_OFFSET + M.HEADER.size]


def test_kinds_1_to_3_are_unchanged_and_refuse_4_and_5():
    assert set(M.SLOT_KIND) == {M.STATUS_OFFSET, M.OFFER_OFFSET, M.ANSWER_OFFSET}
    assert set(M.BODY_MAX) == set(M.SCHEMAS) == {M.KIND_STATUS, M.KIND_OFFER, M.KIND_ANSWER}
    for kind in (M.KIND_ASSIGN, M.KIND_ACK):
        with pytest.raises(M.Refusal):
            M.encode_slot(kind, GOOD_BODY)


# ---- assignment_document: the front builds the bytes the slot key signs (piece 5) ---------------

KEY_FILE_REFUSALS = ("the assignment key as an authorized key", "keys not sorted", "a key twice",
                     "a key with a comment", "a key with an option", "no final newline", "CRLF line end",
                     "a blank line", "no keys", "unknown key type")


@pytest.mark.parametrize("name", sorted(V["assignments"]))
def test_assignment_document_equals_the_vectors(name):
    case = V["assignments"][name]
    identity = V["identities"][case["identity"]]["identity_utf8"].encode("ascii")
    raw = M.assignment_document(identity, case["assignment_id"], case["authorized_keys_utf8"].encode("ascii"))
    assert raw == case["assignment_utf8"].encode("ascii")
    assert M.assignment_message(raw).hex() == case["signed_message_hex"]
    assert M.ASSIGNMENT_DOMAIN.hex() == V["constants"]["assignment_domain_hex"]


@pytest.mark.parametrize("name", KEY_FILE_REFUSALS + ("a v1 identity", "uppercase assignment_id"))
def test_assignment_document_refuses_what_the_guest_refuses(name):
    case = next(c for c in V["refused"]["assignments"] if c["name"] == name)
    doc = json.loads(case["assignment_utf8"])
    keys = base64.b64decode(doc["authorized_keys_b64"])
    with pytest.raises(M.Refusal):
        M.assignment_document(case["identity_utf8"].encode("ascii"), doc["assignment_id"], keys)
