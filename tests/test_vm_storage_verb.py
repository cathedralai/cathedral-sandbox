"""AB#1145, VM Hippius storage spec 4.2, 8, 10: `vm-ctl.sh storage <vm_id>` writes mailbox slot 6.
The fake host of test_ab991_vm_runtime. The shared vector is tests/fixtures/vm_storage_record_v1.json;
the guest's reader is internal/vmstorage (its fixture_test.go checks the same bytes)."""
from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from test_ab991_vm_runtime import CTL, host  # noqa: F401  (the fixture)
from test_ab999_vm_rewrap import M, own_vm, put, slot_of
from test_vm_launcher import L, site  # noqa: F401  (the fixture)
from test_vm_pool_assign import _vm_with_old_ack

FIXTURE = json.loads((Path(__file__).resolve().parent / "fixtures" / "vm_storage_record_v1.json").read_text())
VM_ID = FIXTURE["vm_id"]
BODY = FIXTURE["body"].encode()
SECRET = "example-secret-key-not-real-0000"


def canon(doc: dict) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def variant(**changes) -> bytes:
    doc = json.loads(BODY)
    for key, value in changes.items():
        if value is ...:
            del doc[key]
        else:
            doc[key] = value
    return canon(doc)


def run(host, *args, stdin: bytes = b"", extra=None):
    """(exit code, stdout, stderr) as text: the leak checks read all of it."""
    env = {**host.environ, **(extra or {})}
    p = subprocess.run([str(CTL), *args], capture_output=True, input=stdin, env=env, timeout=60)
    return p.returncode, p.stdout.decode("latin-1"), p.stderr.decode("latin-1")


def storage(host, body: bytes, name: str = VM_ID):
    return run(host, "storage", name, stdin=body)


@pytest.fixture
def vm(host):
    assert host.create(VM_ID)[0] == 0
    host.box = own_vm(host, VM_ID)
    return host


@pytest.fixture
def running(vm):
    assert vm.ctl("authorize", VM_ID, str(2**33), "1")[0] == 0
    assert vm.ctl("start", VM_ID, "--generation", "1")[0] == 0
    return vm


def assert_no_leak(*streams: str, body: bytes = BODY):
    for text in streams:
        assert SECRET not in text and (not body or body.decode("latin-1") not in text)


def test_the_vector_is_accepted_and_slot_6_decodes_to_its_bytes(vm):
    before = vm.box.read_bytes()
    code, out, err = storage(vm, BODY)
    assert code == 0, (out, err)
    assert json.loads(out) == {"name": VM_ID, "seq": 1, "written": True}
    assert_no_leak(out, err)
    after = vm.box.read_bytes()
    assert M.decode_record(slot_of(vm.box, M.STORAGE_OFFSET), M.KIND_STORAGE) == BODY
    assert M.STORAGE_OFFSET == 320 << 10 and M.KIND_STORAGE == 6
    slot = slot_of(vm.box, M.STORAGE_OFFSET)
    assert slot[:45] == M.HEADER.pack(M.MAGIC, 6, len(BODY), hashlib.sha256(BODY).digest())
    assert slot[45:45 + len(BODY)] == BODY and not any(slot[45 + len(BODY):])
    cut = M.STORAGE_OFFSET, M.STORAGE_OFFSET + M.SLOT_BYTES
    assert before[:cut[0]] == after[:cut[0]] and before[cut[1]:] == after[cut[1]:]  # slot 6 only


def test_it_works_with_the_vm_running(running):
    code, out, err = storage(running, BODY)
    assert code == 0 and json.loads(out)["written"] is True, (out, err)
    assert M.decode_record(slot_of(running.box, M.STORAGE_OFFSET), M.KIND_STORAGE) == BODY


def test_it_works_with_the_vm_stopped(running):
    assert running.ctl("stop", VM_ID)[0] == 0
    assert running.ctl("status", VM_ID)[1]["state"] != "running"
    code, out, err = storage(running, BODY)
    assert code == 0 and json.loads(out)["written"] is True, (out, err)
    assert M.decode_record(slot_of(running.box, M.STORAGE_OFFSET), M.KIND_STORAGE) == BODY


def long_body() -> bytes:
    return variant(secret_access_key="a" * 5000)


REFUSED = {
    "over 4096 bytes": lambda: BODY + b" " * 5000,
    "empty": lambda: b"",
    "another vm_id": lambda: canon({**json.loads(BODY), "vm_id": "vm-ffffffffffff", "prefix": "vm/vm-ffffffffffff/"}),
    "unsorted keys": lambda: b'{"vm_id":"vm-0123456789ab",' + BODY[1:].replace(b',"vm_id":"vm-0123456789ab"', b"", 1),
    "whitespace": lambda: BODY.replace(b'","', b'", "', 1),
    "trailing newline": lambda: BODY + b"\n",
    "missing field": lambda: variant(region=...),
    "extra field": lambda: variant(extra="x"),
    "seq 0": lambda: variant(seq=0),
    "seq negative": lambda: variant(seq=-1),
    "seq bool": lambda: variant(seq=True),
    "seq string": lambda: variant(seq="1"),
    "seq float": lambda: BODY.replace(b'"seq":1', b'"seq":1.0'),
    "seq over 2**63-1": lambda: variant(seq=2**63),
    "expires_at shape": lambda: variant(expires_at="2026-12-09 12:00:00"),
    "expires_at impossible": lambda: variant(expires_at="2026-02-30T12:00:00Z"),
    "expires_at offset": lambda: variant(expires_at="2026-12-09T12:00:00+00:00"),
    "bad prefix": lambda: variant(prefix="vm/vm-0123456789ab"),
    "prefix of another vm": lambda: variant(prefix="vm/vm-ffffffffffff/"),
    "bad schema": lambda: variant(schema="cathedral.vm.storage/v2"),
    "http endpoint": lambda: variant(endpoint="http://s3.hippius.com"),
    "secret with a space": lambda: variant(secret_access_key="example secret key 000000"),
    "short secret": lambda: variant(secret_access_key="short"),
    "bad bucket": lambda: variant(bucket="Bad_Bucket"),
    "non-ASCII": lambda: variant(region="décentralized").replace(b"\\u00e9", "é".encode()),
    "escaped non-ASCII": lambda: variant(region="décentralized"),
    "not JSON": lambda: b"not json at all",
    "an array": lambda: b"[]",
    "duplicate key": lambda: BODY[:-1] + b',"seq":2}',
}


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_a_bad_body_is_refused_with_nothing_written(case, vm):
    body = REFUSED[case]()
    before = vm.box.read_bytes()
    code, out, err = storage(vm, body)
    assert code != 0, case
    assert json.loads(out)["error"] in ("invalid_storage", "storage_vm_mismatch"), out
    assert vm.box.read_bytes() == before
    assert_no_leak(out, err, body=body)
    for text in (out, err):
        assert "hip_EXAMPLEKEYID0001" not in text and "s3.hippius.com" not in text


def test_a_body_for_another_vm_than_the_one_named_is_refused(vm):
    before = vm.box.read_bytes()
    other = canon({**json.loads(BODY), "vm_id": "vm-ffffffffffff", "prefix": "vm/vm-ffffffffffff/"})
    code, out, err = storage(vm, other)  # the body is valid, the target is not its VM
    assert (code, json.loads(out)["error"]) == (2, "storage_vm_mismatch")
    assert vm.box.read_bytes() == before


def test_a_vm_that_does_not_exist_is_refused(vm):
    code, out, err = storage(vm, canon({**json.loads(BODY), "vm_id": "vm-ffffffffffff", "prefix": "vm/vm-ffffffffffff/"}),
                             "vm-ffffffffffff")
    assert (code, json.loads(out)["error"]) == (5, "not_found")
    assert_no_leak(out, err)


def test_a_vm_without_a_mailbox_is_refused(vm):
    vm.box.unlink()
    code, out, err = storage(vm, BODY)
    assert (code, json.loads(out)["error"]) == (3, "no_mailbox")
    assert not vm.box.exists()
    assert_no_leak(out, err)


def test_the_same_body_twice_writes_once_and_answers_written_both_times(vm):
    assert storage(vm, BODY)[0] == 0
    first = vm.box.read_bytes()
    code, out, err = storage(vm, BODY)
    assert code == 0 and json.loads(out) == {"name": VM_ID, "seq": 1, "written": True}
    assert vm.box.read_bytes() == first
    assert_no_leak(out, err)


def test_the_largest_seq_the_guest_can_read_is_written(vm):
    code, out, err = storage(vm, variant(seq=2**63 - 1))
    assert code == 0 and json.loads(out) == {"name": VM_ID, "seq": 2**63 - 1, "written": True}, (out, err)


def test_a_higher_seq_replaces_the_record(vm):
    assert storage(vm, BODY)[0] == 0
    newer = variant(seq=2, access_key_id="hip_EXAMPLEKEYID0002")
    code, out, _ = storage(vm, newer)
    assert code == 0 and json.loads(out)["seq"] == 2
    assert M.decode_record(slot_of(vm.box, M.STORAGE_OFFSET), M.KIND_STORAGE) == newer


@pytest.mark.parametrize("held,new", [(5, 5), (5, 4), (5, 1)])
def test_a_replayed_older_or_equal_seq_with_other_bytes_is_refused(held, new, vm):
    assert storage(vm, variant(seq=held))[0] == 0
    before = vm.box.read_bytes()
    code, out, err = storage(vm, variant(seq=new, access_key_id="hip_EXAMPLEKEYID0009"))
    assert (code, json.loads(out)["error"]) == (3, "storage_seq_stale")
    assert vm.box.read_bytes() == before
    assert_no_leak(out, err)


def test_an_empty_torn_or_unparseable_slot_is_written_over(vm):
    good = M.encode_record(M.KIND_STORAGE, BODY)
    for junk in (b"\x01" * 45 + b"junk",                      # torn: not a frame
                 good[:45] + b"x" * 10,                       # header of a record, other body
                 M.HEADER.pack(M.MAGIC, 6, 4, hashlib.sha256(b"junk").digest()) + b"junk"):  # framed, not a record
        put(vm.box, M.STORAGE_OFFSET, bytes(M.SLOT_BYTES))
        put(vm.box, M.STORAGE_OFFSET, junk)
        code, out, err = storage(vm, BODY)
        assert code == 0 and json.loads(out)["written"] is True, (junk, out, err)
        assert M.decode_record(slot_of(vm.box, M.STORAGE_OFFSET), M.KIND_STORAGE) == BODY


def test_the_body_part_is_written_before_the_header(vm, monkeypatch):
    calls = []
    real_pwrite, real_fsync = M.os.pwrite, M.os.fsync
    monkeypatch.setattr(M.os, "pwrite", lambda f, data, off: calls.append(off) or real_pwrite(f, data, off))
    monkeypatch.setattr(M.os, "fsync", lambda f: calls.append("fsync") or real_fsync(f))
    fd = M.os.open(vm.box, M.os.O_RDWR)
    try:
        assert M.write_storage_record(fd, BODY) is True
    finally:
        M.os.close(fd)
    assert calls == [M.STORAGE_OFFSET + 45, "fsync", M.STORAGE_OFFSET, "fsync"]


def test_the_broker_path_takes_the_body_on_stdin(vm):
    code, out, err = run(vm, "--from-broker", stdin=BODY, extra={"SSH_ORIGINAL_COMMAND": f"vm-ctl.sh storage {VM_ID}"})
    assert code == 0 and json.loads(out) == {"name": VM_ID, "seq": 1, "written": True}, (out, err)
    assert M.decode_record(slot_of(vm.box, M.STORAGE_OFFSET), M.KIND_STORAGE) == BODY
    assert_no_leak(out, err)


def test_the_broker_path_refuses_a_body_one_byte_over_without_cutting_it(vm):
    # The broker read takes 4096 + 1 bytes: this is refused as a whole, not cut to a body that parses.
    body = BODY + b" " * (4097 - len(BODY))
    before = vm.box.read_bytes()
    code, out, err = run(vm, "--from-broker", stdin=body, extra={"SSH_ORIGINAL_COMMAND": f"storage {VM_ID}"})
    assert code != 0 and json.loads(out)["error"] == "invalid_storage" and "4096" in out
    assert vm.box.read_bytes() == before


def test_launch_leaves_slot_6_alone(site, monkeypatch):  # noqa: F811
    seen = {}
    monkeypatch.setattr(L.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(L, "run", lambda argv, events: seen.update(
        slot5=slot_of(Path(events).parent.parent / "mailbox.raw", M.ACK_OFFSET),
        slot6=slot_of(Path(events).parent.parent / "mailbox.raw", M.STORAGE_OFFSET)) or 0)
    pool, _ = _vm_with_old_ack(site, "vm2", 2, v2=True)  # the launcher zeroes slot 5 of a pool VM
    put(pool / "mailbox.raw", M.STORAGE_OFFSET, M.encode_record(M.KIND_STORAGE, BODY))
    assert L.main([str(pool)]) == 0
    assert seen["slot5"] == bytes(M.SLOT_BYTES)  # positive control: the launch did run its zeroing
    assert M.decode_record(seen["slot6"], M.KIND_STORAGE) == BODY
    assert slot_of(pool / "mailbox.raw", M.STORAGE_OFFSET) == M.encode_record(M.KIND_STORAGE, BODY)
