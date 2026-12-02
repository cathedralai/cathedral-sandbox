"""Premade VMs piece 7 (sbx-7, AB 1033, VM GA spec r6 2.1, 2.2, R3, R9; r5 3.6, 5.2): the host side
of the hand-over. vm-ctl create --pool makes a v2 identity VM with no login key; vm-ctl assign
writes the assign record into the running VM's slot 4 and waits for the guest's ack in slot 5;
the launcher zeroes slot 5 before every launch of a pool VM. A v1 VM is never touched by any of it.

The fake host of test_ab991_vm_runtime; a thread in this process stands in for the guest's
assign-wait (internal/vmclaim), writing the ack body first and its header last as the guest does."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
import time
from pathlib import Path

import pytest

from test_ab991_vm_runtime import host  # noqa: F401  (the fixture)
from test_ab999_vm_rewrap import M, STATUS_BODY, own_vm, put, slot_of
from test_vm_launcher import L, site  # noqa: F401  (the fixture)

VM = M.vm_measure
KEY_A = "f59c62" + "11" * 29  # an assignment public key: 64 hex
HOST_KEY_SHA = "bf" * 32
KEYS = b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHoDtpqWFYgHInGUaI+YzF7+kVPelQqOMZroOCQpu3bE\n"


def pool_create(host, name="vm1", port="22001", *extra):
    return host.ctl("create", name, "--vcpus", "1", "--mem-gib", "1", "--disk-gib", "8", "--ssh-port", port,
                    *(extra or ("--pool", "--assignment-key", KEY_A)))


def status_body(state: str) -> bytes:
    return VM.canonical({**json.loads(STATUS_BODY), "state": state})


def assign_body(identity: bytes, assignment_id: str = "ab" * 16) -> tuple[bytes, str]:
    """An assign record body for this identity and its assignment's sha256. The signature is a
    placeholder: the host checks shape and binding, the guest checks the signature."""
    raw = M.assignment_document(identity, assignment_id, KEYS)
    body = VM.canonical({"assignment_b64": base64.b64encode(raw).decode(), "schema": M.ASSIGN_SCHEMA,
                         "signature_b64": base64.b64encode(bytes(64)).decode()})
    return body, hashlib.sha256(raw).hexdigest()


def ack_body(state: str, sha: str) -> bytes:
    report = bytearray(M.SNP_REPORT_BYTES)
    report[0x50:0x90] = M.ack_report_data(state, sha, HOST_KEY_SHA)
    return VM.canonical({"assignment_sha256": sha, "host_key_sha256": HOST_KEY_SHA,
                         "report": base64.b64encode(bytes(report)).decode(), "schema": M.ACK_SCHEMA, "state": state})


def write_ack(box: Path, body: bytes) -> None:
    slot = M.encode_record(M.KIND_ACK, body)
    put(box, M.ACK_OFFSET + 45, slot[45:])
    put(box, M.ACK_OFFSET, slot[:45])


class Guest(threading.Thread):
    """assign-wait: once slot 4 holds a record, ack it (respond gives the ack body, or None)."""

    def __init__(self, box: Path, respond):
        super().__init__(daemon=True)
        self.box, self.respond, self.seen = box, respond, None

    def run(self):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            body = M.decode_record(slot_of(self.box, M.ASSIGN_OFFSET), M.KIND_ASSIGN)
            if body:
                self.seen = body
                ack = self.respond(body)
                if ack:
                    write_ack(self.box, ack)
                return
            time.sleep(0.005)


@pytest.fixture
def pool(host):
    """vm1, a pool VM, running generation 1 with its guest `waiting`."""
    assert pool_create(host)[0] == 0
    box = own_vm(host, "vm1")
    assert host.ctl("authorize", "vm1", str(2**33), "1")[0] == 0
    assert host.ctl("start", "vm1", "--generation", "1")[0] == 0
    put(box, M.STATUS_OFFSET, M.encode_slot(M.KIND_STATUS, status_body("waiting")))
    host.box = box
    host.identity = (host.root / "vm1" / "vm-identity.json").read_bytes()
    return host


def assign(host, body: bytes, name: str = "vm1"):
    return host.ctl("assign", name, "--generation", "1", stdin=body.decode("latin-1"))


def installed(body: bytes) -> bytes:
    raw = base64.b64decode(json.loads(body)["assignment_b64"])
    return ack_body("installed", hashlib.sha256(raw).hexdigest())


# ---- create --pool --------------------------------------------------------------------------

def test_pool_create_writes_a_v2_identity_with_no_login_key(host):
    code, vm = pool_create(host)
    assert code == 0, vm
    raw = (host.root / "vm1" / "vm-identity.json").read_bytes()
    doc = VM.parse_identity_v2(raw)
    assert doc["assignment_public_key"] == KEY_A and doc["vm_id"] == vm["vm_id"] and b"ssh-" not in raw
    assert vm["identity_document"] == raw.decode() and vm["identity_sha256"] == hashlib.sha256(raw).hexdigest()
    assert vm["host_data"] == VM.host_data_v2(raw).hex()  # HOST_DATA v2, so a v2 launch never reads as v1
    assert vm["state"] == "created" and vm["assignment"] == {"state": None, "assignment_sha256": None, "matches": False}


@pytest.mark.parametrize("extra,error", [
    (("--pool",), "missing_option"),
    (("--assignment-key", KEY_A), "missing_option"),
    (("--pool", "--assignment-key", KEY_A.upper()), "invalid_assignment_key"),
    (("--pool", "--assignment-key", KEY_A[:62]), "invalid_assignment_key"),
    (("--pool", "--assignment-key", KEY_A, "--ssh-key-file", "/dev/null"), "invalid_option"),
])
def test_pool_create_refusals(host, extra, error):
    code, out = pool_create(host, "vm1", "22001", *extra)
    assert (code, out["error"]) == (2, error) and not (host.root / "vm1").exists()


def test_a_pool_vm_from_the_broker_takes_no_key_on_stdin(host):
    cmd = f"create vm1 --vcpus 1 --mem-gib 1 --disk-gib 8 --ssh-port 22001 --pool --assignment-key {KEY_A}"
    code, out = host.ctl("--from-broker", stdin="ssh-ed25519 AAAA\n", extra={"SSH_ORIGINAL_COMMAND": cmd})
    assert (code, out["error"]) == (2, "invalid_option")
    code, vm = host.ctl("--from-broker", extra={"SSH_ORIGINAL_COMMAND": cmd})
    assert code == 0 and VM.parse_identity_v2(vm["identity_document"].encode())["assignment_public_key"] == KEY_A


# ---- v1 VMs: nothing changes ----------------------------------------------------------------

def test_a_v1_vm_has_no_assignment_view_and_assign_refuses_it(host):
    assert host.create()[0] == 0
    box = own_vm(host, "vm1")
    assert host.ctl("authorize", "vm1", str(2**33), "1")[0] == 0 and host.ctl("start", "vm1")[0] == 0
    put(box, M.STATUS_OFFSET, M.encode_slot(M.KIND_STATUS, status_body("waiting")))
    st = host.ctl("status", "vm1")[1]
    assert "assignment" not in st and VM.parse_identity(st["identity_document"].encode())["version"] == 1
    body, _ = assign_body(VM.identity_document_v2(st["vm_id"], KEY_A, "0" * 64, 4096))
    assert assign(host, body)[1]["error"] == "not_a_pool_vm"
    assert slot_of(box, M.ASSIGN_OFFSET) == bytes(M.SLOT_BYTES) and not (host.root / "vm1" / "assignment.json").exists()


OLD_ACK = ack_body("installed", "cd" * 32)


def _vm_with_old_ack(site, name: str, slot: int, v2: bool) -> tuple[Path, bytes | None]:
    d = site.vm(name, slot=slot)
    identity = None
    if v2:
        manifest = json.loads((d.parent / "bundles" / site.bundle["genoa"] / "manifest.json").read_bytes())
        identity = VM.identity_document_v2("vm-0123456789ab", KEY_A, manifest["base_root_verity"],
                                           manifest["base_root_data_bytes"], salt_hex="0f" * 16)
        (d / "vm-identity.json").write_bytes(identity)
    (d / "mailbox.raw").write_bytes(bytes(M.MAILBOX_BYTES))
    write_ack(d / "mailbox.raw", OLD_ACK)
    return d, identity


def test_the_launcher_zeroes_slot_5_of_a_pool_vm_before_qemu_and_never_a_v1_vm(site, monkeypatch):  # noqa: F811
    seen = {}
    monkeypatch.setattr(L.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(L, "run", lambda argv, events: seen.update(
        argv=argv, slot5=slot_of(Path(events).parent.parent / "mailbox.raw", M.ACK_OFFSET)) or 0)
    v1, _ = _vm_with_old_ack(site, "vm1", 1, v2=False)
    v1_argv = L.build_argv(str(v1))
    assert L.main([str(v1)]) == 0
    assert seen["slot5"] == M.encode_record(M.KIND_ACK, OLD_ACK) and seen["argv"] == v1_argv  # v1: untouched
    pool, identity = _vm_with_old_ack(site, "vm2", 2, v2=True)
    assert L.main([str(pool)]) == 0
    assert seen["slot5"] == bytes(M.SLOT_BYTES)  # zero before QEMU starts
    hd = base64.b64encode(VM.host_data_v2(identity)).decode()
    assert any(o.endswith(f"host-data={hd}") for o in L.snp_qemu.values_of(seen["argv"], "-object"))
    assert VM.CMDLINE_TEMPLATE_V1.replace("{identity_sha256}", hashlib.sha256(identity).hexdigest()) in seen["argv"]
    assert L.main([str(pool), "--print"]) == 0  # --print starts nothing and writes nothing
    write_ack(pool / "mailbox.raw", OLD_ACK)
    assert L.main([str(pool), "--print"]) == 0 and slot_of(pool / "mailbox.raw", M.ACK_OFFSET) != bytes(M.SLOT_BYTES)


# ---- assign -----------------------------------------------------------------------------------

def test_assign_writes_slot_4_and_returns_the_guests_ack(pool):
    body, sha = assign_body(pool.identity)
    guest = Guest(pool.box, installed)
    guest.start()
    code, out = assign(pool, body)
    guest.join(5)
    assert code == 0, out
    assert guest.seen == body and M.decode_record(slot_of(pool.box, M.ASSIGN_OFFSET), M.KIND_ASSIGN) == body
    assert (out["assignment_sha256"], out["written"], out["host_key_sha256"]) == (sha, True, HOST_KEY_SHA)
    assert M.parse_ack_body(base64.b64decode(out["ack_b64"]))["assignment_sha256"] == sha
    assert pool.ctl("status", "vm1")[1]["assignment"] == {"state": "installed", "assignment_sha256": sha, "matches": True}
    stored = json.loads((pool.root / "vm1" / "assignment.json").read_text())
    assert stored["assignment_sha256"] == sha and (pool.root / "vm1" / "assignment.json").stat().st_mode & 0o077 == 0


def test_the_same_body_again_writes_nothing_and_a_different_one_is_refused(pool):
    body, sha = assign_body(pool.identity)
    guest = Guest(pool.box, installed)
    guest.start()
    assert assign(pool, body)[0] == 0
    guest.join(5)
    before = slot_of(pool.box, M.ASSIGN_OFFSET)
    code, out = assign(pool, body)
    assert code == 0 and out["written"] is False and out["assignment_sha256"] == sha
    other, _ = assign_body(pool.identity, "cd" * 16)
    code, out = assign(pool, other)
    assert (code, out["error"]) == (3, "already_assigned")
    assert slot_of(pool.box, M.ASSIGN_OFFSET) == before


def test_a_slow_ack_times_out_and_the_retry_with_the_same_bytes_succeeds(pool):
    """R9: the broker retries the same VM once with the same bytes before quarantine."""
    body, sha = assign_body(pool.identity)
    code, out = pool.ctl("assign", "vm1", stdin=body.decode("latin-1"), extra={"VM_ASSIGN_ACK_WAIT": "0.3"})
    assert (code, out["error"]) == (1, "ack_timeout")
    assert M.decode_record(slot_of(pool.box, M.ASSIGN_OFFSET), M.KIND_ASSIGN) == body  # written once
    write_ack(pool.box, installed(body))
    code, out = assign(pool, body)
    assert code == 0 and out["written"] is False and out["assignment_sha256"] == sha


@pytest.mark.parametrize("state", [None, "open", "new", "claimed", "refused"])
def test_a_guest_that_is_not_waiting_gets_nothing(pool, state):
    """R3: the live status is read right before slot 4 is written; not `waiting` writes nothing."""
    put(pool.box, M.STATUS_OFFSET, M.encode_slot(M.KIND_STATUS, status_body(state)) if state else bytes(M.SLOT_BYTES))
    body, _ = assign_body(pool.identity)
    code, out = assign(pool, body)
    assert (code, out["error"], out["guest_state"]) == (3, "guest_not_waiting", state)
    assert slot_of(pool.box, M.ASSIGN_OFFSET) == bytes(M.SLOT_BYTES)
    assert not (pool.root / "vm1" / "assignment.json").exists()


def test_a_stopped_pool_vm_gets_nothing(pool):
    assert pool.ctl("stop", "vm1", "--generation", "1")[0] == 0
    body, _ = assign_body(pool.identity)
    assert assign(pool, body)[1]["error"] in ("not_running", "stale_generation")
    assert pool.ctl("assign", "vm1", stdin=body.decode("latin-1"))[1]["error"] == "not_running"
    assert slot_of(pool.box, M.ASSIGN_OFFSET) == bytes(M.SLOT_BYTES)


def test_an_assignment_for_another_identity_or_a_bad_body_is_refused(pool):
    assert pool_create(pool, "vm2", "22002")[0] == 0
    other, _ = assign_body((pool.root / "vm2" / "vm-identity.json").read_bytes())
    assert assign(pool, other)[1]["error"] == "assignment_mismatch"
    body, _ = assign_body(pool.identity)
    for bad in (b"", body[:-1], body + b"\n", body.replace(b"cathedral.vm.assign/v1", b"cathedral.vm.assign/v2")):
        assert assign(pool, bad)[1]["error"] == "invalid_assignment"
    assert slot_of(pool.box, M.ASSIGN_OFFSET) == bytes(M.SLOT_BYTES)


def test_a_refused_ack_or_another_assignment_installed_is_refused(pool):
    body, sha = assign_body(pool.identity)
    guest = Guest(pool.box, lambda b: ack_body("refused", sha))
    guest.start()
    code, out = assign(pool, body)
    guest.join(5)
    assert (code, out["error"]) == (3, "assignment_refused")
    st = pool.ctl("status", "vm1")[1]["assignment"]
    assert st["state"] == "refused"  # never ready: readiness needs installed and matches
    write_ack(pool.box, ack_body("installed", "ef" * 32))
    code, out = assign(pool, body)
    assert (code, out["error"], out["ack_assignment_sha256"]) == (3, "assigned_other", "ef" * 32)
    assert pool.ctl("status", "vm1")[1]["assignment"]["matches"] is False


def test_assign_from_the_broker_takes_the_body_on_stdin(pool):
    body, sha = assign_body(pool.identity)
    guest = Guest(pool.box, installed)
    guest.start()
    code, out = pool.ctl("--from-broker", stdin=body.decode("latin-1"),
                         extra={"SSH_ORIGINAL_COMMAND": "vm-ctl.sh assign vm1 --generation 1"})
    guest.join(5)
    assert code == 0 and out["assignment_sha256"] == sha
