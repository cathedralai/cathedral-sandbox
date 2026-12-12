"""Sealed replies and salted command digests on the receipts front (Wave 2A, SEC-03).

ROOM_SEALED_REPLIES=1 (with ROOM_SEALED_EXEC=1, sealed guests only) names "sealed_replies" in the binding. A
caller that sends X-Cathedral-Sealed-Reply (an X25519 key it made for the call) on GET logs, GET process logs or
POST exec gets the room API's answer sealed to that key and signed by the receipt key; a kept background exec
keeps only the sealed answer. A sealed exec may carry command_salt_b64 inside its envelope: its receipt then signs
HMAC-SHA256(salt, command), so a relay cannot confirm a guessed command. Off: nothing changes.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import json
import os
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[0] / "room-kit"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The sealed exec tests' fake room API, front and client, reused as they are.
se = _load("sealed_exec_tests_for_replies", HERE / "test_room_kit_sealed_exec.py")
rr = se.rr
vr = se.vr
ROOM = se.ROOM
canonical = se.canonical
LOGS = canonical({"logs": "log-plaintext-5151", "entrypoint": None})
HANDLE = "ab" * 16


def _ledger(tmp_path, monkeypatch, *, replies: bool = True, sealed_exec: bool = True, sealed: bool = True):
    monkeypatch.setattr(rr, "tsm_provider", lambda: "sev_guest" if sealed else None)
    monkeypatch.setattr(rr, "snp_report", se._fake_report)
    box = rr.SealedExec(replies=replies) if sealed_exec else None
    return rr.Ledger("room-a", str(tmp_path / "store"), sealed_exec=box)


@pytest.fixture
def guest(tmp_path, monkeypatch):
    ledger = _ledger(tmp_path, monkeypatch)
    api = se.Api()
    port = se._front(ledger, api.port)
    se._create(ledger)
    return ledger, api, port, se.Client(ledger)


def _key() -> tuple[X25519PrivateKey, str]:
    k = X25519PrivateKey.generate()
    return k, base64.b64encode(k.public_key().public_bytes_raw()).decode()


def _open(ledger, reply: bytes, key: X25519PrivateKey, target: str, room: str = ROOM) -> dict:
    return rr.open_sealed_reply(json.loads(reply), key, ledger.attestation()["binding"], sandbox_id=room, target=target)


# ---------------------------------------------------------------- the flag and the binding

def test_flag_off_leaves_the_binding_as_it_was(tmp_path, monkeypatch) -> None:
    on = _ledger(tmp_path / "on", monkeypatch)
    off = _ledger(tmp_path / "off", monkeypatch, replies=False)
    assert "sealed_replies" not in off.binding
    assert set(on.binding) - set(off.binding) == {"sealed_replies"}
    assert on.binding["sealed_replies"] == {"schema": "cathedral_sealed_replies_v1",
                                            "algorithm": "x25519-hkdf-sha256-aes256gcm-v1",
                                            "header": "X-Cathedral-Sealed-Reply",
                                            "command_digest": "hmac-sha256-salted-v1"}
    assert on.binding_sha256 == hashlib.sha256(canonical(on.binding)).hexdigest()


def test_level1_never_offers_sealed_replies(tmp_path, monkeypatch) -> None:
    ledger = _ledger(tmp_path, monkeypatch, sealed=False)
    assert ledger.sealed_exec is None and "sealed_replies" not in ledger.binding


def test_flag_reads_one_only(monkeypatch) -> None:
    for value, want in (("1", True), ("0", False), ("true", False), ("", False)):
        monkeypatch.setenv("ROOM_SEALED_REPLIES", value)
        assert rr.sealed_replies_wanted() is want
    monkeypatch.delenv("ROOM_SEALED_REPLIES")
    assert rr.sealed_replies_wanted() is False


@pytest.mark.parametrize("route", ["/logs", "/processes/p1/logs?offset=0&limit=10"])
def test_flag_off_a_sealed_reply_header_changes_nothing(tmp_path, monkeypatch, route) -> None:
    ledger = _ledger(tmp_path, monkeypatch, replies=False)
    api = se.Api()
    api.answer = LOGS
    port = se._front(ledger, api.port)
    se._create(ledger)
    _, pub = _key()
    status, _, body = se._request(port, "GET", f"/v1/sandboxes/{ROOM}{route}", headers={"X-Cathedral-Sealed-Reply": pub})
    assert (status, body) == (200, LOGS)


# ---------------------------------------------------------------- logs

@pytest.mark.parametrize("route", ["/logs", "/logs?entrypoint_cursor=", "/processes/p1/logs?offset=0&limit=10"])
def test_logs_come_back_sealed_and_signed(guest, route) -> None:
    ledger, api, port, _ = guest
    api.answer = LOGS
    key, pub = _key()
    path = f"/v1/sandboxes/{ROOM}{route}"
    status, headers, reply = se._request(port, "GET", path, headers={"X-Cathedral-Sealed-Reply": pub})
    assert status == 200, reply
    assert b"log-plaintext-5151" not in reply
    assert set(json.loads(reply)) == {"sealed_reply", "signature_b64"}
    assert "X-Room-Receipt" not in headers  # a read is not signed into the chain, as before
    # The room API got the read as the caller asked it (same path and query).
    assert api.seen[-1][:2] == ("GET", path)
    opened = _open(ledger, reply, key, f"GET {path}")
    assert opened == {"status": 200, "content_type": "application/json", "body": LOGS}
    doc = json.loads(reply)["sealed_reply"]
    assert doc["room_create_receipt_sha256"] == ledger.room_incarnation(ROOM)


class _CountingBox:
    """The real sealed exec box, counting the reads of its replies switch."""

    def __init__(self, box):
        self.__dict__["box"], self.__dict__["reads"] = box, 0

    def __getattr__(self, name):
        if name == "replies":
            self.__dict__["reads"] += 1
        return getattr(self.__dict__["box"], name)


def test_without_the_header_a_request_reads_no_sealed_reply_field(guest) -> None:
    # Task 12d A: the header is looked at first; a request without it runs no new code.
    ledger, api, port, _ = guest
    api.answer = LOGS
    ledger.sealed_exec = _CountingBox(ledger.sealed_exec)
    for path in (f"/v1/sandboxes/{ROOM}/logs", f"/v1/sandboxes/{ROOM}", "/v1/sandboxes"):
        assert se._request(port, "GET", path)[0] == 200
    assert ledger.sealed_exec.reads == 0
    _, pub = _key()
    se._request(port, "GET", f"/v1/sandboxes/{ROOM}/logs", headers={"X-Cathedral-Sealed-Reply": pub})
    assert ledger.sealed_exec.reads >= 1


def test_an_api_error_stays_inside_the_sealed_reply(guest) -> None:
    ledger, api, port, _ = guest
    api.status, api.answer = 404, b'{"error":{"code":"sandbox_not_found","message":"gone"}}'
    key, pub = _key()
    path = f"/v1/sandboxes/{ROOM}/logs"
    status, _, reply = se._request(port, "GET", path, headers={"X-Cathedral-Sealed-Reply": pub})
    assert status == 200 and b"sandbox_not_found" not in reply
    assert _open(ledger, reply, key, f"GET {path}")["status"] == 404


def test_only_the_callers_key_opens_and_only_for_its_own_call(guest) -> None:
    ledger, api, port, _ = guest
    api.answer = LOGS
    key, pub = _key()
    path = f"/v1/sandboxes/{ROOM}/logs"
    _, _, reply = se._request(port, "GET", path, headers={"X-Cathedral-Sealed-Reply": pub})
    with pytest.raises(rr.PlantError):
        _open(ledger, reply, X25519PrivateKey.generate(), f"GET {path}")
    with pytest.raises(rr.PlantError):
        _open(ledger, reply, key, f"GET {path}?entrypoint_cursor=")
    with pytest.raises(rr.PlantError):
        _open(ledger, reply, key, f"GET {path}", room="sbx_other")


def test_a_relay_cannot_seal_a_fake_reply(guest) -> None:
    ledger, api, port, _ = guest
    api.answer = LOGS
    key, pub = _key()
    path = f"/v1/sandboxes/{ROOM}/logs"
    _, _, reply = se._request(port, "GET", path, headers={"X-Cathedral-Sealed-Reply": pub})
    doc = json.loads(reply)
    # Anyone with the caller's public key can seal: without the receipt key's signature it does not open.
    header = {k: doc["sealed_reply"][k] for k in rr.REPLY_HEADER}
    forged = rr.seal_reply(200, "application/json", b'{"logs":"fake"}', header, rr.Ed25519PrivateKey.generate())
    with pytest.raises(rr.PlantError, match="not signed"):
        _open(ledger, canonical(forged), key, f"GET {path}")
    # A changed header field breaks the signature too.
    doc["sealed_reply"]["target"] = "GET /other"
    with pytest.raises(rr.PlantError):
        _open(ledger, canonical(doc), key, "GET /other")


@pytest.mark.parametrize("value", ["", "not-base64", base64.b64encode(bytes(32)).decode(),
                                   base64.b64encode(b"x" * 31).decode()])
def test_a_bad_key_is_refused_unsent(guest, value) -> None:
    _, api, port, _ = guest
    before = len(api.seen)
    status, _, body = se._request(port, "GET", f"/v1/sandboxes/{ROOM}/logs", headers={"X-Cathedral-Sealed-Reply": value})
    assert status == 400 and se._code(body) == "sealed_reply_invalid"
    assert len(api.seen) == before


@pytest.mark.parametrize(("method", "route"), [("GET", "/tar?path=/work"), ("GET", "/stat?path=/"), ("GET", ""),
                                               ("POST", "/sealed-exec"), ("POST", "/files?path=/a")])
def test_a_route_the_front_cannot_seal_is_refused_not_answered_in_plaintext(guest, method, route) -> None:
    _, api, port, _ = guest
    before = len(api.seen)
    _, pub = _key()
    status, _, body = se._request(port, method, f"/v1/sandboxes/{ROOM}{route}", b"{}" if method == "POST" else None,
                                  headers={"X-Cathedral-Sealed-Reply": pub})
    assert status == 400 and se._code(body) == "sealed_reply_unsupported"
    assert len(api.seen) == before


# ---------------------------------------------------------------- plain exec and background exec

EXEC = canonical({"cmd": ["sh", "-c", "echo hi"], "timeout_seconds": 10})


def test_a_plain_exec_answer_comes_back_sealed_and_its_receipt_signs_the_sealed_bytes(guest, tmp_path) -> None:
    ledger, api, port, _ = guest
    key, pub = _key()
    path = f"/v1/sandboxes/{ROOM}/exec"
    status, headers, reply = se._request(port, "POST", path, EXEC, headers={"X-Cathedral-Sealed-Reply": pub})
    assert status == 200, reply
    assert se.OUTPUT.encode() not in reply
    opened = _open(ledger, reply, key, f"POST {path}")
    assert opened["status"] == 200 and opened["body"] == api.answer
    st = se._receipt(headers)["statement"]
    assert st["action"] == "exec" and st["status"] == 200 and st["sealed_reply"] is True
    assert st["result_sha256"] == hashlib.sha256(reply).hexdigest()
    assert st["sealed_reply_sha256"] == hashlib.sha256(canonical(json.loads(reply)["sealed_reply"])).hexdigest()
    # A relay sees the command it carried, as before; the output only sealed.
    assert st["command_sha256"] == hashlib.sha256(canonical(["sh", "-c", "echo hi"])).hexdigest()
    _verify_chain(ledger, tmp_path)


def test_a_room_that_died_under_a_sealed_reply_exec_is_said_in_the_clear(guest) -> None:
    _, api, port, _ = guest
    api.answer = canonical({"exit_code": 137, "stdout": se.OUTPUT, "stderr": "", "room_alive": False,
                            "oom_killed": True, "timed_out": False})
    _, pub = _key()
    _, _, reply = se._request(port, "POST", f"/v1/sandboxes/{ROOM}/exec", EXEC, headers={"X-Cathedral-Sealed-Reply": pub})
    doc = json.loads(reply)
    assert doc["room_alive"] is False and doc["oom_killed"] is True
    assert se.OUTPUT.encode() not in reply


def test_a_kept_background_exec_keeps_only_the_sealed_answer(guest) -> None:
    ledger, _, port, _ = guest
    key, pub = _key()
    path = f"/v1/sandboxes/{ROOM}/exec"
    status, _, reply = se._request(port, "POST", path, EXEC,
                                   headers={"X-Cathedral-Sealed-Reply": pub, "X-Room-Exec-Handle": HANDLE})
    assert status == 200
    held = se._request(port, "GET", f"/v1/sandboxes/{ROOM}/exec/result?handle={HANDLE}")
    assert held[0] == 200 and held[1]["X-Room-Exec-State"] == "done"
    assert held[2] == reply and se.OUTPUT.encode() not in held[2]
    assert _open(ledger, held[2], key, f"POST {path}")["status"] == 200


def test_flag_off_a_plain_exec_with_the_header_answers_as_before(tmp_path, monkeypatch) -> None:
    ledger = _ledger(tmp_path, monkeypatch, replies=False)
    api = se.Api()
    port = se._front(ledger, api.port)
    se._create(ledger)
    _, pub = _key()
    status, headers, reply = se._request(port, "POST", f"/v1/sandboxes/{ROOM}/exec", EXEC,
                                         headers={"X-Cathedral-Sealed-Reply": pub})
    assert (status, reply) == (200, api.answer)
    assert "sealed_reply" not in se._receipt(headers)["statement"]


# ---------------------------------------------------------------- sealed exec: salted digest and background

def _salted_request(salt: bytes) -> dict:
    return {"cmd": se.COMMAND, "env": se.ENV, "stdin": se.STDIN, "cwd": "/work",
            "command_salt_b64": base64.b64encode(salt).decode()}


def test_a_salted_sealed_exec_receipt_signs_the_hmac_not_the_guessable_sha256(guest, tmp_path) -> None:
    ledger, api, port, client = guest
    salt = os.urandom(32)
    doc, answer_key = client.seal(request=_salted_request(salt))
    status, headers, reply = se._post(port, doc)
    assert status == 200, reply
    st = se._receipt(headers)["statement"]
    assert st["command_digest"] == "hmac-sha256-salted-v1"
    assert st["command_sha256"] == hmac.new(salt, canonical(se.COMMAND), hashlib.sha256).hexdigest()
    assert st["command_sha256"] == rr.salted_command_sha256(salt, se.COMMAND)
    assert st["command_sha256"] != hashlib.sha256(canonical(se.COMMAND)).hexdigest()
    # The salt never leaves the front: the room API got the exec without it.
    [(_, _, _, sent)] = api.execs()
    assert "command_salt_b64" not in json.loads(sent)
    assert base64.b64encode(salt) not in sent
    assert client.open(reply, doc, answer_key)["status"] == 200
    _verify_chain(ledger, tmp_path)


def test_the_salt_is_never_written_or_logged(guest, tmp_path, capfd) -> None:
    # Task 12d C: the opened request carries the salt as bytes only from open_sealed_exec to the digest. Nothing
    # on disk (chain, store), nothing on stdout/stderr and nothing the room API got holds it in any spelling.
    _l, api, port, client = guest
    salt = os.urandom(32)
    doc, _ = client.seal(request=_salted_request(salt))
    status, _, _ = se._request(port, "POST", f"/v1/sandboxes/{ROOM}/sealed-exec", canonical(doc))
    assert status == 200
    spellings = [salt, salt.hex().encode(), base64.b64encode(salt), base64.urlsafe_b64encode(salt).rstrip(b"=")]
    out, err = capfd.readouterr()
    written = [p.read_bytes() for p in (tmp_path / "store").rglob("*") if p.is_file()]
    sent = [s[3] for s in api.seen] + [repr(s[2]).encode() for s in api.seen]
    for blob in [out.encode(), err.encode(), *written, *sent]:
        for spelling in spellings:
            assert spelling not in blob
    # A bytes value cannot be written as JSON by mistake: json.dumps refuses it outright.
    with pytest.raises(TypeError):
        json.dumps({"command_salt_b64": salt})


def test_two_salts_give_two_digests_for_one_command(guest) -> None:
    _, _, port, client = guest
    seen = set()
    for _ in range(2):
        doc, _ = client.seal(request=_salted_request(os.urandom(32)))
        _, headers, _ = se._post(port, doc)
        seen.add(se._receipt(headers)["statement"]["command_sha256"])
    assert len(seen) == 2


def test_an_unsalted_sealed_exec_signs_as_before(guest) -> None:
    _, _, port, client = guest
    doc, _ = client.seal()
    _, headers, _ = se._post(port, doc)
    st = se._receipt(headers)["statement"]
    assert "command_digest" not in st
    assert st["command_sha256"] == hashlib.sha256(canonical(se.COMMAND)).hexdigest()


@pytest.mark.parametrize("salt", ["", "AAAA", base64.b64encode(b"x" * 31).decode(), 42, None,
                                  base64.b64encode(b"x" * 32).decode().rstrip("=") + "=="])
def test_a_bad_salt_is_refused_and_nothing_runs(guest, salt) -> None:
    _, api, port, client = guest
    request = {"cmd": se.COMMAND, "command_salt_b64": salt}
    doc, _ = client.seal(request=request)
    status, _, body = se._post(port, doc)
    assert status == 400 and se._code(body) == "sealed_exec_request_invalid"
    assert api.execs() == []


def test_flag_off_a_salt_is_refused_as_any_unknown_field_was(tmp_path, monkeypatch) -> None:
    ledger = _ledger(tmp_path, monkeypatch, replies=False)
    api = se.Api()
    port = se._front(ledger, api.port)
    se._create(ledger)
    client = se.Client(ledger)
    doc, _ = client.seal(request=_salted_request(os.urandom(32)))
    status, _, body = se._post(port, doc)
    assert status == 400 and se._code(body) == "sealed_exec_request_invalid"
    assert api.execs() == []


def test_a_sealed_background_exec_keeps_only_the_sealed_answer(guest) -> None:
    _, _, port, client = guest
    doc, answer_key = client.seal(request=_salted_request(os.urandom(32)))
    status, headers, reply = se._request(port, "POST", f"/v1/sandboxes/{ROOM}/sealed-exec", canonical(doc),
                                         headers={"X-Room-Exec-Handle": HANDLE})
    assert status == 200, reply
    held = se._request(port, "GET", f"/v1/sandboxes/{ROOM}/exec/result?handle={HANDLE}")
    assert held[0] == 200 and held[2] == reply
    assert held[1]["X-Room-Receipt"] == headers["X-Room-Receipt"]
    for secret in se.PLAINTEXT:
        assert secret not in held[2]
    assert client.open(held[2], doc, answer_key)["status"] == 200


def test_a_bad_handle_on_a_sealed_exec_is_refused_before_the_envelope_is_spent(guest) -> None:
    _, api, port, client = guest
    doc, _ = client.seal()
    status, _, _ = se._request(port, "POST", f"/v1/sandboxes/{ROOM}/sealed-exec", canonical(doc),
                               headers={"X-Room-Exec-Handle": "NOT-A-HANDLE"})
    assert status == 400 and api.execs() == []
    status, _, _ = se._post(port, doc)
    assert status == 200  # the same envelope still runs


def test_flag_off_a_handle_on_a_sealed_exec_is_ignored_as_before(tmp_path, monkeypatch) -> None:
    ledger = _ledger(tmp_path, monkeypatch, replies=False)
    api = se.Api()
    port = se._front(ledger, api.port)
    se._create(ledger)
    doc, _ = se.Client(ledger).seal()
    status, _, _ = se._request(port, "POST", f"/v1/sandboxes/{ROOM}/sealed-exec", canonical(doc),
                               headers={"X-Room-Exec-Handle": HANDLE})
    assert status == 200
    held = se._request(port, "GET", f"/v1/sandboxes/{ROOM}/exec/result?handle={HANDLE}")
    assert held[0] == 404


# ---------------------------------------------------------------- the current verifier

def _verify_chain(ledger, tmp_path) -> None:
    att, chain = ledger.attestation(), list(ledger.chain)
    (tmp_path / "att.json").write_text(json.dumps(att))
    (tmp_path / "chain.json").write_text(json.dumps({"receipts": chain, "head": ledger.head}))
    proc = subprocess.run([os.sys.executable, str(KIT / "verify_receipts.py"), "--attestation", str(tmp_path / "att.json"),
                           "--receipts", str(tmp_path / "chain.json"), "--skip-amd", "--require-sealed"],
                          check=False, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
