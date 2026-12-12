"""Key handover: a valid signed approval is the caller's pass on H's two routes (KeyHandoverSuccessor.caller_ok
and the front). Fakes only; keys are throwaways made by the decide fixture."""

from __future__ import annotations

import json
import sys
from datetime import timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "room-kit"))
sys.path.insert(0, str(ROOT / "tests"))

import test_key_handover_decide as td  # noqa: E402
import test_key_handover_successor_routes as sr  # noqa: E402

LOG = "room-receipts: handover successor handover_target_caller_approval"
ENV = dict(sr.ON, ROOM_KEY_HANDOVER_APPROVAL_PUBKEY=td.PUB.hex())
PATHS = ("/handover/prepare", "/handover/receive")


def _route(monkeypatch, env=ENV, ledger=None, now=td.NOW):
    rr, srv, up = sr._serve(monkeypatch, env, ledger=ledger)
    succ = srv.key_handover_successor
    succ._clock = lambda: now
    return rr, srv, up, succ


def _cred(doc=None, signer=td.SIGNER):
    data, sig = td._signed(doc, signer)
    import base64
    return {"approval": base64.b64encode(data).decode(), "approval_sig": base64.b64encode(sig).decode()}


def _body(cred, **extra):
    return json.dumps(dict(cred, **extra)).encode()


def _ok(monkeypatch, **kw):
    rr, srv, up, succ = _route(monkeypatch, **kw)
    return srv, up, succ


def test_caller_ok_right_approval(monkeypatch):
    srv, up, succ = _ok(monkeypatch)
    try:
        assert succ.caller_ok(_body(_cred())) is True
        assert succ.caller_ok(_body(_cred(), nonce="00" * 32, wrap={})) is True  # other fields ignored
        assert srv.lines == [LOG, LOG]
    finally:
        sr._stop(srv, up)


@pytest.mark.parametrize("case", ["signature", "hotel", "build", "chip", "late", "early"])
def test_caller_ok_refuses_a_wrong_approval_and_logs_nothing(monkeypatch, case):
    now = td.NOW
    doc, signer = td._doc(), td.SIGNER
    if case == "signature":
        signer = td.Ed25519PrivateKey.from_private_bytes(b"\x02" * 32)
    elif case == "hotel":
        doc = td._doc(hotel="other")
    elif case == "build":
        doc = td._doc(to_measurement="77" * 48)  # not H's build
    elif case == "chip":
        doc = td._doc(chip_ids=["22" * 64])
    elif case == "late":
        now = td.NOW + timedelta(days=2)
    else:
        now = td.NOW - timedelta(days=2)
    srv, up, succ = _ok(monkeypatch, now=now)
    try:
        assert succ.caller_ok(_body(_cred(doc, signer))) is False
        assert srv.lines == []
    finally:
        sr._stop(srv, up)


def test_caller_ok_missing_settings_fail_closed(monkeypatch):
    for env in (sr.ON, dict(sr.ON, ROOM_KEY_HANDOVER_APPROVAL_PUBKEY="zz"),
                dict(sr.ON, ROOM_KEY_HANDOVER_APPROVAL_PUBKEY="11" * 32)):  # none, bad, wrong key
        srv, up, succ = _ok(monkeypatch, env=env)
        try:
            assert succ.caller_ok(_body(_cred())) is False
            assert srv.lines == []
        finally:
            sr._stop(srv, up)
    srv, up, succ = _ok(monkeypatch)
    try:
        for attr, val in (("sealed", False), ("binding", None), ("hotel", None)):
            old = getattr(succ.ledger, attr, None)
            setattr(succ.ledger, attr, val)
            assert succ.caller_ok(_body(_cred())) is False
            setattr(succ.ledger, attr, old)
        succ.ledger.binding = dict(succ.ledger.binding, chip_id="")
        assert succ.caller_ok(_body(_cred())) is False
        assert srv.lines == []
    finally:
        sr._stop(srv, up)


def test_caller_ok_bad_bodies_and_never_raises(monkeypatch):
    srv, up, succ = _ok(monkeypatch)
    cred = _cred()
    dup = ('{"approval":"%s","approval":"%s","approval_sig":"%s"}' % (cred["approval"], cred["approval"], cred["approval_sig"])).encode()
    try:
        for bad in (None, "text", 5, b"", b"junk", b"[]", b"null", b'{"approval":1,"approval_sig":2}', dup,
                    b'{"approval":"!!","approval_sig":"!!"}', _body({"approval": cred["approval"]}),
                    b"\xff\xfe", b"[" * 100000, _body(cred).ljust(succ.MAX_BODY + 1)):
            assert succ.caller_ok(bad) is False
        succ.ledger = object()  # a broken ledger
        assert succ.caller_ok(_body(cred)) is False
        succ._clock = None
        assert succ.caller_ok(_body(cred)) is False
        assert srv.lines == []
    finally:
        sr._stop(srv, up)


class _NoKeyMiner:
    def authorized(self, presented):
        return False


def _pending(succ):
    return succ.store._priv is not None


def test_miner_hotel_without_bearer_right_approval_gets_past_the_gate_on_both_routes(monkeypatch):
    srv, up, succ = _ok(monkeypatch)
    srv.ledger.miner = _NoKeyMiner()
    try:
        cred = _cred()
        nonce = sr.NONCE.hex()
        status, body, _ = sr._call(srv, "/handover/prepare", raw=_body(cred, nonce=nonce), key=None)
        assert status == 200 and _pending(succ)
        answer = json.loads(body)
        wrap = sr._wrap_for(answer)
        status, body, _ = sr._call(srv, "/handover/receive", raw=_body(cred, nonce=nonce, wrap=wrap), key=None)
        assert status == 200 and "blob" in json.loads(body) and not _pending(succ)
        assert srv.lines.count(LOG) == 2
    finally:
        sr._stop(srv, up)


@pytest.mark.parametrize("path", PATHS)
def test_miner_hotel_without_bearer_wrong_approval_is_401_and_makes_no_pending_key(monkeypatch, path):
    srv, up, succ = _ok(monkeypatch)
    srv.ledger.miner = _NoKeyMiner()
    try:
        other = _cred(td._doc(to_measurement="77" * 48))
        for body in (_body(other, nonce=sr.NONCE.hex(), wrap={}), b"", b"junk", _body({}, nonce=sr.NONCE.hex())):
            assert sr._call(srv, path, raw=body, key=None)[:2] == (401, b'{"error":"unauthorized"}')
        assert not _pending(succ) and srv.lines == []
    finally:
        sr._stop(srv, up)


def test_bearer_path_unchanged_and_credential_fields_are_ignored(monkeypatch):
    srv, up, succ = _ok(monkeypatch)
    try:
        assert sr._prepare(srv)[0] == 200  # bearer, no credential
        cred = _cred()
        assert sr._call(srv, "/handover/prepare", raw=_body(cred, nonce=sr.NONCE2.hex()))[0] == 409  # both pass; the slot is taken (first wins)
        assert sr._call(srv, "/handover/prepare", raw=_body(cred, nonce=sr.NONCE2.hex(), extra=1))[0] == 400
        assert sr._call(srv, "/handover/prepare", raw=b'{"nonce":"%s","approval":1}' % sr.NONCE.hex().encode())[0] == 409
        assert sr._call(srv, "/handover/prepare", {"nonce": sr.NONCE.hex()}, key=b"x" * 32)[0] == 401  # wrong bearer
        assert sr._call(srv, "/handover/prepare", raw=_body(cred), )[0] == 400  # no nonce: refused by the route
    finally:
        sr._stop(srv, up)


def test_size_rule_without_and_with_bearer(monkeypatch):
    srv, up, succ = _ok(monkeypatch)
    try:
        big = _body(_cred()).ljust(succ.MAX_BODY + 1)
        assert sr._call(srv, "/handover/prepare", raw=big, key=None)[:2] == (401, b'{"error":"unauthorized"}')
        assert sr._call(srv, "/handover/receive", raw=big)[:2] == (413, b'{"error":"too_large"}')
    finally:
        sr._stop(srv, up)
