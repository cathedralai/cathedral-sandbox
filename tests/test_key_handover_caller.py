"""Key handover: a valid signed approval is the caller's credential (HandoverRoute.caller_ok and the front).
Fakes only; every key is a throwaway made by the decide fixture."""

from __future__ import annotations

import base64
import json
import sys
from datetime import timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "room-kit"))
sys.path.insert(0, str(ROOT / "tests"))

import handover_route as hr  # noqa: E402
import test_key_handover_decide as td  # noqa: E402
import test_key_handover_route as tr  # noqa: E402

LOG = "room-receipts: handover handover_caller_approval"
FLAG = {"ROOM_KEY_HANDOVER": "1"}


def _only(doc):
    return json.dumps({k: doc[k] for k in ("approval", "approval_sig")}).encode()


def _full(doc):
    return json.dumps(doc).encode()


# ---- HandoverRoute.caller_ok ---------------------------------------------------------------------------


def test_right_approval_is_accepted_with_the_full_body_or_just_the_two_fields():
    route, doc, lines, _ = tr._build()
    assert route.caller_ok(_full(doc)) is True
    assert route.caller_ok(_only(doc)) is True
    assert lines == [LOG, LOG]


def test_caller_ok_does_not_use_the_nonce_or_the_release_mark():
    route, doc, _, kw = tr._build()
    assert route.caller_ok(_full(doc)) is True
    assert route.highest_release == kw["highest_release"]
    assert route.store.consume(kw["nonce"]) == "ok"


@pytest.mark.parametrize(
    "case",
    [
        {"signer": td.Ed25519PrivateKey.from_private_bytes(b"\x02" * 32)},  # bad signature
        {"hotel": "other"},
        {"chip": "22" * 64},
        {"own_report_id": "6b" * 32},  # another launch
        {"now": td.NOW + timedelta(days=2)},  # outside the window
        {"now": td.NOW - timedelta(days=2)},
        {"release": 6},  # stale
        {"own": "cd" * 48},  # source build not listed
    ],
)
def test_wrong_approval_is_refused_and_logs_nothing(case):
    route, doc, lines, _ = tr._build(**case)
    assert route.caller_ok(_full(doc)) is False
    assert lines == []


@pytest.mark.parametrize(
    "over",
    [
        {"approval_pubkey": b""},
        {"own_measurement": None},
        {"hotel": ""},
        {"chip_id": None},
        {"own_report_id": None},
        {"own_report_id": "00" * 32},
        {"ark_sha256": ()},
        {"min_tcb": None},
    ],
)
def test_missing_settings_refuse(over):
    route, doc, lines, _ = tr._build(over=over)
    assert route.caller_ok(_full(doc)) is False
    assert lines == []


def test_settings_that_raise_or_are_none_refuse():
    route, doc, lines, _ = tr._build()
    route._settings = lambda: None
    assert route.caller_ok(_full(doc)) is False

    def boom():
        raise OSError("x")

    route._settings = boom
    assert route.caller_ok(_full(doc)) is False
    assert lines == []


def test_bad_bodies_are_refused():
    route, doc, lines, _ = tr._build()
    a, s = doc["approval"], doc["approval_sig"]
    dup = f'{{"approval": "{a}", "approval": "{a}", "approval_sig": "{s}"}}'.encode()
    huge = base64.b64encode(b"x" * 20000).decode()  # over the 16 KiB approval limit
    bodies = [
        b"",
        b"not json",
        b"[]",
        b"null",
        b'"x"',
        dup,
        json.dumps({"approval": a}).encode(),
        json.dumps({"approval_sig": s}).encode(),
        json.dumps({"approval": "", "approval_sig": s}).encode(),
        json.dumps({"approval": 5, "approval_sig": s}).encode(),
        json.dumps({"approval": a, "approval_sig": "***"}).encode(),
        json.dumps({"approval": huge, "approval_sig": s}).encode(),
        json.dumps({"approval": a, "approval_sig": huge}).encode(),
        _only(doc) + b" " * hr.MAX_BODY,
        b"\xff\xfe",
    ]
    for body in bodies:
        assert route.caller_ok(body) is False, body[:40]
    assert lines == []


def test_caller_ok_never_raises():
    route, doc, lines, _ = tr._build()
    for body in (None, 5, "text", [], object(), bytearray(b"{")):
        assert route.caller_ok(body) is False
    route._log = lambda line: 1 / 0  # a broken log must not change the answer
    assert route.caller_ok(_full(doc)) is True
    route._clock = lambda: 1 / 0
    assert route.caller_ok(_full(doc)) is False
    assert lines == []


def test_the_log_line_holds_only_the_code_word():
    route, doc, lines, kw = tr._build()
    assert route.caller_ok(_full(doc)) is True
    text = "\n".join(lines)
    assert text == LOG
    for secret in (doc["approval"], doc["approval_sig"], kw["own_report_id"], kw["nonce"].hex()):
        assert secret not in text


# ---- the front ------------------------------------------------------------------------------------------


def _front_with_route(monkeypatch, **case):
    held = {}

    def factory(rr, srv):
        calls = []
        route, doc, lines, kw = tr._build(hook=lambda *a: calls.append(a) or (200, {"wrapped": "fake"}), **case)
        held.update(route=route, doc=doc, lines=lines, kw=kw, calls=calls)
        return route

    rr, srv, up = tr._front(monkeypatch, FLAG, factory)
    return rr, srv, up, held


def _open(srv):
    return len(srv.key_handover._open)


def _stop(srv, up):
    srv.shutdown()
    up.shutdown()


CH = "/handover/challenge"


def test_challenge_with_no_bearer_and_a_right_approval_is_200_with_a_nonce(monkeypatch):
    rr, srv, up, held = _front_with_route(monkeypatch)
    try:
        status, body = tr._call(srv, _only(held["doc"]), key=None, path=CH)
        assert status == 200 and len(bytes.fromhex(json.loads(body)["nonce"])) == 32
        assert _open(srv) == 1
        assert held["lines"] == [LOG]
    finally:
        _stop(srv, up)


def test_challenge_with_no_bearer_and_a_wrong_approval_is_401_and_opens_nothing(monkeypatch):
    rr, srv, up, held = _front_with_route(monkeypatch, own_report_id="6b" * 32)
    try:
        bodies = [_only(held["doc"]), b"", b"{}", b"junk", _full(held["doc"])[:50]]
        for body in bodies:
            assert tr._call(srv, body, key=None, path=CH) == (401, b'{"error":"unauthorized"}')
        assert _open(srv) == 0
        assert held["lines"] == []
    finally:
        _stop(srv, up)


def test_challenge_with_a_bearer_and_no_body_is_200_as_today(monkeypatch):
    rr, srv, up, held = _front_with_route(monkeypatch)
    try:
        assert tr._call(srv, b"", path=CH)[0] == 200
        assert tr._call(srv, b"junk", path=CH)[0] == 200  # any body
        assert _open(srv) == 2
        assert held["lines"] == []  # a bearer call is not logged as an approval call
        assert tr._call(srv, b"", key=b"x" * 32, path=CH)[0] == 401
    finally:
        _stop(srv, up)


def test_challenge_limit_still_holds_and_401_does_not_count_against_it(monkeypatch):
    rr, srv, up, held = _front_with_route(monkeypatch)
    try:
        for _ in range(3):
            assert tr._call(srv, b"", path=CH)[0] == 200
        for _ in range(5):
            assert tr._call(srv, b"junk", key=None, path=CH)[0] == 401
        assert _open(srv) == 3
        assert tr._call(srv, _only(held["doc"]), key=None, path=CH)[0] == 200  # the 4th
        assert tr._call(srv, _only(held["doc"]), key=None, path=CH) == (429, b'{"error":"challenge_limit"}')
        assert tr._call(srv, b"", path=CH) == (429, b'{"error":"challenge_limit"}')
    finally:
        _stop(srv, up)


def test_challenge_get_without_bearer_is_401_then_405_with_approval_or_bearer(monkeypatch):
    rr, srv, up, held = _front_with_route(monkeypatch)
    try:
        assert tr._call(srv, key=None, method="GET", path=CH)[0] == 401
        assert tr._call(srv, method="GET", path=CH)[0] == 405
    finally:
        _stop(srv, up)


def test_oversize_challenge_body_is_401_before_the_read_without_a_bearer_413_with_one(monkeypatch):
    rr, srv, up, held = _front_with_route(monkeypatch)
    try:
        big = b" " * (64 * 1024) + _only(held["doc"])
        assert tr._call(srv, big, key=None, path=CH) == (401, b'{"error":"unauthorized"}')
        assert tr._call(srv, big, path=CH) == (413, b'{"error":"too_large"}')
        assert _open(srv) == 0 and held["lines"] == []
        edge = _only(held["doc"]).ljust(64 * 1024)  # exactly at the cap is read, and refused only if wrong
        assert tr._call(srv, edge, key=None, path=CH)[0] == 200
    finally:
        _stop(srv, up)


def test_challenge_without_a_route_object_is_bearer_only(monkeypatch):
    held = {}

    def factory(rr, srv):
        held["doc"] = tr._build()[1]
        return None

    rr, srv, up = tr._front(monkeypatch, FLAG, factory)
    try:
        assert srv.key_handover_route is None and srv.key_handover is not None
        assert tr._call(srv, _only(held["doc"]), key=None, path=CH)[0] == 401
        assert tr._call(srv, b"", path=CH)[0] == 200
    finally:
        _stop(srv, up)


def test_handover_with_no_bearer_and_a_right_approval_reaches_the_route(monkeypatch):
    rr, srv, up, held = _front_with_route(monkeypatch)
    try:
        status, body = tr._call(srv, _full(held["doc"]), key=None)
        assert (status, json.loads(body)) == (200, {"wrapped": "fake"})
        assert len(held["calls"]) == 1
        assert held["lines"][0] == LOG
    finally:
        _stop(srv, up)


def test_handover_with_no_bearer_and_a_wrong_approval_is_401_and_the_nonce_is_kept(monkeypatch):
    rr, srv, up, held = _front_with_route(monkeypatch, release=6)
    try:
        for body in (_full(held["doc"]), b"{}", b"junk", b""):
            assert tr._call(srv, body, key=None) == (401, b'{"error":"unauthorized"}')
        assert tr._call(srv, key=None, method="GET")[0] == 401
        assert held["calls"] == [] and held["lines"] == []
        assert held["route"].store.consume(held["kw"]["nonce"]) == "ok"  # a 401 burned nothing
    finally:
        _stop(srv, up)


def test_handover_with_a_good_approval_but_a_bad_request_is_refused_by_decide_not_401(monkeypatch):
    rr, srv, up, held = _front_with_route(monkeypatch)
    try:
        doc = {**held["doc"], "nonce": "09" * 32}  # unknown nonce: decide refuses, the caller was let in
        status, body = tr._call(srv, _full(doc), key=None)
        assert (status, json.loads(body)) == (403, {"error": "nonce_unknown"})
        assert held["calls"] == []
    finally:
        _stop(srv, up)


def test_handover_with_a_bearer_is_unchanged(monkeypatch):
    rr, srv, up, held = _front_with_route(monkeypatch)
    try:
        assert tr._call(srv, b"junk") == (400, b'{"error":"bad_request"}')
        assert tr._call(srv, _full(held["doc"]))[0] == 200
        assert LOG not in held["lines"]
    finally:
        _stop(srv, up)


class _NoKeyMiner:
    """A miner hotel's front with no installed hotel key: no bearer is accepted, the guest-internal key included."""

    def authorized(self, presented):
        return False


def test_miner_hotel_that_accepts_no_bearer_lets_a_right_approval_in_on_both_routes(monkeypatch):
    # Every customer hotel is a miner hotel: the machine that runs a handover never holds a bearer there. This
    # pins that both routes are answered BEFORE the miner front's own bearer gate, and by approval alone.
    rr, srv, up, held = _front_with_route(monkeypatch)
    srv.ledger.miner = _NoKeyMiner()  # read per request by the handler
    try:
        assert tr._call(srv, b"", path=CH) == (401, b'{"error":"unauthorized"}')  # the internal key is no bearer
        assert tr._call(srv, _full(held["doc"])[:-1]) == (401, b'{"error":"unauthorized"}')  # nor a broken body
        assert _open(srv) == 0 and held["calls"] == [] and held["lines"] == []
        status, body = tr._call(srv, _only(held["doc"]), key=None, path=CH)
        assert status == 200 and len(bytes.fromhex(json.loads(body)["nonce"])) == 32
        assert len(_full(held["doc"])) < 64 * 1024
        over = _full(held["doc"]).ljust(64 * 1024 + 1)  # the miner front reads no body over 64 KiB without a bearer
        assert tr._call(srv, over, key=None) == (401, b'{"error":"unauthorized"}')
        assert held["calls"] == []
        status, body = tr._call(srv, _full(held["doc"]), key=None)
        assert (status, json.loads(body)) == (200, {"wrapped": "fake"})
        assert len(held["calls"]) == 1 and held["lines"] == [LOG, LOG]
    finally:
        _stop(srv, up)


def test_miner_hotel_that_accepts_no_bearer_refuses_a_wrong_approval_on_both_routes(monkeypatch):
    rr, srv, up, held = _front_with_route(monkeypatch, own_report_id="6b" * 32)  # an approval for another launch
    srv.ledger.miner = _NoKeyMiner()
    try:
        assert tr._call(srv, _only(held["doc"]), key=None, path=CH) == (401, b'{"error":"unauthorized"}')
        assert tr._call(srv, _full(held["doc"]), key=None) == (401, b'{"error":"unauthorized"}')
        assert tr._call(srv, _full(held["doc"])) == (401, b'{"error":"unauthorized"}')
        assert _open(srv) == 0 and held["calls"] == [] and held["lines"] == []
        assert held["route"].store.consume(held["kw"]["nonce"]) == "ok"
    finally:
        _stop(srv, up)
