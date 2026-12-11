"""Key-handover successor piece 4: POST /handover/prepare and /handover/receive in room_receipts.py.

Real HTTP front, the old side's own code (handover_decide, handover_wrap), fakes for the SNP reports (the
synthetic AMD chain of test_key_handover_decide) and for the blob root (sealed_data_key.blob_seal).
"""

from __future__ import annotations

import base64
import http.client
import importlib.util
import json
import stat
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / "room-kit"
sys.path.insert(0, str(KIT))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import handover_challenge as hc  # noqa: E402
import handover_decide as hd  # noqa: E402
import handover_prepare as hp  # noqa: E402
import handover_receive as hrx  # noqa: E402
import handover_wrap as hw  # noqa: E402
import test_key_handover_decide as td  # noqa: E402
import test_key_handover_route as tr  # noqa: E402

_spec = importlib.util.spec_from_file_location("sealed_data_key_succ", KIT / "sealed" / "sealed_data_key.py")
kt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(kt)

BEARER = b"k" * 32
HOTEL = td.HOTEL
OLD_KEY = bytes(range(1, 33))
ROOT_NEW = kt.volume_key(bytes(range(0x40, 0x60)), kt.FIELD_SELECT, bytes.fromhex("33" * 32))
NONCE = b"\x07" * 32
NONCE2 = b"\x09" * 32
ON = {"ROOM_KEY_HANDOVER": "1", "ROOM_KEY_HANDOVER_SUCCESSOR": "1"}
b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731


class FakeLedger(tr._Ledger):
    """This successor's own boot: binding, receipt key, boot report; attest() gives a fresh report."""

    def __init__(self, hotel=HOTEL):
        raw = td._binding(hotel=hotel)
        self.binding = json.loads(raw)
        self.raw_binding = raw
        self.key = td.RECEIPT
        self.report, self.certs = td._report(report_data=td._boot_rd(raw))
        self.hotel = hotel
        self.attested = []
        self.fail_attest = False

    def attest(self, report_data):
        if self.fail_attest:
            raise RuntimeError("SECRET-DETAIL")
        self.attested.append(report_data)
        fresh, _ = td._report(report_data=report_data)
        return {"report_b64": b64(fresh), "cert_chain": self.certs}


def _serve(monkeypatch, env, ledger=None, seal_blob=None):
    rr, srv, up = tr._front(monkeypatch, env)
    srv.ledger = ledger or FakeLedger()
    srv.key_handover_successor = rr.start_key_handover_successor(env, srv.key_handover, srv.ledger)
    if srv.key_handover_successor is not None:
        srv.key_handover_successor._seal_blob = seal_blob or _seal_with_root
        lines = []
        srv.key_handover_successor._log = lines.append
        srv.lines = lines
    return rr, srv, up


def _seal_with_root(key, hotel):
    return b64(kt.blob_seal(ROOT_NEW, hotel, bytes(key)))


def _stop(srv, up):
    srv.shutdown()
    up.shutdown()


def _call(srv, path, doc=None, key=BEARER, method="POST", raw=None):
    c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
    h = {"Authorization": "Bearer " + key.decode()} if key else {}
    body = raw if raw is not None else (json.dumps(doc).encode() if doc is not None else b"")
    c.request(method, path, body if method == "POST" else None, h)
    r = c.getresponse()
    return r.status, r.read(), r.getheader("Allow")


def _outcome(*a, **k):
    """The answer, or the kind of drop: the unknown-path fall-through reaches an API that is not there in this
    fixture and the front closes the connection. Both sides of a comparison must do the same."""
    try:
        return _call(*a, **k)
    except (http.client.HTTPException, OSError) as exc:
        return type(exc).__name__


def _json(got):
    assert got[0] == 200, got
    return json.loads(got[1])


def _prepare(srv, nonce=NONCE):
    return _call(srv, "/handover/prepare", {"nonce": nonce.hex()})


def _wrap_for(answer, nonce=NONCE, key=OLD_KEY, hotel=HOTEL):
    pub = bytes.fromhex(answer["successor_pubkey"])
    return hw.build_wrap(bytearray(key), {"hotel": hotel}, pub, nonce)


def _receive(srv, wrap, nonce=NONCE):
    return _call(srv, "/handover/receive", {"nonce": nonce.hex(), "wrap": wrap})


PATHS = ("/handover/prepare", "/handover/receive")


# ---- attachment: flag off, H mark off -> an unknown path -------------------------------------------------


@pytest.mark.parametrize("env", [
    {}, {"ROOM_KEY_HANDOVER": "0", "ROOM_KEY_HANDOVER_SUCCESSOR": "1"},
    {"ROOM_KEY_HANDOVER_SUCCESSOR": "1"},  # the H mark alone does nothing
    {"ROOM_KEY_HANDOVER": "1"},  # flag on, normal mode: no mark
    {"ROOM_KEY_HANDOVER": "1", "ROOM_KEY_HANDOVER_SUCCESSOR": "0"},
    {"ROOM_KEY_HANDOVER": "1", "ROOM_KEY_HANDOVER_SUCCESSOR": ""},
])
def test_not_attached_falls_through_like_an_unknown_path(monkeypatch, env):
    rr, srv, up = _serve(monkeypatch, env)
    try:
        assert srv.key_handover_successor is None
        for path in PATHS:
            for key in (BEARER, None):
                for method in ("POST", "GET"):
                    assert _outcome(srv, path, {"nonce": NONCE.hex()}, key=key, method=method) \
                        == _outcome(srv, "/no/such/path", {"nonce": NONCE.hex()}, key=key, method=method)
    finally:
        _stop(srv, up)


def test_attached_only_with_both_and_does_not_touch_the_old_route(monkeypatch):
    rr, srv, up = _serve(monkeypatch, ON)
    try:
        assert srv.key_handover_successor is not None
        assert srv.key_handover_route is not None
        assert _call(srv, "/handover/challenge")[0] == 200  # the old routes keep their own answers
        assert _call(srv, "/handover", {})[0] in (400, 503)
    finally:
        _stop(srv, up)


# ---- gates -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("path", PATHS)
def test_bearer_method_and_size_gates(monkeypatch, path):
    rr, srv, up = _serve(monkeypatch, ON)
    try:
        for key in (None, b"x" * 32):
            assert _call(srv, path, {"nonce": NONCE.hex()}, key=key) == (401, b'{"error":"unauthorized"}', None)
        assert _call(srv, path, key=None, method="GET")[0] == 401  # auth before method
        assert _call(srv, path, method="GET") == (405, b'{"error":"method_not_allowed"}', "POST")
        big = b'{"nonce":"' + b"a" * (rr.KeyHandoverSuccessor.MAX_BODY + 1) + b'"}'
        assert _call(srv, path, raw=big) == (413, b'{"error":"too_large"}', None)
        assert _call(srv, path, raw=big, key=None)[0] == 401  # auth first
    finally:
        _stop(srv, up)


@pytest.mark.parametrize("path", PATHS)
def test_bad_bodies_are_400_and_burn_nothing(monkeypatch, path):
    rr, srv, up = _serve(monkeypatch, ON)
    try:
        answer = _json(_prepare(srv))
        wrap = _wrap_for(answer)
        good = {"nonce": NONCE.hex()} if path.endswith("prepare") else {"nonce": NONCE.hex(), "wrap": wrap}
        bads = [b"", b"nope", b"[]", b"null", b"\xff\xfe", b'{"nonce":1}',
                json.dumps({**good, "extra": 1}).encode(),
                json.dumps({"nonce": "zz" * 32}).encode(), json.dumps({"nonce": "ab" * 31}).encode(),
                json.dumps({"nonce": NONCE.hex().upper() + "00"}).encode(),
                b'{"nonce":"' + b"ab" * 32 + b'","nonce":"' + b"ab" * 32 + b'"}']
        if path.endswith("receive"):
            bads += [json.dumps({"nonce": NONCE.hex()}).encode(),
                     json.dumps({"nonce": NONCE.hex(), "wrap": "text"}).encode(),
                     json.dumps({"nonce": NONCE.hex(), "wrap": [1]}).encode()]
        for bad in bads:
            assert _call(srv, path, raw=bad)[:2] == (400, b'{"error":"bad_request"}'), bad[:40]
        assert set(srv.lines) == {"room-receipts: handover successor bad_request"}
        # a bad request did not take the pending key
        assert _receive(srv, wrap)[0] == 200
    finally:
        _stop(srv, up)


# ---- the full round trip, old side's own code ------------------------------------------------------------


def test_prepare_answer_passes_the_old_sides_decide_and_receive_gives_the_old_key(monkeypatch):
    ledger = FakeLedger()
    rr, srv, up = _serve(monkeypatch, ON, ledger)
    try:
        answer = _json(_prepare(srv))
        # exactly the /handover fields the successor owns; the carrier adds approval, approval_sig (and certs if null)
        assert set(answer) == {"successor_pubkey", "nonce", "statement_sig", "binding", "boot_report",
                               "fresh_report", "certs"}
        pub = bytes.fromhex(answer["successor_pubkey"])
        assert answer["nonce"] == NONCE.hex()
        assert base64.b64decode(answer["binding"]) == ledger.raw_binding  # canonical bytes, the boot REPORT_DATA commits
        assert base64.b64decode(answer["boot_report"]) == ledger.report
        assert ledger.attested == [hc.report_data(HOTEL, pub, NONCE)]
        # the old guest's own check (handover_decide.decide) accepts it, with the carrier's approval added
        store = td._store()
        store.issue()
        data, sig = td._signed()
        code, details = hd.decide(
            data, sig, td.PUB, td.OWN, HOTEL, td.sf.CHIP_ID, 0, base64.b64decode(answer["boot_report"]),
            base64.b64decode(answer["fresh_report"]), answer["certs"], pub, bytes.fromhex(answer["nonce"]),
            store, lambda: td.NOW, ark_sha256=td.sf.ark_pin(),
            min_tcb={"genoa": {"bl": 12, "tee": 0, "snp": 30, "ucode": 88}},
            own_report_id=td.OWN_REPORT_ID,
            binding_bytes=base64.b64decode(answer["binding"]), statement_sig=base64.b64decode(answer["statement_sig"]))
        assert code == "ok", details
        # the old guest wraps its key (build_wrap), the carrier passes the wrap on, the successor seals it
        wrap = hw.build_wrap(bytearray(OLD_KEY), details, details["successor_pubkey"], details["nonce"])
        got = _json(_receive(srv, wrap))
        assert set(got) == {"blob"}
        assert kt.blob_open(ROOT_NEW, HOTEL, base64.b64decode(got["blob"], validate=True)) == OLD_KEY
        # the key was taken once
        assert _receive(srv, wrap) == (410, b'{"error":"key_unavailable"}', None)
    finally:
        _stop(srv, up)


def test_certs_is_null_when_the_host_gave_none(monkeypatch):
    ledger = FakeLedger()
    ledger.certs = None
    rr, srv, up = _serve(monkeypatch, ON, ledger)
    try:
        assert _json(_prepare(srv))["certs"] is None
    finally:
        _stop(srv, up)


# ---- failures --------------------------------------------------------------------------------------------


def test_wrong_nonce_is_410_and_leaves_the_pending_key(monkeypatch):
    rr, srv, up = _serve(monkeypatch, ON)
    try:
        wrap = _wrap_for(_json(_prepare(srv)))
        assert _receive(srv, wrap, NONCE2) == (410, b'{"error":"key_unavailable"}', None)
        assert _receive(srv, wrap, NONCE)[0] == 200
    finally:
        _stop(srv, up)


def test_receive_without_prepare_is_410(monkeypatch):
    rr, srv, up = _serve(monkeypatch, ON)
    try:
        assert _receive(srv, {"schema": "x"}) == (410, b'{"error":"key_unavailable"}', None)
    finally:
        _stop(srv, up)


def test_expired_key_is_410(monkeypatch):
    rr, srv, up = _serve(monkeypatch, ON)
    try:
        wrap = _wrap_for(_json(_prepare(srv)))
        srv.key_handover_successor.store._exp = 0.001  # monotonic clock is far past this
        assert _receive(srv, wrap) == (410, b'{"error":"key_unavailable"}', None)
        assert srv.key_handover_successor.store._priv is None
    finally:
        _stop(srv, up)


def test_second_prepare_is_409_busy_and_the_first_key_still_receives(monkeypatch):
    rr, srv, up = _serve(monkeypatch, ON)
    try:
        first = _json(_prepare(srv, NONCE))
        busy = _prepare(srv, NONCE2)
        assert busy[0] == 409 and b"handover_busy" in busy[1]
        assert _receive(srv, _wrap_for(first, NONCE), NONCE)[0] == 200
        assert _prepare(srv, NONCE2)[0] == 200        # the slot is free again after the receive
    finally:
        _stop(srv, up)


def test_unopenable_wrap_is_422_and_the_key_is_spent(monkeypatch):
    rr, srv, up = _serve(monkeypatch, ON)
    try:
        answer = _json(_prepare(srv))
        wrap = _wrap_for(answer)
        bad = {**wrap, "ciphertext_b64": b64(b"\0" * 48)} if "ciphertext_b64" in wrap else {"schema": "junk"}
        assert _receive(srv, bad) == (422, b'{"error":"wrap_unopenable"}', None)
        assert _receive(srv, wrap) == (410, b'{"error":"key_unavailable"}', None)
    finally:
        _stop(srv, up)


def test_old_package_is_501_and_the_key_stays(monkeypatch):
    rr, srv, up = _serve(monkeypatch, ON)
    try:
        wrap = _wrap_for(_json(_prepare(srv)))
        with monkeypatch.context() as m:
            m.setattr(hrx, "package_missing", lambda: ["open_dek_x25519(purpose)"])
            assert _receive(srv, wrap) == (501, b'{"error":"package_too_old"}', None)
        assert _receive(srv, wrap)[0] == 200
    finally:
        _stop(srv, up)


def test_blob_tool_failure_is_500_and_the_key_is_wiped(monkeypatch):
    seen = []

    def boom(key, hotel):
        seen.append(key)
        raise RuntimeError("SECRET " + bytes(key).hex())

    rr, srv, up = _serve(monkeypatch, ON, seal_blob=boom)
    try:
        wrap = _wrap_for(_json(_prepare(srv)))
        assert _receive(srv, wrap) == (500, b'{"error":"blob_failed"}', None)
        assert seen and seen[0] == bytearray(32)  # wiped after the failure
        assert srv.lines[-1] == "room-receipts: handover successor blob_failed"
    finally:
        _stop(srv, up)


def test_key_is_wiped_after_success_too(monkeypatch):
    seen = []

    def spy(key, hotel):
        seen.append((key, bytes(key)))
        return _seal_with_root(key, hotel)

    rr, srv, up = _serve(monkeypatch, ON, seal_blob=spy)
    try:
        assert _receive(srv, _wrap_for(_json(_prepare(srv))))[0] == 200
        key, copy = seen[0]
        assert isinstance(key, bytearray) and copy == OLD_KEY and key == bytearray(32)
    finally:
        _stop(srv, up)


def test_not_ready_is_503_and_nothing_is_taken(monkeypatch):
    ledger = FakeLedger()
    rr, srv, up = _serve(monkeypatch, ON, ledger)
    try:
        wrap = _wrap_for(_json(_prepare(srv)))
        ledger.sealed = False  # a level-1 guest has no SNP report
        for path, doc in (("/handover/prepare", {"nonce": NONCE.hex()}),
                          ("/handover/receive", {"nonce": NONCE.hex(), "wrap": wrap})):
            assert _call(srv, path, doc) == (503, b'{"error":"handover_not_ready"}', None)
        ledger.sealed = True
        assert _receive(srv, wrap)[0] == 200  # the pending key was still there
    finally:
        _stop(srv, up)


def test_attest_failure_is_500_prepare_failed_without_detail(monkeypatch, capsys):
    ledger = FakeLedger()
    ledger.fail_attest = True
    rr, srv, up = _serve(monkeypatch, ON, ledger)
    try:
        got = _prepare(srv)
        assert got == (500, b'{"error":"prepare_failed"}', None)
        assert b"SECRET" not in got[1] and "SECRET" not in "".join(srv.lines)
        ledger.fail_attest = False
        assert _prepare(srv, NONCE2)[0] == 200   # the failed prepare did not hold the one slot
    finally:
        _stop(srv, up)


def test_busy_is_409(monkeypatch):
    rr, srv, up = _serve(monkeypatch, ON)
    try:
        route = srv.key_handover_successor
        assert route._busy.acquire(blocking=False)
        try:
            for path in PATHS:
                assert _call(srv, path, {"nonce": NONCE.hex()}) == (409, b'{"error":"handover_busy"}', None)
        finally:
            route._busy.release()
        assert _prepare(srv)[0] == 200
    finally:
        _stop(srv, up)


def test_status_table_has_one_status_per_code():
    rr = importlib.util.module_from_spec(importlib.util.spec_from_file_location("rr_tbl", KIT / "room_receipts.py"))
    rr.__spec__.loader.exec_module(rr)
    table = rr.KeyHandoverSuccessor.STATUS
    for code in ("bad_nonce", "bad_hotel", "hotel_mismatch", "prepare_failed"):  # every PrepareError code
        assert code in table
    for code in ("key_unavailable", "wrap_unopenable", "package_too_old"):  # every ReceiveError code
        assert code in table
    assert all(isinstance(v, int) for v in table.values())


# ---- the real tool call, secret on stdin only ------------------------------------------------------------


def test_seal_with_tool_sends_the_secret_on_stdin_only(tmp_path, monkeypatch):
    rr = importlib.util.module_from_spec(importlib.util.spec_from_file_location("rr_tool", KIT / "room_receipts.py"))
    rr.__spec__.loader.exec_module(rr)
    argvlog = tmp_path / "argv.txt"
    tool = tmp_path / "fake_tool.py"
    tool.write_text(
        f"#!{sys.executable}\nimport importlib.util, sys\n"
        f"open({str(argvlog)!r}, 'w').write(repr(sys.argv) + repr(sorted(__import__('os').environ)))\n"
        f"s = importlib.util.spec_from_file_location('k', {str(KIT / 'sealed' / 'sealed_data_key.py')!r})\n"
        f"k = importlib.util.module_from_spec(s); s.loader.exec_module(k)\n"
        f"k.material = lambda: ({ROOT_NEW!r}, {{}})\n"
        "sys.exit(k.main(sys.argv))\n")
    tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
    key = bytearray(OLD_KEY)
    blob = rr.KeyHandoverSuccessor.seal_with_tool(key, HOTEL, tool=str(tool))
    assert kt.blob_open(ROOT_NEW, HOTEL, base64.b64decode(blob, validate=True)) == OLD_KEY
    seen = argvlog.read_text()
    assert OLD_KEY.hex() not in seen and b64(OLD_KEY) not in seen and "blob-seal" in seen and HOTEL in seen
    for bad_tool in (str(tmp_path / "missing"), "/bin/false"):
        with pytest.raises(RuntimeError) as exc:
            rr.KeyHandoverSuccessor.seal_with_tool(bytearray(OLD_KEY), HOTEL, tool=bad_tool)
        assert str(exc.value) == "blob_failed"


# ---- logs ------------------------------------------------------------------------------------------------


def test_logs_hold_code_words_only(monkeypatch, capsys, caplog):
    rr, srv, up = _serve(monkeypatch, ON)
    secrets_ = [NONCE.hex(), NONCE2.hex(), OLD_KEY.hex(), b64(OLD_KEY)]
    outputs = []
    try:
        answer = _json(_prepare(srv))
        wrap = _wrap_for(answer)
        secrets_ += [answer["successor_pubkey"], answer["statement_sig"], answer["fresh_report"],
                     answer["boot_report"], wrap["ephemeral_public_b64"]]
        outputs.append(_receive(srv, wrap, NONCE2)[1].decode())  # key_unavailable
        outputs.append(_call(srv, "/handover/receive", raw=b"junk")[1].decode())  # bad_request
        got = _json(_receive(srv, wrap))
        secrets_.append(got["blob"])
        outputs.append(_receive(srv, wrap)[1].decode())  # key_unavailable again
    finally:
        _stop(srv, up)
    seen = capsys.readouterr()
    text = seen.out + seen.err + caplog.text + "\n".join(srv.lines + outputs)
    assert not any(s in text for s in secrets_)
    assert set(srv.lines) <= {"room-receipts: handover successor key_unavailable",
                              "room-receipts: handover successor bad_request"}
    assert isinstance(srv.key_handover_successor.store, hp.PrepareStore)
