"""Key-handover route (2C-2a): POST /handover logic and its wiring. Fake hook, no disk, no real key."""

from __future__ import annotations

import base64
import http.client
import importlib.util
import json
import sys
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / "room-kit"
sys.path.insert(0, str(KIT))
sys.path.insert(0, str(ROOT / "tests"))

import handover_route as hr  # noqa: E402
import test_key_handover_decide as td  # noqa: E402
import verify_receipts as vr  # noqa: E402

b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731


def _build(over=None, hook=None, **case):
    """A route and the body that passes every check for the case (decide's own fixture)."""
    kw, store = td._case(**case)
    settings = {"approval_pubkey": kw["approval_pubkey"], "own_measurement": kw["own_measurement"],
                "hotel": kw["hotel"], "chip_id": kw["chip_id"], "own_report_id": kw["own_report_id"],
                "ark_sha256": kw["ark_sha256"], "min_tcb": kw["min_tcb"]}
    settings.update(over or {})
    lines: list[str] = []
    route = hr.HandoverRoute(store, lambda: settings, hook=hook, log=lines.append, clock=kw["clock"])
    route.highest_release = kw["highest_release"]
    doc = {"approval": b64(kw["approval_bytes"]), "approval_sig": b64(kw["approval_sig"]),
           "boot_report": b64(kw["boot_report"]), "fresh_report": b64(kw["fresh_report"]),
           "certs": kw["certs"], "successor_pubkey": kw["successor_pubkey"].hex(), "nonce": kw["nonce"].hex(),
           "binding": b64(kw["binding_bytes"]), "statement_sig": b64(kw["statement_sig"])}
    return route, doc, lines, kw


def _send(route, doc):
    return route.handle(doc if isinstance(doc, bytes) else json.dumps(doc).encode())


def test_ok_calls_the_hook_and_returns_its_answer_and_raises_the_release():
    calls = []

    def hook(details, pub, nonce):
        calls.append((details, pub, nonce))
        return 200, {"wrapped": "fake"}

    route, doc, lines, kw = _build(hook=hook)
    assert route.highest_release == 0
    assert _send(route, doc) == (200, {"wrapped": "fake"})
    details, pub, nonce = calls[0]
    assert details["release"] == 5 and pub == kw["successor_pubkey"] and nonce == kw["nonce"]
    assert route.highest_release == 5
    assert lines == []


def test_default_hook_is_501_not_built_and_the_release_stays():
    route, doc, lines, _ = _build()
    assert _send(route, doc) == (501, {"error": "handover_wrap_not_built"})
    assert route.highest_release == 0
    assert lines == ["room-receipts: handover handover_wrap_not_built"]


def test_hook_failure_or_exception_does_not_raise_the_release():
    route, doc, _, _ = _build(hook=lambda *a: (500, {"error": "quiesce_failed"}))
    assert _send(route, doc)[0] == 500 and route.highest_release == 0

    def boom(*a):
        raise RuntimeError("secret detail")

    route, doc, lines, _ = _build(hook=boom)
    assert _send(route, doc) == (500, {"error": "handover_failed"}) and route.highest_release == 0
    assert "secret" not in repr(lines)
    assert route._busy.acquire(blocking=False)  # the lock is free again


def test_release_watermark_blocks_an_older_approval_after_a_wrap():
    route, doc, _, kw = _build(hook=lambda *a: (200, {}))
    assert _send(route, doc)[0] == 200
    # same approval (release 5) again: a fresh nonce, equal release still passes; a lower one is stale
    kw2, _ = td._case(doc=td._doc(release=4), store=route.store)
    doc2 = dict(doc, approval=b64(kw2["approval_bytes"]), approval_sig=b64(kw2["approval_sig"]))
    assert _send(route, doc2) == (403, {"error": "release_stale"})


def _expired():
    clock = td.Clock()
    store = td._store(clock)
    kw, _ = td._case(store=store)
    clock.t += 61
    return {"store": store}


@pytest.mark.parametrize("over,want", [
    ({"nonce_sent": b"\x08" * 32}, "nonce_unknown"),
    ({"signer": td.Ed25519PrivateKey.from_private_bytes(b"\x02" * 32)}, "approval_invalid"),
    ({"hotel": "other"}, "hotel_mismatch"),
    ({"own": "cd" * 48}, "source_unapproved"),
    ({"own_report_id": "6b" * 32}, "boot_mismatch"),
    ({"doc": td._doc(not_after="2026-12-10T11:00:00Z")}, "window_invalid"),
    ({"release": 6}, "release_stale"),
    ({"doc": td._doc(to_measurement="99" * 48)}, "measurement_unapproved"),
    ({"doc": td._doc(chip_ids=["ee" * 64])}, "chip_mismatch"),
    ({"vmpl": 1}, "attestation_invalid"),
    ({"nonce_for_data": b"\x09" * 32}, "challenge_mismatch"),
    ({"key": bytes(32), "fresh": td._report(report_data=td.hc.report_data(td.HOTEL, bytes(32), td.NONCE))},
     "key_invalid"),
])
def test_each_refusal_code_through_the_route(over, want):
    over = dict(over)
    if "vmpl" in over:
        over["fresh"] = td._report(report_data=td.hc.report_data(td.HOTEL, td.SUCC_KEY, td.NONCE), vmpl=1)
        del over["vmpl"]
    called = []
    route, doc, lines, _ = _build(hook=lambda *a: called.append(1) or (200, {}), **over)
    if "key" in over:
        doc["successor_pubkey"] = bytes(32).hex()
    assert _send(route, doc) == (403, {"error": want})
    assert not called and route.highest_release == (6 if want == "release_stale" else 0)
    assert lines == [f"room-receipts: handover {want}"]


def test_nonce_expired_through_the_route():
    clock = td.Clock()
    store = td._store(clock)
    route, doc, lines, kw = _build(store=store)
    clock.t += 61
    assert _send(route, doc) == (403, {"error": "nonce_expired"})


@pytest.mark.parametrize("certs", [None, {}, "x", ["a"]])
def test_missing_certs_refuse_and_never_touch_the_network(monkeypatch, certs):
    def boom(*a, **k):
        raise AssertionError("network called")
    monkeypatch.setattr(vr, "fetch", boom)
    monkeypatch.setattr(urllib.request, "urlopen", boom)
    route, doc, _, _ = _build()
    doc["certs"] = certs
    status, out = _send(route, doc)
    assert (status, out) == ((403, {"error": "attestation_invalid"}) if not isinstance(certs, (str, list))
                              else (400, {"error": "bad_request"}))


def test_bad_requests_are_400_with_no_detail():
    route, doc, lines, _ = _build()
    bads = [b"", b"not json", b"[]", b"null", b'{"nonce": 1}', b"\xff\xfe",
            json.dumps({**doc, "extra": 1}).encode(),
            json.dumps({k: v for k, v in doc.items() if k != "nonce"}).encode(),
            json.dumps({**doc, "nonce": "zz" * 32}).encode(),
            json.dumps({**doc, "nonce": "ab" * 31}).encode(),
            json.dumps({**doc, "approval": "!!!"}).encode(),
            json.dumps({**doc, "approval": 5}).encode(),
            json.dumps({**doc, "successor_pubkey": "ab" * 31}).encode(),
            json.dumps({**doc, "certs": {**doc["certs"], "extra": "x"}}).encode(),
            json.dumps({**doc, "certs": {"vcek": 5}}).encode(),
            b'{"nonce":"' + b"ab" * 32 + b'","nonce":"' + b"ab" * 32 + b'"}']
    for bad in bads:
        got = route.handle(bad)
        assert got == (400, {"error": "bad_request"}), bad[:40]
    assert set(lines) == {"room-receipts: handover bad_request"}
    # a bad request never burned the nonce
    assert _send(route, doc)[0] == 501


def test_size_cap():
    route, doc, _, _ = _build()
    big = json.dumps({**doc, "approval": "A" * hr.MAX_BODY}).encode()
    assert route.handle(big) == (413, {"error": "too_large"})
    assert route.handle(b" " * hr.MAX_BODY + b"{}")[0] == 413
    edge = b" " * (hr.MAX_BODY - 2) + b"{}"
    assert route.handle(edge) == (400, {"error": "bad_request"})  # exactly at the cap is read, then refused


@pytest.mark.parametrize("over", [
    {"approval_pubkey": b""}, {"approval_pubkey": b"x" * 31}, {"own_measurement": None}, {"hotel": ""},
    {"chip_id": None}, {"ark_sha256": ()}, {"min_tcb": None}, {"min_tcb": {}},
    {"own_report_id": None}, {"own_report_id": ""}, {"own_report_id": "5a" * 31}, {"own_report_id": "5a" * 33},
    {"own_report_id": "5A" * 32}, {"own_report_id": "00" * 32}, {"own_report_id": b"\x5a" * 32},
    {"own_report_id": "zz" * 32},
])
def test_missing_settings_are_503_and_decide_is_never_called(over):
    route, doc, lines, kw = _build(over=over)
    route._decide = lambda *a, **k: pytest.fail("decide called")
    assert _send(route, doc) == (503, {"error": "handover_not_ready"})
    assert route.store.consume(kw["nonce"]) == "ok"  # the nonce was not burned
    assert lines == ["room-receipts: handover handover_not_ready"]


def test_settings_that_raise_or_are_none_are_503():
    route, doc, _, _ = _build()
    route._settings = lambda: None
    assert _send(route, doc)[0] == 503

    def boom():
        raise OSError("x")
    route._settings = boom
    assert _send(route, doc)[0] == 503


def test_second_post_while_one_runs_is_409():
    started, release = threading.Event(), threading.Event()

    def hook(*a):
        started.set()
        assert release.wait(5)
        return 200, {"ok": 1}

    route, doc, lines, _ = _build(hook=hook)
    first = []
    t = threading.Thread(target=lambda: first.append(_send(route, doc)))
    t.start()
    assert started.wait(5)
    assert _send(route, doc) == (409, {"error": "handover_busy"})
    assert route.handle(b"garbage") == (409, {"error": "handover_busy"})
    release.set()
    t.join(5)
    assert first == [(200, {"ok": 1})]
    assert route._busy.acquire(blocking=False)
    route._busy.release()


def test_no_nonce_key_signature_or_report_in_any_log_line(capsys, caplog):
    secrets_ = []
    outputs = []
    for over, hook in [({}, None), ({"hotel": "x"}, None), ({"nonce_sent": b"\x08" * 32}, None),
                       ({"own_report_id": "6b" * 32}, None),
                       ({}, lambda *a: (200, {"w": 1})), ({}, lambda *a: 1 / 0)]:
        route, doc, lines, kw = _build(hook=hook, **over)
        out = _send(route, doc)
        outputs.append(repr(out))
        secrets_ += [doc["nonce"], doc["successor_pubkey"], doc["approval_sig"], doc["approval"],
                     doc["boot_report"], doc["fresh_report"], kw["nonce"].hex().upper(),
                     kw["approval_sig"].hex(), doc["certs"]["vcek"], kw["own_report_id"], td.OWN_REPORT_ID]
        outputs += lines
    seen = capsys.readouterr()
    text = seen.out + seen.err + caplog.text + "\n".join(outputs)
    assert not any(s in text for s in secrets_)


def test_a_failing_log_does_not_change_the_answer():
    route, doc, _, _ = _build()

    def bad_log(line):
        raise OSError("disk")
    route._log = bad_log
    assert _send(route, doc) == (501, {"error": "handover_wrap_not_built"})


# ---- HTTP wiring: room_receipts.py front -------------------------------------------------------


def stop_front(srv, up):
    """Stop a front from _front and its fake upstream. server_close ends the front's health loop and pool scan and
    frees the listening socket; shutdown alone leaves both running for the rest of the pytest process."""
    srv.shutdown()
    srv.server_close()
    up.shutdown()
    up.server_close()


class _Ledger:
    sealed = True
    binding_sha256 = "ab" * 32
    chain: list = []
    lock = threading.Lock()
    owner_key = None
    bootstrap_sha256 = None


def _front(monkeypatch, env, route_factory=None):
    monkeypatch.syspath_prepend(str(KIT))
    spec = importlib.util.spec_from_file_location("kit_room_receipts_2c2a", KIT / "room_receipts.py")
    rr = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rr)
    monkeypatch.setattr(rr.Server, "sev_log", lambda self: ["SEV-SNP"])
    from http.server import BaseHTTPRequestHandler

    class Up(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = b'{"error":{"code":"not_found"}}'
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    up = ThreadingHTTPServer(("127.0.0.1", 0), Up)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    srv = rr.Server(("127.0.0.1", 0), _Ledger(), 1, up.server_address[1], b"k" * 32, "/nonexistent.sock")
    srv.key_handover = rr.start_key_handover(env)
    srv.key_handover_route = (route_factory(rr, srv) if route_factory
                              else rr.start_key_handover_route(env, srv.key_handover, srv.ledger))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return rr, srv, up


def _call(srv, body=b"", key=b"k" * 32, method="POST", path="/handover"):
    c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
    h = {"Authorization": "Bearer " + key.decode()} if key else {}
    c.request(method, path, body if method == "POST" else None, h)
    r = c.getresponse()
    return r.status, r.read()


def test_flag_off_handover_is_an_unknown_path(monkeypatch):
    for env in ({}, {"ROOM_KEY_HANDOVER": "0"}):
        rr, srv, up = _front(monkeypatch, env)
        try:
            assert srv.key_handover_route is None
            assert _call(srv) == _call(srv, path="/no/such/path")
            assert _call(srv, key=None) == _call(srv, key=None, path="/no/such/path")
        finally:
            stop_front(srv, up)


def test_flag_on_without_settings_is_503_not_ready(monkeypatch):
    rr, srv, up = _front(monkeypatch, {"ROOM_KEY_HANDOVER": "1"})
    try:
        assert srv.key_handover_route is not None
        assert _call(srv, b"{}") == (503, b'{"error":"handover_not_ready"}')
    finally:
        stop_front(srv, up)


def test_http_auth_first_then_method_then_body(monkeypatch):
    holder = {}

    def factory(rr, srv):
        route, doc, lines, kw = _build(hook=lambda *a: (200, {"wrapped": "fake"}))
        holder.update(doc=doc, lines=lines)
        return route

    rr, srv, up = _front(monkeypatch, {"ROOM_KEY_HANDOVER": "1"}, factory)
    try:
        assert _call(srv, b"{}", key=None)[0] == 401
        assert _call(srv, b"{}", key=b"x" * 32)[0] == 401
        assert _call(srv, key=None, method="GET")[0] == 401  # 401 before 405
        assert _call(srv, method="GET")[0] == 405
        assert _call(srv, b"junk") == (400, b'{"error":"bad_request"}')
        status, body = _call(srv, json.dumps(holder["doc"]).encode())
        assert (status, json.loads(body)) == (200, {"wrapped": "fake"})
        # the challenge route still works beside it
        assert _call(srv, path="/handover/challenge")[0] in (200, 429)
    finally:
        stop_front(srv, up)


def test_http_size_cap_after_auth(monkeypatch):
    rr, srv, up = _front(monkeypatch, {}, lambda rr, srv: _build()[0])
    try:
        big = b"x" * (256 * 1024 + 1)
        assert _call(srv, big, key=None)[0] == 401
        assert _call(srv, big) == (413, b'{"error":"too_large"}')
    finally:
        stop_front(srv, up)


def test_settings_reader_names(monkeypatch):
    monkeypatch.syspath_prepend(str(KIT))
    rr, srv, up = _front(monkeypatch, {"ROOM_KEY_HANDOVER": "1"})
    try:
        class L(_Ledger):
            hotel = "fra-1"
            binding = {"measurement": "ab" * 48, "chip_id": "cd" * 64}
            report = b"\x00" * 0x140 + b"\x5a" * 32 + b"\x00" * 64
            launch_report_id = rr.Ledger.launch_report_id  # the real helper, not a copy

        env = {"ROOM_KEY_HANDOVER_APPROVAL_PUBKEY": "11" * 32,
               "ROOM_KEY_HANDOVER_MIN_TCB": "genoa:bl=12,tee=0,snp=30,ucode=88"}
        got = rr.key_handover_settings(L(), env)()
        assert got["approval_pubkey"] == b"\x11" * 32 and got["hotel"] == "fra-1"
        assert got["own_measurement"] == "ab" * 48 and got["chip_id"] == "cd" * 64
        assert got["own_report_id"] == "5a" * 32
        L.report = b"\x00" * 0x160  # all zero REPORT_ID: the setting is None, so the route is not ready
        assert rr.key_handover_settings(L(), env)()["own_report_id"] is None
        assert hr.HandoverRoute(None, rr.key_handover_settings(L(), env))._ready() is None
        L.report = b"\x00" * 0x140 + b"\x5a" * 32 + b"\x00" * 64
        assert got["ark_sha256"] == rr.PINNED_AMD_ARK_SHA256 and got["min_tcb"]["genoa"]["snp"] == 30
        route = hr.HandoverRoute(None, rr.key_handover_settings(L(), {}))
        assert route._ready() is None  # no approval key, no floor: not ready
        assert hr.HandoverRoute(None, rr.key_handover_settings(L(), env))._ready() is not None
    finally:
        stop_front(srv, up)


def _flag_blocks(text, flag_re):
    """(start, end) of every top-level `if [ "${FLAG:-0}" = 1 ]; then` ... `\\nfi\\n` block."""
    import re
    return [(m.start(), text.index("\nfi\n", m.start()) + 4)
            for m in re.finditer(r'^if \[ "\$\{' + flag_re + r':-0\}" = 1 \]; then$', text, re.M)]


def _occurrences(text, name):
    out, i = [], text.find(name)
    while i != -1:
        out.append(i)
        i = text.find(name, i + 1)
    return out


def test_install_sh_installs_the_route_modules_only_when_the_flag_is_on():
    text = (KIT / "install.sh").read_text(encoding="utf-8")
    mine = _flag_blocks(text, "ROOM_KEY_HANDOVER")
    anyflag = _flag_blocks(text, "ROOM_[A-Z_]+")
    assert len(mine) >= 2  # the short ROOM_KEYS block and the install block
    inside = lambda pos, blocks: any(a <= pos < b for a, b in blocks)  # noqa: E731
    for name in ("handover_challenge.py", "handover_approval.py", "handover_decide.py", "handover_route.py",
                 "handover_precheck.py", "handover_wrap.py", "handover_hook.py"):
        hits = _occurrences(text, name)
        assert any(inside(h, mine) for h in hits), name
        assert all(inside(h, mine) for h in hits), name  # nowhere outside the flag blocks
    # verify_receipts.py is shared with the VM signer and the attested reseal: it must be in a handover block,
    # and every other mention must still sit behind some flag (never installed unconditionally).
    hits = _occurrences(text, "verify_receipts.py")
    assert any(inside(h, mine) for h in hits)
    assert all(inside(h, anyflag) for h in hits)


# ---- HOLD point 1, part 2a: the binding and the statement signature ride in the request

def _doc_without(*names):
    route, doc, lines, _kw = _build()
    return route, {k: v for k, v in doc.items() if k not in names}, lines


def test_missing_binding_fails_closed_through_decide():
    route, doc, lines = _doc_without("binding")
    assert _send(route, doc) == (403, {"error": "binding_mismatch"})
    assert lines == ["room-receipts: handover binding_mismatch"]


def test_missing_binding_and_signature_fails_closed_through_decide():
    route, doc, _ = _doc_without("binding", "statement_sig")
    assert _send(route, doc) == (403, {"error": "binding_mismatch"})


def test_missing_signature_is_refused_by_decide():
    called = []
    route, doc, _lines, _ = _build(hook=lambda *a: called.append(1) or (200, {}))
    doc.pop("statement_sig")
    assert _send(route, doc) == (403, {"error": "statement_invalid"})
    assert not called and route.highest_release == 0


def test_oversized_binding_is_400_and_does_not_burn_the_nonce():
    route, doc, lines, kw = _build()
    doc["binding"] = b64(b"x" * (hr.MAX_BINDING + 1))
    assert _send(route, doc) == (400, {"error": "bad_request"})
    assert lines == ["room-receipts: handover bad_request"]
    doc["binding"] = b64(kw["binding_bytes"])
    assert _send(route, doc)[0] == 501  # the nonce is still open: the default hook answers


def test_binding_at_the_cap_reaches_decide():
    route, doc, _, _ = _build()
    doc["binding"] = b64(b"x" * hr.MAX_BINDING)
    assert _send(route, doc) == (403, {"error": "binding_mismatch"})


@pytest.mark.parametrize("n", [0, 63, 65, 128])
def test_signature_of_wrong_length_is_refused(n):
    route, doc, _, _ = _build()
    doc["statement_sig"] = b64(b"s" * n) if n else ""
    got = _send(route, doc)
    assert got in ((403, {"error": "statement_invalid"}), (400, {"error": "bad_request"}))
    if n:
        assert got == (403, {"error": "statement_invalid"})


def test_non_base64_binding_or_signature_is_400():
    for name in ("binding", "statement_sig"):
        route, doc, _, _ = _build()
        doc[name] = "!!!"
        assert _send(route, doc) == (400, {"error": "bad_request"})
        doc[name] = 5
        assert _send(route, doc) == (400, {"error": "bad_request"})


def test_statement_for_another_nonce_is_refused():
    other = td.hd.statement_bytes(td.HOTEL, b"\x09" * 32, td.SUCC_KEY)
    called = []
    route, doc, _, _ = _build(hook=lambda *a: called.append(1) or (200, {}), stmt=other)
    assert _send(route, doc) == (403, {"error": "statement_invalid"})
    assert not called


def test_statement_signed_by_another_key_is_refused():
    route, doc, _, _ = _build(stmt_signer=td.OTHER)
    assert _send(route, doc) == (403, {"error": "statement_invalid"})


# 2C-2b task 7a: the hook gets only what decide() proved
K1, N1 = b"\x11" * 32, b"\x22" * 32


def _stub_route(details_extra, hook):
    route, doc, lines, kw = _build(hook=hook)
    base = {"hotel": kw["hotel"], "release": 5}
    route._decide = lambda *a, **k: ("ok", {**base, **details_extra})
    return route, doc, lines, kw


def test_hook_gets_the_key_and_nonce_decide_returned_not_the_body_copy():
    calls = []
    route, doc, lines, kw = _stub_route(
        {"successor_pubkey": K1, "nonce": N1}, lambda d, k, n: calls.append((k, n)) or (200, {}))
    assert doc["successor_pubkey"] != K1.hex() and doc["nonce"] != N1.hex()  # the body holds K2, N2
    assert _send(route, doc)[0] == 200
    assert calls == [(K1, N1)]
    assert route.highest_release == 5


@pytest.mark.parametrize("bad", [
    {}, {"nonce": N1}, {"successor_pubkey": K1},
    {"successor_pubkey": b"\x11" * 31, "nonce": N1},
    {"successor_pubkey": K1, "nonce": b"\x22" * 33},
    {"successor_pubkey": K1.hex(), "nonce": N1},
    {"successor_pubkey": K1, "nonce": N1.hex()},
    {"successor_pubkey": None, "nonce": N1},
])
def test_details_without_a_good_key_or_nonce_is_500_and_the_hook_is_not_called(bad):
    calls = []
    route, doc, lines, _ = _stub_route(bad, lambda *a: calls.append(a) or (200, {}))
    assert _send(route, doc) == (500, {"error": "handover_failed"})
    assert calls == [] and route.highest_release == 0
    assert lines == ["room-receipts: handover handover_failed"]


def test_real_decide_details_carry_the_bytes_that_were_sent():
    seen = []
    route, doc, _, kw = _build(hook=lambda d, k, n: seen.append((d, k, n)) or (200, {}))
    assert _send(route, doc)[0] == 200
    d, k, n = seen[0]
    assert d["successor_pubkey"] == k == bytes.fromhex(doc["successor_pubkey"])
    assert d["nonce"] == n == bytes.fromhex(doc["nonce"])
