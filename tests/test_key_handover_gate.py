"""Key handover: the door for creates (room_receipts.HandoverGate) and the hook's use of it.

Part 1: the REAL receipts front (room_receipts.Server) in front of a fake room API.
Part 2: the REAL hook with the fake agent and quiesce from test_key_handover_hook.py, and a gate that logs.
"""
from __future__ import annotations

import http.client
import importlib.util
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / "room-kit"
sys.path.insert(0, str(KIT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
_spec = importlib.util.spec_from_file_location("room_receipts_gate_t", KIT / "room_receipts.py")
rr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rr)

import test_key_handover_hook as th  # noqa: E402  (fake agent, fake quiesce)

KEY = b"k" * 32
AUTH = {"Authorization": "Bearer " + KEY.decode(), "Content-Type": "application/json"}


class FakeApi:
    """Records every request. A POST create can be held (hold) until release; its room then exists (rooms)."""

    def __init__(self):
        self.seen = []
        self.rooms = []
        self.entered = threading.Event()
        self.release = threading.Event()
        self.release.set()
        api = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _answer(self, doc):
                out = json.dumps(doc).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(out)

            def _any(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                api.seen.append((self.command, self.path))
                if self.command == "POST" and self.path == "/v1/sandboxes":
                    api.entered.set()
                    api.release.wait(20)
                    api.rooms.append("room-1")
                self._answer({"ok": True, "echo": len(body)})

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _any

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    @property
    def port(self):
        return self.httpd.server_address[1]


def make_front(tmp_path, monkeypatch, gate):
    monkeypatch.setattr(rr, "tsm_provider", lambda: None)
    api = FakeApi()
    ledger = rr.Ledger("room-a", str(tmp_path))
    server = rr.Server(("127.0.0.1", 0), ledger, api.port, 1, KEY, "/nonexistent.sock", pool_scan=False)
    if gate is not None:
        server.handover_gate = gate
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, api


def stop_front(server, api):
    """Stop what make_front started: the front (server_close ends its health loop and frees the socket), its chain
    file, and the fake API. shutdown alone leaves the loop and the open descriptors for the rest of the process."""
    api.release.set()
    server.shutdown()
    server.server_close()
    server.ledger.close()
    api.httpd.shutdown()
    api.httpd.server_close()


@pytest.fixture
def front(tmp_path, monkeypatch):
    gate = rr.HandoverGate()
    server, api = make_front(tmp_path, monkeypatch, gate)
    yield server.server_address[1], api, gate
    stop_front(server, api)


def call(port, method, path, body=b"{}", timeout=20):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        c.request(method, path, body=body if method not in ("GET", "HEAD") else None, headers=AUTH)
        r = c.getresponse()
        return r.status, dict(r.getheaders()), r.read()
    finally:
        c.close()


WRITES = [("POST", "/v1/sandboxes"), ("POST", "/v1/sandboxes/sbx_1/exec"), ("DELETE", "/v1/sandboxes/sbx_1"),
          ("PUT", "/v1/sandboxes/sbx_1/files"), ("PATCH", "/v1/sandboxes/sbx_1"), ("DELETE", "/v1/sandboxes")]


# ---- part 1: the front

@pytest.mark.parametrize("method,path", WRITES)
def test_closed_gate_answers_503_and_the_api_sees_nothing(front, method, path):
    port, api, gate = front
    gate.close()
    status, headers, out = call(port, method, path)
    assert status == 503
    assert json.loads(out) == {"error": "handover_in_progress"}
    assert headers.get("Retry-After")
    assert api.seen == []
    assert gate.wait_idle(1)  # a refused request is not counted


@pytest.mark.parametrize("path", ["/v1/sandboxes", "/v1/sandboxes/sbx_1", "/v1/sandboxes/sbx_1/files"])
def test_closed_gate_lets_get_and_head_pass(front, path):
    port, api, gate = front
    gate.close()
    assert call(port, "GET", path)[0] == 200
    assert call(port, "HEAD", path)[0] == 200
    assert [m for m, _p in api.seen] == ["GET", "HEAD"]


def test_open_gate_passes_writes_and_counts_back_to_zero(front):
    port, api, gate = front
    for method, path in WRITES:
        assert call(port, method, path)[0] == 200
    assert len(api.seen) == len(WRITES)
    assert gate.wait_idle(1)


def test_a_write_in_flight_is_counted_until_the_answer(front):
    port, api, gate = front
    api.release.clear()
    t = threading.Thread(target=call, args=(port, "POST", "/v1/sandboxes"))
    t.start()
    assert api.entered.wait(10)
    gate.close()
    assert not gate.wait_idle(0.3)  # the create is inside
    api.release.set()
    t.join(10)
    assert gate.wait_idle(5)
    assert api.rooms == ["room-1"]


def test_flag_off_has_no_gate_object_and_the_same_answers(tmp_path, monkeypatch):
    assert rr.start_handover_gate({}) is None
    assert rr.start_handover_gate({"ROOM_KEY_HANDOVER": "0"}) is None
    assert isinstance(rr.start_handover_gate({"ROOM_KEY_HANDOVER": "1"}), rr.HandoverGate)
    off, api_off = make_front(tmp_path / "a", monkeypatch, None) if (tmp_path / "a").mkdir() is None else None
    on, api_on = make_front(tmp_path / "b", monkeypatch, rr.HandoverGate()) if (tmp_path / "b").mkdir() is None else None
    try:
        assert getattr(off, "handover_gate", None) is None
        for method, path in WRITES + [("GET", "/v1/sandboxes"), ("HEAD", "/v1/sandboxes/x")]:
            a = call(off.server_address[1], method, path)
            b = call(on.server_address[1], method, path)
            strip = lambda r: (r[0], {k: v for k, v in r[1].items() if k.lower() != "date"}, r[2])  # noqa: E731
            assert strip(a)[0] == strip(b)[0] == 200
            assert strip(a)[2] == strip(b)[2]
            assert {k: v for k, v in strip(a)[1].items() if k != "X-Room-Receipt"} \
                == {k: v for k, v in strip(b)[1].items() if k != "X-Room-Receipt"}
        assert api_off.seen == api_on.seen
    finally:
        for s, a in ((off, api_off), (on, api_on)):
            stop_front(s, a)


# ---- part 2: the hook with a gate

class RecGate(rr.HandoverGate):
    """The real gate; every close and open goes into the hook test's one ordered call list."""

    def __init__(self, calls, idle=True):
        super().__init__()
        self.calls, self.idle = calls, idle

    def close(self):
        self.calls.append("gate_close")
        super().close()

    def open(self):
        self.calls.append("gate_open")
        super().open()

    def wait_idle(self, timeout):
        self.calls.append("gate_wait")
        return self.idle and super().wait_idle(timeout)

    @property
    def closed(self):
        return self._closed


def run(e, **kw):
    gate = RecGate(e.calls, idle=kw.pop("idle", True))
    return gate, e.run(gate=gate, **kw)


def test_success_order_door_count_stop_and_door_stays_shut():
    e = th.Env()
    gate, ans = run(e)
    assert ans[0] == 200
    assert e.calls == ["data_mounted", "api_active", "has_rooms", "derive_key", "build_wrap", "wipe",
                       "gate_close", "gate_wait", "freeze", "has_rooms", "stop", "close"]
    assert gate.closed and "gate_open" not in e.calls


def test_precheck_answers_never_close_the_door():
    for kw in ({"mounted": False}, {"active": False}, {"rooms": (True,)}):
        e = th.Env(**kw)
        gate, ans = run(e)
        assert ans[0] in (409, 503)
        assert e.calls.count("gate_close") == 0 and e.calls.count("gate_open") == 0 and not gate.closed


def test_wrap_failure_never_closes_the_door():
    e = th.Env()
    e.derive_exc = RuntimeError("x")
    gate, ans = run(e)
    assert ans == (503, {"error": "handover_wrap_failed"})
    assert e.calls.count("gate_close") == 0 and e.calls.count("gate_open") == 0 and not gate.closed


def test_a_second_call_after_a_200_leaves_the_door_shut():
    e = th.Env()
    gate = RecGate(e.calls)
    hook = e.hook(gate=gate)
    assert hook(th.DETAILS, th.SUCC, th.NONCE)[0] == 200
    assert gate.closed
    e.mounted = False  # after the handover the data volume is gone: precheck answers 503
    e.calls.clear()
    assert hook(th.DETAILS, th.SUCC, th.NONCE) == (503, {"error": "handover_not_ready"})
    assert gate.closed
    assert e.calls.count("gate_open") == 0 and e.calls.count("gate_close") == 0


def test_a_second_call_that_finds_rooms_at_precheck_leaves_the_door_shut():
    e = th.Env()
    gate = RecGate(e.calls)
    hook = e.hook(gate=gate)
    assert hook(th.DETAILS, th.SUCC, th.NONCE)[0] == 200
    e.rooms = [True]
    e.calls.clear()
    assert hook(th.DETAILS, th.SUCC, th.NONCE) == (409, {"error": "handover_rooms_running"})
    assert gate.closed and e.calls.count("gate_open") == 0 and e.calls.count("gate_close") == 0


def test_an_exception_inside_gate_close_still_opens_the_door():
    e = th.Env()
    gate = RecGate(e.calls)
    real = gate.close
    gate.close = lambda: (real(), (_ for _ in ()).throw(RuntimeError("x")))[1]
    ans = e.run(gate=gate)
    assert ans == (500, {"error": "handover_failed"})
    assert e.calls.count("gate_open") == 1 and not gate.closed


def test_requests_not_gone_in_time_opens_the_door_and_answers_not_ready():
    e = th.Env()
    gate, ans = run(e, idle=False)
    assert ans == (503, {"error": "handover_not_ready"})
    assert "freeze" not in e.calls and "stop" not in e.calls
    assert e.calls[-1] == "gate_open" and not gate.closed


def test_a_room_found_by_the_last_count_opens_the_door_and_stops_nothing():
    e = th.Env(rooms=(False, True))
    gate, ans = run(e)
    assert ans == (409, {"error": "handover_rooms_running"})
    assert "stop" not in e.calls
    assert e.calls.index("gate_close") < e.calls.index("freeze")
    assert e.calls[-2:] == ["thaw", "gate_open"] and not gate.closed


def stage_cases():
    slow_stop = lambda s: s.clock.__setattr__("t", s.clock.t + 500) or 0  # noqa: E731
    return {
        "freeze": ({}, lambda e: setattr(e, "freeze_ok", False), "freeze", ["freeze", "gate_open"]),
        "budget": ({"stop": slow_stop}, None, "budget", ["stop", "rollback", "thaw", "gate_open"]),
        "stop": ({"stop": 10}, None, "stop", ["stop", "thaw", "gate_open"]),
        "rollback": ({"stop": 11, "rollback": 1}, None, "rollback", ["stop", "rollback", "thaw", "gate_open"]),
        "check": ({"close": 20}, None, "check", ["stop", "close", "rollback", "thaw", "gate_open"]),
        "close": ({"close": 21}, None, "close", ["stop", "close", "rollback", "thaw", "gate_open"]),
    }


@pytest.mark.parametrize("stage", ["freeze", "budget", "stop", "rollback", "check", "close"])
def test_door_is_open_again_after_each_failure_stage(stage):
    rcs, tweak, want, tail = stage_cases()[stage]
    e = th.Env(rcs)
    if tweak:
        tweak(e)
    gate, ans = run(e)
    assert ans == th.qf(want)
    assert e.calls[-len(tail):] == tail  # the door opens AFTER the rollback or reopen and the thaw
    assert e.calls.count("gate_open") == 1 and e.calls.count("gate_close") == 1
    assert not gate.closed


@pytest.mark.parametrize("rcs,want", [({"close": 22}, "broken"), ({"stop": 125}, "broken"), ({"close": 125}, "broken"),
                                      ({"close": 124, "reopen": 1}, "broken")])
def test_door_is_open_again_on_a_broken_stage(rcs, want):
    e = th.Env(rcs)
    gate, ans = run(e)
    assert ans == th.qf(want)
    assert e.calls[-1] == "gate_open" and not gate.closed


def test_door_is_open_again_after_an_exception_after_close_started():
    e = th.Env({"close": RuntimeError("x")})
    gate, ans = run(e)
    assert ans == (500, {"error": "handover_failed"})
    assert e.calls[-4:] == ["close", "reopen", "thaw", "gate_open"] and not gate.closed


def test_door_is_open_again_after_an_exception_before_the_stop():
    e = th.Env()
    e.freeze = lambda timeout_s=None: (_ for _ in ()).throw(RuntimeError("x"))  # freeze_checked catches it: a stage
    gate, ans = run(e)
    assert ans[0] in (500, 503)
    assert e.calls[-1] == "gate_open" and not gate.closed


def test_no_gate_given_is_the_same_as_before():
    e = th.Env()
    assert e.run()[0] == 200
    assert not any(c.startswith("gate") for c in e.calls)


def test_a_failing_gate_open_does_not_change_the_answer():
    e = th.Env({"stop": 10})
    gate = RecGate(e.calls)
    gate.open = lambda: (_ for _ in ()).throw(RuntimeError("x"))
    assert e.run(gate=gate) == th.qf("stop")


# ---- part 3: the two together

def test_a_create_in_flight_holds_the_handover_then_is_counted_and_nothing_is_stopped(tmp_path, monkeypatch):
    gate = rr.HandoverGate()
    server, api = make_front(tmp_path, monkeypatch, gate)
    port = server.server_address[1]
    try:
        e = th.Env()
        e.rooms = []  # has_rooms below reads the fake API's rooms instead
        calls = e.calls

        def has_rooms(containers):
            calls.append("has_rooms")
            return bool(api.rooms)

        e.has_rooms = has_rooms
        api.release.clear()
        create = threading.Thread(target=call, args=(port, "POST", "/v1/sandboxes"))
        create.start()
        assert api.entered.wait(10)  # the create is inside; no room yet

        result = {}
        hook = threading.Thread(target=lambda: result.update(a=e.run(gate=gate)))
        hook.start()
        deadline = time.monotonic() + 10
        while "freeze" not in calls and hook.is_alive() and time.monotonic() < deadline:
            # the door shuts, then the hook waits for the create; a second create now gets 503
            if gate.enter():
                gate.leave()
            else:
                break
            time.sleep(0.02)
        assert call(port, "POST", "/v1/sandboxes")[0] == 503
        assert hook.is_alive() and "freeze" not in calls  # held by the create in flight
        api.release.set()
        create.join(10)
        hook.join(10)
        assert result["a"] == (409, {"error": "handover_rooms_running"})  # the room is counted by the last count
        assert "stop" not in calls and "close" not in calls
        assert api.seen == [("POST", "/v1/sandboxes")]  # the second create never reached the API
        assert call(port, "POST", "/v1/sandboxes/sbx_1/exec")[0] == 200  # door open again after the 409
    finally:
        stop_front(server, api)
