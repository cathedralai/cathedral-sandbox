"""Key-handover challenge store and report_data. Fake clock and rand, no sleeps."""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "handover_challenge", ROOT / "room-kit" / "handover_challenge.py"
)
hc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hc)


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class Rand:
    def __init__(self):
        self.n = 0

    def __call__(self, size):
        self.n += 1
        return bytes([self.n]) * size


def _store(**kw):
    clock = Clock()
    return hc.ChallengeStore(clock=clock, rand=Rand(), **kw), clock


def test_happy_path():
    s, _ = _store()
    n = s.issue()
    assert isinstance(n, bytes) and len(n) == 32
    assert s.consume(n) == "ok"


def test_second_consume_fails():
    s, _ = _store()
    n = s.issue()
    assert s.consume(n) == "ok"
    assert s.consume(n) == "nonce_unknown"


def test_expiry_at_ttl_exactly():
    s, c = _store(ttl=60.0)
    n1 = s.issue()
    c.t += 59.999
    assert s.consume(n1) == "ok"
    n2 = s.issue()
    c.t += 60.0
    assert s.consume(n2) == "nonce_expired"
    assert s.consume(n2) == "nonce_unknown"


def test_unknown_nonce():
    s, _ = _store()
    s.issue()
    assert s.consume(b"\x00" * 32) == "nonce_unknown"


def test_wrong_length_and_type():
    s, _ = _store()
    n = s.issue()
    for bad in (b"", n[:-1], n + b"\x00", None, "x" * 32, 5, bytearray(n), [n], object()):
        assert s.consume(bad) == "nonce_unknown"
    assert s.consume(n) == "ok"  # bad input did not burn the open nonce


def test_max_open_drops_oldest():
    s, _ = _store(max_open=4)
    ns = [s.issue() for _ in range(5)]
    assert s.consume(ns[0]) == "nonce_unknown"
    for n in ns[1:]:
        assert s.consume(n) == "ok"


def test_expired_do_not_count_toward_max_open():
    s, c = _store(max_open=2)
    old = [s.issue(), s.issue()]
    c.t += 61
    fresh = [s.issue(), s.issue()]
    for n in fresh:
        assert s.consume(n) == "ok"
    assert s.consume(old[0]) == "nonce_unknown"


def test_failed_consume_burns_nonce():
    s, c = _store()
    n = s.issue()
    c.t += 61
    assert s.consume(n) == "nonce_expired"
    c.t -= 61  # even if time were back in range, it is gone
    assert s.consume(n) == "nonce_unknown"


NONCE = bytes([7]) * 32
BIND = bytes(range(32))


def test_report_data_fixed_vector():
    out = hc.report_data("fra-1", BIND, NONCE)
    assert len(out) == 64
    assert out.hex() == (
        "df588eaadf1fd64c5fbf8d184ff06f8a851a8c014c6720abebedfa8e70f372a0"
        "934383c7d3d0aebfa607f77b750fb481a30231a4aadbf517b94e26b4b8db8902"
    )


def test_report_data_changes_with_each_field():
    base = hc.report_data("fra-1", BIND, NONCE)
    assert hc.report_data("fra-2", BIND, NONCE) != base
    assert hc.report_data("fra-1", BIND[:-1] + b"\xff", NONCE) != base
    assert hc.report_data("fra-1", BIND, NONCE[:-1] + b"\x08") != base


def test_report_data_length_prefix_collision():
    nonce = NONCE
    assert hc.report_data("ab", b"c", nonce) != hc.report_data("a", b"bc", nonce)


def test_domain_is_not_a_068_domain():
    assert hc.DOMAIN == b"cathedral.keyhandover.challenge/v1"
    assert b"reseal" not in hc.DOMAIN


# ---------------------------------------------------------------- 2B: lock, route, flag

import http.client
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


KIT = ROOT / "room-kit"


def test_consume_same_nonce_from_8_threads_exactly_one_ok():
    s = hc.ChallengeStore()
    n = s.issue()
    out, barrier = [], threading.Barrier(8)

    def work():
        barrier.wait()
        out.append(s.consume(n))

    ts = [threading.Thread(target=work) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert out.count("ok") == 1 and out.count("nonce_unknown") == 7


def test_issue_from_8_threads_never_over_max_open():
    s = hc.ChallengeStore(max_open=4)
    barrier = threading.Barrier(8)
    seen = []

    def work():
        barrier.wait()
        for _ in range(50):
            s.issue()
            seen.append(len(s._open))

    ts = [threading.Thread(target=work) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert max(seen) <= 4 and len(s._open) <= 4


def test_strict_issue_returns_none_when_full():
    s, _ = _store(max_open=2)
    assert s.issue(strict=True) and s.issue(strict=True)
    assert s.issue(strict=True) is None
    assert s.ttl == 60.0


class _Up(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = b'{"error":{"code":"not_found"}}'
        self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _Ledger:
    sealed = True
    binding_sha256 = "ab" * 32
    chain: list = []
    lock = threading.Lock()
    owner_key = None
    bootstrap_sha256 = None


def _front(monkeypatch, env):
    monkeypatch.syspath_prepend(str(KIT))
    monkeypatch.delitem(sys.modules, "handover_challenge", raising=False)
    spec = importlib.util.spec_from_file_location("kit_room_receipts_2b", KIT / "room_receipts.py")
    rr = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rr)
    monkeypatch.setattr(rr.Server, "sev_log", lambda self: ["SEV-SNP"])
    up = ThreadingHTTPServer(("127.0.0.1", 0), _Up)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    srv = rr.Server(("127.0.0.1", 0), _Ledger(), 1, up.server_address[1], b"k" * 32, "/nonexistent.sock")
    srv.key_handover = rr.start_key_handover(env)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return rr, srv, up


def _stop(srv, up):
    """shutdown alone leaves the front's health loop and listening socket alive; server_close ends them."""
    srv.shutdown()
    srv.server_close()
    up.shutdown()
    up.server_close()


def _post(srv, path, key=b"k" * 32, method="POST"):
    c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
    h = {"Authorization": "Bearer " + key.decode()} if key else {}
    c.request(method, path, b"" if method == "POST" else None, h)
    r = c.getresponse()
    return r.status, r.read()


def test_flag_off_route_is_unknown_and_module_not_imported(monkeypatch):
    for env in ({}, {"ROOM_KEY_HANDOVER": "0"}):
        rr, srv, up = _front(monkeypatch, env)
        try:
            assert srv.key_handover is None
            assert "handover_challenge" not in sys.modules
            status_a, body_a = _post(srv, "/handover/challenge")
            status_b, body_b = _post(srv, "/no/such/path")
            # The fake ledger cannot sign, so both answer alike (502 here, 404 on a real front): what counts
            # is that the route is treated exactly like an unknown path and issues nothing.
            assert (status_a, body_a) == (status_b, body_b) and status_a != 200 and b"nonce" not in body_a
        finally:
            _stop(srv, up)


def test_flag_on_issue_auth_and_429_no_secret_in_logs(monkeypatch, capsys, caplog):
    rr, srv, up = _front(monkeypatch, {"ROOM_KEY_HANDOVER": "1"})
    try:
        assert _post(srv, "/handover/challenge", key=None)[0] == 401
        assert _post(srv, "/handover/challenge", key=b"x" * 32)[0] == 401
        # 401 comes before 405, like /room/health
        assert _post(srv, "/handover/challenge", key=None, method="GET")[0] == 401
        assert _post(srv, "/handover/challenge", method="GET")[0] == 405
        nonces = []
        for _ in range(4):
            status, body = _post(srv, "/handover/challenge")
            doc = json.loads(body)
            assert status == 200 and len(bytes.fromhex(doc["nonce"])) == 32 and doc["ttl"] == 60
            nonces.append(doc["nonce"])
        status, body = _post(srv, "/handover/challenge")
        assert status == 429 and body == b'{"error":"challenge_limit"}'
        assert not any(n in body.decode() for n in nonces)
        seen = capsys.readouterr()
        logs = seen.out + seen.err + caplog.text
        assert not any(n in logs for n in nonces)
    finally:
        _stop(srv, up)


def test_room_env_byte_for_byte_with_flag_off(tmp_path):
    text = (KIT / "sealed" / "build-guest.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
    parse = text[text.index("# >>> key handover flag (settings check)") : text.index("# <<< key handover flag (settings check)")]
    append = text[text.index('if [ "${KEY_HANDOVER:-0}" = 1 ]; then\n  echo "ROOM_KEY_HANDOVER=1"') : text.index('if [ -n "$VOLUME_ENV" ]; then')]

    def run(env, name):
        root = tmp_path / name
        (root / "opt" / "room-kit").mkdir(parents=True)
        (root / "opt" / "room-kit" / "room.env").write_text("A=1\n", encoding="utf-8")
        sh = root / "slice.sh"
        sh.write_text(f'set -euo pipefail\nR="{root}"\nKIT="{KIT}"\n{parse}\n{append}\n', encoding="utf-8", newline="\n")
        p = subprocess.run(["/bin/bash", str(sh)], env={"PATH": "/usr/bin:/bin", **env}, capture_output=True, text=True)
        return p, (root / "opt" / "room-kit" / "room.env").read_bytes()

    for i, env in enumerate(({}, {"SEALED_ROOM_KEY_HANDOVER": "0"})):
        p, data = run(env, f"off{i}")
        assert p.returncode == 0 and data == b"A=1\n"
    on = {"SEALED_ROOM_KEY_HANDOVER": "1", "SEALED_ROOM_KEY_HANDOVER_APPROVAL_PUBKEY": "ab" * 32,
          "SEALED_ROOM_KEY_HANDOVER_MIN_TCB": "genoa:bl=12,tee=0,snp=30,ucode=88"}
    p, data = run(on, "on")
    assert p.returncode == 0 and data.startswith(b"A=1\nROOM_KEY_HANDOVER=1\n")
    p, data = run({"SEALED_ROOM_KEY_HANDOVER": "yes"}, "bad")
    assert p.returncode != 0 and data == b"A=1\n"
    assert 'ROOM_KEY_HANDOVER' in (KIT / "install.sh").read_text(encoding="utf-8")
