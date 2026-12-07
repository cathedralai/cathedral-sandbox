"""The receipts front keeps a bounded window of receipts in memory and reads older ones from its chain file.

Bolt plan item 7 (found by Bolt). Every read must answer the same bytes as when every receipt stayed in memory,
the chain must still verify offline, and the HTTP threads and the runsc process count must behave as before."""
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

KIT = Path(__file__).resolve().parents[1] / "room-kit"


def _load(name: str, as_name: str):
    spec = importlib.util.spec_from_file_location(as_name, KIT / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[as_name] = mod
    spec.loader.exec_module(mod)
    return mod


rr = _load("room_receipts", "room_receipts_window_t")
vr = _load("verify_receipts", "verify_receipts_window_t")
KEY = b"k" * 32
ROOMS = ["sbx_a", "sbx_b", "sbx_c"]


def _ledger(tmp_path, monkeypatch, window: int):
    monkeypatch.setattr(rr, "tsm_provider", lambda: None)
    monkeypatch.setenv("ROOM_RECEIPTS_CHAIN_WINDOW", str(window))
    return rr.Ledger("room-a", str(tmp_path))


def _fields(i: int, room: str, action: str = "exec", status: int = 200) -> dict:
    return {"action": action, "target": f"POST /v1/sandboxes/{room}/{action}", "sandbox_id": room,
            "customer_request_sha256": rr.sha(f"r{i}".encode()), "status": status, "note": f"é{i}"}


def _sign_many(ledger, n: int) -> list[dict]:
    signed = []
    for room in ROOMS:
        signed.append(ledger.sign(_fields(len(signed), room, "create")))
    for i in range(n):
        signed.append(ledger.sign(_fields(len(signed), ROOMS[i % len(ROOMS)])))
    return signed


def _file_lines(ledger) -> list[bytes]:
    return Path(ledger.store.name).read_bytes().splitlines(keepends=True)


def test_window_reads_answer_the_same_bytes_and_the_chain_verifies(tmp_path, monkeypatch) -> None:
    ledger = _ledger(tmp_path, monkeypatch, window=2)
    signed = _sign_many(ledger, 60)
    chain = ledger.chain
    # Bounded: at most twice the window stays in memory, and nothing is pinned when every write worked.
    assert len(chain._tail) < 4 and chain._pinned == {} and len(chain) == len(signed)
    for i, receipt in enumerate(signed):
        assert rr.canonical(chain[i]) == rr.canonical(receipt)
    assert [rr.canonical(r) for r in chain[5:40]] == [rr.canonical(r) for r in signed[5:40]]
    assert [rr.canonical(r) + b"\n" for r in signed] == _file_lines(ledger)
    assert chain == signed and list(chain) == signed
    vr.verify_receipts(ledger.attestation(), list(chain), head=ledger.head)
    # Each room's list, count and link, from receipts read back from disk.
    for room in ROOMS:
        mine = [chain[i] for i in ledger.by_room[room]]
        assert [r["statement"]["room_sequence"] for r in mine] == list(range(1, len(mine) + 1))
        assert all(b["statement"]["room_previous_receipt_sha256"] == a["receipt_sha256"]
                   for a, b in zip(mine, mine[1:]))


def test_create_lookups_reach_receipts_that_left_the_window(tmp_path, monkeypatch) -> None:
    ledger = _ledger(tmp_path, monkeypatch, window=1)
    signed = _sign_many(ledger, 30)
    first = signed[0]
    assert 0 < ledger.chain._base  # the creates are out of memory
    assert ledger.create_receipt("sbx_a") == first
    assert ledger.room_incarnation("sbx_a") == first["receipt_sha256"]
    incarnation, receipt, unusable = ledger.room_snapshot("sbx_a")
    assert incarnation == first["receipt_sha256"] and receipt == first and not unusable
    # A failed create does not move create_receipt(), as before.
    ledger.sign(_fields(99, "sbx_a", "create", status=500))
    assert ledger.create_receipt("sbx_a") == first
    assert ledger.create_receipt("sbx_none") is None


def test_a_changed_chain_file_is_refused_not_served(tmp_path, monkeypatch) -> None:
    # Positive control: old receipts really come from the file, and a line that does not match is an error.
    ledger = _ledger(tmp_path, monkeypatch, window=1)
    _sign_many(ledger, 10)
    path = Path(ledger.store.name)
    data = bytearray(path.read_bytes())
    data[data.index(b'"sequence":2') + len(b'"sequence":')] = ord("7")
    path.write_bytes(bytes(data))
    with pytest.raises(rr.ChainFileMismatch):
        ledger.chain[1]
    assert ledger.chain[len(ledger.chain) - 1]["statement"]["sequence"] == len(ledger.chain)


def test_a_receipt_whose_write_failed_stays_readable(tmp_path, monkeypatch) -> None:
    ledger = _ledger(tmp_path, monkeypatch, window=1)
    real = ledger.store

    class FailOnce:
        fail = True

        def write(self, data):
            if FailOnce.fail:
                FailOnce.fail = False
                real.write(bytes(data)[:7])  # half a line reached the file
                raise OSError(28, "No space left on device")
            return real.write(data)

        def __getattr__(self, name):
            return getattr(real, name)

    signed = _sign_many(ledger, 3)
    ledger.store = FailOnce()
    with pytest.raises(OSError):
        ledger.sign(_fields(50, "sbx_b"))
    lost = len(ledger.chain) - 1
    ledger.store = real
    for i in range(20):
        signed.append(ledger.sign(_fields(60 + i, "sbx_c")))
    assert lost in ledger.chain._pinned  # kept in memory: its line is not in the file
    assert ledger.chain[lost]["statement"]["sequence"] == lost + 1
    # Receipts after the torn line are still found at their own offsets.
    for receipt in signed:
        assert ledger.chain[receipt["statement"]["sequence"] - 1] == receipt


def test_window_zero_keeps_every_receipt_in_memory(tmp_path, monkeypatch) -> None:
    ledger = _ledger(tmp_path, monkeypatch, window=0)
    signed = _sign_many(ledger, 40)
    assert ledger.chain._base == 0 and len(ledger.chain._tail) == len(signed)


@pytest.mark.parametrize("raw", ["-1", "many"])
def test_a_bad_window_stops_the_front(monkeypatch, raw) -> None:
    monkeypatch.setenv("ROOM_RECEIPTS_CHAIN_WINDOW", raw)
    with pytest.raises(SystemExit):
        rr.chain_window()


# ---------------------------------------------------------------- the HTTP read routes


@pytest.fixture
def front(tmp_path, monkeypatch):
    monkeypatch.setattr(rr, "tsm_provider", lambda: None)
    monkeypatch.setenv("ROOM_RECEIPTS_CHAIN_WINDOW", "1")

    class Api(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _answer(self):
            n = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(n)
            out = json.dumps({"exit_code": 0, "id": self.path.split("/")[3]}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        do_POST = do_GET = _answer  # noqa: N815

    api = ThreadingHTTPServer(("127.0.0.1", 0), Api)
    threading.Thread(target=api.serve_forever, daemon=True).start()
    ledger = rr.Ledger("room-a", str(tmp_path))
    server = rr.Server(("127.0.0.1", 0), ledger, api.server_address[1], 1, KEY, "/nonexistent.sock", pool_scan=False)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1], ledger
    server.shutdown()
    api.shutdown()


def _call(port: int, method: str, path: str, body: bytes | None = None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request(method, path, body=body, headers={"Authorization": "Bearer " + KEY.decode(),
                                                "Content-Type": "application/json"})
    r = c.getresponse()
    out = r.read()
    c.close()
    return r.status, dict(r.getheaders()), out


def test_receipt_pages_read_from_disk_are_the_bytes_the_chain_file_holds(front) -> None:
    port, ledger = front
    for i in range(12):
        status, headers, _ = _call(port, "POST", f"/v1/sandboxes/{ROOMS[i % 3]}/exec", b'{"cmd":["true"]}')
        assert status == 200 and "X-Room-Receipt" in headers
    assert ledger.chain._base > 0
    lines = _file_lines(ledger)
    parsed = [json.loads(line) for line in lines]
    assert [rr.canonical(r) + b"\n" for r in parsed] == lines
    status, _h, out = _call(port, "GET", "/room/receipts?after=2&limit=7")
    assert status == 200 and out == rr.canonical({"binding_sha256": ledger.binding_sha256, "head": ledger.head,
                                                  "count": 7, "receipts": parsed[2:9]})
    status, _h, out = _call(port, "GET", "/room/receipts?after=50")
    assert status == 200 and json.loads(out)["receipts"] == []
    mine = [r for r in parsed if r["statement"]["sandbox_id"] == "sbx_b"]
    status, _h, out = _call(port, "GET", "/v1/sandboxes/sbx_b/receipts")
    assert status == 200
    assert out == rr.canonical({"sandbox_id": "sbx_b", "binding_sha256": ledger.binding_sha256, "count": len(mine),
                                "room_head": mine[-1]["receipt_sha256"], "receipts": mine})
    vr.verify_receipts(ledger.attestation(), parsed, head=ledger.head)


# ---------------------------------------------------------------- runsc process count without pgrep


def test_count_procs_matches_what_pgrep_counted(tmp_path, monkeypatch) -> None:
    proc = tmp_path / "proc"
    rows = {"10": b"runsc-sandbox\0--root=/x\0boot\0", "11": b"/usr/bin/runsc\0gofer\0",
            "12": b"runsc-sandbox\0", "13": b"", "14": b"sh\0-c\0echo runsc-sandbox\0", "self": b"runsc-sandbox\0"}
    for pid, cmdline in rows.items():
        (proc / pid).mkdir(parents=True)
        (proc / pid / "cmdline").write_bytes(cmdline)
    (proc / "15").mkdir()  # ended during the scan: no cmdline
    assert rr.count_procs(b"runsc-sandbox", str(proc)) == 3  # 10, 12 and 14, as pgrep -cf [r]unsc-sandbox
    monkeypatch.setattr(rr.os, "getpid", lambda: 12)
    assert rr.count_procs(b"runsc-sandbox", str(proc)) == 2  # never itself
    assert rr.count_procs(b"runsc-sandbox", str(tmp_path / "missing")) == 0


def test_health_loop_no_longer_forks_pgrep() -> None:
    src = (KIT / "room_receipts.py").read_text()
    assert '"pgrep"' not in src and 'count_procs(b"runsc-sandbox")' in src


# ---------------------------------------------------------------- request thread cap


class _Slow(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    release = threading.Event()
    running = 0
    peak = 0
    lock = threading.Lock()

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        with _Slow.lock:
            _Slow.running += 1
            _Slow.peak = max(_Slow.peak, _Slow.running)
        _Slow.release.wait(10)
        with _Slow.lock:
            _Slow.running -= 1
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()


def _capped_server(cap: int):
    srv = rr.Server.__new__(rr.Server)
    srv._thread_gate = threading.BoundedSemaphore(cap) if cap else None
    ThreadingHTTPServer.__init__(srv, ("127.0.0.1", 0), _Slow)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.mark.parametrize("cap,peak", [(2, 2), (0, 4)])  # 0: the control, no cap, as before
def test_thread_cap_holds_requests_beyond_it_and_serves_them_later(cap, peak) -> None:
    _Slow.release.clear()
    _Slow.running = _Slow.peak = 0
    srv = _capped_server(cap)
    port = srv.server_address[1]
    results: list[int] = []

    def get():
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request("GET", "/")
        results.append(c.getresponse().status)
        c.close()

    threads = [threading.Thread(target=get) for _ in range(4)]
    for t in threads:
        t.start()
    deadline = time.monotonic() + 5
    while _Slow.running < peak and time.monotonic() < deadline:
        time.sleep(0.01)
    time.sleep(0.2)
    assert _Slow.peak == peak
    _Slow.release.set()
    for t in threads:
        t.join(10)
    srv.shutdown()
    assert results == [200] * 4


@pytest.mark.parametrize("raw,cap", [("", 0), ("0", 0), ("64", 64)])
def test_thread_cap_setting(monkeypatch, raw, cap) -> None:
    monkeypatch.setenv("ROOM_RECEIPTS_MAX_THREADS", raw)
    assert rr.max_request_threads() == cap


def test_a_bad_thread_cap_stops_the_front(monkeypatch) -> None:
    monkeypatch.setenv("ROOM_RECEIPTS_MAX_THREADS", "-3")
    with pytest.raises(SystemExit):
        rr.max_request_threads()
