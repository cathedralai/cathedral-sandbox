"""Room kit health under load and receipt chain paging (sealed hotel, run 5)."""

from __future__ import annotations

import http.client
import importlib.util
import json
import shutil
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

KIT = Path(__file__).resolve().parents[1] / "room-kit"


def _load(name: str, monkeypatch=None):
    spec = importlib.util.spec_from_file_location(f"kit_{name}", KIT / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _serve(server):
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server.server_address[1]


def _get(port: int, path: str, key: str = "k" * 32) -> tuple[int, dict, float]:
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    t0 = time.monotonic()
    c.request("GET", path, headers={"Authorization": "Bearer " + key})
    r = c.getresponse()
    body = r.read()
    took = time.monotonic() - t0
    hdrs = dict(r.getheaders())
    c.close()
    return r.status, {"body": json.loads(body), "headers": hdrs}, took


def test_health_answers_from_cache_when_building_the_document_is_slow(monkeypatch) -> None:
    monkeypatch.setenv("ROOM_DOCKER_SOCK", "/nonexistent.sock")
    health = _load("room_health")
    calls = {"n": 0}

    def slow_document():
        calls["n"] += 1
        time.sleep(0.5)  # a host at full CPU
        return {"room_id": "r", "n": calls["n"]}

    monkeypatch.setattr(health, "document", slow_document)
    health.Handler.key = "k" * 32
    stop = threading.Event()
    builder = threading.Thread(target=health.doc_loop, args=(stop,), daemon=True)
    builder.start()
    try:
        time.sleep(0.8)  # the first document is built
        port = _serve(ThreadingHTTPServer(("127.0.0.1", 0), health.Handler))
        status, doc, took = _get(port, "/room/health")
        assert status == 200 and doc["body"]["room_id"] == "r"
        assert took < 0.2, took
        assert "X-Health-Age-Ms" in doc["headers"]
        status, _, _ = _get(port, "/room/health", key="x" * 32)
        assert status == 401
    finally:
        # Stop the builder here. Once monkeypatch restores the real document(),
        # a loop left running prints "document failed" every second into the
        # output of whatever test runs next (#325).
        stop.set()
        builder.join(5)
    assert not builder.is_alive()


class _Upstream(BaseHTTPRequestHandler):
    hits = 0

    def log_message(self, *a):
        pass

    def do_GET(self):
        type(self).hits += 1
        body = json.dumps({"room_id": "sealed", "slots": 10}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _Ledger:
    sealed = True
    binding_sha256 = "ab" * 32
    chain: list = []
    lock = threading.Lock()


def test_receipts_front_serves_health_from_its_cache(monkeypatch) -> None:
    receipts = _load("room_receipts")
    monkeypatch.setattr(receipts.Server, "sev_log", lambda self: ["SEV-SNP"])
    up_port = _serve(ThreadingHTTPServer(("127.0.0.1", 0), _Upstream))
    srv = receipts.Server(("127.0.0.1", 0), _Ledger(), 1, up_port, b"k" * 32, "/nonexistent.sock")
    port = _serve(srv)
    deadline = time.time() + 5
    while srv.health[1] is None and time.time() < deadline:
        time.sleep(0.05)
    hits = _Upstream.hits
    for _ in range(20):
        status, doc, took = _get(port, "/room/health")
        assert status == 200 and doc["body"]["sealed"] is True and doc["body"]["room_id"] == "sealed"
        assert took < 0.2, took
    # 20 health calls cost at most one or two upstream calls (the 1 s refresh), not 20.
    assert _Upstream.hits - hits <= 3
    status, _, _ = _get(port, "/room/health", key="x" * 32)
    assert status == 401


class _Broker(BaseHTTPRequestHandler):
    total = 25_000
    seen: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        q = parse_qs(urlsplit(self.path).query)
        after, limit = int(q["after"][0]), min(int(q["limit"][0]), 10_000)
        type(self).seen.append((after, limit))
        page = [{"statement": {"sequence": i + 1}} for i in range(after, min(after + limit, self.total))]
        body = json.dumps({"binding_sha256": "b", "head": f"h{self.total}", "count": len(page), "receipts": page}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.mark.parametrize("total", [25_000, 20_000, 0])
def test_verifier_reads_the_whole_chain_page_by_page(tmp_path, total) -> None:
    pytest.importorskip("cryptography")
    verify = _load("verify_receipts")
    _Broker.total, _Broker.seen = total, []
    port = _serve(ThreadingHTTPServer(("127.0.0.1", 0), _Broker))
    doc = verify.fetch_chain(f"http://127.0.0.1:{port}", "sealed-1", "key")
    assert doc["count"] == total and len(doc["receipts"]) == total
    assert [r["statement"]["sequence"] for r in doc["receipts"]] == list(range(1, total + 1))
    assert doc["head"] == f"h{total}"
    assert [a for a, _ in _Broker.seen] == list(range(0, total + 1, 10_000))


def test_health_reports_image_count_and_bytes_without_refs(monkeypatch, tmp_path) -> None:
    """AB#860: totals of the room daemon's images, sampled in the background."""
    monkeypatch.setenv("ROOM_DOCKER_SOCK", "/nonexistent.sock")
    health = _load("room_health")
    ids = "sha256:" + "a" * 64 + "\nsha256:" + "b" * 64 + "\nsha256:" + "a" * 64

    def fake_run(argv, timeout=60):
        if argv[-4:] == ["image", "ls", "-a", "-q"] or "ls" in argv:
            return 0, ids
        if "inspect" in argv:
            return 0, "100\n250"
        return 127, ""

    monkeypatch.setattr(health, "run", fake_run)
    health.images_once()
    assert health._live["images_count"] == 2 and health._live["images_bytes"] == 350
    files = {
        "room.env": {"ROOM_DATA_DIR": str(tmp_path)},
        "machine.json": {"cpu": {"model": "m", "threads": 4}, "memory": {"total_bytes": 2**34}, "kernel": "k",
                         "os": {}, "tee": None, "assessed_at": "t"},
        "size.json": {"already_used": {}, "shape": {}, "slots": 1, "limiting": "ram", "slots_by_resource": {}},
    }
    monkeypatch.setattr(health, "_cached", lambda path, parse: files[path.name])
    health._live.update(containers=0, containers_at=1.0)
    live = health.document()["live"]
    assert live["images_count"] == 2 and live["images_bytes"] == 350
    assert "sha256:" not in json.dumps(health.document())
    # A daemon that does not answer: unknown, not zero.
    monkeypatch.setattr(health, "run", lambda argv, timeout=60: (1, ""))
    health.images_once()
    assert health._live["images_count"] is None and health._live["images_bytes"] is None


def test_health_advertises_the_guest_port_ws_version(monkeypatch, tmp_path) -> None:
    """The broker refuses the port WebSocket to a hotel whose health lacks this field."""
    monkeypatch.setenv("ROOM_DOCKER_SOCK", "/nonexistent.sock")
    health = _load("room_health")
    files = {
        "room.env": {"ROOM_DATA_DIR": str(tmp_path)},
        "machine.json": {"cpu": {"model": "m", "threads": 4}, "memory": {"total_bytes": 2**34}, "kernel": "k",
                         "os": {}, "tee": None, "assessed_at": "t"},
        "size.json": {"already_used": {}, "shape": {}, "slots": 1, "limiting": "ram", "slots_by_resource": {}},
    }
    monkeypatch.setattr(health, "_cached", lambda path, parse: files[path.name])
    monkeypatch.setattr(health, "meminfo", lambda: {"MemTotal": 2**34, "MemAvailable": 2**33})  # no /proc off Linux
    health._live.update(containers=0, containers_at=1.0)
    health._pool_start_now["value"] = 1  # what pool_start_loop found
    doc = health.document()
    assert doc["guest_port_ws"] == 1
    # Spec 2a: the broker sends a start key's pool create only where this is 1 or more.
    assert doc["pool_start"] == 1


def test_pool_start_follows_the_installed_api_not_the_kit(monkeypatch, tmp_path) -> None:
    """Spec 2a: 1 only where the installed cathedral/ reads ready probes and allowlists an entry with one."""
    monkeypatch.setenv("ROOM_DOCKER_SOCK", "/nonexistent.sock")
    health = _load("room_health")
    repo = KIT.parent
    assert health.pool_start_version(str(repo)) == 1  # this API, with the pool desktop's probe
    shipped = json.loads((repo / "cathedral" / "start_commands.json").read_text())
    probed = [e for e in shipped["entries"] if "ready" in e]
    assert probed
    # This loader, with af6bf3f's rows: none has a probe.
    shutil.copytree(repo / "cathedral", tmp_path / "rows" / "cathedral")
    no_probe = {**shipped, "entries": [e for e in shipped["entries"] if "ready" not in e]}
    (tmp_path / "rows" / "cathedral" / "start_commands.json").write_text(json.dumps(no_probe))
    assert health.pool_start_version(str(tmp_path / "rows")) == 0
    # af6bf3f's loader: entries without a ready field, so a probed row in the file counts for nothing.
    old = tmp_path / "old" / "cathedral"
    old.mkdir(parents=True)
    (old / "__init__.py").write_text("")
    (old / "start_commands.json").write_text(json.dumps(shipped))
    (old / "start_commands.py").write_text(
        "import json, pathlib\nfrom dataclasses import dataclass\n\n@dataclass(frozen=True)\nclass StartCommandEntry:\n"
        "    image_digest: str\n    argv: tuple\n    note: str = ''\n\nclass StartCommandAllowlist:\n"
        "    def __init__(self, entries):\n        self.entries = entries\n\ndef load_start_commands(path=None):\n"
        "    raw = json.loads((pathlib.Path(__file__).parent / 'start_commands.json').read_text())\n"
        "    return StartCommandAllowlist([StartCommandEntry(e['image_digest'], tuple(e['argv'])) for e in raw['entries']])\n")
    assert health.pool_start_version(str(tmp_path / "old")) == 0
    # No API at the path: 0, even where another cathedral is importable (CI installs this repository).
    assert health.pool_start_version(str(tmp_path / "missing")) == 0


def test_a_failed_pool_start_check_is_retried_and_a_clean_answer_is_kept(monkeypatch, tmp_path) -> None:
    """One slow or failed check must not pin pool_start 0 until a restart; a clean 0 or 1 is kept."""
    monkeypatch.setenv("ROOM_DOCKER_SOCK", "/nonexistent.sock")
    health = _load("room_health")
    answers = [(127, ""), (0, "1")]  # a timeout, then the check passes
    calls = []
    monkeypatch.setattr(health, "run", lambda argv, timeout=60: calls.append(argv) or answers.pop(0))
    assert health.pool_start_version(str(tmp_path)) == 0
    assert health.pool_start_version(str(tmp_path)) == 1
    assert health.pool_start_version(str(tmp_path)) == 1 and len(calls) == 2  # kept: no third child
    # An old API that loads cleanly says 0: a real answer, kept like a 1.
    answers[:] = [(0, "0"), (0, "1")]
    assert health.pool_start_version(str(tmp_path / "old")) == 0
    assert health.pool_start_version(str(tmp_path / "old")) == 0 and len(calls) == 3


def test_the_health_document_does_not_wait_for_a_pool_start_check(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("ROOM_DOCKER_SOCK", "/nonexistent.sock")
    health = _load("room_health")
    files = {
        "room.env": {"ROOM_DATA_DIR": str(tmp_path)},
        "machine.json": {"cpu": {"model": "m", "threads": 4}, "memory": {"total_bytes": 2**34}, "kernel": "k",
                         "os": {}, "tee": None, "assessed_at": "t"},
        "size.json": {"already_used": {}, "shape": {}, "slots": 1, "limiting": "ram", "slots_by_resource": {}},
    }
    monkeypatch.setattr(health, "_cached", lambda path, parse: files[path.name])
    monkeypatch.setattr(health, "meminfo", lambda: {"MemTotal": 2**34, "MemAvailable": 2**33})
    health._live.update(containers=0, containers_at=1.0)
    started, release, stop = threading.Event(), threading.Event(), threading.Event()

    def hanging_check(argv, timeout=60):
        started.set()
        release.wait(10)
        return 0, "1"

    monkeypatch.setattr(health, "run", hanging_check)
    monkeypatch.setattr(health, "CATHEDRAL_SRC", str(tmp_path))
    loop = threading.Thread(target=health.pool_start_loop, args=(stop,), daemon=True)
    loop.start()
    try:
        assert started.wait(5)
        t0 = time.monotonic()
        assert health.document()["pool_start"] == 0  # the check is still running
        assert time.monotonic() - t0 < 1
        release.set()
        deadline = time.monotonic() + 5
        while health.document()["pool_start"] != 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert health.document()["pool_start"] == 1
    finally:
        release.set()
        stop.set()
        loop.join(5)


def test_health_reports_the_data_volume_size_and_the_image_cleanup_rule(monkeypatch, tmp_path) -> None:
    """Tenants see these through the broker's image list (the cleanup rule and how full the store is)."""
    monkeypatch.setenv("ROOM_DOCKER_SOCK", "/nonexistent.sock")
    health = _load("room_health")
    base = {
        "machine.json": {"cpu": {"model": "m", "threads": 4}, "memory": {"total_bytes": 2**34}, "kernel": "k",
                         "os": {}, "tee": None, "assessed_at": "t"},
        "size.json": {"already_used": {}, "shape": {}, "slots": 1, "limiting": "ram", "slots_by_resource": {}},
    }
    monkeypatch.setattr(health, "meminfo", lambda: {"MemTotal": 2**34, "MemAvailable": 2**33})
    health._live.update(containers=0, containers_at=1.0)

    def doc_with(room_env):
        files = {**base, "room.env": {"ROOM_DATA_DIR": str(tmp_path), **room_env}}
        monkeypatch.setattr(health, "_cached", lambda path, parse: files[path.name])
        return health.document()

    # The installer's defaults when room.env names none.
    doc = doc_with({})
    assert doc["image_gc"] == {"enabled": True, "high_pct": 85.0, "low_pct": 70.0, "min_idle_minutes": 60.0}
    assert doc["live"]["room_data_total_bytes"] > 0
    # What room.env sets is what shows; a sealed hotel runs 75/60.
    doc = doc_with({"ROOM_IMAGE_GC_HIGH_PCT": "75", "ROOM_IMAGE_GC_LOW_PCT": "60", "ROOM_IMAGE_GC_MIN_IDLE_MIN": "20", "ROOM_IMAGE_GC": "0"})
    assert doc["image_gc"] == {"enabled": False, "high_pct": 75.0, "low_pct": 60.0, "min_idle_minutes": 20.0}
    # A value that is not a number falls back to the default rather than breaking health.
    assert doc_with({"ROOM_IMAGE_GC_HIGH_PCT": "lots"})["image_gc"]["high_pct"] == 85.0
