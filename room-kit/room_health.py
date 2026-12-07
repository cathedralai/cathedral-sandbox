#!/usr/bin/env python3
"""Room kit: health. One read-only endpoint the front desk polls.

GET /room/health (Bearer = the room API key) returns:
room id, API profile, runtime, kernel isolation proof, machine summary,
slots, sandboxes running, free slots, live host memory and disk use, and on a
sealed guest with a persistent data volume where workspaces live now.

The server binds 127.0.0.1 only. Caddy exposes it on 443 at /room/health.
`room_health.py --once` prints the same JSON and exits (a CLI health command).
"""
from __future__ import annotations

import hmac
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ETC = Path(os.environ.get("ROOM_ETC", "/etc/pool-room"))
SOCK = os.environ["ROOM_DOCKER_SOCK"]
DOCKER = ["docker", "-H", f"unix://{SOCK}"]
PROBE_IMAGE = os.environ.get("ROOM_PROBE_IMAGE", "alpine:3.20")
_probe: dict = {}
_lock = threading.Lock()
# Live numbers sampled in the background, so a busy room daemon never makes
# the health call slow: host CPU busy % (1 s window), load, room containers.
_live: dict = {"cpu_pct": None, "containers": None, "containers_at": None, "images_count": None, "images_bytes": None}
# The health document, built in the background once a second. A request only
# sends these bytes, so the answer stays fast when the host CPU is full.
_doc: dict = {"body": None, "at": 0.0}
_files: dict = {}  # path -> (mtime, parsed); room.env, machine.json and size.json change only on install
# Written once per boot by the sealed guest's sealed-data.sh (sealed/README.md).
SEALED_DATA_STATUS = Path(os.environ.get("ROOM_SEALED_DATA_STATUS", "/run/sealed-data.status"))
# Written by the sealed guest's sealed-integrity-watch.py when ROOM_DISK_INTEGRITY is on (AB#1176).
SEALED_INTEGRITY_STATUS = Path(os.environ.get("ROOM_SEALED_INTEGRITY_STATUS", "/run/sealed-integrity.status"))


# Version of private-port WebSocket forwarding this hotel's API serves
# (GET /v1/sandboxes/{id}/ports/{port}/ws, cathedral/guest_port_ws.py). The broker
# reads it from this document and refuses the route to a hotel that does not send
# it, so raise it only together with the route's behaviour.
GUEST_PORT_WS_VERSION = 1
# Version of pool creates with a start this hotel serves (spec 2a, AB#894): the front
# takes start "image" on a pool create and the API waits on the entry's ready probe.
# The broker sends a start key's pool create only to a hotel that says 1 or more, so it is
# sent only when the installed API serves it (pool_start_version).
POOL_START_VERSION = 1
# The installed API: the tarball room-kit/versions.lock pins, not this kit (room_receipts.py imports it too).
CATHEDRAL_SRC = os.environ.get("ROOM_CATHEDRAL_SRC", "/opt/pool-room/src")
# Only a loader under that tree counts: with none there, Python would find any other cathedral on its path.
_POOL_START_CHECK = ("import sys, pathlib; sys.path.insert(0, sys.argv[1]); import cathedral.start_commands as s; "
                     "assert pathlib.Path(s.__file__).resolve().is_relative_to(pathlib.Path(sys.argv[1]).resolve()); "
                     "print(int(any(getattr(e, 'ready', None) for e in s.load_start_commands().entries)))")
_pool_start: dict = {}  # (src, COMMIT mtime) -> a settled answer; a failed check is not kept
_pool_start_now = {"value": 0}  # what document() reports; pool_start_loop sets it


def pool_start_version(src: str | None = None) -> int:
    """POOL_START_VERSION when the installed API's start-command loader reads ready probes and its
    allowlist has an entry with one (#946 and an entry like #953's), else 0. An older API (af6bf3f)
    refuses those creates. Checked in a child process. A clean answer, 1 or 0, is kept per installed
    commit; a failed check (timeout, exit status, wrong tree) answers 0 and is retried next time."""
    src = src or CATHEDRAL_SRC
    try:
        key = (src, Path(src, "COMMIT").stat().st_mtime)
    except OSError:
        key = (src, None)
    if key not in _pool_start:
        rc, out = run([sys.executable, "-I", "-c", _POOL_START_CHECK, src], timeout=30)
        if rc != 0 or out not in ("0", "1"):
            return 0
        _pool_start[key] = POOL_START_VERSION if out == "1" else 0
    return _pool_start[key]


def run(argv: list[str], timeout: float = 60) -> tuple[int, str]:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return 127, ""


def isolation_probe() -> dict:
    """Start one throwaway guest and compare its kernel with the host kernel."""
    rc, info = run(DOCKER + ["info", "--format", "{{.DefaultRuntime}}"])
    rc2, guest = run(DOCKER + ["run", "--rm", "--network", "none", PROBE_IMAGE, "uname", "-r"], timeout=120)
    rc3, dmesg = run(DOCKER + ["run", "--rm", "--network", "none", PROBE_IMAGE, "dmesg"], timeout=120)
    host = os.uname().release
    gvisor = rc3 == 0 and "gVisor" in dmesg
    return {
        "default_runtime": info if rc == 0 else None,
        "guest_kernel": guest if rc2 == 0 else None,
        "host_kernel": host,
        "guest_dmesg_says_gvisor": gvisor,
        "kernel_isolation": bool(rc2 == 0 and guest and guest != host and gvisor),
        "probed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def refresh_probe_loop() -> None:
    while True:
        result = isolation_probe()
        with _lock:
            _probe.clear()
            _probe.update(result)
        time.sleep(600)


def _cpu_times() -> tuple[int, int]:
    f = [int(x) for x in Path("/proc/stat").read_text().splitlines()[0].split()[1:]]
    idle = f[3] + (f[4] if len(f) > 4 else 0)
    return sum(f), idle


def cpu_loop() -> None:
    prev = _cpu_times()
    while True:
        time.sleep(1)
        cur = _cpu_times()
        total, idle = cur[0] - prev[0], cur[1] - prev[1]
        prev = cur
        if total > 0:
            with _lock:
                _live["cpu_pct"] = round(100.0 * (total - idle) / total, 1)


def containers_loop() -> None:
    while True:
        rc, out = run(DOCKER + ["ps", "-q"], timeout=30)
        with _lock:
            _live["containers"] = len(out.split()) if rc == 0 else None
            _live["containers_at"] = time.time()
        time.sleep(2)


def images_once() -> None:
    """Count the room daemon's images and their bytes (AB#860). Totals only, no refs.

    Shared layers count once per image, as docker image ls shows sizes.
    """
    count = total = None
    rc, out = run(DOCKER + ["image", "ls", "-a", "-q", "--no-trunc"], timeout=60)
    if rc == 0:
        ids = sorted(set(out.split()))
        count, total = len(ids), 0
        if ids:
            rc, sizes = run(DOCKER + ["image", "inspect", "--format", "{{.Size}}", *ids], timeout=60)
            total = sum(int(s) for s in sizes.split() if s.isdigit()) if rc == 0 else None
            if total is None:
                count = None
    with _lock:
        _live["images_count"], _live["images_bytes"] = count, total


def images_loop() -> None:
    while True:
        images_once()
        time.sleep(60)


def pool_start_loop(stop: threading.Event | None = None) -> None:
    """Check the installed API at start, then every 60 s. document() only reads the result, so a slow
    check never holds the health document. Tests pass an Event and set it at teardown (#325)."""
    stop = stop if stop is not None else threading.Event()
    while not stop.is_set():
        value = pool_start_version()
        with _lock:
            _pool_start_now["value"] = value
        stop.wait(60)


def meminfo() -> dict[str, int]:
    out = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        k, _, v = line.partition(":")
        out[k] = int(v.split()[0]) * 1024
    return out


def _cached(path: Path, parse):
    mtime = path.stat().st_mtime
    hit = _files.get(path)
    if hit is None or hit[0] != mtime:
        hit = (mtime, parse(path.read_text()))
        _files[path] = hit
    return hit[1]


def _parse_env(text: str) -> dict:
    env = dict(line.split("=", 1) for line in text.splitlines() if "=" in line and not line.lstrip().startswith("#"))
    return {k: v.strip().strip('"') for k, v in env.items()}


def workspaces_storage(env: dict, status: Path | None = None) -> dict | None:
    """Sealed data volume state, when the build has one (ROOM_WORKSPACES_SOURCE).

    persistent false: the volume is not open (locked, absent, ...), so this
    boot keeps workspaces on the scratch disk and they end at the next boot.
    """
    if env.get("ROOM_WORKSPACES") != "1" or not env.get("ROOM_WORKSPACES_SOURCE"):
        return None
    path = SEALED_DATA_STATUS if status is None else status
    try:
        doc = json.loads(path.read_text())
    except (OSError, ValueError):
        return {"state": "unknown", "persistent": False, "key_id": None, "detail": f"no readable {path}"}
    return {k: doc.get(k) for k in ("state", "persistent", "key_id", "detail")}


def disk_integrity(env: dict, status: Path | None = None) -> dict | None:
    """Tamper alarm of a sealed build with ROOM_DISK_INTEGRITY on (AB#1176), else None.

    alerts > 0: a disk block failed its integrity check, so the host changed disk
    bytes; reads of it return I/O errors. No readable status (the watcher is not
    running) is reported, never shown as zero alerts.
    """
    mode = env.get("ROOM_DISK_INTEGRITY", "")
    if mode not in ("data", "all"):
        return None
    path = SEALED_INTEGRITY_STATUS if status is None else status
    try:
        doc = json.loads(path.read_text())
        alerts = int(doc.get("alerts", 0))
    except (OSError, ValueError, TypeError, AttributeError):
        return {"mode": mode, "watching": False, "alerts": None, "devices": {}, "detail": f"no readable {path}"}
    return {"mode": mode, "watching": True, "alerts": alerts, "devices": doc.get("devices") or {}}


def image_gc_rule(env: dict) -> dict:
    """The image cleanup rule this hotel runs (room_image_gc.py), for tenants (AB#860).

    Read from room.env with the installer's defaults, so it is what the GC
    timer was started with. A value that is not a number gives the default.
    """
    def num(key: str, default: float) -> float:
        try:
            return float(env.get(key, default))
        except (TypeError, ValueError):
            return default

    return {
        "enabled": str(env.get("ROOM_IMAGE_GC", "1")) == "1",
        "high_pct": num("ROOM_IMAGE_GC_HIGH_PCT", 85.0),
        "low_pct": num("ROOM_IMAGE_GC_LOW_PCT", 70.0),
        "min_idle_minutes": num("ROOM_IMAGE_GC_MIN_IDLE_MIN", 60.0),
    }


def document() -> dict:
    env = _cached(ETC / "room.env", _parse_env)
    machine = _cached(ETC / "machine.json", json.loads)
    size = _cached(ETC / "size.json", json.loads)
    with _lock:
        live = dict(_live)
        pool_start = _pool_start_now["value"]
    if live["containers_at"] is None:
        rc, out = run(DOCKER + ["ps", "-q"])
        live["containers"] = len(out.split()) if rc == 0 else None
    running = live["containers"]
    mi = meminfo()
    data_dir = env.get("ROOM_DATA_DIR", "/")
    du = shutil.disk_usage(data_dir)
    root = shutil.disk_usage("/")
    with _lock:
        probe = dict(_probe)
    return {
        "room_id": env.get("ROOM_ID"),
        "customer": env.get("ROOM_CUSTOMER"),
        "api_profile": env.get("API_PROFILE"),
        "hostname": env.get("ROOM_HOSTNAME"),
        "runtime": "runsc" if probe.get("default_runtime") == "runsc" else probe.get("default_runtime"),
        "kernel_isolation": probe.get("kernel_isolation"),
        "guest_port_ws": GUEST_PORT_WS_VERSION,
        "pool_start": pool_start,
        "isolation_probe": probe,
        "machine": {
            "cpu_model": machine["cpu"]["model"], "threads": machine["cpu"]["threads"],
            "ram_gib": round(machine["memory"]["total_bytes"] / 2**30, 1),
            "kernel": machine["kernel"], "os": machine["os"].get("PRETTY_NAME"),
            "tee": machine["tee"], "assessed_at": machine["assessed_at"],
            "other_workloads": size["already_used"],
        },
        "shape": size["shape"],
        "slots": size["slots"],
        "limiting": size["limiting"],
        "slots_by_resource": size["slots_by_resource"],
        "sandboxes_running": running,
        "free_slots": None if running is None else max(size["slots"] - running, 0),
        "live": {
            "host_mem_used_pct": round(100 * (1 - mi["MemAvailable"] / mi["MemTotal"]), 1),
            "host_mem_used_gib": round((mi["MemTotal"] - mi["MemAvailable"]) / 2**30, 1),
            "host_cpu_pct": live["cpu_pct"],
            "load1": round(os.getloadavg()[0], 1),
            "room_data_used_pct": round(100 * du.used / du.total, 1),
            "room_data_total_bytes": du.total,
            "host_root_used_pct": round(100 * root.used / root.total, 1),
            "images_count": live["images_count"],
            "images_bytes": live["images_bytes"],
        },
        "image_gc": image_gc_rule(env),
        "workspaces_storage": workspaces_storage(env),
        **({"disk_integrity": di} if (di := disk_integrity(env)) is not None else {}),
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def doc_loop(stop: threading.Event | None = None) -> None:
    """Rebuild the health document once a second.

    The daemon passes nothing and runs until the process ends. Tests pass an
    Event and set it at teardown; a loop left running kept printing
    "document failed" into later tests' captured output (#325).
    """
    stop = stop if stop is not None else threading.Event()
    while not stop.is_set():
        try:
            body = json.dumps(document(), sort_keys=True).encode()
            with _lock:
                _doc["body"], _doc["at"] = body, time.time()
        except Exception as exc:  # noqa: BLE001 - keep serving the last document
            print(f"room-health: document failed: {exc!r}", file=sys.stderr, flush=True)
        stop.wait(1)


def load_key() -> str:
    raw = Path(os.environ.get("ROOM_KEY_FILE", str(ETC / "api.key"))).read_text().strip()
    return raw


class Handler(BaseHTTPRequestHandler):
    key = ""

    def log_message(self, fmt, *args):  # no request logging (no secrets in logs)
        return

    def do_GET(self):
        if self.path.split("?")[0] != "/room/health":
            return self._send(404, {"error": {"code": "not_found"}})
        auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        if not hmac.compare_digest(token.encode(), self.key.encode()):
            return self._send(401, {"error": {"code": "unauthorized"}})
        with _lock:
            body, at = _doc["body"], _doc["at"]
        if body is None:  # first second after start
            body = json.dumps(document(), sort_keys=True).encode()
            at = time.time()
        self._send_bytes(200, body, age=time.time() - at)

    def _send(self, code: int, body: dict) -> None:
        self._send_bytes(code, json.dumps(body, sort_keys=True).encode())

    def _send_bytes(self, code: int, data: bytes, age: float | None = None) -> None:
        self.send_response(code)
        if age is not None:
            self.send_header("X-Health-Age-Ms", str(int(age * 1000)))
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main() -> int:
    if "--once" in sys.argv:
        _probe.update(isolation_probe())
        _pool_start_now["value"] = pool_start_version()
        print(json.dumps(document(), indent=2, sort_keys=True))
        return 0
    Handler.key = load_key()
    threading.Thread(target=refresh_probe_loop, daemon=True).start()
    threading.Thread(target=cpu_loop, daemon=True).start()
    threading.Thread(target=containers_loop, daemon=True).start()
    threading.Thread(target=images_loop, daemon=True).start()
    threading.Thread(target=pool_start_loop, daemon=True).start()
    threading.Thread(target=doc_loop, daemon=True).start()
    port = int(os.environ.get("ROOM_HEALTH_PORT", "18091"))
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
