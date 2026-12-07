"""Regression tests ensuring shell scripts never pass Bearer keys in curl argv (RK-10)."""

from __future__ import annotations

import http.server
import json
import re
import subprocess
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = (
    ROOT / "room-kit" / "sealed" / "install-sealed.sh",
    ROOT / "ops" / "roll" / "roll.sh",
    ROOT / "scripts" / "build_runtime_probe.sh",
    ROOT / "scripts" / "snp_staging_canary.sh",
    ROOT / "scripts" / "prepull-sealed-lfm3.sh",
    ROOT / "scripts" / "sealed_hotel_freeze_thaw_proof.sh",
)

# Matches -H "Authorization: Bearer ..." passed directly in curl argv.
ARGV_BEARER_RE = re.compile(r"""-H\s+["']Authorization:\s*Bearer\b""")


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: str(p.relative_to(ROOT)))
def test_shell_scripts_valid_syntax_lf_and_no_bearer_in_argv(script: Path) -> None:
    raw = script.read_bytes()
    assert b"\r\n" not in raw, f"{script.name} has CRLF line endings"
    text = raw.decode("utf-8")
    assert ARGV_BEARER_RE.search(text) is None, f"{script.name} passes Bearer token in curl argv"
    assert "-H @" in text or '-H "@' in text, f"{script.name} expected to pass Authorization header via file/fd"
    res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr


def test_curl_header_from_fd_delivers_bearer_without_leaking_argv() -> None:
    seen: list[str | None] = []

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args) -> None:
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        port = server.server_address[1]
        token = "secret-test-bearer-999"
        cmd = (
            f"curl -fsS -H @<(printf 'Authorization: Bearer %s\\n' '{token}') "
            f"http://127.0.0.1:{port}/"
        )
        res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, check=False)
        assert res.returncode == 0, res.stderr
        assert res.stdout == "ok"
        assert seen == [f"Bearer {token}"]
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# End to end: run the real scripts against a local server. While each request
# is in flight the server scans every process's argv for the key; the key must
# reach the server in the Authorization header and must never be in any argv.
# ---------------------------------------------------------------------------

KEY = "rk10-test-key-7f3a9c"


def _argv_holding(secret: str) -> list[str]:
    hits = []
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            argv = (proc / "cmdline").read_bytes()
        except OSError:
            continue
        if secret.encode() in argv:
            hits.append(argv.replace(b"\0", b" ").decode(errors="replace")[:200])
    return hits


class _Recorder(http.server.BaseHTTPRequestHandler):
    seen: list = []
    leaks: list = []

    def _answer(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        type(self).seen.append(self.headers.get("Authorization"))
        type(self).leaks.extend(_argv_holding(KEY))
        state = "frozen" if self.path.endswith("/freeze") else "running"
        body = json.dumps({"id": "x1", "prefetch_id": "p1", "state": state, "exit_code": 0,
                           "sandboxes": [], "hotels": []}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_DELETE = do_PATCH = _answer

    def log_message(self, *args) -> None:
        return


@pytest.fixture
def server():
    _Recorder.seen, _Recorder.leaks = [], []
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Recorder)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}"
    finally:
        srv.shutdown()
        srv.server_close()


def _run(cmd: list[str], env: dict[str, str], tmp_path: Path) -> subprocess.CompletedProcess:
    base = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "TMPDIR": str(tmp_path / "tmp")}
    (tmp_path / "tmp").mkdir(exist_ok=True)
    return subprocess.run(cmd, env={**base, **env}, capture_output=True, text=True, timeout=60, cwd=tmp_path)


def _assert_key_sent_and_hidden(r: subprocess.CompletedProcess, minimum: int = 1) -> None:
    assert len(_Recorder.seen) >= minimum, r.stdout + r.stderr
    assert all(h == f"Bearer {KEY}" for h in _Recorder.seen), _Recorder.seen
    assert _Recorder.leaks == []
    assert KEY not in r.stdout and KEY not in r.stderr


def test_snp_canary_sends_key_by_header_only(server, tmp_path):
    r = _run(["bash", str(ROOT / "scripts/snp_staging_canary.sh")],
             {"STAGING_BASE_URL": server, "STAGING_API_KEY": KEY, "EVIDENCE_DIR": str(tmp_path / "ev")}, tmp_path)
    _assert_key_sent_and_hidden(r, minimum=2)


def test_prepull_sends_key_by_header_only(server, tmp_path):
    r = _run(["bash", str(ROOT / "scripts/prepull-sealed-lfm3.sh")], {"BROKER": server, "CATHEDRAL_API_KEY": KEY}, tmp_path)
    assert r.returncode == 0, r.stderr
    _assert_key_sent_and_hidden(r)


def test_build_runtime_probe_sends_key_by_header_only(server, tmp_path):
    keyf = tmp_path / "ops.key"
    keyf.write_text(KEY)
    r = _run(["bash", str(ROOT / "scripts/build_runtime_probe.sh")], {"BROKER_KEY_FILE": str(keyf), "BROKER_URL": server}, tmp_path)
    _assert_key_sent_and_hidden(r)


def test_freeze_thaw_header_file_is_private_and_removed(server, tmp_path):
    r = _run(["bash", str(ROOT / "scripts/sealed_hotel_freeze_thaw_proof.sh")],
             {"CATHEDRAL_BROKER_URL": server, "CATHEDRAL_BROKER_BEARER": KEY,
              "CATHEDRAL_EVIDENCE_DIR": str(tmp_path / "ev")}, tmp_path)
    _assert_key_sent_and_hidden(r)
    assert r.returncode == 0, r.stdout + r.stderr
    # The script keeps its own response-header temp file; the auth header file must be gone.
    for f in [*(tmp_path / "tmp").rglob("*"), *(tmp_path / "ev").rglob("*")]:
        if f.is_file():
            assert KEY not in f.read_text(errors="replace"), f"key left in {f.name}"


def _function_harness(script: Path, names: tuple[str, ...]) -> str:
    """The named top-level shell functions of a script, so one can run without the rest."""
    text = script.read_text()
    out = []
    for name in names:
        m = re.search(rf"^{name}\(\) \{{.*?^\}}$|^{name}\(\) \{{[^\n]*\}}$", text, re.S | re.M)
        assert m, name
        out.append(m.group(0))
    return "\n".join(out)


def test_roll_broker_calls_send_key_by_header_only(server, tmp_path):
    keyf = tmp_path / "opkey"
    keyf.write_text(KEY + "\n")
    fns = _function_harness(ROOT / "ops/roll/roll.sh",
                            ("opkey", "drain", "hotel_state", "guard_rooms", "broker_busy", "restart_check", "hotel_snapshots"))
    script = fns + "\ndrain true; echo; hotel_state; guard_rooms; broker_busy; restart_check; hotel_snapshots\n"
    r = _run(["bash", "-c", script], {"OPKEY_FILE": str(keyf), "BROKER": server, "HOTEL": "h1"}, tmp_path)
    _assert_key_sent_and_hidden(r, minimum=6)


def test_install_sealed_room_count_sends_key_by_header_only(server, tmp_path):
    keyf = tmp_path / "hotel.key"
    keyf.write_text(KEY + "\n")
    host, port = server.removeprefix("http://").split(":")
    fns = _function_harness(ROOT / "room-kit/sealed/install-sealed.sh", ("refuse_sealed_restart_with_rooms",))
    fns = fns.replace(":18090/", f":{port}/")
    script = "systemctl() { return 0; }\n" + fns + "\nrefuse_sealed_restart_with_rooms && echo counted-zero\n"
    r = _run(["bash", "-c", script], {"SEALED_API_KEY_FILE": str(keyf), "SEALED_GUEST_IP": host, "UNIT": "x"}, tmp_path)
    assert "counted-zero" in r.stdout, r.stderr
    _assert_key_sent_and_hidden(r)


def test_positive_control_argv_scan_catches_the_old_form(server, tmp_path):
    """The scan must see a key passed the old way, or the tests above prove nothing."""
    r = _run(["bash", "-c", 'curl -sS -H "Authorization: Bearer $K" "$U/"'], {"K": KEY, "U": server}, tmp_path)
    assert r.returncode == 0, r.stderr
    assert _Recorder.seen == [f"Bearer {KEY}"]
    assert _Recorder.leaks, "argv scan did not see a key passed in curl argv"
