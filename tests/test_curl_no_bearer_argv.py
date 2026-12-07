"""Regression tests ensuring shell scripts never pass Bearer keys in curl argv (RK-10)."""

from __future__ import annotations

import http.server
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
