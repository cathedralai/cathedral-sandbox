"""AB#1187 Steps 2 & 4 + AB#897: guest snapshot offload, reseal, import, snapshot_import receipt,
end-to-end fake broker(#1045)+guest cross-hotel fallback, and save/fork latency checks.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import importlib.util
import json
import os
import re
import stat
import statistics
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from cathedral import snapshot_seal as ss
from cathedral.sandbox_api import ApiKey, CreateSandboxRequest, ImageSource, Resources
from cathedral.sandbox_guest import DockerClient, DockerGuestProvider
from cathedral.sandbox_provider import InMemorySandboxProvider, QuotaLimits, SandboxOpError
from cathedral.sandbox_server import SandboxApplication
from tests.fake_docker_cli import FakeDocker, install as install_fake_docker

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / "room-kit"

_rr_spec = importlib.util.spec_from_file_location("room_receipts_offload_t", KIT / "room_receipts.py")
rr = importlib.util.module_from_spec(_rr_spec)
_rr_spec.loader.exec_module(rr)

_vr_spec = importlib.util.spec_from_file_location("verify_receipts_offload_t", KIT / "verify_receipts.py")
vr = importlib.util.module_from_spec(_vr_spec)
_vr_spec.loader.exec_module(vr)

RES = Resources(vcpu=1, memory_gib=1, disk_gib=5)

# ---------------------------------------------------------------- fake rclone 1.76.0 (Hippius sub-token aware)

_FAKE_RCLONE = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

STATE_FILE = Path(os.environ["FAKE_RCLONE_STATE"])
STORE_DIR = Path(os.environ["FAKE_RCLONE_DIR"])
STORE_DIR.mkdir(parents=True, exist_ok=True)


def load_state():
    return json.loads(STATE_FILE.read_text())


def save_state(st):
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(st))
    os.replace(tmp, STATE_FILE)


def main():
    argv = sys.argv[1:]
    akid = os.environ.get("RCLONE_CONFIG_HIPPIUS_ACCESS_KEY_ID", "")
    secret = os.environ.get("RCLONE_CONFIG_HIPPIUS_SECRET_ACCESS_KEY", "")
    # Security invariant: credentials must NEVER appear in argv.
    joined = " ".join(argv)
    if (akid and akid in joined) or (secret and secret in joined):
        sys.stderr.write("SECURITY VIOLATION: credential appeared in rclone argv\n")
        return 99
    if os.environ.get("RCLONE_CONFIG") != "/dev/null":
        sys.stderr.write("SECURITY VIOLATION: RCLONE_CONFIG must be /dev/null\n")
        return 98
    if (
        os.environ.get("RCLONE_CONFIG_HIPPIUS_TYPE") != "s3"
        or os.environ.get("RCLONE_CONFIG_HIPPIUS_PROVIDER") != "Other"
        or os.environ.get("RCLONE_CONFIG_HIPPIUS_FORCE_PATH_STYLE") != "true"
        or os.environ.get("RCLONE_CONFIG_HIPPIUS_NO_CHECK_BUCKET") != "true"
        or os.environ.get("RCLONE_CONFIG_HIPPIUS_LIST_VERSION") != "2"
    ):
        sys.stderr.write("missing required Hippius rclone env options\n")
        return 97

    if len(argv) != 2 or argv[0] not in ("rcat", "cat"):
        sys.stderr.write(f"unsupported rclone invocation: {argv}\n")
        return 2
    cmd, remote = argv
    if not remote.startswith("hippius:"):
        sys.stderr.write("remote must start with hippius:\n")
        return 2
    path_part = remote[len("hippius:"):]
    bucket, _, key = path_part.partition("/")

    st = load_state()
    st.setdefault("calls", []).append({
        "cmd": cmd,
        "remote": remote,
        "endpoint": os.environ.get("RCLONE_CONFIG_HIPPIUS_ENDPOINT", ""),
        "region": os.environ.get("RCLONE_CONFIG_HIPPIUS_REGION", ""),
        "akid": akid,
    })
    save_state(st)

    if st.get("down"):
        sys.stderr.write("hippius unreachable\n")
        return 1

    # Enforce scoped sub-token permissions (prefix + actions + not revoked).
    tokens = st.get("tokens") or {}
    tok = tokens.get(akid)
    if tok is None or tok.get("secret") != secret or tok.get("revoked"):
        sys.stderr.write("403 invalid or revoked sub-token\n")
        return 1
    if tok.get("bucket") != bucket or not key.startswith(tok.get("prefix", "")):
        sys.stderr.write("403 outside token prefix scope\n")
        return 1
    need_action = "write" if cmd == "rcat" else "read"
    if need_action not in (tok.get("actions") or []):
        sys.stderr.write(f"403 token lacks {need_action} permission\n")
        return 1

    obj_path = STORE_DIR / bucket / key
    if cmd == "rcat":
        obj_path.parent.mkdir(parents=True, exist_ok=True)
        data = sys.stdin.buffer.read()
        obj_path.write_bytes(data)
        if st.get("tamper_after_upload") and key.endswith(st["tamper_after_upload"]):
            bad = bytearray(data)
            bad[len(bad) // 2] ^= 0xFF
            obj_path.write_bytes(bytes(bad))
        return 0

    if not obj_path.is_file():
        sys.stderr.write("404 object not found\n")
        return 1
    sys.stdout.buffer.write(obj_path.read_bytes())
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


class FakeHippius:
    """In-memory-controlled fake Hippius S3 store + scoped sub-token authority for rclone."""

    def __init__(self, root: Path):
        self.root = root
        self.store_dir = root / "hippius-objects"
        self.state_file = root / "hippius-state.json"
        self.rclone_bin = root / "rclone"
        self.rclone_bin.write_text(_FAKE_RCLONE)
        self.rclone_bin.chmod(self.rclone_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        self.state_file.write_text(json.dumps({"tokens": {}, "calls": [], "down": False, "tamper_after_upload": ""}))
        self._seq = 0

    def env(self) -> dict[str, str]:
        return {
            "FAKE_RCLONE_STATE": str(self.state_file),
            "FAKE_RCLONE_DIR": str(self.store_dir),
        }

    def state(self) -> dict[str, Any]:
        return json.loads(self.state_file.read_text())

    def _update(self, fn) -> None:
        st = self.state()
        fn(st)
        self.state_file.write_text(json.dumps(st))

    def mint_subtoken(self, *, bucket: str, prefix: str, actions: list[str]) -> tuple[str, str, str]:
        self._seq += 1
        tok_id = f"tok_{self._seq}"
        akid = f"AKID_{self._seq:04d}"
        secret = f"SECRET_{self._seq:04d}_{os.urandom(8).hex()}"

        def _add(st):
            st["tokens"][akid] = {
                "id": tok_id,
                "secret": secret,
                "bucket": bucket,
                "prefix": prefix,
                "actions": list(actions),
                "revoked": False,
            }

        self._update(_add)
        return tok_id, akid, secret

    def revoke_subtoken(self, akid: str) -> None:
        def _rev(st):
            if akid in st["tokens"]:
                st["tokens"][akid]["revoked"] = True

        self._update(_rev)

    def set_down(self, down: bool) -> None:
        self._update(lambda st: st.__setitem__("down", down))

    def set_tamper_after_upload(self, suffix: str) -> None:
        self._update(lambda st: st.__setitem__("tamper_after_upload", suffix))

    def object_bytes(self, bucket: str, key: str) -> bytes:
        return (self.store_dir / bucket / key).read_bytes()

    def write_object(self, bucket: str, key: str, data: bytes) -> None:
        p = self.store_dir / bucket / key
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    def all_stored_bytes(self) -> bytes:
        parts = []
        if self.store_dir.exists():
            for p in sorted(self.store_dir.rglob("*")):
                if p.is_file():
                    parts.append(p.read_bytes())
        return b"".join(parts)


class HotelStack:
    """Real SandboxApplication(DockerGuestProvider) behind real room_receipts.Server with isolated FakeDocker."""

    def __init__(
        self,
        *,
        hotel_id: str,
        root: Path,
        hippius: FakeHippius,
        api_key: str,
        monkeypatch: pytest.MonkeyPatch,
        max_running: int = 4,
        cluster_kek: bytes | None = None,
    ):
        self.hotel_id = hotel_id
        self.api_key = api_key
        self.root = root / hotel_id
        self.root.mkdir(parents=True, exist_ok=True)
        self.kek = ss.kek_from_root(os.urandom(32))
        self.x25519_priv, self.x25519_pub = ss.generate_x25519_keypair()

        # Isolated FakeDocker state per hotel (shared docker script on PATH, per-hotel FAKE_DOCKER_STATE).
        dk_dir = self.root / "docker-bin"
        self.docker = _mk_docker(dk_dir, monkeypatch)
        client = DockerClient(extra_env={"FAKE_DOCKER_STATE": str(dk_dir / "fake-docker-state.json")})

        monkeypatch.setattr(rr, "tsm_provider", lambda: None)
        self.ledger = rr.Ledger(hotel_id, str(self.root / "receipts"))

        inner = InMemorySandboxProvider(
            limits=QuotaLimits(running_sandboxes=max_running, vcpu=max_running * 4, memory_gib=max_running * 4),
            keys=(ApiKey(key=api_key, project="broker", max_running=max_running),),
            require_known_keys=True,
        )
        self.provider = DockerGuestProvider(
            inner=inner,
            client=client,
            snapshot_kek=self.kek,
            snapshot_cluster_kek=cluster_kek,
            snapshot_x25519_private=self.x25519_priv,
            snapshot_hotel_name=hotel_id,
            snapshot_binding_sha256=self.ledger.binding_sha256,
            rclone_bin=str(hippius.rclone_bin),
        )
        self.app = SandboxApplication(self.provider, require_auth=True)

        app = self.app

        class _ApiHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                resp = app.dispatch(self.command, self.path, dict(self.headers.items()), body)
                self.send_response(resp.status)
                for k, v in resp.headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp.body)))
                self.end_headers()
                self.wfile.write(resp.body)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle

        self.api_srv = ThreadingHTTPServer(("127.0.0.1", 0), _ApiHandler)
        threading.Thread(target=self.api_srv.serve_forever, daemon=True).start()

        self.front_srv = rr.Server(
            ("127.0.0.1", 0),
            self.ledger,
            self.api_srv.server_address[1],
            1,
            api_key.encode(),
            "/nonexistent.sock",
            pool_scan=False,
        )
        threading.Thread(target=self.front_srv.serve_forever, daemon=True).start()
        self.port = self.front_srv.server_address[1]

    def call(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | bytes | None = None,
        *,
        guest: str = "cathedral-customer-sealed",
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        raw = json.dumps(body).encode() if isinstance(body, dict) else (body or b"")
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "X-Cathedral-Guest": guest,
            "Content-Type": "application/json",
            **(extra_headers or {}),
        }
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            conn.request(method, path, body=raw if raw else None, headers=headers)
            r = conn.getresponse()
            return r.status, dict(r.getheaders()), r.read()
        finally:
            conn.close()

    def close(self) -> None:
        self.front_srv.shutdown()
        self.front_srv.server_close()
        self.api_srv.shutdown()
        self.api_srv.server_close()
        self.provider.close()


def _mk_docker(path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeDocker:
    path.mkdir(parents=True, exist_ok=True)
    docker = install_fake_docker(path, monkeypatch)
    docker.add_image("alpine:3.20")
    return docker


def _receipt_from(headers: dict[str, str]) -> dict[str, Any]:
    raw = headers["X-Room-Receipt"]
    return json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))


# ---------------------------------------------------------------- unit & security tests


def test_switch_off_returns_404_on_all_new_routes(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("ROOM_SNAPSHOT_OFFLOAD", raising=False)
    docker = install_fake_docker(tmp_path, monkeypatch)
    docker.add_image("alpine:3.20")
    provider = DockerGuestProvider(snapshot_kek=ss.kek_from_root(os.urandom(32)))
    try:
        app = SandboxApplication(provider, require_auth=False)
        for path in ("/v1/snapshots/snap_0123456789ab/offload", "/v1/snapshots/snap_0123456789ab/reseal", "/v1/snapshots/import"):
            resp = app.dispatch("POST", path, {}, b"{}")
            assert resp.status == 404
            assert json.loads(resp.body)["error"]["code"] == "snapshot_offload_disabled"
    finally:
        provider.close()


def test_offload_without_kek_fails_closed_503(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ROOM_SNAPSHOT_OFFLOAD", "1")
    monkeypatch.delenv("ROOM_SNAPSHOT_KEK_FILE", raising=False)
    docker = install_fake_docker(tmp_path, monkeypatch)
    docker.add_image("alpine:3.20")
    provider = DockerGuestProvider(snapshot_hotel_name="nc-sealed-2")
    try:
        src = provider.create(CreateSandboxRequest(image=ImageSource(image="alpine:3.20"), resources=RES), api_key="k", idempotency=None, body_digest="s")["id"]
        sid = provider.get_operation(provider.snapshot(src))["result"]["snapshot_id"]
        with pytest.raises(SandboxOpError) as exc:
            provider.offload_snapshot(sid, {})
        assert (exc.value.code, exc.value.http_status) == ("snapshot_offload_nokey", 503)
    finally:
        provider.close()


def test_s3_endpoint_and_prefix_validation(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ROOM_SNAPSHOT_OFFLOAD", "1")
    monkeypatch.setenv("ROOM_SNAPSHOT_S3_HOST", "s3.hippius.com")
    hippius = FakeHippius(tmp_path)
    for k, v in hippius.env().items():
        monkeypatch.setenv(k, v)
    _mk_docker(tmp_path / "dk", monkeypatch)
    provider = DockerGuestProvider(
        snapshot_kek=ss.kek_from_root(os.urandom(32)),
        snapshot_hotel_name="nc-sealed-2",
        rclone_bin=str(hippius.rclone_bin),
    )
    try:
        src = provider.create(CreateSandboxRequest(image=ImageSource(image="alpine:3.20"), resources=RES), api_key="k", idempotency=None, body_digest="s")["id"]
        sid = provider.get_operation(provider.snapshot(src))["result"]["snapshot_id"]
        base = {
            "endpoint": "https://s3.hippius.com",
            "region": "decentralized",
            "bucket": "cathedral-snaps-1",
            "prefix": f"snap/nc-sealed-2/{sid}/",
            "access_key_id": "AK",
            "secret_access_key": "SK",
        }
        # Wrong host refused by measured ROOM_SNAPSHOT_S3_HOST.
        with pytest.raises(SandboxOpError) as exc:
            provider.offload_snapshot(sid, {**base, "endpoint": "https://evil.example"})
        assert (exc.value.code, exc.value.http_status) == ("storage_endpoint_refused", 403)
        # Plain http refused.
        with pytest.raises(SandboxOpError) as exc:
            provider.offload_snapshot(sid, {**base, "endpoint": "http://s3.hippius.com"})
        assert (exc.value.code, exc.value.http_status) == ("invalid_storage_endpoint", 400)
        # Wrong prefix hotel refused.
        with pytest.raises(SandboxOpError) as exc:
            provider.offload_snapshot(sid, {**base, "prefix": f"snap/other-hotel/{sid}/"})
        assert (exc.value.code, exc.value.http_status) == ("invalid_storage_prefix", 400)
        # Traversal refused.
        with pytest.raises(SandboxOpError) as exc:
            provider.offload_snapshot(sid, {**base, "prefix": f"snap/nc-sealed-2/../{sid}/"})
        assert (exc.value.code, exc.value.http_status) == ("invalid_storage_prefix", 400)
    finally:
        provider.close()


def test_readback_verify_catches_hippius_tampering_on_offload(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ROOM_SNAPSHOT_OFFLOAD", "1")
    hippius = FakeHippius(tmp_path)
    for k, v in hippius.env().items():
        monkeypatch.setenv(k, v)
    hippius.set_tamper_after_upload("work.tar.gz.sealed")
    _mk_docker(tmp_path / "dk", monkeypatch)
    provider = DockerGuestProvider(
        snapshot_kek=ss.kek_from_root(os.urandom(32)),
        snapshot_hotel_name="nc-sealed-2",
        rclone_bin=str(hippius.rclone_bin),
    )
    try:
        src = provider.create(CreateSandboxRequest(image=ImageSource(image="alpine:3.20"), resources=RES), api_key="k", idempotency=None, body_digest="s")["id"]
        sid = provider.get_operation(provider.snapshot(src))["result"]["snapshot_id"]
        prefix = f"snap/nc-sealed-2/{sid}/"
        _, akid, secret = hippius.mint_subtoken(bucket="snaps-1", prefix=prefix, actions=["read", "write"])
        with pytest.raises(SandboxOpError) as exc:
            provider.offload_snapshot(sid, {
                "endpoint": "https://s3.hippius.com",
                "region": "decentralized",
                "bucket": "snaps-1",
                "prefix": prefix,
                "access_key_id": akid,
                "secret_access_key": secret,
            })
        assert (exc.value.code, exc.value.http_status) == ("snapshot_offload_verify_failed", 502)
    finally:
        provider.close()


def test_reseal_refuses_unverified_x25519_and_fails_closed_without_cluster_kek(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ROOM_SNAPSHOT_OFFLOAD", "1")
    hippius = FakeHippius(tmp_path)
    for k, v in hippius.env().items():
        monkeypatch.setenv(k, v)
    _mk_docker(tmp_path / "dk", monkeypatch)
    provider = DockerGuestProvider(
        snapshot_kek=ss.kek_from_root(os.urandom(32)),
        snapshot_hotel_name="hotel-a",
        rclone_bin=str(hippius.rclone_bin),
    )
    try:
        src = provider.create(CreateSandboxRequest(image=ImageSource(image="alpine:3.20"), resources=RES), api_key="k", idempotency=None, body_digest="s")["id"]
        sid = provider.get_operation(provider.snapshot(src))["result"]["snapshot_id"]
        prefix = f"snap/hotel-a/{sid}/"
        _, akid, secret = hippius.mint_subtoken(bucket="snaps-1", prefix=prefix, actions=["read", "write"])
        provider.offload_snapshot(sid, {
            "endpoint": "https://s3.hippius.com",
            "region": "decentralized",
            "bucket": "snaps-1",
            "prefix": prefix,
            "access_key_id": akid,
            "secret_access_key": secret,
        })
        # Cross-hotel reseal without a configured cluster KEK must fail closed (422).
        with pytest.raises(SandboxOpError) as exc:
            provider.reseal_snapshot(sid, {"target_hotel": "hotel-b", "target_binding_sha256": "a" * 64})
        assert (exc.value.code, exc.value.http_status) == ("snapshot_reseal_target_key_required", 422)

        # Caller-supplied target_x25519_public_b64 must be refused (422) until target attestation verification is wired,
        # so an operator/broker cannot exfiltrate a snapshot DEK to an unverified public key.
        _, attacker_pub = ss.generate_x25519_keypair()
        with pytest.raises(SandboxOpError) as exc:
            provider.reseal_snapshot(sid, {
                "target_hotel": "hotel-b",
                "target_binding_sha256": "b" * 64,
                "target_x25519_public_b64": attacker_pub,
            })
        assert (exc.value.code, exc.value.http_status) == ("snapshot_reseal_x25519_unverified", 422)

        # Even for same-hotel reseal, caller-supplied target_x25519_public_b64 is refused.
        with pytest.raises(SandboxOpError) as exc:
            provider.reseal_snapshot(sid, {
                "target_hotel": "hotel-a",
                "target_binding_sha256": "b" * 64,
                "target_x25519_public_b64": attacker_pub,
            })
        assert (exc.value.code, exc.value.http_status) == ("snapshot_reseal_x25519_unverified", 422)
    finally:
        provider.close()


def test_offload_concurrent_same_snapshot_returns_409(tmp_path, monkeypatch) -> None:
    """Two concurrent offloads of the same snapshot must not race (second gets 409 snapshot_offload_in_progress)."""
    monkeypatch.setenv("ROOM_SNAPSHOT_OFFLOAD", "1")
    hippius = FakeHippius(tmp_path)
    for k, v in hippius.env().items():
        monkeypatch.setenv(k, v)
    _mk_docker(tmp_path / "dk", monkeypatch)
    provider = DockerGuestProvider(
        snapshot_kek=ss.kek_from_root(os.urandom(32)),
        snapshot_hotel_name="hotel-a",
        rclone_bin=str(hippius.rclone_bin),
    )
    try:
        src = provider.create(CreateSandboxRequest(image=ImageSource(image="alpine:3.20"), resources=RES), api_key="k", idempotency=None, body_digest="s")["id"]
        sid = provider.get_operation(provider.snapshot(src))["result"]["snapshot_id"]
        prefix = f"snap/hotel-a/{sid}/"
        _, akid, secret = hippius.mint_subtoken(bucket="snaps-1", prefix=prefix, actions=["read", "write"])
        body = {
            "endpoint": "https://s3.hippius.com",
            "region": "decentralized",
            "bucket": "snaps-1",
            "prefix": prefix,
            "access_key_id": akid,
            "secret_access_key": secret,
        }

        entered = threading.Event()
        release = threading.Event()
        from cathedral import snapshot_offload as so

        orig_seal = so.seal_file_to_rclone

        def slow_seal(*args, **kwargs):
            entered.set()
            assert release.wait(timeout=10.0)
            return orig_seal(*args, **kwargs)

        monkeypatch.setattr(so, "seal_file_to_rclone", slow_seal)
        first_result: dict[str, Any] = {}
        first_error: list[BaseException] = []

        def run_first() -> None:
            try:
                first_result.update(provider.offload_snapshot(sid, body))
            except BaseException as exc:  # noqa: BLE001
                first_error.append(exc)

        t = threading.Thread(target=run_first, daemon=True)
        t.start()
        assert entered.wait(timeout=10.0)

        # Second concurrent offload of the same snapshot fails fast with 409.
        with pytest.raises(SandboxOpError) as exc:
            provider.offload_snapshot(sid, body)
        assert (exc.value.code, exc.value.http_status) == ("snapshot_offload_in_progress", 409)

        release.set()
        t.join(timeout=15.0)
        assert not first_error, first_error
        assert first_result.get("state") == "stored"

        # After completion, the in-flight guard is cleared and a subsequent offload is permitted.
        monkeypatch.setattr(so, "seal_file_to_rclone", orig_seal)
        second = provider.offload_snapshot(sid, body)
        assert second["state"] == "stored"
    finally:
        provider.close()


def test_import_rejects_full_store_before_downloading_archives(tmp_path, monkeypatch) -> None:
    """When the target store lacks quota for manifest size_bytes, import fails 429 BEFORE downloading work/image or docker load."""
    monkeypatch.setenv("ROOM_SNAPSHOT_OFFLOAD", "1")
    hippius = FakeHippius(tmp_path)
    for k, v in hippius.env().items():
        monkeypatch.setenv(k, v)
    cluster_kek = ss.kek_from_root(os.urandom(32))
    _mk_docker(tmp_path / "dk-a", monkeypatch)
    _mk_docker(tmp_path / "dk-b", monkeypatch)
    prov_a = DockerGuestProvider(
        client=DockerClient(extra_env={"FAKE_DOCKER_STATE": str(tmp_path / "dk-a" / "fake-docker-state.json")}),
        snapshot_kek=ss.kek_from_root(os.urandom(32)),
        snapshot_cluster_kek=cluster_kek,
        snapshot_hotel_name="hotel-a",
        rclone_bin=str(hippius.rclone_bin),
    )
    # Target hotel with a tiny snapshot byte cap (1 byte) so any non-empty snapshot exceeds quota.
    prov_b = DockerGuestProvider(
        inner=InMemorySandboxProvider(max_snapshot_bytes=1),
        client=DockerClient(extra_env={"FAKE_DOCKER_STATE": str(tmp_path / "dk-b" / "fake-docker-state.json")}),
        snapshot_kek=ss.kek_from_root(os.urandom(32)),
        snapshot_cluster_kek=cluster_kek,
        snapshot_hotel_name="hotel-b",
        rclone_bin=str(hippius.rclone_bin),
    )
    try:
        src = prov_a.create(CreateSandboxRequest(image=ImageSource(image="alpine:3.20"), resources=RES), api_key="k", idempotency=None, body_digest="s")["id"]
        prov_a.write_file(src, "/work/data.bin", b"x" * 2048, None)
        sid = prov_a.get_operation(prov_a.snapshot(src))["result"]["snapshot_id"]
        prefix = f"snap/hotel-a/{sid}/"
        _, up_ak, up_sk = hippius.mint_subtoken(bucket="snaps-1", prefix=prefix, actions=["read", "write"])
        off = prov_a.offload_snapshot(sid, {
            "endpoint": "https://s3.hippius.com",
            "region": "decentralized",
            "bucket": "snaps-1",
            "prefix": prefix,
            "access_key_id": up_ak,
            "secret_access_key": up_sk,
        })
        calls_before = len(hippius.state()["calls"])

        _, rd_ak, rd_sk = hippius.mint_subtoken(bucket="snaps-1", prefix=prefix, actions=["read"])
        with pytest.raises(SandboxOpError) as exc:
            prov_b.import_snapshot({
                "snapshot_id": sid,
                "source_hotel": "hotel-a",
                "bucket": "snaps-1",
                "prefix": prefix,
                "endpoint": "https://s3.hippius.com",
                "region": "decentralized",
                "access_key_id": rd_ak,
                "secret_access_key": rd_sk,
                "manifest_sha256": off["manifest_sha256"],
                "key_wraps": off["key_wraps"],
            }, api_key="k")
        assert (exc.value.code, exc.value.http_status) == ("snapshot_store_sold_out", 429)

        # Only manifest.sealed was fetched; work.tar.gz.sealed and image.tar.sealed were NEVER downloaded.
        new_calls = hippius.state()["calls"][calls_before:]
        remotes = [c["remote"] for c in new_calls]
        assert len(remotes) == 1 and remotes[0].endswith("/manifest.sealed"), remotes
        assert prov_b.list_snapshots() == []
    finally:
        prov_a.close()
        prov_b.close()


# ---------------------------------------------------------------- E2E fake test: broker(#1045) + guest


def test_e2e_broker_1045_plus_guest_cross_hotel_fallback_and_receipts(tmp_path, monkeypatch) -> None:
    """End-to-end fake test matching PR #1045's exact broker flow + real guest routes & receipts front:
      save on Hotel A -> async offload (scoped write sub-token, revoked) ->
      Hotel A full -> fork request -> broker reseals DEK + mints read-only sub-token ->
      Hotel B imports (snapshot_import receipt) -> read token revoked ->
      fork on Hotel B restores /work & image and emits valid fork receipt ->
      offline verifier (verify_receipts.py) verifies Hotel B and combined Hotel A+B chains.
    """
    monkeypatch.setenv("ROOM_SNAPSHOT_OFFLOAD", "1")
    hippius = FakeHippius(tmp_path)
    for k, v in hippius.env().items():
        monkeypatch.setenv(k, v)

    # Shared cluster KEK simulates attested fleet KEK (also test X25519 path below).
    cluster_kek = ss.kek_from_root(os.urandom(32))
    hotel_a = HotelStack(
        hotel_id="nc-sealed-a",
        root=tmp_path,
        hippius=hippius,
        api_key="hotel-a-key-" + "a" * 24,
        monkeypatch=monkeypatch,
        max_running=1,  # 1 slot so Hotel A becomes full immediately
        cluster_kek=cluster_kek,
    )
    hotel_b = HotelStack(
        hotel_id="nc-sealed-b",
        root=tmp_path,
        hippius=hippius,
        api_key="hotel-b-key-" + "b" * 24,
        monkeypatch=monkeypatch,
        max_running=4,
        cluster_kek=cluster_kek,
    )
    try:
        guest = "cathedral-customer-sealed"
        bucket = "cathedral-snaps-1"

        # 1. Create room on Hotel A (fills Hotel A's 1 slot) and write confidential file in /work.
        st, hdrs, out = hotel_a.call(
            "POST",
            "/v1/sandboxes",
            {"image": "alpine:3.20", "resources": {"vcpu": 1, "memory_gib": 1, "disk_gib": 5}},
            guest=guest,
        )
        assert st in (200, 201, 202), out
        room_a = json.loads(out)["id"]
        secret_work = b"CONFIDENTIAL_CUSTOMER_MODEL_WEIGHTS_42\n"
        st, _, out = hotel_a.call("PUT", f"/v1/sandboxes/{room_a}/files?path=/work/weights.txt", secret_work, guest=guest)
        assert st in (200, 204), out

        # 2. Save snapshot on Hotel A (normal path -> 202 + signed snapshot receipt).
        st, hdrs, out = hotel_a.call("POST", f"/v1/sandboxes/{room_a}/snapshot", {"name": "ckpt-1", "ttl_seconds": 3600}, guest=guest)
        assert st == 202, out
        snap_doc = json.loads(out)["result"]
        sid = snap_doc["snapshot_id"]
        snap_receipt_a = _receipt_from(hdrs)
        assert snap_receipt_a["statement"]["action"] == "snapshot"
        assert snap_receipt_a["statement"]["snapshot_id"] == sid

        # 3. Broker (#1045) async offload: mints scoped write+read sub-token, calls POST /v1/snapshots/{id}/offload,
        #    immediately revokes upload token, and records catalog entry.
        prefix = f"snap/nc-sealed-a/{sid}/"
        _, up_akid, up_secret = hippius.mint_subtoken(bucket=bucket, prefix=prefix, actions=["read", "write"])
        st, _, out = hotel_a.call(
            "POST",
            f"/v1/snapshots/{sid}/offload",
            {
                "endpoint": "https://s3.hippius.com",
                "region": "decentralized",
                "bucket": bucket,
                "prefix": prefix,
                "access_key_id": up_akid,
                "secret_access_key": up_secret,
                "expires_at": "2026-12-09T00:00:00Z",
            },
            guest=guest,
        )
        hippius.revoke_subtoken(up_akid)
        assert st == 200, out
        offload_out = json.loads(out)
        assert offload_out["state"] == "stored"
        assert offload_out["sealed_bytes"] > 0
        assert re.fullmatch(r"[0-9a-f]{64}", offload_out["manifest_sha256"])
        assert len(offload_out["key_wraps"]) >= 1

        # Confidentiality check: ZERO plaintext customer data in Hippius object store or response.
        assert b"CONFIDENTIAL_CUSTOMER_MODEL_WEIGHTS_42" not in hippius.all_stored_bytes()
        assert b"CONFIDENTIAL_CUSTOMER_MODEL_WEIGHTS_42" not in out

        # 4. Hotel A is FULL (max_running=1, room_a is running) -> direct fork on Hotel A fails (429 quota/full).
        st, _, out = hotel_a.call(
            "POST",
            "/v1/sandboxes",
            {"snapshot_id": sid, "resources": {"vcpu": 1, "memory_gib": 1, "disk_gib": 5}},
            guest=guest,
        )
        assert st in (429, 503), (st, out)

        # 5. Broker (#1045) cross-hotel fallback to Hotel B:
        #    a) POST /v1/snapshots/{id}/reseal on Hotel A (exact #1045 body).
        st, _, out = hotel_a.call(
            "POST",
            f"/v1/snapshots/{sid}/reseal",
            {
                "target_hotel": "nc-sealed-b",
                "target_binding_sha256": hotel_b.ledger.binding_sha256,
                "target_measurement": "",
                "target_chip_id": "",
            },
            guest=guest,
        )
        assert st == 200, out
        resealed_wrap = json.loads(out)["key_wrap"]
        assert resealed_wrap["schema"] == ss.WRAP_SCHEMA

        #    b) Broker mints short-lived read-only sub-token (actions: ["read"]) for Hotel B.
        _, rd_akid, rd_secret = hippius.mint_subtoken(bucket=bucket, prefix=prefix, actions=["read"])
        st, imp_hdrs, out = hotel_b.call(
            "POST",
            "/v1/snapshots/import",
            {
                "snapshot_id": sid,
                "source_hotel": "nc-sealed-a",
                "bucket": bucket,
                "prefix": prefix,
                "endpoint": "https://s3.hippius.com",
                "region": "decentralized",
                "access_key_id": rd_akid,
                "secret_access_key": rd_secret,
                "expires_at": "2026-12-09T00:00:00Z",
                "name": "ckpt-1",
                "manifest_sha256": offload_out["manifest_sha256"],
                "key_wrap": resealed_wrap,
                "key_wraps": offload_out["key_wraps"],
            },
            guest=guest,
        )
        hippius.revoke_subtoken(rd_akid)
        assert st == 200, out
        imp_receipt_b = _receipt_from(imp_hdrs)
        imp_st = imp_receipt_b["statement"]
        assert imp_st["action"] == "snapshot_import"
        assert imp_st["sandbox_id"] is None
        assert imp_st["snapshot_id"] == sid
        assert imp_st["snapshot_content_sha256"] == snap_receipt_a["statement"]["snapshot_content_sha256"]
        assert imp_st["snapshot_source_sandbox_id"] == room_a
        assert imp_st["source_receipt_sha256"] == snap_receipt_a["receipt_sha256"]
        assert imp_st["source_binding_sha256"] == hotel_a.ledger.binding_sha256
        # Request hash withheld so the read-only Hippius sub-token is never hashed into receipts.
        assert imp_st["customer_request_sha256"] is None
        assert imp_st["customer_request_withheld"] == "secret_value"

        # 6. Fork on Hotel B now succeeds using the imported snapshot!
        st, fork_hdrs, out = hotel_b.call(
            "POST",
            "/v1/sandboxes",
            {"snapshot_id": sid, "resources": {"vcpu": 1, "memory_gib": 1, "disk_gib": 5}},
            guest=guest,
        )
        assert st in (200, 201, 202), out
        fork_doc = json.loads(out)
        room_b = fork_doc["id"]
        assert fork_doc["guest"]["image"] == f"cathedral-snap-{sid}:latest"

        # Verify restored /work/weights.txt matches byte-for-byte!
        st, _, got_bytes = hotel_b.call("GET", f"/v1/sandboxes/{room_b}/files?path=/work/weights.txt", guest=guest)
        assert st == 200 and got_bytes == secret_work

        # Verify fork receipt links to Hotel B's snapshot_import receipt!
        fork_receipt_b = _receipt_from(fork_hdrs)
        fork_st = fork_receipt_b["statement"]
        assert fork_st["action"] == "create"
        assert fork_st["snapshot_id"] == sid
        assert fork_st["snapshot_receipt_sha256"] == imp_receipt_b["receipt_sha256"]
        assert fork_st["snapshot_content_sha256"] == snap_receipt_a["statement"]["snapshot_content_sha256"]
        assert fork_st["snapshot_source_sandbox_id"] == room_a

        # 7. Offline verifier (verify_receipts.py) verifies Hotel B's chain AND combined Hotel A + Hotel B edges!
        att_b = hotel_b.ledger.attestation()
        receipts_b = list(hotel_b.ledger.chain)
        vr.verify_hotel_attestation(att_b)
        res_b = vr.verify_receipts(att_b, receipts_b)
        assert res_b["signatures_ok"] == len(receipts_b)
        edges_b = vr.check_snapshot_edges(receipts_b)
        assert edges_b is not None and len(edges_b["forks"]) == 1
        assert edges_b["forks"][0]["in_list"] is True
        assert edges_b["forks"][0]["source_room"] == room_a

        # Combined multi-binding check (Hotel A snapshot receipt + Hotel B snapshot_import & fork receipts):
        combined = list(hotel_a.ledger.chain) + list(hotel_b.ledger.chain)
        edges_both = vr.check_snapshot_edges(combined)
        assert edges_both is not None and len(edges_both["forks"]) == 1

        # 8. Also verify wrong-tenant import is refused (403) and tampered source receipt is refused (502, no fork).
        _, rd2_akid, rd2_secret = hippius.mint_subtoken(bucket=bucket, prefix=prefix, actions=["read"])
        st, _, out = hotel_b.call(
            "POST",
            "/v1/snapshots/import",
            {
                "snapshot_id": sid,
                "source_hotel": "nc-sealed-a",
                "bucket": bucket,
                "prefix": prefix,
                "endpoint": "https://s3.hippius.com",
                "region": "decentralized",
                "access_key_id": rd2_akid,
                "secret_access_key": rd2_secret,
                "key_wrap": resealed_wrap,
            },
            guest="other-tenant-guest",
        )
        hippius.revoke_subtoken(rd2_akid)
        assert st == 403 and json.loads(out)["error"]["code"] == "snapshot_owner_mismatch"

        # Verify revoked sub-token cannot read anymore.
        st, _, out = hotel_b.call(
            "POST",
            "/v1/snapshots/import",
            {
                "snapshot_id": "snap_999999999999",
                "source_hotel": "nc-sealed-a",
                "bucket": bucket,
                "prefix": "snap/nc-sealed-a/snap_999999999999/",
                "endpoint": "https://s3.hippius.com",
                "region": "decentralized",
                "access_key_id": rd_akid,
                "secret_access_key": rd_secret,
                "key_wrap": resealed_wrap,
            },
            guest=guest,
        )
        assert st in (403, 503)
    finally:
        hotel_a.close()
        hotel_b.close()


def test_snapshot_import_refuses_forged_source_receipt_and_blocks_fork(tmp_path, monkeypatch) -> None:
    """If the imported snapshot's embedded source receipt is missing or forged, room_receipts.py answers
    502 snapshot_import_unsigned and does NOT admit the snapshot for forks."""
    monkeypatch.setenv("ROOM_SNAPSHOT_OFFLOAD", "1")
    hippius = FakeHippius(tmp_path)
    for k, v in hippius.env().items():
        monkeypatch.setenv(k, v)
    cluster_kek = ss.kek_from_root(os.urandom(32))

    # Offload directly against provider (bypassing Hotel A's receipts front) so manifest has snapshot_receipt=None.
    _mk_docker(tmp_path / "dk-a", monkeypatch)
    prov_a = DockerGuestProvider(
        client=DockerClient(extra_env={"FAKE_DOCKER_STATE": str(tmp_path / "dk-a" / "fake-docker-state.json")}),
        snapshot_kek=ss.kek_from_root(os.urandom(32)),
        snapshot_cluster_kek=cluster_kek,
        snapshot_hotel_name="nc-sealed-a",
        rclone_bin=str(hippius.rclone_bin),
    )
    hotel_b = HotelStack(
        hotel_id="nc-sealed-b",
        root=tmp_path,
        hippius=hippius,
        api_key="hotel-b-key-" + "z" * 24,
        monkeypatch=monkeypatch,
        cluster_kek=cluster_kek,
    )
    try:
        guest = "cathedral-customer-sealed"
        owner_a = f"{hashlib.sha256(b'k').hexdigest()[:16]}:{guest}"
        src = prov_a.create(
            CreateSandboxRequest(image=ImageSource(image="alpine:3.20"), resources=RES, labels={"broker_guest": guest}),
            api_key="k",
            idempotency=None,
            body_digest="s",
            owner=owner_a,
        )["id"]
        sid = prov_a.get_operation(prov_a.snapshot(src))["result"]["snapshot_id"]
        prefix = f"snap/nc-sealed-a/{sid}/"
        _, up_ak, up_sk = hippius.mint_subtoken(bucket="snaps-1", prefix=prefix, actions=["read", "write"])
        off = prov_a.offload_snapshot(
            sid,
            {
                "endpoint": "https://s3.hippius.com",
                "region": "decentralized",
                "bucket": "snaps-1",
                "prefix": prefix,
                "access_key_id": up_ak,
                "secret_access_key": up_sk,
            },
            owner=owner_a,
            snapshot_receipt=None,  # No source receipt!
        )
        _, rd_ak, rd_sk = hippius.mint_subtoken(bucket="snaps-1", prefix=prefix, actions=["read"])
        st, hdrs, out = hotel_b.call(
            "POST",
            "/v1/snapshots/import",
            {
                "snapshot_id": sid,
                "source_hotel": "nc-sealed-a",
                "bucket": "snaps-1",
                "prefix": prefix,
                "endpoint": "https://s3.hippius.com",
                "region": "decentralized",
                "access_key_id": rd_ak,
                "secret_access_key": rd_sk,
                "key_wraps": off["key_wraps"],
            },
            guest=guest,
        )
        assert st == 502 and json.loads(out)["error"]["code"] == "snapshot_import_unsigned"
        rc_st = _receipt_from(hdrs)["statement"]
        assert rc_st["action"] == "snapshot_import" and rc_st["status"] == 502
        assert "snapshot_id" not in rc_st
        # Fork must be refused 404 unsent by Hotel B's front!
        st_f, _, out_f = hotel_b.call(
            "POST",
            "/v1/sandboxes",
            {"snapshot_id": sid, "resources": {"vcpu": 1, "memory_gib": 1, "disk_gib": 5}},
            guest=guest,
        )
        assert st_f == 404 and json.loads(out_f)["error"]["code"] == "snapshot_not_found"
    finally:
        prov_a.close()
        hotel_b.close()


def test_import_corrupt_object_and_hippius_down_errors(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ROOM_SNAPSHOT_OFFLOAD", "1")
    hippius = FakeHippius(tmp_path)
    for k, v in hippius.env().items():
        monkeypatch.setenv(k, v)
    cluster_kek = ss.kek_from_root(os.urandom(32))
    _mk_docker(tmp_path / "dk-a", monkeypatch)
    _mk_docker(tmp_path / "dk-b", monkeypatch)
    prov_a = DockerGuestProvider(
        client=DockerClient(extra_env={"FAKE_DOCKER_STATE": str(tmp_path / "dk-a" / "fake-docker-state.json")}),
        snapshot_kek=ss.kek_from_root(os.urandom(32)),
        snapshot_cluster_kek=cluster_kek,
        snapshot_hotel_name="hotel-a",
        rclone_bin=str(hippius.rclone_bin),
    )
    prov_b = DockerGuestProvider(
        client=DockerClient(extra_env={"FAKE_DOCKER_STATE": str(tmp_path / "dk-b" / "fake-docker-state.json")}),
        snapshot_kek=ss.kek_from_root(os.urandom(32)),
        snapshot_cluster_kek=cluster_kek,
        snapshot_hotel_name="hotel-b",
        rclone_bin=str(hippius.rclone_bin),
    )
    try:
        src = prov_a.create(CreateSandboxRequest(image=ImageSource(image="alpine:3.20"), resources=RES), api_key="k", idempotency=None, body_digest="s")["id"]
        sid = prov_a.get_operation(prov_a.snapshot(src))["result"]["snapshot_id"]
        prefix = f"snap/hotel-a/{sid}/"
        _, up_ak, up_sk = hippius.mint_subtoken(bucket="snaps-1", prefix=prefix, actions=["read", "write"])
        off = prov_a.offload_snapshot(sid, {
            "endpoint": "https://s3.hippius.com",
            "region": "decentralized",
            "bucket": "snaps-1",
            "prefix": prefix,
            "access_key_id": up_ak,
            "secret_access_key": up_sk,
        })
        _, rd_ak, rd_sk = hippius.mint_subtoken(bucket="snaps-1", prefix=prefix, actions=["read"])
        req = {
            "snapshot_id": sid,
            "source_hotel": "hotel-a",
            "bucket": "snaps-1",
            "prefix": prefix,
            "endpoint": "https://s3.hippius.com",
            "region": "decentralized",
            "access_key_id": rd_ak,
            "secret_access_key": rd_sk,
            "manifest_sha256": off["manifest_sha256"],
            "key_wraps": off["key_wraps"],
        }

        # 1. Hippius down -> 503 snapshot_fetch_unavailable (never sold out).
        hippius.set_down(True)
        with pytest.raises(SandboxOpError) as exc:
            prov_b.import_snapshot(req, api_key="k")
        assert (exc.value.code, exc.value.http_status) == ("snapshot_fetch_unavailable", 503)
        hippius.set_down(False)

        # 2. Tamper work.tar.gz.sealed in Hippius -> 409 snapshot_corrupt and nothing registered.
        work_key = f"{prefix}work.tar.gz.sealed"
        orig = hippius.object_bytes("snaps-1", work_key)
        bad = bytearray(orig)
        bad[-1] ^= 1
        hippius.write_object("snaps-1", work_key, bytes(bad))
        with pytest.raises(SandboxOpError) as exc:
            prov_b.import_snapshot(req, api_key="k")
        assert (exc.value.code, exc.value.http_status) == ("snapshot_corrupt", 409)
        assert prov_b.list_snapshots() == []
    finally:
        prov_a.close()
        prov_b.close()


def test_guest_boot_k1_snippet_matches_snapshot_seal_kek_from_root() -> None:
    """Verify the stdlib HKDF snippet in room-kit/sealed/guest-boot.sh matches snapshot_seal.kek_from_root."""
    boot_sh = (KIT / "sealed" / "guest-boot.sh").read_text()
    m = re.search(r"sealed_data_key\.py key \| python3 -c '(.+?)' > /run/sealed-snapshot-kek", boot_sh, re.S)
    assert m, "K1 derivation snippet not found in guest-boot.sh"
    root = os.urandom(32)
    proc = subprocess.run([sys.executable, "-c", m.group(1)], input=root, capture_output=True, check=True)
    assert proc.stdout == ss.kek_from_root(root)


def test_reseal_matches_pr1045_exact_body_with_cluster_kek(tmp_path, monkeypatch) -> None:
    """PR #1045's unmodified /reseal body ({target_hotel, target_binding_sha256, target_measurement, target_chip_id})
    works cleanly with a configured shared snapshot KEK and imports on the target hotel."""
    monkeypatch.setenv("ROOM_SNAPSHOT_OFFLOAD", "1")
    hippius = FakeHippius(tmp_path)
    for k, v in hippius.env().items():
        monkeypatch.setenv(k, v)
    cluster_kek = ss.kek_from_root(os.urandom(32))
    hotel_a = HotelStack(
        hotel_id="nc-sealed-a",
        root=tmp_path,
        hippius=hippius,
        api_key="hotel-a-key-" + "c" * 24,
        monkeypatch=monkeypatch,
        max_running=1,
        cluster_kek=cluster_kek,
    )
    hotel_b = HotelStack(
        hotel_id="nc-sealed-b",
        root=tmp_path,
        hippius=hippius,
        api_key="hotel-b-key-" + "d" * 24,
        monkeypatch=monkeypatch,
        max_running=2,
        cluster_kek=cluster_kek,
    )
    try:
        guest = "cathedral-customer-sealed"
        st, _, out = hotel_a.call("POST", "/v1/sandboxes", {"image": "alpine:3.20", "resources": {"vcpu": 1, "memory_gib": 1, "disk_gib": 5}}, guest=guest)
        assert st in (200, 201, 202), out
        room_a = json.loads(out)["id"]
        st, _, out = hotel_a.call("POST", f"/v1/sandboxes/{room_a}/snapshot", {"ttl_seconds": 3600}, guest=guest)
        assert st == 202, out
        sid = json.loads(out)["result"]["snapshot_id"]
        prefix = f"snap/nc-sealed-a/{sid}/"
        _, up_ak, up_sk = hippius.mint_subtoken(bucket="snaps-1", prefix=prefix, actions=["read", "write"])
        st, _, out = hotel_a.call("POST", f"/v1/snapshots/{sid}/offload", {
            "endpoint": "https://s3.hippius.com",
            "region": "decentralized",
            "bucket": "snaps-1",
            "prefix": prefix,
            "access_key_id": up_ak,
            "secret_access_key": up_sk,
        }, guest=guest)
        hippius.revoke_subtoken(up_ak)
        assert st == 200, out
        off = json.loads(out)

        # Exact PR #1045 /reseal body (no target_x25519_public_b64).
        st, _, out = hotel_a.call("POST", f"/v1/snapshots/{sid}/reseal", {
            "target_hotel": "nc-sealed-b",
            "target_binding_sha256": hotel_b.ledger.binding_sha256,
            "target_measurement": "",
            "target_chip_id": "",
        }, guest=guest)
        assert st == 200, out
        kw = json.loads(out)["key_wrap"]
        assert kw["schema"] == ss.WRAP_SCHEMA

        _, rd_ak, rd_sk = hippius.mint_subtoken(bucket="snaps-1", prefix=prefix, actions=["read"])
        st, imp_hdrs, out = hotel_b.call("POST", "/v1/snapshots/import", {
            "snapshot_id": sid,
            "source_hotel": "nc-sealed-a",
            "bucket": "snaps-1",
            "prefix": prefix,
            "endpoint": "https://s3.hippius.com",
            "region": "decentralized",
            "access_key_id": rd_ak,
            "secret_access_key": rd_sk,
            "manifest_sha256": off["manifest_sha256"],
            "key_wrap": kw,
        }, guest=guest)
        hippius.revoke_subtoken(rd_ak)
        assert st == 200, out
        assert _receipt_from(imp_hdrs)["statement"]["action"] == "snapshot_import"

        st, _, out = hotel_b.call("POST", "/v1/sandboxes", {"snapshot_id": sid, "resources": {"vcpu": 1, "memory_gib": 1, "disk_gib": 5}}, guest=guest)
        assert st in (200, 201, 202), out
    finally:
        hotel_a.close()
        hotel_b.close()


def test_build_guest_room_env_off_is_byte_identical(tmp_path) -> None:
    """When SEALED_ROOM_SNAPSHOT_OFFLOAD is unset or 0, build-guest.sh writes zero extra room.env lines."""
    text = (KIT / "sealed" / "build-guest.sh").read_text().replace("\r\n", "\n")
    top = text[text.index('SNAPSHOT_OFFLOAD=${SEALED_ROOM_SNAPSHOT_OFFLOAD:-0}'):text.index("# Docker Hub mirrors")]
    append_start = text.index("# Hippius snapshot offload (AB#1187):")
    append_block = text[append_start:text.index("\nif [ -n \"$VOLUME_ENV\" ]", append_start)]

    def run_slice(extra_env: dict[str, str]) -> list[str]:
        root = tmp_path / f"r-{len(extra_env)}-{extra_env.get('SEALED_ROOM_SNAPSHOT_OFFLOAD', 'unset')}"
        (root / "opt" / "room-kit").mkdir(parents=True, exist_ok=True)
        (root / "opt" / "room-kit" / "room.env").write_text("")
        script = root / "s.sh"
        script.write_text("set -euo pipefail\n" + top + "\n" + append_block + "\n")
        proc = subprocess.run(["/bin/bash", str(script)], env={"PATH": "/usr/bin:/bin", "R": str(root), **extra_env}, capture_output=True, text=True, check=True)
        assert proc.returncode == 0
        return (root / "opt" / "room-kit" / "room.env").read_text().splitlines()

    assert run_slice({}) == []
    assert run_slice({"SEALED_ROOM_SNAPSHOT_OFFLOAD": "0"}) == []
    assert run_slice({"SEALED_ROOM_SNAPSHOT_OFFLOAD": "1"}) == ["ROOM_SNAPSHOT_OFFLOAD=1"]
    assert run_slice({"SEALED_ROOM_SNAPSHOT_OFFLOAD": "1", "SEALED_ROOM_SNAPSHOT_S3_HOST": "s3.hippius.com"}) == [
        "ROOM_SNAPSHOT_OFFLOAD=1",
        "ROOM_SNAPSHOT_S3_HOST=s3.hippius.com",
    ]


# ---------------------------------------------------------------- latency before/after


def test_save_and_same_hotel_fork_latency_before_after(tmp_path, monkeypatch) -> None:
    """Snapshot save and same-hotel fork must not get slower with ROOM_SNAPSHOT_OFFLOAD=1 (0 rclone calls)."""
    hippius = FakeHippius(tmp_path)
    for k, v in hippius.env().items():
        monkeypatch.setenv(k, v)
    _mk_docker(tmp_path / "dk", monkeypatch)

    def measure(offload_on: bool) -> tuple[list[float], list[float]]:
        if offload_on:
            monkeypatch.setenv("ROOM_SNAPSHOT_OFFLOAD", "1")
        else:
            monkeypatch.delenv("ROOM_SNAPSHOT_OFFLOAD", raising=False)
        prov = DockerGuestProvider(
            inner=InMemorySandboxProvider(limits=QuotaLimits(running_sandboxes=64, vcpu=256, memory_gib=256)),
            client=DockerClient(extra_env={"FAKE_DOCKER_STATE": str(tmp_path / "dk" / "fake-docker-state.json")}),
            snapshot_kek=ss.kek_from_root(os.urandom(32)),
            snapshot_hotel_name="nc-sealed-lat",
            rclone_bin=str(hippius.rclone_bin),
        )
        try:
            src = prov.create(CreateSandboxRequest(image=ImageSource(image="alpine:3.20"), resources=RES), api_key="k", idempotency=None, body_digest="src")["id"]
            prov.write_file(src, "/work/a.txt", b"latency-check" * 64, None)
            save_ms: list[float] = []
            last_sid = ""
            for i in range(15):
                t0 = time.perf_counter()
                op = prov.snapshot(src, name=f"lat-{i}")
                res = prov.get_operation(op)["result"]
                save_ms.append((time.perf_counter() - t0) * 1000.0)
                last_sid = res["snapshot_id"]

            fork_ms: list[float] = []
            for i in range(20):
                t0 = time.perf_counter()
                doc = prov.create(
                    CreateSandboxRequest(snapshot_id=last_sid, resources=RES),
                    api_key="k",
                    idempotency=None,
                    body_digest=f"fork-{i}",
                )
                fork_ms.append((time.perf_counter() - t0) * 1000.0)
                prov.delete(doc["id"])
            return save_ms, fork_ms
        finally:
            prov.close()

    before_save, before_fork = measure(False)
    after_save, after_fork = measure(True)

    # Zero rclone invocations on save or same-hotel fork!
    assert hippius.state()["calls"] == []

    b_save_med, a_save_med = statistics.median(before_save), statistics.median(after_save)
    b_fork_med, a_fork_med = statistics.median(before_fork), statistics.median(after_fork)
    print(
        f"\nLATENCY_BENCH save_before_med_ms={b_save_med:.3f} save_after_med_ms={a_save_med:.3f} "
        f"fork_before_med_ms={b_fork_med:.3f} fork_after_med_ms={a_fork_med:.3f} rclone_calls=0"
    )
    # Guard against accidental synchronous overhead (generous jitter margin for CI runners).
    assert a_save_med <= max(b_save_med * 1.5, b_save_med + 15.0)
    assert a_fork_med <= max(b_fork_med * 1.5, b_fork_med + 15.0)
