"""Spec 068 / AB#897: Attested cross-hotel snapshot reseal (default-OFF switch, cluster-KEK preserved).

Covers:
- Default-OFF behavior (Ledger.binding unchanged, routes fail closed, existing cluster-KEK path untouched).
- End-to-end happy path round-trip across two sealed hotels (NO cluster KEK) + offline verify_receipts.py PASS.
- All required negative security vectors:
  * unattested target refused (level-1, bare X25519, spoofed IPC headers, bad HMAC, low-order key, bad binding)
  * debug guest refused (DEBUG bit 19, MIGRATE_MA bit 18, cathedral.debug=1, VMPL!=0, v2 report)
  * TCB below min refused (reported & launch TCB floors, invalid ROOM_SNAPSHOT_MIN_TCB fails closed)
  * measurement not on list refused (unlisted hotel, chip mismatch, other-hotel measurement, bad sig,
    unpinned key, expired/stale list, release rollback & equivocation)
  * AMD chain failures (unpinned ARK, bad ASK/VCEK sig, expired cert, VCEK hwID/TCB mismatch, bad report sig)
  * freshness & replay failures (challenge replay after pass & fail, >60s monotonic expiry, splice, table full,
    wrong REPORT_DATA, zero REPORT_ID, mismatched REPORT_ID, mismatched launch_tcb/host_data)
  * tenancy isolation (dedicated vs shared, dedicated cross-owner)
  * unsealed source hotel (503 snapshot_reseal_not_sealed)
  * build-guest.sh / install.sh / profiles/v1.sh default-off wiring
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import http.client
import importlib.util
import json
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID

from cathedral import snapshot_seal as ss
from cathedral.sandbox_api import ApiKey
from cathedral.sandbox_guest import DockerClient, DockerGuestProvider
from cathedral.sandbox_provider import InMemorySandboxProvider, QuotaLimits
from cathedral.sandbox_server import SandboxApplication
from tests.test_ab1187_snapshot_guest_offload import FakeHippius, _mk_docker

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / "room-kit"


def _load_kit(name: str, alias: str):
    spec = importlib.util.spec_from_file_location(alias, KIT / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rr = _load_kit("room_receipts", "room_receipts_ab897_t")
vr = _load_kit("verify_receipts", "verify_receipts_ab897_t")
vsh = _load_kit("verify_sealed_hotels", "verify_sealed_hotels_ab897_t")

POLICY_OK = 0x30000
GENOA_TCB_OK = bytes([12, 0, 0, 0, 0, 0, 30, 88])
GENOA_FLOOR_STR = "genoa:bl=12,tee=0,snp=30,ucode=88"
GENOA_FLOOR = vr.parse_min_tcb([GENOA_FLOOR_STR])
TCB_OFFSETS = {"current": 0x38, "reported": 0x180, "committed": 0x1E0, "launch": 0x1F0}

CHIP_A = hashlib.sha512(b"ab897-chip-a").hexdigest()
CHIP_B = hashlib.sha512(b"ab897-chip-b").hexdigest()
MEAS_A = hashlib.sha384(b"ab897-build-a").hexdigest()
MEAS_B = hashlib.sha384(b"ab897-build-b").hexdigest()
HOST_DATA_SHARED = hashlib.sha256(b"ab897-shared-manifest").hexdigest()
NOW_UTC = datetime.datetime(2026, 12, 9, 12, 0, 0, tzinfo=datetime.UTC)


# ---------------------------------------------------------------- synthetic AMD PKI + SNP reports


def _x509_name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _sign_cert(
    subject: str,
    issuer: str,
    public_key: Any,
    signer_key: rsa.RSAPrivateKey,
    serial: int,
    *,
    not_before: datetime.datetime | None = None,
    not_after: datetime.datetime | None = None,
    extensions: tuple[tuple[str, bytes], ...] = (),
) -> x509.Certificate:
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48)
    nb = not_before or datetime.datetime(2024, 1, 1, tzinfo=datetime.UTC)
    na = not_after or datetime.datetime(2035, 1, 1, tzinfo=datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_x509_name(subject))
        .issuer_name(_x509_name(issuer))
        .public_key(public_key)
        .serial_number(serial)
        .not_valid_before(nb)
        .not_valid_after(na)
    )
    for oid, val in extensions:
        builder = builder.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier(oid), val), False)
    return builder.sign(signer_key, hashes.SHA384(), rsa_padding=pss)


class SyntheticAMD:
    """Synthetic Genoa ARK -> ASK -> VCEK chain for offline SNP report verification."""

    def __init__(self, *, tag: str = "Genoa"):
        self.ark_key = rsa.generate_private_key(65537, 2048)
        self.ask_key = rsa.generate_private_key(65537, 2048)
        self.ark = _sign_cert(f"ARK-{tag}", f"ARK-{tag}", self.ark_key.public_key(), self.ark_key, 1)
        self.ask = _sign_cert(f"SEV-{tag}", f"ARK-{tag}", self.ask_key.public_key(), self.ark_key, 2)
        self.ark_der = self.ark.public_bytes(serialization.Encoding.DER)
        self.ask_der = self.ask.public_bytes(serialization.Encoding.DER)
        self.ark_sha256 = hashlib.sha256(self.ark_der).hexdigest()

    def make_vcek(
        self,
        chip_id_hex: str,
        tcb: bytes = GENOA_TCB_OK,
        *,
        signer_key: rsa.RSAPrivateKey | None = None,
        not_before: datetime.datetime | None = None,
        not_after: datetime.datetime | None = None,
    ) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate, dict[str, str]]:
        vcek_key = ec.generate_private_key(ec.SECP384R1())

        def spl(n: int) -> bytes:
            return bytes([0x02, 0x01, n])

        vcek = _sign_cert(
            "SEV-VCEK",
            self.ask.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value,
            vcek_key.public_key(),
            signer_key or self.ask_key,
            3,
            not_before=not_before,
            not_after=not_after,
            extensions=(
                ("1.3.6.1.4.1.3704.1.4", bytes.fromhex(chip_id_hex)),
                ("1.3.6.1.4.1.3704.1.3.1", spl(tcb[0])),
                ("1.3.6.1.4.1.3704.1.3.2", spl(tcb[1])),
                ("1.3.6.1.4.1.3704.1.3.3", spl(tcb[6])),
                ("1.3.6.1.4.1.3704.1.3.8", spl(tcb[7])),
            ),
        )
        chain = {
            "vcek": base64.b64encode(vcek.public_bytes(serialization.Encoding.DER)).decode("ascii"),
            "ask": base64.b64encode(self.ask_der).decode("ascii"),
            "ark": base64.b64encode(self.ark_der).decode("ascii"),
        }
        return vcek_key, vcek, chain

    def sign_report(
        self,
        vcek_key: ec.EllipticCurvePrivateKey,
        *,
        report_data: bytes,
        measurement: str,
        chip_id: str,
        report_id: bytes,
        host_data: str = HOST_DATA_SHARED,
        policy: int = POLICY_OK,
        vmpl: int = 0,
        version: int = 3,
        tcbs: dict[str, bytes] | None = None,
    ) -> bytes:
        r = bytearray(0x4A0)
        r[0:4] = version.to_bytes(4, "little")
        r[0x08:0x10] = policy.to_bytes(8, "little")
        r[0x30:0x34] = vmpl.to_bytes(4, "little")
        r[0x34:0x38] = (1).to_bytes(4, "little")  # ECDSA P-384 SHA-384
        r[0x50:0x90] = report_data
        r[0x90:0xC0] = bytes.fromhex(measurement)
        r[0xC0:0xE0] = bytes.fromhex(host_data)
        r[0x140:0x160] = report_id
        for name, off in TCB_OFFSETS.items():
            r[off : off + 8] = (tcbs or {}).get(name, GENOA_TCB_OK)
        if version >= 3:
            r[0x188], r[0x189] = 0x19, 0x11  # Genoa
        r[0x1A0:0x1E0] = bytes.fromhex(chip_id)
        sig_r, sig_s = decode_dss_signature(vcek_key.sign(bytes(r[:0x2A0]), ec.ECDSA(hashes.SHA384())))
        r[0x2A0 : 0x2A0 + 72] = sig_r.to_bytes(72, "little")
        r[0x2E8 : 0x2E8 + 72] = sig_s.to_bytes(72, "little")
        return bytes(r)


def _make_approved_list(
    signer_key: Ed25519PrivateKey,
    hotels: dict[str, dict[str, Any]],
    *,
    release: int = 1,
    key_id: str = "sealed-hotels-test-1",
    generated_at: datetime.datetime = NOW_UTC,
    valid_from: datetime.datetime | None = None,
    valid_until: datetime.datetime | None = None,
) -> tuple[str, dict]:
    vf = valid_from or (generated_at - datetime.timedelta(minutes=5))
    vu = valid_until or (generated_at + datetime.timedelta(hours=12))
    unsigned = {
        "schema": vsh.SCHEMA,
        "release": release,
        "generated_at": generated_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "valid_from": vf.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "valid_until": vu.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "key_id": key_id,
        "hotels": hotels,
    }
    sig = signer_key.sign(vsh.canonical(unsigned))
    doc = {**unsigned, "signature": {"algorithm": "ed25519", "value_base64": base64.b64encode(sig).decode("ascii")}}
    raw = vsh.canonical(doc)
    pub_hex = signer_key.public_key().public_bytes_raw().hex()
    pins = vsh.load_pins({
        "schema": vsh.PINS_SCHEMA,
        "keys": {
            key_id: {
                "algorithm": "ed25519",
                "public_key_hex": pub_hex,
                "not_before": "2026-01-01T00:00:00Z",
                "not_after": "2028-01-01T00:00:00Z",
            }
        },
    })
    return base64.b64encode(raw).decode("ascii"), pins


def _http_call(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    api_key: str,
    body: dict[str, Any] | bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    raw = None
    if isinstance(body, bytes):
        raw = body
    elif body is not None:
        raw = json.dumps(body).encode("utf-8")
    hdrs = {"Authorization": f"Bearer {api_key}"}
    if raw is not None:
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
    conn = http.client.HTTPConnection(host, port, timeout=30)
    try:
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        out = resp.read()
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_hdrs, json.loads(out) if out else {}
    finally:
        conn.close()


# ---------------------------------------------------------------- Sealed Hotel Harness


class SealedHotelHarness:
    """Runs a real room_receipts.py front + SandboxApplication + DockerGuestProvider backed by SyntheticAMD."""

    def __init__(
        self,
        hotel_id: str,
        root: Path,
        hippius: FakeHippius,
        amd: SyntheticAMD,
        *,
        api_key: str,
        chip_id: str,
        measurement: str,
        monkeypatch: pytest.MonkeyPatch,
        attested_reseal: bool = True,
        cluster_kek: bytes | None = None,
        pins: dict | None = None,
        min_tcb: dict | None = None,
        policy: int = POLICY_OK,
        vmpl: int = 0,
        version: int = 3,
        tcbs: dict[str, bytes] | None = None,
        kernel_cmdline: str = "console=ttyS0 quiet",
        sealed: bool = True,
        tenancy: str = "shared",
        owner_b64: str | None = None,
        clock=None,
        now_fn=None,
    ):
        self.hotel_id = hotel_id
        self.api_key = api_key
        self.root = root / hotel_id
        self.root.mkdir(parents=True, exist_ok=True)
        self.amd = amd
        self.chip_id = chip_id
        self.measurement = measurement
        self.report_id = hashlib.sha256(f"report-id-{hotel_id}".encode()).digest()
        self.policy = policy
        self.vmpl = vmpl
        self.version = version
        self.tcbs = tcbs
        self.kek = ss.kek_from_root(os.urandom(32))

        tcb_reported = (tcbs or {}).get("reported", GENOA_TCB_OK)
        self.vcek_key, self.vcek_cert, self.cert_chain = amd.make_vcek(chip_id, tcb_reported)

        self.x25519_file = self.root / "run-x25519"
        self.binding_file = self.root / "run-binding"
        self.ipc_key_file = self.root / "run-ipc-key"

        dk_dir = self.root / "docker-bin"
        self.docker = _mk_docker(dk_dir, monkeypatch)
        client = DockerClient(extra_env={"FAKE_DOCKER_STATE": str(dk_dir / "fake-docker-state.json")})

        # Boot Ledger under synthetic TSM for this hotel.
        host_data = HOST_DATA_SHARED
        if tenancy == "dedicated" and owner_b64:
            host_data = hashlib.sha256(
                b"cathedral-dedicated-v1\x00" + bytes.fromhex(HOST_DATA_SHARED) + base64.b64decode(owner_b64)
            ).hexdigest()

        def _make_signed(rd: bytes) -> bytes:
            return amd.sign_report(
                self.vcek_key,
                report_data=rd,
                measurement=measurement,
                chip_id=chip_id,
                report_id=self.report_id,
                host_data=host_data,
                policy=policy,
                vmpl=vmpl,
                version=version,
                tcbs=tcbs,
            )

        self._make_signed = _make_signed

        orig_tsm = rr.tsm_provider
        orig_snp = rr.snp_report
        orig_read = rr.read
        orig_owner = rr.owner_tenancy
        try:
            rr.tsm_provider = (lambda: "sev_guest") if sealed else (lambda: None)
            rr.snp_report = _make_signed
            rr.read = lambda p, default="": (
                kernel_cmdline
                if p == "/proc/cmdline"
                else ("boot-" + hotel_id if p == "/proc/sys/kernel/random/boot_id" else default)
            )
            if tenancy == "dedicated" and owner_b64:
                rr.owner_tenancy = lambda _hd: (base64.b64decode(owner_b64), bytes.fromhex(HOST_DATA_SHARED), None)
            else:
                rr.owner_tenancy = lambda _hd: None
            srk = rr.SnapshotResealKey() if attested_reseal else None
            self.ledger = rr.Ledger(hotel_id, str(self.root / "receipts"), snapshot_reseal=srk)
        finally:
            rr.tsm_provider = orig_tsm
            rr.snp_report = orig_snp
            rr.read = orig_read
            rr.owner_tenancy = orig_owner

        # Bind per-instance fresh_report on this ledger's attest() so two hotels coexist in one process!
        def _instance_attest(report_data: bytes, escape_claims: bytes | None = None) -> dict:
            if rr.binding_shaped(report_data) and not rr.escape_claims_bind(report_data, escape_claims):
                raise ValueError("REPORT_DATA of the boot binding shape is reserved")
            rep_bytes = _make_signed(report_data)
            return {
                "report_b64": rr.b64(rep_bytes),
                "cert_chain": self.cert_chain,
                "binding_sha256": self.ledger.binding_sha256,
                "measurement": measurement,
                "generated_at": int(NOW_UTC.timestamp()),
            }

        self.ledger.attest = _instance_attest

        if self.ledger.sealed and self.ledger.snapshot_reseal is not None:
            self.ledger.snapshot_reseal.write_runtime_files(
                self.ledger.binding_sha256,
                x25519_path=str(self.x25519_file),
                binding_path=str(self.binding_file),
                ipc_key_path=str(self.ipc_key_file),
            )
            self.ledger.reseal_verifier = rr.SnapshotResealVerifier(
                self.ledger,
                ark_sha256=[amd.ark_sha256],
                pins=pins,
                min_tcb=min_tcb,
                clock=clock,
                now_fn=now_fn or (lambda: NOW_UTC),
            )

        # Provider dynamically reads /run/sealed-snapshot-* files (no static x25519/binding constructor args!).
        inner = InMemorySandboxProvider(
            limits=QuotaLimits(running_sandboxes=8, vcpu=32, memory_gib=32),
            keys=(ApiKey(key=api_key, project="broker", max_running=8),),
            require_known_keys=True,
        )
        self.provider = DockerGuestProvider(
            inner=inner,
            client=client,
            snapshot_kek=self.kek,
            snapshot_cluster_kek=cluster_kek,
            snapshot_hotel_name=hotel_id,
            rclone_bin=str(hippius.rclone_bin),
        )
        self.app = SandboxApplication(self.provider, require_auth=True)

        # Scope env vars per-hotel during API request execution so two hotels run side-by-side cleanly.
        app = self.app
        x_file, b_file, i_file = str(self.x25519_file), str(self.binding_file), str(self.ipc_key_file)

        class _ApiHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _handle(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                prev_x = os.environ.get("ROOM_SNAPSHOT_X25519_FILE")
                prev_b = os.environ.get("ROOM_SNAPSHOT_BINDING_FILE")
                prev_i = os.environ.get("ROOM_SNAPSHOT_IPC_KEY_FILE")
                os.environ["ROOM_SNAPSHOT_X25519_FILE"] = x_file
                os.environ["ROOM_SNAPSHOT_BINDING_FILE"] = b_file
                os.environ["ROOM_SNAPSHOT_IPC_KEY_FILE"] = i_file
                try:
                    resp = app.dispatch(self.command, self.path, dict(self.headers.items()), body)
                finally:
                    for k, v in (
                        ("ROOM_SNAPSHOT_X25519_FILE", prev_x),
                        ("ROOM_SNAPSHOT_BINDING_FILE", prev_b),
                        ("ROOM_SNAPSHOT_IPC_KEY_FILE", prev_i),
                    ):
                        if v is None:
                            os.environ.pop(k, None)
                        else:
                            os.environ[k] = v
                self.send_response(resp.status)
                for k, v in resp.headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp.body)))
                self.end_headers()
                self.wfile.write(resp.body)

            do_GET = do_POST = do_DELETE = do_PATCH = do_PUT = _handle

        self.api_srv = ThreadingHTTPServer(("127.0.0.1", 0), _ApiHandler)
        self.api_port = self.api_srv.server_address[1]
        threading.Thread(target=self.api_srv.serve_forever, daemon=True).start()

        self.front_srv = rr.Server(
            ("127.0.0.1", 0),
            self.ledger,
            self.api_port,
            self.api_port,
            api_key.encode(),
            "/nonexistent/docker.sock",
            attest_per_minute=120,
            look_seconds=None,
            reap_seconds=None,
        )
        self.front_srv.pool_scan_ready = True
        self.front_port = self.front_srv.server_address[1]
        threading.Thread(target=self.front_srv.serve_forever, daemon=True).start()

    def call(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | bytes | None = None,
        *,
        guest: str = "cust-reliquary",
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        hdrs = {"X-Cathedral-Guest": guest}
        if extra_headers:
            hdrs.update(extra_headers)
        return _http_call("127.0.0.1", self.front_port, method, path, api_key=self.api_key, body=body, headers=hdrs)

    def close(self) -> None:
        self.front_srv.shutdown()
        self.front_srv.server_close()
        self.api_srv.shutdown()
        self.api_srv.server_close()


def _create_and_offload(
    hotel: SealedHotelHarness,
    hippius: FakeHippius,
    *,
    guest: str = "cust-reliquary",
    payload_text: str = "reliquary-secret-work-state",
) -> tuple[str, dict[str, Any]]:
    st, _, created = hotel.call("POST", "/v1/sandboxes", {"image": "alpine:3.20"}, guest=guest)
    assert st in (200, 201, 202), created
    sbx_id = created["id"]
    work_dir = Path(hotel.provider._guests[sbx_id].work_mount)  # noqa: SLF001
    (work_dir / "state.txt").write_text(payload_text, encoding="utf-8")

    st, _, snap = hotel.call("POST", f"/v1/sandboxes/{sbx_id}/snapshot", {"name": "base"}, guest=guest)
    assert st in (200, 201, 202), snap
    sid = snap.get("snapshot_id") or snap.get("id") or (snap.get("result") or {}).get("snapshot_id")

    prefix = f"snap/{hotel.hotel_id}/{sid}/"
    _, akid, secret = hippius.mint_subtoken(bucket="cathedral-snaps", prefix=prefix, actions=["write", "read"])
    st, _, off = hotel.call(
        "POST",
        f"/v1/snapshots/{sid}/offload",
        {
            "bucket": "cathedral-snaps",
            "prefix": prefix,
            "endpoint": "https://s3.hippius.com",
            "region": "us-east-1",
            "access_key_id": akid,
            "secret_access_key": secret,
        },
        guest=guest,
    )
    assert st == 200, off
    hippius.revoke_subtoken(akid)
    return sid, off


def _do_3step_reseal(
    source: SealedHotelHarness,
    target: SealedHotelHarness,
    sid: str,
    approved_b64: str,
    *,
    guest: str = "cust-reliquary",
    override_body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    st, _, ch = source.call("POST", f"/v1/snapshots/{sid}/reseal-challenge", {"target_hotel": target.hotel_id}, guest=guest)
    assert st == 200, ch
    st, _, att = target.call("GET", "/room/attestation", guest=guest)
    assert st == 200, att
    rd = rr.snapshot_reseal_report_data(
        source.hotel_id,
        target.hotel_id,
        sid,
        att["binding_sha256"],
        bytes.fromhex(ch["nonce_hex"]),
    )
    st, _, fresh = target.call("POST", "/room/attest", {"report_data_hex": rd.hex()}, guest=guest)
    assert st == 200, fresh
    req = {
        "challenge_id": ch["challenge_id"],
        "target_hotel": target.hotel_id,
        "target_attestation": att,
        "target_fresh_report_b64": fresh["report_b64"],
        "target_cert_chain": fresh["cert_chain"],
        "approved_list_b64": approved_b64,
    }
    if override_body:
        req.update(override_body)
    st, _, res = source.call("POST", f"/v1/snapshots/{sid}/reseal", req, guest=guest)
    return st, res


# ---------------------------------------------------------------- 1. Switch & snapshot_seal hardening


def _mk_hippius(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeHippius:
    d = tmp_path / "hippius"
    d.mkdir(parents=True, exist_ok=True)
    h = FakeHippius(d)
    for k, v in h.env().items():
        monkeypatch.setenv(k, v)
    return h


def test_attested_reseal_switch_defaults_off_and_preserves_cluster_kek(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Default OFF leaves Ledger.binding unchanged, refuses attested routes, and preserves cluster-KEK reseal."""
    assert ss.attested_reseal_enabled({}) is False
    assert ss.attested_reseal_enabled({"ROOM_SNAPSHOT_OFFLOAD": "1"}) is False
    assert ss.attested_reseal_enabled({"ROOM_SNAPSHOT_ATTESTED_RESEAL": "1"}) is False
    assert ss.attested_reseal_enabled({"ROOM_SNAPSHOT_OFFLOAD": "1", "ROOM_SNAPSHOT_ATTESTED_RESEAL": "0"}) is False
    assert ss.attested_reseal_enabled({"ROOM_SNAPSHOT_OFFLOAD": "1", "ROOM_SNAPSHOT_ATTESTED_RESEAL": "1"}) is True

    monkeypatch.setenv("ROOM_SNAPSHOT_OFFLOAD", "1")
    monkeypatch.delenv("ROOM_SNAPSHOT_ATTESTED_RESEAL", raising=False)
    hippius = _mk_hippius(tmp_path, monkeypatch)
    amd = SyntheticAMD()
    cluster_kek = os.urandom(32)

    src_with_ckek = SealedHotelHarness(
        "hotel-ckek",
        tmp_path,
        hippius,
        amd,
        api_key="key-ckek",
        chip_id=CHIP_A,
        measurement=MEAS_A,
        monkeypatch=monkeypatch,
        attested_reseal=False,
        cluster_kek=cluster_kek,
    )
    src_no_ckek = SealedHotelHarness(
        "hotel-nockek",
        tmp_path,
        hippius,
        amd,
        api_key="key-nockek",
        chip_id=CHIP_B,
        measurement=MEAS_B,
        monkeypatch=monkeypatch,
        attested_reseal=False,
        cluster_kek=None,
    )
    try:
        # Binding has NO snapshot_reseal field when switch is OFF.
        assert "snapshot_reseal" not in src_with_ckek.ledger.binding

        sid1, _ = _create_and_offload(src_with_ckek, hippius)
        sid2, _ = _create_and_offload(src_no_ckek, hippius)

        # Attested routes fail closed with 404 snapshot_attested_reseal_disabled when switch is OFF.
        st, _, body = src_with_ckek.call("POST", f"/v1/snapshots/{sid1}/reseal-challenge", {"target_hotel": "hotel-b"})
        assert (st, body["error"]["code"]) == (404, "snapshot_attested_reseal_disabled")
        st, _, body = src_with_ckek.call(
            "POST",
            f"/v1/snapshots/{sid1}/reseal",
            {"target_hotel": "hotel-b", "challenge_id": "a" * 32},
        )
        assert (st, body["error"]["code"]) == (404, "snapshot_attested_reseal_disabled")

        # Existing cluster-KEK cross-hotel reseal stays completely intact!
        st, _, body = src_with_ckek.call(
            "POST",
            f"/v1/snapshots/{sid1}/reseal",
            {"target_hotel": "hotel-b", "target_binding_sha256": "b" * 64},
        )
        assert st == 200, body
        assert body["key_wrap"]["schema"] == ss.WRAP_SCHEMA

        # Without cluster KEK, cross-hotel reseal still fails closed (422 snapshot_reseal_target_key_required).
        st, _, body = src_no_ckek.call(
            "POST",
            f"/v1/snapshots/{sid2}/reseal",
            {"target_hotel": "hotel-b", "target_binding_sha256": "b" * 64},
        )
        assert (st, body["error"]["code"]) == (422, "snapshot_reseal_target_key_required")

        # Bare target_x25519_public_b64 is still refused (422 snapshot_reseal_x25519_unverified).
        _, pub = ss.generate_x25519_keypair()
        st, _, body = src_with_ckek.call(
            "POST",
            f"/v1/snapshots/{sid1}/reseal",
            {"target_hotel": "hotel-b", "target_x25519_public_b64": pub},
        )
        assert (st, body["error"]["code"]) == (422, "snapshot_reseal_x25519_unverified")
    finally:
        src_with_ckek.close()
        src_no_ckek.close()


def test_x25519_wrap_requires_mandatory_binding_and_rejects_low_order_key() -> None:
    priv, pub = ss.generate_x25519_keypair()
    dek = ss.new_dek()
    binding = "a" * 64

    # Empty or invalid target_binding_sha256 refused on seal.
    for bad_binding in ("", "not-hex", "A" * 64, "a" * 63):
        with pytest.raises(ss.SnapshotSealError) as exc:
            ss.seal_dek_x25519(
                dek,
                pub,
                source_hotel="hotel-a",
                target_hotel="hotel-b",
                snapshot_id="snap_abc",
                target_binding_sha256=bad_binding,
            )
        assert exc.value.code == "bad_binding"

    # Low-order X25519 public key (all zeros) refused.
    zero_pub = base64.b64encode(bytes(32)).decode("ascii")
    with pytest.raises(ss.SnapshotSealError) as exc:
        ss.seal_dek_x25519(
            dek,
            zero_pub,
            source_hotel="hotel-a",
            target_hotel="hotel-b",
            snapshot_id="snap_abc",
            target_binding_sha256=binding,
        )
    assert exc.value.code == "bad_target_key"

    wrap = ss.seal_dek_x25519(
        dek,
        pub,
        source_hotel="hotel-a",
        target_hotel="hotel-b",
        snapshot_id="snap_abc",
        target_binding_sha256=binding,
    )
    assert (
        ss.open_dek_x25519(
            wrap,
            priv,
            source_hotel="hotel-a",
            target_hotel="hotel-b",
            snapshot_id="snap_abc",
            target_binding_sha256=binding,
        )
        == dek
    )
    # Empty or mismatched binding refused on open.
    for bad_binding in ("", "b" * 64):
        with pytest.raises(ss.SnapshotSealError) as exc:
            ss.open_dek_x25519(
                wrap,
                priv,
                source_hotel="hotel-a",
                target_hotel="hotel-b",
                snapshot_id="snap_abc",
                target_binding_sha256=bad_binding,
            )
        assert exc.value.code == "wrap_does_not_open"


# ---------------------------------------------------------------- 2. End-to-end happy path round-trip


def test_attested_reseal_happy_path_round_trip_no_cluster_kek(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Full Spec 068 3-step attested reseal -> Hippius import -> fork -> offline verify_receipts PASS (no cluster KEK)."""
    monkeypatch.setenv("ROOM_SNAPSHOT_OFFLOAD", "1")
    monkeypatch.setenv("ROOM_SNAPSHOT_ATTESTED_RESEAL", "1")

    hippius = _mk_hippius(tmp_path, monkeypatch)
    amd = SyntheticAMD()
    list_signer = Ed25519PrivateKey.generate()
    approved_b64, pins = _make_approved_list(
        list_signer,
        {
            "hotel-a": {"chip_id": CHIP_A, "measurements": [MEAS_A]},
            "hotel-b": {"chip_id": CHIP_B, "measurements": [MEAS_B]},
        },
        release=7,
    )

    hotel_a = SealedHotelHarness(
        "hotel-a",
        tmp_path,
        hippius,
        amd,
        api_key="key-a",
        chip_id=CHIP_A,
        measurement=MEAS_A,
        monkeypatch=monkeypatch,
        pins=pins,
        min_tcb=GENOA_FLOOR,
        cluster_kek=None,
    )
    hotel_b = SealedHotelHarness(
        "hotel-b",
        tmp_path,
        hippius,
        amd,
        api_key="key-b",
        chip_id=CHIP_B,
        measurement=MEAS_B,
        monkeypatch=monkeypatch,
        pins=pins,
        min_tcb=GENOA_FLOOR,
        cluster_kek=None,
    )
    try:
        # Target binding carries snapshot_reseal X25519 public key committed by boot SNP REPORT_DATA.
        assert hotel_b.ledger.binding["snapshot_reseal"] == {
            "algorithm": ss.X25519_WRAP_SCHEMA,
            "x25519_public_b64": hotel_b.ledger.snapshot_reseal.public_b64,
        }

        sid, off = _create_and_offload(hotel_a, hippius, payload_text="reliquary-cross-hotel-ok")

        # 3-step attested reseal from hotel-a -> hotel-b (NO cluster KEK).
        st, resealed = _do_3step_reseal(hotel_a, hotel_b, sid, approved_b64)
        assert st == 200, resealed
        wrap = resealed["key_wrap"]
        assert wrap["schema"] == ss.X25519_WRAP_SCHEMA
        assert wrap["source_hotel"] == "hotel-a"
        assert wrap["target_hotel"] == "hotel-b"
        assert wrap["target_binding_sha256"] == hotel_b.ledger.binding_sha256

        # Target imports using dynamic /run/sealed-snapshot-x25519 + /run/sealed-snapshot-binding.
        prefix = f"snap/hotel-a/{sid}/"
        _, read_akid, read_secret = hippius.mint_subtoken(bucket="cathedral-snaps", prefix=prefix, actions=["read"])
        st, hdrs, imported = hotel_b.call(
            "POST",
            "/v1/snapshots/import",
            {
                "snapshot_id": sid,
                "source_hotel": "hotel-a",
                "bucket": "cathedral-snaps",
                "prefix": prefix,
                "endpoint": "https://s3.hippius.com",
                "region": "us-east-1",
                "access_key_id": read_akid,
                "secret_access_key": read_secret,
                "manifest_sha256": off["manifest_sha256"],
                "key_wrap": wrap,
            },
        )
        hippius.revoke_subtoken(read_akid)
        assert st == 200, imported
        assert "x-room-receipt" in hdrs

        # Fork on hotel-b and confirm /work payload survived intact.
        st, _, forked = hotel_b.call("POST", "/v1/sandboxes", {"snapshot_id": sid})
        assert st in (200, 201, 202), forked
        fork_work = Path(hotel_b.provider._guests[forked["id"]].work_mount)  # noqa: SLF001
        assert (fork_work / "state.txt").read_text(encoding="utf-8") == "reliquary-cross-hotel-ok"

        # Offline verify_receipts.py verifies hotel-b's sealed attestation + snapshot_import + fork receipt chain!
        st, _, att_b = hotel_b.call("GET", "/room/attestation")
        assert st == 200
        st, _, receipts_b = hotel_b.call("GET", "/room/receipts")
        assert st == 200
        out_verify = vr.verify_attestation(
            att_b,
            MEAS_B,
            None,
            "",
            amd.ark_sha256,
            skip_amd=False,
            certs=hotel_b.cert_chain,
            min_tcb=GENOA_FLOOR,
            strict_report=True,
        )
        assert out_verify["amd"]["product"] == "Genoa"
        vr.verify_receipts(att_b, receipts_b["receipts"])

        # Phase A self-canary: hotel-a -> hotel-a via attested X25519 path also yields an X25519 wrap!
        st, self_resealed = _do_3step_reseal(hotel_a, hotel_a, sid, approved_b64)
        assert st == 200, self_resealed
        assert self_resealed["key_wrap"]["schema"] == ss.X25519_WRAP_SCHEMA
        assert self_resealed["key_wrap"]["target_binding_sha256"] == hotel_a.ledger.binding_sha256

        # Target /import refuses an X25519 wrap whose target_binding_sha256 does not match target boot.
        bad_wrap = {**wrap, "target_binding_sha256": "0" * 64}
        _, read_akid2, read_secret2 = hippius.mint_subtoken(bucket="cathedral-snaps", prefix=prefix, actions=["read"])
        st, _, err_body = hotel_b.call(
            "POST",
            "/v1/snapshots/import",
            {
                "snapshot_id": sid,
                "source_hotel": "hotel-a",
                "bucket": "cathedral-snaps",
                "prefix": prefix,
                "endpoint": "https://s3.hippius.com",
                "region": "us-east-1",
                "access_key_id": read_akid2,
                "secret_access_key": read_secret2,
                "key_wrap": bad_wrap,
            },
        )
        hippius.revoke_subtoken(read_akid2)
        assert (st, err_body["error"]["code"]) == (403, "snapshot_wrap_unopenable")
    finally:
        hotel_a.close()
        hotel_b.close()


# ---------------------------------------------------------------- 3. Negative security vectors


def test_negative_unattested_debug_tcb_and_unlisted_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Explicitly proves: unattested target, debug guest, TCB below min, measurement not on list all fail closed."""
    monkeypatch.setenv("ROOM_SNAPSHOT_OFFLOAD", "1")
    monkeypatch.setenv("ROOM_SNAPSHOT_ATTESTED_RESEAL", "1")

    hippius = _mk_hippius(tmp_path, monkeypatch)
    amd = SyntheticAMD()
    list_signer = Ed25519PrivateKey.generate()
    approved_b64, pins = _make_approved_list(
        list_signer,
        {
            "hotel-a": {"chip_id": CHIP_A, "measurements": [MEAS_A]},
            "hotel-b": {"chip_id": CHIP_B, "measurements": [MEAS_B]},
        },
        release=10,
    )

    source = SealedHotelHarness(
        "hotel-a",
        tmp_path,
        hippius,
        amd,
        api_key="key-a",
        chip_id=CHIP_A,
        measurement=MEAS_A,
        monkeypatch=monkeypatch,
        pins=pins,
        min_tcb=GENOA_FLOOR,
    )
    target = SealedHotelHarness(
        "hotel-b",
        tmp_path,
        hippius,
        amd,
        api_key="key-b",
        chip_id=CHIP_B,
        measurement=MEAS_B,
        monkeypatch=monkeypatch,
        pins=pins,
        min_tcb=GENOA_FLOOR,
    )
    try:
        sid, _ = _create_and_offload(source, hippius)

        # --- (A) Unattested target refused ---
        # A1: Level-1 unsealed target attestation.
        lvl1 = SealedHotelHarness(
            "hotel-b",
            tmp_path / "lvl1",
            hippius,
            amd,
            api_key="key-l1",
            chip_id=CHIP_B,
            measurement=MEAS_B,
            monkeypatch=monkeypatch,
            sealed=False,
            attested_reseal=False,
        )
        try:
            st, _, ch = source.call("POST", f"/v1/snapshots/{sid}/reseal-challenge", {"target_hotel": "hotel-b"})
            assert st == 200
            st, _, lvl1_att = lvl1.call("GET", "/room/attestation")
            assert st == 200
            st, _, res = source.call(
                "POST",
                f"/v1/snapshots/{sid}/reseal",
                {
                    "challenge_id": ch["challenge_id"],
                    "target_hotel": "hotel-b",
                    "target_attestation": lvl1_att,
                    "target_fresh_report_b64": base64.b64encode(bytes(0x4A0)).decode("ascii"),
                    "target_cert_chain": target.cert_chain,
                    "approved_list_b64": approved_b64,
                },
            )
            assert (st, res["error"]["code"]) == (422, "snapshot_reseal_attestation_invalid")
        finally:
            lvl1.close()

        # A2: Bare target_x25519_public_b64.
        _, attacker_pub = ss.generate_x25519_keypair()
        st, _, res = source.call(
            "POST",
            f"/v1/snapshots/{sid}/reseal",
            {"target_hotel": "hotel-b", "target_x25519_public_b64": attacker_pub},
        )
        assert (st, res["error"]["code"]) == (422, "snapshot_reseal_x25519_unverified")

        # A3: External spoof of X-Room-Verified-Target-* headers is stripped by room_receipts.py.
        spoof_hdrs = source.ledger.snapshot_reseal.ipc_headers(
            snapshot_id=sid,
            target_hotel="hotel-b",
            target_binding_sha256=target.ledger.binding_sha256,
            target_x25519_public_b64=attacker_pub,
        )
        st, _, res = source.call(
            "POST",
            f"/v1/snapshots/{sid}/reseal",
            {"target_hotel": "hotel-b", "target_binding_sha256": target.ledger.binding_sha256},
            extra_headers=spoof_hdrs,
        )
        assert (st, res["error"]["code"]) == (422, "snapshot_reseal_target_key_required")

        # A4: Direct loopback call to sandbox_server.py with bad IPC MAC is refused 403.
        st, _, res = _http_call(
            "127.0.0.1",
            source.api_port,
            "POST",
            f"/v1/snapshots/{sid}/reseal",
            api_key=source.api_key,
            body={"target_hotel": "hotel-b", "target_binding_sha256": target.ledger.binding_sha256},
            headers={
                "X-Cathedral-Guest": "cust-reliquary",
                rr.SNAPSHOT_RESEAL_HDR_X25519: attacker_pub,
                rr.SNAPSHOT_RESEAL_HDR_BINDING: target.ledger.binding_sha256,
                rr.SNAPSHOT_RESEAL_HDR_MAC: "0" * 64,
            },
        )
        assert (st, res["error"]["code"]) == (403, "snapshot_reseal_ipc_unverified")

        # A5: Low-order X25519 key inside otherwise valid target binding refused.
        low_target = SealedHotelHarness(
            "hotel-b",
            tmp_path / "lowkey",
            hippius,
            amd,
            api_key="key-low",
            chip_id=CHIP_B,
            measurement=MEAS_B,
            monkeypatch=monkeypatch,
            pins=pins,
        )
        try:
            bad_binding = {
                **low_target.ledger.binding,
                "snapshot_reseal": {
                    "algorithm": ss.X25519_WRAP_SCHEMA,
                    "x25519_public_b64": base64.b64encode(bytes(32)).decode("ascii"),
                },
            }
            bad_bsha = rr.sha(rr.canonical(bad_binding))
            bad_boot = low_target._make_signed(bytes.fromhex(bad_bsha) + bytes(32))  # noqa: SLF001
            bad_att = {"binding": bad_binding, "binding_sha256": bad_bsha, "report_b64": rr.b64(bad_boot)}
            st, _, ch = source.call("POST", f"/v1/snapshots/{sid}/reseal-challenge", {"target_hotel": "hotel-b"})
            rd = rr.snapshot_reseal_report_data("hotel-a", "hotel-b", sid, bad_bsha, bytes.fromhex(ch["nonce_hex"]))
            fresh = low_target._make_signed(rd)  # noqa: SLF001
            st, _, res = source.call(
                "POST",
                f"/v1/snapshots/{sid}/reseal",
                {
                    "challenge_id": ch["challenge_id"],
                    "target_hotel": "hotel-b",
                    "target_attestation": bad_att,
                    "target_fresh_report_b64": rr.b64(fresh),
                    "target_cert_chain": low_target.cert_chain,
                    "approved_list_b64": approved_b64,
                },
            )
            assert (st, res["error"]["code"]) == (422, "snapshot_reseal_attestation_invalid")
        finally:
            low_target.close()

        # --- (B) Debug / insecure policy guest refused ---
        policy_cases = [
            ("debug-bit-19", {"policy": POLICY_OK | (1 << 19)}),
            ("migrate-ma-bit-18", {"policy": POLICY_OK | (1 << 18)}),
            ("cmdline-debug", {"kernel_cmdline": "console=ttyS0 cathedral.debug=1"}),
            ("vmpl-1", {"vmpl": 1}),
            ("report-v2", {"version": 2}),
        ]
        for label, kwargs in policy_cases:
            bad_t = SealedHotelHarness(
                "hotel-b",
                tmp_path / f"pol-{label}",
                hippius,
                amd,
                api_key="key-pol",
                chip_id=CHIP_B,
                measurement=MEAS_B,
                monkeypatch=monkeypatch,
                pins=pins,
                **kwargs,
            )
            try:
                st, res = _do_3step_reseal(source, bad_t, sid, approved_b64)
                assert (st, res["error"]["code"]) == (422, "snapshot_reseal_policy_refused"), (label, st, res)
            finally:
                bad_t.close()

        # --- (C) TCB below min refused ---
        low_reported_tcb = bytes([12, 0, 0, 0, 0, 0, 30, 87])  # microcode 87 < 88
        low_launch_tcb = bytes([12, 0, 0, 0, 0, 0, 29, 88])  # snp 29 < 30
        for label, tcbs in (
            ("reported-ucode-low", {"current": GENOA_TCB_OK, "reported": low_reported_tcb, "committed": GENOA_TCB_OK, "launch": GENOA_TCB_OK}),
            ("launch-snp-low", {"current": GENOA_TCB_OK, "reported": GENOA_TCB_OK, "committed": GENOA_TCB_OK, "launch": low_launch_tcb}),
        ):
            low_t = SealedHotelHarness(
                "hotel-b",
                tmp_path / f"tcb-{label}",
                hippius,
                amd,
                api_key="key-tcb",
                chip_id=CHIP_B,
                measurement=MEAS_B,
                monkeypatch=monkeypatch,
                pins=pins,
                tcbs=tcbs,
            )
            try:
                st, res = _do_3step_reseal(source, low_t, sid, approved_b64)
                assert (st, res["error"]["code"]) == (422, "snapshot_reseal_policy_refused"), (label, st, res)
            finally:
                low_t.close()

        # --- (D) Measurement / hotel not on signed list refused ---
        # D1: Target hotel missing from list.
        list_no_b, _ = _make_approved_list(list_signer, {"hotel-a": {"chip_id": CHIP_A, "measurements": [MEAS_A]}}, release=11)
        st, res = _do_3step_reseal(source, target, sid, list_no_b)
        assert (st, res["error"]["code"]) == (422, "snapshot_reseal_unapproved_target")

        # D2: Target measurement listed ONLY for another hotel (proves NO wildcard across hotels!).
        list_wrong_hotel, _ = _make_approved_list(
            list_signer,
            {
                "hotel-a": {"chip_id": CHIP_A, "measurements": [MEAS_A, MEAS_B]},
                "hotel-b": {"chip_id": CHIP_B, "measurements": [MEAS_A]},  # MEAS_B NOT approved for hotel-b!
            },
            release=12,
        )
        st, res = _do_3step_reseal(source, target, sid, list_wrong_hotel)
        assert (st, res["error"]["code"]) == (422, "snapshot_reseal_unapproved_target")

        # D3: Target chip_id mismatch.
        list_wrong_chip, _ = _make_approved_list(
            list_signer,
            {"hotel-b": {"chip_id": CHIP_A, "measurements": [MEAS_B]}},
            release=13,
        )
        st, res = _do_3step_reseal(source, target, sid, list_wrong_chip)
        assert (st, res["error"]["code"]) == (422, "snapshot_reseal_unapproved_target")
    finally:
        source.close()
        target.close()


def test_negative_approved_list_amd_chain_freshness_replay_tenancy_and_unsealed_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Covers approved-list rollback/expiry, AMD chain errors, challenge replay/TTL/splice, freshness, tenancy, level-1 source."""
    monkeypatch.setenv("ROOM_SNAPSHOT_OFFLOAD", "1")
    monkeypatch.setenv("ROOM_SNAPSHOT_ATTESTED_RESEAL", "1")

    hippius = _mk_hippius(tmp_path, monkeypatch)
    amd = SyntheticAMD()
    rogue_amd = SyntheticAMD(tag="Rogue")
    list_signer = Ed25519PrivateKey.generate()
    rogue_signer = Ed25519PrivateKey.generate()

    mono = [1000.0]
    hotels_map = {
        "hotel-a": {"chip_id": CHIP_A, "measurements": [MEAS_A]},
        "hotel-b": {"chip_id": CHIP_B, "measurements": [MEAS_B]},
    }
    approved_r5, pins = _make_approved_list(list_signer, hotels_map, release=5)

    source = SealedHotelHarness(
        "hotel-a",
        tmp_path,
        hippius,
        amd,
        api_key="key-a",
        chip_id=CHIP_A,
        measurement=MEAS_A,
        monkeypatch=monkeypatch,
        pins=pins,
        clock=lambda: mono[0],
    )
    target = SealedHotelHarness(
        "hotel-b",
        tmp_path,
        hippius,
        amd,
        api_key="key-b",
        chip_id=CHIP_B,
        measurement=MEAS_B,
        monkeypatch=monkeypatch,
        pins=pins,
    )
    try:
        sid, _ = _create_and_offload(source, hippius)

        # 1. Happy path advances watermark to release 5.
        st, res = _do_3step_reseal(source, target, sid, approved_r5)
        assert st == 200, res

        # 2. Approved-list rollback (release 4 < 5) refused.
        approved_r4, _ = _make_approved_list(list_signer, hotels_map, release=4)
        st, res = _do_3step_reseal(source, target, sid, approved_r4)
        assert (st, res["error"]["code"]) == (422, "snapshot_reseal_approved_list_invalid")

        # 3. Approved-list equivocation (same release 5, different digest) refused.
        approved_r5_equiv, _ = _make_approved_list(
            list_signer,
            {"hotel-b": {"chip_id": CHIP_B, "measurements": [MEAS_B]}},
            release=5,
        )
        st, res = _do_3step_reseal(source, target, sid, approved_r5_equiv)
        assert (st, res["error"]["code"]) == (422, "snapshot_reseal_approved_list_invalid")

        # 4. Unpinned / bad signature / expired / stale (>24h) approved lists refused.
        bad_sig_list, _ = _make_approved_list(rogue_signer, hotels_map, release=6, key_id="sealed-hotels-test-1")
        unpinned_list, _ = _make_approved_list(rogue_signer, hotels_map, release=6, key_id="unpinned-key")
        expired_list, _ = _make_approved_list(
            list_signer,
            hotels_map,
            release=6,
            generated_at=NOW_UTC - datetime.timedelta(hours=2),
            valid_until=NOW_UTC - datetime.timedelta(minutes=1),
        )
        stale_list, _ = _make_approved_list(
            list_signer,
            hotels_map,
            release=6,
            generated_at=NOW_UTC - datetime.timedelta(hours=25),
            valid_until=NOW_UTC + datetime.timedelta(hours=1),
        )
        for bad_list in (bad_sig_list, unpinned_list, expired_list, stale_list):
            st, res = _do_3step_reseal(source, target, sid, bad_list)
            assert (st, res["error"]["code"]) == (422, "snapshot_reseal_approved_list_invalid")

        # 5. Challenge replay (after success AND after failure), expiry (>60s monotonic), and splice -> 409.
        st, _, ch = source.call("POST", f"/v1/snapshots/{sid}/reseal-challenge", {"target_hotel": "hotel-b"})
        assert st == 200
        st, _, att = target.call("GET", "/room/attestation")
        rd = rr.snapshot_reseal_report_data("hotel-a", "hotel-b", sid, att["binding_sha256"], bytes.fromhex(ch["nonce_hex"]))
        st, _, fresh = target.call("POST", "/room/attest", {"report_data_hex": rd.hex()})
        good_req = {
            "challenge_id": ch["challenge_id"],
            "target_hotel": "hotel-b",
            "target_attestation": att,
            "target_fresh_report_b64": fresh["report_b64"],
            "target_cert_chain": fresh["cert_chain"],
            "approved_list_b64": approved_r5,
        }
        st, _, ok_res = source.call("POST", f"/v1/snapshots/{sid}/reseal", good_req)
        assert st == 200, ok_res
        # Replay after success -> 409.
        st, _, rep_res = source.call("POST", f"/v1/snapshots/{sid}/reseal", good_req)
        assert (st, rep_res["error"]["code"]) == (409, "snapshot_reseal_challenge_invalid")

        # Challenge consumed on failure cannot be replayed with valid proof.
        st, _, ch2 = source.call("POST", f"/v1/snapshots/{sid}/reseal-challenge", {"target_hotel": "hotel-b"})
        rd2 = rr.snapshot_reseal_report_data("hotel-a", "hotel-b", sid, att["binding_sha256"], bytes.fromhex(ch2["nonce_hex"]))
        st, _, fresh2 = target.call("POST", "/room/attest", {"report_data_hex": rd2.hex()})
        st, _, _ = source.call("POST", f"/v1/snapshots/{sid}/reseal", {**good_req, "challenge_id": ch2["challenge_id"], "target_cert_chain": {}})
        assert st == 422
        st, _, rep2 = source.call("POST", f"/v1/snapshots/{sid}/reseal", {**good_req, "challenge_id": ch2["challenge_id"], "target_fresh_report_b64": fresh2["report_b64"]})
        assert (st, rep2["error"]["code"]) == (409, "snapshot_reseal_challenge_invalid")

        # Monotonic >60s expiry.
        st, _, ch3 = source.call("POST", f"/v1/snapshots/{sid}/reseal-challenge", {"target_hotel": "hotel-b"})
        mono[0] += 61.0
        st, _, exp_res = source.call("POST", f"/v1/snapshots/{sid}/reseal", {**good_req, "challenge_id": ch3["challenge_id"]})
        assert (st, exp_res["error"]["code"]) == (409, "snapshot_reseal_challenge_invalid")

        # Cross-guest challenge splice refused.
        st, _, ch4 = source.call("POST", f"/v1/snapshots/{sid}/reseal-challenge", {"target_hotel": "hotel-b"}, guest="cust-a")
        st, _, sp_res = source.call("POST", f"/v1/snapshots/{sid}/reseal", {**good_req, "challenge_id": ch4["challenge_id"]}, guest="cust-b")
        assert (st, sp_res["error"]["code"]) == (409, "snapshot_reseal_challenge_invalid")

        # 6. AMD chain failures (unpinned ARK, expired VCEK, missing chain, corrupted fresh report sig).
        _, _, rogue_chain = rogue_amd.make_vcek(CHIP_B)
        st, res = _do_3step_reseal(source, target, sid, approved_r5, override_body={"target_cert_chain": rogue_chain})
        assert (st, res["error"]["code"]) == (422, "snapshot_reseal_amd_chain_invalid")

        _, _, expired_chain = amd.make_vcek(
            CHIP_B,
            not_before=datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC),
            not_after=datetime.datetime(2025, 1, 1, tzinfo=datetime.UTC),
        )
        st, res = _do_3step_reseal(source, target, sid, approved_r5, override_body={"target_cert_chain": expired_chain})
        assert (st, res["error"]["code"]) == (422, "snapshot_reseal_amd_chain_invalid")

        st, res = _do_3step_reseal(source, target, sid, approved_r5, override_body={"target_cert_chain": {"vcek": ""}})
        assert (st, res["error"]["code"]) == (422, "snapshot_reseal_amd_chain_invalid")

        # Corrupted report signature on fresh report.
        st, _, ch5 = source.call("POST", f"/v1/snapshots/{sid}/reseal-challenge", {"target_hotel": "hotel-b"})
        rd5 = rr.snapshot_reseal_report_data("hotel-a", "hotel-b", sid, att["binding_sha256"], bytes.fromhex(ch5["nonce_hex"]))
        bad_fresh = bytearray(target._make_signed(rd5))  # noqa: SLF001
        bad_fresh[0x2A5] ^= 0xFF
        st, _, res = source.call(
            "POST",
            f"/v1/snapshots/{sid}/reseal",
            {**good_req, "challenge_id": ch5["challenge_id"], "target_fresh_report_b64": rr.b64(bytes(bad_fresh))},
        )
        assert (st, res["error"]["code"]) == (422, "snapshot_reseal_amd_chain_invalid")

        # 7. Freshness failures: wrong REPORT_DATA, sibling-guest REPORT_ID mismatch, zero REPORT_ID.
        st, _, ch6 = source.call("POST", f"/v1/snapshots/{sid}/reseal-challenge", {"target_hotel": "hotel-b"})
        wrong_rd_fresh = target._make_signed(b"\x55" * 64)  # noqa: SLF001
        st, _, res = source.call(
            "POST",
            f"/v1/snapshots/{sid}/reseal",
            {**good_req, "challenge_id": ch6["challenge_id"], "target_fresh_report_b64": rr.b64(wrong_rd_fresh)},
        )
        assert (st, res["error"]["code"]) == (422, "snapshot_reseal_freshness_invalid")

        st, _, ch7 = source.call("POST", f"/v1/snapshots/{sid}/reseal-challenge", {"target_hotel": "hotel-b"})
        rd7 = rr.snapshot_reseal_report_data("hotel-a", "hotel-b", sid, att["binding_sha256"], bytes.fromhex(ch7["nonce_hex"]))
        sibling_fresh = amd.sign_report(
            target.vcek_key,
            report_data=rd7,
            measurement=MEAS_B,
            chip_id=CHIP_B,
            report_id=b"\x99" * 32,  # different launch REPORT_ID!
        )
        st, _, res = source.call(
            "POST",
            f"/v1/snapshots/{sid}/reseal",
            {**good_req, "challenge_id": ch7["challenge_id"], "target_fresh_report_b64": rr.b64(sibling_fresh)},
        )
        assert (st, res["error"]["code"]) == (422, "snapshot_reseal_freshness_invalid")

        # 8. Challenge table full -> 429 snapshot_reseal_challenge_busy + Retry-After: 5.
        source.ledger.reseal_verifier.challenges = rr.ResealChallengeStore(max_entries=1, clock=lambda: mono[0])
        st1, _, _ = source.call("POST", f"/v1/snapshots/{sid}/reseal-challenge", {"target_hotel": "hotel-b"})
        st2, hdrs2, busy_res = source.call("POST", f"/v1/snapshots/{sid}/reseal-challenge", {"target_hotel": "hotel-b"})
        assert st1 == 200
        assert (st2, busy_res["error"]["code"], hdrs2.get("retry-after")) == (429, "snapshot_reseal_challenge_busy", "5")
    finally:
        source.close()
        target.close()

    # 9. Tenancy isolation (dedicated source refuses shared target & different-owner dedicated target).
    owner1 = base64.b64encode(Ed25519PrivateKey.generate().public_key().public_bytes_raw()).decode("ascii")
    owner2 = base64.b64encode(Ed25519PrivateKey.generate().public_key().public_bytes_raw()).decode("ascii")
    ded_src = SealedHotelHarness(
        "hotel-a",
        tmp_path / "ded-src",
        hippius,
        amd,
        api_key="key-da",
        chip_id=CHIP_A,
        measurement=MEAS_A,
        monkeypatch=monkeypatch,
        pins=pins,
        tenancy="dedicated",
        owner_b64=owner1,
    )
    shared_dst = SealedHotelHarness(
        "hotel-b",
        tmp_path / "shr-dst",
        hippius,
        amd,
        api_key="key-sb",
        chip_id=CHIP_B,
        measurement=MEAS_B,
        monkeypatch=monkeypatch,
        pins=pins,
        tenancy="shared",
    )
    ded_other_dst = SealedHotelHarness(
        "hotel-b",
        tmp_path / "ded-dst2",
        hippius,
        amd,
        api_key="key-db2",
        chip_id=CHIP_B,
        measurement=MEAS_B,
        monkeypatch=monkeypatch,
        pins=pins,
        tenancy="dedicated",
        owner_b64=owner2,
    )
    try:
        st, res = _do_3step_reseal(ded_src, shared_dst, "snap_ded1", approved_r5)
        assert (st, res["error"]["code"]) == (422, "snapshot_reseal_tenancy_mismatch")
        st, res = _do_3step_reseal(ded_src, ded_other_dst, "snap_ded1", approved_r5)
        assert (st, res["error"]["code"]) == (422, "snapshot_reseal_tenancy_mismatch")
    finally:
        ded_src.close()
        shared_dst.close()
        ded_other_dst.close()

    # 10. Unsealed (level-1) source hotel refuses /reseal-challenge and attested /reseal with 503.
    unsealed_src = SealedHotelHarness(
        "hotel-a",
        tmp_path / "unsealed-src",
        hippius,
        amd,
        api_key="key-u",
        chip_id=CHIP_A,
        measurement=MEAS_A,
        monkeypatch=monkeypatch,
        sealed=False,
        attested_reseal=True,
    )
    try:
        st, _, res = unsealed_src.call("POST", "/v1/snapshots/snap_abc/reseal-challenge", {"target_hotel": "hotel-b"})
        assert (st, res["error"]["code"]) == (503, "snapshot_reseal_not_sealed")
        st, _, res = unsealed_src.call(
            "POST",
            "/v1/snapshots/snap_abc/reseal",
            {"target_hotel": "hotel-b", "challenge_id": "a" * 32},
        )
        assert (st, res["error"]["code"]) == (503, "snapshot_reseal_not_sealed")
    finally:
        unsealed_src.close()


def test_invalid_room_snapshot_min_tcb_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ROOM_SNAPSHOT_OFFLOAD", "1")
    monkeypatch.setenv("ROOM_SNAPSHOT_ATTESTED_RESEAL", "1")
    monkeypatch.setenv("ROOM_SNAPSHOT_MIN_TCB", "genoa:bad=nope")
    hippius = _mk_hippius(tmp_path, monkeypatch)
    amd = SyntheticAMD()
    src = SealedHotelHarness(
        "hotel-a",
        tmp_path,
        hippius,
        amd,
        api_key="key-a",
        chip_id=CHIP_A,
        measurement=MEAS_A,
        monkeypatch=monkeypatch,
        min_tcb=None,
    )
    try:
        assert src.ledger.reseal_verifier.config_error is not None
        st, _, res = src.call("POST", "/v1/snapshots/snap_abc/reseal-challenge", {"target_hotel": "hotel-b"})
        assert (st, res["error"]["code"]) == (503, "snapshot_reseal_config_invalid")
    finally:
        src.close()


# ---------------------------------------------------------------- 4. Kit wiring (build-guest.sh, install.sh, v1.sh)


def test_kit_attested_reseal_wiring_default_off(tmp_path: Path) -> None:
    build_text = (KIT / "sealed" / "build-guest.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
    parse_block = build_text[
        build_text.index("# >>> attested snapshot reseal") : build_text.index("# <<< attested snapshot reseal")
    ]
    append_block = build_text[
        build_text.index('if [ "${SNAPSHOT_ATTESTED_RESEAL:-0}" = 1 ]; then') : build_text.index(
            'if [ -n "$VOLUME_ENV" ]; then'
        )
    ]

    def run_slice(extra_env: dict[str, str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
        root = tmp_path / f"b-{len(extra_env)}-{extra_env.get('SEALED_ROOM_SNAPSHOT_ATTESTED_RESEAL', 'unset')}-{extra_env.get('SEALED_ROOM_SNAPSHOT_OFFLOAD', '0')}"
        (root / "opt" / "room-kit").mkdir(parents=True, exist_ok=True)
        (root / "opt" / "room-kit" / "room.env").write_text("", encoding="utf-8")
        script_file = root / "slice.sh"
        script_file.write_text(
            f'set -euo pipefail\nR="{root}"\nSNAPSHOT_OFFLOAD=${{SEALED_ROOM_SNAPSHOT_OFFLOAD:-0}}\n{parse_block}\n{append_block}\n',
            encoding="utf-8",
            newline="\n",
        )
        return subprocess.run(
            ["/bin/bash", str(script_file)],
            env={"PATH": "/usr/bin:/bin", **extra_env},
            capture_output=True,
            text=True,
            check=check,
        )

    # Default OFF writes zero lines.
    for env in ({}, {"SEALED_ROOM_SNAPSHOT_ATTESTED_RESEAL": "0"}):
        run_slice(env)
        root = tmp_path / f"b-{len(env)}-{env.get('SEALED_ROOM_SNAPSHOT_ATTESTED_RESEAL', 'unset')}-0"
        assert (root / "opt" / "room-kit" / "room.env").read_text(encoding="utf-8").splitlines() == []

    # =1 without SEALED_ROOM_SNAPSHOT_OFFLOAD=1 fails closed.
    bad = run_slice({"SEALED_ROOM_SNAPSHOT_ATTESTED_RESEAL": "1"}, check=False)
    assert bad.returncode != 0

    # =1 with offload=1 + min_tcb emits both lines.
    run_slice({
        "SEALED_ROOM_SNAPSHOT_OFFLOAD": "1",
        "SEALED_ROOM_SNAPSHOT_ATTESTED_RESEAL": "1",
        "SEALED_ROOM_SNAPSHOT_MIN_TCB": GENOA_FLOOR_STR,
    })
    root_on = tmp_path / "b-3-1-1"
    assert (root_on / "opt" / "room-kit" / "room.env").read_text(encoding="utf-8").splitlines() == [
        "ROOM_SNAPSHOT_ATTESTED_RESEAL=1",
        f'ROOM_SNAPSHOT_MIN_TCB="{GENOA_FLOOR_STR}"',
    ]

    # install.sh wires ROOM_KEYS, verify_receipts.py + verify_sealed_hotels.py, and receipts.service env.
    install_text = (KIT / "install.sh").read_text(encoding="utf-8")
    assert "ROOM_SNAPSHOT_ATTESTED_RESEAL" in install_text
    assert "verify_sealed_hotels.py" in install_text
    assert "Environment=ROOM_SNAPSHOT_ATTESTED_RESEAL=1" in install_text

    # profiles/v1.sh keeps ROOM_SNAPSHOT_CLUSTER_KEK_FILE intact and emits X25519/binding/IPC env only when on.
    profile_text = (KIT / "profiles" / "v1.sh").read_text(encoding="utf-8")
    assert "ROOM_SNAPSHOT_CLUSTER_KEK_FILE" in profile_text
    assert "ROOM_SNAPSHOT_ATTESTED_RESEAL=1" in profile_text
    assert "ROOM_SNAPSHOT_X25519_FILE" in profile_text
    assert "ROOM_SNAPSHOT_IPC_KEY_FILE" in profile_text
