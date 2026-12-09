"""Phase 5: Default-off attested target X25519 cross-hotel snapshot reseal + pool desktop snapshot verification."""
from __future__ import annotations

import base64
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from cathedral import sandbox_guest
from cathedral import snapshot_offload as so
from cathedral import snapshot_seal as ss
from cathedral.sandbox_api import CreateSandboxRequest, FileGet, ImageSource
from cathedral.sandbox_guest import DockerClient, DockerGuestProvider
from cathedral.sandbox_provider import SandboxOpError
from tests.fake_docker_cli import install as install_fake_docker
from tests.test_ab1187_snapshot_guest_offload import (
    RES,
    FakeHippius,
    HotelStack,
    _mk_docker,
    _receipt_from,
    vr,
)

SHIPPED_START_COMMANDS = Path(__file__).resolve().parents[1] / "cathedral" / "start_commands.json"
SWAY_POOL_DIGEST = "sha256:5807abd7b65996da5e8e31ce0c67d690a94a8c181ab6274394c2cc45e0360b39"
SWAY_POOL_ARGV = ["/usr/local/bin/desktop-supervisor"]
X11_POOL_DIGEST = "sha256:2bbb6194a63caba5448ff5d42bca369100aa77cc275725cef094cc4e53eca24c"
X11_POOL_ARGV = ["desktop-up", "--foreground", "--vnc-auth", "none", "--web-listen", "127.0.0.1"]

APPROVED_MEASUREMENT = "a1" * 48  # 96 lowercase hex (SEV-SNP launch measurement)
UNAPPROVED_MEASUREMENT = "b2" * 48


def _ed25519_pair() -> tuple[Ed25519PrivateKey, str, str]:
    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return priv, pub_raw.hex(), base64.b64encode(pub_raw).decode("ascii")


def _configure_attested_reseal_env(
    monkeypatch: pytest.MonkeyPatch,
    *,
    trust_keys: dict[str, str],
    approved_measurements: list[str],
    enabled: bool = True,
) -> None:
    if enabled:
        monkeypatch.setenv("ROOM_SNAPSHOT_ATTESTED_RESEAL_ENABLED", "1")
    else:
        monkeypatch.delenv("ROOM_SNAPSHOT_ATTESTED_RESEAL_ENABLED", raising=False)
    monkeypatch.setenv("ROOM_SNAPSHOT_ATTESTATION_TRUST_KEYS", json.dumps(trust_keys))
    monkeypatch.setenv("ROOM_SNAPSHOT_APPROVED_MEASUREMENTS", json.dumps(approved_measurements))


def _valid_bundle(
    *,
    authority_priv: Ed25519PrivateKey,
    key_id: str = "auth-1",
    target_hotel: str = "nc-sealed-b",
    binding_sha256: str = "c" * 64,
    measurement: str = APPROVED_MEASUREMENT,
    x25519_public_b64: str,
    now: datetime | None = None,
    ttl_seconds: int = 600,
    issued_offset_seconds: int = -10,
) -> dict[str, str]:
    base = datetime.now(timezone.utc) if now is None else now
    issued_at = base + timedelta(seconds=issued_offset_seconds)
    expires_at = issued_at + timedelta(seconds=ttl_seconds)
    return so.sign_target_attestation(
        private_key=authority_priv,
        key_id=key_id,
        target_hotel=target_hotel,
        binding_sha256=binding_sha256,
        measurement=measurement,
        x25519_public_b64=x25519_public_b64,
        issued_at=issued_at,
        expires_at=expires_at,
    )


def _setup_offloaded_source(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    hotel_id: str = "hotel-a",
) -> tuple[DockerGuestProvider, FakeHippius, str]:
    monkeypatch.setenv("ROOM_SNAPSHOT_OFFLOAD", "1")
    hippius = FakeHippius(tmp_path)
    for k, v in hippius.env().items():
        monkeypatch.setenv(k, v)
    _mk_docker(tmp_path / "dk-src", monkeypatch)
    provider = DockerGuestProvider(
        client=DockerClient(extra_env={"FAKE_DOCKER_STATE": str(tmp_path / "dk-src" / "fake-docker-state.json")}),
        snapshot_kek=ss.kek_from_root(os.urandom(32)),
        snapshot_hotel_name=hotel_id,
        rclone_bin=str(hippius.rclone_bin),
    )
    src = provider.create(
        CreateSandboxRequest(image=ImageSource(image="alpine:3.20"), resources=RES),
        api_key="k",
        idempotency=None,
        body_digest="s-src",
    )["id"]
    sid = provider.get_operation(provider.snapshot(src))["result"]["snapshot_id"]
    prefix = f"snap/{hotel_id}/{sid}/"
    _, akid, secret = hippius.mint_subtoken(bucket="snaps-1", prefix=prefix, actions=["read", "write"])
    provider.offload_snapshot(
        sid,
        {
            "endpoint": "https://s3.hippius.com",
            "region": "decentralized",
            "bucket": "snaps-1",
            "prefix": prefix,
            "access_key_id": akid,
            "secret_access_key": secret,
        },
    )
    return provider, hippius, sid


# ---------------------------------------------------------------- default-off gate tests


@pytest.mark.parametrize("flag_value", [None, "", "0", "false", "true", "yes"])
def test_default_off_preserves_exact_refusal_behavior(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, flag_value: str | None) -> None:
    """When ROOM_SNAPSHOT_ATTESTED_RESEAL_ENABLED is unset or != '1', exact existing refusal errors stay unchanged."""
    auth_priv, auth_pub_hex, _ = _ed25519_pair()
    if flag_value is None:
        monkeypatch.delenv("ROOM_SNAPSHOT_ATTESTED_RESEAL_ENABLED", raising=False)
    else:
        monkeypatch.setenv("ROOM_SNAPSHOT_ATTESTED_RESEAL_ENABLED", flag_value)
    monkeypatch.setenv("ROOM_SNAPSHOT_ATTESTATION_TRUST_KEYS", json.dumps({"auth-1": auth_pub_hex}))
    monkeypatch.setenv("ROOM_SNAPSHOT_APPROVED_MEASUREMENTS", json.dumps([APPROVED_MEASUREMENT]))

    provider, _, sid = _setup_offloaded_source(tmp_path, monkeypatch)
    try:
        _, target_pub = ss.generate_x25519_keypair()
        binding = "d" * 64
        bundle = _valid_bundle(
            authority_priv=auth_priv,
            target_hotel="hotel-b",
            binding_sha256=binding,
            x25519_public_b64=target_pub,
        )

        # Cross-hotel without cluster KEK and without attestation -> exact 422 snapshot_reseal_target_key_required.
        with pytest.raises(SandboxOpError) as exc:
            provider.reseal_snapshot(sid, {"target_hotel": "hotel-b", "target_binding_sha256": binding})
        assert (exc.value.code, exc.value.http_status) == ("snapshot_reseal_target_key_required", 422)

        # Bare target_x25519_public_b64 -> exact 422 snapshot_reseal_x25519_unverified.
        with pytest.raises(SandboxOpError) as exc:
            provider.reseal_snapshot(
                sid,
                {
                    "target_hotel": "hotel-b",
                    "target_binding_sha256": binding,
                    "target_x25519_public_b64": target_pub,
                },
            )
        assert (exc.value.code, exc.value.http_status) == ("snapshot_reseal_x25519_unverified", 422)

        # Even a genuinely signed target_attestation is refused while feature flag is off -> 422 snapshot_reseal_x25519_unverified.
        with pytest.raises(SandboxOpError) as exc:
            provider.reseal_snapshot(
                sid,
                {
                    "target_hotel": "hotel-b",
                    "target_binding_sha256": binding,
                    "target_attestation": bundle,
                },
            )
        assert (exc.value.code, exc.value.http_status) == ("snapshot_reseal_x25519_unverified", 422)
    finally:
        provider.close()


# ---------------------------------------------------------------- config loading tests


def test_trust_keys_and_measurements_loading_formats_and_files(tmp_path: Path) -> None:
    _, pub1_hex, _ = _ed25519_pair()
    _, _, pub2_b64 = _ed25519_pair()

    # Inline JSON map (hex + base64).
    loaded = so.load_attestation_trust_keys(
        {"ROOM_SNAPSHOT_ATTESTATION_TRUST_KEYS": json.dumps({"k1": pub1_hex, "k2": pub2_b64})}
    )
    assert set(loaded) == {"k1", "k2"}
    assert loaded["k1"] == bytes.fromhex(pub1_hex)
    assert loaded["k2"] == base64.b64decode(pub2_b64)

    # Structured JSON pin format via file env var.
    keys_file = tmp_path / "trust-keys.json"
    keys_file.write_text(json.dumps({"schema": "v1", "keys": {"k1": {"public_key_hex": pub1_hex}, "k2": {"public_key_b64": pub2_b64}}}))
    loaded_file = so.load_attestation_trust_keys({"ROOM_SNAPSHOT_ATTESTATION_TRUST_KEYS_FILE": str(keys_file)})
    assert loaded_file == loaded

    # File path directly in ROOM_SNAPSHOT_ATTESTATION_TRUST_KEYS (bare path and @path).
    assert so.load_attestation_trust_keys({"ROOM_SNAPSHOT_ATTESTATION_TRUST_KEYS": str(keys_file)}) == loaded
    assert so.load_attestation_trust_keys({"ROOM_SNAPSHOT_ATTESTATION_TRUST_KEYS": f"@{keys_file}"}) == loaded

    # Compact key_id:key format.
    loaded_csv = so.load_attestation_trust_keys({"ROOM_SNAPSHOT_ATTESTATION_TRUST_KEYS": f"k1:{pub1_hex}, k2:{pub2_b64}"})
    assert loaded_csv == loaded

    # Approved measurements via CSV, JSON list, and file.
    m2 = "c3" * 32  # 64-char sha256 measurement
    m3 = "tdx-image-sha256:" + ("d4" * 32)
    assert so.load_approved_measurements({"ROOM_SNAPSHOT_APPROVED_MEASUREMENTS": f"{APPROVED_MEASUREMENT}, {m2}\n{m3}"}) == frozenset(
        {APPROVED_MEASUREMENT, m2, m3}
    )
    m_file = tmp_path / "measurements.json"
    m_file.write_text(json.dumps({"measurements": [APPROVED_MEASUREMENT, m2]}))
    assert so.load_approved_measurements({"ROOM_SNAPSHOT_APPROVED_MEASUREMENTS_FILE": str(m_file)}) == frozenset(
        {APPROVED_MEASUREMENT, m2}
    )

    # Missing/empty/malformed configs fail closed (503).
    with pytest.raises(so.SnapshotOffloadError) as exc:
        so.load_attestation_trust_keys({})
    assert (exc.value.code, exc.value.http_status) == ("snapshot_attestation_unconfigured", 503)

    with pytest.raises(so.SnapshotOffloadError) as exc:
        so.load_approved_measurements({})
    assert (exc.value.code, exc.value.http_status) == ("snapshot_attestation_unconfigured", 503)

    with pytest.raises(so.SnapshotOffloadError) as exc:
        so.load_approved_measurements({"ROOM_SNAPSHOT_APPROVED_MEASUREMENTS": "[]"})
    assert (exc.value.code, exc.value.http_status) == ("snapshot_attestation_unconfigured", 503)

    with pytest.raises(so.SnapshotOffloadError) as exc:
        so.load_approved_measurements({"ROOM_SNAPSHOT_APPROVED_MEASUREMENTS": "not-a-valid-measurement"})
    assert (exc.value.code, exc.value.http_status) == ("snapshot_attestation_config_invalid", 503)


# ---------------------------------------------------------------- end-to-end round trip (NO cluster KEK!)


def test_e2e_attested_x25519_cross_hotel_roundtrip_without_cluster_kek_preserves_chromium(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """End-to-end round trip across two hotels with NO shared cluster KEK:
      save snapshot with /work/.config/chromium fixtures on Hotel A -> offload ->
      reseal with signed target_attestation for Hotel B -> returns X25519 wrap ->
      import on Hotel B using ONLY Hotel B's snapshot_x25519_private ->
      fork on Hotel B restores /work/.config/chromium byte-for-byte ->
      verify_receipts.py verifies Hotel B and combined A+B receipt chains.
    """
    monkeypatch.setenv("ROOM_SNAPSHOT_OFFLOAD", "1")
    auth_priv, auth_pub_hex, _ = _ed25519_pair()
    _configure_attested_reseal_env(
        monkeypatch,
        trust_keys={"cathedral-attest-1": auth_pub_hex},
        approved_measurements=[APPROVED_MEASUREMENT],
        enabled=True,
    )

    hippius = FakeHippius(tmp_path)
    for k, v in hippius.env().items():
        monkeypatch.setenv(k, v)

    # Explicitly cluster_kek=None on BOTH hotels!
    hotel_a = HotelStack(
        hotel_id="nc-sealed-a",
        root=tmp_path,
        hippius=hippius,
        api_key="hotel-a-key-" + "a" * 24,
        monkeypatch=monkeypatch,
        max_running=1,
        cluster_kek=None,
    )
    hotel_b = HotelStack(
        hotel_id="nc-sealed-b",
        root=tmp_path,
        hippius=hippius,
        api_key="hotel-b-key-" + "b" * 24,
        monkeypatch=monkeypatch,
        max_running=4,
        cluster_kek=None,
    )
    try:
        guest = "cathedral-customer-desktop"
        bucket = "cathedral-snaps-1"

        # 1. Create room on Hotel A and populate Chromium logged-in profile fixtures under /work/.config/chromium.
        st, _, out = hotel_a.call(
            "POST",
            "/v1/sandboxes",
            {"image": "alpine:3.20", "resources": {"vcpu": 1, "memory_gib": 1, "disk_gib": 5}},
            guest=guest,
        )
        assert st in (200, 201, 202), out
        room_a = json.loads(out)["id"]

        chromium_fixtures = {
            "/work/.config/chromium/Local State": b'{"os_crypt":{"encrypted_key":"v10-session-key"}}\n',
            "/work/.config/chromium/Default/Preferences": b'{"profile":{"name":"Signed-In User"}}\n',
            "/work/.config/chromium/Default/Cookies": b"SQLite format 3\x00SESSION_COOKIE_TOKEN_987654321",
        }
        for file_path, content in chromium_fixtures.items():
            st, _, out = hotel_a.call("PUT", f"/v1/sandboxes/{room_a}/files?path={quote(file_path, safe='/')}", content, guest=guest)
            assert st in (200, 204), (file_path, out)

        # 2. Save snapshot on Hotel A.
        st, snap_hdrs, out = hotel_a.call(
            "POST",
            f"/v1/sandboxes/{room_a}/snapshot",
            {"name": "logged-in-desktop", "ttl_seconds": 3600},
            guest=guest,
        )
        assert st == 202, out
        sid = json.loads(out)["result"]["snapshot_id"]
        snap_receipt_a = _receipt_from(snap_hdrs)

        # 3. Offload snapshot on Hotel A (only Hotel A's local K1 wrap is returned, no cluster KEK wrap).
        prefix = f"snap/nc-sealed-a/{sid}/"
        _, up_ak, up_sk = hippius.mint_subtoken(bucket=bucket, prefix=prefix, actions=["read", "write"])
        st, _, out = hotel_a.call(
            "POST",
            f"/v1/snapshots/{sid}/offload",
            {
                "endpoint": "https://s3.hippius.com",
                "region": "decentralized",
                "bucket": bucket,
                "prefix": prefix,
                "access_key_id": up_ak,
                "secret_access_key": up_sk,
            },
            guest=guest,
        )
        hippius.revoke_subtoken(up_ak)
        assert st == 200, out
        offload_out = json.loads(out)
        assert len(offload_out["key_wraps"]) == 1  # Only K1, zero cluster KEK!
        assert b"SESSION_COOKIE_TOKEN_987654321" not in hippius.all_stored_bytes()

        # 4. Reseal on Hotel A using an authority-signed target_attestation for Hotel B.
        att_bundle = _valid_bundle(
            authority_priv=auth_priv,
            key_id="cathedral-attest-1",
            target_hotel="nc-sealed-b",
            binding_sha256=hotel_b.ledger.binding_sha256,
            measurement=APPROVED_MEASUREMENT,
            x25519_public_b64=hotel_b.x25519_pub,
        )
        st, _, out = hotel_a.call(
            "POST",
            f"/v1/snapshots/{sid}/reseal",
            {
                "target_hotel": "nc-sealed-b",
                "target_binding_sha256": hotel_b.ledger.binding_sha256,
                "target_attestation": att_bundle,
            },
            guest=guest,
        )
        assert st == 200, out
        reseal_out = json.loads(out)
        x25519_wrap = reseal_out["key_wrap"]
        assert x25519_wrap["schema"] == ss.X25519_WRAP_SCHEMA
        assert x25519_wrap["source_hotel"] == "nc-sealed-a"
        assert x25519_wrap["target_hotel"] == "nc-sealed-b"
        assert x25519_wrap["target_binding_sha256"] == hotel_b.ledger.binding_sha256

        # 5. Import on Hotel B (passing ONLY the X25519 wrap, no cluster KEK anywhere!).
        _, rd_ak, rd_sk = hippius.mint_subtoken(bucket=bucket, prefix=prefix, actions=["read"])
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
                "access_key_id": rd_ak,
                "secret_access_key": rd_sk,
                "name": "logged-in-desktop",
                "manifest_sha256": offload_out["manifest_sha256"],
                "key_wrap": x25519_wrap,
            },
            guest=guest,
        )
        hippius.revoke_subtoken(rd_ak)
        assert st == 200, out
        imp_receipt_b = _receipt_from(imp_hdrs)
        assert imp_receipt_b["statement"]["action"] == "snapshot_import"
        assert imp_receipt_b["statement"]["snapshot_id"] == sid
        assert imp_receipt_b["statement"]["source_receipt_sha256"] == snap_receipt_a["receipt_sha256"]

        # 6. Fork on Hotel B and verify /work/.config/chromium files match byte-for-byte.
        st, fork_hdrs, out = hotel_b.call(
            "POST",
            "/v1/sandboxes",
            {"snapshot_id": sid, "resources": {"vcpu": 1, "memory_gib": 1, "disk_gib": 5}},
            guest=guest,
        )
        assert st in (200, 201, 202), out
        room_b = json.loads(out)["id"]
        for file_path, expected in chromium_fixtures.items():
            st, _, got = hotel_b.call("GET", f"/v1/sandboxes/{room_b}/files?path={quote(file_path, safe='/')}", guest=guest)
            assert st == 200 and got == expected, (file_path, st, got)

        # 7. Offline receipt verifier verifies Hotel B and combined Hotel A + Hotel B chains.
        att_b = hotel_b.ledger.attestation()
        receipts_b = list(hotel_b.ledger.chain)
        vr.verify_hotel_attestation(att_b)
        res_b = vr.verify_receipts(att_b, receipts_b)
        assert res_b["signatures_ok"] == len(receipts_b)
        edges_both = vr.check_snapshot_edges(list(hotel_a.ledger.chain) + receipts_b)
        assert edges_both is not None and len(edges_both["forks"]) == 1
        assert edges_both["forks"][0]["source_room"] == room_a
        assert _receipt_from(fork_hdrs)["statement"]["snapshot_receipt_sha256"] == imp_receipt_b["receipt_sha256"]
    finally:
        hotel_a.close()
        hotel_b.close()


def test_import_with_only_x25519_private_key_and_no_keks_succeeds_and_wrong_key_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Target provider with snapshot_x25519_private ONLY (snapshot_kek=None, snapshot_cluster_kek=None)
    decrypts the attested X25519 wrap cleanly; a hotel with a different private key or wrong binding fails 403.
    """
    auth_priv, auth_pub_hex, _ = _ed25519_pair()
    _configure_attested_reseal_env(
        monkeypatch,
        trust_keys={"auth-1": auth_pub_hex},
        approved_measurements=[APPROVED_MEASUREMENT],
        enabled=True,
    )
    prov_a, hippius, sid = _setup_offloaded_source(tmp_path, monkeypatch, hotel_id="hotel-a")
    target_priv, target_pub = ss.generate_x25519_keypair()
    wrong_priv, _ = ss.generate_x25519_keypair()
    target_binding = "e" * 64
    wrong_binding = "f" * 64

    _mk_docker(tmp_path / "dk-b-ok", monkeypatch)
    _mk_docker(tmp_path / "dk-b-wrong-key", monkeypatch)
    _mk_docker(tmp_path / "dk-b-wrong-binding", monkeypatch)

    prov_b_ok = DockerGuestProvider(
        client=DockerClient(extra_env={"FAKE_DOCKER_STATE": str(tmp_path / "dk-b-ok" / "fake-docker-state.json")}),
        snapshot_kek=None,
        snapshot_cluster_kek=None,
        snapshot_x25519_private=target_priv,
        snapshot_hotel_name="hotel-b",
        snapshot_binding_sha256=target_binding,
        rclone_bin=str(hippius.rclone_bin),
    )
    prov_b_wrong_key = DockerGuestProvider(
        client=DockerClient(extra_env={"FAKE_DOCKER_STATE": str(tmp_path / "dk-b-wrong-key" / "fake-docker-state.json")}),
        snapshot_kek=None,
        snapshot_cluster_kek=None,
        snapshot_x25519_private=wrong_priv,
        snapshot_hotel_name="hotel-b",
        snapshot_binding_sha256=target_binding,
        rclone_bin=str(hippius.rclone_bin),
    )
    prov_b_wrong_binding = DockerGuestProvider(
        client=DockerClient(extra_env={"FAKE_DOCKER_STATE": str(tmp_path / "dk-b-wrong-binding" / "fake-docker-state.json")}),
        snapshot_kek=None,
        snapshot_cluster_kek=None,
        snapshot_x25519_private=target_priv,
        snapshot_hotel_name="hotel-b",
        snapshot_binding_sha256=wrong_binding,
        rclone_bin=str(hippius.rclone_bin),
    )
    try:
        bundle = _valid_bundle(
            authority_priv=auth_priv,
            target_hotel="hotel-b",
            binding_sha256=target_binding,
            x25519_public_b64=target_pub,
        )
        resealed = prov_a.reseal_snapshot(
            sid,
            {
                "target_hotel": "hotel-b",
                "target_binding_sha256": target_binding,
                "target_attestation": bundle,
            },
        )
        wrap = resealed["key_wrap"]
        assert wrap["schema"] == ss.X25519_WRAP_SCHEMA

        prefix = f"snap/hotel-a/{sid}/"
        _, rd_ak, rd_sk = hippius.mint_subtoken(bucket="snaps-1", prefix=prefix, actions=["read"])
        import_body = {
            "snapshot_id": sid,
            "source_hotel": "hotel-a",
            "bucket": "snaps-1",
            "prefix": prefix,
            "endpoint": "https://s3.hippius.com",
            "region": "decentralized",
            "access_key_id": rd_ak,
            "secret_access_key": rd_sk,
            "key_wrap": wrap,
        }

        # Wrong target X25519 private key fails decrypt cleanly (403 snapshot_wrap_unopenable).
        with pytest.raises(SandboxOpError) as exc:
            prov_b_wrong_key.import_snapshot(import_body, api_key="k")
        assert (exc.value.code, exc.value.http_status) == ("snapshot_wrap_unopenable", 403)

        # Matching key on a hotel with a different boot binding_sha256 fails decrypt cleanly (403).
        with pytest.raises(SandboxOpError) as exc:
            prov_b_wrong_binding.import_snapshot(import_body, api_key="k")
        assert (exc.value.code, exc.value.http_status) == ("snapshot_wrap_unopenable", 403)

        # Matching key + matching binding succeeds without any KEK at all!
        imported = prov_b_ok.import_snapshot(import_body, api_key="k")
        assert imported["imported"] is True
        assert imported["snapshot_id"] == sid
    finally:
        prov_a.close()
        prov_b_ok.close()
        prov_b_wrong_key.close()
        prov_b_wrong_binding.close()


# ---------------------------------------------------------------- fail-closed negative tests


def test_fail_closed_negative_cases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every malformed, tampered, untrusted, expired, future-skewed, mismatched, or bare X25519 request fails closed."""
    auth_priv, auth_pub_hex, _ = _ed25519_pair()
    rogue_priv, _, _ = _ed25519_pair()
    _configure_attested_reseal_env(
        monkeypatch,
        trust_keys={"auth-1": auth_pub_hex},
        approved_measurements=[APPROVED_MEASUREMENT],
        enabled=True,
    )
    provider, _, sid = _setup_offloaded_source(tmp_path, monkeypatch, hotel_id="hotel-a")
    try:
        _, target_pub = ss.generate_x25519_keypair()
        _, other_pub = ss.generate_x25519_keypair()
        binding = "a" * 64
        now = datetime.now(timezone.utc)

        def call_reseal(extra: dict[str, Any]) -> Any:
            return provider.reseal_snapshot(
                sid,
                {"target_hotel": "hotel-b", "target_binding_sha256": binding, **extra},
            )

        # 1. Bare target_x25519_public_b64 without target_attestation is ALWAYS refused even when enabled.
        with pytest.raises(SandboxOpError) as exc:
            call_reseal({"target_x25519_public_b64": target_pub})
        assert (exc.value.code, exc.value.http_status) == ("snapshot_reseal_x25519_unverified", 422)

        # 2. Valid target_attestation paired with a different target_x25519_public_b64 is refused.
        good_bundle = _valid_bundle(
            authority_priv=auth_priv,
            target_hotel="hotel-b",
            binding_sha256=binding,
            x25519_public_b64=target_pub,
            now=now,
        )
        with pytest.raises(SandboxOpError) as exc:
            call_reseal({"target_attestation": good_bundle, "target_x25519_public_b64": other_pub})
        assert (exc.value.code, exc.value.http_status) == ("snapshot_reseal_x25519_unverified", 422)

        # 3. Tampered signature fails closed.
        sig_bytes = bytearray(base64.b64decode(good_bundle["signature_b64"]))
        sig_bytes[0] ^= 0xFF
        tampered_sig = {**good_bundle, "signature_b64": base64.b64encode(bytes(sig_bytes)).decode("ascii")}
        with pytest.raises(SandboxOpError) as exc:
            call_reseal({"target_attestation": tampered_sig})
        assert (exc.value.code, exc.value.http_status) == ("snapshot_attestation_bad_signature", 422)

        # 4. Tampered signed field (swapped X25519 public key) fails closed.
        tampered_key = {**good_bundle, "x25519_public_b64": other_pub}
        with pytest.raises(SandboxOpError) as exc:
            call_reseal({"target_attestation": tampered_key})
        assert (exc.value.code, exc.value.http_status) == ("snapshot_attestation_bad_signature", 422)

        # 5. Untrusted key_id fails closed.
        unknown_key_bundle = _valid_bundle(
            authority_priv=rogue_priv,
            key_id="rogue-key-99",
            target_hotel="hotel-b",
            binding_sha256=binding,
            x25519_public_b64=target_pub,
            now=now,
        )
        with pytest.raises(SandboxOpError) as exc:
            call_reseal({"target_attestation": unknown_key_bundle})
        assert (exc.value.code, exc.value.http_status) == ("snapshot_attestation_untrusted_key", 422)

        # 6. Wrong private key claiming trusted key_id fails signature verification.
        impostor_bundle = _valid_bundle(
            authority_priv=rogue_priv,
            key_id="auth-1",
            target_hotel="hotel-b",
            binding_sha256=binding,
            x25519_public_b64=target_pub,
            now=now,
        )
        with pytest.raises(SandboxOpError) as exc:
            call_reseal({"target_attestation": impostor_bundle})
        assert (exc.value.code, exc.value.http_status) == ("snapshot_attestation_bad_signature", 422)

        # 7. Expired bundle fails closed.
        expired_bundle = _valid_bundle(
            authority_priv=auth_priv,
            target_hotel="hotel-b",
            binding_sha256=binding,
            x25519_public_b64=target_pub,
            now=now - timedelta(hours=2),
            ttl_seconds=300,
        )
        with pytest.raises(SandboxOpError) as exc:
            call_reseal({"target_attestation": expired_bundle})
        assert (exc.value.code, exc.value.http_status) == ("snapshot_attestation_expired", 422)

        # 8. Future-skewed issued_at fails closed.
        future_bundle = _valid_bundle(
            authority_priv=auth_priv,
            target_hotel="hotel-b",
            binding_sha256=binding,
            x25519_public_b64=target_pub,
            now=now,
            issued_offset_seconds=so.TARGET_ATTESTATION_MAX_CLOCK_SKEW_SECONDS + 120,
            ttl_seconds=300,
        )
        with pytest.raises(SandboxOpError) as exc:
            call_reseal({"target_attestation": future_bundle})
        assert (exc.value.code, exc.value.http_status) == ("snapshot_attestation_not_yet_valid", 422)

        # 9. Wrong target_hotel fails closed.
        wrong_hotel_bundle = _valid_bundle(
            authority_priv=auth_priv,
            target_hotel="hotel-c",
            binding_sha256=binding,
            x25519_public_b64=target_pub,
            now=now,
        )
        with pytest.raises(SandboxOpError) as exc:
            call_reseal({"target_attestation": wrong_hotel_bundle})
        assert (exc.value.code, exc.value.http_status) == ("snapshot_attestation_hotel_mismatch", 422)

        # 10. Wrong target_binding_sha256 fails closed.
        wrong_binding_bundle = _valid_bundle(
            authority_priv=auth_priv,
            target_hotel="hotel-b",
            binding_sha256="9" * 64,
            x25519_public_b64=target_pub,
            now=now,
        )
        with pytest.raises(SandboxOpError) as exc:
            call_reseal({"target_attestation": wrong_binding_bundle})
        assert (exc.value.code, exc.value.http_status) == ("snapshot_attestation_binding_mismatch", 422)

        # 11. Unapproved measurement fails closed.
        unapproved_bundle = _valid_bundle(
            authority_priv=auth_priv,
            target_hotel="hotel-b",
            binding_sha256=binding,
            measurement=UNAPPROVED_MEASUREMENT,
            x25519_public_b64=target_pub,
            now=now,
        )
        with pytest.raises(SandboxOpError) as exc:
            call_reseal({"target_attestation": unapproved_bundle})
        assert (exc.value.code, exc.value.http_status) == ("snapshot_attestation_measurement_unapproved", 422)

        # 12. Invalid X25519 public key (wrong length and all-zero low-order point) fails closed.
        for bad_pub in (
            base64.b64encode(b"short-key").decode("ascii"),
            base64.b64encode(bytes(32)).decode("ascii"),
            "!!!not-base64!!!",
        ):
            bad_key_bundle = _valid_bundle(
                authority_priv=auth_priv,
                target_hotel="hotel-b",
                binding_sha256=binding,
                x25519_public_b64=bad_pub,
                now=now,
            )
            with pytest.raises(SandboxOpError) as exc:
                call_reseal({"target_attestation": bad_key_bundle})
            assert (exc.value.code, exc.value.http_status) == ("snapshot_attestation_invalid", 422)

        # 13. Missing field and extra unexpected field fail closed.
        missing_field = {k: v for k, v in good_bundle.items() if k != "measurement"}
        with pytest.raises(SandboxOpError) as exc:
            call_reseal({"target_attestation": missing_field})
        assert (exc.value.code, exc.value.http_status) == ("snapshot_attestation_invalid", 422)

        extra_field = {**good_bundle, "extra": "unexpected"}
        with pytest.raises(SandboxOpError) as exc:
            call_reseal({"target_attestation": extra_field})
        assert (exc.value.code, exc.value.http_status) == ("snapshot_attestation_invalid", 422)

        # 14. Excessively long TTL and inverted window fail closed.
        too_long_bundle = _valid_bundle(
            authority_priv=auth_priv,
            target_hotel="hotel-b",
            binding_sha256=binding,
            x25519_public_b64=target_pub,
            now=now,
            ttl_seconds=so.TARGET_ATTESTATION_MAX_TTL_SECONDS + 3600,
        )
        with pytest.raises(SandboxOpError) as exc:
            call_reseal({"target_attestation": too_long_bundle})
        assert (exc.value.code, exc.value.http_status) == ("snapshot_attestation_invalid", 422)

        # 15. Missing trust keys or approved measurements when enabled fails closed (503).
        monkeypatch.delenv("ROOM_SNAPSHOT_APPROVED_MEASUREMENTS", raising=False)
        with pytest.raises(SandboxOpError) as exc:
            call_reseal({"target_attestation": good_bundle})
        assert (exc.value.code, exc.value.http_status) == ("snapshot_attestation_unconfigured", 503)
    finally:
        provider.close()


# ---------------------------------------------------------------- pool desktop snapshot capture verification


@pytest.mark.parametrize(
    ("image_tag", "digest", "argv"),
    [
        ("desk-sway:1", SWAY_POOL_DIGEST, SWAY_POOL_ARGV),
        ("desk-x11:1", X11_POOL_DIGEST, X11_POOL_ARGV),
    ],
)
def test_pool_desktop_rooms_pass_snapshot_capture_and_preserve_chromium_profile(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    image_tag: str,
    digest: str,
    argv: list[str],
) -> None:
    """Both pool desktop allowlist images (5807abd7 Sway and 2bbb6194 TigerVNC/X11) start without
    runsc overlay2 tunables, pass sandbox_guest.py's overlay check cleanly, capture /work/.config/chromium
    in work.tar.gz, and restore those dotfiles verbatim on fork.
    """
    docker = install_fake_docker(tmp_path, monkeypatch)
    docker.set(exec_model=True)
    monkeypatch.setenv("CATHEDRAL_SANDBOX_RM_TIMEOUT", "1")
    monkeypatch.setenv("CATHEDRAL_SANDBOX_RECONCILE_SECONDS", "3600")
    monkeypatch.setenv("CATHEDRAL_SANDBOX_LIVENESS_SECONDS", "0")
    monkeypatch.setattr(sandbox_guest, "LIVENESS_PS_TIMEOUT_SECONDS", 30.0)
    monkeypatch.setenv("CATHEDRAL_START_COMMANDS_PATH", str(SHIPPED_START_COMMANDS))
    docker.add_image(image_tag, image_id=digest)
    docker.set_image_config(image_tag, cmd=argv, repo_digest=f"ghcr.io/cathedralai/cathedral-desktop@{digest}")

    provider = DockerGuestProvider()
    try:
        req = CreateSandboxRequest(
            image=ImageSource(image=image_tag),
            resources=RES,
            start_image=True,
            labels={"cathedral_pool": "1"},
        )
        doc = provider.create(req, api_key="k", idempotency=None, body_digest=f"pool-{image_tag}")
        room_id = doc["id"]
        assert doc["start_command"] == argv

        # Populate Chromium profile dotfiles under /work/.config/chromium.
        cookies = b"SQLite format 3\x00POOL_DESKTOP_LOGGED_IN_COOKIE"
        local_state = b'{"os_crypt":{"encrypted_key":"pool-key"}}'
        provider.write_file(room_id, "/work/.config/chromium/Default/Cookies", cookies, None)
        provider.write_file(room_id, "/work/.config/chromium/Local State", local_state, None)

        # Snapshot succeeds cleanly (does NOT hit 422 snapshot_overlay_unsupported).
        op_id = provider.snapshot(room_id, name=f"snap-{image_tag.replace(':', '-')}", ttl_seconds=3600)
        snap_res = provider.get_operation(op_id)["result"]
        snap_id = snap_res["snapshot_id"]

        # Fork restores /work/.config/chromium verbatim.
        fork_doc = provider.create(
            CreateSandboxRequest(snapshot_id=snap_id, resources=RES),
            api_key="k",
            idempotency=None,
            body_digest=f"fork-{image_tag}",
        )
        fork_id = fork_doc["id"]
        got_cookies, _ = provider.read_file(fork_id, FileGet(path="/work/.config/chromium/Default/Cookies"))
        got_state, _ = provider.read_file(fork_id, FileGet(path="/work/.config/chromium/Local State"))
        assert got_cookies == cookies
        assert got_state == local_state
    finally:
        provider.close()


def test_chromium_absolute_singleton_symlink_flagged_on_fork(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Documented pool-desktop caveat: if Chromium is still running at snapshot time and leaves an
    absolute SingletonSocket symlink under /work/.config/chromium pointing to /tmp/..., snapshot capture
    archives it, and fork fails closed with 400 unsafe_tar via _check_member.
    """
    docker = install_fake_docker(tmp_path, monkeypatch)
    docker.add_image("alpine:3.20")
    provider = DockerGuestProvider()
    try:
        room_id = provider.create(
            CreateSandboxRequest(image=ImageSource(image="alpine:3.20"), resources=RES),
            api_key="k",
            idempotency=None,
            body_digest="sym-caveat",
        )["id"]
        provider.write_file(room_id, "/work/.config/chromium/Local State", b"{}", None)
        # Simulate Chromium's running-profile SingletonSocket symlink targeting /tmp/...
        work_dir = provider._inner._sandboxes[room_id].root / "work"  # noqa: SLF001
        os.symlink("/tmp/.org.chromium.Chromium.abc123/SingletonSocket", work_dir / ".config" / "chromium" / "SingletonSocket")

        snap_id = provider.get_operation(provider.snapshot(room_id))["result"]["snapshot_id"]
        with pytest.raises(SandboxOpError) as exc:
            provider.create(
                CreateSandboxRequest(snapshot_id=snap_id, resources=RES),
                api_key="k",
                idempotency=None,
                body_digest="sym-caveat-fork",
            )
        assert (exc.value.code, exc.value.http_status) == ("unsafe_tar", 400)
    finally:
        provider.close()


def test_non_ascii_and_malformed_target_measurement_returns_400_not_type_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Non-ASCII or malformed target_measurement raises 400 invalid_reseal_request (never TypeError / 500),
    and direct verify_target_attestation calls with non-ASCII expected fields raise 422 cleanly.
    """
    auth_priv, auth_pub_hex, _ = _ed25519_pair()
    _configure_attested_reseal_env(
        monkeypatch,
        trust_keys={"auth-1": auth_pub_hex},
        approved_measurements=[APPROVED_MEASUREMENT],
        enabled=True,
    )
    provider, _, sid = _setup_offloaded_source(tmp_path, monkeypatch, hotel_id="hotel-a")
    try:
        _, target_pub = ss.generate_x25519_keypair()
        binding = "a" * 64
        bundle = _valid_bundle(
            authority_priv=auth_priv,
            target_hotel="hotel-b",
            binding_sha256=binding,
            x25519_public_b64=target_pub,
        )

        for bad_meas in ("caf\u00e9", "\u00e9" * 96, "not-valid-hex", "A1" * 48, 123, False):
            with pytest.raises(SandboxOpError) as exc:
                provider.reseal_snapshot(
                    sid,
                    {
                        "target_hotel": "hotel-b",
                        "target_binding_sha256": binding,
                        "target_measurement": bad_meas,
                        "target_attestation": bundle,
                    },
                )
            assert (exc.value.code, exc.value.http_status) == ("invalid_reseal_request", 400)

        # Direct verify_target_attestation calls with non-ASCII expected values fail closed with 422, not TypeError.
        with pytest.raises(so.SnapshotOffloadError) as exc_m:
            so.verify_target_attestation(
                bundle,
                expected_target_hotel="hotel-b",
                expected_binding_sha256=binding,
                expected_measurement="caf\u00e9",
            )
        assert (exc_m.value.code, exc_m.value.http_status) == ("snapshot_attestation_measurement_mismatch", 422)

        with pytest.raises(so.SnapshotOffloadError) as exc_b:
            so.verify_target_attestation(
                bundle,
                expected_target_hotel="hotel-b",
                expected_binding_sha256="caf\u00e9",
            )
        assert (exc_b.value.code, exc_b.value.http_status) == ("snapshot_attestation_binding_mismatch", 422)
    finally:
        provider.close()
