"""Wave 3A: verify_receipts.py with list v2, always-on VMPL 0, --check-ark-crl, and the offline audit bundle.

Synthetic AMD chain from snp_floor_support (Genoa CPUID). All keys are generated in-test.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import snp_floor_support as s
from cathedral import sealed_hotels_v2 as v2

ROOT = Path(__file__).resolve().parents[1]
BUNDLE = ROOT / "room-kit" / "verify_audit_bundle.py"
HOTEL = "ab968-hotel"
OLD = Ed25519PrivateKey.generate()
NEW = Ed25519PrivateKey.generate()
CAPS = {"sealed_exec": True, "sealed_secrets": True, "guest_tls": False, "sealed_stream": False}
# FLOOR_TCB in the synthetic report is bl=12 tee=0 snp=30 ucode=88.
GENOA_OK = {"bl": 12, "tee": 0, "snp": 30, "ucode": 88}


class _Signer:
    def __init__(self, key_id, key):
        self.key_id, self.key = key_id, key

    def public_key_raw(self):
        return self.key.public_key().public_bytes_raw()

    def sign(self, message):
        return self.key.sign(message)


def _t(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def _pins(folder: Path, *ids: str) -> Path:
    keys = {}
    for key_id, key in (("sealed-hotels-local-1", OLD), ("sealed-hotels-kms-2", NEW)):
        if key_id in ids:
            keys[key_id] = {"algorithm": "ed25519", "public_key_hex": key.public_key().public_bytes_raw().hex(),
                            "not_before": "2026-01-01T00:00:00Z", "not_after": "2099-01-01T00:00:00Z"}
    path = folder / "pins.json"
    path.write_text(json.dumps({"schema": "cathedral_sealed_hotels_pins_v1", "keys": keys}))
    return path


def _v2_list(folder: Path, *, floor=None, generation="genoa", caps=None, release=9, age=timedelta(minutes=2),
             signers=("sealed-hotels-kms-2", "sealed-hotels-local-1"), name="approved-list.json") -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    generated = datetime.now(UTC).replace(microsecond=0) - age
    min_tcb = {generation: floor or (GENOA_OK if generation != "turin" else
                                     {"fmc": 0, "bl": 0, "tee": 0, "snp": 0, "ucode": 0})}
    chip = s.CHIP_ID if generation != "turin" else s.CHIP_ID[:16] + "0" * 112
    doc = v2.build_unsigned_v2(
        release=release, generated_at=generated, valid_from=generated, valid_until=generated + timedelta(hours=24),
        min_tcb=min_tcb,
        hotels={HOTEL: {"chip_id": chip, "generation": generation, "measurements": [s.MEASUREMENT],
                        "capabilities": caps or CAPS}})
    keys = {"sealed-hotels-local-1": OLD, "sealed-hotels-kms-2": NEW}
    path = folder / name
    path.write_bytes(v2.sign_envelope_v2(doc, [_Signer(k, keys[k]) for k in signers]))
    return path


def _list_args(listed: Path, pins: Path, *extra: str) -> list[str]:
    return ["--approved-list", str(listed), "--approved-list-schema", "v2", "--approved-list-pins", str(pins),
            "--hotel", HOTEL, *extra]


# ------------------------------------------------ verify_receipts.py with v2


def test_v2_list_dual_key_passes_with_either_pin(tmp_path: Path) -> None:
    att = s.attestation(tmp_path / "cache")
    listed = _v2_list(tmp_path)
    for ids in (("sealed-hotels-local-1",), ("sealed-hotels-kms-2",)):
        code, out, err = s.run(tmp_path, att, *_list_args(listed, _pins(tmp_path, *ids), "--require-capability",
                                                          "sealed_exec"))
        assert code == 0, (out, err)
        got = out["approved_list"]
        assert got["schema"] == "v2" and got["generation"] == "genoa" and got["key_ids"] == list(ids)
        assert got["required_capabilities"] == ["sealed_exec"]


@pytest.mark.parametrize("case, reason", [
    ("old tcb", "below the signed genoa floor"),
    ("missing capability", "not signed for capability guest_tls"),
    ("wrong generation", "listed as milan"),
    ("expired", "expired"),
    ("schema flag", "not --approved-list-schema v1"),
])
def test_v2_list_refusals(tmp_path: Path, case: str, reason: str) -> None:
    att = s.attestation(tmp_path / "cache")
    pins = _pins(tmp_path, "sealed-hotels-kms-2")
    extra: list[str] = []
    if case == "old tcb":
        listed = _v2_list(tmp_path, floor={**GENOA_OK, "snp": 31})
    elif case == "missing capability":
        listed, extra = _v2_list(tmp_path), ["--require-capability", "guest_tls"]
    elif case == "wrong generation":
        listed = _v2_list(tmp_path, generation="milan")
    elif case == "expired":
        listed = _v2_list(tmp_path, age=timedelta(hours=25))
    else:
        listed = _v2_list(tmp_path)
    args = _list_args(listed, pins, *extra)
    if case == "schema flag":
        args[args.index("v2")] = "v1"
    code, out, err = s.run(tmp_path, att, *args)
    assert code == 1 and reason in out["reason"], (out, err)


def test_v2_replayed_release_is_refused(tmp_path: Path) -> None:
    att = s.attestation(tmp_path / "cache")
    listed = _v2_list(tmp_path, release=4)
    code, out, _ = s.run(tmp_path, att, *_list_args(listed, _pins(tmp_path, "sealed-hotels-kms-2"),
                                                     "--previous-release", "5", "--previous-digest",
                                                     "sha256:" + "0" * 64))
    assert code == 1 and "rollback refused" in out["reason"]


@pytest.mark.parametrize("knobs, reason", [
    ({"vmpl": 1}, "VMPL 1, not VMPL 0"),
    ({"vmpl": 3}, "VMPL 3, not VMPL 0"),
    ({"policy": 0x30000 | (1 << 18)}, "migration agent"),
])
def test_vmpl_and_migration_agent_are_refused_without_any_flag(tmp_path: Path, knobs: dict, reason: str) -> None:
    att = s.attestation(tmp_path / "cache", **knobs)
    code, out, err = s.run(tmp_path, att)
    assert code == 1 and reason in out["reason"], (out, err)


def test_fresh_report_vmpl_is_refused_without_strict_flag(tmp_path: Path) -> None:
    code, out, err = s.run_fresh(tmp_path, vmpl=2)
    assert code == 1 and "VMPL 2" in out["reason"], (out, err)


# --------------------------------------------------------------- ARK CRL


def _crl(path: Path, *, revoke_ask: bool = False, at: datetime | None = None) -> Path:
    ark, ask, _ = s.roots()
    at = at or datetime.now(UTC)
    builder = (x509.CertificateRevocationListBuilder().issuer_name(ark.subject)
               .last_update(at - timedelta(days=1)).next_update(at + timedelta(days=6)))
    if revoke_ask:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(ask.serial_number).revocation_date(at - timedelta(hours=1))
            .build())
    crl = builder.sign(s.ARK_KEY[0], hashes.SHA384(),
                       rsa_padding=padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48))
    path.write_bytes(crl.public_bytes(serialization.Encoding.DER))
    return path


def test_check_ark_crl_offline_passes_and_a_revoked_ask_fails(tmp_path: Path) -> None:
    att = s.attestation(tmp_path / "cache")
    code, out, err = s.run(tmp_path, att, "--check-ark-crl", "--ark-crl", str(_crl(tmp_path / "ok.crl")))
    assert code == 0 and out["attestation"]["amd"]["certificate_status"]["ask_revocation"] == "not revoked", (out, err)
    code, out, _ = s.run(tmp_path, att, "--check-ark-crl", "--ark-crl", str(_crl(tmp_path / "bad.crl", revoke_ask=True)))
    assert code == 1 and "revoked" in out["reason"]


def test_ark_crl_needs_check_flag(tmp_path: Path) -> None:
    att = s.attestation(tmp_path / "cache")
    code, _, err = s.run(tmp_path, att, "--ark-crl", str(_crl(tmp_path / "ok.crl")))
    assert code == 2 and "--ark-crl only goes with --check-ark-crl" in err


# ------------------------------------------------------ offline bundle


def _bundle(tmp_path: Path, *, list_kwargs=None, crl: str | None = None, knobs=None, pins=("sealed-hotels-kms-2",),
            certs: bool = True) -> Path:
    cache = tmp_path / "cache"
    att = s.attestation(cache, **(knobs or {}))
    folder = tmp_path / "bundle"
    folder.mkdir()
    _v2_list(folder, **(list_kwargs or {}))
    _pins(folder, *pins)
    (folder / "attestation.json").write_text(json.dumps(att))
    report = base64.b64decode(att["report_b64"])
    chain = x509.load_pem_x509_certificates((cache / "Genoa-cert_chain.pem").read_bytes())
    vcek = (cache / f"vcek-{report[0x1A0:0x1A8].hex()}-{report[0x180:0x188].hex()}.der").read_bytes()
    der = serialization.Encoding.DER
    if certs:
        (folder / "certs.json").write_text(json.dumps({
            "vcek": base64.b64encode(vcek).decode(), "ask": base64.b64encode(chain[0].public_bytes(der)).decode(),
            "ark": base64.b64encode(chain[1].public_bytes(der)).decode()}))
    at = datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=1)
    if crl == "ok":
        _crl(folder / "ark.crl", at=at)
    elif crl == "revoked":
        _crl(folder / "ark.crl", at=at, revoke_ask=True)
    elif crl == "stale":
        _crl(folder / "ark.crl", at=at - timedelta(days=30))
    (folder / "manifest.json").write_text(json.dumps({
        "schema": "cathedral_audit_bundle_v1", "hotel": HOTEL, "at": _t(at), "list_schema": "v2",
        "ark_sha256": [s.ark_pin()]}))
    return folder


def _verify(folder: Path, *extra: str) -> tuple[int, dict | None, str]:
    proc = subprocess.run([sys.executable, "-I", str(BUNDLE), "verify-bundle", *extra, str(folder)],
                          capture_output=True, text=True, check=False)
    return proc.returncode, (json.loads(proc.stdout) if proc.stdout.strip() else None), proc.stderr


def test_offline_bundle_passes_with_crl(tmp_path: Path) -> None:
    folder = _bundle(tmp_path, crl="ok")
    code, out, err = _verify(folder, "--offline", "--require-capability", "sealed_secrets")
    assert code == 0, (out, err)
    assert out["network"] == "none (offline)" and out["approved_list"]["schema"] == "v2"
    assert out["attestation"]["amd"]["certificate_status"]["ask_revocation"] == "not revoked"


@pytest.mark.parametrize("kwargs, reason", [
    ({"crl": "revoked"}, "revoked"),
    ({"crl": "stale"}, "not current"),
    ({"knobs": {"vmpl": 1}}, "VMPL 1"),
    ({"knobs": {"policy": 0x30000 | (1 << 18)}}, "migration agent"),
    ({"list_kwargs": {"floor": {**GENOA_OK, "ucode": 89}}}, "below the signed genoa floor"),
    ({"pins": ("sealed-hotels-local-1",), "list_kwargs": {"signers": ("sealed-hotels-kms-2",)}}, "no signature"),
    ({"certs": False}, "never fetches"),
])
def test_offline_bundle_refusals(tmp_path: Path, kwargs: dict, reason: str) -> None:
    if kwargs.get("certs") is False:
        folder = _bundle(tmp_path, certs=False)
    else:
        folder = _bundle(tmp_path, **kwargs)
    code, out, err = _verify(folder, "--offline")
    assert code == 1 and reason in out["reason"], (out, err)


def test_bundle_requires_offline_flag_and_refuse_v1_works(tmp_path: Path) -> None:
    folder = _bundle(tmp_path)
    code, _, err = _verify(folder)
    assert code == 2 and "--offline" in err
    code, out, err = _verify(folder, "--offline", "--refuse-v1")
    assert code == 0, (out, err)  # the bundle list is v2
