"""Tests for the VM bundles signer and verifier."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from cathedral.sealed_hotels import (
    KeyPin,
    SealedHotelsError,
    canonical_json,
    canonical_signed_bytes,
    format_time,
    parse_time,
    verify_envelope as verify_hotels_envelope,
)
from cathedral.vm_bundles import (
    VMBundlesError,
    build_unsigned,
    sign_envelope,
    verify_envelope,
)

NOW = datetime(2027, 1, 15, 8, 0, 0, tzinfo=UTC)
A = hashlib.sha256(b"bundle a").hexdigest()
B = hashlib.sha256(b"bundle b").hexdigest()
C = hashlib.sha256(b"bundle c").hexdigest()


class _Signer:
    def __init__(self, key_id="vm-bundles-test-1"):
        self._key = Ed25519PrivateKey.generate()
        self._key_id = key_id

    @property
    def key_id(self):
        return self._key_id

    def public_key_raw(self):
        return self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def sign(self, message):
        return self._key.sign(message)


def _pins(signer: _Signer) -> dict[str, KeyPin]:
    return {
        signer.key_id: KeyPin(
            signer.key_id,
            signer.public_key_raw(),
            datetime(2026, 1, 1, tzinfo=UTC),
            datetime(2030, 1, 1, tzinfo=UTC),
        )
    }


def _hand_build(signer: _Signer, document: dict) -> bytes:
    # Times may be given as datetimes; the signed form is the canonical string.
    document = {k: format_time(v) if isinstance(v, datetime) else v for k, v in document.items()}
    document["signature"] = {
        "algorithm": "ed25519",
        "value_base64": __import__("base64").b64encode(
            signer.sign(canonical_signed_bytes(document))
        ).decode("ascii"),
    }
    return canonical_json(document)


def _load_script():
    path = Path(__file__).resolve().parents[1] / "scripts" / "cathedral_vm_bundles_publish.py"
    spec = importlib.util.spec_from_file_location("cathedral_vm_bundles_publish", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_good_round_trip():
    signer = _Signer()
    unsigned = build_unsigned(
        key_id="vm-bundles-test-1",
        release=1,
        generated_at=NOW - timedelta(hours=1),
        valid_from=NOW - timedelta(hours=1),
        valid_until=NOW + timedelta(hours=24),
        bundles=[B, A],
    )
    envelope = sign_envelope(unsigned, signer)
    result = verify_envelope(envelope, _pins(signer), now=NOW)
    assert result.bundles == tuple(sorted([A, B]))
    assert result.release == 1
    assert result.digest == "sha256:" + hashlib.sha256(envelope).hexdigest()


def test_expired():
    signer = _Signer()
    unsigned = build_unsigned(
        key_id="vm-bundles-test-1",
        release=1,
        generated_at=NOW - timedelta(hours=1),
        valid_from=NOW - timedelta(hours=1),
        valid_until=NOW,
        bundles=[A],
    )
    envelope = sign_envelope(unsigned, signer)
    with pytest.raises(VMBundlesError, match="expired"):
        verify_envelope(envelope, _pins(signer), now=NOW)


def test_not_yet_valid():
    signer = _Signer()
    unsigned = build_unsigned(
        key_id="vm-bundles-test-1",
        release=1,
        generated_at=NOW - timedelta(hours=1),
        valid_from=NOW + timedelta(hours=1),
        valid_until=NOW + timedelta(hours=24),
        bundles=[A],
    )
    envelope = sign_envelope(unsigned, signer)
    with pytest.raises(VMBundlesError, match="not yet valid"):
        verify_envelope(envelope, _pins(signer), now=NOW)


def test_bad_signature():
    signer = _Signer()
    unsigned = build_unsigned(
        key_id="vm-bundles-test-1",
        release=1,
        generated_at=NOW - timedelta(hours=1),
        valid_from=NOW - timedelta(hours=1),
        valid_until=NOW + timedelta(hours=24),
        bundles=[A],
    )
    envelope = sign_envelope(unsigned, signer)
    bad = envelope.replace(A.encode("ascii"), C.encode("ascii"))
    assert bad != envelope
    with pytest.raises(VMBundlesError, match="signature"):
        verify_envelope(bad, _pins(signer), now=NOW)


def test_key_not_pinned():
    signer = _Signer()
    unsigned = build_unsigned(
        key_id="vm-bundles-test-1",
        release=1,
        generated_at=NOW - timedelta(hours=1),
        valid_from=NOW - timedelta(hours=1),
        valid_until=NOW + timedelta(hours=24),
        bundles=[A],
    )
    envelope = sign_envelope(unsigned, signer)
    with pytest.raises(VMBundlesError, match="not pinned"):
        verify_envelope(envelope, {}, now=NOW)


def test_empty_list():
    signer = _Signer()
    with pytest.raises(VMBundlesError):
        build_unsigned(
            key_id="vm-bundles-test-1",
            release=1,
            generated_at=NOW - timedelta(hours=1),
            valid_from=NOW - timedelta(hours=1),
            valid_until=NOW + timedelta(hours=24),
            bundles=[],
        )
    doc = {
        "schema": "cathedral_vm_bundles_v1",
        "release": 1,
        "generated_at": NOW - timedelta(hours=1),
        "valid_from": NOW - timedelta(hours=1),
        "valid_until": NOW + timedelta(hours=24),
        "key_id": signer.key_id,
        "bundles": [],
    }
    envelope = _hand_build(signer, doc)
    with pytest.raises(VMBundlesError):
        verify_envelope(envelope, _pins(signer), now=NOW)


def test_unsorted_and_duplicate():
    signer = _Signer()
    base = {
        "schema": "cathedral_vm_bundles_v1",
        "release": 1,
        "generated_at": NOW - timedelta(hours=1),
        "valid_from": NOW - timedelta(hours=1),
        "valid_until": NOW + timedelta(hours=24),
        "key_id": signer.key_id,
    }
    unsorted = dict(base, bundles=[B, A])
    envelope = _hand_build(signer, unsorted)
    with pytest.raises(VMBundlesError):
        verify_envelope(envelope, _pins(signer), now=NOW)

    duplicate = dict(base, bundles=[A, A])
    envelope = _hand_build(signer, duplicate)
    with pytest.raises(VMBundlesError):
        verify_envelope(envelope, _pins(signer), now=NOW)

    with pytest.raises(VMBundlesError):
        build_unsigned(
            key_id="vm-bundles-test-1",
            release=1,
            generated_at=NOW - timedelta(hours=1),
            valid_from=NOW - timedelta(hours=1),
            valid_until=NOW + timedelta(hours=24),
            bundles=[A, A],
        )
    with pytest.raises(VMBundlesError):
        build_unsigned(
            key_id="vm-bundles-test-1",
            release=1,
            generated_at=NOW - timedelta(hours=1),
            valid_from=NOW - timedelta(hours=1),
            valid_until=NOW + timedelta(hours=24),
            bundles=["not-a-hex"],
        )


def test_hotels_schema_and_extra_field_and_trailing_newline():
    signer = _Signer()
    base = {
        "schema": "cathedral_sealed_hotels_v1",
        "release": 1,
        "generated_at": NOW - timedelta(hours=1),
        "valid_from": NOW - timedelta(hours=1),
        "valid_until": NOW + timedelta(hours=24),
        "key_id": signer.key_id,
        "bundles": [A],
    }
    envelope = _hand_build(signer, base)
    with pytest.raises(VMBundlesError, match="schema"):
        verify_envelope(envelope, _pins(signer), now=NOW)

    extra = dict(base, schema="cathedral_vm_bundles_v1", hotels=[])
    envelope = _hand_build(signer, extra)
    with pytest.raises(VMBundlesError, match="fields wrong"):
        verify_envelope(envelope, _pins(signer), now=NOW)

    good = dict(base, schema="cathedral_vm_bundles_v1")
    envelope = _hand_build(signer, good) + b"\n"
    with pytest.raises(VMBundlesError, match="canonical"):
        verify_envelope(envelope, _pins(signer), now=NOW)


def test_lifetime_over_14_days():
    with pytest.raises(VMBundlesError):
        build_unsigned(
            key_id="vm-bundles-test-1",
            release=1,
            generated_at=NOW - timedelta(hours=1),
            valid_from=NOW - timedelta(hours=1),
            valid_until=NOW + timedelta(days=14, hours=1),
            bundles=[A],
        )


def test_hotels_verifier_refuses_vm_bundles():
    signer = _Signer()
    unsigned = build_unsigned(
        key_id="vm-bundles-test-1",
        release=1,
        generated_at=NOW - timedelta(hours=1),
        valid_from=NOW - timedelta(hours=1),
        valid_until=NOW + timedelta(hours=24),
        bundles=[A],
    )
    envelope = sign_envelope(unsigned, signer)
    with pytest.raises(SealedHotelsError):
        verify_hotels_envelope(envelope, _pins(signer), now=NOW)


def _write_pin_file(tmp_path, signer):
    pin_file = tmp_path / "pins.json"
    pin_file.write_text(
        json.dumps(
            {
                "schema": "cathedral_sealed_hotels_pins_v1",
                "keys": {
                    signer.key_id: {
                        "algorithm": "ed25519",
                        "public_key_hex": signer.public_key_raw().hex(),
                        "not_before": "2026-01-01T00:00:00Z",
                        "not_after": "2030-01-01T00:00:00Z",
                    }
                },
            }
        )
    )
    return pin_file


def test_script_dry_run(tmp_path, capsys):
    script = _load_script()
    signer = _Signer()
    pin_file = _write_pin_file(tmp_path, signer)
    args = [
        "--dry-run",
        "--bundle", A,
        "--release", "1",
        "--generated-at", "2027-01-15T07:00:00Z",
        "--pins", str(pin_file),
        "--key-id", "vm-bundles-test-1",
        "--signer-config", str(tmp_path / "does-not-exist.json"),
    ]
    assert script.main(args) == 0
    out1 = json.loads(capsys.readouterr().out)
    assert out1["signed"] is False
    unsigned = build_unsigned(
        release=1,
        generated_at=datetime(2027, 1, 15, 7, 0, 0, tzinfo=UTC),
        valid_from=datetime(2027, 1, 15, 7, 0, 0, tzinfo=UTC),
        valid_until=datetime(2027, 1, 15, 7, 0, 0, tzinfo=UTC) + timedelta(hours=336),
        key_id="vm-bundles-test-1",
        bundles=[A],
    )
    expected = canonical_signed_bytes(unsigned)
    assert out1["bytes_to_sign"] == expected.decode("ascii")
    assert out1["bytes_to_sign_sha256"] == hashlib.sha256(expected).hexdigest()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["pins.json"]

    assert script.main(args) == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out1 == out2


def test_script_dry_run_refuses_out(tmp_path):
    script = _load_script()
    signer = _Signer()
    pin_file = _write_pin_file(tmp_path, signer)
    with pytest.raises(SystemExit):
        script.main(
            [
                "--dry-run",
                "--bundle", A,
                "--release", "1",
                "--generated-at", "2027-01-15T07:00:00Z",
                "--pins", str(pin_file),
                "--key-id", "vm-bundles-test-1",
                "--out", str(tmp_path / "out.json"),
            ]
        )


def test_script_signing_run(tmp_path, capsys, monkeypatch):
    script = _load_script()
    signer = _Signer()
    pin_file = _write_pin_file(tmp_path, signer)
    purposes = []

    def _signer_from_config(path, purpose):
        purposes.append(purpose)
        return signer

    monkeypatch.setattr(script, "signer_from_config", _signer_from_config)
    out_path = tmp_path / "vm-bundles-1.json"
    args = [
        "--bundle", A,
        "--release", "1",
        "--generated-at", "2027-01-15T07:00:00Z",
        "--pins", str(pin_file),
        "--signer-config", "x.json",
        "--out", str(out_path),
    ]
    assert script.main(args) == 0
    # The hotel list's signer entry, and only it (one key for both signed files).
    assert purposes == ["sealed_hotels"]
    out = json.loads(capsys.readouterr().out)
    envelope = out_path.read_bytes()
    result = verify_envelope(envelope, _pins(signer), now=datetime(2027, 1, 15, 8, 0, 0, tzinfo=UTC))
    assert result.bundles == (A,)

    unsigned = build_unsigned(
        release=1,
        generated_at=datetime(2027, 1, 15, 7, 0, 0, tzinfo=UTC),
        valid_from=datetime(2027, 1, 15, 7, 0, 0, tzinfo=UTC),
        valid_until=datetime(2027, 1, 15, 7, 0, 0, tzinfo=UTC) + timedelta(hours=336),
        key_id="vm-bundles-test-1",
        bundles=[A],
    )
    expected_sha = hashlib.sha256(canonical_signed_bytes(unsigned)).hexdigest()
    assert out["bytes_to_sign_sha256"] == expected_sha

    with pytest.raises(SystemExit):
        script.main(args)


def test_script_has_no_purpose_flag(tmp_path, monkeypatch):
    script = _load_script()
    signer = _Signer()
    pin_file = _write_pin_file(tmp_path, signer)
    monkeypatch.setattr(script, "signer_from_config", lambda path, purpose: signer)
    with pytest.raises(SystemExit):
        script.main(
            [
                "--bundle", A,
                "--release", "1",
                "--generated-at", "2027-01-15T07:00:00Z",
                "--pins", str(pin_file),
                "--signer-config", "x.json",
                "--purpose", "vm_bundles",
                "--out", str(tmp_path / "out.json"),
            ]
        )
    assert not (tmp_path / "out.json").exists()


def test_fixture():
    fixture_path = Path(__file__).parent / "fixtures" / "vm_bundles_v1.json"
    data = json.loads(fixture_path.read_text())
    pin = KeyPin(
        data["key_id"],
        bytes.fromhex(data["public_key_hex"]),
        parse_time(data["not_before"], "not_before"),
        parse_time(data["not_after"], "not_after"),
    )
    pins = {data["key_id"]: pin}
    envelope = data["envelope"].encode("ascii")
    result = verify_envelope(envelope, pins, now=parse_time(data["now"], "now"))
    assert result.bundles == tuple(data["bundles"])
    assert result.release == data["release"]
    doc = json.loads(data["envelope"])
    assert hashlib.sha256(canonical_signed_bytes(doc)).hexdigest() == data["signed_bytes_sha256"]
