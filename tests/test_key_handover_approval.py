"""Key-handover approval check. Every key here is a throwaway made in the test."""

from __future__ import annotations

import importlib.util
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("handover_approval", ROOT / "room-kit" / "handover_approval.py")
ha = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ha)

NOW = datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)
MEASURE = "ab" * 48
CHIP = "cd" * 64
HOTEL = "fra-1"


def _raw_public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _doc(**over) -> dict:
    doc = {
        "schema": ha.SCHEMA,
        "release": 5,
        "hotel": HOTEL,
        "chip": CHIP,
        "measurements": [MEASURE, "ef" * 48],
        "valid_from": "2026-12-10T10:00:00Z",
        "valid_until": "2026-12-11T10:00:00Z",
    }
    doc.update(over)
    return doc


def _sign(doc: dict, key: Ed25519PrivateKey) -> tuple[bytes, bytes]:
    data = ha.canonical(doc)
    return data, key.sign(data)


def _check(data, sig, key, *, measurement=MEASURE, hotel=HOTEL, chip=CHIP, now=NOW, watermark=5):
    return ha.check_approval(data, sig, _raw_public(key), measurement, hotel, chip, now, watermark)


@pytest.fixture
def key():
    return Ed25519PrivateKey.generate()


def test_happy_path(key):
    data, sig = _sign(_doc(), key)
    assert _check(data, sig, key) == "ok"


def test_approval_invalid_bad_signature(key):
    data, sig = _sign(_doc(), key)
    assert _check(data, sig[:-1] + bytes([sig[-1] ^ 1]), key) == "approval_invalid"


def test_approval_invalid_tampered_and_malformed(key):
    data, sig = _sign(_doc(), key)
    assert _check(data.replace(b'"fra-1"', b'"fra-2"'), sig, key) == "approval_invalid"
    assert _check(b"not json", sig, key) == "approval_invalid"
    bad, bad_sig = _sign(_doc(schema="other/v1"), key)
    assert _check(bad, bad_sig, key) == "approval_invalid"
    extra, extra_sig = _sign({**_doc(), "extra": 1}, key)
    assert _check(extra, extra_sig, key) == "approval_invalid"


def test_hotel_mismatch(key):
    data, sig = _sign(_doc(), key)
    assert _check(data, sig, key, hotel="chi-1") == "hotel_mismatch"


def test_measurement_unapproved(key):
    data, sig = _sign(_doc(), key)
    assert _check(data, sig, key, measurement="11" * 48) == "measurement_unapproved"


def test_chip_mismatch(key):
    data, sig = _sign(_doc(), key)
    assert _check(data, sig, key, chip="22" * 64) == "chip_mismatch"


def test_window_invalid_outside(key):
    data, sig = _sign(_doc(), key)
    assert _check(data, sig, key, now=NOW - timedelta(hours=3)) == "window_invalid"
    assert _check(data, sig, key, now=NOW + timedelta(days=1)) == "window_invalid"


def test_window_invalid_longer_than_48h(key):
    data, sig = _sign(_doc(valid_until="2026-12-12T10:00:01Z"), key)
    assert _check(data, sig, key) == "window_invalid"
    data, sig = _sign(_doc(valid_until="2026-12-12T10:00:00Z"), key)
    assert _check(data, sig, key) == "ok"


def test_release_stale(key):
    data, sig = _sign(_doc(release=4), key)
    assert _check(data, sig, key, watermark=5) == "release_stale"


def test_signature_from_other_key_refused(key):
    other = Ed25519PrivateKey.generate()  # stands in for the hotel-list key
    data, sig = _sign(_doc(), other)
    assert _check(data, sig, key) == "approval_invalid"
