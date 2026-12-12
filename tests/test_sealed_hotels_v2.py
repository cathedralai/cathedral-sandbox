"""cathedral_sealed_hotels_v2 (Wave 3A): 59-byte signing input, dual-key rotation, floors, capabilities.

Both verifiers (cathedral/sealed_hotels_v2.py and the standalone
room-kit/verify_sealed_hotels.py) must agree on every case. All keys are
generated in-test.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cathedral import sealed_hotels_v2 as v2
from cathedral.sealed_hotels import (
    KeyPin,
    SealedHotelsError,
    canonical_json,
    check_successor,
    parse_pins,
)
from cathedral.signer import MAX_MESSAGE_BYTES, AwsKmsSigner

ROOT = Path(__file__).resolve().parents[1]
STANDALONE = ROOT / "room-kit" / "verify_sealed_hotels.py"
NOW = datetime(2027, 1, 10, 12, 0, 0, tzinfo=UTC)
ARN = "arn:aws:kms:us-east-1:000000000000:key/00000000-0000-0000-0000-000000000000"
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


standalone = _load(STANDALONE, "verify_sealed_hotels_standalone_v2")


def _raw(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class KeySigner:
    def __init__(self, key_id: str, key: Ed25519PrivateKey) -> None:
        self.key_id = key_id
        self.key = key
        self.messages: list[bytes] = []

    def public_key_raw(self) -> bytes:
        return _raw(self.key)

    def sign(self, message: bytes) -> bytes:
        self.messages.append(message)
        return self.key.sign(message)


class FakeKms:
    def __init__(self, key: Ed25519PrivateKey) -> None:
        self.key = key
        self.messages: list[bytes] = []

    def get_public_key(self, **_kwargs):
        return {"KeySpec": "ECC_NIST_EDWARDS25519", "KeyUsage": "SIGN_VERIFY", "PublicKey": SPKI_PREFIX + _raw(self.key)}

    def sign(self, **kwargs):
        assert kwargs["MessageType"] == "RAW"
        self.messages.append(kwargs["Message"])
        return {"Signature": self.key.sign(kwargs["Message"])}


OLD_KEY = Ed25519PrivateKey.generate()
NEW_KEY = Ed25519PrivateKey.generate()
OLD = KeySigner("sealed-hotels-local-1", OLD_KEY)
NEW_ID = "sealed-hotels-kms-2"


def _pins(*, old=("2026-11-17T15:59:33Z", "2027-02-15T00:00:00Z"), new=("2027-01-01T00:00:00Z", "2027-12-31T00:00:00Z"),
          only: tuple[str, ...] | None = None) -> bytes:
    keys = {}
    if only is None or OLD.key_id in only:
        keys[OLD.key_id] = {"algorithm": "ed25519", "public_key_hex": _raw(OLD_KEY).hex(),
                            "not_before": old[0], "not_after": old[1]}
    if only is None or NEW_ID in only:
        keys[NEW_ID] = {"algorithm": "ed25519", "public_key_hex": _raw(NEW_KEY).hex(),
                        "not_before": new[0], "not_after": new[1]}
    return json.dumps({"schema": "cathedral_sealed_hotels_pins_v1", "keys": keys}).encode()


def _verify_both(data: bytes, pins_bytes: bytes, *, now: datetime = NOW, accept_v1: bool = True):
    py = v2.verify_any(data, parse_pins(pins_bytes), now=now, accept_v1=accept_v1)
    sa = standalone.verify(data, standalone.load_pins(json.loads(pins_bytes)), now, None, accept_v1=accept_v1)
    assert py.release == sa["release"] and py.digest == sa["digest"]
    assert list(getattr(py, "key_ids", (py.key_id,))) == sa["key_ids"]
    return py, sa


def _both_refuse(data: bytes, pins_bytes: bytes, match: str, *, now: datetime = NOW, accept_v1: bool = True) -> None:
    with pytest.raises(SealedHotelsError, match=match):
        v2.verify_any(data, parse_pins(pins_bytes), now=now, accept_v1=accept_v1)
    with pytest.raises(standalone.Refused, match=match):
        standalone.verify(data, standalone.load_pins(json.loads(pins_bytes)), now, None, accept_v1=accept_v1)


GENOA_CHIP = "ab" * 64
TURIN_CHIP = "cd" * 8 + "00" * 56
FLOORS = {
    "genoa": {"bl": 9, "tee": 0, "snp": 23, "ucode": 72},
    "turin": {"fmc": 1, "bl": 1, "tee": 1, "snp": 3, "ucode": 72},
}
CAPS = {"sealed_exec": True, "sealed_secrets": True, "guest_tls": True, "sealed_stream": False}


def _unsigned(release: int = 5, generated_at: datetime = NOW - timedelta(hours=1), **overrides) -> dict:
    hotels = {
        "nc-sealed": {"chip_id": GENOA_CHIP, "generation": "genoa", "measurements": ["1" * 96, "0" * 96],
                      "capabilities": dict(CAPS)},
        "tu-1": {"chip_id": TURIN_CHIP, "generation": "turin", "measurements": ["2" * 96],
                 "capabilities": {**CAPS, "sealed_stream": True}},
    }
    doc = v2.build_unsigned_v2(
        release=release, generated_at=generated_at, valid_from=generated_at,
        valid_until=generated_at + timedelta(hours=24), min_tcb=FLOORS, hotels=hotels,
    )
    doc.update(overrides)
    return doc


def _signed(doc: dict, keys: list[tuple[str, Ed25519PrivateKey]]) -> bytes:
    """Sign without the builder's checks, so malformed documents can be tested."""
    doc = {k: v for k, v in doc.items() if k != "signatures"}
    message = v2.signing_input(doc)
    doc["signatures"] = [
        {"key_id": kid, "algorithm": "ed25519", "value_base64": base64.b64encode(key.sign(message)).decode()}
        for kid, key in keys
    ]
    return canonical_json(doc)


BOTH = [(NEW_ID, NEW_KEY), (OLD.key_id, OLD_KEY)]


# ----------------------------------------------------------- the 59-byte input


def test_signing_input_is_59_domain_separated_bytes() -> None:
    doc = _unsigned()
    message = v2.signing_input(doc)
    assert len(message) == 59 == v2.SIGNING_INPUT_BYTES
    assert message.startswith(b"cathedral_sealed_hotels_v2\x00")
    assert message[27:] == hashlib.sha256(canonical_json(doc)).digest()
    # signatures never enter their own input
    assert v2.signing_input({**doc, "signatures": [{"x": 1}]}) == message


def test_large_list_signs_through_kms_under_4096_byte_limit() -> None:
    hotels = {
        f"h{i:03d}": {"chip_id": f"{i + 1:0128x}", "generation": "genoa",
                      "measurements": [f"{i:096x}", f"{i + 1000:096x}"], "capabilities": dict(CAPS)}
        for i in range(120)
    }
    doc = v2.build_unsigned_v2(release=9, generated_at=NOW - timedelta(minutes=5), valid_from=NOW - timedelta(minutes=5),
                               valid_until=NOW + timedelta(hours=20), min_tcb={"genoa": FLOORS["genoa"]}, hotels=hotels)
    assert len(canonical_json(doc)) > MAX_MESSAGE_BYTES  # v1 could not sign this through KMS
    fake = FakeKms(NEW_KEY)
    kms = AwsKmsSigner(NEW_ID, ARN, "us-east-1", pinned_public_key=_raw(NEW_KEY), client_factory=lambda _: fake)
    envelope = v2.sign_envelope_v2(doc, [kms])
    assert [len(m) for m in fake.messages] == [59]
    release, result = _verify_both(envelope, _pins())
    assert release.key_ids == (NEW_ID,) and len(release.hotels) == 120 and result["schema"] == "v2"


def test_v2_signature_does_not_verify_as_v1_and_v1_schema_cannot_carry_signatures() -> None:
    envelope = v2.sign_envelope_v2(_unsigned(), [OLD])
    doc = json.loads(envelope)
    doc["schema"] = "cathedral_sealed_hotels_v1"
    _both_refuse(canonical_json(doc), _pins(), "fields wrong")


# ---------------------------------------------------------------- dual key


def test_dual_signed_list_passes_with_old_pins_only_new_pins_only_and_both() -> None:
    envelope = v2.sign_envelope_v2(_unsigned(), [OLD, KeySigner(NEW_ID, NEW_KEY)])
    assert [s["key_id"] for s in json.loads(envelope)["signatures"]] == sorted([OLD.key_id, NEW_ID])
    release, _ = _verify_both(envelope, _pins(only=(OLD.key_id,)))
    assert release.key_ids == (OLD.key_id,)
    release, _ = _verify_both(envelope, _pins(only=(NEW_ID,)))
    assert release.key_ids == (NEW_ID,)
    release, _ = _verify_both(envelope, _pins())
    assert release.key_ids == (NEW_ID, OLD.key_id)


def test_after_old_key_window_closes_the_new_key_still_counts() -> None:
    later = datetime(2027, 2, 20, 12, 0, 0, tzinfo=UTC)
    envelope = _signed(_unsigned(generated_at=later - timedelta(hours=1)), BOTH)
    release, _ = _verify_both(envelope, _pins(), now=later)
    assert release.key_ids == (NEW_ID,)
    # only the old key, after its window: refused
    old_only = _signed(_unsigned(generated_at=later - timedelta(hours=1)), [(OLD.key_id, OLD_KEY)])
    _both_refuse(old_only, _pins(), "no signature by a pinned key", now=later)


def test_bad_signature_by_a_pinned_key_refuses_even_if_another_verifies() -> None:
    envelope = json.loads(_signed(_unsigned(), BOTH))
    other = Ed25519PrivateKey.generate().sign(b"x" * 59)
    envelope["signatures"][1]["value_base64"] = base64.b64encode(other).decode()
    _both_refuse(canonical_json(envelope), _pins(), "does not verify")


def test_unpinned_signer_alone_is_refused() -> None:
    stranger = Ed25519PrivateKey.generate()
    _both_refuse(_signed(_unsigned(), [("attacker-1", stranger)]), _pins(), "no signature by a pinned key")


def test_signatures_must_be_sorted_unique_and_bounded() -> None:
    _both_refuse(_signed(_unsigned(), list(reversed(BOTH))), _pins(), "sorted")
    _both_refuse(_signed(_unsigned(), [BOTH[0], BOTH[0]]), _pins(), "sorted|does not verify")
    five = [(f"k{i}", Ed25519PrivateKey.generate()) for i in range(5)]
    _both_refuse(_signed(_unsigned(), five), _pins(), "1 to 4")
    _both_refuse(_signed(_unsigned(), []), _pins(), "1 to 4")


# ------------------------------------------------------------ negative rules


def test_expired_list_is_refused() -> None:
    envelope = _signed(_unsigned(generated_at=NOW - timedelta(hours=30)), BOTH)
    _both_refuse(envelope, _pins(), "expired|24 hour")
    stale = _unsigned(generated_at=NOW - timedelta(hours=25))
    stale["valid_until"] = "2027-01-12T00:00:00Z"
    _both_refuse(_signed(stale, BOTH), _pins(), "24 hour")


def test_not_yet_valid_and_future_generated_at_are_refused() -> None:
    doc = _unsigned()
    doc["valid_from"] = "2027-01-10T13:00:00Z"
    _both_refuse(_signed(doc, BOTH), _pins(), "not yet valid")
    _both_refuse(_signed(_unsigned(generated_at=NOW + timedelta(minutes=10)), BOTH), _pins(), "future")


def test_replayed_release_is_refused_by_the_high_water_rule() -> None:
    pins = parse_pins(_pins())
    first = v2.verify_envelope_v2(_signed(_unsigned(release=7), BOTH), pins, now=NOW)
    older = v2.verify_envelope_v2(_signed(_unsigned(release=6), BOTH), pins, now=NOW)
    with pytest.raises(SealedHotelsError, match="rollback refused"):
        check_successor((first.release, first.digest), older)
    other = _unsigned(release=7)
    other["hotels"]["nc-sealed"]["measurements"] = ["3" * 96]
    same_number = v2.verify_envelope_v2(_signed(other, BOTH), pins, now=NOW)
    with pytest.raises(SealedHotelsError, match="equivocation"):
        check_successor((first.release, first.digest), same_number)
    assert check_successor((first.release, first.digest), first) is False
    # the standalone CLI rule
    result = standalone.verify(_signed(_unsigned(release=6), BOTH), standalone.load_pins(json.loads(_pins())), NOW)
    with pytest.raises(standalone.Refused, match="rollback refused"):
        standalone.check_previous(result, 7, first.digest)


@pytest.mark.parametrize(
    "mutate, match",
    [
        (lambda d: d["min_tcb"].pop("turin"), "no turin floor"),
        (lambda d: d["min_tcb"]["genoa"].pop("ucode"), "must name exactly"),
        (lambda d: d["min_tcb"]["genoa"].__setitem__("snp", 256), "0 to 255"),
        (lambda d: d["min_tcb"]["genoa"].__setitem__("snp", True), "0 to 255"),
        (lambda d: d["min_tcb"].__setitem__("rome", {"bl": 1}), "unknown"),
        (lambda d: d["hotels"]["tu-1"].__setitem__("chip_id", "cd" * 64), "8 bytes followed by zeros"),
        (lambda d: d["hotels"]["nc-sealed"].__setitem__("generation", "zen9"), "generation must be"),
        (lambda d: d["hotels"]["nc-sealed"]["capabilities"].pop("guest_tls"), "capabilities"),
        (lambda d: d["hotels"]["nc-sealed"]["capabilities"].__setitem__("sealed_exec", 1), "capabilities"),
        (lambda d: d["hotels"]["nc-sealed"]["capabilities"].__setitem__("root_ssh", True), "capabilities"),
        (lambda d: d["hotels"]["nc-sealed"].__setitem__("chip_id", "0" * 128), "all zero"),
        (lambda d: d.__setitem__("extra", 1), "fields wrong"),
        (lambda d: d.__setitem__("release", 0), "positive integer"),
    ],
)
def test_malformed_v2_documents_are_refused_by_both(mutate, match) -> None:
    doc = copy.deepcopy(_unsigned())
    mutate(doc)
    _both_refuse(_signed(doc, BOTH), _pins(), match)


def test_non_canonical_bytes_are_refused() -> None:
    envelope = _signed(_unsigned(), BOTH)
    spaced = json.dumps(json.loads(envelope), sort_keys=True).encode()
    _both_refuse(spaced, _pins(), "canonical")


# ---------------------------------------------------- v1 fallback flag


def test_v1_is_readable_by_default_and_refused_after_cutover() -> None:
    from cathedral.sealed_hotels import build_unsigned, sign_envelope

    generated = NOW - timedelta(hours=1)
    unsigned = build_unsigned(release=3, generated_at=generated, valid_from=generated,
                              valid_until=generated + timedelta(hours=24), key_id=OLD.key_id,
                              hotels={"nc-sealed": {"chip_id": GENOA_CHIP, "measurements": ["1" * 96]}})
    envelope = sign_envelope(unsigned, OLD)
    release, result = _verify_both(envelope, _pins(only=(OLD.key_id,)))
    assert release.release == 3 and result["schema"] == "v1"
    _both_refuse(envelope, _pins(only=(OLD.key_id,)), "refused after the v2 cutover", accept_v1=False)


def test_release_object_exposes_floor_and_capabilities() -> None:
    release, _ = _verify_both(_signed(_unsigned(), BOTH), _pins())
    assert release.approves("nc-sealed", GENOA_CHIP, "1" * 96)
    assert not release.approves("nc-sealed", TURIN_CHIP, "1" * 96)
    assert release.capability("tu-1", "sealed_stream") and not release.capability("nc-sealed", "sealed_stream")
    assert not release.capability("missing", "sealed_exec")
    assert release.floor("tu-1")["fmc"] == 1 and release.floor("missing") is None


def test_standalone_cli_v2_and_refuse_v1(tmp_path: Path) -> None:
    envelope = tmp_path / "release.json"
    envelope.write_bytes(_signed(_unsigned(), BOTH))
    pins = tmp_path / "pins.json"
    pins.write_bytes(_pins())
    base = [sys.executable, "-I", str(STANDALONE), str(envelope), "--pins", str(pins), "--now", "2027-01-10T12:00:00Z"]
    ok = subprocess.run(base, capture_output=True, text=True, check=False)
    assert ok.returncode == 0 and ok.stdout.startswith("PASS release 5"), ok.stdout + ok.stderr
    assert "schema v2" in ok.stdout and "capabilities guest_tls,sealed_exec,sealed_secrets" in ok.stdout
    ok = subprocess.run(base + ["--refuse-v1", "--json"], capture_output=True, text=True, check=False)
    assert ok.returncode == 0 and json.loads(ok.stdout)["key_ids"] == [NEW_ID, OLD.key_id]


def test_sign_envelope_v2_refuses_bad_input() -> None:
    with pytest.raises(SealedHotelsError, match="must not contain"):
        v2.sign_envelope_v2({**_unsigned(), "signatures": []}, [OLD])
    with pytest.raises(SealedHotelsError, match="share a key_id"):
        v2.sign_envelope_v2(_unsigned(), [OLD, KeySigner(OLD.key_id, NEW_KEY)])
    with pytest.raises(SealedHotelsError, match="1 to 4"):
        v2.sign_envelope_v2(_unsigned(), [])


def test_keypin_type_is_shared_with_v1() -> None:
    pins = parse_pins(_pins())
    assert all(isinstance(pin, KeyPin) for pin in pins.values())
