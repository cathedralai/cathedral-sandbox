"""Key-handover decision (2C-1). Synthetic AMD chain from tests/snp_floor_support.py; every key is a throwaway."""

from __future__ import annotations

import base64
import sys
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "room-kit"))
sys.path.insert(0, str(ROOT / "tests"))

import handover_approval as ha  # noqa: E402
import handover_challenge as hc  # noqa: E402
import handover_decide as hd  # noqa: E402
import snp_floor_support as sf  # noqa: E402
import verify_receipts as vr  # noqa: E402

NOW = datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)
OWN = "ab" * 48
OWN_REPORT_ID = "5a" * 32
HOTEL = "fra-1"
SIGNER = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
PUB = SIGNER.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
SUCC_KEY = X25519PrivateKey.generate().public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw)
NONCE = b"\x07" * 32
RECEIPT = Ed25519PrivateKey.from_private_bytes(b"\x05" * 32)  # the successor's receipt key (in its binding)
OTHER = Ed25519PrivateKey.from_private_bytes(b"\x06" * 32)


def _binding(hotel=HOTEL, receipt=RECEIPT, **over):
    pub = receipt.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    doc = {"schema": hd.BINDING_SCHEMA, "hotel": hotel, "measurement": sf.MEASUREMENT, "chip_id": sf.CHIP_ID,
           "receipt_key_ed25519_b64": base64.b64encode(pub).decode()}
    doc.update(over)
    return vr.canonical(doc)


def _boot_rd(binding):
    return bytes.fromhex(vr.sha(binding)) + bytes(32)
_VCEK = {}


def _doc(**over):
    doc = {"schema": ha.SCHEMA, "hotel": HOTEL, "from_measurements": [OWN], "from_report_id": OWN_REPORT_ID,
           "to_measurement": sf.MEASUREMENT,
           "chip_ids": [sf.CHIP_ID], "release": 5, "not_before": "2026-12-10T10:00:00Z",
           "not_after": "2026-12-11T10:00:00Z"}
    doc.update(over)
    return doc


def _signed(doc=None, signer=SIGNER):
    data = ha.canonical(doc or _doc())
    return data, signer.sign(data)


def _signed_report(report: bytes):
    """Sign with one VCEK per (chip, TCB), so boot and fresh reports share one chain."""
    ark, ask, ask_key = sf.roots()
    tcb = report[0x180:0x188]
    if tcb not in _VCEK:
        key = ec.generate_private_key(ec.SECP384R1())
        spl = lambda n: bytes([0x02, 0x01, n])  # noqa: E731
        cert = sf._cert("SEV-VCEK", "SEV-Genoa", key.public_key(), ask_key, 3, [
            ("1.3.6.1.4.1.3704.1.4", report[0x1A0:0x1E0]),
            ("1.3.6.1.4.1.3704.1.3.1", spl(tcb[0])), ("1.3.6.1.4.1.3704.1.3.2", spl(tcb[1])),
            ("1.3.6.1.4.1.3704.1.3.3", spl(tcb[6])), ("1.3.6.1.4.1.3704.1.3.8", spl(tcb[7]))])
        _VCEK[tcb] = (key, cert)
    key, cert = _VCEK[tcb]
    r = bytearray(report)
    sig_r, sig_s = decode_dss_signature(key.sign(bytes(r[:0x2A0]), ec.ECDSA(hashes.SHA384())))
    r[0x2A0:0x2A0 + 72] = sig_r.to_bytes(72, "little")
    r[0x2E8:0x2E8 + 72] = sig_s.to_bytes(72, "little")
    b64 = lambda c: base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode()  # noqa: E731
    return bytes(r), {"vcek": b64(cert), "ask": b64(ask), "ark": b64(ark)}


def _report(*, report_data, report_id=b"\x11" * 32, **knobs):
    r = bytearray(sf.make_report(report_data=report_data, **knobs))
    r[0x140:0x160] = report_id
    return _signed_report(bytes(r))


class Clock:
    t = 100.0

    def __call__(self):
        return self.t


def _store(clock=None):
    return hc.ChallengeStore(clock=clock or Clock(), rand=lambda n: NONCE)


def _case(*, boot=None, fresh=None, doc=None, signer=SIGNER, key=SUCC_KEY, hotel=HOTEL, chip=sf.CHIP_ID,
          own=OWN, own_report_id=OWN_REPORT_ID, release=0, now=NOW, nonce_sent=NONCE, store=None, nonce_for_data=NONCE,
          binding=None, stmt_signer=RECEIPT, stmt=None, **fresh_knobs):
    store = store or _store()
    store.issue()
    data, sig = _signed(doc, signer)
    rd = hc.report_data(HOTEL, SUCC_KEY, nonce_for_data)
    binding = binding or _binding()
    boot_r, certs = boot or _report(report_data=_boot_rd(binding))
    stmt = hd.statement_bytes(HOTEL, NONCE, key) if stmt is None else stmt
    fresh_r, _ = fresh or _report(report_data=rd, **fresh_knobs)
    kw = dict(approval_bytes=data, approval_sig=sig, approval_pubkey=PUB, own_measurement=own, hotel=hotel,
              chip_id=chip, highest_release=release, boot_report=boot_r, fresh_report=fresh_r, certs=certs,
              successor_pubkey=key, nonce=nonce_sent, store=store, clock=lambda: now,
              ark_sha256=sf.ark_pin(), min_tcb={"genoa": {"bl": 12, "tee": 0, "snp": 30, "ucode": 88}},
              own_report_id=own_report_id, binding_bytes=binding, statement_sig=stmt_signer.sign(stmt))
    return kw, store


def _go(**over):
    kw, store = _case(**{k: v for k, v in over.items() if k not in ("kw",)})
    return hd.decide(**kw), kw, store


def test_happy_path():
    (code, details), _, store = _go()
    assert code == "ok" and details["hotel"] == HOTEL and details["release"] == 5
    assert details["successor_measurement"] == sf.MEASUREMENT
    assert store.consume(NONCE) == "nonce_unknown"  # spent


def _code(**over):
    return _go(**over)[0][0]


def test_nonce_unknown():
    assert _code(nonce_sent=b"\x08" * 32) == "nonce_unknown"


def test_nonce_expired():
    clock = Clock()
    store = _store(clock)
    kw, _ = _case(store=store)
    clock.t += 61
    assert hd.decide(**kw)[0] == "nonce_expired"


def test_replayed_nonce():
    (code, _), kw, _ = _go()
    assert code == "ok"
    assert hd.decide(**kw)[0] == "nonce_unknown"


@pytest.mark.parametrize("over,want", [
    ({"signer": Ed25519PrivateKey.from_private_bytes(b"\x02" * 32)}, "approval_invalid"),
    ({"hotel": "other"}, "hotel_mismatch"),
    ({"own": "cd" * 48}, "source_unapproved"),
    ({"own_report_id": "6b" * 32}, "boot_mismatch"),
    ({"doc": _doc(from_report_id="6b" * 32)}, "boot_mismatch"),
    ({"doc": _doc(not_after="2026-12-10T11:00:00Z")}, "window_invalid"),
    ({"release": 6}, "release_stale"),
    ({"doc": _doc(to_measurement="99" * 48)}, "measurement_unapproved"),
    ({"doc": _doc(chip_ids=["ee" * 64])}, "chip_mismatch"),
])
def test_approval_refusals_burn_the_nonce(over, want):
    (code, _), kw, store = _go(**over)
    assert code == want
    assert store.consume(NONCE) == "nonce_unknown"  # a failed check burns the nonce


def test_boot_mismatch_stops_before_the_attestation_checks():
    # a fresh report that would fail the chain (debug policy) is never looked at: boot_mismatch is the verdict
    boot = _report(report_data=_boot_rd(_binding()), policy=sf.POLICY | (1 << 19))
    fresh = _report(report_data=hc.report_data(HOTEL, SUCC_KEY, NONCE), policy=sf.POLICY | (1 << 19))
    assert _code(boot=boot, fresh=fresh, own_report_id="6b" * 32) == "boot_mismatch"


def test_boot_report_on_another_chip_is_chip_mismatch():
    other = sf.CHIP_ID[:-2] + "00"
    boot = _report(report_data=_boot_rd(_binding(chip_id=other)), chip_id=other)
    assert _code(boot=boot, doc=_doc(chip_ids=[sf.CHIP_ID, other])) == "chip_mismatch"


@pytest.mark.parametrize("knobs", [
    {"policy": sf.POLICY | (1 << 19)},  # debug
    {"policy": sf.POLICY | (1 << 18)},  # migration agent
    {"vmpl": 1},
    {"tcbs": {n: bytes([11, 0, 0, 0, 0, 0, 30, 88]) for n in sf.TCB_OFFSETS}},  # below the floor
])
def test_attestation_invalid(knobs):
    boot = _report(report_data=_boot_rd(_binding()), **knobs)
    fresh = _report(report_data=hc.report_data(HOTEL, SUCC_KEY, NONCE), **knobs)
    assert _code(boot=boot, fresh=fresh) == "attestation_invalid"


def test_attestation_invalid_for_another_ark_and_a_tampered_report():
    (code, reason), kw, _ = _go()
    assert code == "ok"
    kw["store"].issue()
    assert hd.decide(**{**kw, "ark_sha256": "00" * 32})[0] == "attestation_invalid"
    kw["store"].issue()
    bad = bytearray(kw["fresh_report"])
    bad[0x60] ^= 1
    assert hd.decide(**{**kw, "fresh_report": bytes(bad)})[0] == "attestation_invalid"
    kw["store"].issue()
    assert hd.decide(**{**kw, "min_tcb": {}})[0] == "attestation_invalid"  # no floor given: fail closed


def test_fresh_report_from_another_measurement_is_attestation_invalid():
    r = bytearray(sf.make_report(report_data=hc.report_data(HOTEL, SUCC_KEY, NONCE)))
    r[0x90:0xC0] = bytes.fromhex("77" * 48)
    r[0x140:0x160] = b"\x11" * 32
    assert _code(fresh=_signed_report(bytes(r))) == "attestation_invalid"


def test_challenge_mismatch_report_data():
    (code, reason), _, _ = _go(nonce_for_data=b"\x09" * 32)
    assert (code, reason) == ("challenge_mismatch", "fresh REPORT_DATA is not the challenge value")


def test_challenge_mismatch_report_id():
    fresh = _report(report_data=hc.report_data(HOTEL, SUCC_KEY, NONCE), report_id=b"\x22" * 32)
    (code, reason), _, _ = _go(fresh=fresh)
    assert (code, reason) == ("challenge_mismatch", "fresh REPORT_ID differs from the boot report")


@pytest.mark.parametrize("key", [bytes(32), b"\x01" + bytes(31), b"\x01" * 31])
def test_key_invalid(key):
    rd = hc.report_data(HOTEL, key, NONCE)
    assert _code(key=key, fresh=_report(report_data=rd)) == "key_invalid"


def test_no_secret_in_any_reason():
    secrets_ = [NONCE.hex(), SUCC_KEY.hex(), PUB.hex(), NONCE.hex().upper()]
    cases = [{}, {"nonce_sent": b"\x08" * 32}, {"hotel": "x"}, {"release": 9}, {"nonce_for_data": b"\x09" * 32},
             {"key": bytes(32), "fresh": _report(report_data=hc.report_data(HOTEL, bytes(32), NONCE))}]
    for over in cases:
        (code, reason), kw, _ = _go(**over)
        text = repr(reason)
        sig = kw["approval_sig"]
        assert not any(s in text for s in secrets_ + [sig.hex(), base64.b64encode(sig).decode()])


def test_decide_never_raises_on_garbage():
    (code, _), kw, _ = _go()
    for bad in (None, 5, "x", b"", object()):
        kw["store"].issue()
        out = hd.decide(**{**kw, "fresh_report": bad})
        assert out[0] in hd.CODES


@pytest.mark.parametrize("mutate", [
    lambda c: None, lambda c: {}, lambda c: {k: v for k, v in c.items() if k != "vcek"},
    lambda c: {k: v for k, v in c.items() if k != "ask"}, lambda c: {k: v for k, v in c.items() if k != "ark"},
    lambda c: {**c, "ark": ""}, lambda c: {**c, "vcek": None}, lambda c: [c], lambda c: "x",
])
def test_missing_certs_never_touch_the_network(monkeypatch, mutate):
    def boom(*a, **k):
        raise AssertionError("network called")
    monkeypatch.setattr(vr, "fetch", boom)
    monkeypatch.setattr(urllib.request, "urlopen", boom)
    kw, _ = _case()
    kw["certs"] = mutate(kw["certs"])
    code, reason = hd.decide(**kw)
    assert code == "attestation_invalid" and reason == "certificates missing"


# ---- the successor key is trusted only through the boot binding and its signed statement (HOLD point 1)

def _x(n=None):
    return X25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def test_boot_report_is_a_real_binding_not_zeros():
    assert _code(boot=_report(report_data=bytes(64))) == "binding_mismatch"  # the old shape of these tests


def test_room_attest_style_report_without_a_statement_is_refused():
    # The bearer holder gets a real report from the approved successor over the right 64 bytes for THEIR
    # key (what /room/attest signs). Without the successor's receipt key there is no valid statement.
    mine = _x()
    fresh = _report(report_data=hc.report_data(HOTEL, mine, NONCE))
    kw, _ = _case(key=mine, fresh=fresh)
    kw["statement_sig"] = OTHER.sign(hd.statement_bytes(HOTEL, NONCE, mine))  # attacker's own key
    assert hd.decide(**kw)[0] == "statement_invalid"
    kw, _ = _case(key=mine, fresh=fresh)
    kw["statement_sig"] = None
    assert hd.decide(**kw)[0] == "statement_invalid"
    kw, _ = _case(key=mine, fresh=fresh)
    kw["statement_sig"] = RECEIPT.sign(hd.statement_bytes(HOTEL, NONCE, SUCC_KEY))  # statement for another key
    assert hd.decide(**kw)[0] == "statement_invalid"


def test_statement_signed_by_another_key():
    assert _code(stmt_signer=OTHER) == "statement_invalid"


@pytest.mark.parametrize("stmt", [
    hd.statement_bytes(HOTEL, b"\x09" * 32, SUCC_KEY),  # another nonce
    hd.statement_bytes("other", NONCE, SUCC_KEY),  # another hotel
    hd.statement_bytes(HOTEL, NONCE, _x()),  # another pubkey
    b"cathedral-key-handover-v1\0" + HOTEL.encode() + NONCE + SUCC_KEY,  # no separator
    b"",
])
def test_statement_for_other_fields_is_refused(stmt):
    assert _code(stmt=stmt) == "statement_invalid"


def test_missing_or_short_statement_sig():
    for bad in (None, b"", b"\x00" * 63, "x", 5):
        kw, _ = _case()
        kw["statement_sig"] = bad
        assert hd.decide(**kw)[0] == "statement_invalid"
    kw, _ = _case()
    kw.pop("statement_sig"), kw.pop("binding_bytes")
    assert hd.decide(**kw)[0] == "binding_mismatch"  # old callers fail closed


def test_boot_report_data_must_match_the_binding():
    assert _code(boot=_report(report_data=_boot_rd(_binding(hotel="x")))) == "binding_mismatch"
    assert _code(boot=_report(report_data=_boot_rd(_binding())[:32] + b"\x01" * 32)) == "binding_mismatch"
    assert _code(boot=_report(report_data=bytes(64))) == "binding_mismatch"


@pytest.mark.parametrize("make", [
    lambda: _binding(schema="cathedral_hotel_binding_v1"),
    lambda: _binding(hotel="other"),
    lambda: _binding(measurement="77" * 48),
    lambda: _binding(chip_id="ee" * 64),
    lambda: _binding(receipt_key_ed25519_b64="AAAA"),
    lambda: _binding(receipt_key_ed25519_b64=None),
    lambda: b'{"schema": "cathedral_sealed_hotel_binding_v1"}',  # not canonical
    lambda: b"not json",
])
def test_bad_bindings_are_binding_mismatch(make):
    b = make()
    assert _code(binding=b, boot=_report(report_data=_boot_rd(b))) == "binding_mismatch"


def test_escape_claims_head_is_not_a_binding():
    # /room/attest can sign sha256(ESCAPE_CLAIMS_DOMAIN || claims) + zeros. As "binding bytes" those
    # are not JSON, so such a report never passes as a boot report.
    pre = b"cathedral-challenge-receipt-v1/claims\0" + _binding()
    assert _code(binding=pre, boot=_report(report_data=_boot_rd(pre))) == "binding_mismatch"


def test_successor_key_comes_from_the_verified_statement_only():
    other = _x()
    fresh = _report(report_data=hc.report_data(HOTEL, other, NONCE))
    # the statement is for SUCC_KEY; the request names another key: refused, never wrapped to `other`
    kw, _ = _case(key=other, fresh=fresh, stmt=hd.statement_bytes(HOTEL, NONCE, SUCC_KEY))
    assert hd.decide(**kw)[0] == "statement_invalid"
