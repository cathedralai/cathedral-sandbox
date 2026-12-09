#!/usr/bin/python3
"""Option A: guest-to-guest sealed data volume key handover (switched OFF).

Decision (9 Dec 2026): Option A — the old guest seals the LUKS volume key to
the new guest on the same chip. No key ever exists outside a sealed guest.
Rejected Option B (wrapping key outside the guest) breaks the confidentiality
promise (docs/SEALED_DATA_VOLUME.md).

Accepted trade-offs:
- The hotel-list signing key may also approve a successor build (same release trust).
- The first update that *introduces* handover carries no files (old builds lack this code).
- A dead machine / lost image still loses its workspace disk.

Enable only with SEALED_DATA_HANDOVER=1 in the measured room.env. Default off:
POST /room/data/successor answers 404 and nothing runs at hotel update.

Protocol (phase 2 of docs/SEALED_DATA_VOLUME.md):
1. Host starts M2 as a short rekey guest (same vCPU/HOST_DATA, little RAM, mailbox).
2. M2 writes an X25519 offer + SNP report to the mailbox.
3. Operator posts offer + release-key approval to M1 POST /room/data/successor.
4. M1 verifies: pinned signer, from=M1 measurement, to=report measurement,
   AMD ARK, same CHIP_ID, policy, REPORT_DATA covers offer; seals LUKS key to M2.
5. M2 opens wrap, adds its LUKS slot; after soak M1 slot is removed.

This module holds the pure verify + seal helpers used by the hotel front when
the switch is on. It does not talk to the host or start a second guest.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from typing import Any

# Hotel-key install envelope (same as room_receipts hotel-key install).
HANDOVER_HKDF_INFO = b"cathedral.sealed-data-handover.v1"
HANDOVER_PURPOSE = "sealed-data-successor"
APPROVAL_SCHEMA = "cathedral_sealed_data_successor_v1"


def handover_enabled(env: dict | None = None) -> bool:
    src = env if env is not None else os.environ
    return str(src.get("SEALED_DATA_HANDOVER", "0")).strip() == "1"


def approval_message(*, hotel: str, from_measurement: str, to_measurement: str) -> bytes:
    """Canonical bytes the release key signs."""
    doc = {
        "schema": APPROVAL_SCHEMA,
        "hotel": hotel,
        "from": from_measurement.lower(),
        "to": to_measurement.lower(),
    }
    return json.dumps(doc, separators=(",", ":"), sort_keys=True).encode()


def offer_report_data(offer: dict) -> bytes:
    """REPORT_DATA the new guest must put in its SNP report: sha256 of canonical offer."""
    raw = json.dumps(offer, separators=(",", ":"), sort_keys=True).encode()
    return hashlib.sha256(raw).digest()


def verify_approval_shape(doc: dict) -> tuple[str, str, str]:
    """Return (hotel, from_meas, to_meas) or raise ValueError."""
    if not isinstance(doc, dict):
        raise ValueError("approval must be an object")
    if doc.get("schema") != APPROVAL_SCHEMA:
        raise ValueError("unknown approval schema")
    hotel = doc.get("hotel")
    frm = doc.get("from")
    to = doc.get("to")
    if not isinstance(hotel, str) or not hotel:
        raise ValueError("approval.hotel required")
    if not isinstance(frm, str) or len(frm) != 96:
        raise ValueError("approval.from must be a 96-hex measurement")
    if not isinstance(to, str) or len(to) != 96:
        raise ValueError("approval.to must be a 96-hex measurement")
    return hotel, frm.lower(), to.lower()


def verify_successor_request(
    *,
    body: dict,
    self_measurement: str,
    self_chip_id: str,
    self_policy: int,
    pinned_signers: set[bytes],
    verify_ed25519,
    verify_amd_report,
) -> dict[str, Any]:
    """Verify a POST /room/data/successor body. Returns fields needed to seal.

    verify_ed25519(pub, msg, sig) -> bool
    verify_amd_report(report_b64, expected_report_data) -> dict with measurement, chip_id, policy
    """
    if not isinstance(body, dict):
        raise ValueError("body must be an object")
    approval = body.get("approval")
    sig_b64 = body.get("approval_sig_b64")
    signer_b64 = body.get("approval_signer_b64")
    offer = body.get("offer")
    report_b64 = body.get("report_b64")
    if not isinstance(approval, dict) or not isinstance(offer, dict):
        raise ValueError("approval and offer required")
    if not isinstance(sig_b64, str) or not isinstance(signer_b64, str) or not isinstance(report_b64, str):
        raise ValueError("approval_sig_b64, approval_signer_b64, report_b64 required")

    hotel, frm, to = verify_approval_shape(approval)
    if frm != self_measurement.lower():
        raise ValueError("approval.from is not this guest's measurement")

    import base64

    try:
        pub = base64.b64decode(signer_b64, validate=True)
        sig = base64.b64decode(sig_b64, validate=True)
    except Exception as exc:
        raise ValueError("bad base64 on signer or signature") from exc
    if pub not in pinned_signers:
        raise ValueError("approval signer is not pinned")
    msg = approval_message(hotel=hotel, from_measurement=frm, to_measurement=to)
    if not verify_ed25519(pub, msg, sig):
        raise ValueError("approval signature failed")

    expected_rd = offer_report_data(offer)
    report = verify_amd_report(report_b64, expected_rd)
    if report.get("measurement", "").lower() != to:
        raise ValueError("report measurement does not match approval.to")
    if report.get("chip_id", "").lower() != self_chip_id.lower():
        raise ValueError("CHIP_ID mismatch: handover only on the same chip")
    if int(report.get("policy", -1)) != int(self_policy):
        raise ValueError("guest policy mismatch")

    pub_offer = offer.get("x25519_public_b64")
    if not isinstance(pub_offer, str) or not pub_offer:
        raise ValueError("offer.x25519_public_b64 required")
    return {
        "hotel": hotel,
        "from": frm,
        "to": to,
        "x25519_public_b64": pub_offer,
        "offer": offer,
    }


def seal_volume_key_to_successor(*, volume_key: bytes, successor_x25519_public_b64: str, seal_fn) -> dict:
    """Seal the LUKS volume key to the successor's X25519 public key.

    seal_fn mirrors hotel-key install: seal_fn(public_b64, plaintext) -> envelope dict.
    """
    if len(volume_key) != 32:
        raise ValueError("volume key must be 32 bytes")
    env = seal_fn(successor_x25519_public_b64, volume_key)
    if not isinstance(env, dict):
        raise ValueError("seal_fn must return an envelope object")
    env = dict(env)
    env["purpose"] = HANDOVER_PURPOSE
    env["hkdf_info"] = HANDOVER_HKDF_INFO.decode()
    return env


def refusal_when_off() -> tuple[int, str, str]:
    return 404, "data_handover_off", "SEALED_DATA_HANDOVER is off; successor handover is not enabled on this build"
