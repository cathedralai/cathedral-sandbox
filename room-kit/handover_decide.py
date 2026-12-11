#!/usr/bin/env python3
"""Key-handover decision (build step 2C-1, branch feature/key-handover-challenge).

Pure logic: no route, no disk, no key wrap, no logging, no network. The old guest
calls decide() after the successor sends its proof. It returns ("ok", details) or
(code, reason). Order is spec 129 section 1 step 5; the first failure stops.

  a. nonce            store.consume(nonce): nonce_unknown, nonce_expired
                      (consume burns the nonce on any outcome, so a later failure
                      needs a new challenge)
  b. approval         handover_approval.check_approval: approval_invalid,
                      hotel_mismatch, source_unapproved, boot_mismatch (the approval's
                      from_report_id is not this guest's own launch REPORT_ID, own_report_id),
                      window_invalid, release_stale
  c. successor        boot report measurement is the approved to_measurement
                      (measurement_unapproved); its chip is this guest's chip and is
                      in the approval (chip_mismatch)
  d. attestation      boot report and fresh report, each: policy bits (debug 19,
                      migration agent 18), VMPL 0, AMD chain to the pinned ARK, TCB
                      floor; the fresh report is the same boot, chip and measurement
                      as the boot report (attestation_invalid)
  e. challenge        fresh REPORT_DATA equals handover_challenge.report_data(hotel,
                      successor key, nonce), fresh REPORT_ID equals the boot report's
                      (challenge_mismatch)
  e2. successor key   trusted ONLY through the boot binding, never through the fresh report (the
                      successor's POST /room/attest signs any caller-chosen 64 bytes). The boot
                      report's REPORT_DATA must be sha256(binding) + 32 zero bytes, the shape
                      /room/attest refuses (binding_mismatch). The binding's receipt key (ed25519)
                      must verify the statement signature over
                      STATEMENT_DOMAIN + hotel + 0x00 + nonce + successor x25519 key
                      (statement_invalid). The wrap target is the key inside that statement.
  f. successor key    32 bytes, not low order (key_invalid)

Reused from verify_receipts.py: parse_report, product, sealed_policy_problem,
check_vmpl_and_version, verify_amd, check_tcb_floor, Fail.

The approval window (not_before, not_after) is checked against this guest's own clock, and the host
can set a guest's clock. It is NOT a security control: it only stops honest mistakes (a stale or
early file). What holds against a hostile host is Fred's signature, the exact successor measurement,
the hotel and chip in the approval, and the release number. certs must hold vcek, ask and ark;
without them decide() answers attestation_invalid and never reaches the network.

Reasons are fixed short texts or verify_receipts' own messages about public
certificate facts. No nonce, key, signature or report byte is ever put in them.
"""

from __future__ import annotations

import base64
import hmac
import json
from datetime import UTC, datetime

import handover_approval
import handover_challenge
import verify_receipts as vr
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

REPORT_ID = slice(0x140, 0x160)
CODES = (
    "nonce_unknown", "nonce_expired", "approval_invalid", "hotel_mismatch", "source_unapproved",
    "boot_mismatch", "window_invalid", "release_stale", "measurement_unapproved",
    "chip_mismatch", "attestation_invalid", "binding_mismatch", "statement_invalid", "challenge_mismatch", "key_invalid",
)
BINDING_SCHEMA = "cathedral_sealed_hotel_binding_v1"  # room_receipts.BINDING_SCHEMA
STATEMENT_DOMAIN = b"cathedral-key-handover-v1\0"


def statement_bytes(hotel: str, nonce: bytes, successor_pubkey: bytes) -> bytes:
    """The exact bytes the successor's receipt key signs. Receipts are signed canonical JSON ("{"),
    so the receipt key never signs anything that starts with STATEMENT_DOMAIN except this."""
    return STATEMENT_DOMAIN + hotel.encode() + b"\0" + bytes(nonce) + bytes(successor_pubkey)


def _binding_check(binding_bytes, boot_rep: dict, hotel: str):
    """Boot REPORT_DATA == sha256(binding) + 32 zeros (the same formula as vr.verify_attestation).
    Returns the binding's ed25519 receipt public key, or None."""
    if not isinstance(binding_bytes, (bytes, bytearray)):
        return None
    raw = bytes(binding_bytes)
    try:
        binding = json.loads(raw.decode("utf-8"))
    except Exception:  # noqa: BLE001
        return None
    # Canonical form only, and a sealed hotel binding only: a /room/attest escape-claims head
    # (sha256(domain || claims) + zeros) cannot parse as one.
    if not isinstance(binding, dict) or vr.canonical(binding) != raw or binding.get("schema") != BINDING_SCHEMA:
        return None
    if not hmac.compare_digest(boot_rep["report_data"], bytes.fromhex(vr.sha(raw)) + bytes(32)):
        return None
    if binding.get("hotel") != hotel or binding.get("measurement") != boot_rep["measurement"] \
            or binding.get("chip_id") != boot_rep["chip_id"].hex():
        return None
    try:
        pub = base64.b64decode(binding.get("receipt_key_ed25519_b64"), validate=True)
        if len(pub) != 32:
            return None
        return Ed25519PublicKey.from_public_bytes(pub)
    except Exception:  # noqa: BLE001
        return None


def _report_bytes(raw) -> bytes:
    if isinstance(raw, str):
        raw = base64.b64decode(raw, validate=True)
    if not isinstance(raw, (bytes, bytearray)):
        raise vr.Fail("report is not bytes")
    return bytes(raw)


def _check_report(report: bytes, certs: dict, ark_sha256, min_tcb: dict, what: str) -> dict:
    rep = vr.parse_report(report)
    problem = vr.sealed_policy_problem(rep["policy"], "")  # debug bit 19, migration agent bit 18
    vr.need(problem is None, f"{what}: {problem}")
    vr.check_vmpl_and_version(report, rep, what)  # VMPL 0 and a report version with CPUID fields
    vr.need(bool(ark_sha256), "no pinned ARK")
    vr.need(bool(min_tcb), "no TCB floor")
    # The broker is untrusted. verify_amd fetches from AMD's server when certs is None, and the old guest
    # must never call the network in the middle of a handover. So no complete bundle means no call.
    vr.need(
        isinstance(certs, dict)
        and all(isinstance(certs.get(n), str) and certs.get(n) for n in ("vcek", "ask", "ark")),
        "certificates missing",
    )
    vr.verify_amd(report, rep, vr.product(rep, None), "", ark_sha256, certs, require_vmpl0=True)
    vr.check_tcb_floor(report, rep, min_tcb)
    return rep


def _low_order(pub: bytes) -> bool:
    if not isinstance(pub, (bytes, bytearray)) or len(pub) != 32:
        return True
    try:
        secret = X25519PrivateKey.generate().exchange(X25519PublicKey.from_public_bytes(bytes(pub)))
    except Exception:  # noqa: BLE001 - the library refuses low order points
        return True
    return not any(secret)


def decide(
    approval_bytes: bytes,
    approval_sig: bytes,
    approval_pubkey: bytes,
    own_measurement: str,
    hotel: str,
    chip_id: str,
    highest_release: int,
    boot_report,
    fresh_report,
    certs: dict,
    successor_pubkey: bytes,
    nonce: bytes,
    store,
    clock=lambda: datetime.now(UTC),
    *,
    ark_sha256,
    min_tcb: dict,
    own_report_id: str,
    binding_bytes=None,
    statement_sig=None,
):
    """Return ("ok", details) or (code, reason). Never raises. certs: base64 DER vcek, ask, ark."""
    try:
        # a. The nonce first. consume() removes it whatever happens next.
        verdict = store.consume(nonce)
        if verdict != "ok":
            return verdict, "challenge nonce refused"
        try:
            boot = _report_bytes(boot_report)
            fresh = _report_bytes(fresh_report)
            boot_rep = vr.parse_report(boot)
        except Exception:  # noqa: BLE001
            return "attestation_invalid", "successor report unreadable"
        # b + c. check_approval is the one place the approval rules live; the successor measurement it
        # compares is the boot report's (read here, proven by the chain in d).
        succ_measure = boot_rep["measurement"]
        verdict = handover_approval.check_approval(
            approval_bytes, approval_sig, approval_pubkey, own_measurement, succ_measure,
            hotel, chip_id, clock(), highest_release, own_report_id,
        )
        if verdict != "ok":
            return verdict, "approval refused"
        if not hmac.compare_digest(boot_rep["chip_id"].hex(), chip_id):
            return "chip_mismatch", "successor runs on another chip"
        # d. The AMD chain, VMPL, policy bits and TCB floor, on both reports.
        try:
            fresh_rep = _check_report(fresh, certs, ark_sha256, min_tcb, "fresh report")
            _check_report(boot, certs, ark_sha256, min_tcb, "boot report")
        except vr.Fail as exc:
            return "attestation_invalid", str(exc)
        except Exception:  # noqa: BLE001
            return "attestation_invalid", "attestation check failed"
        if fresh_rep["measurement"] != succ_measure or fresh_rep["chip_id"] != boot_rep["chip_id"]:
            return "attestation_invalid", "fresh report is not from the boot report's guest"
        # f (before e0, so the statement is only over a valid key). The key the wrap will go to.
        if _low_order(successor_pubkey):
            return "key_invalid", "successor key is not a valid X25519 key"
        # e0. The successor key is trusted only through the boot binding and the statement it signed.
        receipt_key = _binding_check(binding_bytes, boot_rep, hotel)
        if receipt_key is None:
            return "binding_mismatch", "boot REPORT_DATA does not commit to the binding"
        try:
            if len(nonce) != 32 or len(successor_pubkey) != 32 or len(statement_sig) != 64:
                raise ValueError
            receipt_key.verify(bytes(statement_sig), statement_bytes(hotel, nonce, successor_pubkey))
        except Exception:  # noqa: BLE001
            return "statement_invalid", "successor statement signature refused"
        # e. The challenge: REPORT_DATA binds hotel, successor key and nonce; REPORT_ID ties fresh to boot.
        want = handover_challenge.report_data(hotel, bytes(successor_pubkey), nonce)
        if not hmac.compare_digest(fresh_rep["report_data"], want):
            return "challenge_mismatch", "fresh REPORT_DATA is not the challenge value"
        if not hmac.compare_digest(fresh[REPORT_ID], boot[REPORT_ID]):
            return "challenge_mismatch", "fresh REPORT_ID differs from the boot report"
        return "ok", {"hotel": hotel, "successor_measurement": succ_measure,
                      "release": _release(approval_bytes),
                      "successor_pubkey": bytes(successor_pubkey), "nonce": bytes(nonce)}
    except Exception:  # noqa: BLE001 - fail closed
        return "attestation_invalid", "handover check failed"


def _release(approval_bytes: bytes) -> int:
    import json

    return json.loads(bytes(approval_bytes).decode("utf-8"))["release"]
