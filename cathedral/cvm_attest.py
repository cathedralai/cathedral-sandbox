"""Hardware quote gate for Confidential CVM — wraps Cathedral TDX/SNP verifiers.

Never admits tdx/snp without a configured vendor verifier. Reference evidence stays
on the separate `ref.` path in :mod:`cathedral.cvm_lifecycle`.
"""

from __future__ import annotations

import base64
import hashlib
import os
from collections.abc import Iterable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from cathedral.cvm_lifecycle import AttestationEvidence


def cvm_report_data(nonce: str) -> bytes:
    """64-byte REPORT_DATA binding for CVM challenges (nonce → digest, zero-padded)."""
    digest = hashlib.sha256(f"cathedral.cvm.nonce.v1:{nonce}".encode("utf-8")).digest()
    return digest + b"\x00" * (64 - len(digest))


def _configured_allowed_measurements(
    allowed_measurements: Iterable[str] | None = None,
) -> frozenset[str]:
    if allowed_measurements is not None:
        return frozenset(m.strip() for m in allowed_measurements if m and m.strip())
    raw = os.environ.get("CATHEDRAL_CVM_ALLOWED_MEASUREMENTS", "")
    return frozenset(m.strip() for m in raw.split(",") if m.strip())


def _configured_snp_min_tcb(min_tcb: int | None = None) -> int:
    if min_tcb is not None:
        return max(0, int(min_tcb))
    raw = (os.environ.get("CATHEDRAL_CVM_SNP_MIN_TCB") or "").strip()
    if not raw:
        return 0
    return max(0, int(raw, 0))


def verify_hardware_evidence(
    evidence: AttestationEvidence,
    *,
    allowed_measurements: Iterable[str] | None = None,
    snp_min_tcb: int | None = None,
) -> str | None:
    """Return a reject reason, or ``None`` when the quote is admitted."""
    tee = evidence.tee
    if tee == "tdx":
        return _verify_tdx(evidence, allowed_measurements=allowed_measurements)
    if tee == "snp":
        return _verify_snp(
            evidence,
            allowed_measurements=allowed_measurements,
            snp_min_tcb=snp_min_tcb,
        )
    return "unsupported_tee"


def _decode_quote(quote_b64: str) -> bytes | str:
    try:
        raw = base64.b64decode(quote_b64, validate=True)
    except Exception:
        return "invalid_quote_encoding"
    if not raw:
        return "empty_quote"
    return raw


def _verify_tdx(
    evidence: AttestationEvidence,
    *,
    allowed_measurements: Iterable[str] | None = None,
) -> str | None:
    if not os.environ.get("CATHEDRAL_TDX_VERIFY_CMD"):
        return "tee_verification_unavailable"
    quote = _decode_quote(evidence.quote_b64)
    if isinstance(quote, str):
        return quote
    allowed = _configured_allowed_measurements(allowed_measurements)
    if not allowed:
        return "measurement_allowlist_not_configured"
    if evidence.measurement not in allowed:
        return "measurement_not_allowed"
    expected = cvm_report_data(evidence.nonce)
    # Import lazy so unit tests without verifier deps stay light.
    from cathedral.verify import _run_tdx_verifier

    try:
        claims = _run_tdx_verifier(
            quote,
            production_mode=True,
            expected_report_data=expected,
        )
    except NotImplementedError:
        return "tee_verification_unavailable"
    except Exception:
        return "tdx_verifier_error"
    if not claims:
        return "tdx_verifier_rejected"
    if claims.get("intel_verified") is not True:
        return "tdx_not_intel_verified"
    if claims.get("report_data_match") is not True:
        return "tdx_report_data_unverified"
    if claims.get("debug_enabled") is not False:
        return "tdx_debug_enabled_or_unknown"
    if claims.get("debug") is True or claims.get("td_debug") is True:
        return "tdx_debug_enabled_or_unknown"
    if claims.get("migratable") is True:
        return "tdx_migratable_not_allowed"
    if claims.get("collateral_current") is not True:
        return "tdx_collateral_not_current"
    tcb_status = claims.get("tcb_status") or claims.get("tdx_tcb_status")
    if tcb_status == "Revoked":
        return "tdx_tcb_revoked"
    measurement = (
        claims.get("measurement")
        or claims.get("mrtd")
        or claims.get("td_measurement")
    )
    if not isinstance(measurement, str) or measurement != evidence.measurement:
        return "measurement_mismatch"
    if measurement not in allowed:
        return "measurement_not_allowed"
    # Fail closed: verifier MUST return report_data matching the CVM nonce binding.
    report_data = claims.get("report_data")
    if report_data is None:
        return "tdx_report_data_missing"
    if isinstance(report_data, str):
        try:
            if len(report_data) == 128 and all(
                c in "0123456789abcdefABCDEF" for c in report_data
            ):
                actual = bytes.fromhex(report_data)
            else:
                actual = base64.b64decode(report_data, validate=True)
        except Exception:
            return "tdx_report_data_unreadable"
    elif isinstance(report_data, (bytes, bytearray)):
        actual = bytes(report_data)
    else:
        return "tdx_report_data_unreadable"
    if actual != expected:
        return "nonce_report_data_mismatch"
    return None


def _verify_snp(
    evidence: AttestationEvidence,
    *,
    allowed_measurements: Iterable[str] | None = None,
    snp_min_tcb: int | None = None,
) -> str | None:
    # snpguest must be configured; otherwise refuse (no structure-only admit).
    if not (
        os.environ.get("CATHEDRAL_SNPGUEST")
        or os.environ.get("CATHEDRAL_SNP_VERIFY_CMD")
    ):
        # Also accept PATH snpguest — verify_snp_report_data looks it up.
        import shutil

        if shutil.which("snpguest") is None:
            return "tee_verification_unavailable"
    quote = _decode_quote(evidence.quote_b64)
    if isinstance(quote, str):
        return quote
    allowed = _configured_allowed_measurements(allowed_measurements)
    if not allowed:
        return "measurement_allowlist_not_configured"
    if evidence.measurement not in allowed:
        return "measurement_not_allowed"
    try:
        min_tcb = _configured_snp_min_tcb(snp_min_tcb)
    except ValueError:
        return "invalid_snp_min_tcb"
    from cathedral.common import Policy
    from cathedral.verify.snp import verify_snp_report_data

    policy = Policy(allowed_measurements=allowed, min_tcb=min_tcb)
    expected = cvm_report_data(evidence.nonce)
    try:
        attested = verify_snp_report_data(
            quote,
            expected,
            policy,
            raise_on_verifier_unavailable=True,
        )
    except Exception:
        return "snp_verifier_unavailable_or_error"
    if attested is None:
        return "snp_verifier_rejected"
    if not getattr(attested, "chain_verified", False):
        return "snp_chain_unverified"
    if attested.measurement != evidence.measurement or attested.measurement not in allowed:
        return "measurement_mismatch"
    return None


__all__ = ["cvm_report_data", "verify_hardware_evidence"]
