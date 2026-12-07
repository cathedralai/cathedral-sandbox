"""Fail-closed hardware attestation tests for cathedral.cvm_attest (F-07)."""

from __future__ import annotations

import base64
from types import SimpleNamespace

import pytest

from cathedral import cvm_attest
from cathedral.cvm_lifecycle import AttestationEvidence


def _tdx_evidence(measurement: str = "mrtd_allowed_1", nonce: str = "nonce-1") -> AttestationEvidence:
    return AttestationEvidence(
        quote_b64=base64.b64encode(b"fake-tdx-quote").decode("ascii"),
        measurement=measurement,
        nonce=nonce,
        issued_at=1_700_000_000.0,
        tee="tdx",
    )


def _snp_evidence(measurement: str = "snp_allowed_1", nonce: str = "nonce-2") -> AttestationEvidence:
    return AttestationEvidence(
        quote_b64=base64.b64encode(b"fake-snp-report").decode("ascii"),
        measurement=measurement,
        nonce=nonce,
        issued_at=1_700_000_000.0,
        tee="snp",
    )


def _valid_tdx_claims(ev: AttestationEvidence) -> dict:
    return {
        "intel_verified": True,
        "report_data_match": True,
        "report_data": cvm_attest.cvm_report_data(ev.nonce).hex(),
        "measurement": ev.measurement,
        "debug_enabled": False,
        "migratable": False,
        "collateral_current": True,
        "tcb_status": "UpToDate",
    }


def test_tdx_positive_control_uses_production_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    ev = _tdx_evidence()
    seen: dict = {}

    def fake_run(quote: bytes, *, production_mode: bool = False, expected_report_data: bytes | None = None):
        seen["production_mode"] = production_mode
        seen["expected_report_data"] = expected_report_data
        return _valid_tdx_claims(ev)

    monkeypatch.setenv("CATHEDRAL_TDX_VERIFY_CMD", "/usr/bin/qvl")
    monkeypatch.setenv("CATHEDRAL_CVM_ALLOWED_MEASUREMENTS", "mrtd_allowed_1,mrtd_allowed_2")
    monkeypatch.setattr("cathedral.verify._run_tdx_verifier", fake_run)

    assert cvm_attest.verify_hardware_evidence(ev) is None
    assert seen["production_mode"] is True
    assert seen["expected_report_data"] == cvm_attest.cvm_report_data(ev.nonce)


def test_tdx_refuses_without_measurement_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    ev = _tdx_evidence()
    monkeypatch.setenv("CATHEDRAL_TDX_VERIFY_CMD", "/usr/bin/qvl")
    monkeypatch.delenv("CATHEDRAL_CVM_ALLOWED_MEASUREMENTS", raising=False)
    assert cvm_attest.verify_hardware_evidence(ev) == "measurement_allowlist_not_configured"


def test_tdx_refuses_unallowlisted_measurement(monkeypatch: pytest.MonkeyPatch) -> None:
    ev = _tdx_evidence(measurement="mrtd_attacker")
    monkeypatch.setenv("CATHEDRAL_TDX_VERIFY_CMD", "/usr/bin/qvl")
    monkeypatch.setenv("CATHEDRAL_CVM_ALLOWED_MEASUREMENTS", "mrtd_allowed_1")
    assert cvm_attest.verify_hardware_evidence(ev) == "measurement_not_allowed"


@pytest.mark.parametrize(
    "override,expected_reason",
    [
        ({"report_data": None}, "tdx_report_data_missing"),
        ({"report_data_match": False}, "tdx_report_data_unverified"),
        ({"report_data_match": None}, "tdx_report_data_unverified"),
        ({"report_data": "00" * 64}, "nonce_report_data_mismatch"),
        ({"debug_enabled": True}, "tdx_debug_enabled_or_unknown"),
        ({"debug_enabled": None}, "tdx_debug_enabled_or_unknown"),
        ({"debug": True}, "tdx_debug_enabled_or_unknown"),
        ({"td_debug": True}, "tdx_debug_enabled_or_unknown"),
        ({"migratable": True}, "tdx_migratable_not_allowed"),
        ({"collateral_current": False}, "tdx_collateral_not_current"),
        ({"collateral_current": None}, "tdx_collateral_not_current"),
        ({"tcb_status": "Revoked"}, "tdx_tcb_revoked"),
        ({"intel_verified": False}, "tdx_not_intel_verified"),
    ],
)
def test_tdx_fails_closed_on_missing_or_unsafe_claims(
    monkeypatch: pytest.MonkeyPatch,
    override: dict,
    expected_reason: str,
) -> None:
    ev = _tdx_evidence()
    claims = _valid_tdx_claims(ev)
    for k, v in override.items():
        if v is None:
            claims.pop(k, None)
        else:
            claims[k] = v

    monkeypatch.setenv("CATHEDRAL_TDX_VERIFY_CMD", "/usr/bin/qvl")
    monkeypatch.setenv("CATHEDRAL_CVM_ALLOWED_MEASUREMENTS", ev.measurement)
    monkeypatch.setattr("cathedral.verify._run_tdx_verifier", lambda *_a, **_kw: claims)

    assert cvm_attest.verify_hardware_evidence(ev) == expected_reason


def test_snp_positive_control_and_allowlist_enforcement(monkeypatch: pytest.MonkeyPatch) -> None:
    ev = _snp_evidence()
    seen_policy: dict = {}

    def fake_verify_snp(report, expected, policy, *, raise_on_verifier_unavailable=False):
        seen_policy["allowed"] = policy.allowed_measurements
        seen_policy["min_tcb"] = policy.min_tcb
        seen_policy["raise_flag"] = raise_on_verifier_unavailable
        return SimpleNamespace(chain_verified=True, measurement=ev.measurement)

    monkeypatch.setenv("CATHEDRAL_SNPGUEST", "/usr/bin/snpguest")
    monkeypatch.setenv("CATHEDRAL_CVM_SNP_MIN_TCB", "42")
    monkeypatch.setattr("cathedral.verify.snp.verify_snp_report_data", fake_verify_snp)

    # Without allowlist -> fails closed before invoking verifier
    monkeypatch.delenv("CATHEDRAL_CVM_ALLOWED_MEASUREMENTS", raising=False)
    assert cvm_attest.verify_hardware_evidence(ev) == "measurement_allowlist_not_configured"

    # With allowlist not containing evidence -> rejected
    monkeypatch.setenv("CATHEDRAL_CVM_ALLOWED_MEASUREMENTS", "other_measurement")
    assert cvm_attest.verify_hardware_evidence(ev) == "measurement_not_allowed"

    # Positive control with allowlist containing evidence -> passes with operator policy
    monkeypatch.setenv("CATHEDRAL_CVM_ALLOWED_MEASUREMENTS", f"{ev.measurement},extra_m")
    assert cvm_attest.verify_hardware_evidence(ev) is None
    assert seen_policy["allowed"] == frozenset({ev.measurement, "extra_m"})
    assert seen_policy["min_tcb"] == 42
    assert seen_policy["raise_flag"] is True
