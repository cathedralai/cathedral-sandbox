"""verify_receipts.py --strict-report (found by Bolt): VMPL 0 and a version 3+ report on every attestation, not
only under --min-tcb or --approved-list. Off by default: without the flag a VMPL 1 or version 2 report passes the
plain check as before."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("verify_receipts_strict_report", ROOT / "room-kit" / "verify_receipts.py")
vr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vr)


def _canonical(doc: dict) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _attestation(version: int = 3, vmpl: int = 0) -> dict:
    binding = {"schema": "cathedral_sealed_hotel_binding_v1", "hotel": "room-a", "receipt_key_ed25519_b64": "AA==",
               "measurement": "ab" * 48, "chip_id": "ef" * 64, "reported_tcb": "01" * 8,
               "host_data": "cd" * 32, "policy": hex(0x30000), "kernel_cmdline": "rdinit=/init"}
    bsha = hashlib.sha256(_canonical(binding)).hexdigest()
    report = bytearray(0x4A0)
    report[0:4] = version.to_bytes(4, "little")
    report[0x08:0x10] = (0x30000).to_bytes(8, "little")
    report[0x30:0x34] = vmpl.to_bytes(4, "little")
    report[0x50:0x90] = bytes.fromhex(bsha) + bytes(32)
    report[0x90:0xC0] = bytes.fromhex("ab" * 48)
    report[0xC0:0xE0] = bytes.fromhex("cd" * 32)
    report[0x180:0x188] = bytes.fromhex("01" * 8)
    report[0x1A0:0x1E0] = bytes.fromhex("ef" * 64)
    return {"binding": binding, "binding_sha256": bsha, "report_b64": base64.b64encode(bytes(report)).decode()}


def _check(att: dict, tmp_path, strict: bool) -> dict:
    return vr.verify_attestation(att, None, None, str(tmp_path), None, True, strict_report=strict)


def test_a_good_report_passes_strict(tmp_path):
    assert _check(_attestation(), tmp_path, True)["report_version"] == 3


@pytest.mark.parametrize("version,vmpl,message", [
    (3, 1, "strict report: the report is from VMPL 1, not VMPL 0"),
    (3, 3, "strict report: the report is from VMPL 3, not VMPL 0"),
    (2, 0, "strict report: report version 2 has no CPUID fields"),
])
def test_strict_refuses_vmpl_and_old_versions(version, vmpl, message, tmp_path):
    att = _attestation(version, vmpl)
    with pytest.raises(vr.Fail) as exc:
        _check(att, tmp_path, True)
    assert str(exc.value).startswith(message)
    if vmpl:
        # Wave 3A (SEC-07): VMPL 0 is required without the flag too.
        with pytest.raises(vr.Fail, match=f"the report is from VMPL {vmpl}, not VMPL 0"):
            _check(att, tmp_path, False)
    else:
        # Default off: a version 2 report at VMPL 0 passes the plain check, as before.
        assert _check(att, tmp_path, False)["measurement"] == "ab" * 48


def test_strict_report_on_a_fresh_report(tmp_path):
    report = bytearray(base64.b64decode(_attestation(3, 2)["report_b64"]))
    report[0x50:0x90] = bytes(64)
    answer = {"report_b64": base64.b64encode(bytes(report)).decode()}
    with pytest.raises(vr.Fail) as exc:
        vr.verify_fresh_report(answer, "00" * 64, None, str(tmp_path), None, strict_report=True)
    assert "VMPL 2" in str(exc.value)
    # Without the flag the check goes on to the pinned chain, which this test does not give.
    with pytest.raises(vr.Fail) as exc:
        vr.verify_fresh_report(answer, "00" * 64, None, str(tmp_path), None)
    assert "--ark-sha256" in str(exc.value)


# -- the command line, on reports the synthetic Genoa chain signs (tests/snp_floor_support.py) -------------------

import snp_floor_support as s  # noqa: E402

LEVEL1 = ROOT / "tests" / "fixtures" / "old_lists" / "cases" / "hotel_level1_list" / "attestation_doc.json"


def test_cli_strict_report_passes_vmpl_0_and_refuses_vmpl_1(tmp_path):
    code, out, err = s.run(tmp_path, s.attestation(tmp_path / "cache"), "--strict-report")
    assert (code, out["verdict"]) == (0, "PASS"), (out, err)
    code, out, err = s.run(tmp_path, s.attestation(tmp_path / "cache", vmpl=1), "--strict-report")
    assert (code, out["verdict"]) == (1, "FAIL") and "VMPL 1" in out["reason"], (out, err)
    code, out, err = s.run(tmp_path, s.attestation(tmp_path / "cache", vmpl=1))
    # Wave 3A (SEC-07): VMPL 0 is required on every attestation, with or without --strict-report.
    assert (code, out["verdict"]) == (1, "FAIL") and out["reason"] == "the report is from VMPL 1, not VMPL 0", (out, err)


def test_cli_strict_report_refuses_a_level_1_answer(tmp_path):
    """Review (Bolt): --strict-report alone asks for an SEV-SNP report, so a level 1 answer fails."""
    att = json.loads(LEVEL1.read_text())
    code, out, err = s.run(tmp_path, att, "--strict-report", pin=False)
    assert (code, out["verdict"]) == (1, "FAIL"), (out, err)
    assert out["reason"] == "the hotel answered a level 1 (unsealed) binding; an SEV-SNP attestation was asked for"


def test_cli_strict_report_on_a_fresh_report(tmp_path):
    code, out, err = s.run_fresh(tmp_path, "--strict-report", vmpl=2)
    assert (code, out["verdict"]) == (1, "FAIL") and "VMPL 2" in out["reason"], (out, err)


def test_cli_oneshot_refuses_strict_report(tmp_path):
    """Review (Bolt): --oneshot does not run it, so it is refused rather than ignored."""
    proc = subprocess.run([sys.executable, str(ROOT / "room-kit" / "verify_receipts.py"), "--oneshot",
                           str(tmp_path / "x.json"), "--strict-report"], capture_output=True, text=True, check=False)
    assert proc.returncode == 2 and "--strict-report" in proc.stderr
