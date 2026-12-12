#!/usr/bin/env python3
"""Offline audit of one archived sealed hotel admission (Wave 3A, SEC-07 F6).

    python3 verify_audit_bundle.py verify-bundle --offline BUNDLE_DIR

An auditor (a customer, an external reviewer, Cathedral itself after an
incident) gets one folder and checks it with no network access at all:

    BUNDLE_DIR/
      manifest.json        {"schema": "cathedral_audit_bundle_v1", "hotel": "<id>",
                            "at": "YYYY-MM-DDTHH:MM:SSZ",     the admission time
                            "list_schema": "v1" | "v2",
                            "ark_sha256": ["<sha256 of the ARK DER>", ...]}
      attestation.json     the hotel's GET /room/attestation answer
      certs.json           {"vcek": b64 DER, "ask": b64 DER, "ark": b64 DER}
      approved-list.json   the signed sealed hotel list in force at "at"
      pins.json            optional: cathedral_sealed_hotels_pins_v1 (else the
                           pins built into verify_sealed_hotels.py)
      ark.crl              optional: the AMD ARK-signed CRL (DER) of that time

It runs the same code a live check runs (verify_receipts.py and
verify_sealed_hotels.py next to this file):

  1. the attestation: binding hash, REPORT_DATA, measurement, chip, TCB,
     HOST_DATA and policy agree; no debug, no migration agent, VMPL 0;
  2. the AMD chain from certs.json only (no KDS fetch): ARK pinned (Milan,
     Genoa or Turin), ARK -> ASK -> VCEK, VCEK hwID and TCB match, report
     signature;
  3. with ark.crl: the CRL is signed by the ARK, current at "at", and does not
     revoke the ASK; the certificates are valid at "at";
  4. the signed list at "at": signatures, pin windows, validity, 24 h age;
     the hotel is listed with this chip and measurement; for v2, the signed
     generation is the report's processor, the TCB reaches the signed floor,
     and each --require-capability is signed true.

--offline is required and means exactly that: a bundle that would need a
fetch (no certs.json) fails rather than reaching out. Exit 0 and a JSON
verdict PASS, or exit 1 and FAIL with the first refused check.
"""

from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import os
import sys
from datetime import datetime, timezone

MANIFEST_SCHEMA = "cathedral_audit_bundle_v1"
MANIFEST_KEYS = {"schema", "hotel", "at", "list_schema", "ark_sha256"}
MAX_FILE = 1024 * 1024
HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class BundleError(Exception):
    pass


def _read(bundle: str, name: str, *, required: bool = True) -> bytes | None:
    path = os.path.join(bundle, name)
    if not os.path.exists(path):
        if required:
            raise BundleError(f"the bundle has no {name}")
        return None
    if os.path.islink(path) or not os.path.isfile(path):
        raise BundleError(f"{name} is not a regular file")
    with open(path, "rb") as handle:
        data = handle.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise BundleError(f"{name} exceeds {MAX_FILE} bytes")
    return data


def _json(data: bytes, name: str) -> dict:
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise BundleError(f"{name} is not UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise BundleError(f"{name} must be a JSON object")
    return value


def verify_bundle(bundle: str, *, refuse_v1: bool = False, require_capability: list[str] | None = None,
                  now: datetime | None = None) -> dict:
    vr = _load("cathedral_verify_receipts_bundle", "verify_receipts.py")
    vsh = vr.load_sealed_hotels()
    manifest = _json(_read(bundle, "manifest.json"), "manifest.json")
    if set(manifest) != MANIFEST_KEYS or manifest["schema"] != MANIFEST_SCHEMA:
        raise BundleError(f"manifest.json must be {MANIFEST_SCHEMA} with exactly {', '.join(sorted(MANIFEST_KEYS))}")
    if manifest["list_schema"] not in ("v1", "v2"):
        raise BundleError("manifest list_schema must be v1 or v2")
    pins = manifest["ark_sha256"]
    if (not isinstance(pins, list) or not pins
            or not all(isinstance(p, str) and len(p) == 64 and all(c in "0123456789abcdef" for c in p) for p in pins)):
        raise BundleError("manifest ark_sha256 must be a non-empty list of 64 lowercase hex pins")
    hotel = manifest["hotel"]
    if not isinstance(hotel, str) or not vsh.ID_RE.fullmatch(hotel):
        raise BundleError("manifest hotel is malformed")
    try:
        at = vsh.utc_time(manifest["at"], "manifest at")
    except vsh.Refused as exc:
        raise BundleError(str(exc)) from exc
    att = _json(_read(bundle, "attestation.json"), "attestation.json")
    if not os.path.exists(os.path.join(bundle, "certs.json")):
        raise BundleError("the bundle has no certs.json; --offline never fetches the AMD chain")
    certs = _json(_read(bundle, "certs.json"), "certs.json")
    if set(certs) != {"vcek", "ask", "ark"}:
        raise BundleError("certs.json must hold exactly vcek, ask and ark (base64 DER); --offline never fetches")
    crl = _read(bundle, "ark.crl", required=False)
    list_path = os.path.join(bundle, "approved-list.json")
    _read(bundle, "approved-list.json")
    pins_path = os.path.join(bundle, "pins.json") if os.path.exists(os.path.join(bundle, "pins.json")) else None

    try:
        out = vr.verify_attestation(att, None, None, "", pins, False, certs=certs)
        report = base64.b64decode(att["report_b64"])
        rep = vr.parse_report(report)
        if crl is not None:
            vcek_c, ask_c, ark_c = vr.load_bundle_certs(certs)
            out["amd"]["certificate_status"] = vr.verify_certificate_status(ark_c, ask_c, vcek_c, crl, when=at)
        opts = {"path": list_path, "pins": pins_path, "at": manifest["at"], "previous_release": None,
                "previous_digest": None, "require_release": False, "hotel": hotel,
                "schema": manifest["list_schema"], "require_capability": list(require_capability or []),
                "refuse_v1": refuse_v1}
        listed = vr.check_approved_list(opts, report, rep, att.get("binding"))
    except vr.Fail as exc:
        raise BundleError(str(exc)) from exc
    except (KeyError, TypeError, ValueError) as exc:
        raise BundleError(f"malformed bundle content ({type(exc).__name__})") from exc
    return {"hotel": hotel, "at": manifest["at"], "attestation": out, "approved_list": listed,
            "ark_crl": "checked at the admission time" if crl is not None else "not in the bundle (not checked)",
            "network": "none (offline)"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline audit of an archived sealed hotel admission.")
    sub = parser.add_subparsers(dest="command", required=True)
    vb = sub.add_parser("verify-bundle", help="check one audit bundle folder with no network")
    vb.add_argument("bundle", help="the bundle folder")
    vb.add_argument("--offline", action="store_true", help="required: never fetch anything")
    vb.add_argument("--refuse-v1", action="store_true", help="refuse a cathedral_sealed_hotels_v1 list")
    vb.add_argument("--require-capability", action="append", default=[],
                    choices=("sealed_exec", "sealed_secrets", "guest_tls", "sealed_stream"),
                    help="list v2: the hotel must be signed for this capability; repeat")
    args = parser.parse_args(argv)
    if not args.offline:
        parser.error("verify-bundle runs only with --offline (an audit bundle carries everything it needs)")
    try:
        result = verify_bundle(args.bundle, refuse_v1=args.refuse_v1, require_capability=args.require_capability)
    except (BundleError, OSError) as exc:
        print(json.dumps({"verdict": "FAIL", "reason": str(exc)}))
        return 1
    print(json.dumps({"verdict": "PASS", **result}, indent=1, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
