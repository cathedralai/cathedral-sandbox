#!/usr/bin/python3
"""Host/mailbox helpers for Option A data-key handover (switched OFF).

Phase 2 steps 2 and 5 of docs/SEALED_DATA_VOLUME.md: the short rekey guest
writes an X25519 offer (+ SNP report) to a small mailbox disk; after M1 seals
the volume key, M2 writes the wrap back for the roll. This module is pure
format + IO helpers used by host tooling — it never enables handover by itself.
Enable only with SEALED_DATA_HANDOVER=1 on the measured guest.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

OFFER_NAME = "successor-offer.json"
REPORT_NAME = "successor-report.b64"
WRAP_NAME = "successor-wrap.json"
OFFER_SCHEMA = "cathedral_data_successor_offer_v1"
WRAP_SCHEMA = "cathedral_data_successor_wrap_v1"


def mailbox_dir(root: str | Path) -> Path:
    return Path(root)


def write_offer(root: str | Path, *, hotel: str, x25519_public_b64: str, extra: dict | None = None) -> Path:
    """M2 writes its offer into the mailbox before posting to M1."""
    offer: dict[str, Any] = {
        "schema": OFFER_SCHEMA,
        "hotel": hotel,
        "x25519_public_b64": x25519_public_b64,
    }
    if extra:
        offer.update(extra)
    path = mailbox_dir(root) / OFFER_NAME
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(offer, separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def write_report_b64(root: str | Path, report_b64: str) -> Path:
    path = mailbox_dir(root) / REPORT_NAME
    path.write_text(report_b64.strip() + "\n", encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def read_offer_bundle(root: str | Path) -> dict[str, Any]:
    """Host reads M2's offer + report for the operator POST to M1."""
    root_p = mailbox_dir(root)
    offer = json.loads((root_p / OFFER_NAME).read_text(encoding="utf-8"))
    report_b64 = (root_p / REPORT_NAME).read_text(encoding="utf-8").strip()
    if offer.get("schema") != OFFER_SCHEMA:
        raise ValueError("unknown offer schema")
    return {"offer": offer, "report_b64": report_b64}


def write_wrap(root: str | Path, envelope: dict) -> Path:
    """M1/host drops the sealed envelope into the mailbox for M2 to open."""
    doc = {"schema": WRAP_SCHEMA, "envelope": envelope}
    path = mailbox_dir(root) / WRAP_NAME
    path.write_text(json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def read_wrap(root: str | Path) -> dict:
    doc = json.loads((mailbox_dir(root) / WRAP_NAME).read_text(encoding="utf-8"))
    if doc.get("schema") != WRAP_SCHEMA:
        raise ValueError("unknown wrap schema")
    env = doc.get("envelope")
    if not isinstance(env, dict):
        raise ValueError("wrap.envelope required")
    return env


def rekey_mode_on(env: dict | None = None) -> bool:
    """fw_cfg / env flag: short rekey guest never starts the hotel."""
    src = env if env is not None else os.environ
    return str(src.get("SEALED_REKEY_MODE", "0")).strip() == "1"
