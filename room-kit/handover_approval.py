#!/usr/bin/env python3
"""Key-handover approval check (build step 1A, branch feature/key-handover-approval).

A guest asks: "may I receive the old guest's key?" The owner answers with a
signed approval document. This module checks that document. It never reads
the hotel-list key: the caller passes the pinned approval public key.

Document (canonical JSON: sorted keys, compact separators, ASCII), schema
"cathedral.keyhandover.approval/v2", detached Ed25519 signature over the
canonical bytes:
  schema, hotel, from_measurements (1 to 16, each 96 hex), from_report_id
  (64 lowercase hex, not all zeros: the SNP REPORT_ID of the one launch of the
  old guest that may hand over), to_measurement (96 hex), chip_ids (1 to 4,
  each 128 hex), release (int), not_before, not_after (YYYY-MM-DDTHH:MM:SSZ).
A v1 document (no from_report_id) is refused as approval_invalid.

The signature is checked over doc_bytes itself, and doc_bytes must equal the
canonical form of the parsed document (exact bytes). check_approval returns
"ok" or one short reason code, never raises on bad arguments, and never logs
or returns key bytes.
"""

from __future__ import annotations

import hmac
import json
import re
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SCHEMA = "cathedral.keyhandover.approval/v2"
MAX_WINDOW = timedelta(hours=48)  # the one place the window limit lives
MAX_BYTES = 16 * 1024
MAX_MEASUREMENTS = 16
MAX_CHIPS = 4
FIELDS = {
    "schema",
    "hotel",
    "from_measurements",
    "from_report_id",
    "to_measurement",
    "chip_ids",
    "release",
    "not_before",
    "not_after",
}
TIME_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
CHIP_RE = re.compile(r"^[0-9a-f]{128}$")
MEASUREMENT_RE = re.compile(r"^[0-9a-f]{96}$")
REPORT_ID_RE = re.compile(r"^[0-9a-f]{64}$")
HOTEL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")


class _Invalid(Exception):
    pass


def canonical(value) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise _Invalid
        out[key] = value
    return out


def _reject(_value):
    raise _Invalid


def _time(value) -> datetime:
    if not isinstance(value, str) or not TIME_RE.fullmatch(value):
        raise _Invalid
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        raise _Invalid from None


def _parse(doc_bytes: bytes) -> dict:
    if not isinstance(doc_bytes, (bytes, bytearray)) or len(doc_bytes) > MAX_BYTES:
        raise _Invalid
    try:
        doc = json.loads(
            bytes(doc_bytes).decode("utf-8"),
            object_pairs_hook=_no_duplicates,
            parse_float=_reject,
            parse_constant=_reject,
        )
    except _Invalid:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _Invalid from None
    if not isinstance(doc, dict) or set(doc) != FIELDS or doc["schema"] != SCHEMA:
        raise _Invalid
    release = doc["release"]
    if type(release) is not int or not 0 <= release < 2**63:
        raise _Invalid
    if not isinstance(doc["hotel"], str) or not HOTEL_RE.fullmatch(doc["hotel"]):
        raise _Invalid
    ms = doc["from_measurements"]
    if (
        not isinstance(ms, list)
        or not 1 <= len(ms) <= MAX_MEASUREMENTS
        or not all(isinstance(m, str) and MEASUREMENT_RE.fullmatch(m) for m in ms)
    ):
        raise _Invalid
    if not isinstance(doc["to_measurement"], str) or not MEASUREMENT_RE.fullmatch(
        doc["to_measurement"]
    ):
        raise _Invalid
    rid = doc["from_report_id"]
    if not isinstance(rid, str) or not REPORT_ID_RE.fullmatch(rid) or rid == "0" * 64:
        raise _Invalid
    chips = doc["chip_ids"]
    if (
        not isinstance(chips, list)
        or not 1 <= len(chips) <= MAX_CHIPS
        or not all(isinstance(c, str) and CHIP_RE.fullmatch(c) for c in chips)
    ):
        raise _Invalid
    return doc


def check_approval(
    doc_bytes: bytes,
    signature: bytes,
    pinned_pubkey: bytes,
    own_measurement: str,
    successor_measurement: str,
    own_hotel: str,
    own_chip: str,
    now: datetime,
    watermark: int,
    own_report_id: str,
) -> str:
    """Return "ok" or one of: approval_invalid, hotel_mismatch, source_unapproved,
    measurement_unapproved, chip_mismatch, boot_mismatch, window_invalid, release_stale.
    own_report_id is the old guest's own SNP REPORT_ID (64 hex); the approval must name it.
    Bad arguments return approval_invalid; this function does not raise."""
    try:
        if (
            not isinstance(signature, (bytes, bytearray))
            or len(signature) != 64
            or not isinstance(pinned_pubkey, (bytes, bytearray))
            or len(pinned_pubkey) != 32
            or not all(
                isinstance(a, str)
                for a in (
                    own_measurement,
                    successor_measurement,
                    own_hotel,
                    own_chip,
                    own_report_id,
                )
            )
            or not isinstance(now, datetime)
            or now.tzinfo is None
            or now.utcoffset() is None
            or type(watermark) is not int
        ):
            return "approval_invalid"
        doc = _parse(doc_bytes)
        if bytes(doc_bytes) != canonical(doc):
            return "approval_invalid"
        Ed25519PublicKey.from_public_bytes(bytes(pinned_pubkey)).verify(
            bytes(signature), bytes(doc_bytes)
        )
        start, end = _time(doc["not_before"]), _time(doc["not_after"])
        if doc["hotel"] != own_hotel:
            return "hotel_mismatch"
        if own_measurement not in doc["from_measurements"]:
            return "source_unapproved"
        if successor_measurement != doc["to_measurement"]:
            return "measurement_unapproved"
        if own_chip not in doc["chip_ids"]:
            return "chip_mismatch"
        if not hmac.compare_digest(own_report_id.encode(), doc["from_report_id"].encode()):
            return "boot_mismatch"
        if not start < end or end - start > MAX_WINDOW or not start <= now < end:
            return "window_invalid"
        if doc["release"] < watermark:
            return "release_stale"
        return "ok"
    except Exception:  # noqa: BLE001 - fail closed on anything unexpected
        return "approval_invalid"
