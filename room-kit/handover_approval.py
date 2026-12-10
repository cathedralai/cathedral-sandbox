#!/usr/bin/env python3
"""Key-handover approval check (build step 1A, branch feature/key-handover-approval).

A guest asks: "may I receive the old guest's key?" The owner answers with a
signed approval document. This module checks that document. It never reads
the hotel-list key: the caller passes the pinned approval public key.

Document (canonical JSON: sorted keys, compact separators, ASCII), schema
"cathedral.keyhandover.approval/v1", detached Ed25519 signature over the
canonical bytes:
  schema, release (int), hotel, chip (128 hex), measurements (list of 96 hex),
  valid_from, valid_until (YYYY-MM-DDTHH:MM:SSZ).

check_approval returns "ok" or one short reason code. It never logs or
returns key bytes.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SCHEMA = "cathedral.keyhandover.approval/v1"
MAX_WINDOW = timedelta(hours=48)  # the one place the window limit lives
MAX_BYTES = 16 * 1024
MAX_MEASUREMENTS = 16
FIELDS = {"schema", "release", "hotel", "chip", "measurements", "valid_from", "valid_until"}
TIME_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
CHIP_RE = re.compile(r"^[0-9a-f]{128}$")
MEASUREMENT_RE = re.compile(r"^[0-9a-f]{96}$")
HOTEL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")


class _Invalid(Exception):
    pass


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode(
        "ascii"
    )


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
    if not isinstance(doc["chip"], str) or not CHIP_RE.fullmatch(doc["chip"]):
        raise _Invalid
    ms = doc["measurements"]
    if (
        not isinstance(ms, list)
        or not 1 <= len(ms) <= MAX_MEASUREMENTS
        or not all(isinstance(m, str) and MEASUREMENT_RE.fullmatch(m) for m in ms)
    ):
        raise _Invalid
    return doc


def check_approval(
    doc_bytes: bytes,
    signature: bytes,
    pinned_pubkey: bytes,
    own_measurement: str,
    own_hotel: str,
    own_chip: str,
    now: datetime,
    watermark: int,
) -> str:
    """Return "ok" or one of: approval_invalid, hotel_mismatch, measurement_unapproved,
    chip_mismatch, window_invalid, release_stale."""
    try:
        doc = _parse(doc_bytes)
        public = Ed25519PublicKey.from_public_bytes(bytes(pinned_pubkey))
        public.verify(bytes(signature), canonical(doc))
        start, end = _time(doc["valid_from"]), _time(doc["valid_until"])
    except (_Invalid, InvalidSignature, ValueError, TypeError):
        return "approval_invalid"
    if doc["hotel"] != own_hotel:
        return "hotel_mismatch"
    if own_measurement not in doc["measurements"]:
        return "measurement_unapproved"
    if doc["chip"] != own_chip:
        return "chip_mismatch"
    if not start < end or end - start > MAX_WINDOW or not start <= now < end:
        return "window_invalid"
    if doc["release"] < watermark:
        return "release_stale"
    return "ok"
