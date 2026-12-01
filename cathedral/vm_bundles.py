"""The signed VM bundle list, a second signed file beside the sealed hotels list.

Same owner key and pin file, its own schema, so a hotels verifier refuses this
file and this verifier refuses a hotels file. Readers: the broker's premade VM
bundle check (broker/vm_pool_bundles_signed.go).
"""

from __future__ import annotations

import base64
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cathedral.sealed_hotels import (
    SealedHotelsError,
    KeyPin,
    canonical_json,
    canonical_signed_bytes,
    envelope_digest,
    format_time,
    parse_time,
    strict_json,
)
from cathedral.signer import Signer, SignerError

SCHEMA = "cathedral_vm_bundles_v1"
MAX_ENVELOPE_BYTES = 16 * 1024
MAX_BUNDLES = 32
MAX_LIFETIME = timedelta(days=14)
MAX_FUTURE_SKEW = timedelta(minutes=5)
MAX_RELEASE = 2**63 - 1

_KEY_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
_BUNDLE_RE = re.compile(r"^[0-9a-f]{64}$")


class VMBundlesError(ValueError):
    """Raised for any error in the VM bundles module."""


@dataclass(frozen=True)
class VMBundlesRelease:
    release: int
    generated_at: datetime
    valid_from: datetime
    valid_until: datetime
    key_id: str
    key_fingerprint: str
    bundles: tuple[str, ...]
    digest: str
    envelope_bytes: bytes


def _check_times(
    *,
    generated_at: datetime,
    valid_from: datetime,
    valid_until: datetime,
) -> None:
    if valid_from >= valid_until:
        raise VMBundlesError("valid_from must be before valid_until")
    if generated_at >= valid_until:
        raise VMBundlesError("generated_at must be before valid_until")
    if valid_until - generated_at > MAX_LIFETIME:
        raise VMBundlesError("lifetime exceeds 14 days")


def _format(when: datetime) -> str:
    try:
        return format_time(when)
    except SealedHotelsError as exc:
        raise VMBundlesError(str(exc)) from exc


def _parse(value: object, name: str) -> datetime:
    try:
        return parse_time(value, name)
    except SealedHotelsError as exc:
        raise VMBundlesError(str(exc)) from exc


def _check_bundles(bundles: Iterable[str]) -> tuple[str, ...]:
    result = tuple(bundles)
    if not result:
        raise VMBundlesError("bundles must not be empty")
    if len(result) > MAX_BUNDLES:
        raise VMBundlesError("too many bundles")
    for bundle in result:
        if not _BUNDLE_RE.match(bundle):
            raise VMBundlesError("malformed bundle id")
    if any(a >= b for a, b in zip(result, result[1:])):
        raise VMBundlesError("bundles must be strictly ascending")
    return result


def build_unsigned(
    *,
    release: int,
    generated_at: datetime,
    valid_from: datetime,
    valid_until: datetime,
    key_id: str,
    bundles: Iterable[str],
) -> dict[str, object]:
    if isinstance(release, bool) or not isinstance(release, int):
        raise VMBundlesError("release must be an int")
    if not 1 <= release <= MAX_RELEASE:
        raise VMBundlesError("release out of range")
    if not _KEY_ID_RE.match(key_id):
        raise VMBundlesError("malformed key id")
    _check_times(
        generated_at=generated_at,
        valid_from=valid_from,
        valid_until=valid_until,
    )
    sorted_bundles = _check_bundles(sorted(bundles))
    return {
        "schema": SCHEMA,
        "release": release,
        "generated_at": _format(generated_at),
        "valid_from": _format(valid_from),
        "valid_until": _format(valid_until),
        "key_id": key_id,
        "bundles": list(sorted_bundles),
    }


def sign_envelope(unsigned_document: Mapping[str, object], signer: Signer) -> bytes:
    if "signature" in unsigned_document:
        raise VMBundlesError("document already has a signature")
    if unsigned_document.get("key_id") != signer.key_id:
        raise VMBundlesError("key id does not match signer")
    try:
        signature = signer.sign(canonical_signed_bytes(unsigned_document))
    except (SignerError, SealedHotelsError) as exc:
        raise VMBundlesError(str(exc)) from exc
    document = dict(unsigned_document)
    document["signature"] = {
        "algorithm": "ed25519",
        "value_base64": base64.b64encode(signature).decode("ascii"),
    }
    return canonical_json(document)


def _parse_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise VMBundlesError(f"{name} must be an int")
    return value


def _parse_bundles(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise VMBundlesError("bundles must be a list")
    if not 1 <= len(value) <= MAX_BUNDLES:
        raise VMBundlesError("bundles count out of range")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not _BUNDLE_RE.match(item):
            raise VMBundlesError("malformed bundle id")
        result.append(item)
    if any(a >= b for a, b in zip(result, result[1:])):
        raise VMBundlesError("bundles must be strictly ascending")
    return tuple(result)


def verify_envelope(
    envelope_bytes: bytes,
    pins: Mapping[str, KeyPin],
    *,
    now: datetime | None = None,
) -> VMBundlesRelease:
    if now is None:
        now = datetime.now(UTC)
    if now.tzinfo is None or now.utcoffset() != timedelta(0):
        raise VMBundlesError("now must be UTC")
    try:
        document = strict_json(
            envelope_bytes, limit=MAX_ENVELOPE_BYTES, what="VM bundles envelope"
        )
    except SealedHotelsError as exc:
        raise VMBundlesError(str(exc)) from exc

    expected_keys = {
        "schema",
        "release",
        "generated_at",
        "valid_from",
        "valid_until",
        "key_id",
        "bundles",
        "signature",
    }
    if set(document) != expected_keys:
        raise VMBundlesError("envelope fields wrong")
    if document.get("schema") != SCHEMA:
        raise VMBundlesError("envelope schema is unsupported")
    if canonical_json(document) != envelope_bytes:
        raise VMBundlesError("envelope bytes are not canonical JSON")

    release = _parse_int(document["release"], "release")
    if not 1 <= release <= MAX_RELEASE:
        raise VMBundlesError("release out of range")
    key_id = document["key_id"]
    if not isinstance(key_id, str) or not _KEY_ID_RE.match(key_id):
        raise VMBundlesError("malformed key id")
    if key_id not in pins:
        raise VMBundlesError(f"key {key_id} is not pinned")
    pin = pins[key_id]

    signature = document["signature"]
    if not isinstance(signature, dict) or set(signature) != {"algorithm", "value_base64"}:
        raise VMBundlesError("signature object is invalid")
    if signature.get("algorithm") != "ed25519":
        raise VMBundlesError("unsupported signature algorithm")
    value = signature.get("value_base64")
    if not isinstance(value, str):
        raise VMBundlesError("signature value must be a string")
    try:
        sig_bytes = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise VMBundlesError("malformed signature base64") from exc
    if len(sig_bytes) != 64 or base64.b64encode(sig_bytes).decode("ascii") != value:
        raise VMBundlesError("signature must be 64 bytes in canonical base64")

    try:
        Ed25519PublicKey.from_public_bytes(pin.public_key).verify(sig_bytes, canonical_signed_bytes(document))
    except (InvalidSignature, ValueError) as exc:
        raise VMBundlesError("signature verification failed") from exc

    generated_at = _parse(document["generated_at"], "generated_at")
    valid_from = _parse(document["valid_from"], "valid_from")
    valid_until = _parse(document["valid_until"], "valid_until")
    _check_times(
        generated_at=generated_at,
        valid_from=valid_from,
        valid_until=valid_until,
    )
    if generated_at > now + MAX_FUTURE_SKEW:
        raise VMBundlesError("generated_at is in the future")
    if not pin.contains(generated_at) or not pin.contains(now):
        raise VMBundlesError("key is not valid at the required time")
    if now < valid_from:
        raise VMBundlesError("release is not yet valid")
    if now >= valid_until:
        raise VMBundlesError("release has expired")

    bundles = _parse_bundles(document["bundles"])
    return VMBundlesRelease(
        release=release,
        generated_at=generated_at,
        valid_from=valid_from,
        valid_until=valid_until,
        key_id=key_id,
        key_fingerprint=pin.fingerprint,
        bundles=bundles,
        digest=envelope_digest(envelope_bytes),
        envelope_bytes=envelope_bytes,
    )


__all__ = [
    "SCHEMA",
    "MAX_ENVELOPE_BYTES",
    "MAX_BUNDLES",
    "MAX_LIFETIME",
    "MAX_FUTURE_SKEW",
    "MAX_RELEASE",
    "VMBundlesError",
    "VMBundlesRelease",
    "build_unsigned",
    "sign_envelope",
    "verify_envelope",
]
