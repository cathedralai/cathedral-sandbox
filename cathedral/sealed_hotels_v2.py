"""cathedral_sealed_hotels_v2: the signed sealed hotel list, KMS-sized and dual-key.

Wave 3A (SEC-08 A1, SEC-07 A3/A4). Format reference: docs/SEALED_HOTELS_V2.md.

What changes from v1 (cathedral/sealed_hotels.py, still readable):

- Signing input. v1 signs the whole canonical document, which caps a list
  at 4,096 bytes once the key lives in AWS KMS (``Sign`` with
  ``MessageType=RAW``). v2 signs a fixed 59-byte, domain-separated digest:

      b"cathedral_sealed_hotels_v2\\x00" (27 bytes) || SHA-256(canonical JSON
      of the document without ``signatures``) (32 bytes)

  so the list size no longer depends on the KMS limit, and a v2 signature
  can never be replayed as a v1 signature (or any other Cathedral
  signature) because v1 signs JSON that starts with ``{``.
- Several signatures. ``signatures`` is a list (1 to 4, sorted by
  ``key_id``). During a key rotation the publisher signs with the old
  local key and the new KMS key; a verifier that pins either key accepts
  the list. A signature by a pinned key that does not verify refuses the
  whole list; a signature by a key the verifier does not pin, or by a
  pinned key outside its window, is ignored. At least one signature must
  count.
- Per generation TCB floors (``min_tcb``: ``milan``, ``genoa``, ``turin``,
  every component named, 0 to 255) and, per hotel, the ``generation`` and
  signed ``capabilities`` (``sealed_exec``, ``sealed_secrets``,
  ``guest_tls``, ``sealed_stream``). Every hotel's generation must have a
  floor in the same list. A Turin CHIP_ID is 8 bytes followed by zeros.

Everything else is v1's rule: strict JSON, exact canonical bytes, closed
pin windows, ``valid_from`` / ``valid_until``, 24 h maximum age, and the
rollback / equivocation rule in ``check_successor``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import TYPE_CHECKING

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cathedral import sealed_hotels as v1
from cathedral.sealed_hotels import (
    MAX_ENVELOPE_BYTES,
    MAX_FUTURE_SKEW,
    MAX_HOTELS,
    MAX_MEASUREMENTS_PER_HOTEL,
    MAX_POLICY_AGE,
    KeyPin,
    SealedHotelsError,
    canonical_json,
    envelope_digest,
    format_time,
    parse_time,
    strict_json,
)

if TYPE_CHECKING:
    from cathedral.signer import Signer

SCHEMA = "cathedral_sealed_hotels_v2"
DOMAIN = b"cathedral_sealed_hotels_v2\x00"
SIGNING_INPUT_BYTES = len(DOMAIN) + 32  # 59
MAX_SIGNATURES = 4
GENERATIONS = ("milan", "genoa", "turin")
# TCB_VERSION components per generation (AMD 56860 tables 4 and 5); the same
# names as room-kit/verify_receipts.py TCB_COMPONENTS. Milan has Genoa's layout.
TCB_COMPONENTS: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        "milan": ("bl", "tee", "snp", "ucode"),
        "genoa": ("bl", "tee", "snp", "ucode"),
        "turin": ("fmc", "bl", "tee", "snp", "ucode"),
    }
)
CAPABILITIES = ("guest_tls", "sealed_exec", "sealed_secrets", "sealed_stream")

_TOP_LEVEL_KEYS = frozenset(
    {"schema", "release", "generated_at", "valid_from", "valid_until", "min_tcb", "hotels", "signatures"}
)
_HOTEL_KEYS = frozenset({"chip_id", "generation", "measurements", "capabilities"})
_SIGNATURE_KEYS = frozenset({"key_id", "algorithm", "value_base64"})
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
_CHIP_ID_RE = re.compile(r"^[0-9a-f]{128}$")
_MEASUREMENT_RE = re.compile(r"^[0-9a-f]{96}$")

assert SIGNING_INPUT_BYTES == 59


def signing_input(document: Mapping[str, object]) -> bytes:
    """The 59 bytes every v2 signature covers: domain || SHA-256(canonical unsigned document)."""
    unsigned = dict(document)
    unsigned.pop("signatures", None)
    return DOMAIN + hashlib.sha256(canonical_json(unsigned)).digest()


@dataclass(frozen=True)
class HotelEntryV2:
    chip_id: str
    generation: str
    measurements: tuple[str, ...]
    capabilities: Mapping[str, bool]


@dataclass(frozen=True)
class SealedHotelsReleaseV2:
    release: int
    generated_at: datetime
    valid_from: datetime
    valid_until: datetime
    key_ids: tuple[str, ...]  # pinned keys whose signature counted
    key_fingerprints: tuple[str, ...]
    min_tcb: Mapping[str, Mapping[str, int]]
    hotels: Mapping[str, HotelEntryV2]
    digest: str
    envelope_bytes: bytes
    schema: str = SCHEMA

    @property
    def key_id(self) -> str:
        """The first counted key (v1 callers read one key_id)."""
        return self.key_ids[0]

    def approves(self, hotel_id: str, chip_id: str, measurement: str) -> bool:
        entry = self.hotels.get(hotel_id)
        return entry is not None and entry.chip_id == chip_id and measurement in entry.measurements

    def capability(self, hotel_id: str, name: str) -> bool:
        """A signed capability flag; False for an unlisted hotel or an unknown name."""
        entry = self.hotels.get(hotel_id)
        return entry is not None and bool(entry.capabilities.get(name, False))

    def floor(self, hotel_id: str) -> Mapping[str, int] | None:
        entry = self.hotels.get(hotel_id)
        return None if entry is None else self.min_tcb.get(entry.generation)


# ------------------------------------------------------------------ parsing


def _min_tcb(raw: object) -> Mapping[str, Mapping[str, int]]:
    if not isinstance(raw, dict) or not raw:
        raise SealedHotelsError("min_tcb must be a non-empty object keyed by generation")
    floors: dict[str, Mapping[str, int]] = {}
    for generation, floor in raw.items():
        if generation not in TCB_COMPONENTS:
            raise SealedHotelsError(f"min_tcb generation {generation!r} is unknown (known: {', '.join(GENERATIONS)})")
        names = TCB_COMPONENTS[generation]
        if not isinstance(floor, dict) or frozenset(floor) != frozenset(names):
            raise SealedHotelsError(f"min_tcb.{generation} must name exactly {', '.join(names)}")
        for name, value in floor.items():
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 255:
                raise SealedHotelsError(f"min_tcb.{generation}.{name} must be an integer from 0 to 255")
        floors[generation] = MappingProxyType(dict(floor))
    return MappingProxyType(floors)


def _hotels(raw: object, floors: Mapping[str, Mapping[str, int]]) -> Mapping[str, HotelEntryV2]:
    if not isinstance(raw, dict) or not raw:
        raise SealedHotelsError("hotels must be a non-empty object keyed by enrolled hotel ID")
    if len(raw) > MAX_HOTELS:
        raise SealedHotelsError("too many hotels")
    hotels: dict[str, HotelEntryV2] = {}
    for hotel_id, entry in raw.items():
        if _ID_RE.fullmatch(hotel_id) is None:
            raise SealedHotelsError(f"hotel ID {hotel_id!r} is malformed")
        if not isinstance(entry, dict) or frozenset(entry) != _HOTEL_KEYS:
            raise SealedHotelsError(f"hotel {hotel_id!r} has missing or unknown fields")
        generation = entry["generation"]
        if generation not in TCB_COMPONENTS:
            raise SealedHotelsError(f"hotel {hotel_id!r} generation must be one of {', '.join(GENERATIONS)}")
        if generation not in floors:
            raise SealedHotelsError(f"hotel {hotel_id!r} is {generation} but min_tcb has no {generation} floor")
        chip_id = entry["chip_id"]
        if not isinstance(chip_id, str) or _CHIP_ID_RE.fullmatch(chip_id) is None:
            raise SealedHotelsError(
                f"hotel {hotel_id!r} chip_id must be the full 64-byte SNP CHIP_ID as 128 lowercase hex"
            )
        if chip_id == "0" * 128:
            raise SealedHotelsError(f"hotel {hotel_id!r} chip_id is all zero")
        if generation == "turin" and chip_id[16:] != "0" * 112:
            raise SealedHotelsError(f"hotel {hotel_id!r} is turin: chip_id must be 8 bytes followed by zeros")
        measurements = entry["measurements"]
        if not isinstance(measurements, list) or not measurements:
            raise SealedHotelsError(f"hotel {hotel_id!r} measurements must be a non-empty list")
        if len(measurements) > MAX_MEASUREMENTS_PER_HOTEL:
            raise SealedHotelsError(f"hotel {hotel_id!r} has too many measurements")
        for measurement in measurements:
            if not isinstance(measurement, str) or _MEASUREMENT_RE.fullmatch(measurement) is None:
                raise SealedHotelsError(f"hotel {hotel_id!r} measurement must be 96 lowercase hex (SNP MEASUREMENT)")
        if len(set(measurements)) != len(measurements):
            raise SealedHotelsError(f"hotel {hotel_id!r} lists a measurement twice")
        capabilities = entry["capabilities"]
        if not isinstance(capabilities, dict) or frozenset(capabilities) != frozenset(CAPABILITIES):
            raise SealedHotelsError(f"hotel {hotel_id!r} capabilities must name exactly {', '.join(CAPABILITIES)}")
        if not all(isinstance(value, bool) for value in capabilities.values()):
            raise SealedHotelsError(f"hotel {hotel_id!r} capabilities must be true or false")
        hotels[hotel_id] = HotelEntryV2(
            chip_id, generation, tuple(measurements), MappingProxyType(dict(capabilities))
        )
    return MappingProxyType(hotels)


def _signatures(raw: object) -> list[tuple[str, bytes]]:
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_SIGNATURES:
        raise SealedHotelsError(f"signatures must be a list of 1 to {MAX_SIGNATURES} entries")
    out: list[tuple[str, bytes]] = []
    for item in raw:
        if not isinstance(item, dict) or frozenset(item) != _SIGNATURE_KEYS:
            raise SealedHotelsError("signature entry has missing or unknown fields")
        key_id = item["key_id"]
        if not isinstance(key_id, str) or _ID_RE.fullmatch(key_id) is None:
            raise SealedHotelsError("signature key_id is malformed")
        if item["algorithm"] != "ed25519":
            raise SealedHotelsError("signature algorithm is unsupported")
        value = item["value_base64"]
        try:
            signature = base64.b64decode(value, validate=True)
        except (TypeError, binascii.Error, ValueError) as exc:
            raise SealedHotelsError("signature is not canonical base64") from exc
        if len(signature) != 64 or base64.b64encode(signature).decode("ascii") != value:
            raise SealedHotelsError("signature must be 64 bytes in canonical base64")
        out.append((key_id, signature))
    ids = [key_id for key_id, _ in out]
    if ids != sorted(set(ids)):
        raise SealedHotelsError("signatures must be sorted by key_id with no key_id twice")
    return out


def verify_envelope_v2(
    envelope_bytes: bytes,
    pins: Mapping[str, KeyPin],
    *,
    now: datetime | None = None,
    historical_at: datetime | None = None,
) -> SealedHotelsReleaseV2:
    """Verify exact v2 envelope bytes against pinned keys (same time rules as v1)."""
    wall_clock = v1._utc(now, "now")
    check_time = v1._utc(historical_at, "historical_at") if historical_at is not None else wall_clock
    document = strict_json(envelope_bytes, limit=MAX_ENVELOPE_BYTES, what="envelope")
    if frozenset(document) != _TOP_LEVEL_KEYS:
        missing = sorted(_TOP_LEVEL_KEYS - frozenset(document))
        unknown = sorted(frozenset(document) - _TOP_LEVEL_KEYS)
        raise SealedHotelsError(f"envelope fields wrong (missing {missing}, unknown {unknown})")
    if document["schema"] != SCHEMA:
        raise SealedHotelsError("envelope schema is unsupported")
    if canonical_json(document) != bytes(envelope_bytes):
        raise SealedHotelsError("envelope bytes are not canonical JSON")
    release = v1._release_number(document["release"])
    signatures = _signatures(document["signatures"])
    generated_at = parse_time(document["generated_at"], "generated_at")
    message = signing_input(document)
    counted: list[KeyPin] = []
    for key_id, signature in signatures:
        pin = pins.get(key_id)
        if not isinstance(pin, KeyPin):
            continue  # a key this verifier does not pin grants nothing and refuses nothing
        try:
            Ed25519PublicKey.from_public_bytes(pin.public_key).verify(signature, message)
        except (InvalidSignature, ValueError) as exc:
            raise SealedHotelsError(f"signature by pinned key {key_id!r} does not verify") from exc
        if pin.contains(generated_at) and pin.contains(check_time):
            counted.append(pin)
    if not counted:
        raise SealedHotelsError(
            "no signature by a pinned key whose window contains generated_at and the verification time"
        )

    valid_from = parse_time(document["valid_from"], "valid_from")
    valid_until = parse_time(document["valid_until"], "valid_until")
    if not valid_from < valid_until:
        raise SealedHotelsError("validity window is empty or inverted")
    if generated_at >= valid_until:
        raise SealedHotelsError("generated_at must precede valid_until")
    if generated_at > wall_clock + MAX_FUTURE_SKEW:
        raise SealedHotelsError("generated_at is in the future")
    if historical_at is not None and not generated_at <= check_time <= wall_clock:
        raise SealedHotelsError("historical time must lie between generated_at and now")
    if check_time < valid_from:
        raise SealedHotelsError("release is not yet valid (valid_from is in the future)")
    if check_time > valid_until:
        raise SealedHotelsError("release has expired (past valid_until)")
    if check_time - generated_at > MAX_POLICY_AGE:
        raise SealedHotelsError("release is older than the 24 hour maximum policy age")
    floors = _min_tcb(document["min_tcb"])
    hotels = _hotels(document["hotels"], floors)
    return SealedHotelsReleaseV2(
        release=release,
        generated_at=generated_at,
        valid_from=valid_from,
        valid_until=valid_until,
        key_ids=tuple(pin.key_id for pin in counted),
        key_fingerprints=tuple(pin.fingerprint for pin in counted),
        min_tcb=floors,
        hotels=hotels,
        digest=envelope_digest(bytes(envelope_bytes)),
        envelope_bytes=bytes(envelope_bytes),
    )


def envelope_schema(envelope_bytes: bytes) -> str:
    document = strict_json(envelope_bytes, limit=MAX_ENVELOPE_BYTES, what="envelope")
    schema = document.get("schema")
    if schema not in (v1.SCHEMA, SCHEMA):
        raise SealedHotelsError("envelope schema is unsupported")
    return schema  # type: ignore[return-value]


def verify_any(
    envelope_bytes: bytes,
    pins: Mapping[str, KeyPin],
    *,
    accept_v1: bool = True,
    now: datetime | None = None,
    historical_at: datetime | None = None,
) -> v1.SealedHotelsRelease | SealedHotelsReleaseV2:
    """Verify a v1 or v2 envelope. ``accept_v1=False`` is the post-cutover setting: v1 is refused."""
    if envelope_schema(envelope_bytes) == SCHEMA:
        return verify_envelope_v2(envelope_bytes, pins, now=now, historical_at=historical_at)
    if not accept_v1:
        raise SealedHotelsError("cathedral_sealed_hotels_v1 is refused after the v2 cutover (accept_v1 is off)")
    return v1.verify_envelope(envelope_bytes, pins, now=now, historical_at=historical_at)


# ------------------------------------------------------------------ signing


def build_unsigned_v2(
    *,
    release: int,
    generated_at: datetime,
    valid_from: datetime,
    valid_until: datetime,
    min_tcb: Mapping[str, Mapping[str, int]],
    hotels: Mapping[str, Mapping[str, object]],
) -> dict[str, object]:
    """An unsigned v2 document; measurements are sorted so equal sets sign the same bytes."""
    document: dict[str, object] = {
        "schema": SCHEMA,
        "release": v1._release_number(release),
        "generated_at": format_time(generated_at),
        "valid_from": format_time(valid_from),
        "valid_until": format_time(valid_until),
        "min_tcb": {gen: dict(floor) for gen, floor in min_tcb.items()},
        "hotels": {},
    }
    for hotel_id, entry in hotels.items():
        if not isinstance(entry, Mapping) or frozenset(entry) != _HOTEL_KEYS:
            raise SealedHotelsError(f"hotel {hotel_id!r} entry must have exactly {', '.join(sorted(_HOTEL_KEYS))}")
        measurements = entry["measurements"]
        capabilities = entry["capabilities"]
        if not isinstance(measurements, list) or not isinstance(capabilities, Mapping):
            raise SealedHotelsError(f"hotel {hotel_id!r} measurements must be a list and capabilities an object")
        document["hotels"][hotel_id] = {  # type: ignore[index]
            "chip_id": entry["chip_id"],
            "generation": entry["generation"],
            "measurements": sorted(measurements),
            "capabilities": dict(capabilities),
        }
    _hotels(document["hotels"], _min_tcb(document["min_tcb"]))
    return document


def sign_envelope_v2(unsigned_document: Mapping[str, object], signers: Sequence[Signer]) -> bytes:
    """Sign with one or more cathedral.signer backends (any mix of local_file and aws_kms).

    Each backend signs only the 59-byte signing input, so the AWS KMS 4,096-byte
    message limit no longer bounds the list.
    """
    if "signatures" in unsigned_document or "signature" in unsigned_document:
        raise SealedHotelsError("unsigned document must not contain signatures")
    if unsigned_document.get("schema") != SCHEMA:
        raise SealedHotelsError("unsigned document is not cathedral_sealed_hotels_v2")
    if not 1 <= len(signers) <= MAX_SIGNATURES:
        raise SealedHotelsError(f"give 1 to {MAX_SIGNATURES} signers")
    if len({signer.key_id for signer in signers}) != len(signers):
        raise SealedHotelsError("two signers share a key_id")
    message = signing_input(unsigned_document)
    entries = []
    for signer in sorted(signers, key=lambda s: s.key_id):
        if _ID_RE.fullmatch(signer.key_id) is None:
            raise SealedHotelsError(f"signer key_id {signer.key_id!r} is malformed")
        signature = signer.sign(message)
        if len(signature) != 64:
            raise SealedHotelsError(f"signer {signer.key_id!r} returned a signature of {len(signature)} bytes")
        Ed25519PublicKey.from_public_bytes(signer.public_key_raw()).verify(signature, message)
        entries.append(
            {"key_id": signer.key_id, "algorithm": "ed25519", "value_base64": base64.b64encode(signature).decode("ascii")}
        )
    document = dict(unsigned_document)
    document["signatures"] = entries
    envelope = canonical_json(document)
    if len(envelope) > MAX_ENVELOPE_BYTES:
        raise SealedHotelsError(f"signed envelope is {len(envelope)} bytes; maximum is {MAX_ENVELOPE_BYTES} bytes")
    return envelope


__all__ = [
    "CAPABILITIES",
    "DOMAIN",
    "GENERATIONS",
    "SCHEMA",
    "SIGNING_INPUT_BYTES",
    "TCB_COMPONENTS",
    "HotelEntryV2",
    "SealedHotelsReleaseV2",
    "build_unsigned_v2",
    "envelope_schema",
    "sign_envelope_v2",
    "signing_input",
    "verify_any",
    "verify_envelope_v2",
]
