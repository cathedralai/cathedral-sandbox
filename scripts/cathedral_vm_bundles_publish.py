#!/usr/bin/env python3
"""Sign one cathedral_vm_bundles_v1 release: the allowed VM bundle ids (AB 1033, r6 rule R6).

A second signed file beside the sealed hotels list, signed with the same owner
key (sealed-hotels-local-1) through the same signer config entry,
"sealed_hotels" (cathedral/signer.py). Runs on the machine
that holds the key. It reads no network and never prints key material.

    # 1. see the exact bytes, sign nothing, open no key:
    cathedral_vm_bundles_publish.py --dry-run --bundle <64 hex> --release 1 \\
      --generated-at 2026-12-01T12:00:00Z

    # 2. sign the same bytes (the same --generated-at gives the same sha256):
    cathedral_vm_bundles_publish.py --bundle <64 hex> --release 1 \\
      --generated-at 2026-12-01T12:00:00Z \\
      --signer-config /path/signers.json --out /path/vm-bundles-1.signed.json

--signer-config may also come from the environment as VM_BUNDLES_SIGNER_CONFIG.
The output file is never overwritten and is verified against the pin file
before it is written. valid_until is --generated-at plus --lifetime-hours
(default and maximum 336, 14 days). Choose --release above every release
published before: the broker refuses a lower one until it restarts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT))

from cathedral.sealed_hotels import canonical_signed_bytes, format_time, parse_pins, parse_time  # noqa: E402
from cathedral.sealed_hotels import SealedHotelsError  # noqa: E402
from cathedral.signer import SignerError, signer_from_config  # noqa: E402
from cathedral.vm_bundles import VMBundlesError, build_unsigned, sign_envelope, verify_envelope  # noqa: E402

# The VM bundle list is signed by the sealed hotels list's own signer entry
# (key sealed-hotels-local-1) and by no other: one key for both signed files.
# There is no flag to pick another entry.
SIGNER_PURPOSE = "sealed_hotels"


def _refuse(message: str) -> None:
    raise SystemExit(f"refusing: {message}")


def _build(**fields: object) -> dict[str, object]:
    try:
        return build_unsigned(**fields)  # type: ignore[arg-type]
    except VMBundlesError as exc:
        _refuse(str(exc))
    raise AssertionError("unreachable")


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Publish a signed VM bundle list")
    parser.add_argument("--bundle", action="append", required=True, metavar="HEX")
    parser.add_argument("--release", type=int, required=True)
    parser.add_argument("--generated-at", metavar="TIME")
    parser.add_argument("--lifetime-hours", type=int, default=336)
    parser.add_argument("--pins", type=Path, default=REPOSITORY_ROOT / "docs/keys/sealed-hotels-pins.json")
    parser.add_argument("--key-id", help="dry run: the key id to name (default sealed-hotels-local-1); signing run: must equal the signer's")
    parser.add_argument("--signer-config", type=Path, default=os.environ.get("VM_BUNDLES_SIGNER_CONFIG"))
    parser.add_argument("--out", type=Path)
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    if not 1 <= args.lifetime_hours <= 336:
        _refuse("--lifetime-hours must be between 1 and 336")

    if args.dry_run:
        if args.out is not None:
            _refuse("--dry-run writes nothing")
    else:
        if args.signer_config is None:
            _refuse("--signer-config is required (or set VM_BUNDLES_SIGNER_CONFIG)")
        if args.out is None:
            _refuse("--out is required for a signing run")

    try:
        pins = parse_pins(args.pins.read_bytes())
    except Exception as exc:
        _refuse(str(exc))

    if args.generated_at is not None:
        try:
            generated_at = parse_time(args.generated_at, "--generated-at")
        except SealedHotelsError as exc:
            _refuse(str(exc))
    else:
        generated_at = datetime.now(UTC).replace(microsecond=0)
    valid_from = generated_at
    valid_until = generated_at + timedelta(hours=args.lifetime_hours)

    if args.dry_run:
        # No signer is built and no key file is opened: --signer-config is not read here.
        key_id = args.key_id or "sealed-hotels-local-1"
        if key_id not in pins:
            _refuse(f"key {key_id} is not pinned")
        pin = pins[key_id]
        unsigned = _build(
            release=args.release,
            generated_at=generated_at,
            valid_from=valid_from,
            valid_until=valid_until,
            key_id=key_id,
            bundles=args.bundle,
        )
        bytes_to_sign = canonical_signed_bytes(unsigned)
        result = {
            "dry_run": True,
            "signed": False,
            "key_id": key_id,
            "key_fingerprint_sha256": pin.fingerprint,
            "release": args.release,
            "generated_at": format_time(generated_at),
            "valid_until": format_time(valid_until),
            "bundles": sorted(args.bundle),
            "bytes_to_sign": bytes_to_sign.decode("ascii"),
            "bytes_to_sign_sha256": hashlib.sha256(bytes_to_sign).hexdigest(),
            "bytes_to_sign_length": len(bytes_to_sign),
        }
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0

    try:
        signer = signer_from_config(args.signer_config, SIGNER_PURPOSE)
    except SignerError as exc:
        _refuse(f"signer: {exc}")
    if args.key_id is not None and args.key_id != signer.key_id:
        _refuse(f"--key-id {args.key_id} does not match signer key id {signer.key_id}")
    if signer.key_id not in pins:
        _refuse(f"key {signer.key_id} is not pinned")
    pin = pins[signer.key_id]
    if signer.public_key_raw() != pin.public_key:
        _refuse("signer public key does not match the pin")

    unsigned = _build(
        release=args.release,
        generated_at=generated_at,
        valid_from=valid_from,
        valid_until=valid_until,
        key_id=signer.key_id,
        bundles=args.bundle,
    )
    try:
        envelope = sign_envelope(unsigned, signer)
        # Verified against the pins before anything is written.
        verified = verify_envelope(envelope, pins, now=generated_at)
    except VMBundlesError as exc:
        _refuse(str(exc))

    try:
        with args.out.open("xb") as f:
            f.write(envelope)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(args.out, 0o644)
    except FileExistsError:
        _refuse(f"{args.out} already exists")
    except OSError as exc:
        _refuse(str(exc))

    bytes_to_sign = canonical_signed_bytes(unsigned)
    result = {
        "dry_run": False,
        "signed": True,
        "release": args.release,
        "digest": verified.digest,
        "key_id": signer.key_id,
        "key_fingerprint_sha256": pin.fingerprint,
        "generated_at": format_time(generated_at),
        "valid_until": format_time(valid_until),
        "bundles": sorted(args.bundle),
        "bytes_to_sign_sha256": hashlib.sha256(bytes_to_sign).hexdigest(),
        "bytes": len(envelope),
        "out": str(args.out),
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
