#!/usr/bin/env python3
"""Sign a key-handover approval (run on the owner's own machine).

Writes the canonical document and a detached raw 64-byte Ed25519 signature.
Back ends: --sign-command "<program>" (document bytes on stdin, raw signature
on stdout; a hardware token signs, this tool never sees a private key), or
--test-key-file <32-byte seed> with --i-know-this-is-a-test-key (tests only).
The output is verified with check_approval against --public-key before any
file is written; on failure nothing is written.
"""

from __future__ import annotations

import argparse
import hashlib
import shlex
import subprocess
import sys
from datetime import UTC
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from handover_approval import MAX_WINDOW, SCHEMA, _time, canonical, check_approval


def _fail(msg: str) -> int:
    print(f"error: {msg}", file=sys.stderr)
    return 1


def _read_exact(path: str, size: int, what: str) -> bytes:
    data = Path(path).read_bytes()
    if len(data) != size:
        raise ValueError(f"{what} must be exactly {size} bytes")
    return data


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--hotel", required=True)
    p.add_argument("--from-measurement", action="append", required=True, dest="from_measurements")
    p.add_argument("--from-report-id", required=True, help="64 hex SNP REPORT_ID of the old guest's launch")
    p.add_argument("--to-measurement", required=True)
    p.add_argument("--chip", action="append", required=True, dest="chips")
    p.add_argument("--release", required=True, type=int)
    p.add_argument("--not-before", required=True)
    p.add_argument("--not-after", required=True)
    p.add_argument("--public-key", required=True, help="file with the 32-byte raw public key")
    p.add_argument("--out-doc", required=True)
    p.add_argument("--out-sig", required=True)
    p.add_argument("--sign-command")
    p.add_argument("--test-key-file")
    p.add_argument("--i-know-this-is-a-test-key", action="store_true")
    a = p.parse_args(argv)

    if bool(a.sign_command) == bool(a.test_key_file):
        return _fail("give exactly one of --sign-command or --test-key-file")
    if a.test_key_file and not a.i_know_this_is_a_test_key:
        return _fail("--test-key-file needs --i-know-this-is-a-test-key")
    if a.i_know_this_is_a_test_key and not a.test_key_file:
        return _fail("--i-know-this-is-a-test-key only goes with --test-key-file")

    doc = {
        "schema": SCHEMA,
        "hotel": a.hotel,
        "from_measurements": a.from_measurements,
        "from_report_id": a.from_report_id,
        "to_measurement": a.to_measurement,
        "chip_ids": a.chips,
        "release": a.release,
        "not_before": a.not_before,
        "not_after": a.not_after,
    }
    try:
        start, end = _time(a.not_before), _time(a.not_after)
    except Exception:  # noqa: BLE001 - any bad time string is a usage error
        return _fail("not_before and not_after must look like YYYY-MM-DDTHH:MM:SSZ")
    if not start < end:
        return _fail("not_after must be after not_before")
    if end - start > MAX_WINDOW:
        return _fail(f"window is longer than {MAX_WINDOW}; refused")
    data = canonical(doc)

    try:
        pub = _read_exact(a.public_key, 32, "public key file")
    except (OSError, ValueError) as e:
        return _fail(str(e))

    if a.test_key_file:
        print("TEST KEY: signing with a test key, not for production", file=sys.stderr)
        try:
            seed = _read_exact(a.test_key_file, 32, "test key file")
        except (OSError, ValueError) as e:
            return _fail(str(e))
        sig = Ed25519PrivateKey.from_private_bytes(seed).sign(data)
    else:
        try:
            cmd = shlex.split(a.sign_command)
            res = subprocess.run(cmd, input=data, stdout=subprocess.PIPE, timeout=120, check=False)
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            return _fail(f"sign command failed: {type(e).__name__}")
        if res.returncode != 0:
            return _fail(f"sign command exited with {res.returncode}")
        sig = res.stdout

    if len(sig) != 64:
        return _fail("signature is not 64 bytes; nothing written")
    # Self-check as the guest would: first measurement and chip, the named launch, at not_before.
    verdict = check_approval(
        data,
        sig,
        pub,
        a.from_measurements[0],
        a.to_measurement,
        a.hotel,
        a.chips[0],
        start.replace(tzinfo=UTC),
        a.release,
        a.from_report_id,
    )
    if verdict != "ok":
        return _fail(f"self-check failed ({verdict}); nothing written")

    try:
        with open(a.out_doc, "xb") as f:
            f.write(data)
        try:
            with open(a.out_sig, "xb") as f:
                f.write(sig)
        except OSError:
            Path(a.out_doc).unlink(missing_ok=True)
            raise
    except OSError as e:
        return _fail(
            f"cannot write output ({type(e).__name__}); existing files are never overwritten"
        )
    print(hashlib.sha256(data).hexdigest())
    return 0


if __name__ == "__main__":
    sys.exit(main())
