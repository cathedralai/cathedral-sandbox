#!/usr/bin/env python3
"""Offline checker for a key-handover approval. Prints one reason code from
check_approval; exits 0 only on "ok"."""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

from handover_approval import check_approval


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("doc")
    p.add_argument("sig")
    p.add_argument("public_key", help="file with the 32-byte raw public key")
    p.add_argument("--hotel", required=True)
    p.add_argument("--own-measurement", required=True)
    p.add_argument("--own-report-id", required=True, help="64 hex REPORT_ID of the old guest's launch")
    p.add_argument("--successor-measurement", required=True)
    p.add_argument("--chip", required=True)
    p.add_argument("--now", required=True, help="YYYY-MM-DDTHH:MM:SSZ")
    p.add_argument("--watermark", required=True, type=int)
    a = p.parse_args(argv)
    try:
        now = datetime.strptime(a.now, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        verdict = check_approval(
            Path(a.doc).read_bytes(),
            Path(a.sig).read_bytes(),
            Path(a.public_key).read_bytes(),
            a.own_measurement,
            a.successor_measurement,
            a.hotel,
            a.chip,
            now,
            a.watermark,
            a.own_report_id,
        )
    except (OSError, ValueError):
        verdict = "approval_invalid"
    print(verdict)
    return 0 if verdict == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
