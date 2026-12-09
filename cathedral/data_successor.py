"""Attested data-volume key handover (Option A) — switched off by default.

Design: docs/SEALED_DATA_VOLUME.md Phase 2 and
docs/decisions/2026-12-09-auto-slots-and-key-handover.md.

The old guest (M1) checks a successor offer from a short rekey guest (M2) on
the same chip, then seals the LUKS volume key to M2. Nothing here opens a
disk until SEALED_DATA_HANDOVER=1. Until then every route answers 501
handover_off so rolls and hotels stay on today's reset/keep behaviour.
"""
from __future__ import annotations

import os
from typing import Any

SUCCESSOR_ROUTE = "/room/data/successor"
PATHS = (SUCCESSOR_ROUTE,)

SCHEMA = "cathedral_data_successor_offer_v1"


def handover_on(env: dict | None = None) -> bool:
    e = env if env is not None else os.environ
    return (e.get("SEALED_DATA_HANDOVER") or "0").strip() == "1"


def from_env(env: dict | None = None) -> "DataSuccessor":
    return DataSuccessor(handover_on(env))


class DataSuccessor:
    """Guest routes for Option A. Off by default."""

    PATHS = PATHS

    def __init__(self, enabled: bool):
        self.enabled = enabled

    def handle(self, path: str, method: str, body: bytes, authorized: bool) -> tuple[int, dict[str, Any]]:
        if path != SUCCESSOR_ROUTE:
            return 404, {"error": {"code": "not_found", "message": "unknown data successor route"}}
        if not self.enabled:
            return 501, {
                "error": {
                    "code": "handover_off",
                    "message": "SEALED_DATA_HANDOVER is off; workspace disks still use reset/keep on roll "
                    "(docs/decisions/2026-12-09-auto-slots-and-key-handover.md).",
                }
            }
        if method != "POST":
            return 405, {"error": {"code": "method_not_allowed", "message": "POST only"}}
        if not authorized:
            return 401, {"error": {"code": "unauthorized", "message": "bearer required"}}
        # Enabled path lands in a follow-up: verify successor approval, CHIP_ID,
        # measurement, and seal the volume key to M2's X25519 offer.
        return 501, {
            "error": {
                "code": "handover_not_implemented",
                "message": "SEALED_DATA_HANDOVER is on but the rekey guest path is not built yet.",
            }
        }
