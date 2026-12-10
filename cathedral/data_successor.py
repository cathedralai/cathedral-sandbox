"""Attested data-volume key handover (Option A) — switched off by default.

Design: docs/SEALED_DATA_VOLUME.md Phase 2 and
docs/decisions/2026-12-09-auto-slots-and-key-handover.md.

Guest path (M1): verify a successor offer from a short rekey guest (M2) on the
same chip, then seal the LUKS volume key to M2's X25519 public key. Pure
verify/seal helpers live in room-kit/sealed/data_handover.py; this module is
the route agent room_receipts attaches.

Default off (SEALED_DATA_HANDOVER!=1): every route answers 501 handover_off so
rolls stay on today's reset/keep behaviour. When on: POST verifies approval +
SNP offer and returns a sealed envelope (steps 3–4). Host rekey guest launch,
mailbox wrap soak, and luksAddKey (steps 1–2, 5–6) stay behind the same switch
and the host helpers in room-kit/sealed/data_handover_mailbox.py.
"""
from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path
from typing import Any, Callable

SUCCESSOR_ROUTE = "/room/data/successor"
PATHS = (SUCCESSOR_ROUTE,)

SCHEMA = "cathedral_data_successor_offer_v1"


def _handover_mod():
    """Load room-kit/sealed/data_handover.py (guest kit layout or repo checkout)."""
    try:
        from sealed import data_handover as dh  # type: ignore
        return dh
    except ImportError:
        pass
    try:
        import data_handover as dh  # type: ignore
        return dh
    except ImportError:
        pass
    here = Path(__file__).resolve()
    candidates = [
        here.parents[1] / "room-kit" / "sealed" / "data_handover.py",
        Path("/usr/local/lib/sealed/data_handover.py"),
    ]
    for path in candidates:
        if not path.is_file():
            continue
        import importlib.util
        spec = importlib.util.spec_from_file_location("data_handover", path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    raise ImportError("data_handover helpers not found")


def handover_on(env: dict | None = None) -> bool:
    e = env if env is not None else os.environ
    return e.get("SEALED_DATA_HANDOVER") == "1"


def from_env(env: dict | None = None) -> "DataSuccessor":
    e = env if env is not None else os.environ
    return DataSuccessor(
        enabled=handover_on(e),
        self_measurement=(e.get("SEALED_MEASUREMENT") or e.get("ROOM_MEASUREMENT") or "").strip().lower(),
        self_chip_id=(e.get("SEALED_CHIP_ID") or e.get("ROOM_CHIP_ID") or "").strip().lower(),
        self_policy=int(e.get("SEALED_GUEST_POLICY") or e.get("ROOM_GUEST_POLICY") or "0"),
        pinned_signers=_parse_signers(e.get("SEALED_DATA_SUCCESSOR_SIGNERS") or e.get("ROOM_DATA_SUCCESSOR_SIGNERS") or ""),
        volume_key_provider=_volume_key_provider(e),
    )


def _parse_signers(raw: str) -> set[bytes]:
    out: set[bytes] = set()
    for item in (raw or "").split():
        try:
            key = base64.b64decode(item, validate=True)
        except Exception:
            continue
        if len(key) == 32:
            out.add(key)
    return out


def _volume_key_provider(env: dict) -> Callable[[], bytes]:
    """Return a callable that yields the 32-byte LUKS volume key.

    Production: sealed_data_key.py. Tests may set SEALED_DATA_HANDOVER_TEST_KEY
    (64 hex) so verify+seal can run without SNP hardware.
    """
    test = (env.get("SEALED_DATA_HANDOVER_TEST_KEY") or "").strip()
    if test:
        raw = bytes.fromhex(test)
        if len(raw) != 32:
            raise ValueError("SEALED_DATA_HANDOVER_TEST_KEY must be 64 hex chars")
        return lambda: raw

    def read_key() -> bytes:
        sealed_dir = Path(__file__).resolve().parents[1] / "room-kit" / "sealed"
        if str(sealed_dir) not in sys.path:
            sys.path.insert(0, str(sealed_dir))
        import sealed_data_key as sdk  # type: ignore
        key, _info = sdk.material()
        return key

    return read_key


class DataSuccessor:
    """Guest routes for Option A. Off by default."""

    PATHS = PATHS

    def __init__(
        self,
        enabled: bool,
        *,
        self_measurement: str = "",
        self_chip_id: str = "",
        self_policy: int = 0,
        pinned_signers: set[bytes] | None = None,
        volume_key_provider: Callable[[], bytes] | None = None,
        verify_ed25519: Callable | None = None,
        verify_amd_report: Callable | None = None,
        seal_fn: Callable | None = None,
    ):
        self.enabled = enabled
        self.self_measurement = self_measurement
        self.self_chip_id = self_chip_id
        self.self_policy = self_policy
        self.pinned_signers = pinned_signers or set()
        self.volume_key_provider = volume_key_provider
        self.verify_ed25519 = verify_ed25519
        self.verify_amd_report = verify_amd_report
        self.seal_fn = seal_fn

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
        try:
            dh = _handover_mod()
        except ImportError as exc:
            return 503, {"error": {"code": "handover_helpers_missing", "message": str(exc)}}
        try:
            doc = json.loads(body.decode() if body else "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            return 400, {"error": {"code": "invalid_json", "message": "body must be JSON"}}
        if not self.self_measurement or not self.self_chip_id:
            return 503, {
                "error": {
                    "code": "handover_identity_missing",
                    "message": "guest measurement/chip_id not bound; cannot verify a successor offer",
                }
            }
        if not self.pinned_signers:
            return 503, {
                "error": {
                    "code": "handover_signers_missing",
                    "message": "SEALED_DATA_SUCCESSOR_SIGNERS is empty; pin at least one release key",
                }
            }

        if self.verify_amd_report is None or self.verify_ed25519 is None or self.seal_fn is None:
            return 501, {
                "error": {
                    "code": "handover_not_ready",
                    "message": "Option A ON path is fail-closed until full AMD VCEK/ASK/ARK chain verification, "
                    "hardware-bound guest self-report identity, challenge/nonce approval binding, "
                    "signed-list enforcement, and key-custody signoff land.",
                }
            }
        verify_ed25519 = self.verify_ed25519
        verify_amd = self.verify_amd_report
        try:
            verified = dh.verify_successor_request(
                body=doc,
                self_measurement=self.self_measurement,
                self_chip_id=self.self_chip_id,
                self_policy=self.self_policy,
                pinned_signers=self.pinned_signers,
                verify_ed25519=verify_ed25519,
                verify_amd_report=verify_amd,
            )
        except ValueError as exc:
            return 400, {"error": {"code": "successor_refused", "message": str(exc)}}

        if self.volume_key_provider is None:
            return 503, {
                "error": {
                    "code": "volume_key_unavailable",
                    "message": "no volume key provider; set SEALED_DATA_HANDOVER_TEST_KEY in tests "
                    "or run inside a sealed guest with sealed_data_key.py",
                }
            }
        try:
            volume_key = self.volume_key_provider()
        except Exception as exc:  # noqa: BLE001 never leak key material
            return 503, {
                "error": {
                    "code": "volume_key_unavailable",
                    "message": f"could not derive LUKS volume key: {type(exc).__name__}",
                }
            }

        seal_fn = self.seal_fn
        try:
            envelope = dh.seal_volume_key_to_successor(
                volume_key=volume_key,
                successor_x25519_public_b64=verified["x25519_public_b64"],
                seal_fn=seal_fn,
            )
        except ValueError as exc:
            return 400, {"error": {"code": "seal_refused", "message": str(exc)}}

        return 200, {
            "schema": "cathedral_data_successor_envelope_v1",
            "hotel": verified["hotel"],
            "from": verified["from"],
            "to": verified["to"],
            "envelope": envelope,
        }


# NOTE: Production default AMD VCEK/ASK/ARK chain verification, hardware
# /dev/sev-guest self-report identity, challenge/nonce/expiry/volume-id
# approval binding, signed-hotel-list check, and per-envelope bound AAD are
# intentionally NOT wired here yet. Until that Phase 2 ON PR lands and Fred
# signs off on key custody, DataSuccessor.handle() fails closed with 501
# handover_not_ready whenever default verifiers would be needed.
