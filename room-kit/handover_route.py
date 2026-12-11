#!/usr/bin/env python3
"""Key-handover route logic (build step 2C-2a, branch feature/key-handover-challenge).

POST /handover on the TLS + bearer side, only when ROOM_KEY_HANDOVER=1. room_receipts.py checks the
bearer (401) and the method (405) first, then calls HandoverRoute.handle(body). No disk, no real key:
the wrap is an injected hook, and the default hook answers 501 handover_wrap_not_built.

Order inside handle():
  1. one handover at a time: a second call while one runs gets 409 handover_busy
  2. settings: if any is missing, 503 handover_not_ready, and decide() is never called
  3. body: JSON object, at most 256 KiB, the seven fields plus the optional binding and statement_sig;
     anything else 400 bad_request. A missing binding or signature is not a parse error: it goes to
     decide(), which refuses it (binding_mismatch / statement_invalid)
  4. handover_decide.decide(); a refusal is 403 {"error": <code>} and one log line with the code only
  5. "ok": hook(details, successor_pubkey, nonce) -> (status, doc), returned as is. The highest release
     seen (RAM only) is raised only when the hook answers 200.

Body fields: approval, approval_sig, boot_report, fresh_report (base64), certs (object with vcek, ask, ark
as base64 DER, or null), successor_pubkey, nonce (hex). Optional: binding (the successor's exact boot
binding bytes, base64, at most 8 KiB) and statement_sig (base64 of the 64-byte ed25519 signature the
successor's receipt key made over handover_decide.statement_bytes). decide() checks both.

Settings (a callable that returns a dict, or None / a dict with a missing value for "not ready"). Where
room_receipts.py reads each one:
  approval_pubkey  env ROOM_KEY_HANDOVER_APPROVAL_PUBKEY (64 hex, measured room.env)
  own_measurement  ledger.binding["measurement"]  (this boot's SNP report)
  hotel            ledger.hotel                    (ROOM_HOTEL_NAME)
  chip_id          ledger.binding["chip_id"]       (this boot's SNP report)
  own_report_id    ledger.launch_report_id()       (64 hex REPORT_ID of this guest's launch)
  ark_sha256       room_receipts.PINNED_AMD_ARK_SHA256 (code, measured)
  min_tcb          env ROOM_KEY_HANDOVER_MIN_TCB   (measured room.env, verify_receipts.parse_min_tcb)

Nothing from the request (nonce, key, signature, report bytes) is ever logged or echoed. Never raises.
"""

from __future__ import annotations

import base64
import binascii
import json
import threading
from datetime import UTC, datetime

import handover_approval
import handover_decide

MAX_BODY = 256 * 1024
MAX_BINDING = 8 * 1024
OPTIONAL_FIELDS = ("binding", "statement_sig")
FIELDS = ("approval", "approval_sig", "boot_report", "fresh_report", "certs", "successor_pubkey", "nonce")
CERT_FIELDS = ("vcek", "ask", "ark")
SETTINGS = (
    "approval_pubkey", "own_measurement", "hotel", "chip_id", "own_report_id", "ark_sha256", "min_tcb",
)
REPORT_ID_LEN = 64

BAD_REQUEST = (400, {"error": "bad_request"})
NOT_READY = (503, {"error": "handover_not_ready"})
BUSY = (409, {"error": "handover_busy"})
TOO_LARGE = (413, {"error": "too_large"})
FAILED = (500, {"error": "handover_failed"})


def default_hook(details, successor_pubkey, nonce):
    """2C-2b builds the real one (quiesce the volume, wrap its key). Until then: not built."""
    return 501, {"error": "handover_wrap_not_built"}


class _Bad(Exception):
    pass


def _no_dupes(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise _Bad
        out[key] = value
    return out


def _b64(value) -> bytes:
    if not isinstance(value, str) or not value:
        raise _Bad
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise _Bad from None


def _hex(value, size: int) -> bytes:
    if not isinstance(value, str) or len(value) != size * 2:
        raise _Bad
    try:
        return bytes.fromhex(value)
    except ValueError:
        raise _Bad from None


def parse_body(body) -> dict:
    """The fields decoded, or _Bad. Unknown fields and missing required fields are refused."""
    if not isinstance(body, (bytes, bytearray)) or len(body) > MAX_BODY:
        raise _Bad
    try:
        doc = json.loads(bytes(body).decode("utf-8"), object_pairs_hook=_no_dupes)
    except (ValueError, RecursionError):
        raise _Bad from None
    if not isinstance(doc, dict) or not set(FIELDS) <= set(doc) or not set(doc) <= set(FIELDS + OPTIONAL_FIELDS):
        raise _Bad
    binding = statement_sig = None  # absent: decide() refuses it, so there is no second code path
    if "binding" in doc:
        binding = _b64(doc["binding"])
        if len(binding) > MAX_BINDING:
            raise _Bad
    if "statement_sig" in doc:
        statement_sig = _b64(doc["statement_sig"])  # any length decodes; decide() refuses a length other than 64
    certs = doc["certs"]
    if certs is not None:
        if not isinstance(certs, dict) or not set(certs) <= set(CERT_FIELDS) \
                or not all(isinstance(v, str) for v in certs.values()):
            raise _Bad
    return {
        "approval_bytes": _b64(doc["approval"]),
        "approval_sig": _b64(doc["approval_sig"]),
        "boot_report": _b64(doc["boot_report"]),
        "fresh_report": _b64(doc["fresh_report"]),
        "certs": certs,  # a missing or empty bundle is decide()'s attestation_invalid, not a parse error
        "successor_pubkey": _hex(doc["successor_pubkey"], 32),
        "nonce": _hex(doc["nonce"], 32),
        "binding": binding,
        "statement_sig": statement_sig,
    }


class HandoverRoute:
    def __init__(self, store, settings, hook=None, log=None, clock=None, decide=None):
        self.store = store
        self._settings = settings
        self._hook = hook or default_hook
        self._log = log or (lambda line: print(line, flush=True))
        self._clock = clock or (lambda: datetime.now(UTC))
        self._decide = decide or handover_decide.decide
        self._busy = threading.Lock()
        self.highest_release = 0  # RAM only; raised after a successful wrap

    def _line(self, code: str) -> None:
        try:
            self._log(f"room-receipts: handover {code}")  # the code and nothing else
        except Exception:  # noqa: BLE001 a broken log must not change the answer
            pass

    def _ready(self):
        try:
            got = self._settings()
        except Exception:  # noqa: BLE001
            return None
        if not isinstance(got, dict):
            return None
        for name in SETTINGS:
            if not got.get(name):
                return None
        if len(got["approval_pubkey"]) != 32 or not all(
                isinstance(got[n], str) for n in ("own_measurement", "hotel", "chip_id", "own_report_id")):
            return None
        rid = got["own_report_id"]
        if len(rid) != REPORT_ID_LEN or any(c not in "0123456789abcdef" for c in rid) or not rid.strip("0"):
            return None
        return got

    def caller_ok(self, body) -> bool:
        """True when body carries a valid signed approval that names THIS guest (hotel, source build, chip,
        launch, window, release): the front lets such a caller in without the bearer. Reads only the fields
        "approval" and "approval_sig"; any other field is ignored. A refusal logs nothing and says nothing.
        One log line, the code word handover_caller_approval, when it lets a caller in. Never raises."""
        try:
            settings = self._ready()
            if settings is None or not isinstance(body, (bytes, bytearray)) or len(body) > MAX_BODY:
                return False
            doc = json.loads(bytes(body).decode("utf-8"), object_pairs_hook=_no_dupes)
            if not isinstance(doc, dict):
                return False
            verdict = handover_approval.check_source(
                _b64(doc["approval"]), _b64(doc["approval_sig"]), settings["approval_pubkey"],
                settings["own_measurement"], settings["hotel"], settings["chip_id"], self._clock(),
                self.highest_release, settings["own_report_id"],
            )
            if verdict != "ok":
                return False
            self._line("handover_caller_approval")
            return True
        except Exception:  # noqa: BLE001 fail closed; no detail
            return False

    def handle(self, body):
        """Return (status, doc). Auth and method are the caller's job."""
        if not self._busy.acquire(blocking=False):
            self._line("handover_busy")
            return BUSY
        try:
            return self._run(body)
        except Exception:  # noqa: BLE001 fail closed; the answer names no detail
            self._line("handover_failed")
            return FAILED
        finally:
            self._busy.release()

    def _run(self, body):
        settings = self._ready()
        if settings is None:
            self._line("handover_not_ready")
            return NOT_READY
        if isinstance(body, (bytes, bytearray)) and len(body) > MAX_BODY:
            self._line("too_large")
            return TOO_LARGE
        try:
            req = parse_body(body)
        except _Bad:
            self._line("bad_request")
            return BAD_REQUEST
        code, details = self._decide(
            req["approval_bytes"], req["approval_sig"], settings["approval_pubkey"],
            settings["own_measurement"], settings["hotel"], settings["chip_id"], self.highest_release,
            req["boot_report"], req["fresh_report"], req["certs"], req["successor_pubkey"], req["nonce"],
            self.store, self._clock, ark_sha256=settings["ark_sha256"], min_tcb=settings["min_tcb"],
            own_report_id=settings["own_report_id"], binding_bytes=req["binding"], statement_sig=req["statement_sig"],
        )
        if code != "ok":
            self._line(code)  # the code only; decide()'s reason text stays out of the log and the answer
            return 403, {"error": code}
        # the wrap target is only what decide() proved, never the request's own copy
        key = details.get("successor_pubkey") if isinstance(details, dict) else None
        nonce = details.get("nonce") if isinstance(details, dict) else None
        if not all(isinstance(v, bytes) and len(v) == 32 for v in (key, nonce)):
            self._line("handover_failed")
            return FAILED
        status, doc = self._hook(details, key, nonce)
        if status == 200:
            self.highest_release = max(self.highest_release, details["release"])
        else:
            self._line(doc.get("error", "handover_failed") if isinstance(doc, dict) else "handover_failed")
        return status, doc
