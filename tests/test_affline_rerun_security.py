"""Security tests for affline_rerun: trigger secret strict mode, blob bounds, key expiry (F-21)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from cathedral.affline_rerun import (
    AFFLINE_RERUN_REQUIRE_SECRET_ENV,
    AFFLINE_RERUN_SECRET_ENV,
    AFFLINE_RERUN_SIGNING_SEED_ENV,
    MAX_BLOB_BYTES,
    AfflineRerunError,
    _claim_bytes,
    _trusted_keys_bytes,
    build_cathedral_trusted_keys_document,
    canonical_json,
    handle_affline_validate_rerun,
    require_trigger_secret,
    verify_affline_rerun_receipt,
)
from tests.test_affline_rerun_endpoint import CATHEDRAL_SEED, _request_body


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(AFFLINE_RERUN_SIGNING_SEED_ENV, CATHEDRAL_SEED)
    monkeypatch.delenv(AFFLINE_RERUN_SECRET_ENV, raising=False)
    monkeypatch.delenv(AFFLINE_RERUN_REQUIRE_SECRET_ENV, raising=False)


def _issue_receipt() -> tuple[dict, dict]:
    result = handle_affline_validate_rerun(body=_request_body(b"AFFINE:42"), headers={})
    keys_doc = json.loads(build_cathedral_trusted_keys_document().decode("utf-8"))
    return result.receipt, keys_doc


def test_require_trigger_secret_strict_fails_closed_when_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    # Default OFF preserves existing behavior when secret is unset.
    require_trigger_secret({})

    # Strict ON fails closed with 503 when secret is unset.
    monkeypatch.setenv(AFFLINE_RERUN_REQUIRE_SECRET_ENV, "1")
    with pytest.raises(AfflineRerunError) as exc:
        require_trigger_secret({})
    assert exc.value.category == "unauthorized"
    assert exc.value.http_status == 503

    # Mixed-case trigger header succeeds once secret is set.
    monkeypatch.setenv(AFFLINE_RERUN_SECRET_ENV, "top-secret-42")
    require_trigger_secret({"X-CATHEDRAL-AFFLINE-TRIGGER": "top-secret-42"})

    # Wrong secret fails with 401.
    with pytest.raises(AfflineRerunError) as exc2:
        require_trigger_secret({"X-CATHEDRAL-AFFLINE-TRIGGER": "wrong"})
    assert exc2.value.http_status == 401


def test_blob_size_caps_enforced_for_dict_and_str() -> None:
    big_val = "x" * (MAX_BLOB_BYTES + 64)
    with pytest.raises(AfflineRerunError) as exc1:
        _trusted_keys_bytes({"trusted_keys": {"blob": big_val}})
    assert exc1.value.category == "schema"

    with pytest.raises(AfflineRerunError) as exc2:
        _trusted_keys_bytes({"trusted_keys": big_val})
    assert exc2.value.category == "schema"

    with pytest.raises(AfflineRerunError) as exc3:
        _claim_bytes({"claim": {"blob": big_val}})
    assert exc3.value.category == "schema"


def test_verify_receipt_enforces_key_validity_window_and_status() -> None:
    receipt, keys_doc = _issue_receipt()
    raw = canonical_json(receipt)
    key_id = str(receipt["signing_key_id"])
    issued = datetime.strptime(str(receipt["issued_at"]), "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)

    # Positive control: in-window active key verifies.
    verified = verify_affline_rerun_receipt(raw, trusted_keys=canonical_json(keys_doc))
    assert verified.receipt_id == receipt["receipt_id"]

    # Expired key (valid_until == issued_at) is rejected.
    expired_doc = json.loads(json.dumps(keys_doc))
    expired_doc["keys"][key_id]["valid_until"] = issued.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    with pytest.raises(AfflineRerunError) as exc_exp:
        verify_affline_rerun_receipt(raw, trusted_keys=canonical_json(expired_doc))
    assert exc_exp.value.category == "key"

    # Not-yet-valid key (valid_from > issued_at) is rejected.
    future_doc = json.loads(json.dumps(keys_doc))
    future_doc["keys"][key_id]["valid_from"] = (issued + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    with pytest.raises(AfflineRerunError) as exc_fut:
        verify_affline_rerun_receipt(raw, trusted_keys=canonical_json(future_doc))
    assert exc_fut.value.category == "key"

    # Unknown status is rejected.
    bad_status_doc = json.loads(json.dumps(keys_doc))
    bad_status_doc["keys"][key_id]["status"] = "compromised"
    with pytest.raises(AfflineRerunError) as exc_st:
        verify_affline_rerun_receipt(raw, trusted_keys=canonical_json(bad_status_doc))
    assert exc_st.value.category == "key"
