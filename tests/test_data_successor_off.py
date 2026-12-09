"""Option A key handover stays off until SEALED_DATA_HANDOVER=1."""
from __future__ import annotations

import importlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cathedral import data_successor  # noqa: E402


def test_default_env_is_off(monkeypatch):
    monkeypatch.delenv("SEALED_DATA_HANDOVER", raising=False)
    assert data_successor.handover_on({}) is False
    assert data_successor.handover_on({"SEALED_DATA_HANDOVER": "0"}) is False
    assert data_successor.handover_on({"SEALED_DATA_HANDOVER": "1"}) is True


def test_route_answers_handover_off_when_disabled():
    agent = data_successor.DataSuccessor(enabled=False)
    status, body = agent.handle("/room/data/successor", "POST", b"{}", True)
    assert status == 501
    assert body["error"]["code"] == "handover_off"


def test_enabled_still_not_implemented():
    agent = data_successor.DataSuccessor(enabled=True)
    status, body = agent.handle("/room/data/successor", "POST", b"{}", True)
    assert status == 501
    assert body["error"]["code"] == "handover_not_implemented"


def test_decision_doc_locks_option_a():
    text = (ROOT / "docs/decisions/2026-12-09-auto-slots-and-key-handover.md").read_text()
    assert "Option A" in text and "factor = 2" in text
    assert "SEALED_DATA_HANDOVER" in text


def test_room_receipts_wires_successor_paths():
    text = (ROOT / "room-kit/room_receipts.py").read_text()
    assert "start_data_successor" in text
    assert "data_successor" in text
    assert "/room/data/successor" in importlib.import_module("cathedral.data_successor").SUCCESSOR_ROUTE
