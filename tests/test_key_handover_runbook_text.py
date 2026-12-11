"""The new-guest runbook must name every stage word and exit code the host script can give, and hold no IP address."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "room-kit" / "sealed" / "sealed-handover-host.sh").read_text()
RUNBOOK = (ROOT / "docs" / "runbooks" / "key-handover-new-guest.md").read_text()


def test_every_stage_word_is_in_the_runbook() -> None:
    written = set(re.findall(r"\brun_stage ([a-z][a-z-]*)", SCRIPT))
    planned = set(re.findall(r"^  \d (\S+) {2,}", SCRIPT, re.M))  # the plan `check` prints
    words = written | planned
    assert {"checked", "h-up", "carried", "o-stopped", "proof", "flipped", "installing"} <= words
    missing = sorted(w for w in words if f"`{w}`" not in RUNBOOK)
    assert not missing, f"stage words not in the runbook: {missing}"


def test_every_exit_code_is_in_the_runbook() -> None:
    codes = set(re.findall(r"\bexit ([0-9])\b", SCRIPT))
    assert {"0", "1", "3", "4"} <= codes
    missing = sorted(c for c in codes if not re.search(rf"^\| {c} \|", RUNBOOK, re.M))
    assert not missing, f"exit codes without a row in the table: {missing}"


def test_the_runbook_has_no_ip_address() -> None:
    assert not re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", RUNBOOK)
