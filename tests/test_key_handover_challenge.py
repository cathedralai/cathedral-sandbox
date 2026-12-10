"""Key-handover challenge store and report_data. Fake clock and rand, no sleeps."""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "handover_challenge", ROOT / "room-kit" / "handover_challenge.py"
)
hc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hc)


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class Rand:
    def __init__(self):
        self.n = 0

    def __call__(self, size):
        self.n += 1
        return bytes([self.n]) * size


def _store(**kw):
    clock = Clock()
    return hc.ChallengeStore(clock=clock, rand=Rand(), **kw), clock


def test_happy_path():
    s, _ = _store()
    n = s.issue()
    assert isinstance(n, bytes) and len(n) == 32
    assert s.consume(n) == "ok"


def test_second_consume_fails():
    s, _ = _store()
    n = s.issue()
    assert s.consume(n) == "ok"
    assert s.consume(n) == "nonce_unknown"


def test_expiry_at_ttl_exactly():
    s, c = _store(ttl=60.0)
    n1 = s.issue()
    c.t += 59.999
    assert s.consume(n1) == "ok"
    n2 = s.issue()
    c.t += 60.0
    assert s.consume(n2) == "nonce_expired"
    assert s.consume(n2) == "nonce_unknown"


def test_unknown_nonce():
    s, _ = _store()
    s.issue()
    assert s.consume(b"\x00" * 32) == "nonce_unknown"


def test_wrong_length_and_type():
    s, _ = _store()
    n = s.issue()
    for bad in (b"", n[:-1], n + b"\x00", None, "x" * 32, 5, bytearray(n), [n], object()):
        assert s.consume(bad) == "nonce_unknown"
    assert s.consume(n) == "ok"  # bad input did not burn the open nonce


def test_max_open_drops_oldest():
    s, _ = _store(max_open=4)
    ns = [s.issue() for _ in range(5)]
    assert s.consume(ns[0]) == "nonce_unknown"
    for n in ns[1:]:
        assert s.consume(n) == "ok"


def test_expired_do_not_count_toward_max_open():
    s, c = _store(max_open=2)
    old = [s.issue(), s.issue()]
    c.t += 61
    fresh = [s.issue(), s.issue()]
    for n in fresh:
        assert s.consume(n) == "ok"
    assert s.consume(old[0]) == "nonce_unknown"


def test_failed_consume_burns_nonce():
    s, c = _store()
    n = s.issue()
    c.t += 61
    assert s.consume(n) == "nonce_expired"
    c.t -= 61  # even if time were back in range, it is gone
    assert s.consume(n) == "nonce_unknown"


NONCE = bytes([7]) * 32
BIND = bytes(range(32))


def test_report_data_fixed_vector():
    out = hc.report_data("fra-1", BIND, NONCE)
    assert len(out) == 64
    assert out.hex() == (
        "df588eaadf1fd64c5fbf8d184ff06f8a851a8c014c6720abebedfa8e70f372a0"
        "934383c7d3d0aebfa607f77b750fb481a30231a4aadbf517b94e26b4b8db8902"
    )


def test_report_data_changes_with_each_field():
    base = hc.report_data("fra-1", BIND, NONCE)
    assert hc.report_data("fra-2", BIND, NONCE) != base
    assert hc.report_data("fra-1", BIND[:-1] + b"\xff", NONCE) != base
    assert hc.report_data("fra-1", BIND, NONCE[:-1] + b"\x08") != base


def test_report_data_length_prefix_collision():
    nonce = NONCE
    assert hc.report_data("ab", b"c", nonce) != hc.report_data("a", b"bc", nonce)


def test_domain_is_not_a_068_domain():
    assert hc.DOMAIN == b"cathedral.keyhandover.challenge/v1"
    assert b"reseal" not in hc.DOMAIN
