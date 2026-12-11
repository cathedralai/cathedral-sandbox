"""Key-handover successor prepare step: one pending key, 300 s, fake clock. No network, no disk."""

from __future__ import annotations

import pickle
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "room-kit"))

import handover_challenge as hc
import handover_decide as hd
import handover_hook as hk
import handover_prepare as hp

KEY = Ed25519PrivateKey.from_private_bytes(b"\x05" * 32)
BINDING = {"hotel": "fra-1", "schema": hd.BINDING_SCHEMA}
N1, N2 = b"\x07" * 32, b"\x08" * 32


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def prep(store, nonce=N1, clock=None, hotel="fra-1", binding=BINDING):
    return store.prepare(nonce, hotel, KEY, binding, clock or Clock())


def code(exc_info):
    return exc_info.value.code


def test_statement_verifies_with_the_old_sides_own_check():
    p = prep(hp.PrepareStore())
    # the exact verify call handover_decide makes
    KEY.public_key().verify(bytes(p.signature), hd.statement_bytes("fra-1", N1, p.x25519_pub))
    assert len(p.x25519_pub) == 32 and len(p.signature) == 64


def test_report_data_equals_the_formula():
    p = prep(hp.PrepareStore())
    assert p.report_data == hc.report_data("fra-1", p.x25519_pub, N1) and len(p.report_data) == 64


def test_private_key_matches_the_public_key():
    s = hp.PrepareStore()
    p = prep(s)
    raw = s.take_private(N1, Clock())
    pub = X25519PrivateKey.from_private_bytes(bytes(raw)).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    assert pub == p.x25519_pub


def test_first_wins_second_prepare_is_busy_and_the_first_key_still_works():
    s = hp.PrepareStore()
    c = Clock()
    prep(s, N1, c)
    for nonce in (N2, N1):
        with pytest.raises(hp.PrepareError) as e:
            prep(s, nonce, c)
        assert code(e) == "handover_busy"
    assert len(s.take_private(N1, c)) == 32          # the first key is untouched
    with pytest.raises(hp.PrepareError) as e:
        s.take_private(N2, c)
    assert code(e) == "key_unavailable"


def test_after_expiry_or_take_a_new_prepare_works():
    s = hp.PrepareStore()
    c = Clock()
    prep(s, N1, c)
    c.t += hp.LIFE
    prep(s, N2, c)
    assert len(s.take_private(N2, c)) == 32
    prep(s, N1, c)                                    # taken: the slot is free again


def test_discard_frees_the_slot_only_for_its_own_nonce():
    s = hp.PrepareStore()
    c = Clock()
    prep(s, N1, c)
    s.discard(N2)
    with pytest.raises(hp.PrepareError):
        prep(s, N2, c)
    s.discard(N1)
    prep(s, N2, c)


def test_life_covers_nonce_plus_hook_budget_plus_close_plus_carry():
    import inspect

    budget = inspect.signature(hk.make_hook).parameters["budget_seconds"].default
    assert hp.LIFE >= inspect.signature(hc.ChallengeStore.__init__).parameters["ttl"].default + budget + hk._CLOSE_S + 30


def test_life_is_LIFE_seconds_with_a_fake_clock():
    s = hp.PrepareStore()
    c = Clock()
    prep(s, N1, c)
    c.t += hp.LIFE - 0.1
    assert len(s.take_private(N1, c)) == 32
    prep(s, N1, c)
    c.t += hp.LIFE
    with pytest.raises(hp.PrepareError) as e:
        s.take_private(N1, c)
    assert code(e) == "key_unavailable"
    c.t -= 1  # an expired key is gone, even if the clock looks earlier again
    with pytest.raises(hp.PrepareError):
        s.take_private(N1, c)
    assert s._priv is None


def test_take_once_then_gone():
    s = hp.PrepareStore()
    prep(s)
    assert len(s.take_private(N1, Clock())) == 32
    with pytest.raises(hp.PrepareError) as e:
        s.take_private(N1, Clock())
    assert code(e) == "key_unavailable"


def test_wrong_nonce_refused_and_the_pending_key_stays():
    s = hp.PrepareStore()
    prep(s)
    for bad in (N2, b"", b"\x07" * 31, None, "x" * 32):
        with pytest.raises(hp.PrepareError) as e:
            s.take_private(bad, Clock())
        assert code(e) == "key_unavailable"
    assert len(s.take_private(N1, Clock())) == 32


def test_all_take_failures_look_the_same():
    s = hp.PrepareStore()
    msgs = set()
    c = Clock()
    for setup, nonce in ((lambda: None, N1), (lambda: prep(s, N1, c), N2)):
        setup()
        with pytest.raises(hp.PrepareError) as e:
            s.take_private(nonce, c)
        msgs.add((type(e.value), str(e.value)))
    s.discard(N1)
    prep(s, N1, c)
    c.t += hp.LIFE + 1
    with pytest.raises(hp.PrepareError) as e:
        s.take_private(N1, c)
    msgs.add((type(e.value), str(e.value)))
    assert msgs == {(hp.PrepareError, "key_unavailable")}


def test_taken_and_replaced_keys_are_wiped():
    s = hp.PrepareStore()
    prep(s, N1)
    first = s._priv
    s.discard(N1)
    assert set(first) == {0}
    prep(s, N2)
    out = s.take_private(N2, Clock())
    assert any(out)  # handed over live; the caller wipes it
    hp._wipe(out)
    assert set(out) == {0}


def test_input_checks():
    s = hp.PrepareStore()
    for bad in (b"\x07" * 31, b"\x07" * 33, b"", "a" * 32, None):
        with pytest.raises(hp.PrepareError) as e:
            prep(s, bad)
        assert code(e) == "bad_nonce"
    for bad in ("", "FRA-1", "-a", "a b", "a/b", "a" * 129, "fra-1\n", None, b"fra-1"):
        with pytest.raises(hp.PrepareError) as e:
            prep(s, hotel=bad, binding={"hotel": bad})
        assert code(e) == "bad_hotel"
    with pytest.raises(hp.PrepareError) as e:
        prep(s, hotel="nyc-2")  # binding says fra-1
    assert code(e) == "hotel_mismatch"
    assert s._priv is None  # a refused prepare leaves nothing pending


def test_a_refused_prepare_keeps_the_earlier_pending_key():
    s = hp.PrepareStore()
    prep(s, N1)
    with pytest.raises(hp.PrepareError):
        prep(s, b"short")
    assert len(s.take_private(N1, Clock())) == 32


def test_signing_failure_is_one_code_word():
    s = hp.PrepareStore()

    class Boom:
        def sign(self, data):
            raise RuntimeError("secret detail")

    with pytest.raises(hp.PrepareError) as e:
        s.prepare(N1, "fra-1", Boom(), BINDING, Clock())
    assert str(e.value) == "prepare_failed" and e.value.__cause__ is None


def test_no_private_bytes_in_any_repr_str_or_error_text():
    s = hp.PrepareStore()
    p = prep(s)
    priv = bytes(s._priv)
    texts = [repr(s), str(s), repr(p), str(p), repr(hp.PrepareError("key_unavailable"))]
    with pytest.raises(hp.PrepareError) as e:
        s.take_private(N2, Clock())
    texts += [str(e.value), repr(e.value)]
    for t in texts:
        assert priv.hex() not in t and repr(priv) not in t
    assert not hasattr(p, "__dict__") and "priv" not in "".join(p.__slots__)
    for obj in (s, p):
        with pytest.raises(TypeError):
            pickle.dumps(obj)
