"""Key-handover successor receive step: round trip with the old side's own build_wrap. No network, no disk."""

from __future__ import annotations

import pickle
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "room-kit"))
sys.path.insert(0, str(ROOT))

import handover_decide as hd
import handover_prepare as hp
import handover_receive as hr
import handover_wrap as hw

from cathedral import snapshot_seal as ss

RKEY = Ed25519PrivateKey.from_private_bytes(b"\x05" * 32)
HOTEL = "fra-1"
BINDING = {"hotel": HOTEL, "schema": hd.BINDING_SCHEMA}
NONCE = b"\x07" * 32
VOL = bytes(range(1, 33))


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class SpyStore(hp.PrepareStore):
    """Keeps a reference to every private bytearray handed out, to check the wipe."""

    def __init__(self):
        super().__init__()
        self.taken = []

    def take_private(self, nonce, clock=None):
        out = super().take_private(nonce, clock) if clock else super().take_private(nonce)
        self.taken.append(out)
        return out


def setup(store=None, nonce=NONCE, hotel=HOTEL):
    store = store or SpyStore()
    p = store.prepare(nonce, hotel, RKEY, {"hotel": hotel, "schema": hd.BINDING_SCHEMA}, Clock())
    wrap = hw.build_wrap(bytearray(VOL), {"hotel": hotel}, p.x25519_pub, nonce)
    return store, wrap, p


def code(exc_info):
    return exc_info.value.code


def test_round_trip_with_the_old_sides_build_wrap():
    store, wrap, _ = setup()
    key = hr.receive(wrap, NONCE, HOTEL, store, Clock())
    assert isinstance(key, bytearray) and bytes(key) == VOL


def test_private_key_wiped_on_success():
    store, wrap, _ = setup()
    hr.receive(wrap, NONCE, HOTEL, store, Clock())
    assert len(store.taken) == 1 and store.taken[0] == bytearray(32)


def test_second_receive_fails_the_key_is_taken_once():
    store, wrap, _ = setup()
    hr.receive(wrap, NONCE, HOTEL, store, Clock())
    with pytest.raises(hr.ReceiveError) as e:
        hr.receive(wrap, NONCE, HOTEL, store, Clock())
    assert code(e) == "key_unavailable"


def test_nothing_prepared_fails_with_the_one_code():
    with pytest.raises(hr.ReceiveError) as e:
        hr.receive({}, NONCE, HOTEL, SpyStore(), Clock())
    assert code(e) == "key_unavailable"


def test_expired_key_fails_with_the_one_code():
    store, wrap, _ = setup()
    c = Clock()
    c.t += hp.LIFE + 1
    with pytest.raises(hr.ReceiveError) as e:
        hr.receive(wrap, NONCE, HOTEL, store, c)
    assert code(e) == "key_unavailable"


def test_wrong_nonce_fails_and_the_pending_key_stays():
    store, wrap, _ = setup()
    with pytest.raises(hr.ReceiveError) as e:
        hr.receive(wrap, b"\x09" * 32, HOTEL, store, Clock())
    assert code(e) == "key_unavailable"
    assert bytes(hr.receive(wrap, NONCE, HOTEL, store, Clock())) == VOL


def test_wrong_hotel_fails():
    store, wrap, _ = setup()
    with pytest.raises(hr.ReceiveError) as e:
        hr.receive(wrap, NONCE, "nyc-1", store, Clock())
    assert code(e) == "wrap_unopenable"
    assert store.taken[0] == bytearray(32)  # key was taken, so it is wiped


def test_wrong_key_fails_and_is_wiped():
    store = SpyStore()
    setup(store)
    other = hp.PrepareStore()
    _, wrap_other, _ = setup(other)  # a wrap sealed to a different successor key
    with pytest.raises(hr.ReceiveError) as e:
        hr.receive(wrap_other, NONCE, HOTEL, store, Clock())
    assert code(e) == "wrap_unopenable"
    assert store.taken[0] == bytearray(32)


def test_wrong_purpose_fails():
    store, _, p = setup()
    wrap = ss.seal_dek_x25519(
        VOL,
        __import__("base64").b64encode(p.x25519_pub).decode(),
        source_hotel=HOTEL,
        target_hotel=HOTEL,
        snapshot_id="snap_" + NONCE.hex(),
        target_binding_sha256=__import__("hashlib").sha256(p.x25519_pub).hexdigest(),
        purpose="some-other-purpose",
    )
    with pytest.raises(hr.ReceiveError) as e:
        hr.receive(wrap, NONCE, HOTEL, store, Clock())
    assert code(e) == "wrap_unopenable"
    assert store.taken[0] == bytearray(32)


@pytest.mark.parametrize("field", ["ciphertext", "nonce", "ephemeral_public_b64", "target_binding_sha256"])
def test_one_flipped_byte_fails(field):
    store, wrap, _ = setup()
    bad = dict(wrap)
    v = bad[field]
    bad[field] = ("0" if v[0] != "0" else "1") + v[1:]
    with pytest.raises(hr.ReceiveError) as e:
        hr.receive(bad, NONCE, HOTEL, store, Clock())
    assert code(e) == "wrap_unopenable"
    assert store.taken[0] == bytearray(32)


@pytest.mark.parametrize("bad", [None, "x", {}, {"schema": "nope"}, [1, 2]])
def test_garbage_wrap_fails(bad):
    store, _, _ = setup()
    with pytest.raises(hr.ReceiveError) as e:
        hr.receive(bad, NONCE, HOTEL, store, Clock())
    assert code(e) == "wrap_unopenable"


def test_old_package_refused_before_the_key_is_taken(monkeypatch):
    store, wrap, _ = setup()

    def old(wrap, private_raw, *, source_hotel, target_hotel, snapshot_id, target_binding_sha256=""):
        raise AssertionError

    monkeypatch.setattr(ss, "open_dek_x25519", old)
    with pytest.raises(hr.ReceiveError) as e:
        hr.receive(wrap, NONCE, HOTEL, store, Clock())
    assert code(e) == "package_too_old"
    assert store.taken == []  # nothing consumed
    monkeypatch.undo()
    assert bytes(hr.receive(wrap, NONCE, HOTEL, store, Clock())) == VOL


def test_no_secret_bytes_in_errors_reprs_or_logs(caplog, capsys):
    store, wrap, p = setup()
    secrets = [VOL, bytes(store._priv), NONCE, bytes.fromhex(wrap["ciphertext"])]
    bad = dict(wrap, ciphertext="00" + wrap["ciphertext"][2:])
    texts = []
    with caplog.at_level(0):
        with pytest.raises(hr.ReceiveError) as e:
            hr.receive(bad, NONCE, HOTEL, store, Clock())
        texts += [str(e.value), repr(e.value), repr(e.value.args), str(e.value.__cause__), str(e.value.__context__)]
        store2, wrap2, _ = setup()
        secrets.append(bytes(store2._priv))
        key = hr.receive(wrap2, NONCE, HOTEL, store2, Clock())
        texts += [repr(key)[:0], repr(store2), repr(p)]
    out = capsys.readouterr()
    texts += [out.out, out.err, caplog.text]
    assert str(e.value) == "wrap_unopenable" and e.value.__cause__ is None
    blob = "\n".join(texts)
    for s in secrets:
        assert s.hex() not in blob and repr(s) not in blob and s.hex().upper() not in blob
    assert "ReceiveError('wrap_unopenable')" == repr(e.value)


def test_error_is_not_pickle_leaky():
    # the error carries only the code word
    err = hr.ReceiveError("wrap_unopenable")
    assert pickle.loads(pickle.dumps(err)).code == "wrap_unopenable"
