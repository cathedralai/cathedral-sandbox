"""AB#1145 hippius-signer (broker/hippius_signer/hippius_signer.py), spec 3.1, 3.2, 10.

Each test is one promise from the spec. The signer lives outside tests/ and is
loaded by path; CI collects only tests/test_*.py (scripts/ci_shard.py).
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import logging
import os
import pickle
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SIGNER_PATH = ROOT / "broker" / "hippius_signer" / "hippius_signer.py"
_spec = importlib.util.spec_from_file_location("hippius_signer_ab1145", SIGNER_PATH)
mod = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = mod
_spec.loader.exec_module(mod)

RECEIVER = "5G1Qj93Fy22grpiGKq6BEvqqmS2HVRs3jaEdMhq9absQzs6g"
ALICE = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"  # public dev key //Alice
BOB = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"  # public dev key //Bob
BODY = b'{"a":1}'
BODY_SHA = "015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862"
NONCE = 1764672000000000000
# 2026-12-02 12:00:00 UTC
T0 = 1796212800.0
DAY0 = "2026-12-02"
PAID = "/api/objectstore/sub-tokens/"
BALANCE = f"/api/billing/gamma/balance?hotkey={ALICE}"

# Stands in for key material. If it shows up in an answer, a log line or an
# error, the key would have too.
MARKER = "FAKE-KEY-MARKER-0f1e2d3c"


def router_payload(method, target, body, nonce_ns, sender, receiver, scheme="sr25519"):
    """cathedral-router router/gamma/btauth.py payload() at 00242ed, lines 54-65, verbatim."""
    parts = [
        "btauth/1",
        scheme,
        method.upper(),
        target,
        hashlib.sha256(body).hexdigest(),
        str(nonce_ns),
        sender,
        receiver,
    ]
    return "\n".join(parts).encode("utf-8")


class FakeKeypair:
    """A keypair whose repr carries the marker, so any leak of the object shows."""

    def __init__(self, secret, ss58=ALICE, how="uri"):
        self._secret = secret
        self.ss58_address = ss58
        self.how = how
        self.signed = []
        self.on_sign = None
        self.fail_with = None

    def sign(self, data):
        if self.fail_with is not None:
            raise self.fail_with
        if self.on_sign is not None:
            self.on_sign(data)
        self.signed.append(data)
        return hashlib.sha512(b"fake-signature|" + data).digest()

    def __repr__(self):
        return f"FakeKeypair(secret={self._secret!r})"


class FakeFactory:
    """bittensor_wallet.Keypair's three constructors. Unknown input raises an
    error that echoes it, as bittensor_wallet does."""

    def __init__(self, ss58=ALICE):
        self.ss58 = ss58
        self.calls = []

    def _make(self, how, text):
        self.calls.append((how, text))
        if MARKER not in text:
            raise ValueError(f"Invalid format: {text}")
        return FakeKeypair(text, self.ss58, how)

    def create_from_seed(self, seed):
        return self._make("seed", seed)

    def create_from_mnemonic(self, phrase):
        return self._make("mnemonic", phrase)

    def create_from_uri(self, uri):
        return self._make("uri", uri)


class Clock:
    def __init__(self, t=T0):
        self.t = t

    def __call__(self):
        return self.t


def make_signer(state_dir, cap=5, clock=None, nonce_clock=None):
    keypair = FakeKeypair(f"//{MARKER}")
    counter = mod.PaidCounter(str(state_dir), cap, clock or Clock())
    signer = mod.Signer(mod.HotkeyHolder(keypair), counter, nonce_clock=nonce_clock or (lambda: NONCE))
    return signer, keypair


def line(obj):
    return json.dumps(obj).encode()


def sign_req(target=PAID, method="POST", body_sha256=BODY_SHA, **extra):
    req = {"op": "sign", "method": method, "target": target, "body_sha256": body_sha256}
    req.update(extra)
    return line(req)


def counter_file(state_dir):
    return Path(state_dir) / "paid-calls.json"


def stored(state_dir):
    return json.loads(counter_file(state_dir).read_text())


# ---------------------------------------------------------------------------
# btauth/1 payload and headers


def test_payload_bytes_are_the_step0_and_router_format():
    expected = (
        b"btauth/1\nsr25519\nPOST\n/api/objectstore/sub-tokens/\n"
        b"015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862\n"
        b"1764672000000000000\n"
        b"5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY\n"
        b"5G1Qj93Fy22grpiGKq6BEvqqmS2HVRs3jaEdMhq9absQzs6g"
    )
    assert hashlib.sha256(BODY).hexdigest() == BODY_SHA
    assert mod.payload("POST", PAID, BODY_SHA, NONCE, ALICE, RECEIVER) == expected
    assert router_payload("POST", PAID, BODY, NONCE, ALICE, RECEIVER) == expected
    # Method is upper-cased, as the router does.
    assert mod.payload("post", PAID, BODY_SHA, NONCE, ALICE, RECEIVER) == expected
    for method, target, body in (("GET", BALANCE, b""), ("DELETE", "/api/objectstore/buckets/b-1/", b"")):
        sha = hashlib.sha256(body).hexdigest()
        assert mod.payload(method, target, sha, NONCE, ALICE, RECEIVER) == router_payload(method, target, body, NONCE, ALICE, RECEIVER)


def test_sign_answers_the_five_headers_over_the_payload(tmp_path):
    signer, keypair = make_signer(tmp_path)
    answer = signer.handle_line(sign_req())
    expected_payload = router_payload("POST", PAID, BODY, NONCE, ALICE, RECEIVER)
    assert keypair.signed == [expected_payload]
    assert answer == {
        "ok": True,
        "headers": {
            "X-Bittensor-Version": "1",
            "X-Bittensor-Hotkey": ALICE,
            "X-Bittensor-Receiver": RECEIVER,
            "X-Bittensor-Nonce": str(NONCE),
            "X-Bittensor-Signature": "0x" + hashlib.sha512(b"fake-signature|" + expected_payload).hexdigest(),
        },
        "cap_state": "ok",
        "paid_calls_today": 1,
        "cap": 5,
    }
    # A free call carries no cap fields: it does not touch the counter.
    assert set(signer.handle_line(sign_req(BALANCE, "GET"))) == {"ok", "headers"}


def test_receiver_is_pinned(tmp_path):
    assert mod.RECEIVER == RECEIVER
    cred = tmp_path / "cred"
    cred.mkdir()
    (cred / "hotkey").write_text(f"//{MARKER}\n")
    state = tmp_path / "state"
    state.mkdir()
    env = {
        "CREDENTIALS_DIRECTORY": str(cred),
        "HIPPIUS_SIGNER_HOTKEY_SS58": ALICE,
        "STATE_DIRECTORY": str(state),
        "HIPPIUS_SIGNER_RECEIVER": BOB,
        "RECEIVER": BOB,
        "X_BITTENSOR_RECEIVER": BOB,
    }
    signer = mod.build_signer(env, keypair_factory=FakeFactory())
    for req in (sign_req(), sign_req(BALANCE, "GET")):
        answer = signer.handle_line(req)
        assert answer["headers"]["X-Bittensor-Receiver"] == RECEIVER
    assert signer.handle_line(line({"op": "status"}))["receiver"] == RECEIVER
    # A request cannot name a receiver: the key is unknown, so the request is refused.
    assert signer.handle_line(sign_req(receiver=BOB)) == {"ok": False, "error": "bad_request"}


def test_nonce_strictly_increases_even_when_the_clock_stalls_or_steps_back(tmp_path):
    ticks = iter([NONCE, NONCE, NONCE - 5_000_000_000, NONCE + 10])
    signer, _ = make_signer(tmp_path, cap=100, nonce_clock=lambda: next(ticks))
    nonces = [int(signer.handle_line(sign_req())["headers"]["X-Bittensor-Nonce"]) for _ in range(4)]
    assert nonces == [NONCE, NONCE + 1, NONCE + 2, NONCE + 10]


def test_nonces_are_unique_under_concurrency(tmp_path):
    signer, _ = make_signer(tmp_path, cap=1000, nonce_clock=lambda: NONCE)
    got = []
    lock = threading.Lock()

    def worker():
        for _ in range(20):
            n = signer.next_nonce()
            with lock:
                got.append(n)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(got) == list(range(NONCE, NONCE + 160))


# ---------------------------------------------------------------------------
# What the signer refuses


REFUSED_TARGETS = [
    "/api/other/thing",
    "/api/objectstorex/a",
    "/api/objectstore",
    "api/objectstore/a",
    "/API/objectstore/a",
    "https://api.example.invalid/api/objectstore/a",
    "/api/objectstore/../billing/gamma/spend",
    "/api/objectstore/a/../../billing",
    "/api/objectstore/a/./b",
    "/api/objectstore/a/..",
    "/api/objectstore//a",
    "/api/objectstore/a//b",
    "/api/objectstore/%2e%2e/billing",
    "/api/objectstore/a%2Fb",
    "/api/objectstore/a\nb",
    "/api/objectstore/a\n",
    "/api/objectstore/a b",
    "/api/objectstore/a\tb",
    "/api/objectstore/a\x00b",
    "/api/objectstore/a\x7fb",
    "/api/objectstore/a?x=1 2",
    "/api/objectstore/a?x=%41",
    "/api/objectstore/a?x=/b",
    "/api/objectstore/\u00e9",
    f"/api/billing/gamma/balance?hotkey={BOB}",
    f"/api/billing/gamma/balance?hotkey={ALICE}&x=1",
    f"/api/billing/gamma/balance?x=1&hotkey={ALICE}",
    "/api/billing/gamma/balance",
    "/api/billing/gamma/balance?hotkey=",
    "/api/billing/gamma/spend",
    "/api/billing/gamma/transfer?to=x",
    "/api/chain/extrinsic/submit",
    "/api/extrinsics/",
    "",
]


@pytest.mark.parametrize("target", REFUSED_TARGETS)
def test_targets_outside_the_allowlist_are_refused(tmp_path, target):
    signer, keypair = make_signer(tmp_path)
    for method in ("GET", "POST"):
        assert signer.handle_line(sign_req(target, method)) == {"ok": False, "error": "target_refused"}
    # No route needs DELETE: the method itself is refused.
    assert signer.handle_line(sign_req(target, "DELETE")) == {"ok": False, "error": "bad_request"}
    assert keypair.signed == []
    assert not counter_file(tmp_path).exists()


@pytest.mark.parametrize("method,error", [("POST", "target_refused"), ("DELETE", "bad_request")])
def test_balance_target_is_free_for_get_only(tmp_path, method, error):
    signer, keypair = make_signer(tmp_path)
    assert signer.handle_line(sign_req(BALANCE, method)) == {"ok": False, "error": error}
    assert keypair.signed == []


TOKEN_ID = "7d1e2f3a-4b5c-4d6e-8f70-8192a3b4c5d6"

# Exactly the calls in broker/hippius.go.
BROKER_ROUTES = [
    ("POST", "/api/objectstore/sub-tokens/"),
    ("GET", "/api/objectstore/sub-tokens/?status=active"),
    ("POST", f"/api/objectstore/sub-tokens/{TOKEN_ID}/revoke/"),
    ("POST", f"/api/objectstore/sub-tokens/{TOKEN_ID.upper()}/revoke/"),
    ("POST", "/api/objectstore/buckets/"),
    ("POST", "/api/objectstore/master-tokens/"),
    ("POST", f"/api/objectstore/master-tokens/{TOKEN_ID}/revoke/"),
]


@pytest.mark.parametrize("method,target", BROKER_ROUTES)
def test_the_broker_routes_are_signed_and_paid(tmp_path, method, target):
    signer, keypair = make_signer(tmp_path)
    answer = signer.handle_line(sign_req(target, method))
    assert answer["ok"] is True and answer["cap_state"] == "ok" and answer["paid_calls_today"] == 1
    assert keypair.signed[0].split(b"\n")[2:4] == [method.encode(), target.encode()]
    assert stored(tmp_path)["count"] == 1


# Object store routes nothing in the broker calls, each refused with nothing
# signed and nothing counted.
UNNEEDED_ROUTES = [
    ("DELETE", "/api/objectstore/buckets/cathedral-vm-a/", "bad_request"),
    ("DELETE", f"/api/objectstore/sub-tokens/{TOKEN_ID}/", "bad_request"),
    ("DELETE", "/api/objectstore/master-tokens/", "bad_request"),
    ("POST", "/api/objectstore/tokens/auth/", "target_refused"),
    ("GET", "/api/objectstore/tokens/auth/", "target_refused"),
    ("POST", "/api/objectstore/", "target_refused"),
    ("GET", "/api/objectstore/buckets/", "target_refused"),
    ("POST", "/api/objectstore/buckets/cathedral-vm-a/", "target_refused"),
    ("GET", "/api/objectstore/buckets/cathedral-vm-a/", "target_refused"),
    ("GET", "/api/objectstore/sub-tokens/", "target_refused"),
    ("GET", "/api/objectstore/sub-tokens/?page=2&page_size=100", "target_refused"),
    ("GET", "/api/objectstore/sub-tokens/?status=revoked", "target_refused"),
    ("POST", "/api/objectstore/sub-tokens/?status=active", "target_refused"),
    ("GET", f"/api/objectstore/sub-tokens/{TOKEN_ID}/", "target_refused"),
    ("POST", f"/api/objectstore/sub-tokens/{TOKEN_ID}/", "target_refused"),
    ("GET", f"/api/objectstore/sub-tokens/{TOKEN_ID}/revoke/", "target_refused"),
    ("POST", "/api/objectstore/sub-tokens/1f2e-3d4c/revoke/", "target_refused"),
    ("POST", f"/api/objectstore/sub-tokens/{TOKEN_ID}/revoke/x", "target_refused"),
    ("POST", f"/api/objectstore/sub-tokens/{TOKEN_ID}/revoke", "target_refused"),
    ("GET", "/api/objectstore/master-tokens/", "target_refused"),
    ("POST", f"/api/objectstore/master-tokens/{TOKEN_ID}/", "target_refused"),
    ("POST", "/api/objectstore/master-tokens/../sub-tokens/", "target_refused"),
    ("POST", "/api/objectstore/a.b_c~d/...", "target_refused"),
]


@pytest.mark.parametrize("method,target,error", UNNEEDED_ROUTES)
def test_routes_the_broker_never_calls_are_refused(tmp_path, method, target, error):
    signer, keypair = make_signer(tmp_path)
    assert signer.handle_line(sign_req(target, method)) == {"ok": False, "error": error}
    assert keypair.signed == []
    assert not counter_file(tmp_path).exists()


BAD_REQUESTS = [
    sign_req(method="PUT"),
    sign_req(method="PATCH"),
    sign_req(method="post"),
    sign_req(method="Get"),
    sign_req(method=""),
    sign_req(body_sha256=BODY_SHA.upper()),
    sign_req(body_sha256=BODY_SHA[:-1]),
    sign_req(body_sha256=BODY_SHA + "0"),
    sign_req(body_sha256="z" * 64),
    sign_req(body_sha256=""),
    sign_req(receiver=RECEIVER),
    sign_req(nonce=str(NONCE)),
    sign_req(hotkey=BOB),
    line({"op": "sign", "method": "POST", "target": PAID}),
    line({"op": "sign", "method": 1, "target": PAID, "body_sha256": BODY_SHA}),
    line({"op": "sign", "method": "POST", "target": None, "body_sha256": BODY_SHA}),
    line({"op": "sign", "method": "POST", "target": [PAID], "body_sha256": BODY_SHA}),
    line({"op": "status", "verbose": True}),
    line({"op": "spend"}),
    line({"op": ["status"]}),
    line({}),
    line([]),
    line("status"),
    b'{"op":"sign","method":"POST","target":"/api/objectstore/a","target":"/api/objectstore/b","body_sha256":"' + BODY_SHA.encode() + b'"}',
    b'{"op":"status"} {"op":"status"}',
    b'{"op":"status"',
    b"\xff\xfe",
    b"",
    b"[" * 4000,
    None,  # read_request_line gave up: over-long, extra data, no newline or timeout
]


@pytest.mark.parametrize("raw", BAD_REQUESTS)
def test_malformed_requests_are_bad_request(tmp_path, raw):
    signer, keypair = make_signer(tmp_path)
    assert signer.handle_line(raw) == {"ok": False, "error": "bad_request"}
    assert keypair.signed == []
    assert not counter_file(tmp_path).exists()


def _feed(data, close=True, timeout_s=2.0):
    a, b = socket.socketpair()

    def send():
        # From a thread: a socketpair buffer (8 KiB on macOS) may not hold all of data.
        try:
            b.sendall(data)
            if close:
                b.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    sender = threading.Thread(target=send, daemon=True)
    sender.start()
    try:
        return mod.read_request_line(a, timeout_s)
    finally:
        a.close()
        sender.join(5)
        b.close()


def test_request_line_framing():
    status = b'{"op":"status"}'
    assert _feed(status + b"\n") == status
    # 4096 bytes including the newline is the most that is read.
    at_limit = b'{"op":"status"' + b" " * (4095 - len(status)) + b"}"
    assert len(at_limit) + 1 == 4096
    assert _feed(at_limit + b"\n") == at_limit
    over = b'{"op":"status"' + b" " * (4096 - len(status)) + b"}"
    assert _feed(over + b"\n") is None
    assert _feed(b" " * 10000 + b"\n") is None
    # Extra data after the line, and no newline at all, are refused.
    assert _feed(status + b"\n" + status + b"\n") is None
    assert _feed(status + b"\nx") is None
    assert _feed(status) is None


def test_request_read_times_out():
    started = time.monotonic()
    assert _feed(b'{"op":', close=False, timeout_s=0.3) is None
    assert time.monotonic() - started < 2


# ---------------------------------------------------------------------------
# Daily cap


def test_cap_counts_paid_calls_only_and_refuses_at_the_limit(tmp_path):
    signer, keypair = make_signer(tmp_path, cap=2)
    for _ in range(3):
        assert signer.handle_line(sign_req(BALANCE, "GET"))["ok"] is True
    assert not counter_file(tmp_path).exists()
    assert signer.handle_line(sign_req())["ok"] is True
    assert signer.handle_line(sign_req("/api/objectstore/buckets/", "POST"))["ok"] is True
    signed = len(keypair.signed)
    assert signer.handle_line(sign_req()) == {"ok": False, "error": "cap_reached"}
    assert len(keypair.signed) == signed
    assert stored(tmp_path) == {"day": DAY0, "count": 2}
    # Free calls go on over the cap.
    assert signer.handle_line(sign_req(BALANCE, "GET"))["ok"] is True
    assert signer.handle_line(line({"op": "status"})) == {
        "ok": True,
        "hotkey": ALICE,
        "receiver": RECEIVER,
        "day": DAY0,
        "paid_calls_today": 2,
        "cap": 2,
    }


def test_cap_survives_a_restart(tmp_path):
    first, _ = make_signer(tmp_path, cap=3)
    assert first.handle_line(sign_req())["ok"] is True
    assert first.handle_line(sign_req())["ok"] is True
    second, keypair = make_signer(tmp_path, cap=3)
    assert second.handle_line(line({"op": "status"}))["paid_calls_today"] == 2
    assert second.handle_line(sign_req())["ok"] is True
    assert second.handle_line(sign_req()) == {"ok": False, "error": "cap_reached"}
    assert len(keypair.signed) == 1


def test_cap_resets_on_a_new_utc_day(tmp_path):
    clock = Clock(T0 + 12 * 3600 - 1)  # 2026-12-02 23:59:59 UTC
    signer, _ = make_signer(tmp_path, cap=1, clock=clock)
    assert signer.handle_line(sign_req())["ok"] is True
    assert signer.handle_line(sign_req()) == {"ok": False, "error": "cap_reached"}
    clock.t += 2  # 2026-12-03 00:00:01 UTC
    status = signer.handle_line(line({"op": "status"}))
    assert (status["day"], status["paid_calls_today"]) == ("2026-12-03", 0)
    assert signer.handle_line(sign_req())["ok"] is True
    assert stored(tmp_path) == {"day": "2026-12-03", "count": 1}


def test_clock_stepping_back_keeps_the_later_days_count(tmp_path):
    counter_file(tmp_path).write_text(json.dumps({"day": "2026-12-03", "count": 1}))
    signer, _ = make_signer(tmp_path, cap=1)  # clock on 2026-12-02
    assert signer.handle_line(sign_req()) == {"ok": False, "error": "cap_reached"}


CORRUPT = [
    b"not json",
    b"",
    b"{",
    b"[]",
    b"[" * 3000,
    b'{"day":"2026-12-02"}',
    b'{"day":"2026-12-02","count":-1}',
    b'{"day":"2026-12-02","count":true}',
    b'{"day":"2026-12-02","count":1.0}',
    b'{"day":"2026-12-02","count":"1"}',
    b'{"day":"2026-12-02","count":1,"extra":0}',
    b'{"day":"2026-13-45","count":1}',
    b'{"day":"02-12-2026","count":1}',
    b'{"day":20261202,"count":1}',
]


@pytest.mark.parametrize("raw", CORRUPT)
def test_corrupt_counter_fails_closed_for_paid_serves_free_and_is_kept(tmp_path, caplog, raw):
    caplog.set_level(logging.DEBUG)
    counter_file(tmp_path).write_bytes(raw)
    signer, keypair = make_signer(tmp_path)
    for _ in range(3):
        assert signer.handle_line(sign_req()) == {"ok": False, "error": "counter_unavailable"}
    assert keypair.signed == []
    assert signer.handle_line(sign_req(BALANCE, "GET"))["ok"] is True
    assert signer.handle_line(line({"op": "status"})) == {"ok": False, "error": "counter_unavailable"}
    assert counter_file(tmp_path).read_bytes() == raw
    alerts = [r for r in caplog.records if "[OPS-ALERT]" in r.getMessage()]
    assert len(alerts) == 1 and "counter" in alerts[0].getMessage()


def test_unreadable_counter_fails_closed(tmp_path):
    counter_file(tmp_path).mkdir()  # open() fails with an OSError
    signer, keypair = make_signer(tmp_path)
    assert signer.handle_line(sign_req()) == {"ok": False, "error": "counter_unavailable"}
    assert signer.handle_line(sign_req(BALANCE, "GET"))["ok"] is True
    assert len(keypair.signed) == 1
    assert counter_file(tmp_path).is_dir()


def test_ops_alerts_at_80_percent_and_at_the_cap_once_per_day(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    signer, _ = make_signer(tmp_path, cap=5)

    def alerts():
        return [r.getMessage() for r in caplog.records if "[OPS-ALERT]" in r.getMessage()]

    for _ in range(3):
        signer.handle_line(sign_req())
    assert alerts() == []
    signer.handle_line(sign_req())  # 4 of 5
    assert len(alerts()) == 1 and "80%" in alerts()[0]
    # A restart after 80% does not repeat it.
    restarted, _ = make_signer(tmp_path, cap=5)
    restarted.handle_line(sign_req())  # 5 of 5
    assert len(alerts()) == 2 and "reached the daily cap" in alerts()[1]
    assert restarted.handle_line(sign_req()) == {"ok": False, "error": "cap_reached"}
    assert len(alerts()) == 2


def test_paid_answers_carry_the_cap_state(tmp_path):
    signer, _ = make_signer(tmp_path, cap=5)
    states = [signer.handle_line(sign_req())["cap_state"] for _ in range(5)]
    assert states == ["ok", "ok", "ok", "warn", "reached"]
    assert signer.handle_line(sign_req()) == {"ok": False, "error": "cap_reached"}


class Mono:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def _cap_alerts(caplog):
    return [m for m in (r.getMessage() for r in caplog.records)
            if "[OPS-ALERT]" in m and ("reached the daily cap" in m or "the daily cap is reached" in m)]


def test_every_refusal_at_the_cap_can_alert_once_an_hour(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    mono = Mono()
    counter = mod.PaidCounter(str(tmp_path), 2, Clock(), mono)
    signer = mod.Signer(mod.HotkeyHolder(FakeKeypair("//x")), counter, nonce_clock=lambda: NONCE)
    signer.handle_line(sign_req())
    signer.handle_line(sign_req())  # 2 of 2: the reached alert
    assert len(_cap_alerts(caplog)) == 1
    for _ in range(3):
        assert signer.handle_line(sign_req()) == {"ok": False, "error": "cap_reached"}
    assert len(_cap_alerts(caplog)) == 1  # within the hour of the last one
    mono.t += 3600
    assert signer.handle_line(sign_req()) == {"ok": False, "error": "cap_reached"}
    alerts = _cap_alerts(caplog)
    assert len(alerts) == 2 and "refused" in alerts[1] and "2 of 2" in alerts[1]


def test_a_restart_on_a_day_at_the_cap_alerts_on_the_first_refusal(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    counter_file(tmp_path).write_text(json.dumps({"day": DAY0, "count": 2}))
    signer, _ = make_signer(tmp_path, cap=2)
    assert signer.handle_line(sign_req()) == {"ok": False, "error": "cap_reached"}
    assert len(_cap_alerts(caplog)) == 1


def test_a_lowered_cap_alerts_on_the_first_refusal(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    counter_file(tmp_path).write_text(json.dumps({"day": DAY0, "count": 7}))
    signer, _ = make_signer(tmp_path, cap=5)
    assert signer.handle_line(sign_req()) == {"ok": False, "error": "cap_reached"}
    alerts = _cap_alerts(caplog)
    assert len(alerts) == 1 and "7 of 5" in alerts[0]


def test_the_unit_forbids_core_dumps():
    unit = (SIGNER_PATH.parent / "hippius-signer.service").read_text()
    assert "\nLimitCORE=0\n" in unit


def test_counter_is_on_disk_before_the_signature(tmp_path):
    signer, keypair = make_signer(tmp_path)
    seen = []
    keypair.on_sign = lambda _data: seen.append(stored(tmp_path)["count"])
    signer.handle_line(sign_req())
    signer.handle_line(sign_req())
    assert seen == [1, 2]
    assert os.stat(counter_file(tmp_path)).st_mode & 0o077 == 0


def test_counter_write_failure_signs_nothing(tmp_path, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    signer, keypair = make_signer(tmp_path)

    def broken_write(_state):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(signer.counter, "_write", broken_write)
    assert signer.handle_line(sign_req()) == {"ok": False, "error": "counter_unavailable"}
    assert keypair.signed == []
    assert any("[OPS-ALERT]" in r.getMessage() for r in caplog.records)
    assert signer.handle_line(sign_req(BALANCE, "GET"))["ok"] is True


def test_a_failed_signature_still_counts(tmp_path):
    signer, keypair = make_signer(tmp_path)
    keypair.fail_with = RuntimeError("signing failed")
    assert signer.handle_line(sign_req()) == {"ok": False, "error": "internal"}
    assert stored(tmp_path)["count"] == 1


@pytest.mark.parametrize("value", ["0", "100001", "-1", "1.5", "abc", "5e2", "0x10"])
def test_bad_cap_setting_stops_the_start(value):
    with pytest.raises(mod.StartupError, match="HIPPIUS_SIGNER_MAX_PAID_CALLS_PER_DAY"):
        mod.parse_cap({"HIPPIUS_SIGNER_MAX_PAID_CALLS_PER_DAY": value})


def test_cap_setting_range():
    assert mod.parse_cap({}) == 500
    assert mod.parse_cap({"HIPPIUS_SIGNER_MAX_PAID_CALLS_PER_DAY": "1"}) == 1
    assert mod.parse_cap({"HIPPIUS_SIGNER_MAX_PAID_CALLS_PER_DAY": "100000"}) == 100000


# ---------------------------------------------------------------------------
# The key


def _env(tmp_path, content=None, ss58=ALICE):
    cred = tmp_path / "cred"
    cred.mkdir(exist_ok=True)
    if content is not None:
        (cred / "hotkey").write_bytes(content if isinstance(content, bytes) else content.encode())
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    return {"CREDENTIALS_DIRECTORY": str(cred), "HIPPIUS_SIGNER_HOTKEY_SS58": ss58, "STATE_DIRECTORY": str(state)}


@pytest.mark.parametrize(
    "content, how, given",
    [
        (json.dumps({"secretSeed": f"0x{MARKER}", "secretPhrase": f"{MARKER} two three", "ss58Address": ALICE}), "seed", f"0x{MARKER}"),
        (json.dumps({"secretSeed": None, "secretPhrase": f"{MARKER}  two\nthree"}), "mnemonic", f"{MARKER} two three"),
        (f"  {MARKER} two  three\n", "mnemonic", f"{MARKER} two three"),
        (f"0x{MARKER}\n", "uri", f"0x{MARKER}"),
        (f"//{MARKER}", "uri", f"//{MARKER}"),
    ],
)
def test_key_formats(tmp_path, content, how, given):
    factory = FakeFactory()
    holder = mod.load_holder(_env(tmp_path, content), factory)
    assert holder.ss58 == ALICE
    assert factory.calls == [(how, given)]


def _start_failure(tmp_path, env, capsys, factory=None):
    code = mod.main(["--socket", str(tmp_path / "unused.sock")], env, factory or FakeFactory())
    err = capsys.readouterr().err
    assert code != 0
    assert MARKER not in err
    assert not (tmp_path / "unused.sock").exists()
    return err


def test_no_start_without_credentials_directory(tmp_path, capsys):
    env = _env(tmp_path, f"//{MARKER}")
    del env["CREDENTIALS_DIRECTORY"]
    assert "CREDENTIALS_DIRECTORY is not set" in _start_failure(tmp_path, env, capsys)


def test_no_start_when_the_credential_is_missing(tmp_path, capsys):
    assert "is missing" in _start_failure(tmp_path, _env(tmp_path), capsys)


@pytest.mark.parametrize("content", [b"", b"\n", b"   \n\t"])
def test_no_start_when_the_credential_is_empty(tmp_path, capsys, content):
    assert "is empty" in _start_failure(tmp_path, _env(tmp_path, content), capsys)


@pytest.mark.parametrize(
    "content",
    [
        f"not-a-key-{MARKER}",
        f"garbage {MARKER[::-1]}",
        json.dumps({"secretSeed": f"x{MARKER[::-1]}"}),
        json.dumps({"secretSeed": None, "secretPhrase": ""}),
        json.dumps({"publicKey": "0x00"}),
        json.dumps([MARKER]),
        "{" + MARKER,
        b"\xff\xfe" + MARKER.encode(),
    ],
)
def test_no_start_when_the_key_does_not_parse(tmp_path, capsys, content):
    class Refusing(FakeFactory):
        def _make(self, how, text):
            self.calls.append((how, text))
            raise ValueError(f"Invalid format: {text}")

    err = _start_failure(tmp_path, _env(tmp_path, content), capsys, Refusing())
    assert "not a usable hotkey" in err


def test_parse_failure_drops_the_original_error(tmp_path):
    class Refusing(FakeFactory):
        def _make(self, how, text):
            raise ValueError(f"Invalid format: {text}")

    with pytest.raises(mod.StartupError) as info:
        mod.load_holder(_env(tmp_path, f"//{MARKER}"), Refusing())
    exc = info.value
    assert exc.__cause__ is None and exc.__context__ is None
    rendered = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    assert MARKER not in rendered and MARKER not in repr(exc)


def test_no_start_on_ss58_mismatch(tmp_path, capsys):
    err = _start_failure(tmp_path, _env(tmp_path, f"//{MARKER}", ss58=BOB), capsys)
    assert ALICE in err and BOB in err


def test_no_start_without_the_public_ss58(tmp_path, capsys):
    env = _env(tmp_path, f"//{MARKER}")
    del env["HIPPIUS_SIGNER_HOTKEY_SS58"]
    assert "HIPPIUS_SIGNER_HOTKEY_SS58" in _start_failure(tmp_path, env, capsys)


def test_no_start_without_a_socket(tmp_path, capsys):
    code = mod.main([], _env(tmp_path, f"//{MARKER}"), FakeFactory())
    assert code != 0 and "no socket" in capsys.readouterr().err


def test_no_start_without_credentials_directory_as_a_process(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    env = {"PATH": os.environ.get("PATH", ""), "STATE_DIRECTORY": str(state), "HIPPIUS_SIGNER_HOTKEY_SS58": ALICE}
    sock_dir = Path(tempfile.mkdtemp(dir="/tmp"))
    try:
        proc = subprocess.run(
            [sys.executable, "-I", str(SIGNER_PATH), "--socket", str(sock_dir / "s.sock")],
            env=env, capture_output=True, text=True, timeout=30,
        )
        assert proc.returncode != 0
        assert "CREDENTIALS_DIRECTORY is not set" in proc.stderr
        assert not (sock_dir / "s.sock").exists()
    finally:
        shutil.rmtree(sock_dir, ignore_errors=True)


def test_holder_shows_only_the_ss58_prefix_and_cannot_be_copied():
    holder = mod.HotkeyHolder(FakeKeypair(f"//{MARKER}"))
    for text in (repr(holder), str(holder), f"{holder}", f"{holder!r}"):
        assert MARKER not in text and ALICE[:6] in text and ALICE not in text
    for leak in (pickle.dumps, copy.copy, copy.deepcopy, lambda h: pickle.dumps(h, protocol=0)):
        with pytest.raises(TypeError):
            leak(holder)


def test_key_never_in_an_answer_a_log_line_or_an_error(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    env = _env(tmp_path, f"//{MARKER}")
    signer = mod.build_signer(env, keypair_factory=FakeFactory())
    keypair = signer.holder._keypair
    requests = [
        line({"op": "status"}),
        sign_req(),
        sign_req(BALANCE, "GET"),
        sign_req("/api/objectstore/a\nb"),
        sign_req(method="PUT"),
        b"junk",
        None,
    ]
    answers = [signer.handle_line(r) for r in requests]
    # An error from the signing library that carries key material is logged by type only.
    keypair.fail_with = RuntimeError(f"sign failed for {keypair!r}")
    answers.append(signer.handle_line(sign_req()))
    signer.counter.cap = 1
    answers.append(signer.handle_line(sign_req()))
    assert answers[-2:] == [{"ok": False, "error": "internal"}, {"ok": False, "error": "cap_reached"}]
    blob = json.dumps(answers) + caplog.text + repr(signer.holder) + repr(signer)
    assert MARKER not in blob
    # Each request is logged, with the path but not the query.
    assert "op=sign method=GET target=/api/billing/gamma/balance result=ok" in caplog.text
    assert "hotkey=" not in caplog.text


# ---------------------------------------------------------------------------
# Socket


@pytest.fixture
def short_dir():
    # AF_UNIX paths are capped near 104 bytes on macOS: keep sockets in a short directory.
    d = Path(tempfile.mkdtemp(dir="/tmp"))
    yield d
    shutil.rmtree(d, ignore_errors=True)


def ask(path, data, half_close=False, timeout=5.0):
    """One request, one answer line, then the server closes."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        client.connect(str(path))
        client.sendall(data)
        if half_close:
            client.shutdown(socket.SHUT_WR)
        out = b""
        while not out.endswith(b"\n"):
            chunk = client.recv(65536)
            assert chunk, out
            out += chunk
        try:
            rest = client.recv(65536)
        except ConnectionResetError:
            # Linux resets the peer when the server closes with unread input (an over-long line).
            rest = b""
    assert rest == b"" and out.count(b"\n") == 1
    return json.loads(out)


def test_end_to_end_over_a_unix_socket(tmp_path, short_dir):
    signer, keypair = make_signer(tmp_path, cap=2)
    path = short_dir / "sign.sock"
    listener = mod.bind_listener(str(path))
    server = mod.Server(signer, listener, read_timeout_s=0.5)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_s": 0.05}, daemon=True)
    thread.start()
    try:
        assert (os.stat(path).st_mode & 0o777) == 0o660
        status = ask(path, b'{"op":"status"}\n')
        assert status == {"ok": True, "hotkey": ALICE, "receiver": RECEIVER, "day": DAY0, "paid_calls_today": 0, "cap": 2}
        answer = ask(path, sign_req() + b"\n")
        assert answer["ok"] is True
        assert keypair.signed == [router_payload("POST", PAID, BODY, NONCE, ALICE, RECEIVER)]
        assert answer["headers"]["X-Bittensor-Receiver"] == RECEIVER
        assert ask(path, b'{"op":"status"}\n')["paid_calls_today"] == 1
        assert ask(path, sign_req("/api/objectstore/../x") + b"\n") == {"ok": False, "error": "target_refused"}
        assert ask(path, b"{" + b" " * 5000 + b"}\n") == {"ok": False, "error": "bad_request"}
        assert ask(path, b'{"op":"status"}', half_close=True) == {"ok": False, "error": "bad_request"}  # EOF before the newline
        assert ask(path, b'{"op":"status"}') == {"ok": False, "error": "bad_request"}  # no newline: read timeout
        # A client that never finishes its line is cut off, and others are still served.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as slow:
            slow.connect(str(path))
            slow.sendall(b'{"op":')
            assert ask(path, b'{"op":"status"}\n')["ok"] is True
            slow.settimeout(5)
            assert json.loads(slow.recv(4096)) == {"ok": False, "error": "bad_request"}
    finally:
        server.shutdown()
        thread.join(5)
        listener.close()
    assert not thread.is_alive()


def test_systemd_listener_takes_the_passed_socket(short_dir):
    assert mod.systemd_listener({}) is None
    assert mod.systemd_listener({"LISTEN_PID": str(os.getpid() + 1), "LISTEN_FDS": "1"}) is None
    with pytest.raises(mod.StartupError):
        mod.systemd_listener({"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "2"})
    path = short_dir / "act.sock"
    original = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    original.bind(str(path))
    original.listen(1)
    sock = mod.systemd_listener({"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "1"}, fd=os.dup(original.fileno()))
    try:
        assert sock.family == socket.AF_UNIX and sock.type == socket.SOCK_STREAM
        assert sock.getsockname() == str(path)
    finally:
        sock.close()
        original.close()


# ---------------------------------------------------------------------------
# A real sr25519 key, where bittensor_wallet is installed (not in CI's dev extra)


def _bittensor_keypair():
    try:
        from bittensor_wallet import Keypair
    except ImportError:
        pytest.skip("bittensor_wallet is not installed")
    return Keypair


def test_real_key_signature_verifies(tmp_path):
    Keypair = _bittensor_keypair()
    holder = mod.load_holder(_env(tmp_path, "//Alice\n"))
    assert holder.ss58 == ALICE
    signer = mod.Signer(holder, mod.PaidCounter(str(tmp_path / "state"), 5, Clock()), nonce_clock=lambda: NONCE)
    answer = signer.handle_line(sign_req())
    headers = answer["headers"]
    signature = bytes.fromhex(headers["X-Bittensor-Signature"][2:])
    assert len(signature) == 64
    public = Keypair(ss58_address=headers["X-Bittensor-Hotkey"])
    assert public.verify(router_payload("POST", PAID, BODY, NONCE, ALICE, RECEIVER), signature)
    assert not public.verify(router_payload("POST", PAID, BODY, NONCE, ALICE, BOB), signature)


def test_real_keyfile_json_and_parse_error(tmp_path):
    Keypair = _bittensor_keypair()
    from bittensor_wallet import keyfile

    generated = Keypair.create_from_mnemonic(Keypair.generate_mnemonic())
    data = keyfile.serialized_keypair_to_keyfile_data(generated)
    holder = mod.load_holder(_env(tmp_path, data, ss58=generated.ss58_address))
    assert holder.ss58 == generated.ss58_address
    # bittensor_wallet's own error echoes its input; ours must not.
    secret_like = f"not-a-uri-{MARKER}"
    with pytest.raises(ValueError, match=MARKER):
        Keypair.create_from_uri(secret_like)
    other = tmp_path / "other"
    other.mkdir()
    with pytest.raises(mod.StartupError) as info:
        mod.load_holder(_env(other, secret_like))
    assert MARKER not in str(info.value) and info.value.__context__ is None


def test_real_process_end_to_end(tmp_path, short_dir):
    Keypair = _bittensor_keypair()
    # The service runs with -I, which ignores the user site; a wallet installed
    # only there is not one the signer process can load.
    if subprocess.run([sys.executable, "-I", "-c", "import bittensor_wallet"], capture_output=True).returncode != 0:
        pytest.skip("bittensor_wallet is not importable with -I")
    env = _env(tmp_path, "//Alice\n")
    env["PATH"] = os.environ.get("PATH", "")
    sock = short_dir / "sign.sock"
    proc = subprocess.Popen(
        [sys.executable, "-I", str(SIGNER_PATH), "--socket", str(sock)],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        deadline = time.monotonic() + 20
        while True:
            assert proc.poll() is None, proc.stderr.read()
            assert time.monotonic() < deadline
            try:
                status = ask(sock, b'{"op":"status"}\n')
                break
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(0.05)
        assert status["hotkey"] == ALICE
        body_sha = hashlib.sha256(b"").hexdigest()
        headers = ask(sock, sign_req(BALANCE, "GET", body_sha) + b"\n")["headers"]
        signed = mod.payload("GET", BALANCE, body_sha, int(headers["X-Bittensor-Nonce"]), ALICE, RECEIVER)
        assert Keypair(ss58_address=ALICE).verify(signed, bytes.fromhex(headers["X-Bittensor-Signature"][2:]))
    finally:
        proc.terminate()
        _, err = proc.communicate(timeout=10)
    assert "op=sign method=GET target=/api/billing/gamma/balance result=ok" in err
    assert headers["X-Bittensor-Signature"][2:] not in err
