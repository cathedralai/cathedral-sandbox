"""Wave 2A (SEC-01): customer-signed sealed_only rooms and the dedicated post-create lock (room_receipts.py).

Flag off (ROOM_SEALED_ONLY_ENABLED unset): the binding is byte for byte what it was and a create's
sealed_only fields reach the room API untouched. Flag on: a sealed_only room refuses every plaintext route
with 403, even with the right bearer; its sealed routes need the room owner's Ed25519 signature, fresh,
above the watermark and never replayed.
"""
from __future__ import annotations

import base64
import importlib.util
import json
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

TESTS = Path(__file__).resolve().parent
KIT = TESTS.parent / "room-kit"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


se = _load("sealed_exec_harness_so_t", TESTS / "test_room_kit_sealed_exec.py")
rr = se.rr
KEY = se.KEY

PLAINTEXT_ROUTES = [
    ("POST", "/exec", b'{"cmd":["id"]}'),
    ("POST", "/exec/cancel", b"{}"),
    ("GET", "/exec/results/e1", None),
    ("POST", "/processes", b'{"cmd":["id"]}'),
    ("GET", "/files?path=/etc/passwd", None),
    ("PUT", "/files?path=/x", b"data"),
    ("GET", "/tar?path=/", None),
    ("PUT", "/tar?path=/", b"tar"),
    ("POST", "/terminals", b"{}"),
    ("GET", "/terminals", None),
    ("POST", "/terminals/t1/input", b"{}"),
    ("GET", "/terminals/t1/ws", None),
    ("POST", "/ports/8080/http", b"{}"),
    ("GET", "/ports/8080/ws", None),
    ("GET", "/logs", None),
    ("GET", "/stat?path=/", None),
    ("POST", "/wait", b"{}"),
    ("GET", "/desktop", None),
    ("POST", "/snapshot", b"{}"),
    ("POST", "/expose", b'{"port":80}'),
    ("POST", "/claim", b"{}"),
    ("PUT", "/directories?path=/x", b"{}"),
    ("DELETE", "/entries?path=/x", None),
    ("PUT", "/network", b"{}"),
    ("POST", "/freeze", b"{}"),
    ("POST", "/some-route-the-api-adds-later", b"{}"),
]


def _ledger(tmp_path, monkeypatch, *, sealed_only: bool = True):
    monkeypatch.setattr(rr, "tsm_provider", lambda: "sev_guest")
    monkeypatch.setattr(rr, "snp_report", se._fake_report)
    return rr.Ledger("room-a", str(tmp_path / "store"), sealed_exec=rr.SealedExec(), sealed_only=sealed_only)


class Owner:
    def __init__(self):
        self.key = Ed25519PrivateKey.generate()
        self.pub_b64 = base64.b64encode(self.key.public_key().public_bytes_raw()).decode()
        self.counter = 0

    def headers(self, ledger, room, incarnation, method, path, body, *, counter=None, ts=None, key=None):
        self.counter = self.counter + 1 if counter is None else counter
        ts = int(time.time()) if ts is None else ts
        msg = rr.room_owner_message(ledger.binding_sha256, room, incarnation, method, path, self.counter, ts, body)
        sig = (key or self.key).sign(msg)
        return {rr.ROOM_OWNER_SIGNATURE_HEADER: base64.b64encode(sig).decode(),
                rr.ROOM_OWNER_TIMESTAMP_HEADER: str(ts), rr.ROOM_OWNER_COUNTER_HEADER: str(self.counter)}


def _create(port, owner: Owner | None, room: str):
    doc = {"image": "alpine", "labels": {}}
    if owner is not None:
        doc.update({"sealed_only": True, "room_owner_pubkey": owner.pub_b64})
    return se._request(port, "POST", "/v1/sandboxes", se.canonical(doc))


class RoomApi(se.Api):
    """Answers a create with the room id the test picks; anything else as the sealed exec harness does."""

    def __init__(self, room: str):
        super().__init__()
        self.room = room
        self.answer = se.canonical({"id": room, "state": "running"})


@pytest.fixture
def sealed(tmp_path, monkeypatch):
    ledger = _ledger(tmp_path, monkeypatch)
    api = RoomApi(se.ROOM)
    port = se._front(ledger, api.port)
    owner = Owner()
    status, headers, _ = _create(port, owner, se.ROOM)
    assert status == 200, status
    receipt = se._receipt(headers)
    api.answer = se.canonical({"exit_code": 0, "stdout": se.OUTPUT, "stderr": "", "duration_ms": 1,
                               "timed_out": False, "truncated": False})
    api.seen.clear()
    return ledger, api, port, owner, receipt


# ---------------------------------------------------------------- flag off


def test_flag_off_leaves_the_binding_and_the_create_as_they_were(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("ROOM_SEALED_ONLY_ENABLED", raising=False)
    assert rr.sealed_only_wanted() is False
    off = _ledger(tmp_path / "a", monkeypatch, sealed_only=False)
    assert "sealed_only" not in off.binding and off.sealed_only is None
    assert not (tmp_path / "a" / "store" / rr.SEALED_ONLY_FILE).exists()
    api = RoomApi(se.ROOM)
    port = se._front(off, api.port)
    status, headers, _ = _create(port, Owner(), se.ROOM)
    assert status == 200
    assert "sealed_only" not in se._receipt(headers)["statement"]
    api.answer = b'{"exit_code":0}'
    # The room is plain: the bearer still runs an exec, as before.
    assert se._request(port, "POST", f"/v1/sandboxes/{se.ROOM}/exec", b'{"cmd":["id"]}')[0] == 200


@pytest.mark.parametrize("value", ["", "0", "true", "yes", "1 "])
def test_only_exactly_1_turns_it_on(monkeypatch, value) -> None:
    monkeypatch.setenv("ROOM_SEALED_ONLY_ENABLED", value)
    monkeypatch.setenv("ROOM_DEDICATED_POST_CREATE_LOCK", value)
    assert rr.sealed_only_wanted() is False and rr.dedicated_post_create_lock_wanted() is False


def test_flag_on_names_the_schema_in_the_binding_report_data_commits_to(tmp_path, monkeypatch) -> None:
    ledger = _ledger(tmp_path, monkeypatch)
    assert ledger.binding["sealed_only"] == {"schema": rr.SEALED_ONLY_SCHEMA}
    assert ledger.report[0x50:0x90] == bytes.fromhex(ledger.binding_sha256) + bytes(32)


# ---------------------------------------------------------------- create


def test_the_create_receipt_binds_sealed_only_and_the_owner_key(sealed) -> None:
    ledger, _api, _port, owner, receipt = sealed
    st = receipt["statement"]
    assert st["action"] == "create" and st["sealed_only"] is True and st["room_owner_ed25519_b64"] == owner.pub_b64
    assert st["sandbox_id"] == se.ROOM
    assert ledger.sealed_only.get(se.ROOM) == {"owner_ed25519_b64": owner.pub_b64,
                                               "incarnation": receipt["receipt_sha256"]}


@pytest.mark.parametrize("doc", [
    {"sealed_only": True},
    {"sealed_only": True, "room_owner_pubkey": "not base64!"},
    {"sealed_only": True, "room_owner_pubkey": base64.b64encode(b"x" * 31).decode()},
    {"sealed_only": "true", "room_owner_pubkey": base64.b64encode(b"x" * 32).decode()},
    {"room_owner_pubkey": base64.b64encode(b"x" * 32).decode()},
])
def test_a_bad_sealed_only_ask_is_refused_unsent(tmp_path, monkeypatch, doc) -> None:
    ledger = _ledger(tmp_path, monkeypatch)
    api = RoomApi(se.ROOM)
    port = se._front(ledger, api.port)
    status, _h, body = se._request(port, "POST", "/v1/sandboxes", se.canonical({"image": "alpine", **doc}))
    assert status == 400 and se._code(body) == "sealed_only_invalid"
    assert api.seen == []


# ---------------------------------------------------------------- the bearer is locked out


@pytest.mark.parametrize("method,suffix,body", PLAINTEXT_ROUTES)
def test_a_valid_bearer_gets_403_on_every_plaintext_route(sealed, method, suffix, body) -> None:
    _l, api, port, _owner, _r = sealed
    status, _h, out = se._request(port, method, f"/v1/sandboxes/{se.ROOM}{suffix}", body)
    assert status == 403, (method, suffix, status, out)
    assert se._code(out) == "sealed_only_plaintext_refused"
    assert api.seen == [], "nothing reached the room API"


@pytest.mark.parametrize("spelling", [f"/v1/sandboxes/{se.ROOM}/exec;x", f"/v1/sandboxes/{se.ROOM}/./exec"])
def test_another_spelling_of_exec_does_not_pass(sealed, spelling) -> None:
    _l, api, port, _o, _r = sealed
    status, _h, _out = se._request(port, "POST", spelling, b'{"cmd":["id"]}')
    assert status in (400, 403, 404)
    assert not api.execs()


@pytest.mark.parametrize("method,suffix", [("GET", ""), ("POST", "/heartbeat"), ("POST", "/lifetime"),
                                           ("DELETE", "")])
def test_lifecycle_still_works_with_the_bearer(sealed, method, suffix) -> None:
    _l, api, port, _o, _r = sealed
    api.answer = b'{"id":"%s","state":"running"}' % se.ROOM.encode()
    status, _h, _out = se._request(port, method, f"/v1/sandboxes/{se.ROOM}{suffix}", b"{}" if method == "POST" else None)
    assert status == 200
    assert api.seen and api.seen[-1][1].startswith(f"/v1/sandboxes/{se.ROOM}")


def test_a_delete_forgets_the_room_but_keeps_its_watermark(sealed) -> None:
    ledger, api, port, _owner, _receipt = sealed
    ledger.sealed_only.watermarks[se.ROOM] = 7
    api.answer = b'{"deleted":true}'
    assert se._request(port, "DELETE", f"/v1/sandboxes/{se.ROOM}")[0] == 200
    assert ledger.sealed_only.get(se.ROOM) is None
    assert ledger.sealed_only.watermarks[se.ROOM] == 7


def test_a_plain_room_beside_it_is_unchanged(sealed) -> None:
    ledger, _api, port, _o, _r = sealed
    other = "sbx_plainroom0001"
    ledger.sign({"action": "create", "target": "POST /v1/sandboxes", "sandbox_id": other, "status": 200})
    assert se._request(port, "POST", f"/v1/sandboxes/{other}/exec", b'{"cmd":["id"]}')[0] == 200


# ---------------------------------------------------------------- sealed exec: signed, fresh, once


def _sealed_exec(sealed, *, headers=None, owner_kwargs=None):
    ledger, _api, port, owner, receipt = sealed
    doc, answer_key = se.Client(ledger).seal()
    body = se.canonical(doc)
    path = f"/v1/sandboxes/{se.ROOM}/sealed-exec"
    h = headers if headers is not None else owner.headers(ledger, se.ROOM, receipt["receipt_sha256"], "POST", path, body,
                                                           **(owner_kwargs or {}))
    return se._request(port, "POST", path, body, h), h, body, doc, answer_key


def test_a_customer_signed_sealed_exec_runs(sealed) -> None:
    ledger, api, _port, _owner, _r = sealed
    (status, _headers, out), _h, _b, doc, answer_key = _sealed_exec(sealed)
    assert status == 200, out
    opened = se.Client(ledger).open(out, doc, answer_key)
    assert se.OUTPUT in json.dumps(opened), opened
    assert len(api.execs()) == 1


def test_a_sealed_exec_without_the_owner_signature_is_refused(sealed) -> None:
    _l, api, *_ = sealed
    (status, _h, out), *_ = _sealed_exec(sealed, headers={})
    assert status == 403 and se._code(out) == "room_owner_signature_required"
    assert not api.execs()


def test_a_forged_sealed_exec_is_refused(sealed) -> None:
    _l, api, *_ = sealed
    (status, _h, out), *_ = _sealed_exec(sealed, owner_kwargs={"key": Ed25519PrivateKey.generate()})
    assert status == 403 and se._code(out) == "room_owner_signature_invalid"
    assert not api.execs()


def test_a_signature_for_another_room_or_route_is_refused(sealed) -> None:
    ledger, api, port, owner, receipt = sealed
    doc, _k = se.Client(ledger).seal()
    body = se.canonical(doc)
    h = owner.headers(ledger, "sbx_otherroom00001", receipt["receipt_sha256"], "POST",
                      f"/v1/sandboxes/{se.ROOM}/sealed-exec", body)
    status, _h, out = se._request(port, "POST", f"/v1/sandboxes/{se.ROOM}/sealed-exec", body, h)
    assert status == 403 and se._code(out) == "room_owner_signature_invalid"
    h = owner.headers(ledger, se.ROOM, receipt["receipt_sha256"], "POST", f"/v1/sandboxes/{se.ROOM}/sealed-env", body)
    status, _h, out = se._request(port, "POST", f"/v1/sandboxes/{se.ROOM}/sealed-exec", body, h)
    assert status == 403 and se._code(out) == "room_owner_signature_invalid"
    assert not api.execs()


def test_a_replayed_sealed_exec_is_refused(sealed) -> None:
    _l, api, port, *_ = sealed
    (status, _h, _out), h, body, _doc, _k = _sealed_exec(sealed)
    assert status == 200
    status, _h, out = se._request(port, "POST", f"/v1/sandboxes/{se.ROOM}/sealed-exec", body, h)
    assert status == 409 and se._code(out) == "room_owner_replayed"
    assert len(api.execs()) == 1


def test_a_counter_at_or_below_the_watermark_is_refused(sealed) -> None:
    _l, api, *_ = sealed
    assert _sealed_exec(sealed, owner_kwargs={"counter": 5})[0][0] == 200
    (status, _h, out), *_ = _sealed_exec(sealed, owner_kwargs={"counter": 5})
    assert status == 409 and se._code(out) == "room_owner_counter_stale"
    (status, _h, out), *_ = _sealed_exec(sealed, owner_kwargs={"counter": 4})
    assert status == 409 and se._code(out) == "room_owner_counter_stale"
    assert len(api.execs()) == 1


def test_a_stale_timestamp_is_refused(sealed) -> None:
    _l, api, *_ = sealed
    (status, _h, out), *_ = _sealed_exec(sealed, owner_kwargs={"ts": int(time.time()) - 3600})
    assert status == 403 and se._code(out) == "room_owner_signature_invalid"
    assert not api.execs()


def test_the_watermark_and_the_room_survive_a_front_restart(sealed, tmp_path, monkeypatch) -> None:
    _l, _api, _port, owner, _receipt = sealed
    assert _sealed_exec(sealed, owner_kwargs={"counter": 9})[0][0] == 200
    again = rr.SealedOnlyRooms(str(tmp_path / "store"))
    assert again.get(se.ROOM)["owner_ed25519_b64"] == owner.pub_b64
    assert again.watermarks[se.ROOM] == 9


def test_an_unreadable_room_list_stops_the_front(tmp_path, monkeypatch) -> None:
    store = tmp_path / "store"
    store.mkdir()
    (store / rr.SEALED_ONLY_FILE).write_text("[not the list")
    with pytest.raises(ValueError):
        _ledger(tmp_path, monkeypatch)
    (store / rr.SEALED_ONLY_FILE).write_text("[]")
    with pytest.raises(RuntimeError):
        _ledger(tmp_path, monkeypatch)


@pytest.mark.parametrize("suffix", ["/sealed-env", "/sealed-secrets", "/access-tickets"])
def test_other_sealed_routes_and_viewer_grants_need_the_owner_signature(sealed, suffix) -> None:
    _l, api, port, *_ = sealed
    status, _h, out = se._request(port, "POST", f"/v1/sandboxes/{se.ROOM}{suffix}", b"{}")
    assert status == 403 and se._code(out) == "room_owner_signature_required"
    assert api.seen == []


def test_without_the_bearer_the_answer_is_401_as_before(sealed) -> None:
    _l, _api, port, *_ = sealed
    status, _h, _out = se._request(port, "POST", f"/v1/sandboxes/{se.ROOM}/exec", b'{"cmd":["id"]}',
                                   {"Authorization": "Bearer wrong"})
    assert status == 401


# ---------------------------------------------------------------- dedicated post-create lock


def test_the_post_create_lock_needs_an_owner_key(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(rr, "tsm_provider", lambda: "sev_guest")
    monkeypatch.setattr(rr, "snp_report", se._fake_report)
    ledger = rr.Ledger("room-a", str(tmp_path / "store"), sealed_only=True, post_create_lock=True)
    assert ledger.owner_key is None and ledger.post_create_lock is False
    assert "owner_post_create_lock" not in ledger.binding


@pytest.fixture
def dedicated(tmp_path, monkeypatch):
    ledger = _ledger(tmp_path, monkeypatch)
    owner = Owner()
    # The HOST_DATA owner check is covered in test_room_kit_dedicated_owner.py; here the key is set as it leaves.
    ledger.owner_key = base64.b64decode(owner.pub_b64)
    ledger.post_create_lock = True
    api = RoomApi(se.ROOM)
    port = se._front(ledger, api.port)
    ledger.sign({"action": "create", "target": "POST /v1/sandboxes", "sandbox_id": se.ROOM, "status": 200})
    return ledger, api, port, owner


def test_the_post_create_lock_refuses_an_unsigned_exec(dedicated) -> None:
    _l, api, port, _o = dedicated
    status, _h, out = se._request(port, "POST", f"/v1/sandboxes/{se.ROOM}/exec", b'{"cmd":["id"]}')
    assert status == 403 and se._code(out) == "room_owner_signature_required"
    status, _h, out = se._request(port, "POST", "/v1/workspaces", b"{}")
    assert status == 403 and se._code(out) == "room_owner_signature_required"
    assert api.seen == []


def test_the_post_create_lock_runs_an_owner_signed_exec_once(dedicated) -> None:
    ledger, api, port, owner = dedicated
    path, body = f"/v1/sandboxes/{se.ROOM}/exec", b'{"cmd":["id"]}'
    h = owner.headers(ledger, se.ROOM, ledger.room_incarnation(se.ROOM), "POST", path, body)
    assert se._request(port, "POST", path, body, h)[0] == 200
    status, _h, out = se._request(port, "POST", path, body, h)
    assert status == 409 and se._code(out) == "room_owner_replayed"
    assert len(api.execs()) == 1


def test_the_post_create_lock_leaves_lifecycle_to_the_bearer(dedicated) -> None:
    _l, _api, port, _o = dedicated
    assert se._request(port, "POST", f"/v1/sandboxes/{se.ROOM}/heartbeat", b"{}")[0] == 200
    assert se._request(port, "GET", f"/v1/sandboxes/{se.ROOM}")[0] == 200
