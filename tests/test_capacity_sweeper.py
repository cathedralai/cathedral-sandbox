import importlib.util
import json
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "capacity_sweeper", REPO / "ops" / "capacity-sweeper" / "capacity_sweeper.py"
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

GIB = 1 << 30
T0 = 1796186940.0  # 2 Dec 2026 04:49:00Z


def guest(hotel, touched, declared):
    return {"name": "qemu-system-x86", "pid": 1, "cgroup": f"/system.slice/room-sealed-{hotel}.service",
            "declared": int(declared * GIB), "declared_from": "cmdline", "touched": int(touched * GIB)}


def hotel(id, host, rooms, slots, drain=False, reserved=None, pin=False, up=True):
    d = {"id": id, "host": host, "rooms_in_use": rooms, "slots": slots, "drain": drain, "reserved_for": reserved, "up": up}
    if pin:
        d["pin_only"] = True
    return d


def tonight(nc3_rooms=9, stale_fra=False):
    hosts = [
        {"id": "frankfurt", "stale": False, "watch_stale": stale_fra, "watch": {"guests": [
            guest("nc-sealed", 23, 352), guest("nc-sealed-2", 128, 128), guest("nc-sealed-3", 128, 128),
            guest("nc-sealed-4", 47, 48)]}},
        {"id": "chicago-a", "stale": False, "watch_stale": False, "watch": {"guests": [
            guest("chi-sealed", 580, 576), guest("chi-escape", 10.7, 96), guest("chi-ur", 24.2, 24)]}},
    ]
    hotels = [
        hotel("nc-sealed", "frankfurt", 0, 1200, reserved="const"),
        hotel("nc-sealed-2", "frankfurt", 12, 480),
        hotel("nc-sealed-3", "frankfurt", nc3_rooms, 480),
        hotel("nc-sealed-4", "frankfurt", 3, 48, drain=True),
        hotel("chi-sealed", "chicago-a", 106, 1200),
        hotel("chi-escape", "chicago-a", 18, 20),
        hotel("chi-ur", "chicago-a", 0, 16),
        hotel("chi-ur-2", None, 0, 112, reserved="ur", pin=True),
    ]
    return {"hotels": hotels, "hosts": hosts}


def test_tonight_proposes_nc_sealed_3_only():
    state = module.new_state()
    messages = []
    for t in range(0, 3601, 60):
        msgs = module.tick(state, tonight(), T0 + t)
        messages.extend(msgs)
    assert not any("Capacity proposal" in m for m in messages[:-1])
    assert len(messages) == 1
    assert "nc-sealed-3" in messages[0]
    assert "128 GiB" in messages[0]
    assert "Proposal only" in messages[0]
    assert "06:19Z" in messages[0]
    assert len(state["proposals"]) == 1
    p = state["proposals"][0]
    assert p["id"] == "F1"
    assert p["hotel"] == "nc-sealed-3"
    assert p["host"] == "frankfurt"
    assert p["touched_gib"] == 128.0
    assert p["status"] == "open"
    assert p["expires"] == T0 + 3600 + 1800


def test_rooms_over_the_line_restart_the_clock():
    state = module.new_state()
    for t in range(30):
        module.tick(state, tonight(), T0 + t * 60)
    module.tick(state, tonight(nc3_rooms=12), T0 + 30 * 60)
    for t in range(31, 60):
        module.tick(state, tonight(), T0 + t * 60)
    assert not state["proposals"]
    for t in range(60, 92):  # low again from minute 31: proposal at 91
        module.tick(state, tonight(), T0 + t * 60)
    assert len(state["proposals"]) == 1
    assert state["proposals"][0]["hotel"] == "nc-sealed-3"


def test_a_proposal_expires_and_cools_down():
    state = module.new_state()
    for t in range(61):
        module.tick(state, tonight(), T0 + t * 60)
    assert len(state["proposals"]) == 1
    module.tick(state, tonight(), T0 + 90 * 60)
    assert state["proposals"][0]["status"] == "expired"
    for t in range(91, 90 + 6 * 60):  # cooldown ends at minute 450
        module.tick(state, tonight(), T0 + t * 60)
    assert len(state["proposals"]) == 1
    module.tick(state, tonight(), T0 + (90 + 6 * 60) * 60)
    assert len(state["proposals"]) == 2
    assert state["proposals"][-1]["id"] == "F2"


def test_stale_host_warns_once_and_proposes_nothing():
    state = module.new_state()
    warns = []
    for t in range(70):
        msgs = module.tick(state, tonight(stale_fra=True), T0 + t * 60)
        warns.extend(m for m in msgs if "WARN capacity: host frankfurt" in m)
    assert len(warns) == 1
    assert not state["proposals"]
    msgs = module.tick(state, tonight(), T0 + 70 * 60)
    assert any("OK capacity: host frankfurt" in m for m in msgs)


def test_broker_silence_warns_after_3_min_and_once():
    state = module.new_state()
    assert module.broker_unreachable(state, T0) == []
    assert module.broker_unreachable(state, T0 + 60) == []
    assert module.broker_unreachable(state, T0 + 120) == []
    msgs = module.broker_unreachable(state, T0 + 180)
    assert len(msgs) == 1
    assert "WARN" in msgs[0]
    assert module.broker_unreachable(state, T0 + 240) == []
    msgs = module.tick(state, tonight(), T0 + 300)
    assert any("OK capacity sweeper" in m for m in msgs)
    assert "nc-sealed-3" in state["low_since"]


def test_state_round_trip_private_and_corrupt_moved_aside(tmp_path):
    path = str(tmp_path / "state.json")
    st = module.new_state()
    st["seq"] = 3
    st["low_since"] = {"a": 1.0}
    module.save_state(path, st)
    assert (tmp_path / "state.json").stat().st_mode & 0o777 == 0o600
    loaded = module.load_state(path)
    assert loaded == st
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    loaded = module.load_state(str(bad))
    assert loaded == module.new_state()
    assert (tmp_path / "bad.json.corrupt").exists()


def test_feed_needs_the_key():
    state = module.new_state()
    lock = threading.Lock()
    server = module.serve_feed("127.0.0.1:0", __import__("hashlib").sha256(b"k").hexdigest(), state, lock)
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    try:
        req = urllib.request.Request(base + "/proposals")
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req)
        assert e.value.code == 401
        req = urllib.request.Request(base + "/proposals", headers={"Authorization": "Bearer x"})
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req)
        assert e.value.code == 401
        req = urllib.request.Request(base + "/proposals", headers={"Authorization": "Bearer k"})
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            data = json.load(resp)
        assert data["act"] is False
        assert isinstance(data["proposals"], list)
        req = urllib.request.Request(base + "/other")
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req)
        assert e.value.code == 404
    finally:
        server.shutdown()


def test_replay_command(tmp_path):
    events = []
    for i in range(61):
        events.append({"at": T0 + i * 60, "capacity": tonight()})
    f = tmp_path / "replay.json"
    f.write_text(json.dumps(events))
    result = subprocess.run(
        [sys.executable, "-I", str(REPO / "ops" / "capacity-sweeper" / "capacity_sweeper.py"), "replay", str(f)],
        capture_output=True, text=True, check=False
    )
    assert result.returncode == 0
    assert result.stdout.count("nc-sealed-3") == 1
    assert "06:19Z" in result.stdout


def test_telegram_failure_never_prints_the_token(monkeypatch, capsys):
    def fake_urlopen(req, timeout=None):
        raise urllib.error.HTTPError(
            url="https://api.telegram.org/botSECRET123/sendMessage", code=401, msg="Unauthorized",
            hdrs=None, fp=None
        )
    monkeypatch.setattr(module.urllib.request, "urlopen", fake_urlopen)
    assert module.send_telegram("SECRET123", "1", "hi") is False
    err = capsys.readouterr().err
    assert "401" in err
    assert "SECRET123" not in err


def test_run_refuses_without_the_broker_env(monkeypatch):
    monkeypatch.delenv("SWEEPER_BROKER_URL", raising=False)
    monkeypatch.delenv("SWEEPER_BROKER_READ_KEY", raising=False)
    assert module.main(["run", "--dry-run"]) == 2


def test_a_read_gap_restarts_the_low_clock():
    state = module.new_state()
    for t in range(50):
        module.tick(state, tonight(), T0 + t * 60)
    # The sweeper was down for 2 h: the hour must be seen again in full.
    for t in range(170, 229):
        module.tick(state, tonight(), T0 + t * 60)
    assert not state["proposals"]
    module.tick(state, tonight(), T0 + 230 * 60)
    assert [p["hotel"] for p in state["proposals"]] == ["nc-sealed-3"]


def test_a_wrong_type_in_the_state_file_keeps_the_default(tmp_path):
    path = tmp_path / "state.json"
    path.write_text(json.dumps({"seq": 7, "proposals": {"not": "a list"}, "low_since": []}))
    st = module.load_state(str(path))
    assert st["seq"] == 7
    assert st["proposals"] == [] and st["low_since"] == {}


def test_never_proposes_reserved_pin_only_drained_down_or_small():
    doc = tonight()
    doc["hosts"][0]["watch"]["guests"] += [guest(h, 200, 200) for h in ("pool-x", "res-x", "pin-x", "drn-x", "down-x", "small-x")]
    doc["hosts"][0]["watch"]["guests"][-1] = guest("small-x", 31.9, 200)
    doc["hotels"] += [
        hotel("pool-x", "frankfurt", 0, 100),  # the positive control
        hotel("res-x", "frankfurt", 0, 100, reserved="const"),
        hotel("pin-x", "frankfurt", 0, 100, pin=True),
        hotel("drn-x", "frankfurt", 0, 100, drain=True),
        hotel("down-x", "frankfurt", 0, 100, up=False),
        hotel("small-x", "frankfurt", 0, 100),
    ]
    state = module.new_state()
    for t in range(61):
        module.tick(state, doc, T0 + t * 60)
    assert sorted(p["hotel"] for p in state["proposals"]) == ["nc-sealed-3", "pool-x"]
