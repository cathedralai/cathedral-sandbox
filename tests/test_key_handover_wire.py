"""Key handover 2C-2b task 9: room_receipts.start_key_handover_route builds the wrap hook. Fakes only:
no real docker, systemctl or mount."""
from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / "room-kit"
sys.path.insert(0, str(ROOT / "tests"))

import test_key_handover_route as tr  # noqa: E402

MODS = ("handover_hook", "handover_precheck", "handover_wrap")
KEY = b"KEYBYTES-SECRET-0123456789abcdef"
SUCC = b"\x01" * 32
NONCE = b"\x02" * 32
WRAPPED = {"ct": "WRAPCIPHERTEXT-MARKER"}
ENV = {"ROOM_KEY_HANDOVER": "1", "ROOM_ID": "room-a"}


def _load(monkeypatch):
    monkeypatch.syspath_prepend(str(KIT))
    monkeypatch.syspath_prepend(str(ROOT))
    spec = importlib.util.spec_from_file_location("kit_room_receipts_t9", KIT / "room_receipts.py")
    rr = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rr)
    return rr


class FakeVolumeAgent:
    def __init__(self, rooms=False):
        self.calls, self.rooms = [], rooms

    def freeze(self, timeout_s=20):
        self.calls.append("freeze")
        return True

    def thaw(self):
        self.calls.append("thaw")

    def has_rooms(self, containers=None):
        return self.rooms


class Volumes:
    def __init__(self, agent):
        self.agent = agent


def _fakes(monkeypatch, containers_out="", ps_rc=0, active="active\n", mounted=True, quiesce_rc=0):
    """Fake the outside world: docker ps, systemctl, mount, the key tool, the wrap, the quiesce script."""
    runs, quiesce = [], []

    def run(argv, **kw):
        runs.append(list(argv))
        if argv[0] == "docker":
            if isinstance(containers_out, Exception):
                raise containers_out
            return subprocess.CompletedProcess(argv, ps_rc, containers_out, "")
        if argv[0] == "systemctl":
            return subprocess.CompletedProcess(argv, 0, active, "")
        raise AssertionError(argv)

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr("os.path.ismount", lambda p: mounted)
    import handover_hook
    import handover_wrap
    monkeypatch.setattr(handover_wrap, "derive_key", lambda timeout_s=20: bytearray(KEY))
    monkeypatch.setattr(handover_wrap, "build_wrap", lambda key, details, pub, nonce: dict(WRAPPED))
    monkeypatch.setattr(handover_hook, "run_quiesce",
                        lambda script, sub, args=(), timeout_s=60: quiesce.append((Path(script).name, sub)) or quiesce_rc)
    return runs, quiesce


def _serve(rr, volumes, capsys):
    store = object()
    route = rr.start_key_handover_route(ENV, store, tr._Ledger(), volumes)
    # a valid request body and settings, and decide() stubbed to approve
    r2, doc, lines, kw = tr._build()
    route._settings = r2._settings
    route._decide = lambda *a, **k: ("ok", {"hotel": "h1", "release": 5, "successor_pubkey": SUCC, "nonce": NONCE})
    route._log = lines.append
    return route, doc, lines


def test_hook_is_built_with_volumes_and_the_happy_path_returns_the_wrap(monkeypatch, capsys):
    rr = _load(monkeypatch)
    _fakes(monkeypatch)
    agent = FakeVolumeAgent()
    route, doc, lines = _serve(rr, Volumes(agent), capsys)
    import handover_route
    assert route._hook is not handover_route.default_hook
    assert "room-receipts: key handover route on (wrap built)" in capsys.readouterr().out
    status, answer = tr._send(route, doc)
    assert status == 200
    assert answer == {"schema": "cathedral.key-handover/v1", "hotel": "h1", "release": 5, "wrap": WRAPPED}
    assert agent.calls == ["freeze"]  # frozen on purpose, not thawed


def test_without_volumes_the_stand_in_agent_checks_the_room_containers(monkeypatch, capsys):
    rr = _load(monkeypatch)
    runs, quiesce = _fakes(monkeypatch, containers_out="abc123\n")
    route, doc, _ = _serve(rr, None, capsys)
    assert tr._send(route, doc) == (409, {"error": "handover_rooms_running"})
    assert quiesce == []
    docker = [r for r in runs if r[0] == "docker"]
    assert docker and docker[0][:3] == ["docker", "-H", "unix:///run/pool-room/docker.sock"]  # the ROOM docker


def test_without_volumes_and_no_rooms_the_hook_completes(monkeypatch, capsys):
    rr = _load(monkeypatch)
    _, quiesce = _fakes(monkeypatch, containers_out="")
    route, doc, _ = _serve(rr, None, capsys)
    assert tr._send(route, doc)[0] == 200
    assert quiesce == [("sealed-data-quiesce.sh", "stop"), ("sealed-data-quiesce.sh", "close")]


@pytest.mark.parametrize("fake", [
    {"containers_out": subprocess.TimeoutExpired("docker", 30)},
    {"containers_out": OSError("no docker")},
    {"ps_rc": 1},
])
def test_a_failing_container_list_is_503_not_ready_never_an_empty_list(monkeypatch, capsys, fake):
    rr = _load(monkeypatch)
    _fakes(monkeypatch, **fake)
    route, doc, _ = _serve(rr, None, capsys)
    assert tr._send(route, doc) == (503, {"error": "handover_not_ready"})


@pytest.mark.parametrize("fake", [{"mounted": False}, {"active": "inactive\n"}])
def test_data_not_mounted_or_api_not_active_is_503_not_ready(monkeypatch, capsys, fake):
    rr = _load(monkeypatch)
    _fakes(monkeypatch, **fake)
    route, doc, _ = _serve(rr, None, capsys)
    assert tr._send(route, doc) == (503, {"error": "handover_not_ready"})


def test_api_active_asks_for_the_room_api_unit_and_a_bad_room_id_is_false(monkeypatch):
    rr = _load(monkeypatch)
    runs, _ = _fakes(monkeypatch)
    assert rr._handover_api_active({"ROOM_ID": "room-a"})() is True
    assert runs[-1] == ["systemctl", "show", "-p", "ActiveState", "--value", "room-a.service"]
    n = len(runs)
    assert rr._handover_api_active({"ROOM_ID": "a b;rm"})() is False
    assert rr._handover_api_active({})() is False
    assert len(runs) == n


def test_data_mount_uses_the_env_or_the_sealed_data_default(monkeypatch):
    rr = _load(monkeypatch)
    seen = []
    monkeypatch.setattr("os.path.ismount", lambda p: seen.append(p) or True)
    assert rr._handover_data_mounted({})() and rr._handover_data_mounted({"SEALED_DATA_MNT": "/x"})()
    assert seen == ["/srv/sealed-data", "/x"]


def test_wrap_import_failure_serves_the_default_hook_and_prints_the_type_only(monkeypatch, capsys):
    rr = _load(monkeypatch)
    monkeypatch.setitem(sys.modules, "handover_wrap", None)  # the import raises
    route, doc, _ = _serve(rr, None, capsys)
    out = capsys.readouterr().out
    assert "room-receipts: key handover wrap NOT built: ModuleNotFoundError\n" in out
    assert "wrap built" not in out
    import handover_route
    assert route._hook is handover_route.default_hook
    assert tr._send(route, doc) == (501, {"error": "handover_wrap_not_built"})


def test_flag_off_returns_none_and_imports_none_of_the_hook_modules(monkeypatch):
    rr = _load(monkeypatch)
    for name in MODS:
        monkeypatch.delitem(sys.modules, name, raising=False)
    store = rr.start_key_handover({"ROOM_KEY_HANDOVER": "0"})
    assert store is None
    assert rr.start_key_handover_route({"ROOM_KEY_HANDOVER": "0"}, store, tr._Ledger(), None) is None
    assert not any(name in sys.modules for name in MODS)


def test_the_log_line_is_a_code_word_only(monkeypatch, capsys):
    rr = _load(monkeypatch)
    _fakes(monkeypatch)
    route, doc, _ = _serve(rr, Volumes(FakeVolumeAgent()), capsys)
    capsys.readouterr()
    tr._send(route, doc)
    tr._send(route, doc)  # a second answer too
    out = capsys.readouterr().out
    assert "room-receipts: key handover: handover_ok\n" in out
    for secret in (KEY.decode(), SUCC.hex(), NONCE.hex(), "WRAPCIPHERTEXT-MARKER", "ct"):
        assert secret not in out


def test_install_sh_installs_the_three_hook_modules_only_inside_the_flag_blocks():
    text = (KIT / "install.sh").read_text(encoding="utf-8")
    mine = tr._flag_blocks(text, "ROOM_KEY_HANDOVER")
    inside = lambda pos: any(a <= pos < b for a, b in mine)  # noqa: E731
    for name in ("handover_precheck.py", "handover_wrap.py", "handover_hook.py"):
        hits = tr._occurrences(text, name)
        assert hits and all(inside(h) for h in hits), name
    assert 'install -m 0644 "$KIT/$f" "$ROOM_OPT/bin/$f"' in text


def test_a_too_old_cathedral_package_refuses_the_wrap_and_logs_the_names(monkeypatch, capsys):
    rr = _load(monkeypatch)
    import handover_precheck
    monkeypatch.setattr(handover_precheck, "package_missing", lambda seal, cls: ["freeze", "has_rooms"])
    route, doc, _ = _serve(rr, None, capsys)
    out = capsys.readouterr().out
    assert ("room-receipts: key handover: cathedral package too old (missing: freeze, has_rooms); "
            "re-pin room-kit/versions.lock\n") in out
    assert "wrap NOT built: RuntimeError\n" in out and "wrap built" not in out
    import handover_route
    assert route._hook is handover_route.default_hook
    assert tr._send(route, doc) == (501, {"error": "handover_wrap_not_built"})


def test_flag_off_never_calls_package_missing(monkeypatch):
    rr = _load(monkeypatch)
    import handover_precheck
    monkeypatch.setattr(handover_precheck, "package_missing",
                        lambda *a: (_ for _ in ()).throw(AssertionError("called")))
    store = rr.start_key_handover({"ROOM_KEY_HANDOVER": "0"})
    assert rr.start_key_handover_route({"ROOM_KEY_HANDOVER": "0"}, store, tr._Ledger(), None) is None
