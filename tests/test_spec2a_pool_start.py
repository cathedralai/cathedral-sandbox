"""Spec 2a (AB#894): a pool room boots its start command, and the create answers once it is ready.

An allowlist entry may name a ready probe. A start: "image" create whose entry has one answers only after
the probe passes; on timeout the room goes and the create answers 503 start_not_ready. A pool create (label
cathedral_pool) with a start needs a probe: 400 start_ready_required, before anything runs. A pool room whose
container ended is not extended, so a claim of it fails (409 room_ended) and the broker tries another hotel.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

from cathedral import sandbox_guest
from cathedral.sandbox_api import CreateSandboxRequest, ImageSource, Resources
from cathedral.sandbox_guest import DockerGuestProvider
from cathedral.sandbox_provider import SandboxOpError
from cathedral.start_commands import ReadyProbe, StartCommandsError, load_start_commands
from tests.fake_docker_cli import FakeDocker, install

RES = Resources(vcpu=1, memory_gib=1, disk_gib=5)
DESK = "sha256:" + "ab" * 32  # listed with a ready probe
BARE = "sha256:" + "cd" * 32  # listed without one
SUPERVISOR = ["desktop-supervise"]
PROBE = ["sh", "-c", "grep -qx ready /run/desktop/state"]
POOL = {"cathedral_pool": "1"}
NOT_READY = [{"contains": "/run/desktop/state", "exit": 1}]


def _write_allowlist(path: Path, timeout: int) -> Path:
    path.write_text(json.dumps({"version": 1, "entries": [
        {"image_digest": DESK, "argv": SUPERVISOR, "note": "desktop",
         "ready": {"argv": PROBE, "timeout_seconds": timeout}},
        {"image_digest": BARE, "argv": SUPERVISOR, "note": "no probe"},
    ]}), encoding="utf-8")
    return path


@pytest.fixture
def fake(tmp_path, monkeypatch) -> FakeDocker:
    docker = install(tmp_path, monkeypatch)
    docker.set(exec_model=True)
    monkeypatch.setenv("CATHEDRAL_SANDBOX_RM_TIMEOUT", "1")
    monkeypatch.setenv("CATHEDRAL_SANDBOX_RECONCILE_SECONDS", "3600")
    monkeypatch.setenv("CATHEDRAL_SANDBOX_LIVENESS_SECONDS", "0")
    monkeypatch.setattr(sandbox_guest, "LIVENESS_PS_TIMEOUT_SECONDS", 30.0)
    monkeypatch.setenv("CATHEDRAL_START_COMMANDS_PATH", str(_write_allowlist(tmp_path / "start_commands.json", 1)))
    for ref, digest in (("desk:1", DESK), ("bare:1", BARE)):
        docker.add_image(ref, image_id=digest)
        docker.set_image_config(ref, cmd=SUPERVISOR, repo_digest=f"example.com/{ref}@{digest}")
    docker.add_image("alpine:3.20")
    return docker


@pytest.fixture
def provider(fake):  # noqa: ARG001
    p = DockerGuestProvider()
    try:
        yield p
    finally:
        p.close()


_n = iter(range(10**6))


def _create(provider: DockerGuestProvider, image: str, *, start: bool = True, labels: dict | None = None) -> dict:
    request = CreateSandboxRequest(image=ImageSource(image=image), resources=RES, start_image=start,
                                   labels=labels or {})
    return provider.create(request, api_key="k", idempotency=None, body_digest=f"d{next(_n)}")


def _probes(fake: FakeDocker) -> int:
    return sum(1 for c in fake.calls_of("exec") if "/run/desktop/state" in " ".join(c))


def _live_containers(fake: FakeDocker) -> list[str]:
    return [cid for cid, c in fake.containers.items() if c.get("status", "running") == "running"]


# ---------------------------------------------------------------- the allowlist

def test_a_ready_probe_loads_and_old_entries_have_none(tmp_path) -> None:
    allow = load_start_commands(_write_allowlist(tmp_path / "s.json", 20))
    assert allow.entry_for(DESK, tuple(SUPERVISOR)).ready == ReadyProbe(argv=tuple(PROBE), timeout_seconds=20)
    assert allow.entry_for(BARE, tuple(SUPERVISOR)).ready is None
    assert allow.entry_for(DESK, ("other",)) is None and not allow.allows(DESK, ("other",))
    shipped = load_start_commands(Path(__file__).resolve().parents[1] / "cathedral" / "start_commands.json")
    assert shipped.entries and all(e.ready is None for e in shipped.entries)


@pytest.mark.parametrize("ready", [
    [], "x", {"argv": PROBE}, {"timeout_seconds": 5}, {"argv": PROBE, "timeout_seconds": 5, "extra": 1},
    {"argv": [], "timeout_seconds": 5}, {"argv": [1], "timeout_seconds": 5}, {"argv": "sh", "timeout_seconds": 5},
    {"argv": PROBE, "timeout_seconds": 0}, {"argv": PROBE, "timeout_seconds": 121},
    {"argv": PROBE, "timeout_seconds": 1.5}, {"argv": PROBE, "timeout_seconds": "5"},
    {"argv": PROBE, "timeout_seconds": True},
])
def test_a_bad_ready_probe_refuses_the_allowlist(tmp_path, ready) -> None:
    path = tmp_path / "s.json"
    path.write_text(json.dumps({"version": 1, "entries": [
        {"image_digest": DESK, "argv": SUPERVISOR, "ready": ready}]}), encoding="utf-8")
    with pytest.raises(StartCommandsError, match="ready"):
        load_start_commands(path)


# ---------------------------------------------------------------- the ready wait

def test_the_create_answers_once_the_probe_passes(fake, provider) -> None:
    fake.set(exec_rules=NOT_READY)

    def ready_soon() -> None:
        time.sleep(0.4)
        fake.set(exec_rules=[])

    threading.Thread(target=ready_soon, daemon=True).start()
    start = time.monotonic()
    doc = _create(provider, "desk:1", labels=POOL)
    assert time.monotonic() - start >= 0.4
    assert doc["start_command"] == SUPERVISOR
    assert _probes(fake) >= 2  # polled until it passed
    assert provider.get(doc["id"])["state"] == "running"


def test_a_probe_that_never_passes_removes_the_room_and_answers_503(fake, provider) -> None:
    fake.set(exec_rules=NOT_READY)
    start = time.monotonic()
    with pytest.raises(SandboxOpError) as err:
        _create(provider, "desk:1", labels=POOL)
    assert err.value.code == "start_not_ready" and err.value.http_status == 503
    assert 1.0 <= time.monotonic() - start < 10
    assert _probes(fake) >= 2
    assert _live_containers(fake) == []
    assert provider.list(labels=[], state=None) == []


def test_an_ordinary_start_create_waits_on_its_entry_probe_too(fake, provider) -> None:
    doc = _create(provider, "desk:1")
    assert doc["start_command"] == SUPERVISOR and _probes(fake) == 1


def test_a_pool_create_with_a_start_but_no_probe_is_refused_before_anything_runs(fake, provider) -> None:
    with pytest.raises(SandboxOpError) as err:
        _create(provider, "bare:1", labels=POOL)
    assert err.value.code == "start_ready_required" and err.value.http_status == 400
    assert fake.calls_of("run") == [] and fake.containers == {}
    assert provider.list(labels=[], state=None) == []


def test_creates_without_a_probe_start_as_before(fake, provider) -> None:
    doc = _create(provider, "bare:1")  # not a pool create: no probe needed
    assert doc["start_command"] == SUPERVISOR
    pool = _create(provider, "alpine:3.20", start=False, labels=POOL)  # a pool create with no start
    assert pool["start_command"] is None
    assert _probes(fake) == 0


# ---------------------------------------------------------------- no claim of an ended pool room

def _end(fake: FakeDocker, room: str) -> None:
    (cid,) = [c for c, v in fake.containers.items() if v["labels"].get("cathedral.sandbox.id") == room]
    fake.set_container(cid, status="exited", exit_code=1)


def test_the_lifetime_call_on_an_ended_pool_room_is_room_ended(fake, provider) -> None:
    room = _create(provider, "alpine:3.20", start=False, labels=POOL)["id"]
    assert provider.heartbeat(room, 600)["id"] == room  # alive: extended
    _end(fake, room)
    with pytest.raises(SandboxOpError) as err:
        provider.heartbeat(room, 600)
    assert err.value.code == "room_ended" and err.value.http_status == 409


def test_the_lifetime_call_on_an_ended_ordinary_room_is_as_before(fake, provider) -> None:
    room = _create(provider, "alpine:3.20", start=False)["id"]
    _end(fake, room)
    assert provider.heartbeat(room, 600)["id"] == room
