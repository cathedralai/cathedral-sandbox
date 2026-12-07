"""Bolt #3: exec, process start, process stop and a spill read check the room's owner before any side effect.

The broker is the only key holder today and checks ownership itself, so this is the second wall: a caller
with another key must not run, start or stop anything in the room, or read a running exec's output. The
command must not reach the engine at all (the old check came after the command had run).
"""

from __future__ import annotations

import pytest

from cathedral.exec_spill import close_spill, open_spill, spill_path
from cathedral.sandbox_api import CreateSandboxRequest, ExecRequest, FileGet, ImageSource, Resources
from cathedral.sandbox_guest import DockerGuestProvider
from cathedral.sandbox_provider import SandboxOpError
from tests.fake_docker_cli import FakeDocker, install

RES = Resources(vcpu=1, memory_gib=1, disk_gib=5)
TOKEN = "ab" * 16


@pytest.fixture
def fake(tmp_path, monkeypatch) -> FakeDocker:
    docker = install(tmp_path, monkeypatch)
    docker.add_image("alpine:3.20")
    docker.set(exec_model=True)
    return docker


@pytest.fixture
def provider(fake, monkeypatch):
    monkeypatch.delenv("CATHEDRAL_SEALED_SECRETS_DIR", raising=False)
    p = DockerGuestProvider()
    yield p
    p.close()


def _room(provider) -> str:
    req = CreateSandboxRequest(image=ImageSource(image="alpine:3.20"), resources=RES)
    sid = provider.create(req, api_key="k", idempotency=None, body_digest="x")["id"]
    provider._probe_image(provider._guests[sid])  # noqa: SLF001 any probe runs now, not inside a counted call
    return sid


def _execs(fake: FakeDocker, marker: str) -> int:
    return sum(1 for call in fake.calls if call and call[0] == "exec" and any(marker in part for part in call))


def _as(provider, key: str) -> None:
    provider._inner._ctx.api_key = key  # noqa: SLF001


def _refused(err) -> None:
    assert (err.value.code, err.value.http_status) == ("sandbox_not_found", 404)


def test_non_owner_exec_is_404_and_never_reaches_the_engine(fake, provider) -> None:
    sid = _room(provider)
    _as(provider, "other")
    with pytest.raises(SandboxOpError) as err:
        provider.exec(sid, ExecRequest(cmd=["echo", "intruder-exec"], timeout_seconds=5))
    _refused(err)
    assert _execs(fake, "intruder-exec") == 0


def test_owner_exec_still_runs(fake, provider) -> None:
    sid = _room(provider)
    _as(provider, "k")
    result = provider.exec(sid, ExecRequest(cmd=["echo", "owner-exec"], timeout_seconds=5))
    assert result.exit_code == 0
    assert _execs(fake, "owner-exec") == 1


def test_non_owner_process_start_is_404_and_starts_nothing(fake, provider) -> None:
    sid = _room(provider)
    _as(provider, "other")
    with pytest.raises(SandboxOpError) as err:
        provider.start_process(sid, ExecRequest(cmd=["sleep", "intruder-start"]))
    _refused(err)
    assert _execs(fake, "intruder-start") == 0
    assert provider._guests[sid].guest_processes == {}  # noqa: SLF001


def test_owner_process_start_and_stop_still_work(fake, provider) -> None:
    sid = _room(provider)
    _as(provider, "k")
    pid = provider.start_process(sid, ExecRequest(cmd=["sleep", "owner-start"])).process_id
    assert _execs(fake, "owner-start") == 1
    provider.stop_process(sid, pid)
    assert _execs(fake, f".process-{pid}.log") >= 1  # the pkill, which names the process's log


def test_non_owner_process_stop_is_404_and_signals_nothing(fake, provider) -> None:
    sid = _room(provider)
    _as(provider, "k")
    pid = provider.start_process(sid, ExecRequest(cmd=["sleep", "victim"])).process_id
    before = _execs(fake, "pkill")
    _as(provider, "other")
    with pytest.raises(SandboxOpError) as err:
        provider.stop_process(sid, pid)
    _refused(err)
    assert _execs(fake, "pkill") == before


def test_spill_read_is_owner_only(provider) -> None:
    sid = _room(provider)
    spill = open_spill(sid, TOKEN, 1024)
    try:
        spill.add("stdout", b"secret output\n")
        _as(provider, "other")
        with pytest.raises(SandboxOpError) as err:
            provider.read_file(sid, FileGet(path=spill_path(TOKEN, "stdout")))
        _refused(err)
        _as(provider, "k")
        data, total = provider.read_file(sid, FileGet(path=spill_path(TOKEN, "stdout")))
        assert (data, total) == (b"secret output\n", 14)
    finally:
        close_spill(sid, TOKEN)


def test_spill_read_of_an_unknown_room_is_404(provider) -> None:
    _as(provider, "k")
    with pytest.raises(SandboxOpError) as err:
        provider.read_file("sbx_nope", FileGet(path=spill_path(TOKEN, "stdout")))
    _refused(err)
