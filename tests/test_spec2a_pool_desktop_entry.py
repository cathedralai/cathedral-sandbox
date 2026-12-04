"""Spec 2a (AB#894): the allowlist entry of cathedral-desktop's pool variant.

The pool variant is the live desktop by digest plus one layer with desktop-up, and the CMD
desktop-up --foreground --vnc-auth none --web-listen 127.0.0.1: no tunnel, no VNC password, the page on
localhost (cathedral-desktop pool/Dockerfile). A pool create with a
start needs a ready probe; this entry's passes once /run/desktop/state reads ready, which the desktop's
supervisor writes after the display, the page on 6080 and an RFB greeting on 5901 answer. The digest is
the variant published from cathedral-desktop main e8821b0d (tag pool-e8821b0d...). The API's tunnel
desktop entries stay as they are.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from cathedral import sandbox_guest
from cathedral.sandbox_api import CreateSandboxRequest, ImageSource, Resources
from cathedral.sandbox_guest import DockerGuestProvider
from cathedral.sandbox_provider import SandboxOpError
from cathedral.start_commands import READY_TIMEOUT_MAX_SECONDS, ReadyProbe, load_start_commands
from tests.fake_docker_cli import FakeDocker, install

SHIPPED = Path(__file__).resolve().parents[1] / "cathedral" / "start_commands.json"
POOL_ARGV = ("desktop-up", "--foreground", "--vnc-auth", "none", "--web-listen", "127.0.0.1")
TUNNEL_ARGV = ("desktop-up", "--tunnel", "--foreground")
# cathedral-desktop :pool-e8821b0d8bb029b48ce6458b2d5c3cc677bb32a3, publish run 47067342595.
POOL_DIGEST = "sha256:2bbb6194a63caba5448ff5d42bca369100aa77cc275725cef094cc4e53eca24c"
PROBE = ("sh", "-c", "grep -qx ready /run/desktop/state")  # spec 2a r3 3.1
TUNNEL_DIGESTS = {
    "sha256:d1a0e45cf1aeca6d1eb2ec0295296cd5db29c229284d80e88085065abcc8cbe9",
    "sha256:aa77f9197555ff4500d22150eedc44801f54471ded1796e0b340d643e9ff67a7",
    "sha256:20f01a7562ed9ec894dbb6fb8904ff92b64d9b6c810d5bd3307fa063c2e2ec72",  # the API's live desktop
}
RES = Resources(vcpu=1, memory_gib=1, disk_gib=5)
POOL = {"cathedral_pool": "1"}
NOT_READY = [{"contains": "/run/desktop/state", "exit": 1}]


def _pool_entry():
    entries = [e for e in load_start_commands(SHIPPED).entries if e.argv == POOL_ARGV]
    assert len(entries) == 1
    return entries[0]


# ---------------------------------------------------------------- the shipped file

def test_the_pool_desktop_entry_names_the_spec_probe_with_a_bounded_timeout() -> None:
    entry = _pool_entry()
    assert entry.ready == ReadyProbe(argv=PROBE, timeout_seconds=30)
    assert entry.ready.timeout_seconds <= READY_TIMEOUT_MAX_SECONDS
    assert entry.image_digest == POOL_DIGEST
    assert entry.image_digest not in TUNNEL_DIGESTS


def test_the_api_desktop_entries_are_unchanged_and_the_argvs_do_not_cross() -> None:
    allow = load_start_commands(SHIPPED)
    tunnel = {e.image_digest: e for e in allow.entries if e.argv == TUNNEL_ARGV}
    assert set(tunnel) == TUNNEL_DIGESTS
    assert all(e.ready is None for e in tunnel.values())
    assert not any(allow.allows(digest, POOL_ARGV) for digest in TUNNEL_DIGESTS)
    assert not allow.allows(_pool_entry().image_digest, TUNNEL_ARGV)


# ---------------------------------------------------------------- creates on the shipped file

@pytest.fixture
def fake(tmp_path, monkeypatch) -> FakeDocker:
    docker = install(tmp_path, monkeypatch)
    docker.set(exec_model=True)
    monkeypatch.setenv("CATHEDRAL_SANDBOX_RM_TIMEOUT", "1")
    monkeypatch.setenv("CATHEDRAL_SANDBOX_RECONCILE_SECONDS", "3600")
    monkeypatch.setenv("CATHEDRAL_SANDBOX_LIVENESS_SECONDS", "0")
    monkeypatch.setattr(sandbox_guest, "LIVENESS_PS_TIMEOUT_SECONDS", 30.0)
    monkeypatch.setenv("CATHEDRAL_START_COMMANDS_PATH", str(SHIPPED))
    images = (("desk-pool:1", _pool_entry().image_digest, POOL_ARGV),
              ("desk-api:1", "sha256:20f01a7562ed9ec894dbb6fb8904ff92b64d9b6c810d5bd3307fa063c2e2ec72", TUNNEL_ARGV))
    for ref, digest, cmd in images:
        docker.add_image(ref, image_id=digest)
        docker.set_image_config(ref, cmd=list(cmd), repo_digest=f"ghcr.io/cathedralai/cathedral-desktop@{digest}")
    return docker


@pytest.fixture
def provider(fake):
    p = DockerGuestProvider()
    try:
        yield p
    finally:
        p.close()


_n = iter(range(10**6))


def _create(provider: DockerGuestProvider, image: str, *, labels: dict | None = None) -> dict:
    request = CreateSandboxRequest(image=ImageSource(image=image), resources=RES, start_image=True,
                                   labels=labels or {})
    return provider.create(request, api_key="k", idempotency=None, body_digest=f"d{next(_n)}")


def _probes(fake: FakeDocker) -> list[list[str]]:
    return [c for c in fake.calls_of("exec") if "/run/desktop/state" in " ".join(c)]


def test_a_pool_create_of_the_variant_answers_once_the_desktop_is_ready(fake, provider) -> None:
    fake.set(exec_rules=NOT_READY)
    flipped: list[float] = []

    def ready_soon() -> None:
        while not _probes(fake):
            time.sleep(0.02)
        time.sleep(0.3)
        fake.set(exec_rules=[])
        flipped.append(time.monotonic())

    threading.Thread(target=ready_soon, daemon=True).start()
    doc = _create(provider, "desk-pool:1", labels=POOL)
    assert flipped and time.monotonic() >= flipped[0]
    assert doc["start_command"] == list(POOL_ARGV)
    probes = _probes(fake)
    assert len(probes) >= 2 and all(c[-3:] == list(PROBE) for c in probes)
    assert provider.get(doc["id"])["state"] == "running"


def test_the_api_desktop_starts_as_before_and_cannot_be_pooled(fake, provider) -> None:
    doc = _create(provider, "desk-api:1")  # the API's start: "image" create: no probe, no wait
    assert doc["start_command"] == list(TUNNEL_ARGV) and _probes(fake) == []
    with pytest.raises(SandboxOpError) as err:  # its entry has no probe, so a pool create is refused
        _create(provider, "desk-api:1", labels=POOL)
    assert err.value.code == "start_ready_required" and err.value.http_status == 400
