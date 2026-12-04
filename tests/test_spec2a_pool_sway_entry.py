"""Spec 2a (AB#894): the allowlist entry of cathedral-desktop's Sway pool variant.

The Sway pool variant (cathedral-desktop pool/sway, PR63) is the benched Sway desktop: Sway headless,
wayvnc on 127.0.0.1:5900, websockify on 127.0.0.1:6080, no tunnel, no VNC password, with
desktop-supervisor as its whole argv (CMD, no ENTRYPOINT). Its entry names spec 2a's probe
(grep -qx ready /run/desktop/state) with 30 s; the supervisor writes ready once the Sway IPC socket, an
RFB greeting on 5900 and a 101 on 6080 answer. It is added beside the TigerVNC pool entry, which stays,
and the API's tunnel desktop entries stay as they are.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from cathedral import sandbox_guest
from cathedral.sandbox_api import CreateSandboxRequest, ImageSource, Resources
from cathedral.sandbox_guest import DockerGuestProvider
from cathedral.start_commands import READY_TIMEOUT_MAX_SECONDS, ReadyProbe, load_start_commands
from tests.fake_docker_cli import FakeDocker, install

SHIPPED = Path(__file__).resolve().parents[1] / "cathedral" / "start_commands.json"
SWAY_ARGV = ("/usr/local/bin/desktop-supervisor",)
# cathedral-desktop :pool-sway-b857953c6cbc3a09d8ff771a3e638029455c3938, publish run 47277787208 (an OCI index:
# linux/amd64 plus its attestation manifest, as the benched bench-sway image).
SWAY_DIGEST = "sha256:5807abd7b65996da5e8e31ce0c67d690a94a8c181ab6274394c2cc45e0360b39"
PROBE = ("sh", "-c", "grep -qx ready /run/desktop/state")  # spec 2a r3 3.1
TIGERVNC_POOL_ARGV = ("desktop-up", "--foreground", "--vnc-auth", "none", "--web-listen", "127.0.0.1")
TIGERVNC_POOL_DIGEST = "sha256:2bbb6194a63caba5448ff5d42bca369100aa77cc275725cef094cc4e53eca24c"
TUNNEL_ARGV = ("desktop-up", "--tunnel", "--foreground")
TUNNEL_DIGESTS = {
    "sha256:d1a0e45cf1aeca6d1eb2ec0295296cd5db29c229284d80e88085065abcc8cbe9",
    "sha256:aa77f9197555ff4500d22150eedc44801f54471ded1796e0b340d643e9ff67a7",
    "sha256:20f01a7562ed9ec894dbb6fb8904ff92b64d9b6c810d5bd3307fa063c2e2ec72",
}
RES = Resources(vcpu=1, memory_gib=1, disk_gib=5)
POOL = {"cathedral_pool": "1"}
NOT_READY = [{"contains": "/run/desktop/state", "exit": 1}]


def _sway_entry():
    entries = [e for e in load_start_commands(SHIPPED).entries if e.argv == SWAY_ARGV]
    assert len(entries) == 1
    return entries[0]


# ---------------------------------------------------------------- the shipped file

def test_the_sway_pool_entry_names_the_spec_probe_with_a_bounded_timeout() -> None:
    entry = _sway_entry()
    assert entry.image_digest == SWAY_DIGEST
    assert entry.ready == ReadyProbe(argv=PROBE, timeout_seconds=30)
    assert entry.ready.timeout_seconds <= READY_TIMEOUT_MAX_SECONDS


def test_sway_is_added_and_nothing_is_removed_and_the_argvs_do_not_cross() -> None:
    allow = load_start_commands(SHIPPED)
    assert len(allow.entries) == 5
    tigervnc = [e for e in allow.entries if e.argv == TIGERVNC_POOL_ARGV]
    assert [e.image_digest for e in tigervnc] == [TIGERVNC_POOL_DIGEST]
    assert tigervnc[0].ready == ReadyProbe(argv=PROBE, timeout_seconds=30)
    assert {e.image_digest for e in allow.entries if e.argv == TUNNEL_ARGV} == TUNNEL_DIGESTS
    sway = _sway_entry().image_digest
    assert sway != TIGERVNC_POOL_DIGEST and sway not in TUNNEL_DIGESTS
    assert not allow.allows(sway, TIGERVNC_POOL_ARGV) and not allow.allows(sway, TUNNEL_ARGV)
    assert not allow.allows(TIGERVNC_POOL_DIGEST, SWAY_ARGV)
    assert not any(allow.allows(digest, SWAY_ARGV) for digest in TUNNEL_DIGESTS)


# ---------------------------------------------------------------- a pool create on the shipped file

@pytest.fixture
def fake(tmp_path, monkeypatch) -> FakeDocker:
    docker = install(tmp_path, monkeypatch)
    docker.set(exec_model=True)
    monkeypatch.setenv("CATHEDRAL_SANDBOX_RM_TIMEOUT", "1")
    monkeypatch.setenv("CATHEDRAL_SANDBOX_RECONCILE_SECONDS", "3600")
    monkeypatch.setenv("CATHEDRAL_SANDBOX_LIVENESS_SECONDS", "0")
    monkeypatch.setattr(sandbox_guest, "LIVENESS_PS_TIMEOUT_SECONDS", 30.0)
    monkeypatch.setenv("CATHEDRAL_START_COMMANDS_PATH", str(SHIPPED))
    digest = _sway_entry().image_digest
    docker.add_image("desk-sway:1", image_id=digest)
    docker.set_image_config("desk-sway:1", cmd=list(SWAY_ARGV), repo_digest=f"ghcr.io/cathedralai/cathedral-desktop@{digest}")
    return docker


@pytest.fixture
def provider(fake):
    p = DockerGuestProvider()
    try:
        yield p
    finally:
        p.close()


def _probes(fake: FakeDocker) -> list[list[str]]:
    return [c for c in fake.calls_of("exec") if "/run/desktop/state" in " ".join(c)]


def test_a_pool_create_of_the_sway_variant_answers_once_the_desktop_is_ready(fake, provider) -> None:
    fake.set(exec_rules=NOT_READY)
    flipped: list[float] = []

    def ready_soon() -> None:
        while not _probes(fake):
            time.sleep(0.02)
        time.sleep(0.3)
        fake.set(exec_rules=[])
        flipped.append(time.monotonic())

    threading.Thread(target=ready_soon, daemon=True).start()
    request = CreateSandboxRequest(image=ImageSource(image="desk-sway:1"), resources=RES, start_image=True,
                                   labels=dict(POOL))
    doc = provider.create(request, api_key="k", idempotency=None, body_digest="d-sway-1")
    assert flipped and time.monotonic() >= flipped[0]
    assert doc["start_command"] == list(SWAY_ARGV)
    probes = _probes(fake)
    assert len(probes) >= 2 and all(c[-3:] == list(PROBE) for c in probes)
    assert provider.get(doc["id"])["state"] == "running"
