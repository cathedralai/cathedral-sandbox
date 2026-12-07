"""DinD image matching in cathedral.sandbox_guest (F-17).

A DinD image starts --privileged inside the room runtime. By default any
reference holding "docker:" and "dind" counts (today's behaviour);
CATHEDRAL_DIND_STRICT_IMAGES=1 narrows that to the official docker library
DinD tags plus CATHEDRAL_DIND_IMAGE_ALLOWLIST.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from cathedral.sandbox_guest import DockerClient, is_dind_image

OFFICIAL = [
    "docker:dind",
    "docker:27-dind",
    "docker:28.3.3-dind",
    "docker:27-dind-rootless",
    "docker:dind-rootless",
    "docker:28.3.3-dind-alpine3.22",
    "docker:dind-alpine3.22",
    "library/docker:27-dind",
    "docker.io/library/docker:27.3-dind",
    "index.docker.io/library/docker:27-dind",
    "docker:27-dind@sha256:" + ("a" * 64),
    " Docker:28-DIND ",
]
LOOKALIKES = [
    "evil.example/docker:27-dind",
    "ghcr.io/attacker/docker:dind",
    "docker.io/attacker/docker:27-dind",
    "docker:evil-dind-backdoor",
    "docker:27-dind@sha256:short",
]
NOT_DIND = ["myorg/not-docker:1-dind", "docker:latest", "alpine:3.20", ""]


@pytest.fixture
def strict(monkeypatch):
    monkeypatch.setenv("CATHEDRAL_DIND_STRICT_IMAGES", "1")
    monkeypatch.delenv("CATHEDRAL_DIND_IMAGE_ALLOWLIST", raising=False)


@pytest.fixture
def default(monkeypatch):
    monkeypatch.delenv("CATHEDRAL_DIND_STRICT_IMAGES", raising=False)
    monkeypatch.delenv("CATHEDRAL_DIND_IMAGE_ALLOWLIST", raising=False)


@pytest.mark.parametrize("image", OFFICIAL)
def test_strict_official_dind_images_match(strict, image):
    assert is_dind_image(image) is True


@pytest.mark.parametrize("image", LOOKALIKES + NOT_DIND)
def test_strict_lookalike_images_do_not_match(strict, image):
    assert is_dind_image(image) is False


@pytest.mark.parametrize("image", OFFICIAL[:-2] + ["ghcr.io/attacker/docker:dind", "evil.example/docker:27-dind"])
def test_default_keeps_todays_substring_match(default, image):
    """Positive control: with the switch off, a look-alike still counts, as on main."""
    assert is_dind_image(image) is True


@pytest.mark.parametrize("value", ["0", "", "yes", "true"])
def test_only_1_turns_strict_on(monkeypatch, value):
    monkeypatch.setenv("CATHEDRAL_DIND_STRICT_IMAGES", value)
    assert is_dind_image("ghcr.io/attacker/docker:dind") is True


def test_strict_operator_allowlist_is_exact(strict, monkeypatch):
    custom = "ghcr.io/cathedralai/custom-dind:2026.12"
    monkeypatch.setenv("CATHEDRAL_DIND_IMAGE_ALLOWLIST", f"{custom}, other.io/dind:1")
    assert is_dind_image(custom) is True
    assert is_dind_image("other.io/dind:1") is True
    assert is_dind_image("ghcr.io/attacker/custom-dind:2026.12") is False
    assert is_dind_image(custom + "-x") is False


class _Recorder(DockerClient):
    def __init__(self):
        super().__init__()
        self.argv: list[str] = []

    def _run_guest(self, argv, name):  # noqa: ARG002
        self.argv = list(argv)
        return subprocess.CompletedProcess(argv, 0, stdout="c0ffee\n", stderr="")


def _start(image: str, tmp_path: Path) -> list[str]:
    client = _Recorder()
    client.create_and_start(
        image=image, name="r1", work_dir=tmp_path / "w", vcpu=1, memory_gib=1, disk_gib=0, network_mode="none",
        env={}, dind=is_dind_image(image), use_kata=False, entrypoint=None, workdir=None, user=None,
    )
    return client.argv


def test_strict_official_dind_still_starts_privileged_dockerd(strict, monkeypatch, tmp_path):
    monkeypatch.setenv("CATHEDRAL_ALLOW_PRIVILEGED_DIND", "1")
    argv = _start("docker:28-dind", tmp_path)
    assert "--privileged" in argv
    assert argv[argv.index("docker:28-dind") + 1] == "dockerd-entrypoint.sh"


def test_strict_lookalike_starts_as_a_plain_room(strict, monkeypatch, tmp_path):
    monkeypatch.setenv("CATHEDRAL_ALLOW_PRIVILEGED_DIND", "1")
    argv = _start("ghcr.io/attacker/docker:dind", tmp_path)
    assert "--privileged" not in argv
    assert "dockerd-entrypoint.sh" not in argv


def test_default_lookalike_is_privileged_as_today(default, monkeypatch, tmp_path):
    """Positive control for the argv check: off means today's behaviour."""
    monkeypatch.setenv("CATHEDRAL_ALLOW_PRIVILEGED_DIND", "1")
    assert "--privileged" in _start("ghcr.io/attacker/docker:dind", tmp_path)


def test_profile_wires_switch_default_off():
    text = (Path(__file__).resolve().parents[1] / "room-kit/profiles/v1.sh").read_text()
    assert "CATHEDRAL_DIND_STRICT_IMAGES=${ROOM_DIND_STRICT_IMAGES:-0}" in text
    assert 'CATHEDRAL_DIND_IMAGE_ALLOWLIST="${ROOM_DIND_IMAGE_ALLOWLIST:-}"' in text
    install = (Path(__file__).resolve().parents[1] / "room-kit/install.sh").read_text()
    assert " ROOM_DIND_STRICT_IMAGES ROOM_DIND_IMAGE_ALLOWLIST " in install
