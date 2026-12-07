"""Security tests for strict DinD image matching in cathedral.sandbox_guest (F-17)."""

from __future__ import annotations

import pytest

from cathedral.sandbox_guest import is_dind_image


@pytest.mark.parametrize(
    "image",
    [
        "docker:dind",
        "docker:27-dind",
        "docker:28.3.3-dind",
        "docker:27-dind-rootless",
        "library/docker:27-dind",
        "docker.io/library/docker:27.3-dind",
        "index.docker.io/library/docker:27-dind",
        "docker:27-dind@sha256:" + ("a" * 64),
    ],
)
def test_official_dind_images_match(image: str) -> None:
    assert is_dind_image(image) is True


@pytest.mark.parametrize(
    "image",
    [
        "evil.example/docker:27-dind",
        "ghcr.io/attacker/docker:dind",
        "docker.io/attacker/docker:27-dind",
        "myorg/not-docker:1-dind",
        "docker:latest",
        "docker:evil-dind-backdoor",
        "alpine:3.20",
        "",
    ],
)
def test_untrusted_or_spoofed_dind_images_rejected(
    image: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("CATHEDRAL_DIND_IMAGE_ALLOWLIST", raising=False)
    assert is_dind_image(image) is False


def test_explicit_operator_dind_allowlist_supported(monkeypatch: pytest.MonkeyPatch) -> None:
    custom = "ghcr.io/cathedralai/custom-dind:2026.12"
    monkeypatch.setenv("CATHEDRAL_DIND_IMAGE_ALLOWLIST", f"{custom}, other.io/dind:1")
    assert is_dind_image(custom) is True
    assert is_dind_image("ghcr.io/attacker/custom-dind:2026.12") is False
