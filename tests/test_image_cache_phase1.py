"""Reboot-proof image store, phase 1 (docs/REBOOT_PROOF_IMAGE_STORE.md): guest side.

The hotel API pulls an anonymous image from the host pull-through cache BY DIGEST only, then
records it under its real name. Tags resolve at the real registry. A login never uses the
cache. Any cache failure, a slow cache or a digest mismatch falls back to the normal pull, and
a create never fails because of the cache. The fake docker CLI models the host cache store:
a cache ref fills once per repo@digest and is a hit after a guest restart.
"""

from __future__ import annotations

import json

import pytest

from cathedral import sandbox_guest
from cathedral.image_cache import ImageCache, parse_endpoints, split_ref
from cathedral.sandbox_api import CreateSandboxRequest, ImageSource, Resources
from cathedral.sandbox_guest import DockerClient, DockerGuestProvider
from tests.fake_docker_cli import FakeDocker, install

GHCR = "10.215.255.254:5101"
HUB = "10.215.255.254:5102"
CACHE_ENV = f"ghcr.io={GHCR} docker.io={HUB}"
D1 = "sha256:" + "1" * 64
D2 = "sha256:" + "2" * 64
DESKTOP = "ghcr.io/cathedralai/cathedral-desktop@" + D1


@pytest.fixture
def fake(tmp_path, monkeypatch) -> FakeDocker:
    handle = install(tmp_path, monkeypatch)
    handle.set(cache_endpoints=[GHCR, HUB])
    return handle


@pytest.fixture
def resolved(monkeypatch) -> dict[str, list]:
    """resolve_digest stub: the upstream registry's answer per tag, and every call it got."""
    seen: dict[str, list] = {"calls": [], "answers": {}}

    def resolve(self, image, *, timeout=60.0):
        seen["calls"].append(image)
        ref = split_ref(image)
        if ref is not None and ref.digest:
            return ref.digest
        return seen["answers"].get(image)

    monkeypatch.setattr(DockerClient, "resolve_digest", resolve)
    return seen


def _provider(monkeypatch, **env) -> DockerGuestProvider:
    monkeypatch.setenv("CATHEDRAL_SANDBOX_IMAGE_CACHE", CACHE_ENV)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    return DockerGuestProvider()


def _create(provider, image: str, digest: str = "1", auth=None):
    request = CreateSandboxRequest(
        image=ImageSource(image=image, registry_auth=auth),
        resources=Resources(vcpu=1, memory_gib=1, disk_gib=5),
    )
    return provider.create(request, api_key="k", idempotency=None, body_digest=digest)


def _pulls(fake: FakeDocker) -> list[str]:
    return [c[-1] for c in fake.calls_of("pull")]


def _counts(provider) -> dict[str, int]:
    return provider.quota()["image_cache"]["counts"]


# ---------------------------------------------------------------- names and config
@pytest.mark.parametrize(
    ("image", "registry", "repo", "name", "tag", "digest"),
    [
        ("alpine:3.20", "docker.io", "library/alpine", "alpine", "3.20", None),
        ("docker.io/library/alpine@" + D1, "docker.io", "library/alpine", "docker.io/library/alpine", None, D1),
        ("registry-1.docker.io/acme/tool:1", "docker.io", "acme/tool", "registry-1.docker.io/acme/tool", "1", None),
        (DESKTOP, "ghcr.io", "cathedralai/cathedral-desktop", "ghcr.io/cathedralai/cathedral-desktop", None, D1),
        ("localhost:5000/x:1", "localhost:5000", "x", "localhost:5000/x", "1", None),
    ],
)
def test_split_ref(image, registry, repo, name, tag, digest) -> None:
    ref = split_ref(image)
    assert (ref.registry, ref.repo, ref.name, ref.tag, ref.digest) == (registry, repo, name, tag, digest)


@pytest.mark.parametrize("image", ["sha256:" + "a" * 64, "alpine@sha256:short", "", "alpine@md5:" + "a" * 32])
def test_split_ref_refuses_ids_and_bad_digests(image) -> None:
    assert split_ref(image) is None


def test_cache_ref_is_digest_only() -> None:
    cache = ImageCache(parse_endpoints(CACHE_ENV))
    assert cache.cache_ref(split_ref(DESKTOP), D1) == f"{GHCR}/cathedralai/cathedral-desktop@{D1}"
    assert cache.cache_ref(split_ref("alpine:3.20"), D2) == f"{HUB}/library/alpine@{D2}"
    # Never a tag, never an unknown registry.
    assert cache.cache_ref(split_ref("alpine:3.20"), "3.20") is None
    assert cache.cache_ref(split_ref("quay.io/a/b:1"), D1) is None


@pytest.mark.parametrize(
    "raw",
    [
        "ghcr.io=10.0.0.1",  # no port
        "ghcr.io=http://10.0.0.1:5101",  # a URL, not host:port
        "ghcr.io=10.0.0.1:5101/v2",  # a path
        "ghcr.io=user@10.0.0.1:5101",  # a login
        "ghcr.io=10.0.0.1:70000",  # not a port
        f"{CACHE_ENV} junk",  # one bad entry turns it all off
    ],
)
def test_bad_cache_config_turns_the_cache_off(raw) -> None:
    assert parse_endpoints(raw) == {}
    assert ImageCache.from_env({"CATHEDRAL_SANDBOX_IMAGE_CACHE": raw}) is None


def test_unset_cache_config_is_off(fake: FakeDocker, monkeypatch) -> None:
    provider = DockerGuestProvider()
    try:
        _create(provider, DESKTOP)
        assert _pulls(fake) == [DESKTOP]
        assert "image_cache" not in provider.quota()
    finally:
        provider.close()


# ---------------------------------------------------------------- hit, miss fills
def test_digest_ref_pulls_from_the_cache_and_a_restart_is_a_hit(fake: FakeDocker, resolved, monkeypatch) -> None:
    source = f"{GHCR}/cathedralai/cathedral-desktop@{D1}"
    provider = _provider(monkeypatch)
    try:
        _create(provider, DESKTOP)
        # The cache pull by digest, then the real name by the same digest (manifest only:
        # the layers are local), so names, the allowlist and receipts see the real repo.
        assert _pulls(fake) == [source, DESKTOP]
        assert fake.calls_of("tag") == []
        assert fake.state["cache_fills"] == [source]
        assert _counts(provider)["pulled"] == 1
    finally:
        provider.close()
    # Guest restart: the guest store is empty, the host cache is not.
    fake.forget_images()
    provider = _provider(monkeypatch)
    try:
        _create(provider, DESKTOP, digest="2")
        assert _pulls(fake) == [source, DESKTOP]
        assert fake.state["cache_fills"] == [source]
        assert fake.state["cache_hits"] == [source]
    finally:
        provider.close()


def test_tag_resolves_at_the_registry_and_the_cache_gets_the_digest(fake: FakeDocker, resolved, monkeypatch) -> None:
    resolved["answers"]["alpine:3.20"] = D2
    provider = _provider(monkeypatch)
    try:
        _create(provider, "alpine:3.20")
        source = f"{HUB}/library/alpine@{D2}"
        assert resolved["calls"] == ["alpine:3.20"]
        assert _pulls(fake) == [source, "alpine@" + D2]
        assert fake.calls_of("tag") == [["tag", source, "alpine:3.20"]]
        # The cache never sees a tag.
        assert all("@sha256:" in ref for ref in _pulls(fake) if ref.startswith(("10.215.",)))
    finally:
        provider.close()


def test_unresolved_tag_pulls_as_before(fake: FakeDocker, resolved, monkeypatch) -> None:
    provider = _provider(monkeypatch)
    try:
        _create(provider, "ghcr.io/acme/tool:1")
        assert _pulls(fake) == ["ghcr.io/acme/tool:1"]
        assert _counts(provider)["unresolved"] == 1
    finally:
        provider.close()


def test_registry_without_a_cache_pulls_as_before(fake: FakeDocker, resolved, monkeypatch) -> None:
    provider = _provider(monkeypatch)
    try:
        _create(provider, "quay.io/acme/tool@" + D1)
        assert _pulls(fake) == ["quay.io/acme/tool@" + D1]
        assert _counts(provider)["bypass_registry"] == 1
        assert resolved["calls"] == []
    finally:
        provider.close()


# ---------------------------------------------------------------- failures fall back
def test_cache_down_falls_back_to_the_normal_pull(fake: FakeDocker, resolved, monkeypatch) -> None:
    source = f"{GHCR}/cathedralai/cathedral-desktop@{D1}"
    fake.set(pull_fail_msg={source: f"Error response from daemon: Get \"http://{GHCR}/v2/\": connection refused"})
    provider = _provider(monkeypatch)
    try:
        doc = _create(provider, DESKTOP)
        assert doc["id"]
        assert _pulls(fake) == [source, DESKTOP]
        counts = _counts(provider)
        assert counts["fallback"] == 1 and counts["mismatch"] == 0 and counts["pulled"] == 0
    finally:
        provider.close()


def test_slow_cache_falls_back_within_the_idle_budget(fake: FakeDocker, resolved, monkeypatch) -> None:
    import time

    source = f"{GHCR}/cathedralai/cathedral-desktop@{D1}"
    fake.set(pull_hang={source: 30})
    provider = _provider(monkeypatch, CATHEDRAL_SANDBOX_IMAGE_CACHE_IDLE_S="0.5")
    try:
        start = time.monotonic()
        doc = _create(provider, DESKTOP)
        assert time.monotonic() - start < 15
        assert doc["id"]
        assert _pulls(fake)[-1] == DESKTOP
        assert _counts(provider)["fallback"] == 1
        assert "no progress" in provider.quota()["image_cache"]["last_error"]
    finally:
        provider.close()


def test_digest_mismatch_falls_back_and_alerts(fake: FakeDocker, resolved, monkeypatch, capsys) -> None:
    source = f"{GHCR}/cathedralai/cathedral-desktop@{D1}"
    fake.set(pull_fail_msg={source: f"filesystem layer verification failed for digest {D2}"})
    provider = _provider(monkeypatch)
    try:
        doc = _create(provider, DESKTOP)
        assert doc["id"]
        assert _pulls(fake) == [source, DESKTOP]
        counts = _counts(provider)
        assert counts["mismatch"] == 1 and counts["fallback"] == 0
        err = capsys.readouterr().err
        assert "ALERT digest mismatch" in err and DESKTOP in err
    finally:
        provider.close()


def test_naming_pull_failure_falls_back(fake: FakeDocker, resolved, monkeypatch) -> None:
    # The real-name step needs the registry; if it fails, the normal pull decides (as today).
    fake.set(pull_fail=[DESKTOP])
    provider = _provider(monkeypatch)
    try:
        with pytest.raises(sandbox_guest.SandboxOpError) as err:
            _create(provider, DESKTOP)
        assert err.value.code in ("image_pull_failed", "image_not_owned")
        assert _counts(provider)["fallback"] == 1
    finally:
        provider.close()


# ---------------------------------------------------------------- private images
def test_private_image_bypasses_the_cache(fake: FakeDocker, resolved, monkeypatch) -> None:
    provider = _provider(monkeypatch)
    try:
        _create(provider, "ghcr.io/acme/private@" + D1, auth={"username": "u", "password": "p"})
        assert _pulls(fake) == ["ghcr.io/acme/private@" + D1]
        assert not any(ref.startswith("10.215.") for ref in _pulls(fake))
        assert resolved["calls"] == []
        assert _counts(provider)["bypass_login"] == 1
    finally:
        provider.close()


def test_cache_pull_sends_no_docker_config(fake: FakeDocker, resolved, monkeypatch) -> None:
    provider = _provider(monkeypatch)
    try:
        _create(provider, DESKTOP)
        # The fake records a DOCKER_CONFIG auth file only when one has a config.json.
        assert all(not entry["ref"].startswith("10.215.") for entry in fake.state.get("pull_auth", []))
    finally:
        provider.close()


# ---------------------------------------------------------------- tag -> digest helper
class _FakeConn:
    seen: list[str] = []
    answer: tuple[int, bytes] = (200, b"{}")

    def __init__(self, path, timeout):
        pass

    def request(self, method, url, headers=None):
        _FakeConn.seen.append(url)

    def getresponse(self):
        status, body = _FakeConn.answer

        class R:
            def read(self, n):
                return body

        r = R()
        r.status = status
        return r

    def close(self):
        pass


def test_resolve_digest_asks_hub_itself_not_a_mirror(monkeypatch) -> None:
    monkeypatch.setattr(sandbox_guest, "_DockerSocketConnection", _FakeConn)
    _FakeConn.seen = []
    _FakeConn.answer = (200, json.dumps({"Descriptor": {"digest": D2}}).encode())
    client = DockerClient.__new__(DockerClient)
    assert client.resolve_digest("alpine:3.20") == D2
    assert _FakeConn.seen == ["/distribution/registry-1.docker.io/library/alpine:3.20/json"]
    assert client.resolve_digest("ghcr.io/a/b:1") == D2
    assert _FakeConn.seen[-1] == "/distribution/ghcr.io/a/b:1/json"
    # A digest ref answers itself, with no registry call.
    assert client.resolve_digest(DESKTOP) == D1
    assert len(_FakeConn.seen) == 2


@pytest.mark.parametrize(
    "answer",
    [(404, b"{}"), (200, b"not json"), (200, b'{"Descriptor": {"digest": "sha256:short"}}'), (500, b"{}")],
)
def test_resolve_digest_failure_is_none(monkeypatch, answer) -> None:
    monkeypatch.setattr(sandbox_guest, "_DockerSocketConnection", _FakeConn)
    _FakeConn.answer = answer
    client = DockerClient.__new__(DockerClient)
    assert client.resolve_digest("alpine:3.20") is None
