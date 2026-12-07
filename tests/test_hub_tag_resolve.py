"""Docker Hub tags are resolved at registry-1.docker.io, then pulled by digest.

dockerd asks its registry-mirrors (mirror.gcr.io by default, our own mirror for
const) what an anonymous Hub tag means and takes the answer. The hotel now asks
Docker Hub itself for the tag's manifest digest and pulls by that digest, so a
mirror can serve bytes (checked by digest) but cannot choose the image.
"""

from __future__ import annotations

import hashlib
import io
import json
import urllib.error
import urllib.parse
from email.message import Message

import pytest

from cathedral.sandbox_api import CreateSandboxRequest, ImageSource, PrefetchRequest, Resources
from cathedral.sandbox_guest import (
    DockerGuestProvider,
    hub_tag_parts,
    hub_untagged_name,
    resolve_hub_tag,
)
from cathedral.sandbox_provider import SandboxOpError
from tests.fake_docker_cli import FakeDocker, fake_hub_digest, install

REAL = "sha256:" + "1" * 64
EVIL = "sha256:" + "e" * 64
GOOD_ID = "sha256:" + "6" * 64
EVIL_ID = "sha256:" + "b" * 64
TOKEN = "fake-pull-token-not-a-secret"


# ------------------------------------------------------------ resolve_hub_tag (HTTP)
class _Resp(io.BytesIO):
    def __init__(self, body: bytes = b"", headers: dict[str, str] | None = None) -> None:
        super().__init__(body)
        self.headers = Message()
        for k, v in (headers or {}).items():
            self.headers[k] = v

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class FakeOpener:
    """Answers auth.docker.io and registry-1.docker.io; records each request."""

    def __init__(self, *, head_digest: str | None = REAL, get_body: bytes = b"{}", get_digest: str | None = None,
                 manifest_error: int | None = None, token_error: Exception | None = None) -> None:
        self.head_digest = head_digest
        self.get_body = get_body
        self.get_digest = get_digest
        self.manifest_error = manifest_error
        self.token_error = token_error
        self.requests: list[tuple[str, str, dict[str, str]]] = []

    def open(self, req, timeout=None):
        url = req.full_url
        self.requests.append((req.get_method(), url, dict(req.header_items())))
        host = urllib.parse.urlsplit(url).hostname
        if host == "auth.docker.io":
            if self.token_error is not None:
                raise self.token_error
            return _Resp(json.dumps({"token": TOKEN}).encode())
        assert host == "registry-1.docker.io", url
        if self.manifest_error is not None:
            raise urllib.error.HTTPError(url, self.manifest_error, "err", Message(), None)
        if req.get_method() == "HEAD":
            return _Resp(headers={"Docker-Content-Digest": self.head_digest} if self.head_digest else {})
        return _Resp(self.get_body, {"Docker-Content-Digest": self.get_digest} if self.get_digest else {})


def test_tag_resolves_at_the_real_registry_with_an_anonymous_token() -> None:
    opener = FakeOpener()
    assert resolve_hub_tag("alpine:3.20", opener=opener) == REAL
    (tok_m, tok_url, _), (head_m, head_url, head_hdrs) = opener.requests
    assert tok_m == "GET"
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(tok_url).query)
    assert tok_url.startswith("https://auth.docker.io/token?")
    assert q == {"service": ["registry.docker.io"], "scope": ["repository:library/alpine:pull"]}
    assert head_m == "HEAD"
    assert head_url == "https://registry-1.docker.io/v2/library/alpine/manifests/3.20"
    assert head_hdrs["Authorization"] == "Bearer " + TOKEN
    assert "application/vnd.oci.image.index.v1+json" in head_hdrs["Accept"]


def test_no_digest_header_on_head_hashes_the_manifest_bytes() -> None:
    body = b'{"schemaVersion":2}'
    opener = FakeOpener(head_digest=None, get_body=body)
    assert resolve_hub_tag("acme/tool", opener=opener) == "sha256:" + hashlib.sha256(body).hexdigest()
    assert [r[0] for r in opener.requests] == ["GET", "HEAD", "GET"]
    assert opener.requests[1][1].endswith("/v2/acme/tool/manifests/latest")


def test_a_digest_header_that_does_not_match_the_bytes_is_refused() -> None:
    opener = FakeOpener(head_digest=None, get_body=b"{}", get_digest=EVIL)
    with pytest.raises(SandboxOpError) as err:
        resolve_hub_tag("alpine:3.20", opener=opener)
    assert err.value.code == "image_pull_failed"


@pytest.mark.parametrize("exc", [urllib.error.URLError("down"), TimeoutError(), ConnectionResetError()])
def test_registry_unreachable_fails_closed_without_the_token(exc) -> None:
    with pytest.raises(SandboxOpError) as err:
        resolve_hub_tag("alpine:3.20", opener=FakeOpener(token_error=exc))
    assert err.value.code == "image_pull_failed"
    assert err.value.http_status == 502
    assert err.value.retry_after == 30
    assert "registry-1.docker.io" in str(err.value)


@pytest.mark.parametrize("code", [429, 500, 503])
def test_registry_errors_fail_closed(code: int) -> None:
    with pytest.raises(SandboxOpError) as err:
        resolve_hub_tag("alpine:3.20", opener=FakeOpener(manifest_error=code))
    assert err.value.code == "image_pull_failed" and err.value.retry_after == 30
    assert TOKEN not in str(err.value)


@pytest.mark.parametrize("code", [401, 404])
def test_unknown_or_private_tag_is_a_pull_failure(code: int) -> None:
    with pytest.raises(SandboxOpError) as err:
        resolve_hub_tag("acme/private:1", opener=FakeOpener(manifest_error=code))
    assert err.value.code == "image_pull_failed" and err.value.retry_after is None


def test_a_non_sha256_digest_is_refused() -> None:
    with pytest.raises(SandboxOpError):
        resolve_hub_tag("alpine:3.20", opener=FakeOpener(head_digest="md5:abc"))


@pytest.mark.parametrize(
    ("image", "parts"),
    [
        ("alpine", ("library/alpine", "latest")),
        ("alpine:3.20", ("library/alpine", "3.20")),
        ("docker.io/library/alpine:3.20", ("library/alpine", "3.20")),
        ("index.docker.io/acme/x:1", ("acme/x", "1")),
        ("acme/x", ("acme/x", "latest")),
        ("alpine@" + REAL, None),
        ("alpine:3.20@" + REAL, None),
        ("ghcr.io/acme/x:1", None),
        ("localhost:5000/x:1", None),
        ("mirror-chi.cathedral.computer:5443/library/alpine:3.20", None),
    ],
)
def test_hub_tag_parts(image: str, parts) -> None:
    assert hub_tag_parts(image) == parts


def test_hub_untagged_name() -> None:
    assert hub_untagged_name("alpine:3.20") == "alpine"
    assert hub_untagged_name("docker.io/library/alpine:3.20") == "docker.io/library/alpine"
    assert hub_untagged_name("acme/x") == "acme/x"


# ------------------------------------------------------------ provider (fake docker)
@pytest.fixture
def fake(tmp_path, monkeypatch) -> FakeDocker:
    return install(tmp_path, monkeypatch)


def _create(provider, image: str = "alpine:3.20", auth: dict[str, str] | None = None, digest: str = "b"):
    request = CreateSandboxRequest(
        image=ImageSource(image=image, registry_auth=auth),
        resources=Resources(vcpu=1, memory_gib=1, disk_gib=5),
    )
    return provider.create(request, api_key="k", idempotency=None, body_digest=digest)


def test_create_pulls_the_registry_digest_then_tags_it(fake: FakeDocker) -> None:
    fake.set(hub_digests={"alpine:3.20": REAL})
    provider = DockerGuestProvider()
    try:
        _create(provider)
        assert fake.state["hub_resolves"] == ["alpine:3.20"]
        assert fake.calls_of("pull") == [["pull", "alpine@" + REAL]]
        assert fake.calls_of("tag") == [["tag", "alpine@" + REAL, "alpine:3.20"]]
        assert provider.image_status("alpine:3.20")["digest"] == "alpine@" + REAL
    finally:
        provider.close()


def test_a_mirror_answer_for_the_tag_cannot_change_the_image(fake: FakeDocker, monkeypatch) -> None:
    # The mirror (dockerd's registry-mirrors and the hotel's own mirror) would
    # answer the tag with EVIL content. No pull ever asks anyone for the tag:
    # the image the room runs is the content of the digest Docker Hub gave.
    monkeypatch.setenv("CATHEDRAL_SANDBOX_REGISTRY_MIRROR", "mirror.gcr.io")
    fake.set(
        hub_digests={"alpine:3.20": REAL},
        image_ids={
            "alpine:3.20": EVIL_ID,
            "mirror.gcr.io/library/alpine:3.20": EVIL_ID,
            "mirror.gcr.io/library/alpine@" + REAL: GOOD_ID,
            "alpine@" + REAL: GOOD_ID,
        },
    )
    provider = DockerGuestProvider()
    try:
        _create(provider)
        pulled = [c[-1] for c in fake.calls_of("pull")]
        assert pulled == ["mirror.gcr.io/library/alpine@" + REAL]
        assert all("@" in ref for ref in pulled)
        assert provider._client.image_inspect("alpine:3.20")["Id"] == GOOD_ID  # noqa: SLF001
        (run,) = fake.calls_of("run")
        assert "alpine:3.20" in run or GOOD_ID in run
    finally:
        provider.close()


def test_mirror_failure_falls_back_to_the_digest_not_the_tag(fake: FakeDocker, monkeypatch) -> None:
    monkeypatch.setenv("CATHEDRAL_SANDBOX_REGISTRY_MIRROR", "mirror.gcr.io")
    fake.set(hub_digests={"alpine:3.20": REAL}, pull_fail=["mirror.gcr.io/library/alpine@" + REAL])
    provider = DockerGuestProvider()
    try:
        _create(provider)
        assert [c[-1] for c in fake.calls_of("pull")] == ["mirror.gcr.io/library/alpine@" + REAL, "alpine@" + REAL]
        assert fake.calls_of("tag") == [["tag", "alpine@" + REAL, "alpine:3.20"]]
    finally:
        provider.close()


def test_registry_down_fails_the_create_and_pulls_nothing(fake: FakeDocker) -> None:
    fake.set(hub_down=True)
    provider = DockerGuestProvider()
    try:
        with pytest.raises(SandboxOpError) as err:
            _create(provider)
        assert err.value.code == "image_pull_failed"
        assert fake.calls_of("pull") == []
        assert fake.calls_of("run") == []
        assert provider.quota()["usage"]["resident_sandboxes"] == 0
    finally:
        provider.close()


def test_registry_down_refuses_a_new_owner_of_a_local_tag(fake: FakeDocker) -> None:
    # A local copy pulled earlier is no proof for a new owner; with Hub
    # unreachable the tag cannot be checked, so the create is refused.
    fake.add_image("alpine:3.20")
    fake.set(hub_down=True)
    provider = DockerGuestProvider()
    try:
        with pytest.raises(SandboxOpError) as err:
            _create(provider)
        assert err.value.code in ("image_pull_failed", "image_not_owned")
        assert fake.calls_of("pull") == []
    finally:
        provider.close()


def test_digest_refs_are_not_resolved(fake: FakeDocker) -> None:
    provider = DockerGuestProvider()
    try:
        _create(provider, image="alpine@" + REAL)
        assert fake.state.get("hub_resolves", []) == []
        assert fake.calls_of("pull") == [["pull", "alpine@" + REAL]]
    finally:
        provider.close()


def test_other_registries_are_unchanged(fake: FakeDocker) -> None:
    provider = DockerGuestProvider()
    try:
        _create(provider, image="ghcr.io/acme/tool:1")
        assert fake.state.get("hub_resolves", []) == []
        assert fake.calls_of("pull") == [["pull", "ghcr.io/acme/tool:1"]]
    finally:
        provider.close()


def test_private_registry_login_is_unchanged(fake: FakeDocker) -> None:
    login = {"username": "u", "password": "p"}
    provider = DockerGuestProvider()
    try:
        _create(provider, image="ghcr.io/acme/private:1", auth=login)
        _create(provider, image="acme/private:1", auth=login, digest="c")
        assert fake.state.get("hub_resolves", []) == []
        assert [c[-1] for c in fake.calls_of("pull")] == [
            "ghcr.io/acme/private:1",
            "registry-1.docker.io/acme/private:1",
        ]
        assert [a["auth"]["auths"] for a in fake.state["pull_auth"]] == [
            {"ghcr.io": {"username": "u", "password": "p"}},
            {"registry-1.docker.io": {"username": "u", "password": "p"}},
        ]
    finally:
        provider.close()


def test_a_new_owner_resolves_again_and_follows_a_moved_tag(fake: FakeDocker) -> None:
    provider = DockerGuestProvider()
    try:
        provider.prefetch(PrefetchRequest(images=("alpine:3.20",)), owner="guest-a")
        moved = "sha256:" + "2" * 64
        fake.set(hub_digests={"alpine:3.20": moved})
        provider.prefetch(PrefetchRequest(images=("alpine:3.20",)), owner="guest-b")
        assert fake.state["hub_resolves"] == ["alpine:3.20", "alpine:3.20"]
        assert [c[-1] for c in fake.calls_of("pull")] == [
            "alpine@" + fake_hub_digest("alpine:3.20"),
            "alpine@" + moved,
        ]
        assert provider.image_status("alpine:3.20")["digest"] == "alpine@" + moved
    finally:
        provider.close()
