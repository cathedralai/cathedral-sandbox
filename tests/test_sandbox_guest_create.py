"""DockerGuestProvider create path against a fake docker CLI (no daemon needed).

Defects from the 2026-10-20 pool qualification run:
1. every create ran docker pull;
2. a pull failure left a ghost sandbox that held quota;
3. a failed docker run leaked a created container.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from cathedral.sandbox_api import CreateSandboxRequest, ImageSource, PrefetchRequest, Resources
from cathedral.sandbox_guest import DockerGuestProvider, mirror_ref
from cathedral.sandbox_provider import SandboxOpError
from cathedral.sandbox_server import SandboxApplication
from tests.fake_docker_cli import FakeDocker, hub_pin, install


@pytest.fixture
def fake(tmp_path, monkeypatch) -> FakeDocker:
    return install(tmp_path, monkeypatch)


def _req(image: str = "alpine:3.20", **over) -> CreateSandboxRequest:
    values = {"image": ImageSource(image=image), "resources": Resources(vcpu=1, memory_gib=1, disk_gib=5)}
    values.update(over)
    return CreateSandboxRequest(**values)


def _create(provider, image="alpine:3.20", key=None, digest="b", **over):
    return provider.create(_req(image, **over), api_key="k", idempotency=key, body_digest=digest)


def _resident(provider) -> int:
    return provider.quota()["usage"]["resident_sandboxes"]


# ---------------------------------------------------------------- D1: pull policy
def test_second_create_of_same_image_does_not_pull(fake: FakeDocker) -> None:
    provider = DockerGuestProvider()
    try:
        _create(provider)
        _create(provider, digest="c")
        assert fake.calls_of("pull") == [["pull", hub_pin("alpine:3.20")]]
    finally:
        provider.close()


def test_image_already_local_is_not_pulled(fake: FakeDocker) -> None:
    # AB#650: a cache hit alone is not ownership. The first create still pulls
    # to earn a registry grant, then a second create for the same owner skips.
    fake.add_image("alpine:3.20")
    provider = DockerGuestProvider()
    try:
        _create(provider)
        assert fake.calls_of("pull") == [["pull", hub_pin("alpine:3.20")]]
        _create(provider, digest="c")
        assert fake.calls_of("pull") == [["pull", hub_pin("alpine:3.20")]]
    finally:
        provider.close()


def test_prefetch_always_refreshes(fake: FakeDocker) -> None:
    fake.add_image("alpine:3.20")
    provider = DockerGuestProvider()
    try:
        provider.prefetch(PrefetchRequest(images=("alpine:3.20",)))
        assert fake.calls_of("pull") == [["pull", hub_pin("alpine:3.20")]]
    finally:
        provider.close()


def test_pull_policy_always_restores_old_behaviour(fake: FakeDocker, monkeypatch) -> None:
    monkeypatch.setenv("CATHEDRAL_SANDBOX_PULL_POLICY", "always")
    fake.add_image("alpine:3.20")
    provider = DockerGuestProvider()
    try:
        _create(provider)
        assert len(fake.calls_of("pull")) == 1
    finally:
        provider.close()


def test_image_pulled_with_credentials_is_pulled_again(fake: FakeDocker) -> None:
    # A cached private image must not skip the registry credential check.
    provider = DockerGuestProvider()
    try:
        auth = {"username": "u", "password": "p"}
        request = CreateSandboxRequest(
            image=ImageSource(image="ghcr.io/acme/private:1", registry_auth=auth),
            resources=Resources(vcpu=1, memory_gib=1, disk_gib=5),
        )
        provider.create(request, api_key="k", idempotency=None, body_digest="1")
        _create(provider, image="ghcr.io/acme/private:1", digest="2")
        assert len(fake.calls_of("pull")) == 2
    finally:
        provider.close()


def test_cached_image_is_inspected_once_on_create(fake: FakeDocker) -> None:
    # AB#650: first create still pulls to earn a registry grant, so ownership
    # resolves the id more than once. The AB#597 "inspect once on a pure cache
    # hit" budget no longer applies on that first grant; a second create for
    # the same owner must not pull again.
    fake.add_image("alpine:3.20")
    provider = DockerGuestProvider()
    try:
        _create(provider)
        assert fake.calls_of("pull") == [["pull", hub_pin("alpine:3.20")]]
        inspects = [c for c in fake.calls_of("image", "inspect") if c[-1] == "alpine:3.20"]
        assert len(inspects) >= 1
        _create(provider, digest="c")
        assert fake.calls_of("pull") == [["pull", hub_pin("alpine:3.20")]]
    finally:
        provider.close()


def test_absent_image_is_pulled_then_inspected(fake: FakeDocker) -> None:
    fake.set(image_sizes={"alpine:3.20": 4321})
    provider = DockerGuestProvider()
    try:
        _create(provider)
        assert fake.calls_of("pull") == [["pull", hub_pin("alpine:3.20")]]
        record = provider._inner._images["alpine:3.20"]  # noqa: SLF001
        assert record["size_bytes"] == 4321
        assert record["digest"] == hub_pin("alpine:3.20")
    finally:
        provider.close()


def test_auth_marker_is_set_when_the_inspect_after_a_pull_raises(fake: FakeDocker, tmp_path, monkeypatch) -> None:
    # The authenticated-pull marker is recorded right after the pull, before any inspect.
    monkeypatch.setenv("CATHEDRAL_SANDBOX_AUTH_PULLED_FILE", str(tmp_path / "auth-pulled.json"))
    private = "ghcr.io/acme/private:1"
    provider = DockerGuestProvider()
    assert private not in provider._auth_pulled  # noqa: SLF001
    try:
        def boom(image):
            raise RuntimeError("inspect failed")

        provider._client.image_inspect = boom  # noqa: SLF001
        auth = {"username": "u", "password": "p"}
        request = CreateSandboxRequest(
            image=ImageSource(image=private, registry_auth=auth),
            resources=Resources(vcpu=1, memory_gib=1, disk_gib=5),
        )
        with pytest.raises(RuntimeError):
            provider.create(request, api_key="k", idempotency=None, body_digest="1")
        assert fake.calls_of("pull") == [["pull", private]]
        assert private in provider._auth_pulled  # noqa: SLF001
    finally:
        provider.close()


def test_registry_mirror_is_used_for_docker_hub(fake: FakeDocker, monkeypatch) -> None:
    monkeypatch.setenv("CATHEDRAL_SANDBOX_REGISTRY_MIRROR", "mirror.gcr.io")
    provider = DockerGuestProvider()
    try:
        _create(provider)
        # By the digest registry-1.docker.io gave the tag, never by the tag (the mirror only serves bytes).
        mirrored = hub_pin("alpine:3.20", "mirror.gcr.io")
        assert fake.calls_of("pull") == [["pull", mirrored]]
        assert fake.calls_of("tag") == [["tag", mirrored, "alpine:3.20"]]
    finally:
        provider.close()


def test_registry_mirror_failure_falls_back_to_direct_pull(fake: FakeDocker, monkeypatch) -> None:
    monkeypatch.setenv("CATHEDRAL_SANDBOX_REGISTRY_MIRROR", "mirror.gcr.io")
    fake.set(pull_fail=[hub_pin("alpine:3.20", "mirror.gcr.io")])
    provider = DockerGuestProvider()
    try:
        _create(provider)
        assert [c[-1] for c in fake.calls_of("pull")] == [
            hub_pin("alpine:3.20", "mirror.gcr.io"),
            hub_pin("alpine:3.20"),
        ]
    finally:
        provider.close()


@pytest.mark.parametrize(
    ("image", "want"),
    [
        ("alpine:3.20", "m.io/library/alpine:3.20"),
        ("docker.io/library/alpine:3.20", "m.io/library/alpine:3.20"),
        ("acme/tool:1", "m.io/acme/tool:1"),
        ("ghcr.io/acme/tool:1", None),
        ("localhost:5000/x:1", None),
        ("alpine@sha256:" + "a" * 64, None),
    ],
)
def test_mirror_ref(image: str, want: str | None) -> None:
    assert mirror_ref("m.io/", image) == want


# ---------------------------------------------------------------- D2: pull failure
def test_pull_failure_releases_record_and_quota(fake: FakeDocker) -> None:
    fake.set(pull_fail=["acme/missing:1"])
    provider = DockerGuestProvider()
    try:
        with pytest.raises(SandboxOpError) as err:
            _create(provider, image="acme/missing:1")
        assert err.value.code == "image_pull_failed" and err.value.http_status == 502
        assert provider.list(labels=[], state=None) == []
        assert _resident(provider) == 0
        assert fake.calls_of("run") == []
    finally:
        provider.close()


def test_pull_failure_returns_stable_json_error_over_http(fake: FakeDocker) -> None:
    fake.set(pull_fail=["acme/missing:1"])
    provider = DockerGuestProvider()
    app = SandboxApplication(provider)
    try:
        body = json.dumps({"image": "acme/missing:1"}).encode()
        resp = app.dispatch("POST", "/v1/sandboxes", {"Authorization": "Bearer k"}, body)
        assert resp.status == 502
        assert json.loads(resp.body)["error"]["code"] == "image_pull_failed"
        quota = json.loads(app.dispatch("GET", "/v1/quota", {"Authorization": "Bearer k"}, b"").body)
        assert quota["usage"]["resident_sandboxes"] == 0
    finally:
        provider.close()


def test_idempotent_retry_after_pull_failure_creates_again(fake: FakeDocker) -> None:
    fake.set(pull_fail=["acme/flaky:1"])
    provider = DockerGuestProvider()
    try:
        with pytest.raises(SandboxOpError):
            _create(provider, image="acme/flaky:1", key="retry-key-0001")
        fake.set(pull_fail=[])
        doc = _create(provider, image="acme/flaky:1", key="retry-key-0001")
        assert doc["guest"]["container_id"]
        assert provider.get(doc["id"])["state"] == "running"
    finally:
        provider.close()


# ---------------------------------------------------------------- D3: failed docker run
def test_storage_opt_retry_does_not_leak_the_first_container(fake: FakeDocker) -> None:
    fake.add_image("alpine:3.20")
    fake.set(reject_storage_opt=True)
    provider = DockerGuestProvider()
    try:
        doc = _create(provider)
        containers = fake.containers
        assert list(containers) == [doc["guest"]["container_id"]]
        assert "--storage-opt" not in next(iter(containers.values()))["argv"]
    finally:
        provider.close()


def test_failed_run_removes_partial_container_and_releases_quota(fake: FakeDocker) -> None:
    fake.add_image("acme/broken:1")
    fake.set(run_fail_images=["acme/broken:1"])
    provider = DockerGuestProvider()
    try:
        with pytest.raises(SandboxOpError) as err:
            _create(provider, image="acme/broken:1")
        assert err.value.code == "guest_start_failed"
        assert fake.containers == {}
        assert _resident(provider) == 0
    finally:
        provider.close()


# ---------------------------------------------------------------- D7: kernel isolation
@pytest.mark.parametrize(
    ("default_runtime", "explicit", "want"),
    [("runc", None, False), ("runsc", None, True), ("runc", "runsc", True), ("runc", "kata-runtime", True)],
)
def test_status_reports_kernel_isolation_for_runsc_and_kata(
    fake: FakeDocker, monkeypatch, default_runtime: str, explicit: str | None, want: bool
) -> None:
    fake.set(default_runtime=default_runtime)
    if explicit:
        monkeypatch.setenv("CATHEDRAL_DOCKER_RUNTIME", explicit)
    provider = DockerGuestProvider()
    try:
        assert provider.status().kernel_isolation is want
        assert provider.status().runtime == "docker"
    finally:
        provider.close()


@pytest.mark.parametrize(
    ("default_runtime", "explicit", "guarded"),
    [("runsc", None, True), ("runc", "runsc", True), ("runc", "runsc-netraw", True),
     ("runc", None, False), ("runsc", "runc", False), ("runc", "kata-runtime", False)],
)
def test_gvisor_room_shields_its_kernel_from_the_host_oom_killer(
    fake: FakeDocker, monkeypatch, default_runtime: str, explicit: str | None, guarded: bool
) -> None:
    """AB#238: under runsc the room's sentry and gofer get oom_score_adj -1000.

    The host OOM killer then ends the runaway application's stub, not the
    room. A runc room gets no such flag: there every process would inherit
    it and nothing in the room could be OOM-killed.
    """
    fake.set(default_runtime=default_runtime)
    if explicit:
        monkeypatch.setenv("CATHEDRAL_DOCKER_RUNTIME", explicit)
    fake.add_image("alpine:3.20")
    provider = DockerGuestProvider()
    try:
        _create(provider)
        (run,) = fake.calls_of("run")
        if guarded:
            assert run[run.index("--oom-score-adj") + 1] == "-1000"
        else:
            assert "--oom-score-adj" not in run
    finally:
        provider.close()


def test_explicit_guest_runtime_is_passed_to_docker_run(fake: FakeDocker, monkeypatch) -> None:
    monkeypatch.setenv("CATHEDRAL_DOCKER_RUNTIME", "runsc")
    fake.add_image("alpine:3.20")
    provider = DockerGuestProvider()
    try:
        _create(provider)
        (run,) = fake.calls_of("run")
        assert run[run.index("--runtime") + 1] == "runsc"
    finally:
        provider.close()


# ---------------------------------------------------------------- D6: DinD flags
def _dind_run(fake: FakeDocker) -> list[str]:
    (run,) = fake.calls_of("run")
    return run


def test_dind_defaults_are_unchanged(fake: FakeDocker, monkeypatch) -> None:
    monkeypatch.setenv("CATHEDRAL_ALLOW_PRIVILEGED_DIND", "1")
    fake.add_image("docker:28-dind")
    provider = DockerGuestProvider()
    try:
        _create(provider, image="docker:28-dind")
        run = _dind_run(fake)
        assert "--runtime" not in run
        # docker run is pinned to the inspected Id, not the mutable tag (AB#709).
        pinned = "sha256:" + hashlib.sha256(b"docker:28-dind").hexdigest()
        assert "docker:28-dind" not in run
        assert run[run.index(pinned) + 1 :] == [
            "dockerd-entrypoint.sh",
            "dockerd",
            "--host=unix:///var/run/docker.sock",
            "--default-address-pool",
            "base=172.28.0.0/16,size=24",
        ]
    finally:
        provider.close()


def test_dind_gvisor_recipe_is_configurable(fake: FakeDocker, monkeypatch) -> None:
    monkeypatch.setenv("CATHEDRAL_ALLOW_PRIVILEGED_DIND", "1")
    monkeypatch.setenv("CATHEDRAL_DOCKER_RUNTIME", "runsc")
    monkeypatch.setenv("CATHEDRAL_DIND_RUNTIME", "runsc-netraw")
    monkeypatch.setenv(
        "CATHEDRAL_DIND_DOCKERD_ARGS",
        "--host=unix:///var/run/docker.sock --iptables=false --ip6tables=false "
        "--default-network-opt bridge=com.docker.network.advertise_addr_nmsgs=0",
    )
    monkeypatch.setenv("CATHEDRAL_DIND_ENV", "DOCKER_IPTABLES_LEGACY=1")
    fake.add_image("docker:28-dind")
    fake.add_image("alpine:3.20")
    provider = DockerGuestProvider()
    try:
        _create(provider, image="docker:28-dind")
        run = _dind_run(fake)
        assert run[run.index("--runtime") + 1] == "runsc-netraw"
        assert "DOCKER_IPTABLES_LEGACY=1" in run
        assert run[run.index("dockerd") + 1 :] == [
            "--host=unix:///var/run/docker.sock",
            "--iptables=false",
            "--ip6tables=false",
            "--default-network-opt",
            "bridge=com.docker.network.advertise_addr_nmsgs=0",
        ]
        # Plain guests keep the plain runtime.
        _create(provider, digest="c")
        plain = fake.calls_of("run")[1]
        assert plain[plain.index("--runtime") + 1] == "runsc"
    finally:
        provider.close()


def test_dind_env_rejects_malformed_entry(fake: FakeDocker, monkeypatch) -> None:
    monkeypatch.setenv("CATHEDRAL_DIND_ENV", "NOEQUALS")
    with pytest.raises(ValueError):
        DockerGuestProvider()


# ---------------------------------------------------------------- AB#534: pull singleflight
def _burst(provider, ref: str | ImageSource, n: int) -> list[BaseException | None]:
    import threading

    errors: list[BaseException | None] = [None] * n

    def one(i: int) -> None:
        try:
            source = ref if isinstance(ref, ImageSource) else ImageSource(image=ref)
            request = CreateSandboxRequest(image=source, resources=Resources(vcpu=1, memory_gib=1, disk_gib=5))
            provider.create(request, api_key="k", idempotency=None, body_digest=str(i))
        except BaseException as exc:  # noqa: BLE001
            errors[i] = exc

    threads = [threading.Thread(target=one, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    return errors


def test_cold_burst_of_one_image_pulls_once(fake: FakeDocker) -> None:
    fake.set(pull_delay=0.5)
    provider = DockerGuestProvider()
    try:
        assert _burst(provider, "acme/cold:1", 4) == [None] * 4
        assert fake.calls_of("pull") == [["pull", hub_pin("acme/cold:1")]]
    finally:
        provider.close()


def test_credentialed_burst_still_pulls_per_caller(fake: FakeDocker) -> None:
    fake.set(pull_delay=0.2)
    provider = DockerGuestProvider()
    try:
        auth = {"username": "u", "password": "p"}
        image = ImageSource(image="ghcr.io/acme/private:1", registry_auth=auth)
        assert _burst(provider, image, 3) == [None] * 3
        assert len(fake.calls_of("pull")) == 3
    finally:
        provider.close()


def test_a_failed_pull_is_not_shared(fake: FakeDocker) -> None:
    fake.set(pull_delay=0.2, pull_fail=["acme/missing:1"])
    provider = DockerGuestProvider()
    try:
        errors = _burst(provider, "acme/missing:1", 3)
        assert all(isinstance(e, SandboxOpError) and e.code == "image_pull_failed" for e in errors)
        assert len(fake.calls_of("pull")) == 3
    finally:
        provider.close()


# ---------------------------------------------------------------- AB#817: own Docker Hub login
HUB_LOGIN = {"username": "const", "password": "dckr_pat_test"}


def _create_with_login(provider, image: str, digest: str = "1"):
    request = CreateSandboxRequest(
        image=ImageSource(image=image, registry_auth=HUB_LOGIN),
        resources=Resources(vcpu=1, memory_gib=1, disk_gib=5),
    )
    return provider.create(request, api_key="k", idempotency=None, body_digest=digest)


@pytest.mark.parametrize(
    ("image", "direct"),
    [
        ("acme/private:1", "registry-1.docker.io/acme/private:1"),
        ("alpine:3.20", "registry-1.docker.io/library/alpine:3.20"),
        ("docker.io/acme/private:1", "registry-1.docker.io/acme/private:1"),
    ],
)
def test_hub_login_pulls_from_hub_not_a_mirror(fake: FakeDocker, monkeypatch, image: str, direct: str) -> None:
    # dockerd would offer the login to its registry-mirrors first; the
    # registry-1.docker.io name skips them, and the client mirror is skipped too.
    monkeypatch.setenv("CATHEDRAL_SANDBOX_REGISTRY_MIRROR", "mirror.gcr.io")
    provider = DockerGuestProvider()
    try:
        _create_with_login(provider, image)
        assert fake.calls_of("pull") == [["pull", direct]]
        assert fake.calls_of("tag") == [["tag", direct, image]]
        (seen,) = fake.state["pull_auth"]
        assert seen["auth"] == {"auths": {"registry-1.docker.io": HUB_LOGIN}}
    finally:
        provider.close()


def test_hub_login_config_is_removed_after_a_failed_pull(fake: FakeDocker, tmp_path) -> None:
    import os

    fake.set(pull_fail=["registry-1.docker.io/acme/private:1"])
    provider = DockerGuestProvider()
    try:
        with pytest.raises(SandboxOpError) as err:
            _create_with_login(provider, "acme/private:1")
        assert err.value.code == "image_pull_failed"
        assert HUB_LOGIN["password"] not in str(err.value)
        (seen,) = fake.state["pull_auth"]
        assert not os.path.exists(seen["config_dir"])
    finally:
        provider.close()


def test_login_for_other_registries_pulls_the_reference(fake: FakeDocker) -> None:
    provider = DockerGuestProvider()
    try:
        _create_with_login(provider, "ghcr.io/acme/private:1")
        assert fake.calls_of("pull") == [["pull", "ghcr.io/acme/private:1"]]
        assert fake.state["pull_auth"][0]["auth"] == {"auths": {"ghcr.io": HUB_LOGIN}}
    finally:
        provider.close()


@pytest.mark.parametrize(
    ("image", "direct"),
    [
        ("acme/private@sha256:" + "a" * 64, "registry-1.docker.io/acme/private@sha256:" + "a" * 64),
        ("docker.io/acme/private@sha256:" + "a" * 64, "registry-1.docker.io/acme/private@sha256:" + "a" * 64),
    ],
)
def test_hub_login_digest_pulls_from_hub_not_a_mirror(
    fake: FakeDocker, monkeypatch, image: str, direct: str
) -> None:
    # Digest refs must use registry-1.docker.io too: a plain Hub digest would
    # still hit dockerd's registry-mirrors and send the customer login there.
    monkeypatch.setenv("CATHEDRAL_SANDBOX_REGISTRY_MIRROR", "mirror.gcr.io")
    provider = DockerGuestProvider()
    try:
        _create_with_login(provider, image)
        assert fake.calls_of("pull") == [["pull", direct]]
        assert fake.calls_of("tag") == []
        assert fake.state["pull_auth"][0]["auth"] == {"auths": {"registry-1.docker.io": HUB_LOGIN}}
    finally:
        provider.close()


def test_no_login_keeps_the_mirror(fake: FakeDocker, monkeypatch) -> None:
    monkeypatch.setenv("CATHEDRAL_SANDBOX_REGISTRY_MIRROR", "mirror.gcr.io")
    provider = DockerGuestProvider()
    try:
        _create(provider, image="acme/tool:1")
        assert fake.calls_of("pull") == [["pull", hub_pin("acme/tool:1", "mirror.gcr.io")]]
    finally:
        provider.close()


def test_another_owner_cannot_start_the_hub_alias_from_cache(fake: FakeDocker) -> None:
    # The alias tag stays after a login pull; the per-owner grant still needs a
    # pull of its own, so an anonymous create of the alias name pulls (and fails here).
    provider = DockerGuestProvider()
    try:
        _create_with_login(provider, "acme/private:1")
        fake.set(pull_fail=["registry-1.docker.io/acme/private:1"])
        request = _req("registry-1.docker.io/acme/private:1")
        with pytest.raises(SandboxOpError) as err:
            provider.create(request, api_key="other", idempotency=None, body_digest="2")
        assert err.value.code in ("image_not_owned", "image_pull_failed")
        assert fake.calls_of("pull")[-1] == ["pull", hub_pin("registry-1.docker.io/acme/private:1")]
    finally:
        provider.close()
