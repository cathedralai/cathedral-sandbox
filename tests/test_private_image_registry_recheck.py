"""A private image pulled with one create's login is never started for a create
without that login (4 Dec 2026, nc-sealed-4 pull test T2 and T3).

docker pull of a digest that is already on the hotel asks no registry, so the
recheck and the cross-guest grant now ask the registry through dockerd
(DockerClient.registry_access) with exactly the create's login, or none.
"""

from __future__ import annotations

import base64
import http.server
import json
import os
import socketserver
import tempfile
import threading

import pytest

from cathedral.sandbox_api import CreateSandboxRequest, ImageSource, Resources
from cathedral.sandbox_guest import DockerClient, DockerGuestProvider
from cathedral.sandbox_owner import owner_id
from cathedral.sandbox_provider import SandboxOpError
from tests.fake_docker_cli import FakeDocker, install

RES = Resources(vcpu=1, memory_gib=1, disk_gib=5)
KEY = "hotel-key"
PRIVATE = "ghcr.io/acme/private@sha256:" + "ab" * 32
LOGIN = {"username": "u", "password": "right"}


@pytest.fixture
def fake(tmp_path, monkeypatch) -> FakeDocker:
    docker = install(tmp_path, monkeypatch)
    monkeypatch.setenv("CATHEDRAL_SANDBOX_AUTH_PULLED_FILE", str(tmp_path / "auth-pulled.json"))
    docker.set(registry={PRIVATE: {"anonymous": False, "logins": [["u", "right"]]}})
    return docker


@pytest.fixture
def provider(fake):
    p = DockerGuestProvider()
    yield p
    p.close()


def _create(provider, *, guest: str, auth=None, digest: str = "d"):
    req = CreateSandboxRequest(
        image=ImageSource(image=PRIVATE, registry_auth=auth),
        resources=RES,
        labels={"broker_guest": guest},
    )
    return provider.create(req, api_key=KEY, idempotency=None, body_digest=digest, owner=owner_id(KEY, guest))


def _running(fake: FakeDocker) -> int:
    return sum(1 for c in fake.containers.values() if c["status"] == "running")


def test_login_create_starts_the_private_image(fake, provider) -> None:
    _create(provider, guest="ga", auth=LOGIN, digest="1")
    assert _running(fake) == 1
    assert fake.state["registry_calls"] == [[PRIVATE, "u"]]


@pytest.mark.parametrize(
    "auth",
    [None, {"username": "u", "password": "wrong"}],
    ids=["no-login", "wrong-login"],
)
def test_same_guest_without_its_login_is_refused(fake, provider, auth) -> None:
    _create(provider, guest="ga", auth=LOGIN, digest="1")
    with pytest.raises(SandboxOpError) as err:
        _create(provider, guest="ga", auth=auth, digest="2")
    assert (err.value.code, err.value.http_status) == ("image_pull_failed", 502)
    assert _running(fake) == 1


@pytest.mark.parametrize(
    "auth",
    [None, {"username": "u", "password": "wrong"}],
    ids=["no-login", "wrong-login"],
)
def test_other_guest_without_the_login_is_refused(fake, provider, auth) -> None:
    _create(provider, guest="ga", auth=LOGIN, digest="1")
    with pytest.raises(SandboxOpError) as err:
        _create(provider, guest="gb", auth=auth, digest="2")
    assert (err.value.code, err.value.http_status) == ("image_not_owned", 403)
    assert _running(fake) == 1


def test_other_guest_with_its_own_good_login_is_granted(fake, provider) -> None:
    _create(provider, guest="ga", auth=LOGIN, digest="1")
    _create(provider, guest="gb", auth=LOGIN, digest="2")
    assert _running(fake) == 2


def test_public_image_of_another_guest_is_still_granted(fake, provider) -> None:
    req = lambda g, d: CreateSandboxRequest(  # noqa: E731
        image=ImageSource(image="alpine:3.20"), resources=RES, labels={"broker_guest": g}
    )
    provider.create(req("ga", "1"), api_key=KEY, idempotency=None, body_digest="1", owner=owner_id(KEY, "ga"))
    provider.create(req("gb", "2"), api_key=KEY, idempotency=None, body_digest="2", owner=owner_id(KEY, "gb"))
    assert _running(fake) == 2


# DockerClient.registry_access itself, against a fake dockerd on a unix socket.


class _Dockerd(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


@pytest.fixture
def dockerd(monkeypatch):
    seen: list[dict] = []
    answer = {"status": 200, "body": "{}"}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append({"path": self.path, "auth": self.headers.get("X-Registry-Auth")})
            body = answer["body"].encode()
            self.send_response(answer["status"])
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

        def address_string(self):
            return "dockerd"

    sock_dir = tempfile.mkdtemp(prefix="fd")
    path = os.path.join(sock_dir, "d.sock")
    server = _Dockerd(path, Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("CATHEDRAL_DOCKER_SOCKET", path)
    yield seen, answer
    server.shutdown()
    server.server_close()


def test_registry_access_sends_the_login_and_reads_200(dockerd) -> None:
    seen, _ = dockerd
    assert DockerClient().registry_access(PRIVATE, registry_auth=LOGIN) is True
    assert seen[0]["path"] == "/distribution/" + PRIVATE + "/json"
    sent = json.loads(base64.urlsafe_b64decode(seen[0]["auth"]))
    assert sent == {"username": "u", "password": "right", "serveraddress": "ghcr.io"}


def test_registry_access_anonymous_sends_no_login(dockerd) -> None:
    seen, _ = dockerd
    assert DockerClient().registry_access(PRIVATE) is True
    assert seen[0]["auth"] is None


def test_registry_access_hub_login_goes_to_hub_itself(dockerd) -> None:
    seen, _ = dockerd
    DockerClient().registry_access("acme/private:1", registry_auth=LOGIN)
    assert seen[0]["path"] == "/distribution/registry-1.docker.io/acme/private:1/json"


@pytest.mark.parametrize(
    "status,body",
    [
        (401, "{}"),
        (403, "{}"),
        (404, "{}"),
        (500, '{"message":"errors:\\ndenied: requested access to the resource is denied"}'),
        (500, '{"message":"unauthorized: authentication required"}'),
    ],
)
def test_registry_access_refusals_are_false(dockerd, status, body) -> None:
    _, answer = dockerd
    answer.update(status=status, body=body)
    assert DockerClient().registry_access(PRIVATE) is False


def test_registry_access_other_errors_fail_closed(dockerd) -> None:
    _, answer = dockerd
    answer.update(status=500, body='{"message":"Get https://ghcr.io/v2/: net/http: TLS handshake timeout"}')
    with pytest.raises(SandboxOpError) as err:
        DockerClient().registry_access(PRIVATE)
    assert (err.value.code, err.value.http_status) == ("image_pull_failed", 502)


def test_registry_access_without_dockerd_fails_closed(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("CATHEDRAL_DOCKER_SOCKET", str(tmp_path / "absent.sock"))
    with pytest.raises(SandboxOpError) as err:
        DockerClient().registry_access(PRIVATE)
    assert (err.value.code, err.value.http_status) == ("image_pull_failed", 502)


def test_registry_access_follows_docker_host_like_the_cli(dockerd, monkeypatch) -> None:
    # room-kit hotels run dockerd on /run/pool-room/docker.sock and set DOCKER_HOST (install.sh).
    seen, _ = dockerd
    path = os.environ["CATHEDRAL_DOCKER_SOCKET"]
    monkeypatch.delenv("CATHEDRAL_DOCKER_SOCKET")
    monkeypatch.setenv("DOCKER_HOST", "unix://" + path)
    assert DockerClient().registry_access(PRIVATE) is True
    assert len(seen) == 1


def test_registry_access_explicit_socket_wins_over_docker_host(dockerd, monkeypatch) -> None:
    seen, _ = dockerd
    monkeypatch.setenv("DOCKER_HOST", "unix:///nonexistent/docker.sock")
    assert DockerClient().registry_access(PRIVATE) is True
    assert len(seen) == 1


def test_registry_access_non_unix_docker_host_fails_closed(monkeypatch) -> None:
    monkeypatch.delenv("CATHEDRAL_DOCKER_SOCKET", raising=False)
    monkeypatch.setenv("DOCKER_HOST", "tcp://10.0.0.1:2375")
    with pytest.raises(SandboxOpError) as err:
        DockerClient().registry_access(PRIVATE)
    assert (err.value.code, err.value.http_status) == ("image_pull_failed", 502)
