"""DELETE /v1/images/{ref} on the hotel: a guest removes its own image from the store.

The hotel removes it only when nobody else needs it: no room runs from it,
no other guest holds or pinned it, and it is a registry image (not a snapshot
or a build). Every refusal is 409, and a guest that holds nothing gets 404
whatever other guests hold.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cathedral.sandbox_guest import DockerGuestProvider, GuestRecord
from cathedral.sandbox_server import SandboxApplication
from tests.fake_docker_cli import install

KEY = "hotel-key"
MIB = 1 << 20


@pytest.fixture
def env(tmp_path, monkeypatch):
    fake = install(tmp_path, monkeypatch)
    monkeypatch.setenv("CATHEDRAL_IMAGE_PINS_PATH", str(tmp_path / "gc" / "pins.json"))
    monkeypatch.setenv("CATHEDRAL_IMAGE_GC_STATE", str(tmp_path / "gc" / "state.json"))
    monkeypatch.setenv("CATHEDRAL_IMAGE_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("ROOM_IMAGE_PIN_MAX_PCT", raising=False)
    # The probe image is kept (test_the_probe_image_is_not_removable); the other tests delete alpine:3.20.
    monkeypatch.setenv("ROOM_PROBE_IMAGE", "probe/not-pulled:1")
    fake.set(image_sizes={"alpine:3.20": 8 * MIB, "busybox:1": 4 * MIB, "ghcr.io/acme/big:1": 64 * MIB})
    provider = DockerGuestProvider()
    yield fake, provider, SandboxApplication(provider), tmp_path
    provider.close()


def call(app, method, path, guest, body=None, headers=None):
    h = {"Authorization": f"Bearer {KEY}", "X-Cathedral-Guest": guest, **(headers or {})}
    raw = json.dumps(body).encode() if body is not None else b""
    resp = app.dispatch(method, path, h, raw)
    return resp.status, (json.loads(resp.body) if resp.body else None)


def prefetch(app, guest, images, *, pin=None):
    body = {"images": images}
    if pin is not None:
        body["pin"] = pin
    return call(app, "POST", "/v1/images/prefetch", guest, body, {"X-Pin-Max-Bytes": str(1 << 30)})


def listed(app, guest):
    status, doc = call(app, "GET", "/v1/images", guest)
    assert status == 200, doc
    return {e["ref"]: e for e in doc["images"]}


def code(doc):
    return doc["error"]["code"]


def test_a_guest_removes_its_own_image(env) -> None:
    fake, _provider, app, _ = env
    prefetch(app, "ga", ["alpine:3.20", "busybox:1"])
    status, doc = call(app, "DELETE", "/v1/images/alpine:3.20", "ga")
    assert status == 200 and doc["removed"] is True and doc["freed_bytes"] == 8 * MIB
    assert doc["image_id"].startswith("sha256:")
    assert "alpine:3.20" not in fake._load()["images"] and "busybox:1" in fake._load()["images"]
    assert sorted(listed(app, "ga")) == ["busybox:1"]


def test_a_ref_with_slashes_and_a_registry_host_is_removed(env) -> None:
    fake, _provider, app, _ = env
    prefetch(app, "ga", ["ghcr.io/acme/big:1"])
    status, doc = call(app, "DELETE", "/v1/images/ghcr.io%2Facme%2Fbig:1", "ga")
    assert status == 200 and doc["ref"] == "ghcr.io/acme/big:1"
    assert "ghcr.io/acme/big:1" not in fake._load()["images"]


def test_an_image_the_guest_does_not_hold_is_404_and_stays(env) -> None:
    fake, _provider, app, _ = env
    prefetch(app, "ga", ["alpine:3.20"])
    status, doc = call(app, "DELETE", "/v1/images/alpine:3.20", "gb")
    assert status == 404 and code(doc) == "image_not_found"
    # An image nobody holds answers the same, so a guest cannot tell the two apart.
    status, doc2 = call(app, "DELETE", "/v1/images/nothing:1", "gb")
    assert status == 404 and code(doc2) == "image_not_found" and doc["error"]["message"].split(" ")[0] == doc2["error"]["message"].split(" ")[0]
    assert "alpine:3.20" in fake._load()["images"]


def test_an_image_another_guest_holds_is_409_and_stays(env) -> None:
    fake, _provider, app, _ = env
    prefetch(app, "ga", ["alpine:3.20"])
    prefetch(app, "gb", ["alpine:3.20"])
    status, doc = call(app, "DELETE", "/v1/images/alpine:3.20", "ga")
    assert status == 409 and code(doc) == "image_held_by_other_guest"
    assert "ga" not in doc["error"]["message"] and "gb" not in doc["error"]["message"]
    assert "alpine:3.20" in fake._load()["images"]
    assert "alpine:3.20" in listed(app, "ga") and "alpine:3.20" in listed(app, "gb")


def test_an_image_another_guest_pinned_is_409(env) -> None:
    fake, provider, app, _ = env
    prefetch(app, "ga", ["alpine:3.20"])
    prefetch(app, "gb", ["alpine:3.20"], pin=True)
    # gb's grant would already stop it; drop it so only the pin is left to refuse.
    from cathedral.sandbox_owner import owner_id
    nid = listed(app, "ga")["alpine:3.20"]["image_id"]
    provider._image_owners.drop_owner(nid, owner_id(KEY, "gb"))  # noqa: SLF001
    status, doc = call(app, "DELETE", "/v1/images/alpine:3.20", "ga")
    assert status == 409 and code(doc) == "image_pinned_by_other_guest"
    assert "alpine:3.20" in fake._load()["images"]


def test_an_image_a_room_runs_from_is_409(env, tmp_path) -> None:
    fake, provider, app, _ = env
    prefetch(app, "ga", ["alpine:3.20"])
    provider._guests["sbx_1"] = GuestRecord(  # noqa: SLF001
        sandbox_id="sbx_1", container_id="c1", image="alpine:3.20", dind=False, work_mount=tmp_path,
    )
    status, doc = call(app, "DELETE", "/v1/images/alpine:3.20", "ga")
    assert status == 409 and code(doc) == "image_in_use"
    assert "alpine:3.20" in fake._load()["images"]
    # The room ends, the image can go.
    del provider._guests["sbx_1"]  # noqa: SLF001
    assert call(app, "DELETE", "/v1/images/alpine:3.20", "ga")[0] == 200


def test_docker_refusing_a_used_image_is_409_and_the_grant_stays(env) -> None:
    fake, _provider, app, _ = env
    prefetch(app, "ga", ["alpine:3.20"])
    fake.set(image_rm_fail_times=5)  # a container the hotel record does not know uses it
    status, doc = call(app, "DELETE", "/v1/images/alpine:3.20", "ga")
    assert status == 409 and code(doc) == "image_in_use"
    assert "alpine:3.20" in listed(app, "ga")


def test_a_snapshot_image_is_409(env) -> None:
    fake, provider, app, _ = env
    prefetch(app, "ga", ["busybox:1"])
    from cathedral.sandbox_owner import owner_id
    nid = listed(app, "ga")["busybox:1"]["image_id"]
    provider._image_owners.grant(nid, owner_id(KEY, "ga"), provenance="snapshot", ref="busybox:1")  # noqa: SLF001
    status, doc = call(app, "DELETE", "/v1/images/busybox:1", "ga")
    assert status == 409 and code(doc) == "image_not_removable"
    assert "busybox:1" in fake._load()["images"]


def test_the_callers_own_pin_goes_with_the_image(env) -> None:
    fake, provider, app, tmp_path = env
    prefetch(app, "ga", ["alpine:3.20", "busybox:1"], pin=True)
    assert listed(app, "ga")["alpine:3.20"]["pinned"] is True
    assert call(app, "DELETE", "/v1/images/alpine:3.20", "ga")[0] == 200
    pins = json.loads(Path(tmp_path / "gc" / "pins.json").read_text())["pins"]
    assert [p["ref"] for p in pins] == ["busybox:1"]


def test_the_200_body_lists_every_name_that_went(env) -> None:
    # The broker forgets each name in its replay and pin lists, so a delete by one of two tags, or by the
    # image id, must name the other tag and the digests too.
    fake, _provider, app, _ = env
    digest = "alpine@sha256:" + "ab" * 32
    fake.set(
        image_repo_tags={"alpine:3.20": ["alpine:3.20", "mirror.local/alpine:3.20"]},
        image_digests={"alpine:3.20": [digest]},
    )
    prefetch(app, "ga", ["alpine:3.20"])
    status, doc = call(app, "DELETE", "/v1/images/alpine:3.20", "ga")
    assert status == 200, doc
    assert sorted(doc["names"]) == sorted(["alpine:3.20", "mirror.local/alpine:3.20", digest])
    assert doc["image_id"].startswith("sha256:") and doc["ref"] == "alpine:3.20"


def test_a_delete_by_image_id_lists_the_tags_it_removed(env) -> None:
    fake, provider, app, _ = env
    fake.set(image_repo_tags={"alpine:3.20": ["alpine:3.20"]})
    prefetch(app, "ga", ["alpine:3.20"])
    image_id = provider._client.image_inspect("alpine:3.20")["Id"]  # noqa: SLF001
    status, doc = call(app, "DELETE", f"/v1/images/{image_id}", "ga")
    assert status == 200, doc
    assert "alpine:3.20" in doc["names"] and image_id in doc["names"] and doc["image_id"] == image_id
    assert "alpine:3.20" not in fake._load()["images"]


def test_a_second_delete_is_404(env) -> None:
    _fake, _provider, app, _ = env
    prefetch(app, "ga", ["alpine:3.20"])
    assert call(app, "DELETE", "/v1/images/alpine:3.20", "ga")[0] == 200
    assert call(app, "DELETE", "/v1/images/alpine:3.20", "ga")[0] == 404


def test_the_pins_route_still_wins_over_the_delete(env) -> None:
    _fake, _provider, app, _ = env
    prefetch(app, "ga", ["alpine:3.20"], pin=True)
    status, doc = call(app, "DELETE", "/v1/images/pins/alpine:3.20", "ga")
    assert status == 200 and doc == {"ref": "alpine:3.20", "pinned": False}
    assert "alpine:3.20" in listed(app, "ga")


def test_a_missing_image_or_odd_ref_is_404_never_500(env) -> None:
    fake, _provider, app, _ = env
    prefetch(app, "ga", ["alpine:3.20"])
    for ref in ("nothing:1", "sha256:" + "ab" * 32, "-f", "--force", "a b"):
        status, doc = call(app, "DELETE", "/v1/images/" + ref.replace(" ", "%20"), "ga")
        assert status == 404 and code(doc) == "image_not_found", (ref, status, doc)
    assert "alpine:3.20" in fake._load()["images"]


def test_a_pull_in_flight_blocks_the_delete_with_409(env) -> None:
    """Another guest is authorizing the image (its grant lands after the pull): the image must stay."""
    import threading

    fake, provider, app, _ = env
    prefetch(app, "ga", ["alpine:3.20"])
    inside, release = threading.Event(), threading.Event()
    real = provider._authorize_image_unmarked  # noqa: SLF001

    def slow(image, owner, **kw):
        inside.set()
        assert release.wait(10)
        return real(image, owner, **kw)

    provider._authorize_image_unmarked = slow  # noqa: SLF001
    t = threading.Thread(target=lambda: prefetch(app, "gb", ["alpine:3.20"]))
    t.start()
    try:
        assert inside.wait(10)
        status, doc = call(app, "DELETE", "/v1/images/alpine:3.20", "ga")
        assert status == 409 and code(doc) == "image_in_use"
        assert "alpine:3.20" in fake._load()["images"]
    finally:
        release.set()
        t.join(10)
    # gb's grant landed: now it is held by another guest, still 409.
    status, doc = call(app, "DELETE", "/v1/images/alpine:3.20", "ga")
    assert status == 409 and code(doc) == "image_held_by_other_guest"
    assert "alpine:3.20" in listed(app, "gb")


def test_a_pull_of_the_same_image_during_the_removal_waits_and_gets_it_again(env) -> None:
    """The delete holds its check and rm as one step: a prefetch by another guest in between lands after it."""
    import threading

    fake, provider, app, _ = env
    prefetch(app, "ga", ["alpine:3.20"])
    removing, release = threading.Event(), threading.Event()
    real_run = provider._client.run  # noqa: SLF001

    def run(argv, **kw):
        if argv[:3] == ["docker", "image", "rm"]:
            removing.set()
            assert release.wait(10)
        return real_run(argv, **kw)

    provider._client.run = run  # noqa: SLF001
    out: dict = {}
    d = threading.Thread(target=lambda: out.update(d=call(app, "DELETE", "/v1/images/alpine:3.20", "ga")))
    d.start()
    assert removing.wait(10)
    p = threading.Thread(target=lambda: out.update(p=prefetch(app, "gb", ["alpine:3.20"])))
    p.start()
    p.join(0.5)
    assert p.is_alive(), "the prefetch ran inside the delete's check and removal"
    release.set()
    d.join(10)
    p.join(10)
    provider._client.run = real_run  # noqa: SLF001
    assert out["d"][0] == 200 and out["p"][0] == 202
    # gb pulled it again after the removal and holds it; nothing dangling.
    assert "alpine:3.20" in fake._load()["images"]
    assert "alpine:3.20" in listed(app, "gb") and listed(app, "ga") == {}


def test_a_slow_removal_does_not_stall_other_images(env) -> None:
    """No hotel-wide lock is held across docker image rm: another image's authorize runs while it is held."""
    import threading

    fake, provider, app, _ = env
    prefetch(app, "ga", ["alpine:3.20"])
    removing, release = threading.Event(), threading.Event()
    real_run = provider._client.run  # noqa: SLF001

    def run(argv, **kw):
        if argv[:3] == ["docker", "image", "rm"] and "alpine" in argv[-1]:
            removing.set()
            assert release.wait(10)
        return real_run(argv, **kw)

    provider._client.run = run  # noqa: SLF001
    d = threading.Thread(target=lambda: call(app, "DELETE", "/v1/images/alpine:3.20", "ga"))
    d.start()
    try:
        assert removing.wait(10)
        done: dict = {}
        p = threading.Thread(target=lambda: done.update(r=prefetch(app, "gb", ["busybox:1"])))
        p.start()
        p.join(5)
        assert not p.is_alive() and done["r"][0] == 202, "another image's prefetch waited for the removal"
        # A delete of another image by another guest is not held up either.
        assert call(app, "DELETE", "/v1/images/busybox:1", "gb")[0] == 200
    finally:
        release.set()
        d.join(10)
        provider._client.run = real_run  # noqa: SLF001
    assert "alpine:3.20" not in fake._load()["images"]


def test_an_authorize_under_any_name_of_the_image_blocks_the_delete(env) -> None:
    """A create by tag is seen by a delete that names the image another way, and the reverse."""
    fake, provider, app, _ = env
    prefetch(app, "ga", ["alpine:3.20"])
    digest = "alpine:3.20@sha256:" + "cd" * 32  # a name the image carries (RepoDigests)
    provider._authorizing[digest] = 1  # noqa: SLF001 a create by digest is in flight
    status, doc = call(app, "DELETE", "/v1/images/alpine:3.20", "ga")
    assert status == 409 and code(doc) == "image_in_use"
    del provider._authorizing[digest]  # noqa: SLF001
    assert "alpine:3.20" in fake._load()["images"]
    # A removal already running under the digest name makes a second delete by tag a 409.
    provider._deleting.add(digest)  # noqa: SLF001
    assert call(app, "DELETE", "/v1/images/alpine:3.20", "ga")[0] == 409
    provider._deleting.discard(digest)  # noqa: SLF001
    assert call(app, "DELETE", "/v1/images/alpine:3.20", "ga")[0] == 200


def test_the_probe_image_is_not_removable(env, monkeypatch) -> None:
    """The health probe runs ROOM_PROBE_IMAGE (alpine:3.20 by default); a guest holding it cannot remove it."""
    fake, _provider, app, _ = env
    prefetch(app, "ga", ["alpine:3.20"])
    monkeypatch.setenv("ROOM_PROBE_IMAGE", "alpine:3.20")
    status, doc = call(app, "DELETE", "/v1/images/alpine:3.20", "ga")
    assert status == 409 and code(doc) == "image_not_removable"
    monkeypatch.delenv("ROOM_PROBE_IMAGE")  # the default is the probe image too
    status, doc = call(app, "DELETE", "/v1/images/alpine:3.20", "ga")
    assert status == 409 and code(doc) == "image_not_removable"
    assert "alpine:3.20" in fake._load()["images"] and "alpine:3.20" in listed(app, "ga")


def test_an_image_the_gc_keeps_for_no_digest_is_not_removable(env) -> None:
    fake, _provider, app, _ = env
    prefetch(app, "ga", ["busybox:1"])
    fake.set(image_digests={"busybox:1": []})  # the image GC never removes an image with no registry digest
    status, doc = call(app, "DELETE", "/v1/images/busybox:1", "ga")
    assert status == 409 and code(doc) == "image_not_removable"
    assert "busybox:1" in fake._load()["images"]


def test_a_create_under_another_spelling_blocks_the_delete(env) -> None:
    """docker.io/library/alpine:3.20 in flight is the same image as alpine:3.20."""
    import threading

    from cathedral.sandbox_owner import owner_id

    fake, provider, app, _ = env
    prefetch(app, "ga", ["alpine:3.20"])
    inside, release = threading.Event(), threading.Event()

    def slow(image, owner, **kw):
        inside.set()
        assert release.wait(10)
        return "sha256:" + "00" * 32

    provider._authorize_image_unmarked = slow  # noqa: SLF001
    t = threading.Thread(target=lambda: provider._authorize_image("docker.io/library/alpine:3.20", owner_id(KEY, "gb")))  # noqa: SLF001
    t.start()
    try:
        assert inside.wait(10)
        status, doc = call(app, "DELETE", "/v1/images/alpine:3.20", "ga")
        assert status == 409 and code(doc) == "image_in_use"
        assert "alpine:3.20" in fake._load()["images"]
    finally:
        release.set()
        t.join(10)


def test_a_create_under_another_spelling_waits_for_the_removal(env) -> None:
    import threading

    from cathedral.sandbox_owner import owner_id

    fake, provider, app, _ = env
    prefetch(app, "ga", ["alpine:3.20"])
    removing, release = threading.Event(), threading.Event()
    real_run = provider._client.run  # noqa: SLF001

    def run(argv, **kw):
        if argv[:3] == ["docker", "image", "rm"]:
            removing.set()
            assert release.wait(10)
        return real_run(argv, **kw)

    provider._client.run = run  # noqa: SLF001
    provider._authorize_image_unmarked = lambda image, owner, **kw: "sha256:" + "00" * 32  # noqa: SLF001
    d = threading.Thread(target=lambda: call(app, "DELETE", "/v1/images/alpine:3.20", "ga"))
    d.start()
    try:
        assert removing.wait(10)
        a = threading.Thread(target=lambda: provider._authorize_image("docker.io/library/alpine", owner_id(KEY, "gb")))  # noqa: SLF001
        b = threading.Thread(target=lambda: provider._authorize_image("docker.io/library/alpine:3.20", owner_id(KEY, "gb")))  # noqa: SLF001
        a.start()
        b.start()
        a.join(5)
        b.join(0.5)
        assert not a.is_alive(), "alpine:latest is another image and must not wait"
        assert b.is_alive(), "a create of the same image under another spelling ran inside the removal"
    finally:
        release.set()
        d.join(10)
        b.join(10)
        provider._client.run = real_run  # noqa: SLF001


def test_a_stopped_container_refuses_before_any_tag_goes(env) -> None:
    fake, _provider, app, _ = env
    prefetch(app, "ga", ["alpine:3.20"])
    fake.add_container("c9", name="leftover", labels={})
    fake.set_container("c9", image="alpine:3.20", status="exited")
    status, doc = call(app, "DELETE", "/v1/images/alpine:3.20", "ga")
    assert status == 409 and code(doc) == "image_in_use"
    assert "alpine:3.20" in fake._load()["images"] and "alpine:3.20" in listed(app, "ga")


def test_every_docker_call_of_a_delete_fits_its_budget(env) -> None:
    """The broker waits longer than the hotel's budget (imageDeleteTimeout), so no rm outlives its answer."""
    from cathedral import sandbox_guest

    _fake, provider, app, _ = env
    prefetch(app, "ga", ["alpine:3.20"])
    timeouts: list[float] = []
    real_run = provider._client.run  # noqa: SLF001

    def run(argv, **kw):
        if argv[:2] in (["docker", "image"], ["docker", "ps"]) and argv[2:3] != ["inspect"]:
            timeouts.append(kw.get("timeout") or 0.0)
        return real_run(argv, **kw)

    provider._client.run = run  # noqa: SLF001
    assert call(app, "DELETE", "/v1/images/alpine:3.20", "ga")[0] == 200
    assert timeouts and all(0 < t <= sandbox_guest._IMAGE_DELETE_BUDGET_SECONDS for t in timeouts), timeouts  # noqa: SLF001


@pytest.mark.parametrize(
    ("raw", "want"),
    [
        ("alpine:3.20", "docker.io/library/alpine:3.20"),
        ("docker.io/library/alpine:3.20", "docker.io/library/alpine:3.20"),
        ("index.docker.io/library/alpine:3.20", "docker.io/library/alpine:3.20"),
        ("library/alpine:3.20", "docker.io/library/alpine:3.20"),
        ("alpine", "docker.io/library/alpine:latest"),
        ("acme/x:1", "docker.io/acme/x:1"),
        ("ghcr.io/acme/x:1", "ghcr.io/acme/x:1"),
        ("localhost:5000/x", "localhost:5000/x:latest"),
        ("alpine@sha256:" + "ab" * 32, "docker.io/library/alpine@sha256:" + "ab" * 32),
        ("sha256:" + "ab" * 32, "sha256:" + "ab" * 32),
    ],
)
def test_image_names_normalize_as_docker_does(raw, want) -> None:
    from cathedral.sandbox_guest import normalize_image_name

    assert normalize_image_name(raw) == want
