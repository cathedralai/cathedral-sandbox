"""The room document names the runtime the room runs under (AB#1170). No Docker needed."""

from __future__ import annotations

from pathlib import Path

import pytest

from types import SimpleNamespace

from cathedral.sandbox_guest import DockerGuestProvider, GuestRecord


def _provider(oci_runtime: str, use_kata: bool = False, dind_runtime: str | None = None) -> DockerGuestProvider:
    provider = object.__new__(DockerGuestProvider)
    provider._use_kata = use_kata
    provider._oci_runtime = oci_runtime
    provider._egress = None
    provider._client = SimpleNamespace(dind=SimpleNamespace(runtime=dind_runtime))
    return provider


def _record(dind: bool = False, tunables: dict | None = None) -> GuestRecord:
    return GuestRecord(sandbox_id="s1", container_id="c1", image="alpine:3.20", dind=dind, work_mount=Path("/work"), tunables=tunables)


@pytest.mark.parametrize(
    ("oci_runtime", "use_kata", "label"),
    [
        ("runsc", False, "runsc"),
        ("runsc-netraw", False, "runsc"),
        ("runc", False, "runc"),
        ("kata-runtime", True, "kata"),
    ],
)
def test_room_document_reports_the_runtime_in_use(oci_runtime: str, use_kata: bool, label: str) -> None:
    provider = _provider(oci_runtime, use_kata)
    provider._policy_doc = lambda guest: {}  # type: ignore[method-assign]
    doc = provider._enrich_doc({"id": "s1"}, _record())
    assert doc["runtime"] == label


def _label(provider: DockerGuestProvider, record: GuestRecord) -> str:
    provider._policy_doc = lambda guest: {}  # type: ignore[method-assign]
    return provider._enrich_doc({"id": "s1"}, record)["runtime"]


def test_dind_room_follows_the_dind_runtime_not_the_hotel_runtime() -> None:
    # Rooms run under runsc, DinD rooms under runc: the DinD room must not claim gVisor.
    provider = _provider("runsc", dind_runtime="runc")
    assert _label(provider, _record(dind=True)) == "runc"
    assert _label(provider, _record()) == "runsc"
    assert _label(_provider("runc", dind_runtime="runsc"), _record(dind=True)) == "runsc"


def test_tunables_room_reports_its_runsc_variant_as_runsc() -> None:
    provider = _provider("runc")
    assert _label(provider, _record(tunables={"runtime": "runsc-tun-d0-all-n1"})) == "runsc"
