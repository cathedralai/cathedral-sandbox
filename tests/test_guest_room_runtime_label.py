"""The room document names the runtime the room runs under (AB#1170). No Docker needed."""

from __future__ import annotations

from pathlib import Path

import pytest

from cathedral.sandbox_guest import DockerGuestProvider, GuestRecord


def _provider(oci_runtime: str, use_kata: bool = False) -> DockerGuestProvider:
    provider = object.__new__(DockerGuestProvider)
    provider._use_kata = use_kata
    provider._oci_runtime = oci_runtime
    provider._egress = None
    return provider


def _record() -> GuestRecord:
    return GuestRecord(sandbox_id="s1", container_id="c1", image="alpine:3.20", dind=False, work_mount=Path("/work"))


@pytest.mark.parametrize(
    ("oci_runtime", "use_kata", "label"),
    [
        ("runsc", False, "runsc"),
        ("runsc-netraw", False, "runsc"),
        ("runc", False, "docker"),
        ("kata-runtime", True, "kata"),
    ],
)
def test_room_document_reports_the_runtime_in_use(oci_runtime: str, use_kata: bool, label: str) -> None:
    provider = _provider(oci_runtime, use_kata)
    provider._policy_doc = lambda guest: {}  # type: ignore[method-assign]
    doc = provider._enrich_doc({"id": "s1"}, _record())
    assert doc["runtime"] == label
