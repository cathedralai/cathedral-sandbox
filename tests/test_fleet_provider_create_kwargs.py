"""Tests that FleetGuardedProvider.create forwards owner and extra kwargs (F-19)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from cathedral.sandbox_api import CreateSandboxRequest, ImageSource, Resources
from cathedral.sandbox_fleet import FleetRegistry, NodeCapacity
from cathedral.sandbox_provider import SandboxOpError
from cathedral.sandbox_runtime import FleetGuardedProvider
from cathedral.sandbox_server import SandboxApplication


class _OwnerAwareInnerProvider:
    takes_owner = True

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def authorize(self, api_key: str | None) -> None:
        return None

    def create(
        self,
        request: CreateSandboxRequest,
        *,
        api_key: str | None,
        idempotency: str | None,
        body_digest: str,
        owner: str | None = None,
    ) -> dict[str, Any]:
        self.calls.append(
            {
                "request": request,
                "api_key": api_key,
                "idempotency": idempotency,
                "body_digest": body_digest,
                "owner": owner,
            }
        )
        return {"id": "sbx-1", "owner": owner, "state": "starting"}


def _fleet_with_capacity(running: int = 2) -> FleetRegistry:
    fleet = FleetRegistry()
    fleet.register(
        NodeCapacity(
            node_id="node-1",
            running_sandboxes=running,
            vcpu=4 if running else 0,
            memory_gib=8 if running else 0,
            disk_gib=20 if running else 0,
        )
    )
    return fleet


def test_fleet_guarded_provider_forwards_owner_kwarg_via_server() -> None:
    inner = _OwnerAwareInnerProvider()
    guarded = FleetGuardedProvider(inner, _fleet_with_capacity(2))  # type: ignore[arg-type]
    app = SandboxApplication(guarded)  # type: ignore[arg-type]

    body = json.dumps(
        {
            "image": {"image": "alpine:3.20"},
            "resources": {"vcpu": 1, "memory_gib": 2, "disk_gib": 5},
        }
    ).encode("utf-8")
    resp = app.dispatch("POST", "/v1/sandboxes", {"Authorization": "Bearer key-1"}, body)
    assert resp.status == 202, resp.body
    doc = json.loads(resp.body)
    assert doc["id"] == "sbx-1"
    assert len(inner.calls) == 1
    assert isinstance(inner.calls[0]["owner"], str)
    assert inner.calls[0]["owner"] != ""


def test_fleet_guarded_provider_still_enforces_fleet_admission_before_create() -> None:
    inner = _OwnerAwareInnerProvider()
    guarded = FleetGuardedProvider(inner, _fleet_with_capacity(0))  # type: ignore[arg-type]
    req = CreateSandboxRequest(
        image=ImageSource(image="alpine:3.20"),
        resources=Resources(vcpu=1, memory_gib=2, disk_gib=5),
    )
    with pytest.raises(SandboxOpError) as exc:
        guarded.create(req, api_key="key-1", idempotency=None, body_digest="d", owner="own-1")
    assert exc.value.code == "fleet_capacity_exhausted"
    assert exc.value.http_status == 429
    assert inner.calls == []
