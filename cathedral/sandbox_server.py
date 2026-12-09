"""Cathedral compute sandbox HTTP surface.

A framework-free dispatcher that maps the requirements' REST routes (§§3.1-3.13)
onto a :class:`~cathedral.sandbox_provider.SandboxProvider`.  It is deliberately
transport-agnostic: :meth:`SandboxApplication.dispatch` takes the pieces of an HTTP
request and returns a response, so the whole API is exercised in-process without
sockets, and :func:`serve` wires the same object to :mod:`http.server` for a real
listener.

Response conventions follow the spec: JSON bodies, ``Authorization: Bearer`` auth,
``Idempotency-Key`` on creates, errors as ``{"error": {"code", "message"}}`` with a
stable code, ``429`` + ``Retry-After`` when quota is full, ``206`` for ``Range``
reads, ``413`` past ``?max_bytes``, ``204`` on idempotent deletes, and an
``operation_id`` for long operations polled at ``GET /v1/operations/{id}``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import queue
import re
import selectors
import socket
import sys
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Mapping
from urllib.parse import parse_qs, unquote, urlparse

from cathedral import sandbox_api as api
from cathedral.affline_rerun import AfflineRerunError, handle_affline_validate_rerun
from cathedral.sandbox_api import (
    BuildSpec,
    CreateSandboxRequest,
    ExecRequest,
    ExposeRequest,
    FileGet,
    ImageSource,
    NetworkPatch,
    NetworkSpec,
    PrefetchRequest,
    Resources,
    TarGet,
)
from cathedral.sandbox_owner import guest_from, owner_hash, owner_id
from cathedral.sandbox_provider import InMemorySandboxProvider, SandboxOpError, SandboxProvider

JSON = "application/json"
# A PTY WebSocket closes after this long with no frame from the client
# (pings count); the API's idle sweep ends the terminal itself (AB#405).
PTY_WS_IDLE_SECONDS = 600.0
# Largest unparsed input a PTY WebSocket buffers (one frame, in effect).
PTY_WS_MAX_FRAME = 64 * 1024 + 16
REAPER_INTERVAL_DEFAULT_SECONDS = 30.0


def reaper_interval_from_env() -> float:
    """CATHEDRAL_SANDBOX_REAPER_SECONDS: seconds between GC passes. 0 turns the reaper off."""
    raw = os.environ.get("CATHEDRAL_SANDBOX_REAPER_SECONDS", "").strip()
    if not raw:
        return REAPER_INTERVAL_DEFAULT_SECONDS
    try:
        return max(float(raw), 0.0)
    except ValueError:
        return REAPER_INTERVAL_DEFAULT_SECONDS
OCTET = "application/octet-stream"


def _json_default(obj: Any) -> Any:
    # to_document() hands back read-only MappingProxyType; convert any mapping to a
    # plain dict so json can serialise it, and stringify anything exotic (e.g. datetime).
    if hasattr(obj, "items"):
        return dict(obj)
    return str(obj)


@dataclass
class Response:
    status: int
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)

    @classmethod
    def json(cls, status: int, payload: Any, headers: Mapping[str, str] | None = None) -> "Response":
        data = json.dumps(payload, default=_json_default).encode("utf-8")
        return cls(status, data, {"Content-Type": JSON, **(headers or {})})

    @classmethod
    def error(
        cls,
        status: int,
        code: str,
        message: str,
        headers: Mapping[str, str] | None = None,
        detail: Mapping[str, Any] | None = None,
    ) -> "Response":
        return cls.json(status, {"error": {**(detail or {}), "code": code, "message": message}}, headers)

    @classmethod
    def no_content(cls) -> "Response":
        return cls(204)


def _body_digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _allow_list(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple)):
        raise api.SandboxContractError("invalid_network_allowlist", "allow must be a list of strings")
    return tuple(raw)


def _credential_list(raw: Any) -> tuple[Any, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple)):
        raise api.SandboxContractError("invalid_credentials", "credentials must be a list")
    return tuple(raw)


def _network_spec(net: Any, allow: Any = None) -> NetworkSpec:
    """network is {"mode", "allow"} or a mode name with the list in network_allow."""
    if isinstance(net, dict):
        return NetworkSpec(mode=net.get("mode", "public"), allow=_allow_list(net.get("allow")),
                           credentials=_credential_list(net.get("credentials")))
    if isinstance(net, str):
        return NetworkSpec(mode=net, allow=_allow_list(allow))
    if net is None:
        return NetworkSpec()
    raise api.SandboxContractError("invalid_network_mode", "network must be an object or a mode name")


def _create_request(payload: dict[str, Any]) -> CreateSandboxRequest:
    resources = Resources(**payload["resources"]) if isinstance(payload.get("resources"), dict) else Resources()
    net = payload.get("network")
    network = _network_spec(net, payload.get("network_allow"))
    image = ImageSource(**payload["image"]) if isinstance(payload.get("image"), dict) else (
        ImageSource(image=payload["image"]) if payload.get("image") else None
    )
    build = BuildSpec(**payload["build"]) if isinstance(payload.get("build"), dict) else None
    start = payload.get("start")
    if start is not None and start != "image":
        raise api.SandboxContractError("invalid_start", 'start must be "image" when set')
    if start == "image" and "entrypoint" in payload:
        raise api.SandboxContractError("start_conflict", 'send either start: "image" or entrypoint, not both')
    entrypoint = tuple(payload["entrypoint"]) if payload.get("entrypoint") else ("sleep", "infinity")
    kwargs: dict[str, Any] = {
        "resources": resources,
        "network": network,
        "env": payload.get("env", {}),
        "labels": payload.get("labels", {}),
        "ttl_seconds": payload.get("ttl_seconds", api.TTL_DEFAULT_SECONDS),
        "idle_timeout_seconds": payload.get("idle_timeout_seconds"),
        "entrypoint": entrypoint,
        "user": payload.get("user"),
        "workdir": payload.get("workdir"),
        "image": image,
        "build": build,
        "snapshot_id": payload.get("snapshot_id"),
        "count": payload.get("count", 1),
        "workspace": api.WorkspaceSpec.parse(payload.get("workspace")),
        "tunables": payload.get("tunables"),
        "start_image": start == "image",
        "network_capability": payload.get("network_capability"),
    }
    return CreateSandboxRequest(**kwargs)


# contract-error code -> HTTP status (defaults to 400)
_CODE_STATUS = {
    "range_not_satisfiable": 416,
    "invalid_image_reference": 400,
    "invalid_ttl": 400,
    "invalid_count": 400,
    "invalid_source": 400,
    "invalid_resources": 400,
    "invalid_network_mode": 400,
    "invalid_port": 400,
    "invalid_idempotency_key": 400,
}


def install_stop_signal() -> None:
    """Make SIGTERM end serve_forever like Ctrl-C, so the provider closes.

    systemd restarts send SIGTERM; without this the process died with every
    room's work directory and snapshot tar left on the data volume.
    """
    import signal

    def stop(signum, frame):
        raise KeyboardInterrupt

    try:
        signal.signal(signal.SIGTERM, stop)
    except ValueError:  # not the main thread
        pass


# The broker caps room bodies at 256 MiB (files and tar). Anything larger is
# refused before it is read, so a client cannot hold a thread on a slow body.
MAX_BODY_BYTES = 256 << 20


PIN_MAX_HEADER = "X-Pin-Max-Bytes"


def _pin_cap(headers: Mapping[str, str]) -> int | None:
    """The broker's per-owner pin cap in bytes (AB#860). None: absent (a direct hotel-key call)."""
    raw = next((str(v) for k, v in dict(headers).items() if k.lower() == PIN_MAX_HEADER.lower()), None)
    if raw is None:
        return None
    if not raw.strip().isdigit():
        raise api.SandboxContractError("invalid_pin_cap", f"{PIN_MAX_HEADER} must be a whole number of bytes")
    return int(raw.strip())


class SandboxApplication:
    # Routes served without a Bearer token (§3.10: the OpenAPI contract is public).
    PUBLIC_PATHS = frozenset({"/openapi.json"})

    def __init__(self, provider: SandboxProvider | None = None, *, require_auth: bool = True) -> None:
        self.provider = provider or InMemorySandboxProvider()
        self.require_auth = require_auth
        # Open guest port sockets (cathedral/guest_port_ws.py): caps and the
        # live-socket bounds. Attributes, so a test can shrink them.
        from cathedral.guest_port_ws import (
            PORT_WS_MAX_SESSION_SECONDS,
            PORT_WS_RECHECK_SECONDS,
            PortSocketLimiter,
        )

        self.port_sockets = PortSocketLimiter()
        self.port_ws_max_session_seconds = PORT_WS_MAX_SESSION_SECONDS
        self.port_ws_recheck_seconds = PORT_WS_RECHECK_SECONDS
        self._routes: list[tuple[str, re.Pattern[str], Callable[..., Response]]] = []
        self._register()
        self._reaper: threading.Thread | None = None
        self._reaper_stop = threading.Event()

    # ------------------------------------------------------------------ background GC
    def start_reaper(self, interval_seconds: float = REAPER_INTERVAL_DEFAULT_SECONDS) -> None:
        """Run provider.sweep() every *interval_seconds* on a daemon thread.

        TTL expiry then does not depend on API traffic. A failed sweep is logged
        and the loop continues. Calling this twice does nothing.
        """
        if interval_seconds <= 0 or self._reaper is not None:
            return
        self._reaper_stop.clear()

        def loop() -> None:
            while not self._reaper_stop.wait(interval_seconds):
                try:
                    self.provider.sweep()
                except Exception as exc:  # noqa: BLE001 - the reaper must keep running
                    print(f"cathedral-sandbox reaper: sweep failed: {exc!r}", file=sys.stderr, flush=True)

        self._reaper = threading.Thread(target=loop, name="cathedral-sandbox-reaper", daemon=True)
        self._reaper.start()

    def stop_reaper(self, timeout: float | None = 10.0) -> None:
        thread = self._reaper
        if thread is None:
            return
        self._reaper_stop.set()
        thread.join(timeout)
        self._reaper = None

    @property
    def reaper_running(self) -> bool:
        return self._reaper is not None and self._reaper.is_alive()

    def _sweep_inline(self) -> None:
        """GC before a read, so an expired sandbox reads as gone (§3.4).

        With the reaper running, only mark expired records when the provider
        supports it. The slow container removal stays on the reaper thread.
        """
        mark = getattr(self.provider, "mark_expired", None) if self.reaper_running else None
        if callable(mark):
            mark()
        else:
            self.provider.sweep()

    # ------------------------------------------------------------------ routing
    def _add(self, method: str, pattern: str, handler: Callable[..., Response]) -> None:
        self._routes.append((method, re.compile("^" + pattern + "$"), handler))

    def _register(self) -> None:
        s = r"/v1/sandboxes"
        self._add("POST", s, self.create)
        self._add("GET", s, self.list_sandboxes)
        self._add("DELETE", s, self.bulk_delete)
        self._add("GET", s + r"/(?P<id>[^/]+)", self.get_sandbox)
        self._add("DELETE", s + r"/(?P<id>[^/]+)", self.delete_sandbox)
        self._add("PATCH", s + r"/(?P<id>[^/]+)", self.patch_sandbox)
        self._add("POST", s + r"/(?P<id>[^/]+)/wait", self.wait)
        self._add("POST", s + r"/(?P<id>[^/]+)/exec", self.exec_)
        self._add("POST", s + r"/(?P<id>[^/]+)/exec/cancel", self.exec_cancel)
        # The receipts front's own route for an exec it opened from a sealed envelope (AB#417);
        # the front refuses it to every caller. An API without it answers 404 and runs nothing.
        self._add("POST", s + r"/(?P<id>[^/]+)/exec-sealed", self.exec_sealed)
        # The receipts front's own route for an env overlay it opened from a sealed envelope
        # (AB#414); the front refuses it to every caller, as it does exec-sealed.
        self._add("PUT", s + r"/(?P<id>[^/]+)/env-sealed", self.set_env_sealed)
        # The receipts front's own call before a room's first sealed secret lands (AB#791):
        # the switch point of the room's entrypoint log. Refused to every caller by the front.
        self._add("POST", s + r"/(?P<id>[^/]+)/sealed-mark", self.mark_sealed)
        self._add("POST", s + r"/(?P<id>[^/]+)/heartbeat", self.heartbeat)
        self._add("POST", s + r"/(?P<id>[^/]+)/lifetime", self.heartbeat)
        self._add("PATCH", s + r"/(?P<id>[^/]+)/lifetime", self.heartbeat)
        self._add("POST", s + r"/(?P<id>[^/]+)/processes", self.start_process)
        self._add("GET", s + r"/(?P<id>[^/]+)/processes/(?P<pid>[^/]+)/logs", self.process_logs)
        self._add("DELETE", s + r"/(?P<id>[^/]+)/processes/(?P<pid>[^/]+)", self.stop_process)
        self._add("POST", s + r"/(?P<id>[^/]+)/processes/(?P<pid>[^/]+)/attach", self.attach_unsupported)
        self._add("PUT", s + r"/(?P<id>[^/]+)/files", self.put_file)
        self._add("GET", s + r"/(?P<id>[^/]+)/files", self.get_file)
        self._add("GET", s + r"/(?P<id>[^/]+)/entries", self.list_directory)
        self._add("DELETE", s + r"/(?P<id>[^/]+)/entries", self.remove_entry)
        self._add("PUT", s + r"/(?P<id>[^/]+)/directories", self.make_directory)
        self._add("PUT", s + r"/(?P<id>[^/]+)/tar", self.put_tar)
        self._add("GET", s + r"/(?P<id>[^/]+)/tar", self.get_tar)
        self._add("GET", s + r"/(?P<id>[^/]+)/stat", self.stat)
        self._add("POST", s + r"/(?P<id>[^/]+)/snapshot", self.snapshot)
        self._add("PUT", s + r"/(?P<id>[^/]+)/network", self.set_network)
        self._add("POST", s + r"/(?P<id>[^/]+)/network", self.set_network)
        self._add("PATCH", s + r"/(?P<id>[^/]+)/network", self.set_network)
        self._add("POST", s + r"/(?P<id>[^/]+)/expose", self.expose)
        # AB#605: hotel-mediated HTTP dial to 127.0.0.1:<port> inside the room.
        self._add("POST", s + r"/(?P<id>[^/]+)/ports/(?P<port>[0-9]+)/http", self.guest_port_http)
        self._add("POST", s + r"/(?P<id>[^/]+)/freeze", self.freeze)
        self._add("POST", s + r"/(?P<id>[^/]+)/thaw", self.thaw)
        self._add("POST", s + r"/(?P<id>[^/]+)/access-tickets", self.mint_access_ticket)
        self._add("POST", s + r"/(?P<id>[^/]+)/terminals", self.create_terminal)
        self._add("GET", s + r"/(?P<id>[^/]+)/terminals", self.list_terminals)
        self._add("DELETE", s + r"/(?P<id>[^/]+)/terminals/(?P<tid>[^/]+)", self.delete_terminal)
        self._add("POST", s + r"/(?P<id>[^/]+)/terminals/(?P<tid>[^/]+)/connect", self.connect_terminal)
        self._add("POST", s + r"/(?P<id>[^/]+)/terminals/(?P<tid>[^/]+)/input", self.terminal_write)
        self._add("GET", s + r"/(?P<id>[^/]+)/terminals/(?P<tid>[^/]+)/output", self.terminal_read)
        self._add("POST", s + r"/(?P<id>[^/]+)/terminals/(?P<tid>[^/]+)/resize", self.terminal_resize)
        self._add("POST", s + r"/(?P<id>[^/]+)/publish", self.publish_template)
        self._add("GET", s + r"/(?P<id>[^/]+)/desktop", self.desktop)
        self._add("GET", s + r"/(?P<id>[^/]+)/logs", self.logs)
        self._add("GET", r"/v1/snapshots", self.list_snapshots)
        self._add("POST", r"/v1/snapshots/import", self.import_snapshot)
        self._add("DELETE", r"/v1/snapshots/(?P<id>[^/]+)", self.delete_snapshot)
        self._add("POST", r"/v1/snapshots/(?P<id>[^/]+)/push", self.push_snapshot)
        self._add("POST", r"/v1/snapshots/(?P<id>[^/]+)/offload", self.offload_snapshot)
        self._add("POST", r"/v1/snapshots/(?P<id>[^/]+)/reseal", self.reseal_snapshot)
        w = r"/v1/workspaces"
        self._add("POST", w, self.create_workspace)
        self._add("GET", w, self.list_workspaces)
        self._add("GET", w + r"/(?P<name>[^/]+)", self.get_workspace)
        self._add("DELETE", w + r"/(?P<name>[^/]+)", self.delete_workspace)
        self._add("POST", w + r"/(?P<name>[^/]+)/versions", self.create_workspace_version)
        self._add("GET", w + r"/(?P<name>[^/]+)/versions", self.list_workspace_versions)
        self._add("POST", w + r"/(?P<name>[^/]+)/rollback", self.rollback_workspace)
        self._add("PUT", r"/v1/secrets/(?P<name>[^/]+)", self.put_secret)
        self._add("GET", r"/v1/secrets", self.list_secrets)
        self._add("DELETE", r"/v1/secrets/(?P<name>[^/]+)", self.delete_secret)
        self._add("GET", r"/v1/sandbox-templates", self.list_templates)
        self._add("GET", r"/v1/sandbox-templates/(?P<uid>[^/]+)", self.get_template)
        self._add("POST", r"/v1/images/prefetch", self.prefetch)
        self._add("POST", r"/v1/images/build", self.build_image)
        # Routes are anchored: the list never takes GET /v1/images/<ref>.
        self._add("GET", r"/v1/images", self.list_images)
        self._add("DELETE", r"/v1/images/pins/(?P<ref>.+)", self.unpin_image)
        self._add("DELETE", r"/v1/images/(?P<ref>.+)", self.delete_image)
        self._add("GET", r"/v1/images/(?P<ref>.+)", self.image_lookup)
        self._add("GET", r"/v1/quota", self.quota)
        self._add("GET", r"/v1/usage", self.usage)
        self._add("GET", r"/v1/status", self.status)
        self._add("GET", r"/v1/operations/(?P<id>[^/]+)", self.get_operation)
        # Affline: secret-triggered full re-run + validator-shaped receipt.
        self._add("POST", r"/v1/affline/validate-rerun", self.affline_validate_rerun)
        # §3.10/§3.11: machine-readable contract, served unauthenticated.
        self._add("GET", r"/openapi.json", self.openapi)

    def dispatch(self, method: str, target: str, headers: Mapping[str, str], body: bytes) -> Response:
        parsed = urlparse(target)
        path = parsed.path
        query = parse_qs(parsed.query, keep_blank_values=True)
        method = method.upper()
        for m, pattern, handler in self._routes:
            if m != method:
                continue
            match = pattern.match(path)
            if match:
                public = path in self.PUBLIC_PATHS
                return self._invoke(handler, match, query, headers, body, authenticated=not public)
        return Response.error(404, "route_not_found", f"no route for {method} {path}")

    def _invoke(self, handler, match, query, headers, body, *, authenticated: bool = True) -> Response:
        try:
            api_key = self._authenticate(headers) if authenticated else None
            params = {k: unquote(v) for k, v in match.groupdict().items()}
            return handler(query=query, headers=headers, body=body, api_key=api_key, **params)
        except api.SandboxContractError as exc:
            status = _CODE_STATUS.get(exc.code, 400)
            return Response.error(status, exc.code, str(exc))
        except SandboxOpError as exc:
            hdrs = {"Retry-After": str(exc.retry_after)} if exc.retry_after else None
            return Response.error(exc.http_status, exc.code, str(exc), hdrs, exc.detail)
        except AfflineRerunError as exc:
            return Response.error(exc.http_status, exc.category, str(exc))
        except json.JSONDecodeError as exc:
            return Response.error(400, "invalid_json", f"request body is not JSON: {exc}")
        except (TypeError, ValueError, KeyError, OverflowError, RecursionError) as exc:
            # A JSON-valid body with a field of the wrong shape (an unknown
            # key in "image", a number where a list belongs, a 5,000-digit
            # integer, nesting past the parser's depth). Answer 400: a dropped
            # connection reads as a hotel outage at the broker, which then
            # rests this hotel for every guest.
            return Response.error(400, "invalid_request", f"a request field has the wrong shape: {type(exc).__name__}: {str(exc)[:200]}")
        except Exception:  # noqa: BLE001 the connection must get an answer
            import traceback

            traceback.print_exc(file=sys.stderr)
            return Response.error(500, "internal_error", "the hotel could not handle this request")

    def _authenticate(self, headers: Mapping[str, str]) -> str | None:
        raw = headers.get("Authorization") or headers.get("authorization")
        if not raw or not raw.lower().startswith("bearer "):
            if self.require_auth:
                raise SandboxOpError("unauthorized", 401, "missing Bearer token")
            return None
        api_key = raw.split(None, 1)[1].strip()
        # §3.14: validate the key for every request (revoke / unknown-key), not just creates.
        self.provider.authorize(api_key)
        return api_key

    @staticmethod
    def _json(body: bytes) -> dict[str, Any]:
        return json.loads(body.decode("utf-8")) if body else {}

    # ------------------------------------------------------------------ §3.1 create / read / wait
    def create(self, *, query, headers, body, api_key, **_):
        request = _create_request(self._json(body))
        idem = headers.get("Idempotency-Key") or headers.get("idempotency-key")
        if request.tunables is not None and not getattr(self.provider, "applies_tunables", False):
            # A provider that cannot start the room under them must refuse, never ignore them.
            raise SandboxOpError("tunables_unavailable", 409, "this hotel's runtime does not apply per-room tunables")
        if request.workspace is not None:
            self._workspace_store()  # 501 before any record on a hotel with no workspaces
        if getattr(self.provider, "takes_owner", False):
            # The owner of the room: the owner of the workspace it mounts (#305)
            # and of the secrets the egress proxy attaches for it (#304).
            owner = owner_id(api_key, guest_from(headers, dict(request.labels)))
            doc = self.provider.create(request, api_key=api_key, idempotency=idem, body_digest=_body_digest(body),
                                       owner=owner)
        else:
            doc = self.provider.create(request, api_key=api_key, idempotency=idem, body_digest=_body_digest(body))
        return Response.json(202, doc)

    # ------------------------------------------------------------------ #305 workspaces
    def _workspace_store(self):
        store = getattr(self.provider, "workspace_store", None)
        if store is None:
            raise SandboxOpError("workspaces_unavailable", 501, "this hotel has no workspaces")
        return store

    def _owner(self, headers, api_key) -> str:
        return owner_id(api_key, guest_from(headers))

    def create_workspace(self, *, headers, body, api_key, **_):
        store = self._workspace_store()
        doc = self._json(body)
        return Response.json(201, store.create(self._owner(headers, api_key), doc.get("name")))

    def list_workspaces(self, *, headers, api_key, **_):
        store = self._workspace_store()
        return Response.json(200, {"workspaces": store.list(self._owner(headers, api_key))})

    def get_workspace(self, *, headers, api_key, name, **_):
        return Response.json(200, self._workspace_store().get(self._owner(headers, api_key), name))

    def delete_workspace(self, *, headers, api_key, name, **_):
        self._workspace_store().delete(self._owner(headers, api_key), name)
        return Response.no_content()

    def create_workspace_version(self, *, headers, body, api_key, name, **_):
        store = self._workspace_store()
        doc = self._json(body)
        return Response.json(201, store.version(self._owner(headers, api_key), name, label=doc.get("label")))

    def list_workspace_versions(self, *, headers, api_key, name, **_):
        store = self._workspace_store()
        return Response.json(200, {"versions": store.versions(self._owner(headers, api_key), name)})

    def rollback_workspace(self, *, headers, body, api_key, name, **_):
        store = self._workspace_store()
        doc = self._json(body)
        return Response.json(200, store.rollback(self._owner(headers, api_key), name, doc.get("version")))

    # ------------------------------------------------------------------ #304 secrets
    # Values go in and never come out. No answer, log line or error message
    # carries a value. A secret of another owner answers 404, like a missing one.
    def _egress_client(self):
        client = getattr(self.provider, "egress_client", None)
        if client is None:
            raise SandboxOpError("secrets_unavailable", 501, "this hotel has no egress daemon, so it keeps no secrets")
        return client

    def put_secret(self, *, headers, body, api_key, name, **_):
        client = self._egress_client()
        api.validate_secret_name(name)
        try:
            value = self._json(body).get("value")
        except (json.JSONDecodeError, UnicodeDecodeError, AttributeError):
            raise SandboxOpError("invalid_secret_value", 400, "body must be JSON {\"value\": \"...\"}") from None
        doc = client.put_secret(owner_hash(owner_id(api_key, guest_from(headers))), name, value)
        return Response.json(200, doc)

    def list_secrets(self, *, headers, api_key, **_):
        client = self._egress_client()
        return Response.json(200, {"secrets": client.list_secrets(owner_hash(owner_id(api_key, guest_from(headers))))})

    def delete_secret(self, *, headers, api_key, name, **_):
        client = self._egress_client()
        api.validate_secret_name(name)
        client.delete_secret(owner_hash(owner_id(api_key, guest_from(headers))), name)
        return Response.no_content()

    def list_sandboxes(self, *, query, headers, body, api_key, **_):
        # §3.4: reap anything past TTL / its idle window before reading state, so a
        # collected sandbox never lingers in the list or counts against quota.
        self._sweep_inline()
        docs = self.provider.list(labels=query.get("label", []), state=(query.get("state") or [None])[0])
        payload: dict[str, Any] = {"sandboxes": docs}
        # AB#864: rooms that left in the last 10 min and why, and when this API
        # started, so the broker can tell an end from a hotel restart.
        ended = getattr(self.provider, "ended", None)
        if callable(ended):
            payload["ended"] = ended()
        started = getattr(self.provider, "api_started_at", None)
        if callable(started):
            payload["api_started_at"] = started()
        return Response.json(200, payload)

    def bulk_delete(self, *, query, headers, body, api_key, **_):
        labels = query.get("label", [])
        if not labels:
            raise api.SandboxContractError("invalid_label", "bulk delete requires a label filter")
        self.provider.bulk_delete(labels)
        return Response.no_content()

    def get_sandbox(self, *, id, **_):
        self._sweep_inline()  # §3.4: an expired sandbox reads as gone, not "archived"
        return Response.json(200, self.provider.get(id))

    def delete_sandbox(self, *, id, **_):
        self.provider.delete(id)
        return Response.no_content()

    def patch_sandbox(self, *, id, body, **_):
        payload = self._json(body)
        return Response.json(200, self.provider.heartbeat(id, payload.get("ttl_seconds")))

    def wait(self, *, id, body, **_):
        payload = self._json(body)
        timeout = int(payload.get("timeout_seconds", 120))
        return Response.json(200, self.provider.wait(id, timeout))

    # ------------------------------------------------------------------ §3.2 exec / processes
    def exec_(self, *, id, body, sealed: bool = False, **_):
        payload = self._json(body)
        cmd = payload.get("cmd")
        if cmd is None:
            raise api.SandboxContractError("invalid_exec", "cmd is required")
        req = ExecRequest(
            cmd=cmd if isinstance(cmd, str) else tuple(cmd),
            cwd=payload.get("cwd"),
            env=payload.get("env", {}),
            user=payload.get("user"),
            timeout_seconds=payload.get("timeout_seconds"),
            stdin=payload.get("stdin"),
            sealed=sealed,
            spill_token=payload.get("spill_token"),
            launch_by=payload.get("launch_by"),
        )
        if sealed:
            self._mark_sealed_exec(id)
        result = self.provider.exec(id, req)
        return Response.json(200, result.to_document())

    def _mark_sealed_exec(self, id) -> None:
        """Mark the room before a sealed exec runs (AB#791): it can write to the entrypoint's stdout.

        ROOM_SEALED_EXEC does not imply a secret file, so without this a room that
        only ran sealed execs would serve that output in its log. A hotel without
        sealed secrets has no mark and withholds nothing, as before; any other
        failure refuses the exec, as a failed mark refuses a secret file.
        """
        marker = getattr(self.provider, "mark_sealed", None)
        if not callable(marker):
            return
        try:
            marker(id)
        except SandboxOpError as exc:
            if exc.code != "sealed_mark_not_supported":
                raise

    def exec_cancel(self, *, id, body, **_):
        """Stop the exec that started with this spill_token (AB#406).

        The answer names no room, so the receipts front's result_sha256 can be checked
        against these bytes after the broker rewrites ids in other answers.
        """
        token = self._json(body).get("spill_token")
        if not api.spill_token_ok(token):
            raise api.SandboxContractError("invalid_exec", "spill_token must be 32 lowercase hex characters")
        cancel = getattr(self.provider, "cancel_exec", None)
        result = cancel(id, token) if callable(cancel) else "unsupported"
        answer = {"result": result, "token_sha256": hashlib.sha256(token.encode()).hexdigest()}
        if result == "refused":
            # The pid file failed the guard and no signal was sent. A repeat may succeed.
            answer.update(reason="pid_file_invalid", cancelled=False, retryable=True)
        return Response.json(200, answer)

    def exec_sealed(self, *, id, body, **_):
        """An exec as /exec runs it, with its command and output kept out of the history and the log."""
        return self.exec_(id=id, body=body, sealed=True)

    def set_env_sealed(self, *, id, body, **_):
        """Replace the room's env overlay with the one the front opened. Answers names, never values."""
        payload = self._json(body)
        env = api.validated_env_overlay(payload.get("env") if isinstance(payload, dict) else None)
        setter = getattr(self.provider, "set_env_overlay", None)
        if not callable(setter):
            return Response.error(501, "env_overlay_not_supported", "this runtime has no env overlay")
        names = setter(id, env)
        return Response.json(200, {"sandbox_id": id, "names": names})

    def mark_sealed(self, *, id, **_):
        """Record the room's first sealed-secret install; answers its switch point, unix ns (AB#791)."""
        marker = getattr(self.provider, "mark_sealed", None)
        if not callable(marker):
            return Response.error(501, "sealed_mark_not_supported", "this runtime has no sealed secrets")
        return Response.json(200, {"sandbox_id": id, "sealed_since_ns": marker(id)})

    def start_process(self, *, id, body, **_):
        payload = self._json(body)
        cmd = payload.get("cmd")
        req = ExecRequest(cmd=cmd if isinstance(cmd, str) else tuple(cmd), cwd=payload.get("cwd"), env=payload.get("env", {}))
        handle = self.provider.start_process(id, req)
        return Response.json(202, {"process_id": handle.process_id, "running": handle.running})

    def process_logs(self, *, id, pid, query, **_):
        """A process log from ?offset= (bytes, default 0), at most ?limit= bytes (AB#419).

        The answer's next_offset is the offset of the next read: it returns only
        bytes this one did not.
        """
        offset = _int_param(query, "offset")
        limit = _int_param(query, "limit")
        pager = getattr(self.provider, "process_logs_page", None)
        if callable(pager):
            return Response.json(200, pager(id, pid, offset=offset, limit=limit))
        if offset or limit is not None:
            return Response.error(501, "log_paging_not_supported", "this runtime reads a process log whole")
        return Response.json(200, {"process_id": pid, "logs": self.provider.process_logs(id, pid)})

    def stop_process(self, *, id, pid, **_):
        self.provider.stop_process(id, pid)
        return Response.no_content()

    def attach_unsupported(self, *, id, pid, **_):
        # §3.2 marks interactive WS attach as "later"; the synchronous surface refuses cleanly.
        return Response.error(501, "not_supported", "WebSocket attach is not implemented on this runtime")

    # ------------------------------------------------------------------ §3.3 files / tar / stat
    def put_file(self, *, id, query, body, **_):
        path = _require_param(query, "path")
        mode_raw = (query.get("mode") or [None])[0]
        mode = int(mode_raw, 8) if mode_raw else None
        self.provider.write_file(id, path, body, mode)
        return Response.json(200, {"path": path, "written": len(body)})

    def get_file(self, *, id, query, headers, **_):
        path = _require_param(query, "path")
        max_bytes_raw = (query.get("max_bytes") or [None])[0]
        max_bytes = int(max_bytes_raw) if max_bytes_raw else None
        range_header = headers.get("Range") or headers.get("range")
        range_start = range_end = None
        if range_header:
            # Determine total length first so an unsatisfiable range yields 416.
            total = self.provider.stat(id, path).size
            rng = api.parse_byte_range(range_header, total)
            if rng is not None:
                range_start, range_end = rng
        data, total = self.provider.read_file(id, FileGet(path=path, max_bytes=max_bytes, range_start=range_start, range_end=range_end))
        if range_start is not None:
            return Response(
                206, data,
                {"Content-Type": OCTET, "Content-Range": f"bytes {range_start}-{range_end}/{total}", "Content-Length": str(len(data))},
            )
        return Response(200, data, {"Content-Type": OCTET, "Content-Length": str(len(data))})

    def put_tar(self, *, id, query, body, **_):
        path = _require_param(query, "path")
        self.provider.write_tar(id, path, body)
        return Response.json(200, {"path": path, "extracted": True})

    def list_directory(self, *, id, query, **_):
        path = _require_param(query, "path")
        return Response.json(200, {"path": path, "entries": self.provider.list_directory(id, path)})

    def make_directory(self, *, id, query, **_):
        path = _require_param(query, "path")
        return Response.json(200, {"path": path, "created": self.provider.make_directory(id, path)})

    def remove_entry(self, *, id, query, **_):
        path = _require_param(query, "path")
        return Response.json(200, {"path": path, "deleted": self.provider.remove_entry(id, path)})

    def get_tar(self, *, id, query, **_):
        path = _require_param(query, "path")
        exclude = tuple(query.get("exclude", []))
        include = tuple(query.get("include", []))
        data = self.provider.read_tar(id, TarGet(path=path, exclude=exclude, include=include))
        return Response(200, data, {"Content-Type": "application/gzip", "Content-Length": str(len(data))})

    def stat(self, *, id, query, **_):
        path = _require_param(query, "path")
        return Response.json(200, self.provider.stat(id, path).to_document())

    # ------------------------------------------------------------------ §3.5 snapshot
    def snapshot(self, *, id, headers, body, api_key, **_):
        idem = headers.get("Idempotency-Key") or headers.get("idempotency-key")
        payload = self._json(body)
        ttl_seconds = payload.get("ttl_seconds")
        op = self.provider.snapshot(
            id, ttl_seconds=ttl_seconds, name=payload.get("name"), labels=payload.get("labels")
        )
        result = self.provider.get_operation(op)
        if idem:
            self._store_idempotent_snapshot(idem, result)
        return Response.json(202, {"operation_id": op, "status": result["status"], "result": result["result"]})

    def _store_idempotent_snapshot(self, key, result):
        # snapshot idempotency is a pass-through marker; the provider dedups creates.
        return None

    def list_snapshots(self, *, query, headers, api_key, **_):
        owner = self._owner(headers, api_key) if getattr(self.provider, "takes_owner", False) else None
        return Response.json(
            200,
            {"snapshots": self.provider.list_snapshots(labels=query.get("label", []), owner=owner)},
        )

    def push_snapshot(self, *, id, headers, body, api_key, **_):
        payload = self._json(body)
        push = getattr(self.provider, "push_snapshot", None)
        if push is None:
            return Response.error(501, "push_not_supported", "this runtime cannot push a snapshot to a registry")
        image = ImageSource(image=payload.get("image") or "", registry_auth=payload.get("registry_auth"))
        owner = self._owner(headers, api_key) if getattr(self.provider, "takes_owner", False) else None
        return Response.json(
            200,
            push(id, image=image.image, registry_auth=image.registry_auth, owner=owner),
        )

    def offload_snapshot(self, *, id, headers, body, api_key, **_):
        payload = self._json(body)
        offload = getattr(self.provider, "offload_snapshot", None)
        if offload is None:
            return Response.error(501, "offload_not_supported", "this runtime cannot offload a snapshot")
        owner = self._owner(headers, api_key) if getattr(self.provider, "takes_owner", False) else None
        # Optional receipt + binding bundle injected by the local receipts front (never trusted from external callers).
        snap_receipt_hdr = headers.get("X-Room-Snapshot-Receipt") or headers.get("x-room-snapshot-receipt")
        snap_binding_hdr = headers.get("X-Room-Snapshot-Binding") or headers.get("x-room-snapshot-binding")
        receipt_bundle: str | None = None
        if snap_receipt_hdr and snap_binding_hdr:
            try:
                rc_raw = base64.urlsafe_b64decode(snap_receipt_hdr + "=" * (-len(snap_receipt_hdr) % 4))
                bd_raw = base64.urlsafe_b64decode(snap_binding_hdr + "=" * (-len(snap_binding_hdr) % 4))
                receipt_bundle = json.dumps(
                    {"receipt": json.loads(rc_raw), "binding": json.loads(bd_raw)},
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=True,
                )
            except (ValueError, UnicodeDecodeError):
                receipt_bundle = None
        return Response.json(200, offload(id, payload, owner=owner, snapshot_receipt=receipt_bundle))

    def reseal_snapshot(self, *, id, headers, body, api_key, **_):
        payload = self._json(body)
        reseal = getattr(self.provider, "reseal_snapshot", None)
        if reseal is None:
            return Response.error(501, "reseal_not_supported", "this runtime cannot reseal a snapshot")
        owner = self._owner(headers, api_key) if getattr(self.provider, "takes_owner", False) else None
        lower_hdrs = {k.lower(): v for k, v in (headers or {}).items()}
        ver_x25519 = lower_hdrs.get("x-room-verified-target-x25519")
        ver_binding = lower_hdrs.get("x-room-verified-target-binding")
        ver_mac = lower_hdrs.get("x-room-verified-target-mac")
        if ver_x25519 is not None or ver_binding is not None or ver_mac is not None:
            return Response.json(
                200,
                reseal(id, payload, owner=owner, verified_target=(ver_x25519, ver_binding, ver_mac)),
            )
        return Response.json(200, reseal(id, payload, owner=owner))

    def import_snapshot(self, *, headers, body, api_key, **_):
        payload = self._json(body)
        importer = getattr(self.provider, "import_snapshot", None)
        if importer is None:
            return Response.error(501, "import_not_supported", "this runtime cannot import a snapshot")
        owner = self._owner(headers, api_key) if getattr(self.provider, "takes_owner", False) else None
        return Response.json(200, importer(payload, owner=owner, api_key=api_key))

    def delete_snapshot(self, *, id, headers, api_key, **_):
        owner = self._owner(headers, api_key) if getattr(self.provider, "takes_owner", False) else None
        detailed = getattr(self.provider, "delete_snapshot_ex", None)
        pending = False
        if detailed is not None:
            existed, pending = detailed(id, owner=owner)
        else:
            existed = self.provider.delete_snapshot(id, owner=owner)
        if not existed:
            return Response.error(404, "snapshot_not_found", f"no snapshot {id}")
        # image_removal appears only when the machine could not remove the image yet; a clean delete is unchanged.
        return Response.json(200, {"deleted": True, **({"image_removal": "pending"} if pending else {})})

    # ------------------------------------------------------------------ §3.4 lifecycle
    def heartbeat(self, *, id, body, **_):
        payload = self._json(body)
        return Response.json(200, self.provider.heartbeat(id, payload.get("ttl_seconds")))

    # ------------------------------------------------------------------ §3.7 network / expose
    def set_network(self, *, id, body, **_):
        payload = self._json(body)
        # A change must name its mode: defaulting a missing mode to "public"
        # would turn a malformed change into full internet access.
        if not isinstance(payload.get("mode"), str):
            raise api.SandboxContractError("invalid_network_mode", "network change needs a mode: internet, deny_all or allowlist")
        patch = NetworkPatch(mode=payload["mode"], allow=_allow_list(payload.get("allow")),
                             credentials=_credential_list(payload.get("credentials")))
        return Response.json(200, self.provider.set_network(id, patch))

    def expose(self, *, id, body, **_):
        payload = self._json(body)
        return Response.json(200, self.provider.expose(id, ExposeRequest(port=payload.get("port"))))

    def guest_port_http(self, *, id, port, headers, body, **_):
        """POST /v1/sandboxes/{id}/ports/{port}/http — AB#605 guest localhost dial.

        Caller sends the guest method and target in ``X-Guest-Method`` /
        ``X-Guest-Target`` (path?query). Body and remaining headers are
        forwarded into the room. Answer is the guest HTTP status, headers and
        body (broker still buffers today).
        """
        try:
            port_num = int(port)
        except (TypeError, ValueError) as exc:
            raise api.SandboxContractError("invalid_port", "port must be an integer") from exc
        method = (headers.get("X-Guest-Method") or headers.get("x-guest-method") or "GET").strip().upper()
        target = headers.get("X-Guest-Target") or headers.get("x-guest-target") or "/"
        if "?" in target:
            path, _, query = target.partition("?")
        else:
            path, query = target, ""
        result = self.provider.guest_port_http(
            id,
            port_num,
            method=method,
            path=path or "/",
            query=query,
            headers=dict(headers),
            body=body or b"",
        )
        out_headers = {name: value for name, value in result.headers}
        out_headers["Content-Length"] = str(len(result.body))
        return Response(result.status, result.body, out_headers)

    # ------------------------------------------------------------------ Agent IDE freeze / thaw
    def freeze(self, *, id, **_):
        return Response.json(200, self.provider.freeze(id))

    def thaw(self, *, id, **_):
        return Response.json(200, self.provider.thaw(id))

    # ------------------------------------------------------------------ Agent IDE interactive (G4–G6)
    def mint_access_ticket(self, *, id, body, **_):
        payload = self._json(body)
        return Response.json(200, self.provider.mint_access_ticket(id, ttl_sec=payload.get("ttl_sec")))

    def create_terminal(self, *, id, body, **_):
        payload = self._json(body)
        kwargs: dict[str, Any] = {"cols": payload.get("cols"), "rows": payload.get("rows")}
        if payload.get("mode") is not None:
            # line (default) or pty (AB#405). Only sent on when asked, so a
            # provider without PTY terminals keeps its old signature.
            kwargs["mode"] = str(payload.get("mode"))
        return Response.json(201, self.provider.create_terminal(id, **kwargs))

    def terminal_resize(self, *, id, tid, body, **_):
        payload = self._json(body)
        return Response.json(200, self.provider.terminal_resize(id, tid, payload.get("cols"), payload.get("rows")))

    def list_terminals(self, *, id, **_):
        return Response.json(200, self.provider.list_terminals(id))

    def delete_terminal(self, *, id, tid, **_):
        self.provider.delete_terminal(id, tid)
        return Response.no_content()

    def connect_terminal(self, *, id, tid, query, body, **_):
        payload = self._json(body)
        ticket = payload.get("ticket") or (query.get("ticket") or [None])[0]
        if not ticket:
            raise api.SandboxContractError("invalid_access_ticket", "ticket is required")
        return Response.json(200, self.provider.connect_terminal(id, tid, ticket=ticket))

    def terminal_write(self, *, id, tid, body, **_):
        payload = self._json(body)
        data = payload.get("data")
        if data is None:
            raise api.SandboxContractError("invalid_terminal_input", "data is required")
        return Response.json(200, self.provider.terminal_write(id, tid, str(data)))

    def terminal_read(self, *, id, tid, **_):
        return Response.json(200, self.provider.terminal_read(id, tid))

    def publish_template(self, *, id, body, **_):
        payload = self._json(body)
        name = payload.get("name")
        if not name:
            raise api.SandboxContractError("invalid_template_name", "name is required")
        doc = self.provider.publish_template(
            id,
            name=name,
            display_name=payload.get("display_name"),
            description=payload.get("description") or "",
        )
        return Response.json(202, doc)

    def list_templates(self, *, query, **_):
        kind = (query.get("kind") or [None])[0]
        status = (query.get("status") or [None])[0]
        return Response.json(200, {"items": self.provider.list_templates(kind=kind, status=status)})

    def get_template(self, *, uid, **_):
        return Response.json(200, self.provider.get_template(uid))

    def desktop(self, *, id, **_):
        return Response.json(200, self.provider.desktop(id))

    # ------------------------------------------------------------------ §3.13 logs
    def logs(self, *, id, query, **_):
        # ?entrypoint_cursor= is the entrypoint.next_cursor of the read before (AB#419).
        # Present (even empty) asks for the entrypoint log; empty reads from the start.
        cursor = (query.get("entrypoint_cursor") or [None])[0]
        if cursor is not None:
            return Response.json(200, self.provider.logs(id, entrypoint_cursor=cursor))
        return Response.json(200, self.provider.logs(id))

    # ------------------------------------------------------------------ §3.9 images
    def prefetch(self, *, headers, body, api_key, **_):
        payload = self._json(body)
        idem = headers.get("Idempotency-Key") or headers.get("idempotency-key")
        pin = payload.get("pin")
        if pin not in (None, True, False):
            raise api.SandboxContractError("invalid_prefetch", "pin must be true or false")
        pin_cap = _pin_cap(headers) if pin else None
        owner = self._owner(headers, api_key) if getattr(self.provider, "takes_owner", False) else None
        request = PrefetchRequest(images=tuple(payload.get("images", ())), registry_auth=payload.get("registry_auth"))
        op = self.provider.prefetch(request, owner=owner)
        result = self.provider.get_operation(op)
        out = result["result"]
        pin_images = getattr(self.provider, "pin_images", None)
        if pin and pin_images is not None:
            # After the pull: the sizes are known only now. Over a cap the
            # images stay pulled and nothing is pinned (507). No echo when
            # the hotel has no pins file, so the broker shows not_supported.
            pinned = pin_images(request.images, owner if owner is not None else owner_id(None, None), pin_cap)
            if pinned is not None:
                out = {**(out or {}), "pinned": pinned}
        return Response.json(
            202,
            {"operation_id": op, "idempotent": idem is not None, "status": result["status"], "result": out},
        )

    # ------------------------------------------------------------------ AB#860 image list and pins
    def list_images(self, *, headers, api_key, **_):
        lister = getattr(self.provider, "list_images", None)
        if lister is None:
            return Response.error(501, "images_list_unavailable", "this runtime cannot list its images")
        images = lister(self._owner(headers, api_key))
        return Response.json(200, {"images": images, "count": len(images)})

    def unpin_image(self, *, headers, api_key, ref, **_):
        unpin = getattr(self.provider, "unpin_image", None)
        if unpin is None:
            return Response.error(501, "pins_unavailable", "this hotel has no image pins")
        unpin(self._owner(headers, api_key), ref)
        return Response.json(200, {"ref": ref, "pinned": False})

    def delete_image(self, *, headers, api_key, ref, **_):
        remover = getattr(self.provider, "delete_image", None)
        if remover is None:
            return Response.error(501, "image_delete_unavailable", "this runtime cannot delete images")
        return Response.json(200, remover(self._owner(headers, api_key), ref))

    # Largest build context, after base64 decoding.
    BUILD_CONTEXT_MAX_BYTES = 256 * 1024 * 1024

    def build_image(self, *, headers, body, api_key, **_):
        payload = self._json(body)
        build = getattr(self.provider, "build_image", None)
        if build is None:
            return Response.error(501, "build_not_supported", "this runtime cannot build images")
        dockerfile = payload.get("dockerfile")
        if not isinstance(dockerfile, str) or not dockerfile.strip():
            raise api.SandboxContractError("invalid_build", "dockerfile is required")
        context = None
        raw = payload.get("context_tar_b64")
        if raw:
            try:
                context = base64.b64decode(raw, validate=True)
            except (ValueError, TypeError) as exc:
                raise api.SandboxContractError("invalid_build_context", "context_tar_b64 is not base64") from exc
            if len(context) > self.BUILD_CONTEXT_MAX_BYTES:
                return Response.error(413, "build_context_too_large", "build context is larger than 256 MiB")
        owner = self._owner(headers, api_key) if getattr(self.provider, "takes_owner", False) else None
        return Response.json(200, build(dockerfile, context, owner=owner))

    def image_lookup(self, *, ref, **_):
        return Response.json(200, dict(self.provider.image_status(ref)))

    # ------------------------------------------------------------------ §3.8 / §3.13 aggregate
    def quota(self, **_):
        self._sweep_inline()  # §3.4: an expired sandbox stops counting against quota
        return Response.json(200, self.provider.quota())

    def usage(self, *, query, **_):
        return Response.json(
            200,
            self.provider.usage(
                group_by=(query.get("group_by") or [None])[0],
                labels=query.get("label", []),
            ),
        )

    def status(self, **_):
        return Response.json(200, self.provider.status().to_document())

    def affline_validate_rerun(self, *, headers, body, api_key, **_):
        """POST /v1/affline/validate-rerun — Bearer + optional trigger secret.

        Forces Affine full re-run by default and returns
        ``cathedral_affline_rerun_receipt_v1`` with decision + full_rerun detail.
        Never stamps Affline sandbox TEE.
        """

        project = None
        keys = getattr(self.provider, "_keys", None)
        if isinstance(keys, dict) and api_key in keys:
            project = getattr(keys[api_key], "project", None)
        result = handle_affline_validate_rerun(
            body=body,
            headers=headers,
            api_key_project=project if isinstance(project, str) else None,
        )
        return Response.json(result.http_status, result.receipt)

    def get_operation(self, *, id, **_):
        return Response.json(200, self.provider.get_operation(id))

    def openapi(self, **_):
        """§3.10/§3.11: serve the machine-readable REST contract (unauthenticated)."""
        base = getattr(self.provider, "_base_url", api.CATHEDRAL_API_URL)
        return Response.json(200, openapi_document(base_url=base))


def _int_param(query: Mapping[str, list[str]], name: str) -> int | None:
    """A whole-number query parameter, None when absent."""
    values = query.get(name)
    if not values or values[0] == "":
        return None
    raw = values[0]
    if not raw.isascii() or not raw.isdigit() or len(raw) > 18:
        raise api.SandboxContractError("invalid_request", f"query parameter '{name}' must be a whole number")
    return int(raw)


def _require_param(query: Mapping[str, list[str]], name: str) -> str:
    values = query.get(name)
    if not values:
        raise api.SandboxContractError("invalid_path", f"query parameter '{name}' is required")
    return values[0]


# ------------------------------------------------------------------ §3.10/§3.11 OpenAPI contract
_PATH_ITEMS: list[tuple[str, str, str, str]] = [
    ("/v1/sandboxes", "post", "Create a sandbox", "§3.1; honours Idempotency-Key; 202 then poll"),
    ("/v1/sandboxes", "get", "List sandboxes", "§3.4; filter by label and state"),
    ("/v1/sandboxes", "delete", "Bulk delete by label", "§3.4; unfiltered delete refused"),
    ("/v1/sandboxes/{id}", "get", "Get a sandbox", "§3.1"),
    ("/v1/sandboxes/{id}", "delete", "Delete a sandbox", "§3.1"),
    ("/v1/sandboxes/{id}", "patch", "Update a sandbox", "§3.1 (labels / auto-delete)"),
    ("/v1/sandboxes/{id}/wait", "post", "Wait for a state", "§3.1; blocks up to timeout"),
    ("/v1/sandboxes/{id}/exec", "post", "Run a command", "§3.2; server-enforced timeout, output cap"),
    ("/v1/sandboxes/{id}/heartbeat", "post", "Extend lifetime", "§3.1"),
    ("/v1/sandboxes/{id}/lifetime", "post", "Extend lifetime (alias)", "§3.1"),
    ("/v1/sandboxes/{id}/lifetime", "patch", "Extend lifetime (PATCH alias)", "§3.1"),
    ("/v1/sandboxes/{id}/processes", "post", "Start a background process", "§3.2"),
    ("/v1/sandboxes/{id}/processes/{pid}/logs", "get", "Background-process logs", "§3.2; ?offset= and ?limit= bytes, answers next_offset (AB#419)"),
    ("/v1/sandboxes/{id}/processes/{pid}", "delete", "Stop a background process", "§3.2"),
    ("/v1/sandboxes/{id}/processes/{pid}/attach", "post", "Attach to a process", "§3.2; not supported (501)"),
    ("/v1/sandboxes/{id}/files", "put", "Write a file", "§3.3"),
    ("/v1/sandboxes/{id}/files", "get", "Read a file", "§3.3; Range → 206"),
    ("/v1/sandboxes/{id}/entries", "get", "List directory entries", "AB#409; max 1000"),
    ("/v1/sandboxes/{id}/entries", "delete", "Delete one plain file or empty directory", "AB#409; no recursive delete"),
    ("/v1/sandboxes/{id}/directories", "put", "Create one directory", "AB#409; parent must exist"),
    ("/v1/sandboxes/{id}/tar", "put", "Write a tar archive", "§3.3"),
    ("/v1/sandboxes/{id}/tar", "get", "Read a tar archive", "§3.3"),
    ("/v1/sandboxes/{id}/stat", "get", "Stat a path", "§3.3"),
    ("/v1/sandboxes/{id}/snapshot", "post", "Snapshot a sandbox", "§3.5; TTL + fork"),
    ("/v1/sandboxes/{id}/network", "put", "Set network policy (live switch)", "§3.6"),
    ("/v1/sandboxes/{id}/network", "post", "Set network policy", "§3.6"),
    ("/v1/sandboxes/{id}/network", "patch", "Patch network policy", "§3.6"),
    ("/v1/sandboxes/{id}/expose", "post", "Expose a port", "§3.7"),
    ("/v1/sandboxes/{id}/ports/{port}/http", "post", "HTTP dial guest localhost port", "AB#605"),
    ("/v1/sandboxes/{id}/freeze", "post", "Freeze (pause) a sandbox", "Agent IDE; state → frozen"),
    ("/v1/sandboxes/{id}/thaw", "post", "Thaw a frozen sandbox", "Agent IDE; state → running"),
    ("/v1/sandboxes/{id}/access-tickets", "post", "Mint access ticket", "Agent IDE G4; single-use"),
    ("/v1/sandboxes/{id}/terminals", "post", "Create terminal", "Agent IDE G4"),
    ("/v1/sandboxes/{id}/terminals", "get", "List terminals", "Agent IDE G4"),
    ("/v1/sandboxes/{id}/terminals/{tid}", "delete", "Delete terminal", "Agent IDE G4"),
    ("/v1/sandboxes/{id}/terminals/{tid}/connect", "post", "Connect terminal with ticket", "Agent IDE G4"),
    ("/v1/sandboxes/{id}/terminals/{tid}/input", "post", "Write terminal input", "Agent IDE G4 REST PTY"),
    ("/v1/sandboxes/{id}/terminals/{tid}/output", "get", "Read terminal output", "Agent IDE G4 REST PTY"),
    ("/v1/sandboxes/{id}/terminals/{tid}/resize", "post", "Resize terminal", "AB#405; PTY mode resizes the room's tty"),
    ("/v1/sandboxes/{id}/terminals/{tid}/ws", "get", "Terminal WebSocket PTY", "Agent IDE G4; Upgrade + ticket"),
    ("/v1/sandboxes/{id}/ports/{port}/ws", "get", "Guest port WebSocket dial", "AB#605; Upgrade + X-Guest-Target"),
    ("/v1/sandboxes/{id}/publish", "post", "Publish template from sandbox", "Agent IDE G6"),
    ("/v1/sandboxes/{id}/desktop", "get", "Desktop availability", "Agent IDE G5; gated"),
    ("/v1/sandboxes/{id}/desktop/ws", "get", "Desktop RFB WebSocket", "Agent IDE G5; ticket + CATHEDRAL_AGENT_DESKTOP=1"),
    ("/v1/sandbox-templates", "get", "List sandbox templates", "Agent IDE G6"),
    ("/v1/sandbox-templates/{uid}", "get", "Get sandbox template", "Agent IDE G6"),
    ("/v1/sandboxes/{id}/logs", "get", "Container + exec logs", "§3.13; kept 24 h after delete; entrypoint log from ?entrypoint_cursor= (AB#419)"),
    ("/v1/snapshots", "get", "List snapshots", "§3.5"),
    ("/v1/snapshots/import", "post", "Import an offloaded sealed snapshot from Hippius", "AB#1187/AB#897"),
    ("/v1/snapshots/{id}", "delete", "Delete a snapshot", "§3.5"),
    ("/v1/snapshots/{id}/push", "post", "Push a snapshot image to a registry", "§3.5"),
    ("/v1/snapshots/{id}/offload", "post", "Seal and offload a snapshot to Hippius", "AB#1187"),
    ("/v1/snapshots/{id}/reseal", "post", "Re-seal a snapshot DEK to an attested target hotel", "AB#897"),
    ("/v1/images/prefetch", "post", "Prefetch an image", "§3.9"),
    ("/v1/images/build", "post", "Build an image from a Dockerfile and a context", "§3.9"),
    ("/v1/images", "get", "Images this caller holds on the hotel", "§3.9"),
    ("/v1/images/pins/{ref}", "delete", "Unpin an image", "§3.9"),
    ("/v1/images/{ref}", "get", "Image cache status", "§3.9"),
    ("/v1/images/{ref}", "delete", "Remove an image this caller holds, when no room or other guest needs it", "§3.9"),
    ("/v1/quota", "get", "Project quota + usage", "§3.8"),
    ("/v1/usage", "get", "Metered usage + cost", "§3.13/§3.16; grouped by label"),
    ("/v1/status", "get", "Service status", "§3.15"),
    (
        "/v1/affline/validate-rerun",
        "post",
        "Affline validate with forced full re-run",
        "Bearer + optional X-Cathedral-Affline-Trigger; returns cathedral_affline_rerun_receipt_v1",
    ),
    ("/v1/operations/{id}", "get", "Poll an async operation", "§3.1"),
]


def _path_item_parameters(path: str) -> list[dict[str, Any]]:
    params: list[dict[str, Any]] = []
    for name in ("id", "pid", "ref"):
        token = "{" + name + "}"
        if token in path:
            params.append(
                {
                    "name": name,
                    "in": "path",
                    "required": True,
                    "schema": {"type": "string"},
                }
            )
    return params


def openapi_document(*, base_url: str | None = None) -> dict[str, Any]:
    """Build an OpenAPI 3.0.3 document for the Cathedral sandbox REST surface (§3).

    Verifiers and Harbor consume a machine-readable contract in addition to the thin
    Python client; this is generated from the same verb set the dispatcher routes,
    so the published schema cannot silently drift from what ``dispatch`` accepts.
    """
    server_url = (base_url or api.CATHEDRAL_API_URL).rstrip("/")
    paths: dict[str, Any] = {}
    for path, verb, summary, description in _PATH_ITEMS:
        operation: dict[str, Any] = {
            "summary": summary,
            "description": description,
            "security": [{"bearerAuth": []}],
            "responses": {
                "200": {"description": "Success", "content": {JSON: {"schema": {"type": "object"}}}},
                "202": {"description": "Accepted (async create)", "content": {JSON: {"schema": {"type": "object"}}}},
                "400": {"description": "Contract violation", "content": {JSON: {"schema": _ERROR_SCHEMA}}},
                "401": {"description": "Missing or unknown API key", "content": {JSON: {"schema": _ERROR_SCHEMA}}},
                "403": {"description": "Revoked key or forbidden", "content": {JSON: {"schema": _ERROR_SCHEMA}}},
                "404": {"description": "Not found", "content": {JSON: {"schema": _ERROR_SCHEMA}}},
                "429": {"description": "Quota exhausted (Retry-After)", "content": {JSON: {"schema": _ERROR_SCHEMA}}},
            },
        }
        params = _path_item_parameters(path)
        if params:
            operation["parameters"] = params
        if verb in ("post", "put", "patch"):
            operation["requestBody"] = {
                "content": {JSON: {"schema": {"type": "object"}}},
            }
        if verb == "post" and path.endswith("/snapshot"):
            operation["parameters"] = params + [
                {"name": "Idempotency-Key", "in": "header", "required": False, "schema": {"type": "string"}}
            ]
        if path == "/v1/sandboxes" and verb == "post":
            operation["parameters"] = [
                {"name": "Idempotency-Key", "in": "header", "required": False, "schema": {"type": "string"}}
            ]
        paths.setdefault(path, {})[verb] = operation
    return {
        "openapi": "3.0.3",
        "info": {
            "title": "Cathedral Compute Sandbox API",
            "version": "1.0.0",
            "description": (
                "OpenAI-style HTTP sandbox control plane: sandboxes, exec, files, "
                "snapshots/forks, network, quota and metered usage. Daytona-compatible "
                "request surface, Cathedral-native response fields."
            ),
        },
        "servers": [{"url": server_url}],
        "security": [{"bearerAuth": []}],
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer", "description": "Project API key (§3.14)"}
            },
            "schemas": {"Error": _ERROR_SCHEMA},
        },
        "paths": paths,
    }


_ERROR_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "error": {
            "type": "object",
            "properties": {
                "code": {"type": "string"},
                "message": {"type": "string"},
            },
        }
    },
}


# ------------------------------------------------------------------ stdlib listener
class _Handler(BaseHTTPRequestHandler):
    app: SandboxApplication
    # Keepalive: a caller reuses one connection instead of paying a new TCP
    # connect per call. Safe only because _send and _ws_fail always set
    # Content-Length.
    protocol_version = "HTTP/1.1"
    # An idle kept-alive connection holds a thread; free it after a minute.
    # The websocket handlers set their own longer timeout.
    timeout = 60

    def _run(self, method: str) -> None:
        try:
            length = int(self.headers.get("Content-Length", 0) or 0)
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY_BYTES:
            # Refuse before reading: the body stays on the wire, so the
            # connection must close or those bytes would be parsed as the next
            # request.
            self.close_connection = True
            resp = Response.error(413, "request_too_large", f"the request body is over {MAX_BODY_BYTES} bytes")
            resp.headers["Connection"] = "close"
        elif self.headers.get("Transfer-Encoding"):
            # Only Content-Length bodies are read. A chunked body would be left
            # on the wire and parsed as the next request.
            self.close_connection = True
            resp = Response.error(400, "chunked_not_supported", "send a Content-Length body, not Transfer-Encoding")
            resp.headers["Connection"] = "close"
        else:
            body = self.rfile.read(length) if length else b""
            resp = self.app.dispatch(method, self.path, dict(self.headers), body)
        self._send(resp)

    def _send(self, resp: Response) -> None:
        self.send_response(resp.status)
        for k, v in resp.headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(resp.body)))
        self.end_headers()
        if resp.body:
            self.wfile.write(resp.body)

    def do_GET(self):
        if (self.headers.get("Upgrade") or "").lower() == "websocket":
            # The socket is not HTTP after this, whatever the handler did.
            self.close_connection = True
            self._handle_websocket()
            return
        self._run("GET")

    def do_POST(self):
        self._run("POST")

    def do_PUT(self):
        self._run("PUT")

    def do_DELETE(self):
        self._run("DELETE")

    def do_PATCH(self):
        self._run("PATCH")

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        if os.environ.get("CATHEDRAL_SANDBOX_ACCESS_LOG") == "1":
            sys.stderr.write("%s - %s\n" % (self.address_string(), format % args))

    def _ws_fail(self, status: int, code: str, message: str) -> None:
        body = json.dumps({"error": {"code": code, "message": message}}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle_websocket(self) -> None:
        from cathedral import agent_rfb
        from cathedral import agent_websocket as ws

        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query, keep_blank_values=True)
        ticket, ticket_err = ws.extract_access_ticket(self.headers, query)
        key = self.headers.get("Sec-WebSocket-Key")
        if not key:
            self._ws_fail(400, "invalid_websocket", "Sec-WebSocket-Key required")
            return
        if ticket_err == "ticket_query_forbidden":
            self._ws_fail(
                401,
                "ticket_query_forbidden",
                "pass ticket via X-Cathedral-Access-Ticket (query string disabled)",
            )
            return

        term_match = re.match(
            r"^/v1/sandboxes/(?P<id>[^/]+)/terminals/(?P<tid>[^/]+)/ws$", path
        )
        port_match = re.match(
            r"^/v1/sandboxes/(?P<id>[^/]+)/ports/(?P<port>[0-9]+)/ws$", path
        )
        desk_match = re.match(r"^/v1/sandboxes/(?P<id>[^/]+)/desktop/ws$", path)
        if term_match:
            self._ws_terminal(term_match.group("id"), term_match.group("tid"), ticket, key, ws)
            return
        if port_match:
            self._ws_guest_port(port_match.group("id"), port_match.group("port"), key)
            return
        if desk_match:
            self._ws_desktop(desk_match.group("id"), ticket, key, ws, agent_rfb)
            return
        self._ws_fail(404, "route_not_found", f"no websocket route for {path}")

    def _ws_guest_port(self, sandbox_id: str, port: str, key: str) -> None:
        """GET /v1/sandboxes/{id}/ports/{port}/ws — dial guest localhost WebSocket (AB#605)."""
        # Same Bearer gate as the REST routes, before any provider call (and so
        # before docker inspect / nsenter). The broker dials this route with the
        # hotel key as Bearer, so its path is unchanged.
        try:
            api_key = self.app._authenticate(dict(self.headers))  # noqa: SLF001
        except SandboxOpError as exc:
            self._ws_fail(exc.http_status, exc.code, str(exc))
            return
        try:
            port_num = int(port)
        except (TypeError, ValueError):
            self._ws_fail(400, "invalid_port", "port must be an integer")
            return
        # The cap is taken before any docker or nsenter call and given back on
        # every exit path, including a dial that raised and a client that vanished.
        limiter = self.app.port_sockets
        refused = limiter.acquire(sandbox_id)
        if refused:
            self._ws_fail(429, refused, "too many open port sockets for this room or hotel")
            return
        self._ws_101_sent = False
        released = []

        def release() -> None:
            # Exactly once, and BEFORE any error answer is written: a client that
            # retries the moment it sees the refusal must not meet a stale count.
            if not released:
                released.append(True)
                limiter.release(sandbox_id)

        try:
            self._ws_guest_port_serve(sandbox_id, port_num, key, api_key, release)
        except Exception:  # noqa: BLE001
            # Typed and bounded: never the exception text, a guest answer or a
            # traceback (the default handler would print one to stderr).
            release()
            if not self._ws_101_sent:
                try:
                    self._ws_fail(502, "port_unreachable", "the hotel could not open the port socket")
                except OSError:
                    pass
        finally:
            release()

    def _ws_guest_port_serve(
        self, sandbox_id: str, port_num: int, key: str, api_key: str | None, release: Callable[[], None]
    ) -> None:
        from cathedral.guest_port_ws import pump_ws

        target = self.headers.get("X-Guest-Target") or self.headers.get("x-guest-target") or "/"
        if "?" in target:
            path, _, query = target.partition("?")
        else:
            path, query = target, ""
        try:
            dial = self.app.provider.guest_port_ws(
                sandbox_id,
                port_num,
                path=path or "/",
                query=query,
                headers=dict(self.headers),
                sec_websocket_key=key,
            )
        except SandboxOpError as exc:
            release()
            self._ws_fail(exc.http_status, exc.code, str(exc))
            return
        from cathedral import agent_websocket as ws

        # The 101 is built from the guest's own answer. The guest picks ONE
        # subprotocol from the client's offer; extensions are never negotiated.
        answer = {str(k).lower(): v for k, v in (getattr(dial, "headers", None) or {}).items()}
        proto = (answer.get("sec-websocket-protocol") or "").strip()
        offered = [
            p.strip()
            for p in (self.headers.get("Sec-WebSocket-Protocol") or "").split(",")
            if p.strip()
        ]
        bad = None
        if answer.get("sec-websocket-extensions"):
            bad = "the guest answered with a WebSocket extension that was not offered"
        elif proto and proto not in offered:
            bad = "the guest chose a subprotocol the client did not offer"
        elif re.search(r"[\r\n]", proto):
            bad = "the guest answered with a malformed subprotocol"
        if bad:
            try:
                dial.sock.close()
            except OSError:
                pass
            release()
            self._ws_fail(502, "port_ws_bad_handshake", bad)
            return
        accept = ws.accept_key(key)
        lines = [
            "HTTP/1.1 101 Switching Protocols",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Accept: {accept}",
        ]
        if proto:
            lines.append(f"Sec-WebSocket-Protocol: {proto}")
        lines.extend(["", ""])
        self._ws_101_sent = True  # from here the socket is not HTTP: no error body can be sent
        try:
            self.wfile.write("\r\n".join(lines).encode("ascii"))
            self.wfile.flush()
            # Raw bytes after the 101: read from the TCP socket, not rfile (the
            # buffered request reader stops at the handshake headers).
            pump_ws(
                self.connection,
                self.connection,
                dial,
                max_session_seconds=self.app.port_ws_max_session_seconds,
                recheck_seconds=self.app.port_ws_recheck_seconds,
                still_valid=lambda: self._port_socket_still_valid(sandbox_id, api_key),
            )
        finally:
            # A dial that never reached the pump (101 write failed) must not leak.
            try:
                dial.sock.close()
            except OSError:
                pass

    def _port_socket_still_valid(self, sandbox_id: str, api_key: str | None) -> bool:
        """The checks the HTTP port route makes per request, asked again for a live socket.

        The key must still authorize (not revoked) and the room must still run
        (not deleted, stopped, frozen or expired). Runs on the handler thread,
        the same one that authorized.
        """
        provider = self.app.provider
        try:
            if api_key is not None:
                provider.authorize(api_key)
            serves = getattr(provider, "room_serves_port_ws", None)
            return bool(serves(sandbox_id)) if serves is not None else True
        except SandboxOpError:
            return False

    def _ws_terminal(self, sandbox_id: str, terminal_id: str, ticket: str | None, key: str, ws) -> None:
        if not ticket:
            self._ws_fail(
                401,
                "access_ticket_invalid",
                "X-Cathedral-Access-Ticket header (or cathedral.ticket.* subprotocol) required",
            )
            return
        try:
            # Consume ticket + mark connected (same gate as REST connect).
            connected = self.app.provider.connect_terminal(sandbox_id, terminal_id, ticket=ticket)
        except SandboxOpError as exc:
            self._ws_fail(exc.http_status, exc.code, str(exc))
            return
        protocol = f"cathedral.ticket.{ticket}"
        self.wfile.write(ws.handshake_response(key, protocol=protocol))
        self.wfile.flush()
        if connected.get("mode") == "pty":
            self._ws_pty_pump(sandbox_id, terminal_id, ws)
            return
        # Push any buffered output (connect banner).
        try:
            out = self.app.provider.terminal_read(sandbox_id, terminal_id)
            if out.get("data"):
                self.wfile.write(ws.encode_frame(out["data"].encode("utf-8"), opcode=ws.OP_TEXT))
                self.wfile.flush()
        except SandboxOpError:
            pass
        buf = bytearray()
        self.connection.settimeout(120.0)
        try:
            while True:
                chunk = self.connection.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
                frames, buf = ws.decode_frames(buf)
                stop = False
                for opcode, payload in frames:
                    if opcode == ws.OP_CLOSE:
                        self.wfile.write(ws.encode_frame(b"", opcode=ws.OP_CLOSE))
                        stop = True
                        break
                    if opcode == ws.OP_PING:
                        self.wfile.write(ws.encode_frame(payload, opcode=ws.OP_PONG))
                        self.wfile.flush()
                        continue
                    if opcode in (ws.OP_TEXT, ws.OP_BINARY):
                        text = payload.decode("utf-8", errors="replace")
                        if text and not text.endswith("\n"):
                            text += "\n"
                        try:
                            self.app.provider.terminal_write(sandbox_id, terminal_id, text)
                            out = self.app.provider.terminal_read(sandbox_id, terminal_id)
                        except SandboxOpError as exc:
                            # The sandbox ended (TTL, delete) while the socket
                            # was open: say so with a close frame, not a
                            # dropped socket and a traceback.
                            import struct

                            reason = struct.pack("!H", 1000) + exc.code.encode("ascii", "replace")[:120]
                            self.wfile.write(ws.encode_frame(reason, opcode=ws.OP_CLOSE))
                            self.wfile.flush()
                            stop = True
                            break
                        data = (out.get("data") or "").encode("utf-8")
                        if data:
                            self.wfile.write(ws.encode_frame(data, opcode=ws.OP_TEXT))
                            self.wfile.flush()
                if stop:
                    break
        except (TimeoutError, BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _ws_pty_pump(self, sandbox_id: str, terminal_id: str, ws) -> None:
        """Full duplex bytes between a WebSocket and a PTY terminal (AB#405).

        Server to client: binary frames of raw terminal output as it arrives,
        then a close frame naming why the session ended. Client to server:
        binary frames are raw input; text frames are JSON control,
        {"type":"resize","cols":N,"rows":N} or {"type":"input","data":"..."}.
        """
        import struct
        import threading

        send_lock = threading.Lock()
        stop = threading.Event()
        closed = {"sent": False}

        def send(payload: bytes, opcode: int) -> bool:
            with send_lock:
                if closed["sent"]:
                    return False
                try:
                    self.wfile.write(ws.encode_frame(payload, opcode=opcode))
                    self.wfile.flush()
                except OSError:
                    closed["sent"] = True
                    stop.set()
                    return False
                if opcode == ws.OP_CLOSE:
                    closed["sent"] = True
                return True

        def close(code: int, reason: str) -> None:
            send(struct.pack("!H", code) + reason.encode("ascii", "replace")[:120], ws.OP_CLOSE)
            stop.set()

        def pump_output() -> None:
            while not stop.is_set():
                try:
                    out = self.app.provider.terminal_read_wait(sandbox_id, terminal_id, 0.5)
                except SandboxOpError as exc:
                    close(1000, exc.code)
                    break
                data = base64.b64decode(out.get("data_b64") or "") if "data_b64" in out else (out.get("data") or "").encode()
                if data and not send(data, ws.OP_BINARY):
                    break
                if out.get("exited"):
                    close(1000, "terminal_exited")
                    break
            # Wake the receive loop so the handler returns.
            try:
                self.connection.shutdown(socket.SHUT_RD)
            except OSError:
                pass

        # recv only runs after selector says ready; this bounds a send to a
        # client that stopped reading.
        self.connection.settimeout(120.0)
        sender = threading.Thread(target=pump_output, name="cathedral-pty-ws", daemon=True)
        sender.start()
        buf = bytearray()
        last_heard = time.monotonic()
        pending = getattr(self.connection, "pending", None)
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(self.connection, selectors.EVENT_READ)
                while not stop.is_set():
                    # Blocking socket, selector for idle: a socket timeout would also
                    # cut the sender's writes off mid-frame.
                    if not (pending and pending() > 0) and not sel.select(1.0):
                        if time.monotonic() - last_heard > PTY_WS_IDLE_SECONDS:
                            close(1000, "idle")
                        continue
                    chunk = self.connection.recv(65536)
                    if not chunk:
                        break
                    last_heard = time.monotonic()
                    buf.extend(chunk)
                    frames, buf = ws.decode_frames(buf)
                    if len(buf) > PTY_WS_MAX_FRAME:
                        # What is left is one unfinished frame larger than any
                        # single input write may be.
                        close(1009, "terminal_input_too_large")
                        break
                    for opcode, payload in frames:
                        if opcode == ws.OP_CLOSE:
                            close(1000, "client_close")
                            break
                        if opcode == ws.OP_PING:
                            send(payload, ws.OP_PONG)
                            continue
                        if opcode == ws.OP_PONG:
                            continue
                        data: bytes | None = None
                        if opcode == ws.OP_BINARY:
                            data = payload
                        elif opcode == ws.OP_TEXT:
                            try:
                                msg = json.loads(payload.decode("utf-8"))
                            except (UnicodeDecodeError, json.JSONDecodeError):
                                msg = None
                            if not isinstance(msg, dict):
                                close(1003, "invalid_control_frame")
                                break
                            kind = msg.get("type")
                            try:
                                if kind == "resize":
                                    self.app.provider.terminal_resize(sandbox_id, terminal_id, msg.get("cols"), msg.get("rows"))
                                elif kind == "input" and isinstance(msg.get("data"), str):
                                    data = msg["data"].encode("utf-8")
                                else:
                                    close(1003, "invalid_control_frame")
                                    break
                            except SandboxOpError as exc:
                                if exc.http_status == 400:
                                    continue  # a bad size is the client's mistake, not the session's end
                                close(1000, exc.code)
                                break
                        else:
                            # Fragmented messages are not part of this protocol.
                            close(1003, "unsupported_frame")
                            break
                        if data:
                            try:
                                self.app.provider.terminal_write(sandbox_id, terminal_id, data)
                            except SandboxOpError as exc:
                                close(1000, exc.code)
                                break
        except OSError:
            pass
        finally:
            stop.set()
            sender.join(timeout=2.0)

    def _ws_desktop(self, sandbox_id: str, ticket: str | None, key: str, ws, agent_rfb) -> None:
        import os as _os

        if _os.environ.get("CATHEDRAL_AGENT_DESKTOP", "0") != "1":
            self._ws_fail(404, "desktop_unavailable", "set CATHEDRAL_AGENT_DESKTOP=1 to enable desktop")
            return
        if not ticket:
            self._ws_fail(
                401,
                "access_ticket_invalid",
                "X-Cathedral-Access-Ticket header (or cathedral.ticket.* subprotocol) required",
            )
            return
        try:
            self.app.provider.consume_access_ticket(sandbox_id, ticket)
        except SandboxOpError as exc:
            self._ws_fail(exc.http_status, exc.code, str(exc))
            return
        protocol = f"cathedral.ticket.{ticket}"
        self.wfile.write(ws.handshake_response(key, protocol=protocol))
        self.wfile.flush()

        def send_rfb(data: bytes) -> None:
            self.wfile.write(ws.encode_frame(data, opcode=ws.OP_BINARY))
            self.wfile.flush()

        # RFB version exchange over WS binary frames, then VNC Auth with the ticket.
        send_rfb(agent_rfb.RFB_VERSION)
        buf = bytearray()
        self.connection.settimeout(120.0)
        stage = "version"
        challenge = b""
        rfb_buf = bytearray()
        try:
            while True:
                chunk = self.connection.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
                frames, buf = ws.decode_frames(buf)
                stop = False
                for opcode, payload in frames:
                    if opcode == ws.OP_CLOSE:
                        self.wfile.write(ws.encode_frame(b"", opcode=ws.OP_CLOSE))
                        stop = True
                        break
                    if opcode == ws.OP_PING:
                        self.wfile.write(ws.encode_frame(payload, opcode=ws.OP_PONG))
                        self.wfile.flush()
                        continue
                    if opcode not in (ws.OP_BINARY, ws.OP_TEXT):
                        continue
                    if stage == "version":
                        if b"RFB " in payload or payload.startswith(b"RFB"):
                            send_rfb(agent_rfb.security_offer_vnc())
                            stage = "security_type"
                        continue
                    if stage == "security_type":
                        # Client selects one byte security type.
                        if not payload:
                            continue
                        chosen = payload[0]
                        if chosen != agent_rfb.SECURITY_TYPE_VNC:
                            send_rfb(agent_rfb.security_result_fail())
                            stop = True
                            break
                        challenge = agent_rfb.new_vnc_challenge()
                        send_rfb(challenge)
                        stage = "vnc_response"
                        continue
                    if stage == "vnc_response":
                        if len(payload) < 16:
                            continue
                        if not agent_rfb.verify_vnc_response(challenge, payload[:16], ticket):
                            send_rfb(agent_rfb.security_result_fail())
                            stop = True
                            break
                        send_rfb(agent_rfb.security_result_ok())
                        send_rfb(agent_rfb.server_init())
                        stage = "session"
                        continue
                    rfb_buf.extend(payload)
                    agent_rfb.handle_client_messages(rfb_buf, send_rfb)
                if stop:
                    break
        except (TimeoutError, BrokenPipeError, ConnectionResetError, OSError):
            pass


class _Server(ThreadingHTTPServer):
    # The stdlib listen backlog is 5 on Python 3.11 to 3.14, so a burst of new
    # connections overflows it: the kernel drops the connection attempt and the
    # caller retries 1 s later.
    # room_receipts.py's front sets the same value for the same reason.
    request_queue_size = 1024
    # A worker with no connection for this long ends, so the pool shrinks after a burst.
    worker_idle_seconds = 300.0

    def __init__(self, *args, **kwargs) -> None:
        # Kept worker threads instead of one new thread per connection (AB#877).
        # The receipts front opens a new connection for every exec, so at 1,000
        # concurrent execs the accept thread started 1,000 threads, each start a
        # wait for the GIL. Workers are added only when none is idle, so a burst
        # never waits for a free worker.
        self._idle_workers = 0
        self._workers = 0
        self._pool_lock = threading.Lock()
        self._pool_queue: queue.SimpleQueue = queue.SimpleQueue()
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address) -> None:
        with self._pool_lock:
            spawn = self._idle_workers == 0
            if not spawn:
                self._idle_workers -= 1  # this connection is that worker's
            else:
                self._workers += 1
        if spawn:
            try:
                threading.Thread(target=self._pool_worker, name="cathedral-sandbox-conn", daemon=True).start()
            except BaseException:
                # No thread and nothing queued: the caller closes the connection (handle_error).
                with self._pool_lock:
                    self._workers -= 1
                raise
        self._pool_queue.put((request, client_address))

    def _pool_worker(self) -> None:
        while True:
            try:
                request, client_address = self._pool_queue.get(timeout=self.worker_idle_seconds)
            except queue.Empty:
                with self._pool_lock:
                    # Leave only while a spare idle worker exists: a reserved
                    # connection may be on its way into the queue.
                    if self._idle_workers > 0:
                        self._idle_workers -= 1
                        self._workers -= 1
                        return
                continue
            if request is None:  # server_close
                return
            self.process_request_thread(request, client_address)
            with self._pool_lock:
                self._idle_workers += 1

    def server_close(self) -> None:
        super().server_close()
        # End every worker once it is done with its connection. Like the
        # stdlib's daemon request threads (ThreadingHTTPServer.daemon_threads,
        # which _Threads never joins), requests in flight are not waited for.
        with self._pool_lock:
            workers, self._workers, self._idle_workers = self._workers, 0, 0
        for _ in range(workers):
            self._pool_queue.put((None, None))


def serve(app: SandboxApplication, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    """Bind the application to a real HTTP listener (used by integration checks)."""
    handler = type("_BoundHandler", (_Handler,), {"app": app})
    httpd = _Server((host, port), handler)
    return httpd


def run(app: SandboxApplication, host: str = "127.0.0.1", port: int = 0) -> tuple[ThreadingHTTPServer, tuple[str, int]]:
    """Start the listener and return ``(httpd, bound_address)``.

    The caller drives ``serve_forever`` and ``shutdown``/``server_close``; binding on
    port 0 lets the OS pick a free port, so ``bound_address`` reports the real one.
    """
    httpd = serve(app, host=host, port=port)
    return httpd, httpd.server_address


__all__ = [
    "REAPER_INTERVAL_DEFAULT_SECONDS",
    "Response",
    "SandboxApplication",
    "openapi_document",
    "reaper_interval_from_env",
    "run",
    "serve",
]
