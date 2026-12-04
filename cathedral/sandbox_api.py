"""Cathedral compute sandbox API request contracts.

This module turns the customer-facing sandbox API shape (cathedral-audit's
requirements document ``requirements.txt`` §§3.1-3.12) into typed, validated,
provider-neutral records the Cathedral control plane can admit and dispatch.

It is deliberately separate from :mod:`cathedral.workload`.  ``workload.py``
holds the hardened confidential-compute admission boundary whose
:class:`~cathedral.workload.ImageReference` *requires* an immutable digest and
rejects mutable tags, credentials and IP-literal registries.  The sandbox
create payload uses a mutable ``image: "…:latest"`` field, so the mutable-ref
grammar lives here and is resolved to a digest before it ever reaches that
boundary.  Nothing here provisions capacity or runs a container; the hosted
``cathedral.computer`` runtime does.  These are the contracts and the
quota/TTL/fork/idempotency decision functions those calls validate against.

Cathedral configuration is read from the same environment variables the
operator tooling and the audit facade already use (``CATHEDRAL_API_URL``,
``CATHEDRAL_KEY_QUOTAS``), so a single ``source env.sh`` configures both paths.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from types import MappingProxyType
from typing import Any, Mapping, Sequence

# ---------------------------------------------------------------- cathedral variables
CATHEDRAL_API_URL = os.environ.get("CATHEDRAL_API_URL", "https://cathedral.computer").rstrip("/")
CATHEDRAL_REGISTRY = os.environ.get("CATHEDRAL_REGISTRY", "registry.cathedral.computer")
# The API base the sandbox surface is served under, mirroring the audit facade.
SANDBOX_API_BASE = f"{CATHEDRAL_API_URL}/v1"


def _configured_key_quotas() -> Mapping[str, int]:
    """Per-key ``max_running`` sub-quotas from ``CATHEDRAL_KEY_QUOTAS`` / ``FACADE_KEY_QUOTAS``.

    Format is ``key:limit,key:limit``.  Read live so a caller can re-import or
    call :func:`key_quota_for` after mutating the environment.
    """
    raw = os.environ.get("CATHEDRAL_KEY_QUOTAS") or os.environ.get("FACADE_KEY_QUOTAS", "")
    quotas: dict[str, int] = {}
    for pair in filter(None, (part.strip() for part in raw.split(","))):
        if ":" in pair:
            key, _, value = pair.partition(":")
            try:
                quotas[key.strip()] = int(value.strip())
            except ValueError:
                continue
    return quotas


def key_quota_for(api_key: str, default: int | None = None) -> int | None:
    """The ``max_running`` cap configured for one API key, or ``default``."""
    return _configured_key_quotas().get(api_key, default)


# ---------------------------------------------------------------- §3.6 resource classes
VCPU_MIN, VCPU_MAX = 1, 16
MEMORY_GIB_MIN, MEMORY_GIB_MAX = 1, 64
# A room's disk is a ceiling on thin scratch, not a reservation (broker/disk.go admits by real use).
# 200: the largest sealed sandbox disk sold at create (Toby, 4 Dec 2026: 20, 50, 100, 150 and 200, beside 10).
DISK_GIB_MIN, DISK_GIB_MAX = 5, 200

# §3.4 lifecycle: default 1 h, max ≥ 48 h; auto-GC within 5 min of expiry.
TTL_DEFAULT_SECONDS = 3600
TTL_MAX_SECONDS = 48 * 3600
GC_GRACE_SECONDS = 300

# §3.5 fork: N ≤ 16 copy-on-write siblings, each running ≤ 15 s after the call.
FORK_MAX_COUNT = 16
FORK_SLO_SECONDS = 15

# §3.5 snapshots: retention is set by us (a TTL), and the service guarantees a
# snapshot store of at least 1,000 per project (Daytona caps at 30).
SNAPSHOT_TTL_DEFAULT_SECONDS = 7 * 24 * 3600
SNAPSHOT_TTL_MAX_SECONDS = 30 * 24 * 3600
MIN_SNAPSHOTS = 1000

# §3.8 project minimums (sustained / 2 h burst).
MIN_RUNNING_SANDBOXES = 500
MIN_VCPU = 1_000
MIN_MEMORY_GIB = 3_000
BURST_RUNNING_SANDBOXES = 1_000
BURST_VCPU = 2_000
BURST_MEMORY_GIB = 6_000
MIN_CREATES_PER_MINUTE = 100

# §3.12 idempotency-key grammar (Harbor's own pattern: 8-128 of A-Za-z0-9._:-).
_IDEMPOTENCY_KEY_RE = re.compile(r"[A-Za-z0-9._:-]{8,128}")
# Ranges a room may not allowlist: the host firewall drops them anyway, and an
# allowlist that names them would open the host, metadata or private networks
# if that rule were ever missing.
_NON_PUBLIC_V4 = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
))
_LABEL_KEY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,62}")
_LABEL_VALUE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,63}")
# A docker reference path: optional registry, repository, and a :tag or @digest suffix.
# Each part starts with a letter or digit: the ref is a docker CLI argument, and a
# leading dash would read as a flag.
_IMAGE_REF_RE = re.compile(
    r"^(?:(?P<registry>[a-z0-9][a-z0-9._-]*(?::[0-9]+)?)/)?(?P<repository>[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*?)"
    r"(?::(?P<tag>[A-Za-z0-9][A-Za-z0-9_.-]{0,127})|@(?P<digest>sha256:[0-9a-f]{64}))$"
)
# Agent IDE published templates (G6): sbt-<slug>-<hex>
_TEMPLATE_UID_RE = re.compile(r"^sbt-[a-z0-9][a-z0-9-]{0,48}$")


class SandboxContractError(ValueError):
    """A request violated the Cathedral sandbox contract, with a stable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _require(condition: bool, code: str, message: str) -> None:
    if not condition:
        raise SandboxContractError(code, message)


# ---------------------------------------------------------------- §3.1 sources
@dataclass(frozen=True)
class ImageSource:
    """An OCI image reference.  Accepts a mutable ``:tag`` or a pinned
    ``@sha256`` digest, optionally with private-registry credentials.

    The resolved digest (when only a tag is given) is filled in later by the
    registry mirror; admission records the request, not the pull.
    """

    image: str
    registry_auth: Mapping[str, str] | None = None
    resolved_digest: str | None = None

    def __post_init__(self) -> None:
        if _TEMPLATE_UID_RE.fullmatch(self.image):
            # Agent IDE template UID — resolved by the provider to a concrete image.
            return
        match = _IMAGE_REF_RE.match(self.image)
        _require(match is not None, "invalid_image_reference", f"image reference is invalid: {self.image!r}")
        assert match is not None
        if match.group("registry") is not None:
            _require("://" not in self.image, "invalid_image_reference", "image reference must not carry a scheme")
        _require(
            self.resolved_digest is None or re.fullmatch(r"sha256:[0-9a-f]{64}", self.resolved_digest) is not None,
            "invalid_digest",
            "resolved_digest must be a canonical sha256 digest",
        )
        if self.registry_auth is not None:
            _require(
                isinstance(self.registry_auth, Mapping)
                and set(self.registry_auth) == {"username", "password"}
                and all(isinstance(v, str) and v for v in self.registry_auth.values()),
                "invalid_registry_auth",
                "registry_auth needs non-empty username and password",
            )

    @property
    def tag(self) -> str | None:
        match = _IMAGE_REF_RE.match(self.image)
        return match.group("tag") if match and match.group("tag") else None

    @property
    def digest(self) -> str | None:
        match = _IMAGE_REF_RE.match(self.image)
        return match.group("digest") if match and match.group("digest") else self.resolved_digest

    def to_document(self) -> Mapping[str, object]:
        return MappingProxyType(
            {
                "image": self.image,
                **({"resolved_digest": self.resolved_digest} if self.resolved_digest else {}),
                **({"registry_auth": True} if self.registry_auth else {}),
            }
        )


@dataclass(frozen=True)
class BuildSpec:
    """Create from a Dockerfile plus build context, cached by content hash (§3.1b)."""

    dockerfile: str
    context_tar_url: str | None = None
    context_multipart: bool = False

    def __post_init__(self) -> None:
        _require(bool(self.dockerfile.strip()), "invalid_build", "dockerfile must not be empty")
        _require(
            (self.context_tar_url is not None) or self.context_multipart,
            "invalid_build",
            "a build needs context_tar_url or a multipart context",
        )

    @property
    def content_hash(self) -> str:
        """Stable build key: identical dockerfile+context is a cache no-op (§3.9)."""
        digest = hashlib.sha256()
        digest.update(self.dockerfile.encode("utf-8"))
        digest.update(b"\0")
        digest.update((self.context_tar_url or "multipart").encode("utf-8"))
        return "sha256:" + digest.hexdigest()

    def to_document(self) -> Mapping[str, object]:
        return MappingProxyType({"content_hash": self.content_hash, "dockerfile_bytes": len(self.dockerfile)})


# ---------------------------------------------------------------- §3.6 / §3.7 fields
@dataclass(frozen=True)
class Resources:
    """Numeric per-sandbox resources; Cathedral bills the request, not a fixed class."""

    vcpu: int = 1
    memory_gib: int = 4
    disk_gib: int = 10
    gpu: int | None = None

    def __post_init__(self) -> None:
        for name, value, lo, hi in (
            ("vcpu", self.vcpu, VCPU_MIN, VCPU_MAX),
            ("memory_gib", self.memory_gib, MEMORY_GIB_MIN, MEMORY_GIB_MAX),
            ("disk_gib", self.disk_gib, DISK_GIB_MIN, DISK_GIB_MAX),
        ):
            _require(
                isinstance(value, int) and not isinstance(value, bool) and lo <= value <= hi,
                "invalid_resources",
                f"{name} must be an integer between {lo} and {hi}",
            )
        if self.gpu is not None:
            _require(
                isinstance(self.gpu, int) and not isinstance(self.gpu, bool) and self.gpu >= 0,
                "invalid_resources",
                "gpu must be a non-negative integer",
            )


# Network modes. "internet", "deny_all" and "allowlist" are the room network
# policy. "public" is the old name of "internet". "none" starts a guest with no
# network interface at all; such a guest cannot switch policy later.
NETWORK_MODES = frozenset({"public", "none", "allowlist", "internet", "deny_all"})
NETWORK_MODE_ALIASES = MappingProxyType({"public": "internet"})
NETWORK_ALLOW_MAX = 256
_HOST_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def canonical_network_mode(mode: str) -> str:
    """The policy name of *mode*: "public" is "internet"; other names stay."""
    return NETWORK_MODE_ALIASES.get(mode, mode)


def normalize_allow_entry(entry: object) -> str:
    """Validate one allowlist entry and return its canonical form.

    Accepted: a hostname ("pypi.org"), optional ``:80`` / ``:443`` on a hostname
    or wildcard (kept in the policy so the egress proxy opens only that port;
    a bare hostname means both TCP 80 and 443), a leading wildcard
    ("*.pythonhosted.org"), an IPv4 address and an IPv4 CIDR. Hostnames are
    lower case with no trailing dot. A CIDR is written in network form
    (10.1.2.3/8 is 10.0.0.0/8). IPv6, URLs, paths, and hostname ports other
    than 80/443 are refused. Bare IPv4/CIDR allow every port on that address
    (nftables); use hostnames when you need name-bound 80/443 only.
    """
    _require(isinstance(entry, str) and 1 <= len(entry) <= 255, "invalid_network_allowlist",
             "allowlist entries must be non-empty strings of at most 255 characters")
    value = entry.strip().lower().rstrip(".")
    bad = f"allowlist entry {entry!r} is not a hostname, hostname:80|:443, *.wildcard, IPv4 address or IPv4 CIDR"
    _require(bool(value), "invalid_network_allowlist", bad)
    # Optional host:port — only 80/443 for named hosts (egress proxy).
    port: int | None = None
    if value.count(":") == 1 and not value.startswith("[") and "/" not in value:
        host_part, port_part = value.rsplit(":", 1)
        if port_part.isdigit():
            port = int(port_part)
            _require(1 <= port <= 65535, "invalid_network_allowlist", bad)
            try:
                ipaddress.ip_address(host_part)
            except ValueError:
                if port not in (80, 443):
                    raise SandboxContractError(
                        "invalid_network_allowlist",
                        f"allowlist entry {entry!r}: named hosts only allow TCP 80 and 443 "
                        "(omit the port, or use :80/:443)",
                    ) from None
                value = host_part
            else:
                raise SandboxContractError(
                    "invalid_network_allowlist",
                    f"allowlist entry {entry!r}: use a bare IPv4/CIDR (all ports) or a hostname:80|:443",
                ) from None
    if "/" in value:
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise SandboxContractError("invalid_network_allowlist", bad) from None
        _require(net.version == 4, "invalid_network_allowlist", f"allowlist entry {entry!r}: IPv6 is not supported")
        _require(not any(net.overlaps(n) for n in _NON_PUBLIC_V4), "invalid_network_allowlist",
                 f"allowlist entry {entry!r}: private, host or reserved ranges cannot be allowlisted")
        return str(net)
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        addr = None
    if addr is not None:
        _require(addr.version == 4, "invalid_network_allowlist", f"allowlist entry {entry!r}: IPv6 is not supported")
        _require(not any(addr in n for n in _NON_PUBLIC_V4), "invalid_network_allowlist",
                 f"allowlist entry {entry!r}: private, host or reserved addresses cannot be allowlisted")
        return str(addr)
    _require(":" not in value and "[" not in value, "invalid_network_allowlist", bad)
    name = value[2:] if value.startswith("*.") else value
    labels = name.split(".")
    _require(len(name) <= 253 and len(labels) >= 2 and all(_HOST_LABEL_RE.match(lb) for lb in labels),
             "invalid_network_allowlist", bad)
    _require(not labels[-1].isdigit(), "invalid_network_allowlist", bad)
    if port is None:
        return value
    return f"{value}:{port}"


def _merge_allow_ports(entries: Sequence[str]) -> list[str]:
    """Collapse host / host:port rows: bare host means both 80 and 443; listing
    both ports (or bare plus a port) collapses to the bare hostname."""
    hosts: dict[str, set[int]] = {}
    wilds: dict[str, set[int]] = {}
    others: list[str] = []
    for raw in entries:
        e = normalize_allow_entry(raw)
        port: int | None = None
        value = e
        if e.count(":") == 1 and not e.startswith("[") and "/" not in e:
            host_part, port_part = e.rsplit(":", 1)
            if port_part.isdigit():
                value, port = host_part, int(port_part)
        try:
            ipaddress.ip_network(value, strict=False) if "/" in value else ipaddress.ip_address(value)
        except ValueError:
            pass
        else:
            others.append(e)
            continue
        bucket = wilds if value.startswith("*.") else hosts
        key = value[2:] if value.startswith("*.") else value
        ports = bucket.setdefault(key, set())
        if port is None:
            ports.update((80, 443))
        else:
            ports.add(port)
    out: list[str] = list(others)
    for name, ports in hosts.items():
        if ports >= {80, 443}:
            out.append(name)
        else:
            out.extend(f"{name}:{p}" for p in sorted(ports))
    for name, ports in wilds.items():
        if ports >= {80, 443}:
            out.append("*." + name)
        else:
            out.extend(f"*.{name}:{p}" for p in sorted(ports))
    return sorted(set(out))


# Credential references (#304): the hotel egress proxy adds a header with a
# secret value to plain HTTP requests from the room to one allowed host. The
# room never holds the value. The policy carries names only.
CREDENTIALS_MAX = 16
SECRET_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
_FORBIDDEN_CREDENTIAL_HEADERS = frozenset({
    "host", "connection", "content-length", "transfer-encoding", "upgrade", "te", "trailer", "keep-alive", "expect",
})


def validate_secret_name(name: object) -> str:
    _require(isinstance(name, str) and SECRET_NAME_RE.fullmatch(name) is not None, "invalid_secret_name",
             "secret name must be 1 to 64 characters: A-Z, 0-9 and '_', starting with a letter")
    return name  # type: ignore[return-value]


def normalize_credentials(mode: str, allow: Sequence[str], credentials: object) -> list[dict[str, str]]:
    """Validate credential references and return them sorted by host.

    Each entry is {"host", "header", "secret"}. Only in mode allowlist. The
    host is an exact hostname that the allowlist allows. One entry per host.
    """
    if not credentials:
        return []
    _require(isinstance(credentials, (list, tuple)), "invalid_credentials", "credentials must be a list")
    _require(canonical_network_mode(mode) == "allowlist", "invalid_credentials", "credentials need mode allowlist")
    _require(len(credentials) <= CREDENTIALS_MAX, "invalid_credentials",  # type: ignore[arg-type]
             f"at most {CREDENTIALS_MAX} credentials")
    allowed = {normalize_allow_entry(e).split(":", 1)[0] for e in allow}
    out: dict[str, dict[str, str]] = {}
    for entry in credentials:  # type: ignore[union-attr]
        _require(isinstance(entry, Mapping) and set(entry) == {"host", "header", "secret"}, "invalid_credentials",
                 "each credential is {\"host\", \"header\", \"secret\"}")
        host = normalize_allow_entry(entry["host"])
        _require(not host.startswith("*.") and "/" not in host and ":" not in host and not host.replace(".", "").isdigit(),
                 "invalid_credentials", "credential host must be an exact hostname")
        _require(host in allowed or any(a.startswith("*.") and host.endswith(a[1:]) for a in allowed),
                 "invalid_credentials", f"credential host {host} is not in the allowlist")
        header = entry["header"]
        _require(isinstance(header, str) and _HEADER_NAME_RE.fullmatch(header) is not None, "invalid_credentials",
                 "credential header must be an HTTP header name")
        header = header.lower()
        # "_" read as "-", as the hotel proxy reads it when it drops the room's own header.
        folded = header.replace("_", "-")
        _require(folded not in _FORBIDDEN_CREDENTIAL_HEADERS and not folded.startswith("proxy-"),
                 "invalid_credentials", f"credential header {header} is not allowed")
        _require(host not in out, "invalid_credentials", f"one credential per host: {host}")
        out[host] = {"host": host, "header": header, "secret": validate_secret_name(entry["secret"])}
    return [out[h] for h in sorted(out)]


def canonical_network_policy(mode: str, allow: Sequence[str] = (), credentials: object = ()) -> dict[str, object]:
    """The canonical policy document: mode name and the sorted, unique,
    normalized allowlist (empty for every mode except "allowlist").
    "credentials" is present only when the policy has credential references,
    so a policy without them keeps its old document and hash."""
    mode = canonical_network_mode(mode)
    entries = _merge_allow_ports(allow) if mode == "allowlist" else []
    doc: dict[str, object] = {"mode": mode, "allow": entries}
    creds = normalize_credentials(mode, allow, credentials)
    if creds:
        doc["credentials"] = creds
    return doc


def network_policy_sha256(policy: Mapping[str, object]) -> str:
    """sha256 of the canonical JSON of *policy* (sort_keys, no spaces, UTF-8)."""
    raw = json.dumps(dict(policy), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(raw).hexdigest()


def _validate_network(mode: str, allow: Sequence[str]) -> None:
    _require(mode in NETWORK_MODES, "invalid_network_mode",
             "mode must be internet, deny_all, allowlist, none or public (old name of internet)")
    _require(len(allow) <= NETWORK_ALLOW_MAX, "invalid_network_allowlist",
             f"allowlist must be bounded to {NETWORK_ALLOW_MAX} entries")
    if mode == "allowlist":
        _require(bool(allow), "invalid_network_allowlist", "allowlist mode requires at least one entry")
        for entry in allow:
            normalize_allow_entry(entry)
    else:
        for entry in allow:
            _require(isinstance(entry, str) and 1 <= len(entry) <= 255, "invalid_network_allowlist",
                     "allowlist entries must be non-empty strings")


@dataclass(frozen=True)
class NetworkSpec:
    """Egress policy at create and, for allowlist, the reachable set (§3.7)."""

    mode: str = "public"
    allow: tuple[str, ...] = ()
    # #304: credential references {"host", "header", "secret"}; names only.
    credentials: tuple[Mapping[str, str], ...] = ()

    def __post_init__(self) -> None:
        _validate_network(self.mode, self.allow)
        normalize_credentials(self.mode, self.allow, self.credentials)

    @property
    def policy(self) -> dict[str, object]:
        return canonical_network_policy(self.mode, self.allow, self.credentials)


# ---------------------------------------------------------------- workspaces (#305)
WORKSPACE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
WORKSPACE_DEFAULT_PATH = "/workspace"
# A workspace may not cover these paths in the room.
_WORKSPACE_RESERVED = ("/proc", "/sys", "/dev", "/work", "/etc", "/bin", "/sbin", "/lib", "/lib64", "/usr", "/run", "/var/run")
_WORKSPACE_PATH_PART_RE = re.compile(r"[A-Za-z0-9_.-]+")


def validate_workspace_name(name: object) -> str:
    """A workspace name: 1 to 63 of a-z, 0-9, '-' and '_'. No dots or slashes,
    so a name can never leave its owner directory on the hotel."""
    _require(
        isinstance(name, str) and WORKSPACE_NAME_RE.fullmatch(name) is not None,
        "invalid_workspace_name",
        "workspace name must be 1 to 63 characters: a-z, 0-9, '-' and '_', starting with a letter or digit",
    )
    return name  # type: ignore[return-value]


def validate_workspace_path(path: object) -> str:
    """The mount point in the room: a plain absolute path, not a system path."""
    _require(isinstance(path, str) and path.startswith("/") and len(path) <= 255,
             "invalid_workspace_path", "workspace path must be an absolute path")
    parts = path.split("/")[1:]  # type: ignore[union-attr]
    _require(bool(parts) and all(p not in ("", ".", "..") and _WORKSPACE_PATH_PART_RE.fullmatch(p) for p in parts),
             "invalid_workspace_path", "workspace path must be a plain absolute path such as /workspace")
    for reserved in _WORKSPACE_RESERVED:
        _require(not (path == reserved or path.startswith(reserved + "/")),  # type: ignore[union-attr]
                 "invalid_workspace_path", f"workspace path may not be under {reserved}")
    return path  # type: ignore[return-value]


@dataclass(frozen=True)
class WorkspaceSpec:
    """A workspace that a room mounts read-write (#305)."""

    name: str
    path: str = WORKSPACE_DEFAULT_PATH
    version_on_delete: bool = False

    def __post_init__(self) -> None:
        validate_workspace_name(self.name)
        validate_workspace_path(self.path)
        _require(isinstance(self.version_on_delete, bool), "invalid_workspace", "version_on_delete must be true or false")

    @classmethod
    def parse(cls, raw: object) -> "WorkspaceSpec | None":
        """"workspace": "<name>" or {"name", "path"?, "version_on_delete"?}."""
        if raw is None:
            return None
        if isinstance(raw, str):
            return cls(name=raw)
        _require(isinstance(raw, Mapping), "invalid_workspace", "workspace must be a name or an object")
        unknown = set(raw) - {"name", "path", "version_on_delete"}  # type: ignore[arg-type]
        _require(not unknown, "invalid_workspace", f"unknown workspace fields: {sorted(unknown)}")
        return cls(
            name=raw.get("name"),  # type: ignore[union-attr, arg-type]
            path=raw.get("path", WORKSPACE_DEFAULT_PATH),  # type: ignore[union-attr]
            version_on_delete=raw.get("version_on_delete", False),  # type: ignore[union-attr]
        )

    def to_document(self) -> dict[str, object]:
        return {"name": self.name, "path": self.path, "version_on_delete": self.version_on_delete}


# ---------------------------------------------------------------- §3.1 / §3.4 / §3.5 create
def _validated_labels(labels: Mapping[str, str]) -> Mapping[str, str]:
    # A JSON null or list here must be a 400, not a 500 (found by test_round6_properties).
    _require(isinstance(labels, Mapping), "invalid_label", "labels must be an object")
    for key, value in labels.items():
        _require(
            isinstance(key, str) and _LABEL_KEY_RE.fullmatch(key) is not None,
            "invalid_label",
            f"label key is invalid: {key!r}",
        )
        _require(
            isinstance(value, str) and (value == "" or _LABEL_VALUE_RE.fullmatch(value) is not None),
            "invalid_label",
            f"label value is invalid: {value!r}",
        )
    return dict(labels)


@dataclass(frozen=True)
class CreateSandboxRequest:
    """One endpoint, three sources (§3.1): image, build, or snapshot.

    Exactly one source is set.  ``snapshot_id`` plus ``count`` is the fork path
    (§3.5); ``count`` is 1 for a single create.  ``ttl_seconds`` drives the
    lifecycle/GC contract (§3.4).
    """

    resources: Resources = field(default_factory=Resources)
    network: NetworkSpec = field(default_factory=NetworkSpec)
    env: Mapping[str, str] = field(default_factory=dict)
    labels: Mapping[str, str] = field(default_factory=dict)
    ttl_seconds: int = TTL_DEFAULT_SECONDS
    entrypoint: tuple[str, ...] = ("sleep", "infinity")
    # AB#709: when true, start the image ENTRYPOINT+CMD instead of entrypoint / sleep infinity.
    start_image: bool = False
    user: str | None = None
    workdir: str | None = None
    image: ImageSource | None = None
    build: BuildSpec | None = None
    snapshot_id: str | None = None
    count: int = 1
    # §3.10/§3.11: the verifier runtime drives idle reclamation and create pacing.
    idle_timeout_seconds: int | None = None
    # #305: a persistent workspace of the caller, mounted read-write.
    workspace: WorkspaceSpec | None = None
    # Per-room start-up tunables (cathedral/room_tunables.py). None: the room starts as before.
    tunables: Any = None
    # Dedicated customer Q5: "tun" asks for CAP_NET_ADMIN + /dev/net/tun (dedicated hotels;
    # gated by ROOM_ALLOW_TUN=1 on the hotel). Default / None: ordinary networking.
    network_capability: str | None = None

    def __post_init__(self) -> None:
        if self.network_capability is not None:
            cap = str(self.network_capability).strip().lower()
            _require(cap in {"default", "tun"}, "invalid_network_capability",
                     'network_capability must be "default" or "tun"')
            object.__setattr__(self, "network_capability", None if cap == "default" else cap)
        if self.tunables is not None:
            from cathedral.room_tunables import RoomTunablesError, parse_room_tunables
            from cathedral.tee_box.tunables import Tunables

            if not isinstance(self.tunables, Tunables):
                try:
                    object.__setattr__(self, "tunables", parse_room_tunables(self.tunables))
                except RoomTunablesError as exc:
                    raise SandboxContractError(exc.code, str(exc)) from None
        sources = [self.image is not None, self.build is not None, self.snapshot_id is not None]
        _require(sum(sources) == 1, "invalid_source", "exactly one of image, build, or snapshot_id is required")
        if self.snapshot_id is not None:
            # A list or number here was an AttributeError, so a 500 with a
            # traceback instead of the 400 every other wrong-shaped field gets.
            _require(
                isinstance(self.snapshot_id, str) and bool(self.snapshot_id.strip()),
                "invalid_snapshot_id",
                "snapshot_id must be a non-blank string",
            )
        _require(1 <= self.count <= FORK_MAX_COUNT, "invalid_count", f"count must be between 1 and {FORK_MAX_COUNT}")
        _require(
            isinstance(self.ttl_seconds, int)
            and not isinstance(self.ttl_seconds, bool)
            and 1 <= self.ttl_seconds <= TTL_MAX_SECONDS,
            "invalid_ttl",
            f"ttl_seconds must be between 1 and {TTL_MAX_SECONDS}",
        )
        if self.idle_timeout_seconds is not None:
            _require(
                isinstance(self.idle_timeout_seconds, int)
                and not isinstance(self.idle_timeout_seconds, bool)
                and 1 <= self.idle_timeout_seconds <= TTL_MAX_SECONDS,
                "invalid_idle_timeout",
                f"idle_timeout_seconds must be between 1 and {TTL_MAX_SECONDS}",
            )
        _require(
            isinstance(self.env, Mapping)
            and all(isinstance(k, str) and isinstance(v, str) for k, v in self.env.items()),
            "invalid_env",
            "env must map string keys to string values",
        )
        object.__setattr__(self, "labels", _validated_labels(self.labels))
        if self.entrypoint == () or not all(isinstance(part, str) for part in self.entrypoint):
            raise SandboxContractError("invalid_entrypoint", "entrypoint must be a non-empty argv list")

    @property
    def is_fork(self) -> bool:
        return self.snapshot_id is not None and self.count > 1

    @property
    def total_vcpu(self) -> int:
        return self.resources.vcpu * self.count

    @property
    def total_memory_gib(self) -> int:
        return self.resources.memory_gib * self.count

    def to_document(self) -> Mapping[str, object]:
        source: Mapping[str, object]
        if self.image is not None:
            source = {"image": self.image.to_document()}
        elif self.build is not None:
            source = {"build": self.build.to_document()}
        else:
            source = {"snapshot_id": self.snapshot_id, "count": self.count}
        return MappingProxyType(
            {
                **source,
                "resources": {
                    "vcpu": self.resources.vcpu,
                    "memory_gib": self.resources.memory_gib,
                    "disk_gib": self.resources.disk_gib,
                    **({"gpu": self.resources.gpu} if self.resources.gpu is not None else {}),
                },
                "network": {"mode": self.network.mode, "allow": list(self.network.allow),
                            **({"credentials": [dict(c) for c in self.network.credentials]}
                               if self.network.credentials else {})},
                "ttl_seconds": self.ttl_seconds,
                "idle_timeout_seconds": self.idle_timeout_seconds,
                "labels": dict(self.labels),
                "env_keys": sorted(self.env),  # §3.17: names only, never secret values
                "entrypoint": list(self.entrypoint),
                **({"workspace": self.workspace.to_document()} if self.workspace is not None else {}),
            }
        )


# ---------------------------------------------------------------- §3.5 snapshot / fork
@dataclass(frozen=True)
class SnapshotRecord:
    """A saved filesystem image that new sandboxes can fork from (§3.5).

    §3.5/§3.17: a snapshot is addressable by an optional human ``name`` (Harbor forks
    with ``CreateSandboxFromSnapshotParams(snapshot=name)``) and carries ``labels`` so
    it participates in the "every object has labels, every list filters by label" rule.
    """

    snapshot_id: str
    size_bytes: int
    ttl_seconds: int = SNAPSHOT_TTL_DEFAULT_SECONDS
    created_at: datetime | None = None
    name: str | None = None
    labels: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _require(bool(self.snapshot_id.strip()), "invalid_snapshot_id", "snapshot_id must not be blank")
        _require(
            isinstance(self.size_bytes, int) and not isinstance(self.size_bytes, bool) and self.size_bytes >= 0,
            "invalid_snapshot",
            "size_bytes must be a non-negative integer",
        )
        _require(self.ttl_seconds >= 1, "invalid_snapshot", "snapshot ttl_seconds must be positive")


@dataclass(frozen=True)
class ForkPlan:
    """Validation that a snapshot can fan out to ``count`` siblings within SLO."""

    snapshot_id: str
    count: int

    def __post_init__(self) -> None:
        _require(bool(self.snapshot_id.strip()), "invalid_snapshot_id", "snapshot_id must not be blank")
        _require(1 <= self.count <= FORK_MAX_COUNT, "invalid_count", f"count must be between 1 and {FORK_MAX_COUNT}")


# ---------------------------------------------------------------- §3.8 quota + 429
@dataclass(frozen=True)
class QuotaLimits:
    running_sandboxes: int
    vcpu: int
    memory_gib: int

    def __post_init__(self) -> None:
        for name, value in (
            ("running_sandboxes", self.running_sandboxes),
            ("vcpu", self.vcpu),
            ("memory_gib", self.memory_gib),
        ):
            _require(
                isinstance(value, int) and not isinstance(value, bool) and value >= 0,
                "invalid_quota",
                f"{name} must be a non-negative integer",
            )


@dataclass(frozen=True)
class QuotaUsage:
    running_sandboxes: int = 0
    vcpu: int = 0
    memory_gib: int = 0

    def within(self, limits: QuotaLimits) -> bool:
        return (
            self.running_sandboxes <= limits.running_sandboxes
            and self.vcpu <= limits.vcpu
            and self.memory_gib <= limits.memory_gib
        )


@dataclass(frozen=True)
class QuotaDecision:
    admitted: bool
    http_status: int
    retry_after_seconds: int | None
    reason: str | None = None

    @property
    def is_rate_limited(self) -> bool:
        return not self.admitted and self.http_status == 429


def evaluate_quota(
    request: CreateSandboxRequest,
    *,
    limits: QuotaLimits,
    usage: QuotaUsage,
    api_key: str | None = None,
    key_max_running: int | None = None,
    key_usage: QuotaUsage | None = None,
) -> QuotaDecision:
    """§3.8: a full quota is a synchronous 429 with Retry-After, never a start-timeout.

    Per-key caps prefer ``CATHEDRAL_KEY_QUOTAS``; when unset, ``key_max_running`` from
    the key store (``CATHEDRAL_SANDBOX_KEYS`` third field / ``ApiKey.max_running``) applies.
    Key subquota is measured against ``key_usage`` (resident sandboxes owned by the key),
    not the project-wide usage, so one tenant cannot exhaust another's subquota math.
    """
    projected = QuotaUsage(
        running_sandboxes=usage.running_sandboxes + request.count,
        vcpu=usage.vcpu + request.total_vcpu,
        memory_gib=usage.memory_gib + request.total_memory_gib,
    )
    if not projected.within(limits):
        return QuotaDecision(admitted=False, http_status=429, retry_after_seconds=1, reason="project_quota_exhausted")
    if api_key is not None:
        max_running = key_quota_for(api_key)
        if max_running is None:
            max_running = key_max_running
        owned = key_usage if key_usage is not None else usage
        if max_running is not None and owned.running_sandboxes + request.count > max_running:
            return QuotaDecision(admitted=False, http_status=429, retry_after_seconds=1, reason="key_subquota_exhausted")
    return QuotaDecision(admitted=True, http_status=202, retry_after_seconds=None)


# ---------------------------------------------------------------- §3.4 lifecycle / TTL / GC
def is_collectable(now: datetime, *, deadline_at: datetime, last_heartbeat_at: datetime | None) -> bool:
    """§3.4: past TTL, or a job that stopped heartbeating, is collected within the grace window."""
    if now >= deadline_at:
        return True
    if last_heartbeat_at is not None:
        # A dead driver stops heartbeating; its sandboxes are collected at TTL even
        # if the deadline was pushed forward by earlier heartbeats.
        return now - last_heartbeat_at > timedelta(seconds=TTL_MAX_SECONDS)
    return False


def gc_deadline(expires_at: datetime) -> datetime:
    """The sandbox must be gone by ``expires_at`` plus the ≤ 5 min GC grace."""
    return expires_at + timedelta(seconds=GC_GRACE_SECONDS)


# ---------------------------------------------------------------- §3.12 idempotency / operations
def validate_idempotency_key(key: str) -> str:
    _require(
        isinstance(key, str) and _IDEMPOTENCY_KEY_RE.fullmatch(key) is not None,
        "invalid_idempotency_key",
        "Idempotency-Key must be 8-128 of A-Za-z0-9._:-",
    )
    return key


def operation_id() -> str:
    return "op_" + hashlib.sha256(os.urandom(16)).hexdigest()[:16]


def idempotency_digest(prefix: str, *parts: Sequence[object] | object) -> str:
    """A stable Idempotency-Key derived from request content (same body -> same key)."""
    digest = hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode("utf-8"))
    return validate_idempotency_key(f"{prefix}-{digest.hexdigest()[:40]}")


# ---------------------------------------------------------------- §3.2 exec / processes
# Default exec time limit. Harbor tasks ask for up to 4 hours (#290). The
# operator sets another limit with CATHEDRAL_SANDBOX_EXEC_TIMEOUT_MAX.
EXEC_MAX_TIMEOUT_SECONDS = 14400


def exec_max_timeout_seconds() -> int:
    """The exec time limit of this server, in seconds."""
    raw = os.environ.get("CATHEDRAL_SANDBOX_EXEC_TIMEOUT_MAX", "").strip()
    try:
        value = int(raw) if raw else EXEC_MAX_TIMEOUT_SECONDS
    except ValueError:
        return EXEC_MAX_TIMEOUT_SECONDS
    return value if value >= 1 else EXEC_MAX_TIMEOUT_SECONDS
# §3.2: output must be streamed or capped at a stated size >= 10 MiB with a truncated flag.
STDOUT_MIN_CAP_BYTES = 10 * 1024 * 1024
STDOUT_CAP_BYTES = 16 * 1024 * 1024
_SPILL_TOKEN = re.compile(r"^[0-9a-f]{32}$")


def spill_token_ok(value: object) -> bool:
    return isinstance(value, str) and _SPILL_TOKEN.fullmatch(value) is not None
PROCESS_LOG_RETENTION_HOURS = 24


def _validated_env(env: Mapping[str, object]) -> dict[str, str]:
    _require(
        isinstance(env, Mapping) and all(isinstance(k, str) and isinstance(v, str) for k, v in env.items()),
        "invalid_env",
        "env must map string keys to string values",
    )
    return dict(env)


# A room's env overlay (AB#414): set after create through a sealed envelope that the
# receipts front opens (room-kit/room_receipts.py, sealed-env), merged into every exec
# and process start. The front checks the same rules; these hold at the API too.
ENV_OVERLAY_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
ENV_OVERLAY_MAX_NAMES = 64
ENV_OVERLAY_MAX_BYTES = 64 * 1024  # names and values, UTF-8
# PATH and the loader's variables decide which timeout and shell every exec runs: an
# overlay that set them would break each command the API wraps, not just the customer's.
ENV_OVERLAY_RESERVED = ("PATH",)
ENV_OVERLAY_RESERVED_PREFIXES = ("LD_",)


def env_overlay_problem(env: object) -> str | None:
    """None when *env* is a usable overlay, else a short reason that never names a value."""
    if not isinstance(env, Mapping):
        return "env must be an object"
    if len(env) > ENV_OVERLAY_MAX_NAMES:
        return f"at most {ENV_OVERLAY_MAX_NAMES} names"
    size = 0
    for name, value in env.items():
        if not isinstance(name, str) or not ENV_OVERLAY_NAME_RE.fullmatch(name):
            return "a name must match [A-Za-z_][A-Za-z0-9_]{0,127}"
        if name in ENV_OVERLAY_RESERVED or name.startswith(ENV_OVERLAY_RESERVED_PREFIXES):
            return f"{name} is reserved"
        if not isinstance(value, str):
            return f"the value of {name} must be a string"
        try:
            raw = value.encode("utf-8")
        except UnicodeEncodeError:
            return f"the value of {name} is not UTF-8"
        if b"\0" in raw:
            return f"the value of {name} holds a NUL byte"
        size += len(name) + len(raw)
    if size > ENV_OVERLAY_MAX_BYTES:
        return f"names and values exceed {ENV_OVERLAY_MAX_BYTES} bytes"
    return None


def validated_env_overlay(env: object) -> dict[str, str]:
    problem = env_overlay_problem(env)
    _require(problem is None, "invalid_env", problem or "")
    return dict(env)  # type: ignore[arg-type]


def _validated_abs_path(path: str, code: str = "invalid_path") -> str:
    _require(
        isinstance(path, str) and path.startswith("/") and ".." not in path.split("/"),
        code,
        f"path must be absolute and free of '..' traversal: {path!r}",
    )
    return path


@dataclass(frozen=True)
class ExecRequest:
    """§3.2: one endpoint accepts a shell string OR an argv list.

    ``timeout_seconds`` is enforced by the provider, not by wrapping ``timeout`` in
    the shell; on expiry the process group is killed, ``timed_out`` is true and the
    sandbox stays alive.  ``cmd`` is normalised so callers never branch on the form.
    """

    cmd: str | Sequence[str]
    cwd: str | None = None
    env: Mapping[str, str] = field(default_factory=dict)
    user: str | None = None
    timeout_seconds: int | None = None
    stdin: str | None = None
    # A sealed exec (room-kit sealed commands, AB#417): the receipts front opened it
    # inside the sealed guest. Its command and output stay out of the exec history
    # and the container log, which GET /v1/sandboxes/{id}/logs serves to the relay.
    sealed: bool = False
    # When set, the guest publishes capped stdout and stderr while the command
    # runs, for a follow client to read through the files route. Absent on a
    # sync exec. 32 lowercase hex characters.
    spill_token: str | None = None
    # Epoch seconds after which the API no longer wants this exec to start (AB#406). The
    # hotel refuses a later start, so a cancel that came first cannot be undone by a slow
    # dispatch. Absent from an older API.
    launch_by: int | None = None

    def __post_init__(self) -> None:
        if isinstance(self.cmd, str):
            _require(bool(self.cmd.strip()), "invalid_exec", "shell cmd must not be empty")
        else:
            _require(
                isinstance(self.cmd, Sequence)
                and len(self.cmd) > 0
                and all(isinstance(part, str) and part for part in self.cmd),
                "invalid_exec",
                "argv form must be a non-empty list of non-empty strings",
            )
        if self.cwd is not None:
            _validated_abs_path(self.cwd, "invalid_cwd")
        _validated_env(self.env)
        if self.timeout_seconds is not None:
            _require(
                isinstance(self.timeout_seconds, int)
                and not isinstance(self.timeout_seconds, bool)
                and 1 <= self.timeout_seconds <= exec_max_timeout_seconds(),
                "invalid_timeout",
                f"timeout_seconds must be between 1 and {exec_max_timeout_seconds()}",
            )
        if self.spill_token is not None:
            _require(
                spill_token_ok(self.spill_token),
                "invalid_exec",
                "spill_token must be 32 lowercase hex characters",
            )
        if self.launch_by is not None:
            _require(
                isinstance(self.launch_by, int) and not isinstance(self.launch_by, bool) and self.launch_by > 0,
                "invalid_exec",
                "launch_by must be a positive integer of epoch seconds",
            )

    @property
    def is_shell(self) -> bool:
        return isinstance(self.cmd, str)

    @property
    def argv(self) -> tuple[str, ...]:
        """The concrete argv to run: ``bash -c`` for a shell string, else as given."""
        return ("bash", "-c", self.cmd) if isinstance(self.cmd, str) else tuple(self.cmd)


@dataclass(frozen=True)
class ExecResult:
    """§3.2 exec response. ``truncated`` is set when output exceeded the stated cap."""

    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool
    truncated: bool = False
    # Set only when the room's container died during the exec. ``oom_killed``
    # names the cause (the room ran out of memory); ``room_alive`` False tells
    # the caller the room itself is gone and later execs will fail.
    oom_killed: bool = False
    room_alive: bool = True
    # True only when the hotel sent a cancel signal that passed its pid file guard and the
    # exec call then returned (AB#406). Never inferred from the exit code: a BusyBox timeout
    # also exits 143.
    cancelled: bool = False

    def to_document(self) -> Mapping[str, object]:
        doc: dict[str, object] = {
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "duration_ms": self.duration_ms,
            "timed_out": self.timed_out,
            "truncated": self.truncated,
        }
        if self.oom_killed:
            doc["oom_killed"] = True
        if not self.room_alive:
            doc["room_alive"] = False
        if self.cancelled:
            doc["cancelled"] = True
        return MappingProxyType(doc)


@dataclass(frozen=True)
class ProcessHandle:
    """§3.2 background process. It must outlive the exec call that started it."""

    process_id: str
    argv: tuple[str, ...]
    running: bool = True


@dataclass(frozen=True)
class ExecRecord:
    """§3.13 one entry in a sandbox's exec history (command, exit code, duration)."""

    command: str
    exit_code: int
    duration_ms: int
    at: datetime

    def to_document(self) -> Mapping[str, object]:
        return MappingProxyType(
            {
                "command": self.command,
                "exit_code": self.exit_code,
                "duration_ms": self.duration_ms,
                "at": self.at.isoformat(),
            }
        )


# ---------------------------------------------------------------- §3.3 files / tar / stat
@dataclass(frozen=True)
class FilePut:
    """§3.3 PUT file: body is bytes, parent dirs are created, optional mode."""

    path: str
    mode: int | None = None

    def __post_init__(self) -> None:
        _validated_abs_path(self.path)
        if self.mode is not None:
            _require(0 <= self.mode <= 0o7777, "invalid_mode", "mode must be an octal permission")


@dataclass(frozen=True)
class FileGet:
    """§3.3 GET file. ``max_bytes`` past the cap is a 413; Range is a closed interval."""

    path: str
    max_bytes: int | None = None
    range_start: int | None = None
    range_end: int | None = None

    def __post_init__(self) -> None:
        _validated_abs_path(self.path)
        if self.max_bytes is not None:
            _require(
                isinstance(self.max_bytes, int) and not isinstance(self.max_bytes, bool) and self.max_bytes >= 0,
                "invalid_max_bytes",
                "max_bytes must be a non-negative integer",
            )
        if self.range_start is not None:
            _require(self.range_start >= 0, "invalid_range", "range start must be non-negative")
            if self.range_end is not None:
                _require(self.range_end >= self.range_start, "invalid_range", "range end must be >= start")


@dataclass(frozen=True)
class TarPut:
    """§3.3 upload a .tar.gz extracted in place, preserving modes and symlinks."""

    path: str

    def __post_init__(self) -> None:
        _validated_abs_path(self.path)


@dataclass(frozen=True)
class TarGet:
    """§3.3 pack and stream a directory, optionally excluding/including members.

    ``include`` (when non-empty) restricts the packed set to those top-level names --
    the server side of Harbor's ``download_dir_filtered(include=, exclude=, protect=)``.
    ``exclude`` always wins over ``include``.
    """

    path: str
    exclude: tuple[str, ...] = ()
    include: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _validated_abs_path(self.path)


@dataclass(frozen=True)
class StatResult:
    is_dir: bool
    is_file: bool
    size: int
    mode: int

    def to_document(self) -> Mapping[str, object]:
        return MappingProxyType(
            {"is_dir": self.is_dir, "is_file": self.is_file, "size": self.size, "mode": self.mode}
        )


# ---------------------------------------------------------------- §3.7 network patch / expose
@dataclass(frozen=True)
class NetworkPatch:
    """§3.7 runtime network-policy change (dynamic_network_policy between phases)."""

    mode: str
    allow: tuple[str, ...] = ()
    credentials: tuple[Mapping[str, str], ...] = ()  # #304, names only

    def __post_init__(self) -> None:
        _validate_network(self.mode, self.allow)
        normalize_credentials(self.mode, self.allow, self.credentials)

    @property
    def policy(self) -> dict[str, object]:
        return canonical_network_policy(self.mode, self.allow, self.credentials)


PORT_MIN, PORT_MAX = 1, 65535


@dataclass(frozen=True)
class ExposeRequest:
    port: int

    def __post_init__(self) -> None:
        _require(
            isinstance(self.port, int) and not isinstance(self.port, bool) and PORT_MIN <= self.port <= PORT_MAX,
            "invalid_port",
            f"port must be between {PORT_MIN} and {PORT_MAX}",
        )


@dataclass(frozen=True)
class ExposeResult:
    port: int
    url: str

    def to_document(self) -> Mapping[str, object]:
        return MappingProxyType({"port": self.port, "url": self.url})


# ---------------------------------------------------------------- §3.9 images
@dataclass(frozen=True)
class PrefetchRequest:
    """§3.9 warm a list of image references before a job (bounded; dedup preserved)."""

    images: tuple[str, ...]
    # Optional private-registry login for these pulls. It is used for one call
    # only and is kept out of repr, so it does not reach a log line.
    registry_auth: Mapping[str, str] | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        _require(len(self.images) <= 1000, "invalid_prefetch", "prefetch list is bounded to 1000 images")
        for ref in self.images:
            _require(_IMAGE_REF_RE.match(ref) is not None, "invalid_image_reference", f"image ref is invalid: {ref!r}")
        if self.registry_auth is not None:
            _require(
                isinstance(self.registry_auth, Mapping)
                and set(self.registry_auth) == {"username", "password"}
                and all(isinstance(v, str) and v for v in self.registry_auth.values()),
                "invalid_registry_auth",
                "registry_auth needs non-empty username and password",
            )


@dataclass(frozen=True)
class ImageStatus:
    ref: str
    cached: bool
    size_bytes: int
    digest: str | None = None

    def to_document(self) -> Mapping[str, object]:
        return MappingProxyType(
            {"ref": self.ref, "cached": self.cached, "size_bytes": self.size_bytes, "digest": self.digest}
        )


# ---------------------------------------------------------------- §3.13 observability
@dataclass(frozen=True)
class Metrics:
    """§3.13 per-sandbox resource counters surfaced in GET /v1/sandboxes/{id}."""

    cpu_seconds: float = 0.0
    memory_peak_bytes: int = 0
    disk_bytes: int = 0
    network_bytes: int = 0
    started_at: datetime | None = None
    deleted_at: datetime | None = None

    def to_document(self) -> Mapping[str, object]:
        return MappingProxyType(
            {
                "cpu_seconds": self.cpu_seconds,
                "memory_peak_bytes": self.memory_peak_bytes,
                "disk_bytes": self.disk_bytes,
                "network_bytes": self.network_bytes,
                "started_at": self.started_at.isoformat() if self.started_at else None,
                "deleted_at": self.deleted_at.isoformat() if self.deleted_at else None,
            }
        )


@dataclass(frozen=True)
class StatusReport:
    """§3.13 create latency + error rate surfaced at GET /v1/status.

    §3.18 requires the operator to *state which* region (US or EU) the fleet runs in,
    so a declared ``region`` is carried here when the operator configures one
    (``CATHEDRAL_SANDBOX_REGION``).  It is ``None`` when undeclared -- we surface the
    region the operator actually set rather than asserting one we cannot honour.

    The customer checklist also needs an honest statement of the *runtime*:
    whether creates are kernel-isolated (Kata) and whether DinD is available.
    Those fields default to the reference-provider truth (memory, no isolation).
    """

    status: str
    create_latency_p50_ms: int
    error_rate: float
    region: str | None = None
    runtime: str = "memory"
    kernel_isolation: bool = False
    dind: bool = False
    disk_enforced: bool = False
    network_allowlist_enforced: bool = False

    def to_document(self) -> Mapping[str, object]:
        return MappingProxyType(
            {
                "status": self.status,
                "create_latency_p50_ms": self.create_latency_p50_ms,
                "error_rate": self.error_rate,
                "region": self.region,
                "runtime": self.runtime,
                "kernel_isolation": self.kernel_isolation,
                "dind": self.dind,
                "disk_enforced": self.disk_enforced,
                # False: allowlist and deny_all fail closed to network none.
                # True: a hotel egress daemon enforces them outside the guest.
                "network_allowlist_enforced": self.network_allowlist_enforced,
            }
        )


# ---------------------------------------------------------------- §3.14 auth
@dataclass(frozen=True)
class ApiKey:
    """§3.4/§3.14: a project key with an individual max_running; revocation blocks new
    calls but deletes nothing."""

    key: str
    project: str
    max_running: int | None = None
    revoked: bool = False

    def __post_init__(self) -> None:
        _require(bool(self.key.strip()), "invalid_key", "api key must not be blank")
        _require(bool(self.project.strip()), "invalid_project", "project must not be blank")
        if self.max_running is not None:
            _require(
                isinstance(self.max_running, int) and not isinstance(self.max_running, bool) and self.max_running >= 0,
                "invalid_key_quota",
                "max_running must be a non-negative integer",
            )


# ---------------------------------------------------------------- §3.16 pricing
# Reference points from the requirements: Daytona ~= $0.116 per hour for a
# 1 vCPU / 4 GiB / 10 GiB sandbox; Modal quotes ~= 40% below that; our target is at or
# below Modal.  These are illustrative list rates for the metering model, not a
# commercial contract — the hosted runtime is what invoices.
DAYTONA_REFERENCE_USD_PER_HOUR = 0.116
MODAL_TARGET_DISCOUNT = 0.40
# Cathedral default rates chosen so 1 vCPU + 4 GiB lands at Modal's ~= 60% of Daytona:
#   1 * RATE_VCPU_HOUR + 4 * RATE_GIB_HOUR  ==  DAYTONA_REFERENCE * (1 - MODAL_TARGET_DISCOUNT)
RATE_VCPU_HOUR = 0.0100
RATE_GIB_HOUR = 0.0149
RATE_SNAPSHOT_GIB_MONTH = 0.08  # per GiB held for a 30-day month
DISK_INCLUDED_GIB = 10.0  # §3.16: disk over the included amount is billed
HOURS_PER_MONTH = 24 * 30


@dataclass(frozen=True)
class Pricing:
    """§3.16 rate card: per vCPU-hour, per GiB-hour, snapshot GiB-month.

    Metered by the second from running to deleted, no per-sandbox minimum, no idle
    charge for stopped sandboxes, no charge for image pulls.
    """

    vcpu_hour_usd: float = RATE_VCPU_HOUR
    gib_hour_usd: float = RATE_GIB_HOUR
    snapshot_gib_month_usd: float = RATE_SNAPSHOT_GIB_MONTH

    def __post_init__(self) -> None:
        for name in ("vcpu_hour_usd", "gib_hour_usd", "snapshot_gib_month_usd"):
            value = getattr(self, name)
            _require(
                isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0,
                "invalid_pricing",
                f"{name} must be a non-negative number",
            )

    def cost_usd(
        self,
        *,
        vcpu_hours: float = 0.0,
        gib_hours: float = 0.0,
        snapshot_gib_months: float = 0.0,
    ) -> float:
        total = (
            vcpu_hours * self.vcpu_hour_usd
            + gib_hours * self.gib_hour_usd
            + snapshot_gib_months * self.snapshot_gib_month_usd
        )
        return round(total, 6)

    def reference_comparisons(self) -> Mapping[str, object]:
        """Show the Cathedral 1 vCPU / 4 GiB hourly rate against the Daytona/Modal refs."""
        cathedral = self.cost_usd(vcpu_hours=1.0, gib_hours=4.0)
        modal = DAYTONA_REFERENCE_USD_PER_HOUR * (1 - MODAL_TARGET_DISCOUNT)
        return MappingProxyType(
            {
                "cathedral_usd_per_hour": round(cathedral, 6),
                "daytona_reference_usd_per_hour": DAYTONA_REFERENCE_USD_PER_HOUR,
                "modal_reference_usd_per_hour": round(modal, 6),
                "at_or_below_modal": cathedral <= modal + 1e-9,
            }
        )


def snapshot_gib_months(size_bytes: int, retention_seconds: float) -> float:
    """§3.16: a snapshot is billed per GiB held per (30-day) month."""
    gib = max(size_bytes, 0) / (1024 ** 3)
    months = max(retention_seconds, 0.0) / (HOURS_PER_MONTH * 3600)
    return gib * months


# ---------------------------------------------------------------- §3.18 data handling
# §3.13/§3.18: logs (container stdout/stderr + exec history) are retained 24 h after
# the sandbox is deleted, then dropped.  PROCESS_LOG_RETENTION_HOURS is the window.


def parse_byte_range(header: str | None, length: int) -> tuple[int, int] | None:
    """Parse an HTTP ``Range: bytes=a-b`` header into a closed interval for ``length``.

    Returns ``None`` when the header is absent or malformed-but-tolerable (a missing
    end means "to EOF").  Raises ``SandboxContractError`` on an unsatisfiable range.
    """
    if not header:
        return None
    match = re.fullmatch(r"bytes=(\d+)-(\d*)", header.strip())
    _require(match is not None, "invalid_range", f"unsupported Range header: {header!r}")
    assert match is not None
    start = int(match.group(1))
    end = int(match.group(2)) if match.group(2) else length - 1
    if start > end or start >= max(length, 1):
        raise SandboxContractError("range_not_satisfiable", f"range {header!r} is not satisfiable for {length} bytes")
    return start, min(end, length - 1)


__all__ = [
    "ApiKey",
    "BuildSpec",
    "CATHEDRAL_API_URL",
    "CATHEDRAL_REGISTRY",
    "CreateSandboxRequest",
    "DAYTONA_REFERENCE_USD_PER_HOUR",
    "DISK_INCLUDED_GIB",
    "ExecRecord",
    "ExecRequest",
    "ExecResult",
    "ExposeRequest",
    "ExposeResult",
    "FORK_MAX_COUNT",
    "FORK_SLO_SECONDS",
    "MIN_SNAPSHOTS",
    "SNAPSHOT_TTL_DEFAULT_SECONDS",
    "ForkPlan",
    "FileGet",
    "FilePut",
    "HOURS_PER_MONTH",
    "ImageSource",
    "ImageStatus",
    "Metrics",
    "MODAL_TARGET_DISCOUNT",
    "NETWORK_MODES",
    "NETWORK_MODE_ALIASES",
    "canonical_network_mode",
    "canonical_network_policy",
    "network_policy_sha256",
    "normalize_allow_entry",
    "NetworkPatch",
    "NetworkSpec",
    "PORT_MAX",
    "PORT_MIN",
    "PrefetchRequest",
    "Pricing",
    "ProcessHandle",
    "QuotaDecision",
    "QuotaLimits",
    "QuotaUsage",
    "RATE_GIB_HOUR",
    "RATE_SNAPSHOT_GIB_MONTH",
    "RATE_VCPU_HOUR",
    "Resources",
    "SANDBOX_API_BASE",
    "STDOUT_MIN_CAP_BYTES",
    "SnapshotRecord",
    "SandboxContractError",
    "StatResult",
    "StatusReport",
    "TarGet",
    "TarPut",
    "evaluate_quota",
    "gc_deadline",
    "idempotency_digest",
    "is_collectable",
    "key_quota_for",
    "operation_id",
    "parse_byte_range",
    "snapshot_gib_months",
    "validate_idempotency_key",
]
