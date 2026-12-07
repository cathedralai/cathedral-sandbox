#!/usr/bin/env python3
"""Room kit: per-room egress policy, enforced outside the rooms.

This daemon runs as root on the hotel (on a sealed hotel: inside the SEV-SNP
guest, so the host cannot change the rules). A room cannot change it: the
rules and the resolver live in the hotel's network stack, not in the room.

Policies (one per room, by the room's bridge address):
  internet   all egress (the room-net.sh rules still drop private ranges)
  deny_all   no egress; DNS answers REFUSED
  allowlist  IPv4 addresses and CIDRs: every port, by nftables
             hostnames and *.wildcards: TCP 80 and 443 only, through the
             hotel egress proxy, which reads the TLS SNI or the HTTP Host,
             checks it against the room's list, resolves the name itself and
             connects to that answer only. DNS answers allowed names only.

Why a proxy and not only DNS plus address sets: many allowed names share
CDN addresses with names that are not allowed. An address set filled from
DNS answers would open those other names too. The proxy connects to the
address of the name the room asked for, so a room cannot reach a name that
is not on its list, even when it uses an allowed address.

Deny by default: a room address that has no policy here has no egress. The
sandbox API (unprivileged) sends each room's policy over the control socket
after the room starts, and on every live switch. Each change is one nftables
transaction. On a switch, open proxy connections that the new policy does not
allow are closed, and conntrack entries of the room are deleted.

Each room is also bound to its bridge port: frames from the port must carry
the room's MAC and address (bridge table), so a room with raw sockets
(runsc --net-raw) cannot take another room's address and its policy.

Credentials (#304): an allowlist policy can name a secret for one host,
{"host", "header", "secret"}. A plain HTTP request from the room to that host
(port 80) gets the header with the secret value here, and goes upstream over
TLS to port 443 with certificate checks. The room never holds the value. The
proxy reads the value for each request, so a new value takes effect at once.
Values are kept by (owner hash, name) in SecretStore: in memory, and on a
normal hotel also in an AES-GCM file with a key that only root reads. With
ROOM_SECRETS_PERSIST=0 (sealed hotels) nothing goes to disk. With
ROOM_SECRETS_PERSIST=0 and ROOM_SECRETS_RUNTIME=1 (G4) the values are also in
one plain file in the egress unit's systemd runtime directory, on tmpfs in
guest memory, so an egress restart keeps them and a stop of the unit or the
guest ends them. No answer, log line or error message carries a value.

Control socket (HTTP over a Unix socket, group of the API user):
  PUT    /rooms/<container_id>  {"sandbox_id": str, "policy": {"mode", "allow", "credentials"?}, "owner"?: hash}
  DELETE /rooms/<container_id>
  GET    /rooms                  the table
  PUT    /secrets/<owner>/<NAME> {"value": str}   answers the name only
  GET    /secrets/<owner>                         names only
  DELETE /secrets/<owner>/<NAME>
  GET    /health
Settings come from the resolved room.env (ROOM_ID, ROOM_BRIDGE_CIDR, ROOM_NETS,
ROOM_DNS, ROOM_RUN) and these optional environment variables:
  ROOM_EGRESS_SOCKET (default /run/pool-room-egress/control.sock)
  ROOM_EGRESS_GROUP  (default poolroom)
  ROOM_EGRESS_DNS_PORT, ROOM_EGRESS_HTTP_PORT, ROOM_EGRESS_TLS_PORT
  (default 15353, 15080, 15443)
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import grp
import hashlib
import http.client
import ipaddress
import json
import os
import re
import shlex
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field, replace
from http.server import BaseHTTPRequestHandler
from socketserver import ThreadingMixIn, UnixStreamServer
from typing import Callable

IP_FREEBIND = 15
DNS_PORT_DEFAULT, HTTP_PORT_DEFAULT, TLS_PORT_DEFAULT = 15353, 15080, 15443
MAX_ALLOW = 256
HOST_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
MAX_CREDENTIALS = 16
SECRET_NAME = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
HEADER_NAME = re.compile(r"^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$")
FORBIDDEN_HEADERS = frozenset({"host", "connection", "content-length", "transfer-encoding", "upgrade", "te",
                               "trailer", "keep-alive", "expect"})
OWNER_HASH = re.compile(r"^[0-9a-f]{64}$")
SECRET_MAX_CHARS = 8192
SECRETS_PER_OWNER = 64  # ROOM_SECRETS_PER_OWNER overrides it at start (AB#624)
SECRETS_PER_OWNER_MAX = 65536


def secrets_per_owner(env) -> int:
    """The secret cap for each owner. A platform guest (Polaris) holds the secrets of many users under one
    owner and keeps its own per-user cap, so its hotels raise this; a bad value keeps the default."""
    try:
        n = int(env.get("ROOM_SECRETS_PER_OWNER", SECRETS_PER_OWNER))
    except (TypeError, ValueError):
        return SECRETS_PER_OWNER
    return n if 1 <= n <= SECRETS_PER_OWNER_MAX else SECRETS_PER_OWNER


# ---------------------------------------------------------------- policy

def canonical(doc) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def policy_sha256(policy: dict) -> str:
    return hashlib.sha256(canonical(policy)).hexdigest()


# Ranges a room may not allowlist (same list as cathedral/sandbox_api.py): the
# host firewall drops them anyway, so naming them must not open the policy.
_NON_PUBLIC_V4 = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
))

def classify(entry: str) -> tuple[str, str, frozenset]:
    """("cidr", "1.2.3.0/24", frozenset()) | ("host"|"wild", name, ports).

    Same rules as cathedral.sandbox_api.normalize_allow_entry; the daemon
    checks again because it is the enforcement point. Optional ``:80`` /
    ``:443`` on a hostname is kept: bare name means both ports.
    """
    if not isinstance(entry, str) or not entry or len(entry) > 255:
        raise ValueError(f"bad allowlist entry {entry!r}")
    value = entry.strip().lower().rstrip(".")
    ports: frozenset | None = None
    if value.count(":") == 1 and "/" not in value and not value.startswith("["):
        host_part, port_part = value.rsplit(":", 1)
        if port_part.isdigit():
            port = int(port_part)
            if not 1 <= port <= 65535:
                raise ValueError(f"bad allowlist entry {entry!r}")
            try:
                ipaddress.ip_address(host_part)
            except ValueError:
                if port not in (80, 443):
                    raise ValueError(
                        f"named hosts only allow TCP 80 and 443: {entry!r}"
                    ) from None
                value = host_part
                ports = frozenset({port})
            else:
                raise ValueError(
                    f"use a bare IPv4/CIDR (all ports) or a hostname:80|:443: {entry!r}"
                )
    try:
        # "1.2.3.4" stays an address, "1.2.3.4/8" becomes "1.0.0.0/8".
        net = ipaddress.ip_network(value, strict=False) if "/" in value else ipaddress.ip_address(value)
    except ValueError:
        net = None
    if net is not None:
        if net.version != 4:
            raise ValueError(f"IPv6 is not supported: {entry!r}")
        span = net if isinstance(net, ipaddress.IPv4Network) else ipaddress.ip_network(f"{net}/32")
        if any(span.overlaps(n) for n in _NON_PUBLIC_V4):
            raise ValueError(f"private, host or reserved ranges cannot be allowlisted: {entry!r}")
        return "cidr", str(net), frozenset()
    if ":" in value or "/" in value:
        raise ValueError(f"bad allowlist entry {entry!r}")
    wild = value.startswith("*.")
    name = value[2:] if wild else value
    labels = name.split(".")
    if len(name) > 253 or len(labels) < 2 or not all(HOST_LABEL.match(x) for x in labels) or labels[-1].isdigit():
        raise ValueError(f"bad allowlist entry {entry!r}")
    if ports is None:
        ports = frozenset({80, 443})
    return ("wild" if wild else "host"), name, ports


def _canon_named(prefix: str, name: str, ports: set[int]) -> list[str]:
    if ports >= {80, 443}:
        return [prefix + name]
    return [f"{prefix}{name}:{p}" for p in sorted(ports)]


@dataclass(frozen=True)
class Policy:
    mode: str
    allow: tuple[str, ...] = ()
    hosts: frozenset = frozenset()
    host_ports: tuple = ()  # ((name, (80,443)|...), ...)
    wilds: tuple[str, ...] = ()
    wild_ports: tuple = ()  # ((suffix, ports...), ...)
    nets: tuple[str, ...] = ()
    credentials: tuple[tuple[str, str, str], ...] = ()  # (host, header, secret name), sorted by host

    @classmethod
    def parse(cls, doc: dict) -> "Policy":
        mode = doc.get("mode")
        allow = doc.get("allow") or []
        if mode not in ("internet", "deny_all", "allowlist"):
            raise ValueError(f"mode must be internet, deny_all or allowlist, not {mode!r}")
        if not isinstance(allow, list) or len(allow) > MAX_ALLOW:
            raise ValueError("allow must be a list of at most 256 entries")
        if mode != "allowlist":
            if allow:
                raise ValueError(f"mode {mode} takes no allow entries")
            if doc.get("credentials"):
                raise ValueError("credentials need mode allowlist")
            return cls(mode=mode)
        if not allow:
            raise ValueError("allowlist mode needs at least one entry")
        host_map: dict[str, set[int]] = {}
        wild_map: dict[str, set[int]] = {}
        nets: set[str] = set()
        for entry in allow:
            kind, value, ports = classify(entry)
            if kind == "cidr":
                nets.add(value)
            elif kind == "host":
                host_map.setdefault(value, set()).update(ports)
            else:
                wild_map.setdefault(value, set()).update(ports)
        canon: list[str] = list(nets)
        for name, ports in host_map.items():
            canon.extend(_canon_named("", name, ports))
        for name, ports in wild_map.items():
            canon.extend(_canon_named("*.", name, ports))
        collapsed = tuple(str(n) for n in ipaddress.collapse_addresses(ipaddress.ip_network(x) for x in nets))
        host_ports = tuple(sorted((n, tuple(sorted(p))) for n, p in host_map.items()))
        wild_ports = tuple(sorted((n, tuple(sorted(p))) for n, p in wild_map.items()))
        policy = cls(
            mode=mode,
            allow=tuple(sorted(canon)),
            hosts=frozenset(host_map),
            host_ports=host_ports,
            wilds=tuple(sorted(wild_map)),
            wild_ports=wild_ports,
            nets=collapsed,
        )
        creds = parse_credentials(doc.get("credentials") or [], policy)
        return replace(policy, credentials=creds)

    def document(self) -> dict:
        doc = {"mode": self.mode, "allow": list(self.allow)}
        if self.credentials:
            doc["credentials"] = [{"host": h, "header": k, "secret": s} for h, k, s in self.credentials]
        return doc

    def credential_for(self, name: str) -> tuple[str, str] | None:
        """(header, secret name) for a request to *name*, or None."""
        name = name.strip().lower().rstrip(".")
        for host, header, secret in self.credentials:
            if host == name:
                return header, secret
        return None

    @property
    def named(self) -> bool:
        return bool(self.hosts or self.wilds)

    def _ports_for(self, name: str) -> frozenset | None:
        name = name.strip().lower().rstrip(".")
        for n, ports in self.host_ports:
            if n == name:
                return frozenset(ports)
        for w, ports in self.wild_ports:
            if name.endswith("." + w):
                return frozenset(ports)
        return None

    def allows_name(self, name: str, port: int | None = None) -> bool:
        """Whether *name* is on the list. With *port*, also require that port
        (80 or 443). DNS callers omit *port* and match on the name alone."""
        if self.mode != "allowlist":
            return False
        ports = self._ports_for(name)
        if ports is None:
            return False
        if port is None:
            return True
        return port in ports


def parse_credentials(raw, policy: "Policy") -> tuple[tuple[str, str, str], ...]:
    """Same rules as cathedral.sandbox_api.normalize_credentials; the daemon
    checks again because it attaches the values."""
    if not isinstance(raw, list) or len(raw) > MAX_CREDENTIALS:
        raise ValueError(f"credentials must be a list of at most {MAX_CREDENTIALS} entries")
    out: dict[str, tuple[str, str, str]] = {}
    for entry in raw:
        if not isinstance(entry, dict) or set(entry) != {"host", "header", "secret"}:
            raise ValueError("each credential is {host, header, secret}")
        kind, host, _ports = classify(entry["host"])
        if kind != "host":
            raise ValueError("credential host must be an exact hostname")
        if not policy.allows_name(host):
            raise ValueError(f"credential host {host} is not in the allowlist")
        header = entry["header"].lower() if isinstance(entry["header"], str) else ""
        # Compared with "_" read as "-": add_credential drops the room's header under that spelling too.
        folded = header.replace("_", "-")
        if not HEADER_NAME.fullmatch(header) or folded in FORBIDDEN_HEADERS or folded.startswith("proxy-"):
            raise ValueError("credential header is not allowed")
        secret = entry["secret"]
        if not isinstance(secret, str) or not SECRET_NAME.match(secret):
            raise ValueError("bad secret name")
        if host in out:
            raise ValueError(f"one credential per host: {host}")
        out[host] = (host, header, secret)
    return tuple(out[h] for h in sorted(out))


@dataclass
class Room:
    container_id: str
    sandbox_id: str
    ip: str
    mac: str
    port: str | None
    policy: Policy
    applied_at: float = field(default_factory=time.time)
    owner: str = ""  # owner hash of the room (#304); its secrets are under it


# ---------------------------------------------------------------- secrets (#304)

def valid_secret_value(value) -> bool:
    """A header value: 1 to 8192 visible ASCII characters, space or tab.
    No CR or LF, so a value cannot add a header or a request."""
    return (isinstance(value, str) and 0 < len(value) <= SECRET_MAX_CHARS
            and all(c == "\t" or " " <= c <= "~" for c in value))


# G4: runtime mode keeps the store in the egress unit's systemd runtime
# directory (RuntimeDirectory=, install.sh). systemd keeps it across a
# restart of the unit and removes it when the unit stops.
RUNTIME_SECRETS_DIR = "pool-room-egress-secrets"
RUNTIME_SECRETS_FILE = "secrets.json"
TMPFS_MAGIC = 0x01021994


def statfs_type(path: str) -> int:
    """The file system magic of *path* (Linux statfs f_type, the first field on x86_64 and arm64)."""
    import ctypes
    import ctypes.util

    libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
    buf = ctypes.create_string_buffer(512)
    if libc.statfs(os.fsencode(path), buf) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), path)
    return struct.unpack_from("l", buf.raw, 0)[0]


def swap_devices(swaps: str = "/proc/swaps") -> list[str]:
    """The swap areas the kernel lists; none when the kernel has no swap support."""
    try:
        with open(swaps) as f:
            lines = f.read().splitlines()[1:]
    except FileNotFoundError:
        return []
    return [line.split()[0] for line in lines if line.strip()]


def runtime_secret_path(environ=os.environ, swaps: str = "/proc/swaps", fs_type=statfs_type) -> str:
    """Runtime mode's file, after the start checks. Raises RuntimeError with the reason before any file
    is touched: a value may only ever be written to guest memory that no disk backs."""
    directory = (environ.get("RUNTIME_DIRECTORY") or "").split(":")[0]
    if not directory:
        raise RuntimeError("RUNTIME_DIRECTORY is not set: the egress unit needs RuntimeDirectory=")
    if fs_type(directory) != TMPFS_MAGIC:
        raise RuntimeError(f"{directory} is not on tmpfs")
    if swap_devices(swaps):
        raise RuntimeError("swap is on, so guest memory could reach a disk")
    return os.path.join(directory, RUNTIME_SECRETS_FILE)


def remove_runtime_leftovers(environ=os.environ, run_root: str = "/run") -> None:
    """Outside runtime mode, no runtime file may stay: remove one a runtime-mode start left behind."""
    own = (environ.get("RUNTIME_DIRECTORY") or "").split(":")[0]
    for directory in dict.fromkeys(d for d in (own, os.path.join(run_root, RUNTIME_SECRETS_DIR)) if d):
        for name in (RUNTIME_SECRETS_FILE, RUNTIME_SECRETS_FILE + ".tmp"):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(directory, name))
        if directory != own:
            with contextlib.suppress(OSError):
                os.rmdir(directory)


class SecretStore:
    """Secret values by (owner hash, name).

    A value leaves this process only as a header on an upstream request.
    With *path*, the store is also an AES-256-GCM file. The key file is made
    once (32 random bytes, mode 0600, root). The owner hash and the name are
    the associated data, so a value cannot move to another owner or name.
    With *plain_path* (runtime mode, G4) it is one plain JSON file on tmpfs:
    a key would sit beside it in the same guest memory, which already holds
    the values in this process.

    A put or delete saves the new map first and publishes it after, under the
    lock: a failed save raises and leaves memory and file on the old state.
    """

    def __init__(self, path: str | None = None, key_path: str | None = None, *, plain_path: str | None = None):
        if path and plain_path:
            raise ValueError("one store file only")
        self.lock = threading.Lock()
        self.values: dict[tuple[str, str], tuple[str, float]] = {}
        self.path = path
        self.plain_path = plain_path
        self.aead = None
        if path:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            self.aead = AESGCM(self._key(key_path or path + ".key"))
            self._load()
        if plain_path:
            self._load_plain()

    @property
    def persisting(self) -> bool:
        return bool(self.path or self.plain_path)

    @staticmethod
    def _key(key_path: str) -> bytes:
        os.makedirs(os.path.dirname(key_path) or ".", mode=0o700, exist_ok=True)
        try:
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            with open(key_path, "rb") as f:
                key = f.read()
            if len(key) != 32:
                raise RuntimeError("secret key file has the wrong length")
            return key
        key = os.urandom(32)
        with os.fdopen(fd, "wb") as f:
            f.write(key)
        return key

    def _load(self) -> None:
        if not os.path.exists(self.path):
            return
        with open(self.path) as f:
            entries = json.load(f)
        for e in entries:
            owner, name = e["owner"], e["name"]
            try:
                value = self.aead.decrypt(base64.b64decode(e["nonce"]), base64.b64decode(e["ct"]),
                                          f"{owner}/{name}".encode()).decode()
            except Exception:  # noqa: BLE001 - a bad entry is skipped, by name only
                print(f"room-egress: secret {name} could not be read; put it again", file=sys.stderr, flush=True)
                continue
            self.values[(owner, name)] = (value, float(e.get("updated_at") or 0))

    def _load_plain(self) -> None:
        """Runtime mode: absent is empty (no put was ever acknowledged); unreadable refuses the start."""
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self.plain_path + ".tmp")  # a save cut short is never read
        try:
            with open(self.plain_path) as f:
                entries = json.load(f)
        except FileNotFoundError:
            return
        except (OSError, ValueError) as exc:
            raise RuntimeError(f"the runtime secret file could not be read ({type(exc).__name__})") from None
        values: dict[tuple[str, str], tuple[str, float]] = {}
        for e in entries if isinstance(entries, list) else [None]:
            if not (isinstance(e, dict) and isinstance(e.get("owner"), str) and isinstance(e.get("name"), str)
                    and valid_secret_value(e.get("value")) and isinstance(e.get("updated_at"), (int, float))
                    and not isinstance(e.get("updated_at"), bool)):
                raise RuntimeError("the runtime secret file has an entry this kit cannot read")
            values[(e["owner"], e["name"])] = (e["value"], float(e["updated_at"]))
        self.values = values

    def _save(self, values: dict[tuple[str, str], tuple[str, float]]) -> None:
        if self.plain_path:
            self._write(self.plain_path, [{"owner": owner, "name": name, "value": value, "updated_at": updated}
                                          for (owner, name), (value, updated) in sorted(values.items())])
            return
        if not self.path:
            return
        entries = []
        for (owner, name), (value, updated) in sorted(values.items()):
            nonce = os.urandom(12)
            ct = self.aead.encrypt(nonce, value.encode(), f"{owner}/{name}".encode())
            entries.append({"owner": owner, "name": name, "updated_at": updated,
                            "nonce": base64.b64encode(nonce).decode(), "ct": base64.b64encode(ct).decode()})
        self._write(self.path, entries)

    @staticmethod
    def _write(path: str, entries: list) -> None:
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(entries, f)
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    def put(self, owner: str, name: str, value: str) -> float:
        with self.lock:
            if (owner, name) not in self.values and sum(1 for o, _ in self.values if o == owner) >= SECRETS_PER_OWNER:
                raise OverflowError("secret_limit")
            now = time.time()
            values = {**self.values, (owner, name): (value, now)}
            self._save(values)
            self.values = values
            return now

    def get(self, owner: str, name: str) -> str | None:
        with self.lock:
            hit = self.values.get((owner, name))
        return hit[0] if hit else None

    def delete(self, owner: str, name: str) -> bool:
        """True when memory held the name. A persisting store saves either way, so a file that still
        holds a name memory lacks is rewritten without it."""
        with self.lock:
            found = (owner, name) in self.values
            values = {k: v for k, v in self.values.items() if k != (owner, name)}
            if found or self.persisting:
                self._save(values)
            self.values = values
            return found

    def names(self, owner: str) -> list[tuple[str, float]]:
        with self.lock:
            return sorted((n, u) for (o, n), (_, u) in self.values.items() if o == owner)


# ---------------------------------------------------------------- nftables

def nft_name(room_id: str) -> str:
    return "pool_room_egress_" + re.sub(r"[^A-Za-z0-9]", "_", room_id)


class Rules:
    """The nftables tables of this hotel. All changes go through apply()."""

    def __init__(self, room_id: str, room_nets: list[str], dns_port: int, http_port: int, tls_port: int,
                 run: Callable[[str], None] | None = None, bridges: list[str] | None = None):
        self.table = nft_name(room_id)
        self.room_nets = room_nets
        self.ports = (dns_port, http_port, tls_port)
        self.run = run or self._nft
        # The room bridges. With them known, a frame from a port that is not
        # bound yet is dropped instead of let through: a new room could send
        # with a neighbour's source address until its policy was applied.
        self.bridges = list(bridges or [])

    @staticmethod
    def _nft(script: str) -> None:
        r = subprocess.run(["nft", "-f", "-"], input=script, capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            raise RuntimeError(f"nft failed: {r.stderr.strip()[:500]}")

    def base(self, rooms: list[Room]) -> str:
        """Replace both tables in one transaction, with the elements of *rooms*."""
        dns, http, tls = self.ports
        t = self.table
        nets = ", ".join(self.room_nets)
        lines = [
            f"table ip {t} {{}}", f"delete table ip {t}",
            f"table bridge {t} {{}}", f"delete table bridge {t}",
            f"table ip {t} {{",
            f"  set rooms {{ type ipv4_addr; flags interval; elements = {{ {nets} }} }}",
            "  set open { type ipv4_addr; }",
            "  set named { type ipv4_addr; }",
            "  set allow { type ipv4_addr . ipv4_addr; flags interval; }",
            "  chain room_prerouting {",
            "    type nat hook prerouting priority dstnat - 5; policy accept;",
            "    ip saddr != @rooms return",
            "    ip saddr @open return",
            "    ip saddr . ip daddr @allow return",
            f"    meta l4proto {{ tcp, udp }} th dport 53 redirect to :{dns}",
            f"    ip saddr @named tcp dport 443 redirect to :{tls}",
            f"    ip saddr @named tcp dport 80 redirect to :{http}",
            "  }",
            "  chain room_forward {",
            "    type filter hook forward priority filter - 5; policy accept;",
            "    ip saddr != @rooms return",
            "    ip saddr @open return",
            "    ip saddr . ip daddr @allow return",
            "    counter drop",
            "  }",
            "}",
            f"table bridge {t} {{",
            "  set ports { type ifname; }",
            "  set bound { type ifname . ipv4_addr; }",
            "  set bound_mac { type ifname . ether_addr; }",
            "  chain room_guard {",
            "    type filter hook prerouting priority -300; policy accept;",
        ]
        if self.bridges:
            names = ", ".join(f'"{b}"' for b in self.bridges)
            lines += [
                f"    meta ibrname != {{ {names} }} return",  # other bridges on the host are not ours
                "    iifname != @ports drop",  # a room port with no policy yet sends nothing
            ]
        else:
            lines += ["    iifname != @ports return"]
        lines += [
            "    ether type ip6 drop",  # rooms have no IPv6; every rule below is IPv4
            "    iifname . ether saddr != @bound_mac drop",
            "    ether type ip iifname . ip saddr != @bound drop",
            "    ether type arp iifname . arp saddr ip != @bound drop",
            "  }",
            "}",
        ]
        for room in rooms:
            lines += self.elements("add", room)
        return "\n".join(lines) + "\n"

    def elements(self, verb: str, room: Room) -> list[str]:
        t, ip, p = self.table, room.ip, room.policy
        out: list[str] = []
        if p.mode == "internet":
            out.append(f"{verb} element ip {t} open {{ {ip} }}")
        if p.mode == "allowlist":
            if p.named:
                out.append(f"{verb} element ip {t} named {{ {ip} }}")
            if p.nets:
                out.append(f"{verb} element ip {t} allow {{ " + ", ".join(f"{ip} . {n}" for n in p.nets) + " }")
        if room.port:
            port = json.dumps(room.port)
            out.append(f"{verb} element bridge {t} ports {{ {port} }}")
            out.append(f"{verb} element bridge {t} bound {{ {port} . {ip} }}")
            out.append(f"{verb} element bridge {t} bound_mac {{ {port} . {room.mac} }}")
        return out

    def install(self, rooms: list[Room]) -> None:
        self.run(self.base(rooms))

    def change(self, old: Room | None, new: Room | None) -> None:
        lines = (self.elements("delete", old) if old else []) + (self.elements("add", new) if new else [])
        if lines:
            self.run("\n".join(lines) + "\n")


# ---------------------------------------------------------------- docker facts

def sh(argv: list[str], timeout: float = 30) -> str:
    r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(f"{shlex.join(argv[:4])}: {r.stderr.strip()[:300]}")
    return r.stdout


SYS_CLASS_NET = "/sys/class/net"

# A create storm keeps the room daemon busy: a docker answer can take many
# seconds. Wait long enough, but answer the API (its timeout is 120 s) before
# it gives up, so it sees a clear error and not a timeout.
DOCKER_TIMEOUT = 90.0


class _DockerConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._path)
        self.sock = sock


def host_link_name(ifindex: int, root: str | None = None) -> str | None:
    """The name of the host interface with *ifindex*, from sysfs."""
    root = root or SYS_CLASS_NET
    try:
        names = os.listdir(root)
    except OSError:
        return None
    for name in names:
        try:
            with open(os.path.join(root, name, "ifindex")) as f:
                if int(f.read().strip()) == ifindex:
                    return name
        except (OSError, ValueError):
            continue
    return None


class Docker:
    """Container facts from the room daemon's Engine API.

    One HTTP call on the daemon socket per question. The docker CLI costs a
    process start and a /_ping round trip per call, which adds up in a create
    storm (#298)."""

    def __init__(self, sock: str, timeout: float = DOCKER_TIMEOUT):
        self.sock, self.timeout = sock, timeout

    def _get(self, path: str):
        conn = _DockerConnection(self.sock, self.timeout)
        try:
            conn.request("GET", path)
            resp = conn.getresponse()
            body = resp.read()
        except (OSError, http.client.HTTPException) as exc:
            raise RuntimeError(f"docker GET {path.split('?')[0]}: {exc}") from None
        finally:
            conn.close()
        if resp.status != 200:
            raise RuntimeError(f"docker GET {path.split('?')[0]}: HTTP {resp.status} {body[:200]!r}")
        return json.loads(body)

    def facts(self, container_id: str) -> tuple[str, str, str | None]:
        """(ip, mac, host-side port name) of a running container with one network."""
        doc = self._get(f"/containers/{container_id}/json")
        state = doc.get("State") or {}
        settings = doc.get("NetworkSettings") or {}
        networks = settings.get("Networks") or {}
        # The first network by name, as the docker CLI template ranged them.
        first = networks[sorted(networks)[0]] if networks else {}
        ip, mac, netns = first.get("IPAddress") or "", first.get("MacAddress") or "", settings.get("SandboxKey") or ""
        if state.get("Running") is not True or not ip or not mac or not netns:
            raise RuntimeError(f"container {container_id[:12]} is not running with one network")
        ipaddress.IPv4Address(ip)
        port = None
        try:
            link = sh(["nsenter", "--net=" + netns, "ip", "-o", "link", "show", "eth0"])
            m = re.search(r"eth0@if(\d+):", link)
            if m:
                port = host_link_name(int(m.group(1)))
        except (RuntimeError, subprocess.SubprocessError, OSError):
            port = None
        return ip, mac, port

    def running(self) -> set[str]:
        return {c["Id"] for c in self._get("/containers/json")}


# ---------------------------------------------------------------- state

# Spec 2a (AB#894): at load, the docker list that keeps stored policies off
# gone rooms is asked this many times, this far apart, before the daemon gives
# up. A list error never drops the stored policies: the daemon exits with the
# state file as it was, and systemd (Restart=always) starts it again.
LOAD_LIST_TRIES = 60
LOAD_LIST_PAUSE_SECONDS = 1.0


class Table:
    """Rooms by address and by container. One lock for every change."""

    def __init__(self, rules: Rules, docker: Docker, state_path: str | None, on_change=None):
        self.rules, self.docker, self.state_path = rules, docker, state_path
        self.lock = threading.Lock()
        self.by_ip: dict[str, Room] = {}
        self.by_cid: dict[str, Room] = {}
        self.on_change = on_change or (lambda room: None)

    def load(self) -> None:
        rooms: list[Room] = []
        stored: list = []
        if self.state_path and os.path.exists(self.state_path):
            try:
                with open(self.state_path) as f:
                    stored = json.load(f)
                if not isinstance(stored, list):
                    raise ValueError("state is not a list")
            except (OSError, ValueError) as exc:
                print(f"room-egress: state not loaded: {exc}", file=sys.stderr, flush=True)
                stored = []
        for d in stored:
            # One room at a time: a room whose stored policy this build refuses
            # loses its network alone (no policy, no traffic), not every room
            # on the hotel.
            try:
                rooms.append(Room(d["container_id"], d["sandbox_id"], d["ip"], d["mac"], d.get("port"),
                                  Policy.parse(d["policy"]), d.get("applied_at", time.time()),
                                  d.get("owner", "")))
            except (ValueError, KeyError, TypeError) as exc:
                room = d.get("sandbox_id") if isinstance(d, dict) else None
                print(f"room-egress: room {room} not loaded: {exc}", file=sys.stderr, flush=True)
        if rooms:
            # After a room daemon restart the old rooms are gone; their
            # addresses must not carry a policy to new rooms.
            running = self._running_at_load()
            rooms = [r for r in rooms if r.container_id in running]
        with self.lock:
            self.rules.install(rooms)
            self.by_ip = {r.ip: r for r in rooms}
            self.by_cid = {r.container_id: r for r in rooms}

    def _running_at_load(self) -> set[str]:
        """The running containers, asked until docker answers (spec 2a, AB#894).

        Nothing is installed and nothing is served until then, so no room gets a
        policy it should not have, and the API cannot open a new room. A docker
        restart restarts this daemon too (PartOf), so the list can fail at load
        while docker comes back. Before, one failure dropped every stored policy
        for good: the next save wrote the table without them."""
        last: BaseException | None = None
        for attempt in range(LOAD_LIST_TRIES):
            try:
                return self.docker.running()
            except (RuntimeError, subprocess.SubprocessError, OSError, ValueError) as exc:
                last = exc
                if attempt == 0:
                    print(f"room-egress: docker list failed at load, retrying: {exc}", file=sys.stderr, flush=True)
            if attempt + 1 < LOAD_LIST_TRIES:
                time.sleep(LOAD_LIST_PAUSE_SECONDS)
        raise RuntimeError(f"docker list failed {LOAD_LIST_TRIES} times at load ({last}); "
                           "stored policies kept, exiting for a restart")

    def save(self) -> None:
        if not self.state_path:
            return
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump([{"container_id": r.container_id, "sandbox_id": r.sandbox_id, "ip": r.ip, "mac": r.mac,
                        "port": r.port, "policy": r.policy.document(), "applied_at": r.applied_at,
                        "owner": r.owner}
                       for r in self.by_cid.values()], f)
        os.replace(tmp, self.state_path)

    def put(self, container_id: str, sandbox_id: str, policy: Policy, owner: str = "") -> Room:
        ip, mac, port = self.docker.facts(container_id)
        if not port:
            # Without the host-side port the room is not in @ports, so the
            # guard that binds its source IP and MAC would skip it and a
            # raw-socket room could send as another room. Fail closed: the
            # API removes a guest whose policy cannot be applied.
            raise RuntimeError(f"container {container_id[:12]}: bridge port not found, room not admitted")
        with self.lock:
            old = self.by_cid.get(container_id)
            stale = self.by_ip.get(ip)
            new = Room(container_id, sandbox_id, ip, mac, port, policy, owner=owner)
            # A stale room on the same address (container gone, not yet
            # reaped) loses its elements in the same transaction.
            dropped = [r for r in (old, stale) if r is not None]
            lines: list[str] = []
            seen = set()
            for r in dropped:
                if id(r) not in seen:
                    seen.add(id(r))
                    lines += self.rules.elements("delete", r)
            lines += self.rules.elements("add", new)
            for r in dropped:
                self.by_cid.pop(r.container_id, None)
                self.by_ip.pop(r.ip, None)
            self._run(lines)
            self.by_cid[container_id] = new
            self.by_ip[ip] = new
            self.save()
        self.on_change(new)
        if dropped:
            # A switch, or an address that carried another room's policy:
            # flows that started under the old policy must not go on. A new
            # room on a free address has no such flow. Its only entries are
            # DNS redirects to the hotel resolver, which reads the policy on
            # each query. So a first apply skips the two conntrack scans
            # (#298: they ran on every create).
            flush_conntrack(ip)
        return new

    def forget(self, container_id: str) -> bool:
        with self.lock:
            room = self.by_cid.pop(container_id, None)
            if room is None:
                return False
            self.by_ip.pop(room.ip, None)
            self._run(self.rules.elements("delete", room))
            self.save()
        self.on_change(Room(room.container_id, room.sandbox_id, room.ip, room.mac, room.port, Policy("deny_all")))
        flush_conntrack(room.ip)
        return True

    def _run(self, lines: list[str]) -> None:
        """Run one element transaction. If the kernel table drifted from this
        table (an element is missing), install the whole table again from
        memory, which is the source of truth. Caller holds the lock."""
        if not lines:
            return
        try:
            self.rules.run("\n".join(lines) + "\n")
        except RuntimeError as exc:
            print(f"room-egress: element change failed, reinstalling the table: {exc}", file=sys.stderr, flush=True)
            raise_again = [r for r in lines if r.startswith("add ")]
            self.rules.install(list(self.by_cid.values()))
            if raise_again:
                # The new room is not in by_cid yet: add it now.
                self.rules.run("\n".join(raise_again) + "\n")

    def policy_of(self, ip: str) -> Policy | None:
        room = self.by_ip.get(ip)
        return room.policy if room else None

    def owner_of(self, ip: str) -> str:
        room = self.by_ip.get(ip)
        return room.owner if room else ""

    def reconcile(self) -> int:
        """Drop rooms whose container no longer runs."""
        running = self.docker.running()
        gone = [cid for cid in list(self.by_cid) if cid not in running]
        for cid in gone:
            self.forget(cid)
        return len(gone)


def flush_conntrack(ip: str) -> None:
    """Delete the room's conntrack entries, so a flow that started under the
    old policy (for example a DNS socket to a public resolver) cannot go on
    under the new one. Best effort: needs the conntrack tool."""
    for flag in ("-s", "-d"):
        try:
            subprocess.run(["conntrack", "-D", flag, ip], capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return


# ---------------------------------------------------------------- DNS

def dns_question(msg: bytes) -> tuple[str, int, int]:
    """(qname, qtype, end offset of the question) of a query."""
    if len(msg) < 12 or struct.unpack("!H", msg[4:6])[0] != 1:
        raise ValueError("one question expected")
    labels, i = [], 12
    while True:
        n = msg[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0:
            raise ValueError("compressed question")
        labels.append(msg[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
        if i > 270:
            raise ValueError("name too long")
    qtype = struct.unpack("!H", msg[i:i + 2])[0]
    return ".".join(labels).lower(), qtype, i + 4


def dns_reply(query: bytes, end: int, rcode: int) -> bytes:
    """A reply with no answer: the query id, the question, and *rcode*."""
    qid, flags = struct.unpack("!HH", query[:4])
    flags = 0x8000 | (flags & 0x7900) | 0x0080 | rcode  # QR, opcode+RD kept, RA
    return struct.pack("!HHHHHH", qid, flags, 1, 0, 0, 0) + query[12:end]


NXDOMAIN, REFUSED, SERVFAIL = 3, 5, 2


class Resolver:
    def __init__(self, table: Table, upstream: list[str]):
        self.table, self.upstream = table, upstream

    def decide(self, ip: str, query: bytes) -> bytes | None:
        """A local answer, b"" to drop a malformed query, or None to forward it upstream."""
        try:
            name, _qtype, end = dns_question(query)
        except (ValueError, IndexError, struct.error):
            return b""
        policy = self.table.policy_of(ip)
        if policy is None or policy.mode == "deny_all":
            return dns_reply(query, end, REFUSED)
        if policy.mode == "internet" or policy.allows_name(name):
            return None
        return dns_reply(query, end, NXDOMAIN)

    async def forward(self, query: bytes) -> bytes:
        loop = asyncio.get_running_loop()
        for server in self.upstream:
            fut: asyncio.Future = loop.create_future()

            class Once(asyncio.DatagramProtocol):
                def datagram_received(self, data, addr):
                    if not fut.done():
                        fut.set_result(data)

                def error_received(self, exc):
                    if not fut.done():
                        fut.set_exception(exc)

            transport, _ = await loop.create_datagram_endpoint(Once, remote_addr=(server, 53))
            try:
                transport.sendto(query)
                return await asyncio.wait_for(fut, 3.0)
            except (asyncio.TimeoutError, OSError):
                continue
            finally:
                transport.close()
        _, _, end = dns_question(query)
        return dns_reply(query, end, SERVFAIL)

    async def answer(self, ip: str, query: bytes) -> bytes:
        local = self.decide(ip, query)
        if local == b"":
            return b""
        return local if local is not None else await self.forward(query)


# Bounded concurrency and timeouts for the hotel DNS listeners. Without these,
# one room flooding UDP or opening slow TCP DNS sockets can grow tasks and
# sockets without end. Each bound is a room.env setting read once at start
# (egress_limits); a missing, empty or bad value keeps the default here.
# The defaults sit far above normal use: a room's resolver sends A and AAAA
# for each name, so even a 64-job parallel build has about 128 lookups in
# flight; 512 per room is 4x that. A query over the cap is dropped silently
# and the room's resolver retries, as it does for any lost UDP packet.
DNS_UDP_GLOBAL_MAX = 8192      # ROOM_EGRESS_DNS_UDP_MAX
DNS_UDP_PER_ROOM_MAX = 512     # ROOM_EGRESS_DNS_UDP_PER_ROOM
DNS_TCP_GLOBAL_MAX = 2048      # ROOM_EGRESS_DNS_TCP_MAX
DNS_TCP_PER_ROOM_MAX = 128     # ROOM_EGRESS_DNS_TCP_PER_ROOM
DNS_TCP_HEAD_TIMEOUT = 30.0    # unchanged from before: idle wait for the next query on a TCP DNS socket
DNS_TCP_READ_TIMEOUT = 30.0    # ROOM_EGRESS_DNS_TCP_READ_TIMEOUT_SECONDS: query body after its length, and the reply drain
# Resolver.forward gives each upstream 3 s, so a real answer comes well inside
# 30 s; this outer bound only ends a query that would otherwise never end.
DNS_QUERY_TIMEOUT = 30.0       # ROOM_EGRESS_DNS_QUERY_TIMEOUT_SECONDS


class DNSGate:
    """Bounded global + per-room concurrency counter for DNS queries/connections."""

    def __init__(self, global_max: int, per_room_max: int):
        self.global_max = max(1, int(global_max))
        self.per_room_max = max(1, int(per_room_max))
        self.total = 0
        self.by_ip: dict[str, int] = {}

    def try_acquire(self, ip: str) -> bool:
        if self.total >= self.global_max:
            return False
        cur = self.by_ip.get(ip, 0)
        if cur >= self.per_room_max:
            return False
        self.total += 1
        self.by_ip[ip] = cur + 1
        return True

    def release(self, ip: str) -> None:
        if self.total > 0:
            self.total -= 1
        cur = self.by_ip.get(ip, 0) - 1
        if cur <= 0:
            self.by_ip.pop(ip, None)
        else:
            self.by_ip[ip] = cur


class DNSUDP(asyncio.DatagramProtocol):
    def __init__(
        self,
        resolver: Resolver,
        *,
        gate: DNSGate | None = None,
        query_timeout: float = DNS_QUERY_TIMEOUT,
    ):
        self.resolver = resolver
        self.gate = gate if gate is not None else DNSGate(DNS_UDP_GLOBAL_MAX, DNS_UDP_PER_ROOM_MAX)
        self.query_timeout = query_timeout
        self._tasks: set[asyncio.Task] = set()
        self.dropped = 0

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        ip = addr[0]
        if not self.gate.try_acquire(ip):
            self.dropped += 1
            return

        async def go():
            try:
                out = await asyncio.wait_for(self.resolver.answer(ip, data), self.query_timeout)
                if out and not self.transport.is_closing():
                    self.transport.sendto(out, addr)
            except (asyncio.TimeoutError, OSError):
                pass
            finally:
                self.gate.release(ip)

        try:
            task = asyncio.ensure_future(go())
        except Exception:
            self.gate.release(ip)
            raise
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)


async def dns_tcp(
    resolver: Resolver,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    gate: DNSGate | None = None,
    head_timeout: float = DNS_TCP_HEAD_TIMEOUT,
    body_timeout: float = DNS_TCP_READ_TIMEOUT,
    query_timeout: float = DNS_QUERY_TIMEOUT,
):
    peer = writer.get_extra_info("peername")
    ip = peer[0] if peer else ""
    acquired = False
    if gate is not None:
        if not gate.try_acquire(ip):
            writer.close()
            return
        acquired = True
    try:
        while True:
            head = await asyncio.wait_for(reader.readexactly(2), head_timeout)
            length = struct.unpack("!H", head)[0]
            if length == 0:
                break
            query = await asyncio.wait_for(reader.readexactly(length), body_timeout)
            out = await asyncio.wait_for(resolver.answer(ip, query), query_timeout)
            if not out:
                break
            writer.write(struct.pack("!H", len(out)) + out)
            await asyncio.wait_for(writer.drain(), body_timeout)
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError):
        pass
    finally:
        if acquired and gate is not None:
            gate.release(ip)
        writer.close()


# ---------------------------------------------------------------- proxy

def tls_sni(hello: bytes) -> str | None:
    """The server name from a TLS ClientHello handshake message, or None."""
    try:
        if hello[0] != 1:
            return None
        i = 4 + 2 + 32
        i += 1 + hello[i]
        i += 2 + struct.unpack("!H", hello[i:i + 2])[0]
        i += 1 + hello[i]
        end = i + 2 + struct.unpack("!H", hello[i:i + 2])[0]
        i += 2
        while i + 4 <= end:
            etype, elen = struct.unpack("!HH", hello[i:i + 4])
            i += 4
            if etype == 0:
                j = i + 2
                while j + 3 <= i + elen:
                    ntype, nlen = hello[j], struct.unpack("!H", hello[j + 1:j + 3])[0]
                    if ntype == 0:
                        return hello[j + 3:j + 3 + nlen].decode("ascii").lower()
                    j += 3 + nlen
                return None
            i += elen
    except (IndexError, struct.error, UnicodeDecodeError):
        return None
    return None


async def read_client_hello(reader: asyncio.StreamReader) -> tuple[bytes, bytes]:
    """(raw bytes read, handshake message). Reads TLS records until the whole
    ClientHello is in hand (it may span records)."""
    raw, hs = b"", b""
    while True:
        head = await reader.readexactly(5)
        if head[0] != 22:
            raise ValueError("not a TLS handshake")
        body = await reader.readexactly(struct.unpack("!H", head[3:5])[0])
        raw += head + body
        hs += body
        if len(hs) >= 4:
            need = 4 + int.from_bytes(hs[1:4], "big")
            if need > 65536:
                raise ValueError("ClientHello too large")
            if len(hs) >= need:
                return raw, hs[:need]


async def read_http_head(reader: asyncio.StreamReader) -> tuple[bytes, str | None]:
    raw = await reader.readuntil(b"\r\n\r\n")
    if len(raw) > 32768:
        raise ValueError("header too large")
    host = None
    for line in raw.split(b"\r\n")[1:]:
        k, _, v = line.partition(b":")
        if k.strip().lower() == b"host":
            host = v.strip().decode("ascii", "replace").lower()
            if host.startswith("["):
                return raw, None
            host = host.rsplit(":", 1)[0] if ":" in host else host
            break
    return raw, host


def public_ipv4(addr: str) -> bool:
    ip = ipaddress.ip_address(addr)
    return ip.version == 4 and ip.is_global


async def resolve_ipv4(name: str, port: int) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(name, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
    return [i[4][0] for i in infos]


HOP_HEADERS = frozenset({b"connection", b"keep-alive", b"proxy-connection", b"proxy-authorization", b"te", b"upgrade"})


_HEAD_CONTROL = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")
_HEADER_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
CREDENTIAL_METHODS = frozenset({b"GET", b"HEAD", b"POST", b"PUT", b"PATCH", b"DELETE", b"OPTIONS"})


def credential_head_refusal(head: bytes, name: str) -> str | None:
    """Why this request head must not get a credential, or None.

    A request that gets a credential must be plain, so that this proxy and
    the upstream read the same head: CRLF line ends only, no control bytes,
    no folded lines, token header names, one Host equal to the bound name,
    an origin-form target, a known method."""
    if not head.endswith(b"\r\n\r\n"):
        return "malformed request head"
    body = head[:-4]
    if _HEAD_CONTROL.search(body.replace(b"\r\n", b"")):
        return "control byte in request head"
    lines = body.split(b"\r\n")
    parts = lines[0].split(b" ")
    if len(parts) != 3:
        return "malformed request line"
    if parts[0] not in CREDENTIAL_METHODS:
        return "method not allowed with a credential"
    if not parts[1].startswith(b"/") or parts[1].startswith(b"//"):
        return "path must start with a single /"
    if parts[2] not in (b"HTTP/1.1", b"HTTP/1.0"):
        return "HTTP version must be 1.1 or 1.0"
    hosts, lengths, encodings, expects = [], [], [], []
    for ln in lines[1:]:
        if not ln or ln[:1] in (b" ", b"\t") or b":" not in ln:
            return "malformed header line"
        key, value = ln.split(b":", 1)
        if not _HEADER_NAME.fullmatch(key):
            return "malformed header name"
        key, value = key.lower(), value.strip(b" \t")
        if key == b"host":
            hosts.append(value.decode("ascii", "replace").lower())
        elif key == b"content-length":
            lengths.append(value)
        elif key == b"transfer-encoding":
            encodings.append(value.lower())
        elif key == b"expect":
            expects.append(value.lower())
    if name.endswith(".") or len(hosts) != 1 or hosts[0] not in (name, name + ":80"):
        return "Host header must name the bound host once"
    # One body framing that every server reads the same way.
    if len(lengths) > 1 or (lengths and not lengths[0].isdigit()):
        return "Content-Length must be one number"
    if encodings and (lengths or encodings != [b"chunked"] or parts[2] != b"HTTP/1.1"):
        return "Transfer-Encoding must be chunked alone, on HTTP/1.1, without Content-Length"
    if expects and expects != [b"100-continue"]:
        return "Expect must be 100-continue"
    return None


def _header_key(name: bytes) -> bytes:
    # Some servers read "_" as "-" in a header name, so X_Api_Key can reach them as X-Api-Key.
    return name.strip().lower().replace(b"_", b"-")


def add_credential(head: bytes, header: str, value: str) -> bytes:
    """The request head with *header* set to *value*.

    The room's own header of that name and the hop-by-hop headers go. The
    upstream closes after one answer (Connection: close), so the next request
    on the connection cannot go up without the credential check."""
    lines = head[:-4].split(b"\r\n") if head.endswith(b"\r\n\r\n") else head.split(b"\r\n")
    drop = {_header_key(h) for h in HOP_HEADERS} | {_header_key(header.encode())}
    kept = [lines[0]] + [ln for ln in lines[1:] if ln and _header_key(ln.split(b":", 1)[0]) not in drop]
    kept += [header.encode() + b": " + value.encode(), b"Connection: close"]
    return b"\r\n".join(kept) + b"\r\n\r\n"


def http_error(status: int, reason: str, text: str) -> bytes:
    body = (text + "\n").encode()
    return (f"HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n").encode() + body


# One room may hold this many proxy connections at once. The daemon serves
# DNS and the proxy for every room on the hotel; without a cap one room could
# use every file descriptor it has.
PROXY_PER_ROOM_MAX = 256
# Idle timeout for a proxied tunnel, counted over both directions so a one-way
# stream (SSE, a long download) stays open. 0 (the default) is off: an idle SSH,
# websocket or database connection out of a room is normal and stays open, as
# before. ROOM_EGRESS_IDLE_TIMEOUT_SECONDS in room.env turns it on.
PROXY_IDLE_TIMEOUT = 0.0


def _env_int(env, key: str, default: int) -> int:
    try:
        n = int(str(env.get(key, "")).strip() or default)
    except (TypeError, ValueError):
        return default
    return n if n >= 1 else default


def _env_seconds(env, key: str, default: float, *, zero_ok: bool = False) -> float:
    try:
        n = float(str(env.get(key, "")).strip() or default)
    except (TypeError, ValueError):
        return default
    if n != n or n in (float("inf"), float("-inf")):
        return default
    if n == 0 and zero_ok:
        return 0.0
    return n if n > 0 else default


def egress_limits(env) -> dict:
    """The DNS bounds and proxy idle timeout from room.env; a bad value keeps the default."""
    return {
        "DNS_UDP_GLOBAL_MAX": _env_int(env, "ROOM_EGRESS_DNS_UDP_MAX", DNS_UDP_GLOBAL_MAX),
        "DNS_UDP_PER_ROOM_MAX": _env_int(env, "ROOM_EGRESS_DNS_UDP_PER_ROOM", DNS_UDP_PER_ROOM_MAX),
        "DNS_TCP_GLOBAL_MAX": _env_int(env, "ROOM_EGRESS_DNS_TCP_MAX", DNS_TCP_GLOBAL_MAX),
        "DNS_TCP_PER_ROOM_MAX": _env_int(env, "ROOM_EGRESS_DNS_TCP_PER_ROOM", DNS_TCP_PER_ROOM_MAX),
        "DNS_TCP_READ_TIMEOUT": _env_seconds(env, "ROOM_EGRESS_DNS_TCP_READ_TIMEOUT_SECONDS", DNS_TCP_READ_TIMEOUT),
        "DNS_QUERY_TIMEOUT": _env_seconds(env, "ROOM_EGRESS_DNS_QUERY_TIMEOUT_SECONDS", DNS_QUERY_TIMEOUT),
        "PROXY_IDLE_TIMEOUT": _env_seconds(env, "ROOM_EGRESS_IDLE_TIMEOUT_SECONDS", PROXY_IDLE_TIMEOUT, zero_ok=True),
    }


def _abort_writer(w) -> None:
    try:
        w.transport.abort()
    except Exception:  # noqa: BLE001 - closing is best effort
        pass


class Proxy:
    def __init__(self, table: Table, resolve=resolve_ipv4, addr_ok=public_ipv4, secrets: SecretStore | None = None,
                 tls_context: ssl.SSLContext | None = None, tls_port: int = 443, per_room_max: int = PROXY_PER_ROOM_MAX,
                 idle_timeout: float | None = None):
        self.table = table
        self.resolve, self.addr_ok = resolve, addr_ok
        # Credentials (#304): plain HTTP from the room, TLS to the host.
        self.secrets = secrets
        self.tls_context = tls_context
        self.tls_port = tls_port
        self.lock = threading.Lock()
        self.active: dict[str, set] = {}  # room ip -> {(name, port, writer, upstream writer)}
        self.per_room_max = per_room_max
        self.pending: dict[str, int] = {}  # room ip -> connections being handled
        self._loop: asyncio.AbstractEventLoop | None = None
        self.idle_timeout: float = PROXY_IDLE_TIMEOUT if idle_timeout is None else idle_timeout

    def admit(self, ip: str) -> bool:
        """Take one connection slot for ip; False when the room is at its cap."""
        with self.lock:
            n = self.pending.get(ip, 0)
            if n >= self.per_room_max:
                return False
            self.pending[ip] = n + 1
            return True

    def release(self, ip: str) -> None:
        with self.lock:
            n = self.pending.get(ip, 0) - 1
            if n <= 0:
                self.pending.pop(ip, None)
            else:
                self.pending[ip] = n

    def recheck(self, room: Room) -> None:
        """After a policy change, close this room's connections the new policy does not allow."""
        with self.lock:
            conns = list(self.active.get(room.ip, ()))
            default_loop = self._loop
        try:
            running_loop = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None
        for item in conns:
            name, conn_port, w1, w2 = item
            if not room.policy.allows_name(name, conn_port):
                for w in (w1, w2):
                    w_loop = getattr(w, "_loop", None) or default_loop
                    if w_loop is not None and not w_loop.is_closed() and w_loop is not running_loop:
                        try:
                            w_loop.call_soon_threadsafe(_abort_writer, w)
                        except RuntimeError:
                            pass
                    else:
                        _abort_writer(w)

    async def handle(self, reader, writer, port: int, tls: bool):
        loop = asyncio.get_running_loop()
        with self.lock:
            self._loop = loop
        ip = writer.get_extra_info("peername")[0]
        up_w = None
        if not self.admit(ip):
            try:
                if not tls:
                    writer.write(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                writer.close()
            except Exception:  # noqa: BLE001
                pass
            return
        try:
            if tls:
                first, hello = await asyncio.wait_for(read_client_hello(reader), 15)
                name = tls_sni(hello)
            else:
                first, name = await asyncio.wait_for(read_http_head(reader), 15)
            policy = self.table.policy_of(ip)
            if not name or policy is None or not policy.allows_name(name, port):
                if not tls:
                    writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            tls_args: dict = {}
            up_port = port  # the room's port stays the policy port; a credential goes upstream over TLS
            cred = None if tls else policy.credential_for(name)
            if cred is not None:
                # The value is read now, so a rotation takes effect on the
                # next request. Only the secret name appears in any answer.
                header, secret = cred
                value = self.secrets.get(self.table.owner_of(ip), secret) if self.secrets else None
                if value is None:
                    writer.write(http_error(502, "Bad Gateway", f"credential {secret} is not set on this hotel"))
                    return
                refusal = credential_head_refusal(first, name)
                if refusal is not None:
                    writer.write(http_error(400, "Bad Request", refusal))
                    return
                first = add_credential(first, header, value)
                up_port = self.tls_port
                if self.tls_context is None:
                    self.tls_context = ssl.create_default_context()  # system CA store, hostname check on
                tls_args = {"ssl": self.tls_context, "server_hostname": name}
            # Connect to the address of the name the room asked for, never to
            # the address the room used. No private or local answers.
            addrs = [a for a in await self.resolve(name, up_port) if self.addr_ok(a)]
            if not addrs:
                return
            try:
                up_r, up_w = await asyncio.wait_for(asyncio.open_connection(addrs[0], up_port, **tls_args), 15)
            except (OSError, asyncio.TimeoutError):
                if cred is not None:
                    writer.write(http_error(502, "Bad Gateway", f"TLS to {name} failed"))
                raise
            item = (name, port, writer, up_w)
            with self.lock:
                self.active.setdefault(ip, set()).add(item)
            try:
                # A switch between the policy read and the registration above
                # is caught here.
                if not (self.table.policy_of(ip) or Policy("deny_all")).allows_name(name, port):
                    return
                up_w.write(first)
                activity = [time.monotonic()]
                await asyncio.gather(
                    pipe(reader, up_w, idle_timeout=self.idle_timeout, activity=activity),
                    pipe(up_r, writer, idle_timeout=self.idle_timeout, activity=activity),
                )
            finally:
                with self.lock:
                    self.active.get(ip, set()).discard(item)
        except (OSError, ValueError, asyncio.IncompleteReadError, asyncio.TimeoutError, asyncio.LimitOverrunError):
            pass
        finally:
            self.release(ip)
            for w in (writer, up_w):
                if w is not None:
                    try:
                        w.close()
                    except Exception:  # noqa: BLE001
                        pass


async def pipe(
    src: asyncio.StreamReader,
    dst: asyncio.StreamWriter,
    *,
    idle_timeout: float = PROXY_IDLE_TIMEOUT,
    activity: list[float] | None = None,
):
    """Copy bytes from *src* to *dst* until EOF or bidirectional idle timeout.

    When both halves share *activity*, traffic in either direction keeps the
    tunnel alive so asymmetric streams (e.g. SSE or large downloads) are never
    half-closed prematurely.
    """
    shared = activity if activity is not None else [time.monotonic()]
    use_timeout = idle_timeout is not None and idle_timeout > 0
    try:
        while True:
            if use_timeout:
                remaining = idle_timeout - (time.monotonic() - shared[0])
                if remaining <= 0:
                    try:
                        dst.close()
                    except Exception:  # noqa: BLE001
                        pass
                    break
                try:
                    data = await asyncio.wait_for(src.read(65536), remaining)
                except asyncio.TimeoutError:
                    if time.monotonic() - shared[0] >= idle_timeout:
                        try:
                            dst.close()
                        except Exception:  # noqa: BLE001
                            pass
                        break
                    continue
            else:
                data = await src.read(65536)
            if not data:
                break
            shared[0] = time.monotonic()
            dst.write(data)
            if use_timeout:
                await asyncio.wait_for(dst.drain(), idle_timeout)
            else:
                await dst.drain()
    except (OSError, asyncio.CancelledError, asyncio.TimeoutError):
        pass
    finally:
        try:
            dst.write_eof()
        except (OSError, RuntimeError):
            pass


# ---------------------------------------------------------------- control socket

class Control(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "room-egress"

    def log_message(self, *args):
        pass

    def address_string(self):
        return "control"

    def reply(self, status: int, doc) -> None:
        body = canonical(doc)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        table: Table = self.server.table
        if self.path == "/health":
            return self.reply(200, {"status": "ok", "rooms": len(table.by_cid)})
        sp = self.secret_path()
        if sp and not sp[1]:
            return self.reply(200, {"secrets": [{"name": n, "updated_at": iso(u)}
                                                for n, u in self.server.secrets.names(sp[0])]})
        if self.path == "/rooms":
            with table.lock:
                rooms = [{"container_id": r.container_id, "sandbox_id": r.sandbox_id, "ip": r.ip, "port": r.port,
                          "policy": r.policy.document(), "policy_sha256": policy_sha256(r.policy.document()),
                          "applied_at": r.applied_at} for r in table.by_cid.values()]
            return self.reply(200, {"rooms": rooms})
        return self.reply(404, {"error": {"code": "not_found", "message": self.path}})

    def secret_path(self):
        """(owner, name or None) of /secrets/<owner>[/<NAME>], or None."""
        m = re.fullmatch(r"/secrets/([0-9a-f]{64})(?:/([A-Z][A-Z0-9_]{0,63}))?", self.path)
        return (m.group(1), m.group(2)) if m else None

    def put_secret(self, owner: str, name: str):
        store: SecretStore = self.server.secrets
        try:
            doc = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            value = doc.get("value")
        except (ValueError, AttributeError):
            value = None
        if not valid_secret_value(value):
            # No part of the body goes into the answer.
            return self.reply(400, {"error": {"code": "invalid_secret_value",
                                              "message": "value must be 1 to 8192 visible ASCII characters"}})
        try:
            updated = store.put(owner, name, value)
        except OverflowError:
            return self.reply(409, {"error": {"code": "secret_limit",
                                              "message": f"at most {SECRETS_PER_OWNER} secrets for each owner"}})
        except OSError as exc:
            return self.secret_store_failed(exc)
        return self.reply(200, {"name": name, "updated_at": iso(updated)})

    def secret_store_failed(self, exc: OSError):
        # The store kept its old state; the caller retries. The type name only: a path is no secret, but
        # nothing from the store goes out.
        print(f"room-egress: secret store save failed ({type(exc).__name__})", file=sys.stderr, flush=True)
        return self.reply(500, {"error": {"code": "secret_store_failed",
                                          "message": "the secret store could not save; nothing changed, try again"}})

    def do_PUT(self):
        sp = self.secret_path()
        if sp and sp[1]:
            return self.put_secret(*sp)
        m = re.fullmatch(r"/rooms/([0-9a-f]{12,64})", self.path)
        if not m:
            return self.reply(404, {"error": {"code": "not_found", "message": self.path}})
        try:
            doc = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            policy = Policy.parse(doc.get("policy") or {})
        except (ValueError, AttributeError) as exc:
            return self.reply(400, {"error": {"code": "invalid_policy", "message": str(exc)}})
        owner = doc.get("owner") or ""
        if owner and not (isinstance(owner, str) and OWNER_HASH.match(owner)):
            return self.reply(400, {"error": {"code": "invalid_owner", "message": "owner must be a sha256 hex"}})
        try:
            room = self.server.table.put(m.group(1), str(doc.get("sandbox_id") or ""), policy, owner)
        except (RuntimeError, subprocess.SubprocessError, OSError, ValueError) as exc:
            return self.reply(502, {"error": {"code": "apply_failed", "message": str(exc)[:400]}})
        pdoc = room.policy.document()
        return self.reply(200, {"container_id": room.container_id, "ip": room.ip, "port_bound": room.port is not None,
                                "policy": pdoc, "policy_sha256": policy_sha256(pdoc),
                                "applied_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(room.applied_at))})

    def do_DELETE(self):
        sp = self.secret_path()
        if sp and sp[1]:
            try:
                found = self.server.secrets.delete(*sp)
            except OSError as exc:
                return self.secret_store_failed(exc)
            if not found:
                return self.reply(404, {"error": {"code": "secret_not_found", "message": "no such secret"}})
            return self.reply(200, {"deleted": True})
        m = re.fullmatch(r"/rooms/([0-9a-f]{12,64})", self.path)
        if not m:
            return self.reply(404, {"error": {"code": "not_found", "message": self.path}})
        try:
            found = self.server.table.forget(m.group(1))
        except (RuntimeError, OSError) as exc:
            return self.reply(502, {"error": {"code": "apply_failed", "message": str(exc)[:400]}})
        return self.reply(200, {"forgotten": found})


def iso(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


class ControlServer(ThreadingMixIn, UnixStreamServer):
    daemon_threads = True
    # Every create calls this socket. The socketserver default backlog is 5:
    # in a create storm a full backlog makes a client connect fail at once
    # (EAGAIN on a Unix socket), not wait.
    request_queue_size = 1024
    secrets: SecretStore = SecretStore()


# ---------------------------------------------------------------- main

def read_env(path: str) -> dict[str, str]:
    out: dict[str, str] = {}
    with open(path) as f:
        for line in f:
            k, sep, v = line.strip().partition("=")
            if sep and re.fullmatch(r"[A-Z_][A-Z0-9_]*", k):
                out[k] = v.strip().strip('"')
    return out


def room_networks(env: dict[str, str]) -> list[tuple[str, str]]:
    """(network CIDR, gateway address) of the main bridge and every room network."""
    main = ipaddress.ip_interface(env["ROOM_BRIDGE_CIDR"])
    out = [(str(main.network), str(main.ip))]
    for cidr in env.get("ROOM_NETS", "").split():
        net = ipaddress.ip_network(cidr, strict=False)
        out.append((str(net), str(net.network_address + 1)))
    return out


def room_bridges(env: dict[str, str]) -> list[str]:
    """The main bridge and one bridge per room network, as room-net.sh names them."""
    prefix = env.get("ROOM_NET_BRIDGE_PREFIX", "rmnet")
    return [env["ROOM_BRIDGE"]] + [f"{prefix}{i}" for i in range(len(env.get("ROOM_NETS", "").split()))]


def rules_for(env: dict[str, str], ports: tuple[int, int, int], run: Callable[[str], None] | None = None) -> Rules:
    """The hotel's rules from its room.env: every room network and every room
    bridge. The bridges turn the port guard from "return" into "drop", so the
    daemon must name them; a test drives this from an env, main() from the file."""
    return Rules(env["ROOM_ID"], [n for n, _ in room_networks(env)], *ports, run=run, bridges=room_bridges(env))


def bound_socket(kind: int, addr: str, port: int) -> socket.socket:
    s = socket.socket(socket.AF_INET, kind)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_IP, IP_FREEBIND, 1)  # the bridge may not exist yet
    s.bind((addr, port))
    s.setblocking(False)
    return s


async def serve(table: Table, proxy: Proxy, resolver: Resolver, gateways: list[str], ports: tuple[int, int, int]):
    loop = asyncio.get_running_loop()
    proxy._loop = loop
    dns_port, http_port, tls_port = ports
    udp_gate = DNSGate(DNS_UDP_GLOBAL_MAX, DNS_UDP_PER_ROOM_MAX)
    tcp_gate = DNSGate(DNS_TCP_GLOBAL_MAX, DNS_TCP_PER_ROOM_MAX)
    for gw in gateways:
        await loop.create_datagram_endpoint(
            lambda: DNSUDP(resolver, gate=udp_gate, query_timeout=DNS_QUERY_TIMEOUT),
            sock=bound_socket(socket.SOCK_DGRAM, gw, dns_port),
        )
        for port, handler in ((dns_port, lambda r, w: dns_tcp(resolver, r, w, gate=tcp_gate,
                                                                     body_timeout=DNS_TCP_READ_TIMEOUT,
                                                                     query_timeout=DNS_QUERY_TIMEOUT)),
                              (http_port, lambda r, w: proxy.handle(r, w, 80, False)),
                              (tls_port, lambda r, w: proxy.handle(r, w, 443, True))):
            s = bound_socket(socket.SOCK_STREAM, gw, port)
            s.listen(1024)
            await asyncio.start_server(handler, sock=s, limit=65536)
    while True:
        await asyncio.sleep(15)
        try:
            await loop.run_in_executor(None, table.reconcile)
        except Exception as exc:  # noqa: BLE001 - keep serving; log and retry next tick
            print(f"room-egress: reconcile failed: {exc}", file=sys.stderr, flush=True)


def open_secret_store(persist: bool, runtime: bool, state_dir: str, environ=os.environ,
                      swaps: str = "/proc/swaps", fs_type=statfs_type, run_root: str = "/run") -> SecretStore:
    """The store the config asks for. RuntimeError, before any secret file is touched, when runtime mode
    is asked for and its checks fail, or when it is asked for beside an on-disk store."""
    if runtime:
        if persist:
            raise RuntimeError("ROOM_SECRETS_RUNTIME=1 needs ROOM_SECRETS_PERSIST=0")
        return SecretStore(plain_path=runtime_secret_path(environ, swaps, fs_type))
    remove_runtime_leftovers(environ, run_root)
    return SecretStore(os.path.join(state_dir, "secrets.json") if persist else None,
                       os.path.join(state_dir, "secrets.key"))


def main() -> int:
    env = read_env(os.environ.get("ROOM_ENV", "/etc/pool-room/room.env"))
    ports = (int(os.environ.get("ROOM_EGRESS_DNS_PORT", DNS_PORT_DEFAULT)),
             int(os.environ.get("ROOM_EGRESS_HTTP_PORT", HTTP_PORT_DEFAULT)),
             int(os.environ.get("ROOM_EGRESS_TLS_PORT", TLS_PORT_DEFAULT)))
    nets = room_networks(env)
    sock_path = os.environ.get("ROOM_EGRESS_SOCKET", "/run/pool-room-egress/control.sock")
    run_dir = os.path.dirname(sock_path)
    os.makedirs(run_dir, mode=0o750, exist_ok=True)
    rules = rules_for(env, ports)
    docker = Docker(os.environ.get("ROOM_DOCKER_SOCK", "/run/pool-room/docker.sock"))
    proxy_box: list[Proxy] = []
    table = Table(rules, docker, os.path.join(run_dir, "state.json"),
                  on_change=lambda room: proxy_box and proxy_box[0].recheck(room))
    table.load()
    # Secrets (#304). ROOM_SECRETS_PERSIST=0 (sealed hotels): memory only, or with ROOM_SECRETS_RUNTIME=1
    # (G4) also the runtime directory's file. An old kit ignores ROOM_SECRETS_RUNTIME and stays memory only.
    state_dir = os.environ.get("ROOM_EGRESS_STATE_DIR", "/var/lib/pool-room-egress")
    persist = env.get("ROOM_SECRETS_PERSIST", "1") != "0"
    runtime = env.get("ROOM_SECRETS_RUNTIME", "0") == "1"
    global SECRETS_PER_OWNER
    SECRETS_PER_OWNER = secrets_per_owner(env)
    # DNS bounds and the opt-in proxy idle timeout (RK-14): room.env first, then the unit's environment.
    globals().update(egress_limits({**os.environ, **{k: v for k, v in env.items() if v}}))
    try:
        secrets = open_secret_store(persist, runtime, state_dir)
    except RuntimeError as exc:
        print(f"room-egress: not starting: {exc}", file=sys.stderr, flush=True)
        return 1
    proxy = Proxy(table, secrets=secrets)
    proxy_box.append(proxy)
    resolver = Resolver(table, env.get("ROOM_DNS", "1.1.1.1").split())
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    ctl = ControlServer(sock_path, Control)
    ctl.table = table
    ctl.secrets = secrets
    group = os.environ.get("ROOM_EGRESS_GROUP", "poolroom")
    try:
        os.chown(sock_path, 0, grp.getgrnam(group).gr_gid)
        os.chown(run_dir, 0, grp.getgrnam(group).gr_gid)
    except KeyError:
        pass
    os.chmod(sock_path, 0o660)
    threading.Thread(target=ctl.serve_forever, daemon=True).start()
    print(f"room-egress: table {rules.table}, {len(table.by_cid)} rooms, networks {[n for n, _ in nets]}", flush=True)
    asyncio.run(serve(table, proxy, resolver, [gw for _, gw in nets], ports))
    return 0


if __name__ == "__main__":
    sys.exit(main())
