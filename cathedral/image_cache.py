"""Guest side of the host pull-through image cache (reboot-proof image store, phase 1).

docs/REBOOT_PROOF_IMAGE_STORE.md section 4. The sealed guest's image store is on a scratch
disk whose key is made at each boot, so every guest restart starts with no images. The host
runs one pull-through cache per upstream registry (room-kit/sealed/image-cache.sh). The hotel
API pulls an image from that cache, and only ever BY DIGEST:

- a digest ref uses its own digest; a tag is resolved at the real registry first
  (DockerClient.resolve_digest), never at the cache, so the host cannot choose what a tag means;
- dockerd checks every manifest, config and layer against its digest, so a host that changes
  one byte gets a refused pull (counted as a mismatch, with an ALERT line);
- a pull with a registry login never uses the cache (phase 1): private images stay direct;
- any cache failure (refused, timed out, mismatch, a tag that does not resolve) falls back to
  the normal pull path. A create never fails because of the cache.

The cache endpoints come from the measured room.env (ROOM_IMAGE_CACHE ->
CATHEDRAL_SANDBOX_IMAGE_CACHE), "ghcr.io=10.215.255.254:5101 docker.io=10.215.255.254:5102".
"""

from __future__ import annotations

import os
import re
import selectors
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any, Mapping

HUB = "docker.io"
_HUB_ALIASES = ("docker.io", "index.docker.io", "registry-1.docker.io")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
# One entry: registry host = IPv4:port. Plain HTTP on the guest-host link only; no path, no login.
_ENTRY = re.compile(
    r"^(?P<registry>[a-z0-9]([a-z0-9.-]*[a-z0-9])?)="
    r"(?P<endpoint>(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9]):[1-9][0-9]{0,4})$"
)
# dockerd's words for an object whose bytes do not match its digest. A host that serves
# changed bytes is hostile or broken: that is an alert, not just a fallback.
MISMATCH = re.compile(
    r"verification failed|digest did not match|did not match digest|unexpected digest|digest mismatch"
    r"|invalid checksum digest",
    re.IGNORECASE,
)
IDLE_TIMEOUT_DEFAULT_S = 120.0
TOTAL_TIMEOUT_DEFAULT_S = 600.0
RESOLVE_TIMEOUT_DEFAULT_S = 15.0


def parse_endpoints(raw: str | None) -> dict[str, str]:
    """"ghcr.io=10.0.0.1:5101 docker.io=10.0.0.1:5102" -> {"ghcr.io": "10.0.0.1:5101", ...}.

    Any entry that does not parse turns the whole cache off ({}): a half-read config must
    not send pulls somewhere unexpected. Hub aliases map to "docker.io".
    """
    out: dict[str, str] = {}
    for item in (raw or "").split():
        m = _ENTRY.match(item)
        if m is None or int(m.group("endpoint").rsplit(":", 1)[1]) > 65535:
            return {}
        registry = HUB if m.group("registry") in _HUB_ALIASES else m.group("registry")
        out[registry] = m.group("endpoint")
    return out


@dataclass(frozen=True)
class ImageRef:
    """One image reference split for the cache: registry, repository path, tag, digest."""

    registry: str  # "docker.io" for every Hub form
    repo: str  # path on the registry ("library/alpine" for "alpine")
    name: str  # the caller's own name without tag or digest ("alpine", "ghcr.io/a/b")
    tag: str | None
    digest: str | None


def split_ref(image: str) -> ImageRef | None:
    """Split *image*; None for a reference the cache cannot serve (an image id, a bad digest)."""
    image = image.strip()
    if not image or image.startswith("sha256:"):
        return None
    name, digest = image, None
    if "@" in image:
        name, digest = image.split("@", 1)
        if not _DIGEST.match(digest):
            return None
    tag = None
    last = name.rsplit("/", 1)[-1]
    if ":" in last:
        name, tag = name.rsplit(":", 1)
    if not name:
        return None
    first, _, rest = name.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        registry, repo = first, rest
        if registry in _HUB_ALIASES:
            registry = HUB
    else:
        registry, repo = HUB, name
    if registry == HUB and "/" not in repo:
        repo = "library/" + repo
    return ImageRef(registry=registry, repo=repo, name=name, tag=tag, digest=digest)


class ImageCache:
    """The cache endpoints of this hotel, the pull budgets, and the counters."""

    def __init__(
        self,
        endpoints: Mapping[str, str],
        *,
        idle_timeout: float = IDLE_TIMEOUT_DEFAULT_S,
        total_timeout: float = TOTAL_TIMEOUT_DEFAULT_S,
        resolve_timeout: float = RESOLVE_TIMEOUT_DEFAULT_S,
    ) -> None:
        self.endpoints = dict(endpoints)
        self.idle_timeout = idle_timeout
        self.total_timeout = total_timeout
        self.resolve_timeout = resolve_timeout
        self._lock = threading.Lock()
        self._counts = {
            "pulled": 0,  # image made local from the cache by digest
            "fallback": 0,  # cache refused, slow or down: the normal pull ran
            "mismatch": 0,  # dockerd refused the cache's bytes: alert, then the normal pull
            "unresolved": 0,  # the tag did not resolve at the real registry: normal pull
            "bypass_login": 0,  # a pull with a registry login: never through the cache
            "bypass_registry": 0,  # a registry with no cache endpoint
        }
        self._last_error = ""

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "ImageCache | None":
        env = os.environ if env is None else env
        raw = env.get("CATHEDRAL_SANDBOX_IMAGE_CACHE", "").strip()
        if not raw:
            return None
        endpoints = parse_endpoints(raw)
        if not endpoints:
            print(
                "cathedral-sandbox image cache: CATHEDRAL_SANDBOX_IMAGE_CACHE does not parse; the cache is off",
                file=sys.stderr,
                flush=True,
            )
            return None

        def num(name: str, default: float) -> float:
            try:
                value = float(env.get(name, "") or default)
            except ValueError:
                return default
            return value if value > 0 else default

        return cls(
            endpoints,
            idle_timeout=num("CATHEDRAL_SANDBOX_IMAGE_CACHE_IDLE_S", IDLE_TIMEOUT_DEFAULT_S),
            total_timeout=num("CATHEDRAL_SANDBOX_IMAGE_CACHE_TOTAL_S", TOTAL_TIMEOUT_DEFAULT_S),
            resolve_timeout=num("CATHEDRAL_SANDBOX_IMAGE_CACHE_RESOLVE_S", RESOLVE_TIMEOUT_DEFAULT_S),
        )

    def cache_ref(self, ref: ImageRef, digest: str) -> str | None:
        """The cache name of *ref* at *digest*: "<endpoint>/<repo>@<digest>". Digest only, ever."""
        endpoint = self.endpoints.get(ref.registry)
        if endpoint is None or not _DIGEST.match(digest):
            return None
        return f"{endpoint}/{ref.repo}@{digest}"

    def count(self, what: str, error: str = "") -> None:
        with self._lock:
            self._counts[what] = self._counts.get(what, 0) + 1
            if error:
                self._last_error = error[:300]

    def mismatch(self, image: str, source: str, error: str) -> None:
        """Count a digest mismatch and say it once on stderr as an ALERT line."""
        self.count("mismatch", error)
        print(
            f"cathedral-sandbox image cache: ALERT digest mismatch from the host cache for {image} "
            f"(pulled as {source}); dockerd refused the bytes, the normal pull runs instead; "
            f"the host cache is broken or hostile: {error[:200]}",
            file=sys.stderr,
            flush=True,
        )

    def document(self) -> dict[str, Any]:
        with self._lock:
            return {
                "endpoints": dict(self.endpoints),
                "counts": dict(self._counts),
                "last_error": self._last_error,
            }


def run_idle_bounded(
    argv: list[str], *, idle_timeout: float, total_timeout: float, env: Mapping[str, str] | None = None
) -> tuple[int, str]:
    """Run *argv*; kill it after *idle_timeout* s with no output or *total_timeout* s in all.

    docker pull prints a line at each layer step, so a pull that moves never trips the idle
    budget, and a host that holds the connection open does. Returns (returncode, stderr tail);
    raises TimeoutError on either budget.
    """
    merged = None if env is None else {**os.environ, **dict(env)}
    proc = subprocess.Popen(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=merged,
        start_new_session=True,
    )
    sel = selectors.DefaultSelector()
    assert proc.stdout is not None and proc.stderr is not None
    sel.register(proc.stdout, selectors.EVENT_READ, "out")
    sel.register(proc.stderr, selectors.EVENT_READ, "err")
    err = bytearray()
    start = last = time.monotonic()
    open_streams = 2
    try:
        while open_streams:
            now = time.monotonic()
            if now - start > total_timeout:
                raise TimeoutError(f"no finish in {total_timeout:.0f} s")
            if now - last > idle_timeout:
                raise TimeoutError(f"no progress in {idle_timeout:.0f} s")
            wait = max(0.05, min(idle_timeout - (now - last), total_timeout - (now - start), 1.0))
            for key, _ in sel.select(timeout=wait):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    sel.unregister(key.fileobj)
                    open_streams -= 1
                    continue
                last = time.monotonic()
                if key.data == "err":
                    err.extend(chunk)
                    del err[:-4096]
        left = max(0.1, total_timeout - (time.monotonic() - start))
        return proc.wait(timeout=left), err.decode("utf-8", "replace")
    except BaseException:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        proc.wait()
        raise
    finally:
        sel.close()
        proc.stdout.close()
        proc.stderr.close()
