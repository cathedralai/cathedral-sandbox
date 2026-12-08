#!/usr/bin/env python3
"""Size cap and host free-space floor for the host image cache (docs/REBOOT_PROOF_IMAGE_STORE.md).

Run each minute by cathedral-image-cache-guard.timer (image-cache.sh). The cache is one CNCF
distribution store per upstream under ROOT/<registry>. distribution expires proxied content
after proxy.ttl on its own but has no size cap, so this guard:

1. measures the cache (allocated bytes of every blob) and the host's headroom the way
   install-sealed.sh measures it: free space on the file system, less what every sealed
   hotel's scratch and data disks on that file system may still grow, less the highest
   SEALED_MIN_HOST_FREE_GIB, less a fill margin (what pulls may add before the next run);
2. lets the cache use min(cap, used + headroom); above that it deletes the least recently read
   blobs (atime, else mtime) down to 90% of it. Blobs named in keep.txt (manifest digests, with
   the config, layers and child manifests they name) are never deleted. A deleted blob is
   fetched again from the upstream on its next pull (a cache miss, not an error);
3. stops the cache units when even an empty cache would leave the host under its floor, and
   starts them again once there is room for the full cap. Guests pull as before meanwhile.

The guard never touches a hotel's own files. It writes a status document for image-cache.sh status.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable, Iterable

GIB = 1 << 30
LOW_WATER = 0.9


def _alloc(path: Path) -> int:
    try:
        return path.stat().st_blocks * 512
    except OSError:
        return 0


def hotels(hotels_dir: Path) -> list[dict]:
    out = []
    for path in sorted(hotels_dir.glob("*.json")):
        try:
            doc = json.loads(path.read_text())
            out.append(
                {
                    "sealed_dir": str(doc["sealed_dir"]),
                    "scratch_gib": int(doc["scratch_gib"]),
                    "data_gib": int(doc.get("data_gib", 0)),
                    "min_host_free_gib": int(doc["min_host_free_gib"]),
                }
            )
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return out


def growth_left(hotel: dict, root_dev: int) -> int:
    """Bytes this hotel's sparse disks may still take on the cache's file system."""
    base = Path(hotel["sealed_dir"])
    try:
        if base.stat().st_dev != root_dev:
            return 0
    except OSError:
        return 0
    left = 0
    for name, gib in (("scratch.raw", hotel["scratch_gib"]), ("data.raw", hotel["data_gib"])):
        if gib > 0:
            left += max(0, gib * GIB - _alloc(base / name))
    return left


def blobs(root: Path, registries: Iterable[str]) -> list[tuple[str, Path, int, float]]:
    """(digest, blob dir, allocated bytes, last read) of every blob in the cache."""
    out = []
    for reg in registries:
        base = root / reg / "docker" / "registry" / "v2" / "blobs" / "sha256"
        if not base.is_dir():
            continue
        for prefix in base.iterdir():
            if not prefix.is_dir():
                continue
            for blob in prefix.iterdir():
                data = blob / "data"
                try:
                    st = data.stat()
                except OSError:
                    continue
                out.append(("sha256:" + blob.name, blob, st.st_blocks * 512, max(st.st_atime, st.st_mtime)))
    return out


def kept(keep_file: Path, index: dict[str, Path]) -> set[str]:
    """The keep.txt digests and every digest their manifests name (configs, layers, children)."""
    try:
        todo = [line.strip() for line in keep_file.read_text().splitlines()]
    except OSError:
        return set()
    todo = [d for d in todo if d.startswith("sha256:") and len(d) == 71]
    seen: set[str] = set()
    while todo:
        digest = todo.pop()
        if digest in seen:
            continue
        seen.add(digest)
        blob = index.get(digest)
        if blob is None:
            continue
        try:
            if (blob / "data").stat().st_size > 4 << 20:
                continue  # a layer, not a manifest
            doc = json.loads((blob / "data").read_bytes())
        except (OSError, ValueError):
            continue
        if not isinstance(doc, dict):
            continue
        for key in ("manifests", "layers"):
            for item in doc.get(key) or []:
                if isinstance(item, dict) and isinstance(item.get("digest"), str):
                    todo.append(item["digest"])
        if isinstance(doc.get("config"), dict) and isinstance(doc["config"].get("digest"), str):
            todo.append(doc["config"]["digest"])
    return seen


def _systemctl(action: str, units: list[str]) -> None:
    subprocess.run(["systemctl", action, *units], check=False, timeout=60)


def run(
    config: dict,
    *,
    statvfs: Callable[[str], os.statvfs_result] = os.statvfs,
    systemctl: Callable[[str, list[str]], None] = _systemctl,
    remove: Callable[[Path], None] | None = None,
) -> dict:
    root = Path(config["root"])
    registries = list(config["registries"])
    units = [f"cathedral-image-cache@{reg}.service" for reg in registries]
    cap = int(config.get("cap_bytes") or int(config["cap_gib"]) * GIB)
    margin = int(config.get("fill_margin_gib", 50)) * GIB
    remove = remove or _remove_blob
    root_dev = root.stat().st_dev
    plans = hotels(Path(config["hotels_dir"]))
    floor = max([h["min_host_free_gib"] for h in plans] or [0]) * GIB
    vfs = statvfs(str(root))
    free = vfs.f_bavail * vfs.f_frsize
    grow = sum(growth_left(h, root_dev) for h in plans)
    found = blobs(root, registries)
    used = sum(b[2] for b in found)
    headroom = free - grow - floor - margin
    allowed = min(cap, used + headroom)
    status = {
        "at": int(time.time()),
        "cache_bytes": used,
        "cap_bytes": cap,
        "host_free_bytes": free,
        "hotel_growth_left_bytes": grow,
        "floor_bytes": floor,
        "allowed_bytes": max(0, allowed),
        "evicted_blobs": 0,
        "evicted_bytes": 0,
        "state": "on",
    }
    stopped_marker = root / ".stopped-by-guard"
    if used > allowed:
        index = {digest: path for digest, path, _, _ in found}
        keep = kept(Path(config["keep_file"]), index)
        target = max(0, int(allowed * LOW_WATER))
        for digest, path, size, _ in sorted(found, key=lambda b: b[3]):
            if used <= target:
                break
            if digest in keep:
                continue
            remove(path)
            used -= size
            status["evicted_blobs"] += 1
            status["evicted_bytes"] += size
        status["cache_bytes"] = used
    if allowed <= 0:
        # Even an empty cache leaves the host under its floor: stop filling.
        systemctl("stop", units)
        stopped_marker.touch()
        status["state"] = "stopped_floor"
    elif stopped_marker.exists():
        if headroom >= cap:
            stopped_marker.unlink()
            systemctl("start", units)
        else:
            status["state"] = "stopped_floor"
    return status


def _remove_blob(path: Path) -> None:
    for child in path.iterdir():
        child.unlink(missing_ok=True)
    path.rmdir()


def main(argv: list[str]) -> int:
    config = json.loads(Path(argv[1]).read_text())
    status = run(config)
    out = Path(config.get("status_file", "/run/cathedral-image-cache/status.json"))
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".part")
    tmp.write_text(json.dumps(status, sort_keys=True))
    os.replace(tmp, out)
    if status["evicted_blobs"] or status["state"] != "on":
        print(
            f"image cache guard: {status['state']}; evicted {status['evicted_blobs']} blobs "
            f"({status['evicted_bytes'] // GIB} GiB); cache {status['cache_bytes'] // GIB} GiB, "
            f"allowed {status['allowed_bytes'] // GIB} GiB",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
